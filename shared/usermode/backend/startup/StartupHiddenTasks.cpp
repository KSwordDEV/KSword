// ============================================================
// shared/usermode/backend/startup/StartupHiddenTasks.cpp
// 命名空间：ks::r3::startup::detail（对外入口 AppendGhostScheduledTaskEntries）、
//           ks::r3::startup::detail::task_probe（判定表 DecideGhostTask / DecideInvisibleTask）
//           与文件内匿名命名空间。
// 作用：
// - 对比计划任务的注册表缓存（TaskCache\Tree 与 TaskCache\Tasks）和任务计划程序 COM 接口；
// - 按结构化原因给每个对不上的任务分类，原因写进 sourceTypeText 与 riskReasonCode：
//     * 删除/清空/损坏 SD 且接口确认不列出：隐藏（Hidden-GhostScheduledTask），唯一的高危结论；
//     * SD 完好、当前账户有权读取却不被列出，或删 SD 但接口没比对完：疑似隐藏（Hidden-GhostScheduledTaskSuspect）；
//     * SD 或所在文件夹不允许当前账户读取、或无法完成访问检查：无法检查（Hidden-RestrictedScheduledTask）；
//     * SD 缺失但接口仍列出：注册表异常（Hidden-ScheduledTaskSdAnomaly）；
//     * Tree 叶子指向的定义缺失：残留（Hidden-DanglingTaskTreeLeaf）；
// - 接口枚举出错的文件夹、读不出 SD 的缓存叶子只记扫描状态（Hidden-ScannerTruncated），不当作隐藏。
// - 接口视图见 StartupHiddenTaskApi.cpp，SD 读取与访问检查见 StartupHiddenTaskSecurity.cpp。
// 来源：主程序 ksword/startup/startup_hidden_tasks.cpp 的语义移植，证据与原因文案保持一致；
//       分类组合抽成纯函数 DecideGhostTask / DecideInvisibleTask，便于 KswordARKLightTests 直接核对。
// 调用方式：EnumerateHiddenEntries 在后台枚举线程里调用 AppendGhostScheduledTaskEntries(entries)。
// ============================================================

#include "StartupHiddenInternal.h"
#include "StartupHiddenTaskProbe.h"

#include "StartupText.h" // TrimCopy：去掉注册表 Id 值两端的空白。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <cstddef>       // std::size_t：计数与上限。
#include <string>        // std::string/std::wstring：UTF-8 存储与 Win32 边界文本。
#include <unordered_map> // std::unordered_map：文件夹访问检查结果缓存。
#include <unordered_set> // std::unordered_set：被 Tree 叶子引用过的任务 GUID。
#include <utility>       // std::move：发现记录转移。
#include <vector>        // std::vector：缓存叶子列表与输出列表。

namespace ks::r3::startup::detail::task_probe
{
    GhostTaskDecision DecideGhostTask(
        const bool leafVanished,
        const TaskDefinitionState definitionState,
        const TreeSecurityState securityState,
        const ApiTaskStatus apiStatus)
    {
        GhostTaskDecision decision;

        // 0) 叶子在扫描过程中被删除：任务已不存在，跳过，避免误报为残留或读不出。
        if (leafVanished)
        {
            return decision;
        }

        // 1) 定义缺失或不带动作：任务无法运行，按残留报告，不再看 SD 与接口。
        if (definitionState == TaskDefinitionState::KeyMissing || definitionState == TaskDefinitionState::NoActions)
        {
            decision.action = GhostTaskAction::DanglingLeaf;
            return decision;
        }

        // 2) SD 读不出：接口列出的任务不受影响；没列出的计入扫描状态，绝不报告为隐藏。
        if (IsSecurityUnreadable(securityState))
        {
            decision.action = apiStatus == ApiTaskStatus::Visible
                ? GhostTaskAction::None
                : GhostTaskAction::UnreadableSecurity;
            return decision;
        }

        // 3) 按接口状态与 SD 状态组合分类。
        const bool securityRemoved = IsSecurityRemoved(securityState);
        switch (apiStatus)
        {
        case ApiTaskStatus::Visible:
            // 接口仍列出：SD 缺失只算注册表异常；SD 完好就是正常任务。
            decision.action = securityRemoved ? GhostTaskAction::SecurityAnomaly : GhostTaskAction::None;
            return decision;
        case ApiTaskStatus::Invisible:
            // 接口确认不列出：删 SD 是确认隐藏；SD 完好再看访问权限。
            decision.action = securityRemoved ? GhostTaskAction::SecurityRemovedHidden : GhostTaskAction::CheckAccess;
            return decision;
        case ApiTaskStatus::Unverifiable:
            // 所在文件夹没列全：计入扫描状态；SD 缺失的仍单独标为疑似隐藏。
            decision.action = securityRemoved ? GhostTaskAction::SecurityRemovedUnverified : GhostTaskAction::NotCompared;
            decision.countUnverifiable = true;
            return decision;
        case ApiTaskStatus::Unavailable:
        default:
            // 接口整体不可用：由扫描状态行说明；SD 缺失的仍单独标为疑似隐藏。
            decision.action = securityRemoved ? GhostTaskAction::SecurityRemovedUnverified : GhostTaskAction::NotCompared;
            return decision;
        }
    }

    InvisibleTaskOutcome DecideInvisibleTask(const bool folderDenied, const TaskAccessResult taskAccess)
    {
        // 1) 所在文件夹不允许读取：接口连文件夹都不会列给当前账户。
        if (folderDenied)
        {
            return InvisibleTaskOutcome::RestrictedFolder;
        }
        // 2) 任务自身的 SD 允许读取却不被列出：疑似隐藏。
        if (taskAccess == TaskAccessResult::Granted)
        {
            return InvisibleTaskOutcome::Suspect;
        }
        // 3) 拒绝与无法判断都不下“隐藏”结论。
        return taskAccess == TaskAccessResult::Denied
            ? InvisibleTaskOutcome::RestrictedTask
            : InvisibleTaskOutcome::AccessUnknown;
    }
}

namespace
{
    // 共用的注册表/文本工具、HiddenFinding 与探测能力分别在这两个命名空间中，这里直接使用。
    using namespace ks::r3::startup::detail;
    using namespace ks::r3::startup::detail::task_probe;

    // ===================== 常量 =====================

    // kTaskCacheRoot is where the Task Scheduler service keeps its authoritative task index.
    constexpr wchar_t kTaskCacheRoot[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";

    // kTreeDepthLimit：遍历 TaskCache\Tree 的最大层数，防止构造出的超深树拖住扫描。
    constexpr int kTreeDepthLimit = 24;

    // kApiFolderDepthLimit：遍历任务计划程序文件夹的最大层数，超出时其下内容记为无法比对。
    constexpr int kApiFolderDepthLimit = 24;

    // kSamplePathLimit：扫描状态行里最多列出的示例任务路径条数。
    constexpr std::size_t kSamplePathLimit = 5;

    // ===================== TaskCache\Tree 遍历 =====================

    // TaskTreeRecord is one leaf of TaskCache\Tree: the visible task path and the GUID it points at.
    struct TaskTreeRecord
    {
        std::wstring taskPathText;   // taskPathText：完整任务路径，例如 \Microsoft\Windows\Foo\Bar。
        std::wstring taskIdText;     // taskIdText：叶子 Id 值里的 {GUID}。
        std::wstring treeSubKeyText; // treeSubKeyText：Tree 叶子键本身；SD 存在这里，不在 Tasks\{GUID} 下。
    };

    // CollectTaskTreeRecords：
    // - 作用：递归遍历 TaskCache\Tree，收集每一个带 Id 值的叶子；
    // - 调用方式：CollectTaskTreeRecords(treeRoot, L"", kTreeDepthLimit, records)；
    // - 传入：registrySubKey 为当前键；taskPathText 为对应任务路径；depthRemaining 为剩余层数；
    // - 传出：recordsOut 追加叶子记录（总数超过 20000 时停止，防止构造数据拖住扫描）。
    void CollectTaskTreeRecords(
        const std::wstring& registrySubKey,
        const std::wstring& taskPathText,
        const int depthRemaining,
        std::vector<TaskTreeRecord>& recordsOut)
    {
        if (depthRemaining < 0 || recordsOut.size() > 20000)
        {
            return;
        }
        // 有 Id 的键就是任务叶子；文件夹键没有 Id。
        const auto idRecord = QueryRegistryValueRecord(HKEY_LOCAL_MACHINE, registrySubKey, L"Id");
        if (idRecord.has_value() && !TrimCopy(idRecord->valueDataText).empty())
        {
            TaskTreeRecord record;
            record.taskPathText = taskPathText;
            record.taskIdText = ToWide(TrimCopy(idRecord->valueDataText));
            record.treeSubKeyText = registrySubKey;
            recordsOut.push_back(std::move(record));
        }
        // 子键按名称继续向下，任务路径与注册表路径同步拼接。
        for (const std::wstring& childName : EnumerateRegistrySubKeys(HKEY_LOCAL_MACHINE, registrySubKey))
        {
            CollectTaskTreeRecords(
                registrySubKey + L"\\" + childName,
                taskPathText + L"\\" + childName,
                depthRemaining - 1,
                recordsOut);
        }
    }

    // ===================== 任务定义 =====================

    // ProbeTaskDefinition：
    // - 作用：检查 Tree 叶子指向的任务定义是否还在、是否带动作；
    // - 传入：taskSubKeyText 为 HKLM 下的 TaskCache\Tasks\{GUID} 路径；
    // - 传出：TaskDefinitionState。
    TaskDefinitionState ProbeTaskDefinition(const std::wstring& taskSubKeyText)
    {
        HKEY openedKey = nullptr;
        const LONG openResult = ::RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            taskSubKeyText.c_str(),
            0,
            KEY_QUERY_VALUE,
            &openedKey);
        if (openResult == ERROR_FILE_NOT_FOUND)
        {
            return TaskDefinitionState::KeyMissing;
        }
        if (openResult != ERROR_SUCCESS || openedKey == nullptr)
        {
            return TaskDefinitionState::Unreadable;
        }
        // Actions 或 Path 任一非空即视为定义存在，与原先“两者都缺才算缺失”的口径一致。
        bool hasDefinition = false;
        for (const wchar_t* valueName : { L"Actions", L"Path" })
        {
            DWORD valueBytes = 0;
            const LONG queryResult = ::RegQueryValueExW(openedKey, valueName, nullptr, nullptr, nullptr, &valueBytes);
            if ((queryResult == ERROR_SUCCESS || queryResult == ERROR_MORE_DATA) && valueBytes > 0)
            {
                hasDefinition = true;
                break;
            }
        }
        ::RegCloseKey(openedKey);
        return hasDefinition ? TaskDefinitionState::Present : TaskDefinitionState::NoActions;
    }

    // ===================== 扫描上下文 =====================

    // FolderAccessCache：文件夹 SD 访问检查结果缓存，键为小写文件夹路径，同一文件夹只查一次。
    using FolderAccessCache = std::unordered_map<std::wstring, TaskAccessResult>;

    // GhostTaskScanContext：一次幽灵任务扫描共用的输入与汇总信息（含令牌，不可复制）。
    struct GhostTaskScanContext
    {
        std::wstring treeRoot;                           // treeRoot：TaskCache\Tree 的 HKLM 子键路径。
        std::wstring tasksRoot;                          // tasksRoot：TaskCache\Tasks 的 HKLM 子键路径。
        std::wstring systemRoot;                         // systemRoot：%SystemRoot%，用于拼出任务 XML 路径。
        ApiTaskView apiView;                             // apiView：任务计划程序接口这一侧的视图。
        ScanAccessToken accessToken;                     // accessToken：访问检查使用的模拟令牌。
        FolderAccessCache folderAccess;                  // folderAccess：文件夹 SD 访问检查结果缓存。
        std::vector<std::wstring> unverifiableTaskPaths; // unverifiableTaskPaths：所在文件夹没列全、无法比对的任务。
        std::vector<std::wstring> unreadableLeafPaths;   // unreadableLeafPaths：Tree 叶子读不出 SD 且接口没列出的任务。
    };

    // ===================== 发现构造 =====================

    // TreeLeafLocation：返回任务 Tree 叶子的注册表位置文字（SD 所在处）。
    std::string TreeLeafLocation(const TaskTreeRecord& record)
    {
        return BuildRegistryLocationText(HKEY_LOCAL_MACHINE, record.treeSubKeyText);
    }

    // BuildTaskFindingBase：
    // - 作用：填好每种计划任务发现都相同的字段（身份、名称、XML 路径、分组、范围）；
    // - 传入：context 为扫描上下文；record 为 Tree 叶子记录；
    // - 传出：待补充类型、位置、证据与原因的 HiddenFinding。
    HiddenFinding BuildTaskFindingBase(const GhostTaskScanContext& context, const TaskTreeRecord& record)
    {
        HiddenFinding finding;
        finding.uniqueSuffixText = "GHOSTTASK|" + FromWide(record.taskPathText);
        finding.itemNameText = FromWide(record.taskPathText);
        // 任务 XML 与注册表定义同步，是最直观的证据，放在命令列。
        finding.commandText = context.systemRoot.empty()
            ? std::string()
            : FromWide(context.systemRoot + L"\\System32\\Tasks" + record.taskPathText);
        finding.locationGroupText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, context.tasksRoot);
        finding.userText = FromWide(L"本机");
        finding.canOpenRegistryLocation = true;
        return finding;
    }

    // SecurityRemovedText：返回 SD 被删除、清空或损坏的简短证据文字。
    std::string SecurityRemovedText(const TreeSecurityState state)
    {
        switch (state)
        {
        case TreeSecurityState::Empty:
            return FromWide(L"TaskCache\\Tree 叶子的 SD 安全描述符为空");
        case TreeSecurityState::Invalid:
            return FromWide(L"TaskCache\\Tree 叶子的 SD 安全描述符已损坏");
        case TreeSecurityState::Missing:
        default:
            return FromWide(L"TaskCache\\Tree 叶子缺少 SD 安全描述符");
        }
    }

    // ApiNotListedText：接口没有返回该任务的证据文字（沿用既有文案）。
    std::string ApiNotListedText()
    {
        return FromWide(L"任务计划程序 API 枚举不返回该路径");
    }

    // AppendDefinitionUnreadablePart：任务定义键无法打开时，在证据里补一句说明。
    void AppendDefinitionUnreadablePart(std::vector<std::string>& reasonParts, const TaskDefinitionState definitionState)
    {
        if (definitionState == TaskDefinitionState::Unreadable)
        {
            reasonParts.push_back(FromWide(L"TaskCache\\Tasks 下的任务定义无法读取"));
        }
    }

    // AppendDanglingLeafFinding：
    // - 作用：Tree 叶子指向的定义缺失或不带动作，按残留报告（任务无法运行）；
    // - 传入：context/record 为扫描上下文与叶子；definitionState 为 KeyMissing 或 NoActions；entries 为输出；
    // - 传出：无返回值，追加一条 Hidden-DanglingTaskTreeLeaf。
    void AppendDanglingLeafFinding(
        const GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        const TaskDefinitionState definitionState,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        HiddenFinding finding = BuildTaskFindingBase(context, record);
        finding.sourceTypeText = "Hidden-DanglingTaskTreeLeaf";
        finding.locationText = TreeLeafLocation(record);
        finding.detailText = definitionState == TaskDefinitionState::KeyMissing
            ? FromWide(L"TaskCache\\Tree 叶子指向的任务定义不存在：") + FromWide(record.taskIdText)
            : FromWide(L"TaskCache\\Tasks 下缺少 Actions/Path 定义");
        finding.riskReasonCode = "hidden_task_tree_dangling";
        finding.riskReasonText = FromWide(L"任务定义缺失，这个任务无法运行，多为系统升级或软件卸载后的遗留。");
        AppendHiddenFinding(entries, std::move(finding));
    }

    // AppendSecurityRemovedHiddenFinding：
    // - 作用：SD 被删除/清空/损坏且接口确认不列出：确认的隐藏手法；
    // - 传入：securityState 为 SD 状态；definitionState 为定义状态；其余同上；
    // - 传出：无返回值，追加一条 Hidden-GhostScheduledTask。
    void AppendSecurityRemovedHiddenFinding(
        const GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        const TreeSecurityState securityState,
        const TaskDefinitionState definitionState,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        // 证据：SD 状态 + 接口不列出 + 定义无法读取（如有）。
        std::vector<std::string> reasonParts;
        reasonParts.push_back(securityState == TreeSecurityState::Missing
            ? FromWide(L"TaskCache\\Tree 叶子缺少 SD 安全描述符（任务计划程序界面与 Get-ScheduledTask 都会跳过该任务，但服务仍会执行）")
            : SecurityRemovedText(securityState));
        reasonParts.push_back(ApiNotListedText());
        AppendDefinitionUnreadablePart(reasonParts, definitionState);

        // 位置指向出问题的 Tree 叶子，而不是 Tasks\{GUID}。
        HiddenFinding finding = BuildTaskFindingBase(context, record);
        finding.sourceTypeText = "Hidden-GhostScheduledTask";
        finding.locationText = TreeLeafLocation(record);
        finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
        finding.riskReasonCode = "hidden_task_sd_removed";
        finding.riskReasonText = FromWide(
            L"这类任务对任务计划程序界面不可见，KSword 的计划任务页同样看不到它，因此这里只报告不操作；"
            L"处置需要同时清理 TaskCache\\Tree、TaskCache\\Tasks 与 System32\\Tasks 下的 XML。");
        AppendHiddenFinding(entries, std::move(finding));
    }

    // AppendSecurityRemovedUnverifiedFinding：
    // - 作用：SD 被删除/清空/损坏，但接口没比对完（所在文件夹没列全或接口不可用）：疑似隐藏；
    // - 传入：apiStatus 为 Unverifiable 或 Unavailable；其余同上；
    // - 传出：无返回值，追加一条 Hidden-GhostScheduledTaskSuspect。
    void AppendSecurityRemovedUnverifiedFinding(
        const GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        const TreeSecurityState securityState,
        const ApiTaskStatus apiStatus,
        const TaskDefinitionState definitionState,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        // 证据：SD 状态 + 为什么没法确认接口是否列出。
        std::vector<std::string> reasonParts;
        reasonParts.push_back(SecurityRemovedText(securityState));
        reasonParts.push_back(apiStatus == ApiTaskStatus::Unavailable
            ? FromWide(L"任务计划程序接口不可用，无法确认它是否被列出")
            : FromWide(L"所在文件夹没有完整列出，无法确认任务计划程序接口是否返回它"));
        AppendDefinitionUnreadablePart(reasonParts, definitionState);

        HiddenFinding finding = BuildTaskFindingBase(context, record);
        finding.sourceTypeText = "Hidden-GhostScheduledTaskSuspect";
        finding.locationText = TreeLeafLocation(record);
        finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
        finding.riskReasonCode = "hidden_task_sd_removed_unverified";
        finding.riskReasonText = FromWide(L"删除 SD 是隐藏计划任务的常见手法；接口比对没有完成，请重新扫描确认。");
        AppendHiddenFinding(entries, std::move(finding));
    }

    // AppendSecurityAnomalyFinding：
    // - 作用：SD 被删除/清空/损坏，但接口仍列出该任务：只算注册表异常提示，不算隐藏；
    // - 传入：securityState 为 SD 状态；其余同上；
    // - 传出：无返回值，追加一条 Hidden-ScheduledTaskSdAnomaly。
    void AppendSecurityAnomalyFinding(
        const GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        const TreeSecurityState securityState,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        std::vector<std::string> reasonParts;
        reasonParts.push_back(SecurityRemovedText(securityState));
        reasonParts.push_back(FromWide(L"任务计划程序接口仍会列出这个任务"));

        HiddenFinding finding = BuildTaskFindingBase(context, record);
        finding.sourceTypeText = "Hidden-ScheduledTaskSdAnomaly";
        finding.locationText = TreeLeafLocation(record);
        finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
        finding.riskReasonCode = "hidden_task_sd_anomaly";
        finding.riskReasonText = FromWide(L"任务仍能在计划任务页查看和管理；注册表缓存与任务列表不一致，核对任务来源后再决定是否处理。");
        AppendHiddenFinding(entries, std::move(finding));
    }

    // FindRestrictedFolder：
    // - 作用：任务所在文件夹没有被接口返回时，逐级检查这些文件夹的 SD；
    // - 传入：context 为扫描上下文（使用并更新文件夹缓存）；taskPathText 为任务路径；
    // - 传出：第一个当前账户无权读取的文件夹路径（原始大小写）；都可读或无法判断时返回空串。
    std::wstring FindRestrictedFolder(GhostTaskScanContext& context, const std::wstring& taskPathText)
    {
        for (std::wstring folderPath = ParentFolderPath(taskPathText);
            !folderPath.empty() && folderPath != L"\\";
            folderPath = ParentFolderPath(folderPath))
        {
            // 接口已返回的文件夹不必再查，它的上级也都已被返回。
            const std::wstring folderKey = LowerWideCopy(folderPath);
            if (context.apiView.visitedFolders.contains(folderKey))
            {
                break;
            }
            // 同一文件夹只读一次 SD、只做一次访问检查。
            TaskAccessResult folderAccess = TaskAccessResult::Unknown;
            const auto cachedIt = context.folderAccess.find(folderKey);
            if (cachedIt != context.folderAccess.end())
            {
                folderAccess = cachedIt->second;
            }
            else
            {
                const TreeSecurityRecord folderSecurity = ReadTreeSecurity(context.treeRoot + folderPath);
                if (folderSecurity.state == TreeSecurityState::Present)
                {
                    folderAccess = CheckReadAccess(context.accessToken.handle(), folderSecurity.bytes);
                }
                context.folderAccess.emplace(folderKey, folderAccess);
            }
            if (folderAccess == TaskAccessResult::Denied)
            {
                return folderPath;
            }
        }
        return std::wstring();
    }

    // AppendInvisibleTaskFinding：
    // - 作用：SD 完好但接口不列出：先查文件夹与任务的 SD，当前账户无权读取就记为无法检查，
    //        有权读取却仍不被列出才记为疑似隐藏（判定见 DecideInvisibleTask）；
    // - 传入：security 为 Present 状态的 SD；definitionState 为定义状态；其余同上；
    // - 传出：无返回值，追加一条 Hidden-RestrictedScheduledTask 或 Hidden-GhostScheduledTaskSuspect。
    void AppendInvisibleTaskFinding(
        GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        const TreeSecurityRecord& security,
        const TaskDefinitionState definitionState,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        HiddenFinding finding = BuildTaskFindingBase(context, record);
        std::vector<std::string> reasonParts;

        // 先查未被接口返回的上级文件夹；文件夹已拒绝时不再做任务级访问检查。
        const std::wstring restrictedFolder = FindRestrictedFolder(context, record.taskPathText);
        const bool folderDenied = !restrictedFolder.empty();
        const TaskAccessResult taskAccess = folderDenied
            ? TaskAccessResult::Unknown
            : CheckReadAccess(context.accessToken.handle(), security.bytes);
        const InvisibleTaskOutcome outcome = DecideInvisibleTask(folderDenied, taskAccess);

        switch (outcome)
        {
        case InvisibleTaskOutcome::RestrictedFolder:
            // 1) 所在文件夹不允许读取：接口连文件夹都不会列给当前账户。
            reasonParts.push_back(FromWide(L"所在文件夹的 SD 不允许当前账户读取：") + FromWide(restrictedFolder));
            reasonParts.push_back(ApiNotListedText());
            AppendDefinitionUnreadablePart(reasonParts, definitionState);
            finding.sourceTypeText = "Hidden-RestrictedScheduledTask";
            finding.locationText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, context.treeRoot + restrictedFolder);
            finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
            finding.riskReasonCode = "hidden_task_restricted";
            finding.riskReasonText = FromWide(L"当前账户无权读取这个任务，无法确认它是否隐藏；以 SYSTEM 身份重新扫描可以确认。");
            break;
        case InvisibleTaskOutcome::Suspect:
            // 2) 任务自身的 SD 允许读取却不被列出：疑似隐藏，位置指向 Tasks\{GUID}。
            reasonParts.push_back(FromWide(L"当前账户有权读取这个任务"));
            reasonParts.push_back(ApiNotListedText());
            AppendDefinitionUnreadablePart(reasonParts, definitionState);
            finding.sourceTypeText = "Hidden-GhostScheduledTaskSuspect";
            finding.locationText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, context.tasksRoot + L"\\" + record.taskIdText);
            finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
            finding.riskReasonCode = "hidden_task_api_invisible";
            finding.riskReasonText = FromWide(
                L"任务计划程序界面与计划任务页都看不到它，这里只报告不操作；处置需同时清理 TaskCache\\Tree、TaskCache\\Tasks 与 System32\\Tasks 下的 XML。");
            break;
        case InvisibleTaskOutcome::RestrictedTask:
        case InvisibleTaskOutcome::AccessUnknown:
        default:
        {
            // 3) 拒绝与无法判断都不下“隐藏”结论，位置指向 SD 所在的 Tree 叶子。
            const bool accessDenied = outcome == InvisibleTaskOutcome::RestrictedTask;
            reasonParts.push_back(accessDenied
                ? FromWide(L"任务的 SD 不允许当前账户读取")
                : FromWide(L"无法判断当前账户能否读取这个任务"));
            reasonParts.push_back(ApiNotListedText());
            AppendDefinitionUnreadablePart(reasonParts, definitionState);
            finding.sourceTypeText = "Hidden-RestrictedScheduledTask";
            finding.locationText = TreeLeafLocation(record);
            finding.detailText = JoinStrings(reasonParts, FromWide(L"；"));
            finding.riskReasonCode = accessDenied ? "hidden_task_restricted" : "hidden_task_access_unknown";
            finding.riskReasonText = accessDenied
                ? FromWide(L"当前账户无权读取这个任务，无法确认它是否隐藏；以 SYSTEM 身份重新扫描可以确认。")
                : FromWide(L"无法核对这个任务的访问权限；以 SYSTEM 身份重新扫描可以确认。");
            break;
        }
        }
        AppendHiddenFinding(entries, std::move(finding));
    }

    // ===================== 分类主流程 =====================

    // ClassifyTaskTreeRecord：
    // - 作用：对一个 Tree 叶子按“定义 → SD → 接口”顺序分类（判定表见 DecideGhostTask）并追加对应发现；
    // - 调用方式：ScanGhostScheduledTasks 对每个叶子调用一次；
    // - 传入：context 为扫描上下文；record 为叶子记录；entries 为输出；
    // - 传出：无返回值；正常任务不追加任何记录，无法比对与读不出 SD 的任务计入 context 的汇总列表。
    void ClassifyTaskTreeRecord(
        GhostTaskScanContext& context,
        const TaskTreeRecord& record,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        // 先读 SD：叶子在扫描期间被删除时，后面的定义与接口检查都不需要。
        const TreeSecurityRecord security = ReadTreeSecurity(record.treeSubKeyText);
        const bool leafVanished =
            security.state == TreeSecurityState::KeyUnreadable && security.errorCode == ERROR_FILE_NOT_FOUND;
        if (leafVanished)
        {
            return;
        }

        // 再查定义与接口状态，交给判定表得出唯一结论。
        const TaskDefinitionState definitionState =
            ProbeTaskDefinition(context.tasksRoot + L"\\" + record.taskIdText);
        const ApiTaskStatus apiStatus = ResolveApiTaskStatus(context.apiView, record.taskPathText);
        const GhostTaskDecision decision = DecideGhostTask(leafVanished, definitionState, security.state, apiStatus);
        if (decision.countUnverifiable)
        {
            context.unverifiableTaskPaths.push_back(record.taskPathText);
        }

        // 按结论追加对应发现；None 与 NotCompared 不单独成行。
        switch (decision.action)
        {
        case GhostTaskAction::DanglingLeaf:
            AppendDanglingLeafFinding(context, record, definitionState, entries);
            return;
        case GhostTaskAction::UnreadableSecurity:
            context.unreadableLeafPaths.push_back(record.taskPathText);
            return;
        case GhostTaskAction::SecurityAnomaly:
            AppendSecurityAnomalyFinding(context, record, security.state, entries);
            return;
        case GhostTaskAction::SecurityRemovedHidden:
            AppendSecurityRemovedHiddenFinding(context, record, security.state, definitionState, entries);
            return;
        case GhostTaskAction::SecurityRemovedUnverified:
            AppendSecurityRemovedUnverifiedFinding(context, record, security.state, apiStatus, definitionState, entries);
            return;
        case GhostTaskAction::CheckAccess:
            AppendInvisibleTaskFinding(context, record, security, definitionState, entries);
            return;
        case GhostTaskAction::NotCompared:
        case GhostTaskAction::None:
        default:
            return;
        }
    }

    // SamplePathText：
    // - 作用：把最多 kSamplePathLimit 条任务路径拼成示例文字；
    // - 传入：paths 为任务路径列表；
    // - 传出：逗号分隔的 UTF-8 文本，超出部分以 ... 结尾。
    std::string SamplePathText(const std::vector<std::wstring>& paths)
    {
        std::vector<std::string> samples;
        for (const std::wstring& pathText : paths)
        {
            if (samples.size() >= kSamplePathLimit)
            {
                samples.push_back("...");
                break;
            }
            samples.push_back(FromWide(pathText));
        }
        return JoinStrings(samples, ", ");
    }

    // AppendGhostTaskStatusEntries：
    // - 作用：追加接口不可用、接口没有完整列出、Tree 叶子读不出 SD 三类扫描状态行；
    // - 传入：context 为完成分类后的扫描上下文；entries 为输出；
    // - 传出：无返回值；没有问题时不追加任何记录。
    void AppendGhostTaskStatusEntries(const GhostTaskScanContext& context, std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        // 1) 接口不可用：计划任务只做了注册表检查，可见性没有比对。
        if (!context.apiView.connected)
        {
            HiddenFinding finding;
            finding.uniqueSuffixText = "GHOSTTASK|APIUNAVAILABLE";
            finding.sourceTypeText = "Hidden-ScannerUnavailable";
            finding.itemNameText = FromWide(L"任务计划程序接口不可用");
            finding.locationText = FromWide(L"任务计划程序接口");
            finding.userText = FromWide(L"本机");
            finding.detailText = FromWide(L"无法连接任务计划程序接口，计划任务只做了注册表检查。错误码：")
                + FormatHresultText(context.apiView.unavailableResult);
            finding.riskReasonCode = "hidden_scanner_unavailable";
            finding.riskReasonText = FromWide(L"这是扫描能力缺失的诊断记录，不是启动项本身。");
            AppendHiddenFinding(entries, std::move(finding));
        }

        // 2) 接口枚举出错：说明出错次数、无法比对的任务数与出错位置。
        if (context.apiView.connected && context.apiView.failureCount > 0)
        {
            std::string detailText = FromWide(L"出错次数：") + std::to_string(context.apiView.failureCount)
                + FromWide(L"；无法比对的任务：") + std::to_string(context.unverifiableTaskPaths.size());
            if (!context.apiView.failureNotes.empty())
            {
                detailText += FromWide(L"；出错位置：") + JoinStrings(context.apiView.failureNotes, FromWide(L"；"));
            }
            HiddenFinding finding;
            finding.uniqueSuffixText = "GHOSTTASK|WALKINCOMPLETE";
            finding.sourceTypeText = "Hidden-ScannerTruncated";
            finding.itemNameText = FromWide(L"计划任务接口没有完整列出");
            finding.commandText = SamplePathText(context.unverifiableTaskPaths);
            finding.locationText = FromWide(L"任务计划程序接口");
            finding.userText = FromWide(L"本机");
            finding.detailText = std::move(detailText);
            finding.riskReasonCode = "hidden_task_walk_incomplete";
            finding.riskReasonText = FromWide(L"这是扫描覆盖度的诊断记录，不是启动项本身。");
            AppendHiddenFinding(entries, std::move(finding));
        }

        // 3) Tree 叶子读不出 SD：这些任务是否隐藏无法判断。
        if (!context.unreadableLeafPaths.empty())
        {
            HiddenFinding finding;
            finding.uniqueSuffixText = "GHOSTTASK|LEAFUNREADABLE";
            finding.sourceTypeText = "Hidden-ScannerTruncated";
            finding.itemNameText = FromWide(L"部分计划任务缓存项无法读取");
            finding.commandText = SamplePathText(context.unreadableLeafPaths);
            finding.locationText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, context.treeRoot);
            finding.userText = FromWide(L"本机");
            finding.detailText = FromWide(L"无法读取 SD 的任务：") + std::to_string(context.unreadableLeafPaths.size())
                + FromWide(L"；示例：") + SamplePathText(context.unreadableLeafPaths);
            finding.riskReasonCode = "hidden_task_leaf_unreadable";
            finding.riskReasonText = FromWide(L"这是扫描覆盖度的诊断记录，不是启动项本身。");
            finding.canOpenRegistryLocation = true;
            AppendHiddenFinding(entries, std::move(finding));
        }
    }

    // AppendOrphanDefinitionEntries：
    // - 作用：第二遍扫描，报告没有任何 Tree 叶子引用的 Tasks\{GUID} 定义（沿用原有判定与文案）；
    // - 传入：tasksRoot 为 TaskCache\Tasks 路径；referencedIds 为被叶子引用过的小写 GUID；entries 为输出；
    // - 传出：无返回值，每个孤立定义追加一条 Hidden-OrphanTaskCacheEntry。
    void AppendOrphanDefinitionEntries(
        const std::wstring& tasksRoot,
        const std::unordered_set<std::wstring>& referencedIds,
        std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        // Second pass: a Tasks GUID that no Tree leaf references never shows up in any UI.
        for (const std::wstring& taskId : EnumerateRegistrySubKeys(HKEY_LOCAL_MACHINE, tasksRoot))
        {
            if (referencedIds.find(LowerWideCopy(taskId)) != referencedIds.end())
            {
                continue;
            }
            const std::wstring taskSubKey = tasksRoot + L"\\" + taskId;
            const auto pathRecord = QueryRegistryValueRecord(HKEY_LOCAL_MACHINE, taskSubKey, L"Path");
            HiddenFinding finding;
            finding.uniqueSuffixText = "ORPHANTASK|" + FromWide(taskId);
            finding.sourceTypeText = "Hidden-OrphanTaskCacheEntry";
            finding.itemNameText = pathRecord.has_value() && !pathRecord->valueDataText.empty()
                ? pathRecord->valueDataText
                : FromWide(taskId);
            finding.commandText = FromWide(taskId);
            finding.locationText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, taskSubKey);
            finding.locationGroupText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, tasksRoot);
            finding.userText = FromWide(L"本机");
            finding.detailText = FromWide(L"TaskCache\\Tasks 下存在该任务定义，但 TaskCache\\Tree 中没有任何叶子指向它。");
            finding.riskReasonCode = "hidden_scheduled_task";
            finding.riskReasonText = FromWide(
                L"没有 Tree 叶子的任务定义不会出现在任何任务列表里；可能是卸载残留，也可能是刻意脱链的持久化项。");
            finding.canOpenRegistryLocation = true;
            AppendHiddenFinding(entries, std::move(finding));
        }
    }

    // ScanGhostScheduledTasks：
    // - 作用：幽灵计划任务扫描主体：读缓存 → 查接口 → 逐叶分类 → 扫描状态 → 孤立定义；
    // - 调用方式：只由 detail::AppendGhostScheduledTaskEntries 调用；
    // - 传入：entries 为输出列表；
    // - 传出：无返回值，发现追加到 entries。
    void ScanGhostScheduledTasks(std::vector<ks::r3::startup::StartupEntry>& entries)
    {
        const std::wstring treeRoot = std::wstring(kTaskCacheRoot) + L"\\Tree";
        const std::wstring tasksRoot = std::wstring(kTaskCacheRoot) + L"\\Tasks";
        HKEY probeKey = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, treeRoot.c_str(), 0, KEY_READ, &probeKey) != ERROR_SUCCESS)
        {
            // TaskCache needs administrative rights; without it the whole comparison is impossible.
            HiddenFinding finding;
            finding.uniqueSuffixText = "TASKCACHE|Unreadable";
            finding.sourceTypeText = "Hidden-ScannerUnavailable";
            finding.itemNameText = FromWide(L"计划任务缓存不可读");
            finding.locationText = BuildRegistryLocationText(HKEY_LOCAL_MACHINE, treeRoot);
            finding.userText = FromWide(L"本机");
            finding.detailText = FromWide(L"无法读取 TaskCache\\Tree，幽灵计划任务检测被跳过；请以管理员身份重新扫描。");
            finding.riskReasonCode = "hidden_scanner_unavailable";
            finding.riskReasonText = FromWide(L"这是扫描能力缺失的诊断记录，不是启动项本身。");
            finding.canOpenRegistryLocation = true;
            AppendHiddenFinding(entries, std::move(finding));
            return;
        }
        ::RegCloseKey(probeKey);

        // 先收集注册表侧的全部叶子，再查询接口侧视图（之后新建的任务只会出现在接口侧，不影响比对）。
        std::vector<TaskTreeRecord> treeRecords;
        CollectTaskTreeRecords(treeRoot, std::wstring(), kTreeDepthLimit, treeRecords);

        // 扫描上下文：路径、接口视图、访问令牌与汇总列表。
        GhostTaskScanContext context;
        context.treeRoot = treeRoot;
        context.tasksRoot = tasksRoot;
        context.systemRoot = QueryEnvironmentWide(L"SystemRoot");
        context.apiView = QueryApiTaskView(kApiFolderDepthLimit);

        // referencedIds lets the second pass find Tasks entries that no Tree leaf points at.
        std::unordered_set<std::wstring> referencedIds;
        for (const TaskTreeRecord& record : treeRecords)
        {
            referencedIds.insert(LowerWideCopy(record.taskIdText));
            ClassifyTaskTreeRecord(context, record, entries);
        }
        AppendGhostTaskStatusEntries(context, entries);
        AppendOrphanDefinitionEntries(tasksRoot, referencedIds, entries);
    }
}

namespace ks::r3::startup::detail
{
    void AppendGhostScheduledTaskEntries(std::vector<StartupEntry>& entries)
    {
        // 对外入口只转交给文件内实现，扫描细节留在匿名命名空间里。
        ScanGhostScheduledTasks(entries);
    }
}
