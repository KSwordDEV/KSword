// ============================================================
// KswordARKLightTests/R3StartupHiddenTaskTests.cpp
// 作用：
// - 离线核对共享启动项后端（shared/usermode/backend/startup）里“幽灵计划任务”分类的判定口径：
//     1) 判定表 DecideGhostTask / DecideInvisibleTask：只有“SD 被删且接口确认不列出”才是隐藏；
//        SD 完好但当前账户读不到的任务是“无法检查”，有权读取却不被列出才是“疑似隐藏”；
//     2) 接口视图 ResolveApiTaskStatus：按文件夹逐级判断“被漏掉 / 无法比对 / 接口不可用”；
//     3) SD 边界检查与 CheckReadAccess：用当前进程令牌对构造的 SD 做真实 AccessCheck；
//     4) StartupHiddenVerdict：风险等级、CLI 令牌与 Light 显示文字随分组走。
// - 不读注册表、不连任务计划程序服务，结果与本机任务状态无关。
// 调用方式：KswordARKLightTests.cpp 的 wmain 调用 RunR3StartupHiddenTaskTests()，返回失败计数。
// ============================================================

#include "../shared/usermode/backend/startup/StartupHiddenTaskProbe.h"
#include "../shared/usermode/backend/startup/StartupHiddenVerdict.h"

#include <sddl.h> // ConvertStringSecurityDescriptorToSecurityDescriptorW：从 SDDL 构造测试用 SD。

#include "TestSupport.h"

#include <array>   // std::array：判定表穷举的取值列表。
#include <cstdint> // std::uint8_t：SD 原始字节。
#include <string>  // std::string/std::wstring：子类型与路径。
#include <vector>  // std::vector：SD 字节缓冲。

namespace
{
    using namespace ks::r3::startup;
    using namespace ks::r3::startup::detail::task_probe;

    // SecurityBytesFromSddl：
    // - 作用：把 SDDL 文本转换成自相对 SD 原始字节，模拟从 TaskCache\Tree 读到的 SD 值；
    // - 传入：sddlText 为 SDDL 字符串；
    // - 传出：自相对 SD 字节；转换失败返回空向量（调用方据此断言失败）。
    std::vector<std::uint8_t> SecurityBytesFromSddl(const wchar_t* sddlText)
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        ULONG descriptorBytes = 0;
        if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddlText,
                SDDL_REVISION_1,
                &descriptor,
                &descriptorBytes) == FALSE || descriptor == nullptr)
        {
            return {};
        }
        // bytes：复制出 SD 内容后立即释放系统分配的缓冲。
        const auto* begin = static_cast<const std::uint8_t*>(descriptor);
        std::vector<std::uint8_t> bytes(begin, begin + descriptorBytes);
        ::LocalFree(descriptor);
        return bytes;
    }

    // CurrentTokenIsLocalSystem：
    // - 作用：判断测试进程是否以 SYSTEM 身份运行；只授权 SYSTEM 的 SD 在 SYSTEM 下会放行；
    // - 传出：true 表示进程令牌用户是 LocalSystem。
    bool CurrentTokenIsLocalSystem()
    {
        HANDLE processToken = nullptr;
        if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &processToken) == FALSE)
        {
            return false;
        }
        // userBuffer：TOKEN_USER 及其后的 SID，SECURITY_MAX_SID_SIZE 足够容纳。
        std::array<std::uint8_t, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> userBuffer{};
        DWORD returnedBytes = 0;
        const bool queried = ::GetTokenInformation(
            processToken,
            TokenUser,
            userBuffer.data(),
            static_cast<DWORD>(userBuffer.size()),
            &returnedBytes) != FALSE;
        ::CloseHandle(processToken);
        if (!queried)
        {
            return false;
        }
        const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(userBuffer.data());
        return ::IsWellKnownSid(tokenUser->User.Sid, WinLocalSystemSid) != FALSE;
    }

    // ExpectedHidden：判定表的唯一高危条件，用来穷举核对 DecideGhostTask。
    bool ExpectedHidden(
        const bool leafVanished,
        const TaskDefinitionState definitionState,
        const TreeSecurityState securityState,
        const ApiTaskStatus apiStatus)
    {
        const bool definitionUsable = definitionState == TaskDefinitionState::Present
            || definitionState == TaskDefinitionState::Unreadable;
        return !leafVanished
            && definitionUsable
            && IsSecurityRemoved(securityState)
            && apiStatus == ApiTaskStatus::Invisible;
    }

    // CheckVerdictTable：核对隐藏项子类型到判定分组、风险等级、CLI 令牌与显示文字的映射。
    void CheckVerdictTable(KswordTests::Suite& suite)
    {
        // 计划任务的五种细分结论。
        suite.expect(ClassifyHiddenSourceType("Hidden-GhostScheduledTask") == StartupHiddenVerdict::Hidden,
            L"SD-removed and confirmed invisible task is hidden");
        suite.expect(ClassifyHiddenSourceType("Hidden-RestrictedScheduledTask") == StartupHiddenVerdict::Restricted,
            L"task the account cannot read is restricted");
        suite.expect(ClassifyHiddenSourceType("Hidden-GhostScheduledTaskSuspect") == StartupHiddenVerdict::HiddenSuspect,
            L"readable but unlisted task is a suspect");
        suite.expect(ClassifyHiddenSourceType("Hidden-ScheduledTaskSdAnomaly") == StartupHiddenVerdict::Anomaly,
            L"SD missing but still listed is a registry anomaly");
        suite.expect(ClassifyHiddenSourceType("Hidden-DanglingTaskTreeLeaf") == StartupHiddenVerdict::Residue
                && ClassifyHiddenSourceType("Hidden-OrphanTaskCacheEntry") == StartupHiddenVerdict::Residue,
            L"dangling leaf and orphan definition are residue");
        suite.expect(ClassifyHiddenSourceType("Hidden-ScannerTruncated") == StartupHiddenVerdict::ScanStatus
                && ClassifyHiddenSourceType("Hidden-ScannerUnavailable") == StartupHiddenVerdict::ScanStatus
                && ClassifyHiddenSourceType("Hidden-AclBlockedKey") == StartupHiddenVerdict::ScanStatus,
            L"scanner coverage rows are scan status");

        // 其它隐藏项子类型保持与主程序同一分组。
        suite.expect(ClassifyHiddenSourceType("Hidden-MaskedRegistryValue") == StartupHiddenVerdict::Hidden
                && ClassifyHiddenSourceType("Hidden-MaskedRegistryKey") == StartupHiddenVerdict::Hidden,
            L"NUL-masked registry names stay confirmed hidden");
        suite.expect(ClassifyHiddenSourceType("Hidden-ComHijack") == StartupHiddenVerdict::HiddenSuspect
                && ClassifyHiddenSourceType("Hidden-UnregisteredService") == StartupHiddenVerdict::HiddenSuspect
                && ClassifyHiddenSourceType("Hidden-DenyAceOnKey") == StartupHiddenVerdict::HiddenSuspect
                && ClassifyHiddenSourceType("Hidden-StartupFolderRedirect") == StartupHiddenVerdict::HiddenSuspect
                && ClassifyHiddenSourceType("Hidden-RedirectedStartupFile") == StartupHiddenVerdict::HiddenSuspect,
            L"other cross-view findings are suspects");
        suite.expect(ClassifyHiddenSourceType("Hidden-SomeFutureSubtype") == StartupHiddenVerdict::HiddenSuspect,
            L"unknown hidden subtype is never critical");

        // 风险等级：只有确认隐藏是 Critical。
        suite.expect(HiddenVerdictRiskLevel(StartupHiddenVerdict::Hidden) == StartupRiskLevel::Critical,
            L"hidden verdict is critical");
        suite.expect(HiddenVerdictRiskLevel(StartupHiddenVerdict::HiddenSuspect) == StartupRiskLevel::Elevated,
            L"suspect verdict is elevated");
        suite.expect(HiddenVerdictRiskLevel(StartupHiddenVerdict::Restricted) == StartupRiskLevel::Normal
                && HiddenVerdictRiskLevel(StartupHiddenVerdict::ScanStatus) == StartupRiskLevel::Normal
                && HiddenVerdictRiskLevel(StartupHiddenVerdict::Anomaly) == StartupRiskLevel::Normal
                && HiddenVerdictRiskLevel(StartupHiddenVerdict::Residue) == StartupRiskLevel::Normal,
            L"restricted, scan status, anomaly and residue are normal risk");

        // CLI 令牌与显示文字。
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::Restricted) == "cannot-check"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::Restricted) == "无法检查",
            L"restricted task reads as cannot-check");
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::ScanStatus) == "scan-incomplete"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::ScanStatus) == "无法检查",
            L"scan status reads as cannot-check text with its own token");
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::HiddenSuspect) == "suspected-hidden"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::HiddenSuspect) == "疑似隐藏",
            L"suspect token and text");
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::Anomaly) == "registry-anomaly"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::Anomaly) == "注册表异常",
            L"anomaly token and text");
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::Hidden) == "hidden"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::Hidden) == "隐藏",
            L"hidden token and text");
        suite.expect(HiddenVerdictToken(StartupHiddenVerdict::Residue) == "residue"
                && HiddenVerdictDisplayText(StartupHiddenVerdict::Residue) == "残留",
            L"residue token and text");

        // 非 Hidden 分类没有隐藏判定，即使子类型文字碰巧相同。
        StartupEntry taskEntry;
        taskEntry.category = StartupCategory::Tasks;
        taskEntry.sourceTypeText = "Hidden-GhostScheduledTask";
        suite.expect(ClassifyHiddenEntry(taskEntry) == StartupHiddenVerdict::NotHidden
                && HiddenVerdictToken(StartupHiddenVerdict::NotHidden).empty()
                && HiddenVerdictDisplayText(StartupHiddenVerdict::NotHidden).empty(),
            L"non-hidden category has no hidden verdict");
        StartupEntry hiddenEntry;
        hiddenEntry.category = StartupCategory::Hidden;
        hiddenEntry.sourceTypeText = "Hidden-RestrictedScheduledTask";
        suite.expect(ClassifyHiddenEntry(hiddenEntry) == StartupHiddenVerdict::Restricted,
            L"hidden category entry is classified by its subtype");
    }

    // CheckDecisionTable：核对“定义 → SD → 接口”的判定表，含穷举的唯一高危条件。
    void CheckDecisionTable(KswordTests::Suite& suite)
    {
        // 典型组合逐条核对。
        const auto decide = [](TaskDefinitionState definition, TreeSecurityState security, ApiTaskStatus api) {
            return DecideGhostTask(false, definition, security, api);
        };
        suite.expect(DecideGhostTask(true, TaskDefinitionState::KeyMissing, TreeSecurityState::Missing, ApiTaskStatus::Invisible).action
                == GhostTaskAction::None,
            L"leaf deleted during the scan is skipped");
        suite.expect(decide(TaskDefinitionState::KeyMissing, TreeSecurityState::Present, ApiTaskStatus::Visible).action
                    == GhostTaskAction::DanglingLeaf
                && decide(TaskDefinitionState::NoActions, TreeSecurityState::Missing, ApiTaskStatus::Invisible).action
                    == GhostTaskAction::DanglingLeaf,
            L"missing definition is residue before any SD or API check");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::KeyUnreadable, ApiTaskStatus::Invisible).action
                == GhostTaskAction::UnreadableSecurity,
            L"unreadable SD on an unlisted task only feeds the scan status row");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::ValueUnreadable, ApiTaskStatus::Visible).action
                == GhostTaskAction::None,
            L"unreadable SD on a listed task is not reported");
        const GhostTaskDecision unreadableUnverifiable =
            decide(TaskDefinitionState::Present, TreeSecurityState::ValueUnreadable, ApiTaskStatus::Unverifiable);
        suite.expect(unreadableUnverifiable.action == GhostTaskAction::UnreadableSecurity
                && !unreadableUnverifiable.countUnverifiable,
            L"unreadable SD is counted once, not also as not compared");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::Present, ApiTaskStatus::Visible).action
                == GhostTaskAction::None,
            L"listed task with intact SD is normal");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::Missing, ApiTaskStatus::Visible).action
                == GhostTaskAction::SecurityAnomaly,
            L"listed task with removed SD is a registry anomaly");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::Missing, ApiTaskStatus::Invisible).action
                    == GhostTaskAction::SecurityRemovedHidden
                && decide(TaskDefinitionState::Unreadable, TreeSecurityState::Empty, ApiTaskStatus::Invisible).action
                    == GhostTaskAction::SecurityRemovedHidden
                && decide(TaskDefinitionState::Present, TreeSecurityState::Invalid, ApiTaskStatus::Invisible).action
                    == GhostTaskAction::SecurityRemovedHidden,
            L"removed, empty or corrupt SD with confirmed invisibility is hidden");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::Present, ApiTaskStatus::Invisible).action
                == GhostTaskAction::CheckAccess,
            L"intact SD but unlisted goes to the access check, not hidden");
        const GhostTaskDecision removedUnverifiable =
            decide(TaskDefinitionState::Present, TreeSecurityState::Missing, ApiTaskStatus::Unverifiable);
        suite.expect(removedUnverifiable.action == GhostTaskAction::SecurityRemovedUnverified
                && removedUnverifiable.countUnverifiable,
            L"removed SD in an incompletely listed folder is a counted suspect");
        const GhostTaskDecision intactUnverifiable =
            decide(TaskDefinitionState::Present, TreeSecurityState::Present, ApiTaskStatus::Unverifiable);
        suite.expect(intactUnverifiable.action == GhostTaskAction::NotCompared && intactUnverifiable.countUnverifiable,
            L"intact SD in an incompletely listed folder is only counted");
        const GhostTaskDecision removedUnavailable =
            decide(TaskDefinitionState::Present, TreeSecurityState::Missing, ApiTaskStatus::Unavailable);
        suite.expect(removedUnavailable.action == GhostTaskAction::SecurityRemovedUnverified
                && !removedUnavailable.countUnverifiable,
            L"removed SD without the API is a suspect, not counted as walk failure");
        suite.expect(decide(TaskDefinitionState::Present, TreeSecurityState::Present, ApiTaskStatus::Unavailable).action
                == GhostTaskAction::NotCompared,
            L"intact SD without the API is left to the scanner status row");

        // 穷举：每一种组合里，SecurityRemovedHidden 当且仅当“SD 被删 且 接口确认不列出”。
        const std::array<TaskDefinitionState, 4> definitions{
            TaskDefinitionState::Present, TaskDefinitionState::KeyMissing,
            TaskDefinitionState::NoActions, TaskDefinitionState::Unreadable };
        const std::array<TreeSecurityState, 6> securities{
            TreeSecurityState::Present, TreeSecurityState::Missing, TreeSecurityState::Empty,
            TreeSecurityState::Invalid, TreeSecurityState::KeyUnreadable, TreeSecurityState::ValueUnreadable };
        const std::array<ApiTaskStatus, 4> apiStates{
            ApiTaskStatus::Visible, ApiTaskStatus::Invisible, ApiTaskStatus::Unverifiable, ApiTaskStatus::Unavailable };
        int hiddenMismatches = 0;  // hiddenMismatches：高危结论与唯一条件不一致的组合数。
        int accessMismatches = 0;  // accessMismatches：本应进访问检查却没进（或反之）的组合数。
        int combinations = 0;      // combinations：穷举的组合总数。
        for (const bool vanished : { false, true })
        {
            for (const TaskDefinitionState definition : definitions)
            {
                for (const TreeSecurityState security : securities)
                {
                    for (const ApiTaskStatus api : apiStates)
                    {
                        ++combinations;
                        const GhostTaskDecision decision = DecideGhostTask(vanished, definition, security, api);
                        const bool hidden = decision.action == GhostTaskAction::SecurityRemovedHidden;
                        if (hidden != ExpectedHidden(vanished, definition, security, api))
                        {
                            ++hiddenMismatches;
                        }
                        const bool expectAccess = !vanished
                            && (definition == TaskDefinitionState::Present || definition == TaskDefinitionState::Unreadable)
                            && security == TreeSecurityState::Present
                            && api == ApiTaskStatus::Invisible;
                        if ((decision.action == GhostTaskAction::CheckAccess) != expectAccess)
                        {
                            ++accessMismatches;
                        }
                    }
                }
            }
        }
        suite.expect(combinations == 192, L"decision table enumerated every combination");
        suite.expect(hiddenMismatches == 0, L"only removed SD with confirmed invisibility is hidden (exhaustive)");
        suite.expect(accessMismatches == 0, L"only intact SD with confirmed invisibility needs the access check (exhaustive)");

        // 访问检查之后：读不到的是无法检查，只有有权读取才是疑似隐藏。
        suite.expect(DecideInvisibleTask(false, TaskAccessResult::Denied) == InvisibleTaskOutcome::RestrictedTask,
            L"administrator denied by the task SD cannot check it");
        suite.expect(DecideInvisibleTask(false, TaskAccessResult::Unknown) == InvisibleTaskOutcome::AccessUnknown,
            L"failed access check is not a hidden verdict");
        suite.expect(DecideInvisibleTask(false, TaskAccessResult::Granted) == InvisibleTaskOutcome::Suspect,
            L"readable but unlisted task is a suspect");
        suite.expect(DecideInvisibleTask(true, TaskAccessResult::Granted) == InvisibleTaskOutcome::RestrictedFolder
                && DecideInvisibleTask(true, TaskAccessResult::Unknown) == InvisibleTaskOutcome::RestrictedFolder,
            L"denied parent folder wins over the task access result");
    }

    // CheckApiView：核对接口视图按文件夹逐级判断的规则。
    void CheckApiView(KswordTests::Suite& suite)
    {
        // 上级路径计算。
        suite.expect(ParentFolderPath(L"\\A\\B") == L"\\A" && ParentFolderPath(L"\\A") == L"\\"
                && ParentFolderPath(L"\\").empty() && ParentFolderPath(L"").empty(),
            L"parent folder path walks up to the root");

        ApiTaskView view;
        suite.expect(ResolveApiTaskStatus(view, L"\\Any\\Task") == ApiTaskStatus::Unavailable,
            L"disconnected API is unavailable");

        // 构造的接口视图：根与 \Visible 已列出，\Broken 的直属任务没列全，\Partial 的子文件夹没列全。
        view.connected = true;
        view.visitedFolders = { L"\\", L"\\visible", L"\\broken", L"\\partial" };
        view.taskPaths = { L"\\visible\\listed" };
        view.taskListFailedFolders = { L"\\broken" };
        view.folderListFailedFolders = { L"\\partial" };
        suite.expect(ResolveApiTaskStatus(view, L"\\Visible\\Listed") == ApiTaskStatus::Visible,
            L"task paths compare case-insensitively");
        suite.expect(ResolveApiTaskStatus(view, L"\\Visible\\Other") == ApiTaskStatus::Invisible,
            L"unlisted task in a fully listed folder is invisible");
        suite.expect(ResolveApiTaskStatus(view, L"\\Broken\\Task") == ApiTaskStatus::Unverifiable,
            L"task in a folder whose tasks failed to list is unverifiable");
        suite.expect(ResolveApiTaskStatus(view, L"\\Secret\\Task") == ApiTaskStatus::Invisible,
            L"task under a folder the API filtered out is invisible, pending the access check");
        suite.expect(ResolveApiTaskStatus(view, L"\\Partial\\Child\\Task") == ApiTaskStatus::Unverifiable,
            L"task under a folder whose subfolders failed to list is unverifiable");

        ApiTaskView rootless;
        rootless.connected = true;
        suite.expect(ResolveApiTaskStatus(rootless, L"\\A\\Task") == ApiTaskStatus::Unverifiable,
            L"no visited ancestor means unverifiable");
    }

    // CheckSecurity：核对 SD 边界检查与当前令牌的访问检查。
    void CheckSecurity(KswordTests::Suite& suite)
    {
        // SD 状态分组。
        suite.expect(IsSecurityRemoved(TreeSecurityState::Missing) && IsSecurityRemoved(TreeSecurityState::Empty)
                && IsSecurityRemoved(TreeSecurityState::Invalid) && !IsSecurityRemoved(TreeSecurityState::Present)
                && !IsSecurityRemoved(TreeSecurityState::KeyUnreadable),
            L"removed SD states exclude unreadable keys");
        suite.expect(IsSecurityUnreadable(TreeSecurityState::KeyUnreadable)
                && IsSecurityUnreadable(TreeSecurityState::ValueUnreadable)
                && !IsSecurityUnreadable(TreeSecurityState::Missing),
            L"unreadable SD states are not removal");

        // 结构校验：完整 SD 通过，截断、过短与版本错误都判为损坏。
        const std::vector<std::uint8_t> everyoneRead = SecurityBytesFromSddl(L"O:BAG:BAD:(A;;FR;;;WD)");
        suite.expect(!everyoneRead.empty() && IsSelfRelativeDescriptorValid(everyoneRead),
            L"well-formed self-relative SD is valid");
        std::vector<std::uint8_t> truncated = everyoneRead;
        if (truncated.size() > 4)
        {
            truncated.resize(truncated.size() - 4);
        }
        suite.expect(!IsSelfRelativeDescriptorValid(truncated), L"truncated SD is invalid");
        suite.expect(!IsSelfRelativeDescriptorValid(std::vector<std::uint8_t>(8, 0)), L"too short SD is invalid");
        std::vector<std::uint8_t> badRevision = everyoneRead;
        if (!badRevision.empty())
        {
            badRevision[0] = 0x7F;
        }
        suite.expect(!IsSelfRelativeDescriptorValid(badRevision), L"SD with a wrong revision is invalid");

        // 真实 AccessCheck：用本进程令牌模拟“当前账户能否读这个任务”。
        const ScanAccessToken token;
        suite.expect(token.handle() != nullptr, L"scan access token is created");
        suite.expect(CheckReadAccess(nullptr, everyoneRead) == TaskAccessResult::Unknown
                && CheckReadAccess(token.handle(), {}) == TaskAccessResult::Unknown,
            L"missing token or SD yields unknown");
        suite.expect(CheckReadAccess(token.handle(), everyoneRead) == TaskAccessResult::Granted,
            L"SD granting Everyone read is readable");
        suite.expect(CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"O:BAG:BAD:(A;;GA;;;WD)"))
                == TaskAccessResult::Granted,
            L"generic all is mapped to file read");
        suite.expect(CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"D:(A;;GA;;;WD)"))
                == TaskAccessResult::Granted,
            L"SD without owner or group is still checked");
        suite.expect(CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"O:BAG:BAD:NO_ACCESS_CONTROL"))
                == TaskAccessResult::Granted,
            L"NULL DACL grants read");
        suite.expect(CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"O:BAG:BAD:"))
                == TaskAccessResult::Denied,
            L"empty DACL denies read");
        suite.expect(CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"O:BAG:BAD:(D;;FR;;;WD)(A;;GA;;;WD)"))
                == TaskAccessResult::Denied,
            L"deny ACE before allow denies read");
        suite.expect(CheckReadAccess(token.handle(),
                    SecurityBytesFromSddl(L"O:BAG:BAD:(A;;GA;;;S-1-5-21-1111111111-2222222222-3333333333-1234)"))
                == TaskAccessResult::Denied,
            L"owner-implied rights do not grant file read");
        // 只授权 SYSTEM 的任务：普通管理员读不了（无法检查），只有 SYSTEM 身份才放行。
        const TaskAccessResult systemOnly =
            CheckReadAccess(token.handle(), SecurityBytesFromSddl(L"O:SYG:SYD:(A;;FA;;;SY)"));
        const TaskAccessResult expectedSystemOnly =
            CurrentTokenIsLocalSystem() ? TaskAccessResult::Granted : TaskAccessResult::Denied;
        suite.expect(systemOnly == expectedSystemOnly, L"SYSTEM-only task SD is denied to a non-SYSTEM scanner");
    }
}

int RunR3StartupHiddenTaskTests()
{
    KswordTests::Suite suite(L"R3 startup hidden tasks");
    CheckVerdictTable(suite);
    CheckDecisionTable(suite);
    CheckApiView(suite);
    CheckSecurity(suite);
    suite.report();
    return suite.failures();
}
