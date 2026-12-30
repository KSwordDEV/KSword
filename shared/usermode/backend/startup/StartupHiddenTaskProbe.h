#pragma once

// ============================================================
// shared/usermode/backend/startup/StartupHiddenTaskProbe.h
// 命名空间：ks::r3::startup::detail::task_probe
// 作用：
// - 幽灵计划任务检测用到的探测能力与判定表：
//     1) 任务计划程序 COM 接口视图（StartupHiddenTaskApi.cpp）：列出接口返回的任务，
//        并逐文件夹记录枚举失败的位置，失败子树里的任务只算“无法比对”；
//     2) TaskCache\Tree 键上的 SD 读取与访问检查（StartupHiddenTaskSecurity.cpp）：
//        区分“键打不开 / 没有 SD / SD 为空 / SD 损坏”，并用当前进程令牌对 SD 做读取访问检查；
//     3) 纯计算的判定表（StartupHiddenTasks.cpp）：DecideGhostTask / DecideInvisibleTask，
//        把“定义 → SD → 接口 → 访问检查”的组合映射到唯一一种结论，供单测直接核对。
// - 发现构造与证据文字在 StartupHiddenTasks.cpp。
// 来源：主程序 ksword/startup/startup_hidden_task_probe.h 的语义移植；判定表是为单测单独抽出的纯函数，
//       分类口径与主程序 startup_hidden_tasks.cpp 的 ClassifyTaskTreeRecord / AppendInvisibleTaskFinding 一致。
// 说明：仅限后端内部与单测使用，Light、CLI 界面层不得包含本头文件；探测函数只在后台枚举线程调用。
// ============================================================

#include "StartupInternal.h" // Windows.h（HRESULT/HANDLE/LONG）与共用文本工具。

#include <cstddef>       // std::size_t：失败计数。
#include <cstdint>       // std::uint8_t：SD 原始字节。
#include <string>        // std::string/std::wstring：路径与说明文字。
#include <unordered_set> // std::unordered_set：接口侧路径集合。
#include <vector>        // std::vector：失败说明与 SD 字节。

namespace ks::r3::startup::detail::task_probe
{
    // ===================== 任务计划程序接口视图 =====================

    // ApiTaskView：任务计划程序 COM 接口这一侧的视图，以及枚举过程中出错的位置。
    struct ApiTaskView
    {
        bool connected = false;                                    // connected：根文件夹已打开，接口侧结果可用于比对。
        HRESULT unavailableResult = S_OK;                          // unavailableResult：无法连接时的 HRESULT。
        std::unordered_set<std::wstring> taskPaths;                // taskPaths：接口返回的任务路径（小写）。
        std::unordered_set<std::wstring> visitedFolders;           // visitedFolders：成功打开过的文件夹（小写，根为 "\"）。
        std::unordered_set<std::wstring> taskListFailedFolders;    // taskListFailedFolders：直属任务没有列全的文件夹（小写）。
        std::unordered_set<std::wstring> folderListFailedFolders;  // folderListFailedFolders：子文件夹没有列全的文件夹（小写）。
        std::vector<std::string> failureNotes;                     // failureNotes：出错位置与错误码说明（条数有上限）。
        std::size_t failureCount = 0;                              // failureCount：出错总次数，含未写进说明的部分。
    };

    // ApiTaskStatus：一个缓存任务在接口侧的状态。
    enum class ApiTaskStatus
    {
        Visible,      // Visible：接口返回了该任务。
        Invisible,    // Invisible：所在位置已完整列出，但接口没有返回它。
        Unverifiable, // Unverifiable：所在文件夹或其上级没有列全，无法判断。
        Unavailable   // Unavailable：接口整体不可用，没有比对。
    };

    // ParentFolderPath：
    // - 作用：返回任务或文件夹路径的上级文件夹路径；
    // - 调用方式：ParentFolderPath(L"\\A\\B") 返回 L"\\A"，ParentFolderPath(L"\\A") 返回 L"\\"；
    // - 传入：pathText 为以反斜杠开头的路径；
    // - 传出：上级文件夹路径；根文件夹或空串的上级返回空串。
    std::wstring ParentFolderPath(const std::wstring& pathText);

    // FormatHresultText：
    // - 作用：把 HRESULT 格式化成 0x8007XXXX 形式，写进扫描状态说明；
    // - 传入：resultCode 为 COM 调用返回值；
    // - 传出：定宽八位的大写十六进制文本。
    std::string FormatHresultText(HRESULT resultCode);

    // QueryApiTaskView：
    // - 作用：连接任务计划程序服务并遍历全部文件夹，返回接口侧视图；
    // - 调用方式：后台枚举线程调用；线程已初始化 COM 时沿用，自己初始化的才会释放；
    // - 传入：folderDepthLimit 为文件夹最大层数，超出时其下内容记为无法比对；
    // - 传出：ApiTaskView；connected 为 false 时 unavailableResult 给出失败原因。
    ApiTaskView QueryApiTaskView(int folderDepthLimit);

    // ResolveApiTaskStatus：
    // - 作用：按接口视图判断一个缓存任务是被列出、被漏掉还是无法判断；
    // - 调用方式：纯计算，可在任何线程调用（单测直接构造 ApiTaskView 调用）；
    // - 传入：view 为接口视图；taskPathText 为缓存里的任务路径（大小写不敏感）；
    // - 传出：ApiTaskStatus。
    ApiTaskStatus ResolveApiTaskStatus(const ApiTaskView& view, const std::wstring& taskPathText);

    // ===================== Tree 键上的安全描述符 =====================

    // TreeSecurityState：读取 Tree 键上 SD 值的结论。
    enum class TreeSecurityState
    {
        Present,        // Present：SD 存在且结构完整。
        Missing,        // Missing：键可读，但没有 SD 值。
        Empty,          // Empty：SD 值长度为 0。
        Invalid,        // Invalid：SD 值存在但不是完整的自相对安全描述符。
        KeyUnreadable,  // KeyUnreadable：键无法打开（拒绝访问或已被删除）。
        ValueUnreadable // ValueUnreadable：键可打开，但读取 SD 值失败。
    };

    // TreeSecurityRecord：一次 SD 读取的结果。
    struct TreeSecurityRecord
    {
        TreeSecurityState state = TreeSecurityState::KeyUnreadable; // state：读取结论。
        std::vector<std::uint8_t> bytes;                            // bytes：自相对 SD 原始字节，仅 Present 有效。
        LONG errorCode = ERROR_SUCCESS;                             // errorCode：打开键或读取值失败时的 Win32 错误码。
    };

    // IsSecurityRemoved：SD 被删除、清空或损坏（公开的隐藏计划任务手法）时返回 true。
    bool IsSecurityRemoved(TreeSecurityState state);

    // IsSecurityUnreadable：SD 读不出来、无法下任何结论时返回 true。
    bool IsSecurityUnreadable(TreeSecurityState state);

    // IsSelfRelativeDescriptorValid：
    // - 作用：先按缓冲区长度检查自相对 SD 各部分偏移，再交给 IsValidSecurityDescriptor 做结构校验；
    // - 调用方式：ReadTreeSecurity 内部调用；单测也直接用构造的字节验证边界检查；
    // - 传入：bytes 为从注册表读出的 SD 原始字节；
    // - 传出：true 表示可以安全交给 AccessCheck 等 API。
    bool IsSelfRelativeDescriptorValid(const std::vector<std::uint8_t>& bytes);

    // ReadTreeSecurity：
    // - 作用：读取 Tree 键上的 SD 值，并区分“键打不开”“没有 SD”“SD 为空”“SD 损坏”；
    // - 调用方式：任务叶子与文件夹键都可以使用；
    // - 传入：treeSubKeyText 为 HKLM 下的 Tree 键路径；
    // - 传出：TreeSecurityRecord。
    TreeSecurityRecord ReadTreeSecurity(const std::wstring& treeSubKeyText);

    // ===================== 访问检查 =====================

    // TaskAccessResult：当前账户能否读取某个任务或文件夹。
    enum class TaskAccessResult
    {
        Granted, // Granted：SD 允许读取。
        Denied,  // Denied：SD 不允许读取。
        Unknown  // Unknown：无法完成访问检查。
    };

    // ScanAccessToken：
    // - 作用：本次扫描用来做访问检查的模拟令牌（复制自进程令牌），析构时关闭；
    // - 调用方式：构造后用 handle() 取句柄，句柄为空表示无法做访问检查；不可复制。
    class ScanAccessToken
    {
    public:
        // 构造函数作用：打开进程令牌并复制成识别级模拟令牌，失败时句柄保持为空。
        ScanAccessToken();
        // 析构函数作用：关闭模拟令牌句柄。
        ~ScanAccessToken();

        ScanAccessToken(const ScanAccessToken&) = delete;
        ScanAccessToken& operator=(const ScanAccessToken&) = delete;

        // handle 作用：返回模拟令牌句柄；为空表示无法做访问检查。
        HANDLE handle() const;

    private:
        HANDLE m_handle = nullptr; // m_handle：识别级模拟令牌，带 TOKEN_QUERY 权限。
    };

    // CheckReadAccess：
    // - 作用：用扫描令牌对 SD 做 FILE_READ_DATA 访问检查（文件通用映射），判断当前账户能否读取；
    // - 调用方式：只对结构完整的 SD（TreeSecurityState::Present）调用；
    // - 传入：tokenHandle 为 ScanAccessToken::handle()；descriptorBytes 为自相对 SD 原始字节；
    // - 传出：TaskAccessResult；令牌为空或 API 失败时返回 Unknown。
    TaskAccessResult CheckReadAccess(HANDLE tokenHandle, const std::vector<std::uint8_t>& descriptorBytes);

    // ===================== 判定表（纯计算） =====================

    // TaskDefinitionState：TaskCache\Tasks\{GUID} 下任务定义的状态。
    enum class TaskDefinitionState
    {
        Present,    // Present：存在 Actions 或 Path。
        KeyMissing, // KeyMissing：Tasks\{GUID} 键不存在。
        NoActions,  // NoActions：键存在，但没有 Actions 也没有 Path。
        Unreadable  // Unreadable：键存在但无法打开。
    };

    // GhostTaskAction：一个 Tree 叶子按“定义 → SD → 接口”顺序判断后的去向，每个叶子只落入一类。
    enum class GhostTaskAction
    {
        None,                      // None：正常任务，或叶子在扫描期间被删除，不追加记录。
        DanglingLeaf,              // DanglingLeaf：定义缺失或不带动作，按残留报告（Hidden-DanglingTaskTreeLeaf）。
        UnreadableSecurity,        // UnreadableSecurity：SD 读不出且接口没列出，只计入“缓存项无法读取”扫描状态行。
        SecurityAnomaly,           // SecurityAnomaly：SD 被删但接口仍列出，注册表异常（Hidden-ScheduledTaskSdAnomaly）。
        SecurityRemovedHidden,     // SecurityRemovedHidden：SD 被删且接口确认不列出，确认隐藏（Hidden-GhostScheduledTask），唯一的高危结论。
        SecurityRemovedUnverified, // SecurityRemovedUnverified：SD 被删但接口没比对完，疑似隐藏（Hidden-GhostScheduledTaskSuspect）。
        CheckAccess,               // CheckAccess：SD 完好但接口不列出，交给访问检查（DecideInvisibleTask）决定。
        NotCompared                // NotCompared：SD 完好但接口没比对完，只由扫描状态行说明，不单独成行。
    };

    // GhostTaskDecision：DecideGhostTask 的结论。
    struct GhostTaskDecision
    {
        GhostTaskAction action = GhostTaskAction::None; // action：该叶子的去向。
        bool countUnverifiable = false;                 // countUnverifiable：是否计入“接口没有完整列出”扫描状态行的无法比对任务数。
    };

    // DecideGhostTask：
    // - 作用：把一个 Tree 叶子的定义状态、SD 状态与接口状态组合成唯一结论；
    // - 调用方式：StartupHiddenTasks.cpp 对每个叶子调用一次；纯计算，单测直接调用；
    // - 传入：leafVanished 为叶子在扫描期间已被删除（打开 Tree 键返回 ERROR_FILE_NOT_FOUND）；
    //        definitionState 为任务定义状态；securityState 为 SD 状态；apiStatus 为接口侧状态；
    // - 传出：GhostTaskDecision；只有“SD 被删除/清空/损坏 且 接口确认不列出”得到 SecurityRemovedHidden。
    GhostTaskDecision DecideGhostTask(
        bool leafVanished,
        TaskDefinitionState definitionState,
        TreeSecurityState securityState,
        ApiTaskStatus apiStatus);

    // InvisibleTaskOutcome：SD 完好但接口不列出的任务，在访问检查之后的结论。
    enum class InvisibleTaskOutcome
    {
        RestrictedFolder, // RestrictedFolder：所在文件夹的 SD 不允许当前账户读取，无法检查（Hidden-RestrictedScheduledTask）。
        Suspect,          // Suspect：当前账户有权读取却不被列出，疑似隐藏（Hidden-GhostScheduledTaskSuspect）。
        RestrictedTask,   // RestrictedTask：任务自身的 SD 不允许当前账户读取，无法检查（Hidden-RestrictedScheduledTask）。
        AccessUnknown     // AccessUnknown：无法完成访问检查，同样按无法检查报告（Hidden-RestrictedScheduledTask）。
    };

    // DecideInvisibleTask：
    // - 作用：任务计划程序接口会按调用者的 DACL 静默过滤任务，接口不列出不等于隐藏；
    //        这里按文件夹与任务的访问检查结果区分“无法检查”与“疑似隐藏”；
    // - 调用方式：DecideGhostTask 返回 CheckAccess 时调用；纯计算，单测直接调用；
    // - 传入：folderDenied 为某个未被接口返回的上级文件夹拒绝当前账户读取（为 true 时不看 taskAccess，
    //        调用方可以跳过任务级访问检查）；taskAccess 为任务自身 SD 的访问检查结果；
    // - 传出：InvisibleTaskOutcome；只有 taskAccess 为 Granted 且文件夹未拒绝时才是 Suspect。
    InvisibleTaskOutcome DecideInvisibleTask(bool folderDenied, TaskAccessResult taskAccess);
}
