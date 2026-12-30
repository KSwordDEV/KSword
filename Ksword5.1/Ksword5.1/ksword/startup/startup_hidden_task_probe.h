#pragma once

// ============================================================
// ksword/startup/startup_hidden_task_probe.h
// 命名空间：ks::startup::detail::task_probe
// 作用：
// - 幽灵计划任务检测用到的两组探测能力：
//     1) 任务计划程序 COM 接口视图（startup_hidden_task_api.cpp）：列出接口返回的任务，
//        并逐文件夹记录枚举失败的位置，失败子树里的任务只算“无法比对”；
//     2) TaskCache\Tree 键上的 SD 读取与访问检查（startup_hidden_task_security.cpp）：
//        区分“键打不开 / 没有 SD / SD 为空 / SD 损坏”，并用当前进程令牌对 SD 做读取访问检查。
// - 分类与发现构造在 startup_hidden_tasks.cpp。
// 说明：仅限后端内部使用，界面层不得包含本头文件；所有函数只在后台枚举线程调用。
// ============================================================

#include "startup_internal.h" // Windows.h（HRESULT/HANDLE/LONG）与共用文本工具。

#include <cstddef>       // std::size_t：失败计数。
#include <cstdint>       // std::uint8_t：SD 原始字节。
#include <string>        // std::string/std::wstring：路径与说明文字。
#include <unordered_set> // std::unordered_set：接口侧路径集合。
#include <vector>        // std::vector：失败说明与 SD 字节。

namespace ks::startup::detail::task_probe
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
}
