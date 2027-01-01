#include "persist_remove.h"

// ============================================================
// ksword/persist/persist_remove.cpp
// 命名空间：ks::persist
// 作用：
// - 删除清单目标：文件与目录进回收站（IFileOperation，带彻底删除警告，失败从不改用永久删除），
//   注册表删键或删指定值，服务只删已停止的 KswordARK，证书按指纹删并删私钥，ETW 会话按名称停止；
// - 每个目标先按 entryId 重新检查一遍，目标的每个子项都必须落在重新生成的位置集合里，
//   真正交给系统删除的是重新生成的那份写法，而不是调用方传来的字符串；
// - 不跟随重解析点与注册表链接：文件删除期间固定各级上级目录（不共享删除），Shell 删除前再复核一次；
//   注册表逐级不跟随链接打开，整键删除先确认子树里没有链接，再自下而上经各自的句柄删除；
// - 路径上任一级的所有者不可信、或其他账户能删除改名该级时，该子项拒绝删除（主程序目录与 Light 目录除外）；
// - 空容器只在确认为空时删除；删除后只清理确认已空的上级。
// 约定：不写日志、不产生界面文字，只返回枚举与错误码；在 worker 线程或退出守卫里调用。
// ============================================================

#include "persist_catalog.h"
#include "persist_locate.h"
#include "persist_probe.h"
#include "persist_scan.h"

#include "../service/service.h"
#include "../../../../shared/usermode/KswordArkServiceMode.h"
#include "../../TaskbarCompanion/AutostartComSupport.h"

#include <wincrypt.h>
#include <ncrypt.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <evntrace.h>
#include <aclapi.h>
#include <sddl.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <functional>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// 证书私钥删除走 CNG（NCrypt*），主工程链接表里没有这个库。
#pragma comment(lib, "ncrypt.lib")
// 删除用户环境变量后广播 WM_SETTINGCHANGE 用到 SendMessageTimeoutW（User32）；主工程已链接，这里写明便于单独编译。
#pragma comment(lib, "User32.lib")

namespace ks::persist
{
    namespace
    {
        // kRecycleOperationFlags 用途：回收站删除的 Shell 标志。
        // FOF_NOCONFIRMATION 去掉 Shell 自己的二次确认（页面已确认过）；
        // FOF_WANTNUKEWARNING 让“只能彻底删除”时由 Shell 弹警告，用户拒绝则该项不删。
        constexpr DWORD kRecycleOperationFlags = static_cast<DWORD>(
            FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT | FOF_WANTNUKEWARNING
            | FOFX_RECYCLEONDELETE);

        // kTreeMinimumDepth 用途：整键删除的子键路径最少段数（例如 Software\Ksword\X），从不删厂商根键。
        constexpr std::size_t kTreeMinimumDepth = 3;

        // kEmptyKeyMinimumDepth 用途：空容器键删除的最少段数（例如 Software\Ksword，仅在确认为空时）。
        constexpr std::size_t kEmptyKeyMinimumDepth = 2;

        // kUserEnvironmentKey 用途：当前用户环境变量键。它不在 HKCU\Software 之下、子键路径也只有一段，
        // 只允许“删清单列出的值”这一种处理（值名只取自清单，例如构建脚本写的 KSWORD_QT_DIR），从不删键本身、从不改其它值。
        constexpr const wchar_t* kUserEnvironmentKey = L"HKCU\\Environment";

        // kUserEnvironmentMinimumDepth 用途：删 HKCU\Environment 下指定值时的最少段数（Environment 只有一段）。
        constexpr std::size_t kUserEnvironmentMinimumDepth = 1;

        // kEnvironmentBroadcastTimeoutMs 用途：删掉用户环境变量后通知各顶层窗口重新读取时，每个窗口的应答超时（毫秒）。
        constexpr UINT kEnvironmentBroadcastTimeoutMs = 1000;

        // kEtwNameChars 用途：停止 ETW 会话时为会话名与日志文件名各预留的宽字符数。
        constexpr std::size_t kEtwNameChars = 1024;

        // kMaxRegistryTreeDepth 用途：整键删除时最多下探的子键层数；更深时按无法处理拒绝（KSword 自己的键都很浅）。
        constexpr int kMaxRegistryTreeDepth = 64;

        // kTakeoverRights 用途：其他账户在路径任一级上持有即视为不可信的权限：删除（含改名）、改权限、改所有者、全部权限。
        constexpr ACCESS_MASK kTakeoverRights = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

        // kTrustedInstallerSid 用途：NT SERVICE\TrustedInstaller 的 SID 文本（系统文件的所有者，可信）。
        constexpr const wchar_t* kTrustedInstallerSid = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        // ItemResult：一个子项的删除结果。
        struct ItemResult
        {
            bool removed = false;                         // removed：该项已不存在（删除成功或本来就已不在）。
            bool recycled = false;                        // recycled：移到了回收站。
            bool permanent = false;                       // permanent：经用户同意 Shell 警告后被彻底删除。
            bool residue = false;                         // residue：主体已删但附属内容（证书私钥）删除失败。
            bool attempted = true;                        // attempted：是否真正尝试了删除；false 表示复核不通过而跳过。
            RemoveFailure failure = RemoveFailure::None;  // failure：未删除或有残留时的原因。
            std::uint32_t errorCode = 0;                  // errorCode：未删除或有残留时的错误码。
        };

        // RemoveSession：一次 Remove 调用内所有目标共用的环境。
        struct RemoveSession
        {
            const RemoveOptions* options = nullptr;  // options：调用方给出的删除环境（指向 Remove 的参数）。
            LocateContext locate;                    // locate：根目录集合，用于允许根、重解析点检查与空父级清理。
            ScanRequest verifyRequest;               // verifyRequest：删除前复核用的检查请求（不统计大小、没有退出队列标记）。
        };

        // IsError 作用：比较 DWORD 错误码与 winerror.h 常量，避免有符号与无符号直接比较。
        // 传入：code 为实际错误码；expected 为常量。传出：相等返回 true。
        constexpr bool IsError(DWORD code, long expected)
        {
            return code == static_cast<DWORD>(expected);
        }

        // ItemRemoved 作用：生成“已删除”结果。传出：removed 为 true 的结果。
        ItemResult ItemRemoved()
        {
            ItemResult result;
            result.removed = true;
            return result;
        }

        // ItemFailed 作用：生成“尝试删除但失败”结果。传入：failure 为原因；errorCode 为错误码。
        ItemResult ItemFailed(RemoveFailure failure, std::uint32_t errorCode)
        {
            ItemResult result;
            result.failure = failure;
            result.errorCode = errorCode;
            return result;
        }

        // ItemSkipped 作用：生成“复核不通过、未做修改”结果。传入：failure 为原因；errorCode 为错误码。
        ItemResult ItemSkipped(RemoveFailure failure, std::uint32_t errorCode)
        {
            ItemResult result = ItemFailed(failure, errorCode);
            result.attempted = false;
            return result;
        }

        // FailureForError 作用：把 Win32 错误码映射为失败原因。
        // 传入：code 为错误码；elevated 为当前是否已提权。传出：共享冲突为 InUse，未提权的拒绝访问为 NeedsAdmin，其余 Win32Error。
        RemoveFailure FailureForError(DWORD code, bool elevated)
        {
            if (IsError(code, ERROR_SHARING_VIOLATION) || IsError(code, ERROR_LOCK_VIOLATION))
            {
                return RemoveFailure::InUse;
            }
            if (IsError(code, ERROR_ACCESS_DENIED) && !elevated)
            {
                return RemoveFailure::NeedsAdmin;
            }
            return RemoveFailure::Win32Error;
        }

        // RegistryFailed 作用：把注册表 API 返回值转成失败结果。传入：status 为 LSTATUS；elevated 为是否已提权。
        ItemResult RegistryFailed(LSTATUS status, bool elevated)
        {
            const DWORD code = static_cast<DWORD>(status);
            return ItemFailed(FailureForError(code, elevated), static_cast<std::uint32_t>(code));
        }

        // IsFileSystemUnit 作用：判断单元是否为文件、目录或文件集。
        bool IsFileSystemUnit(UnitKind unit)
        {
            return unit == UnitKind::File || unit == UnitKind::Directory || unit == UnitKind::FileSet;
        }

        // IsUserEnvironmentKey 作用：判断注册表位置是否正是当前用户环境变量键 HKCU\Environment（不区分大小写）。
        // 调用方式：删指定值时放宽允许根与最少段数、删除后决定是否通知窗口时调用；IsUserEnvironmentKey(operand)。
        // 传入：location 为规范注册表位置。传出：是该键本身返回 true（其子键不算）。
        bool IsUserEnvironmentKey(const std::wstring& location)
        {
            return SameLocation(location, kUserEnvironmentKey);
        }

        // NotifyEnvironmentChanged 作用：删掉用户环境变量后广播 WM_SETTINGCHANGE（参数为 "Environment"），
        //       让资源管理器等程序重新读取环境变量，之后从它们启动的程序就不再带被删的变量。
        // 调用方式：DeleteOperands 删除 HKCU\Environment 下的值成功后调用；退出阶段不调用，避免拖长退出。
        // 传入：无。传出：无；广播失败或某个窗口无响应都不影响删除结论。
        void NotifyEnvironmentChanged()
        {
            // broadcastResult：SendMessageTimeoutW 要求的应答输出，这里不使用。
            DWORD_PTR broadcastResult = 0;
            // SMTO_ABORTIFHUNG：跳过已挂起的窗口；每个窗口最多等待 kEnvironmentBroadcastTimeoutMs。
            (void)::SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                reinterpret_cast<LPARAM>(L"Environment"),
                SMTO_ABORTIFHUNG,
                kEnvironmentBroadcastTimeoutMs,
                &broadcastResult);
        }

        // ParentDirectory 作用：返回路径最后一个反斜杠之前的部分；没有反斜杠时返回空串。
        std::wstring ParentDirectory(const std::wstring& path)
        {
            const std::size_t separator = path.find_last_of(L'\\');
            return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
        }

        // FileNameOf 作用：返回路径最后一段（文件名）。
        std::wstring FileNameOf(const std::wstring& path)
        {
            const std::size_t separator = path.find_last_of(L'\\');
            return separator == std::wstring::npos ? path : path.substr(separator + 1);
        }

        // CurrentModulePath 作用：返回当前进程主模块完整路径；失败返回空串。
        std::wstring CurrentModulePath()
        {
            // buffer：模块路径缓冲区，不够时翻倍重试。
            std::vector<wchar_t> buffer(MAX_PATH, L'\0');
            for (int attempt = 0; attempt < 8; ++attempt)
            {
                const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
                if (length == 0)
                {
                    return std::wstring();
                }
                if (length < buffer.size())
                {
                    return std::wstring(buffer.data(), length);
                }
                buffer.resize(buffer.size() * 2, L'\0');
            }
            return std::wstring();
        }

        // ------------------------------------------------------------
        // COM 套间与回收站
        // ------------------------------------------------------------

        // ApartmentScope：尝试让当前线程进入单线程套间，析构时按需反初始化。
        // 线程已是多线程套间时 CoInitializeEx 返回 RPC_E_CHANGED_MODE，此时不配对 CoUninitialize。
        class ApartmentScope final
        {
        public:
            // 构造函数作用：初始化 COM 单线程套间并记录结果。
            ApartmentScope()
                : m_result(::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))
            {
            }

            // 析构函数作用：只有本对象初始化成功时才反初始化。
            ~ApartmentScope()
            {
                if (SUCCEEDED(m_result))
                {
                    ::CoUninitialize();
                }
            }

            // isMultiThreaded 作用：当前线程是否已是多线程套间（无法在本线程使用 IFileOperation）。
            bool isMultiThreaded() const
            {
                return m_result == RPC_E_CHANGED_MODE;
            }

            ApartmentScope(const ApartmentScope&) = delete;
            ApartmentScope& operator=(const ApartmentScope&) = delete;

        private:
            HRESULT m_result = E_FAIL;  // m_result：CoInitializeEx 的返回值。
        };

        // RunInStaApartment 作用：在单线程套间里执行 work。
        // 调用方式：RunInStaApartment([&]() { ... });
        // 处理：当前线程可进入单线程套间时直接执行；已是多线程套间时另起线程执行并等待（IFileOperation 只支持单线程套间）。
        // 传入：work 为要执行的工作。传出：work 执行完毕返回 true；辅助线程创建失败或 work 抛出时返回 false。
        bool RunInStaApartment(const std::function<void()>& work)
        {
            {
                // apartment：本线程的套间；能用就直接执行。
                const ApartmentScope apartment;
                if (!apartment.isMultiThreaded())
                {
                    work();
                    return true;
                }
            }

            // completed：辅助线程里的 work 是否正常结束。
            bool completed = false;
            std::thread helper([&work, &completed]()
            {
                const ApartmentScope threadApartment;
                try
                {
                    work();
                    completed = true;
                }
                catch (...)
                {
                    completed = false;
                }
            });
            helper.join();
            return completed;
        }

        // DeleteItemSink：单个删除项的进度接收器，记录该项是进了回收站、被彻底删除还是失败。
        // 调用方式：new (std::nothrow) 创建（引用计数 1），交给 IFileOperation::DeleteItem，用完 Release。
        class DeleteItemSink final : public IFileOperationProgressSink
        {
        public:
            // 构造函数作用：记录该项的完整路径，用于区分本项与彻底删除目录时的子项回调。
            // 传入：path 为交给 Shell 的路径（可能含 8.3 短名，例如 GetTempPathW 给出的临时目录）；
            //       shellPath 为 Shell 项自己给出的完整路径（长文件名形式，取不到时为空），回调里两者任一相同即为本项；
            //       refusePermanent 为是否拒绝无法进回收站的项（退出阶段为 true：退出后没有窗口，不能彻底删除也不能弹框）；
            //       pins 为删除期间固定的各级上级目录（可为 nullptr），Shell 真正删除前再复核一次。
            DeleteItemSink(std::wstring path, std::wstring shellPath, bool refusePermanent, const DirectoryPins* pins)
                : m_path(std::move(path))
                , m_shellPath(std::move(shellPath))
                , m_refusePermanent(refusePermanent)
                , m_pins(pins)
            {
            }

            // QueryInterface 作用：只提供 IUnknown 与 IFileOperationProgressSink。
            HRESULT STDMETHODCALLTYPE QueryInterface(REFIID interfaceId, void** object) override
            {
                if (object == nullptr)
                {
                    return E_POINTER;
                }
                *object = nullptr;
                if (IsEqualIID(interfaceId, __uuidof(IUnknown)) || IsEqualIID(interfaceId, __uuidof(IFileOperationProgressSink)))
                {
                    *object = static_cast<IFileOperationProgressSink*>(this);
                    AddRef();
                    return S_OK;
                }
                return E_NOINTERFACE;
            }

            // AddRef / Release 作用：线程安全的引用计数；归零时删除自身。
            ULONG STDMETHODCALLTYPE AddRef() override
            {
                return static_cast<ULONG>(::InterlockedIncrement(&m_refCount));
            }

            ULONG STDMETHODCALLTYPE Release() override
            {
                const LONG remaining = ::InterlockedDecrement(&m_refCount);
                if (remaining == 0)
                {
                    delete this;
                }
                return static_cast<ULONG>(remaining);
            }

            // PostDeleteItem 作用：记录本项的删除结果；psiNewlyCreated 非空表示已进回收站。
            HRESULT STDMETHODCALLTYPE PostDeleteItem(DWORD, IShellItem* item, HRESULT deleteResult, IShellItem* newlyCreated) override
            {
                // topLevel：本次回调是否对应登记的那一项（彻底删除目录时 Shell 可能逐个子项回调）。
                // Shell 回调给出的是长文件名路径，登记路径可能是 8.3 短名，所以两种写法都比对。
                bool topLevel = true;
                if (item != nullptr)
                {
                    PWSTR itemPath = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &itemPath)) && itemPath != nullptr)
                    {
                        const std::wstring_view itemView(itemPath);
                        topLevel = SameLocation(itemView, m_path)
                            || (!m_shellPath.empty() && SameLocation(itemView, m_shellPath));
                        ::CoTaskMemFree(itemPath);
                    }
                }

                // 本项只记第一次回调；子项只记第一个失败，供本项未删除时说明原因。
                if (topLevel && !m_topLevelSeen)
                {
                    m_topLevelSeen = true;
                    m_topLevelResult = deleteResult;
                    m_recycled = SUCCEEDED(deleteResult) && newlyCreated != nullptr;
                }
                else if (FAILED(deleteResult) && SUCCEEDED(m_childResult))
                {
                    m_childResult = deleteResult;
                }
                return S_OK;
            }

            // 其余回调不关心，一律继续。
            HRESULT STDMETHODCALLTYPE StartOperations() override { return S_OK; }
            HRESULT STDMETHODCALLTYPE FinishOperations(HRESULT) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PreRenameItem(DWORD, IShellItem*, LPCWSTR) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PostRenameItem(DWORD, IShellItem*, LPCWSTR, HRESULT, IShellItem*) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PreMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PostMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PreCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PostCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) override { return S_OK; }
            // PreDeleteItem 作用：Shell 真正删除前的最后一道检查：
            //       1) 固定的上级目录被清空后改成了挂载点（按路径解析会落到别处）时拒绝；
            //       2) 退出阶段拒绝无法进回收站的项（Shell 不带 TSF_DELETE_RECYCLE_IF_POSSIBLE 时即将彻底删除）。
            // 传入：flags 为本次删除的传输标志。传出：继续返回 S_OK；拒绝时返回 ERROR_CANCELLED，该项保持不动。
            HRESULT STDMETHODCALLTYPE PreDeleteItem(DWORD flags, IShellItem*) override
            {
                if (m_pins != nullptr && !m_pins->stillPlain())
                {
                    m_linkRefused = true;
                    return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                }
                const bool willRecycle = (flags & static_cast<DWORD>(TSF_DELETE_RECYCLE_IF_POSSIBLE)) != 0;
                if (m_refusePermanent && !willRecycle)
                {
                    return HRESULT_FROM_WIN32(ERROR_CANCELLED);
                }
                return S_OK;
            }
            HRESULT STDMETHODCALLTYPE PreNewItem(DWORD, IShellItem*, LPCWSTR) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PostNewItem(DWORD, IShellItem*, LPCWSTR, LPCWSTR, DWORD, HRESULT, IShellItem*) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE UpdateProgress(UINT, UINT) override { return S_OK; }
            HRESULT STDMETHODCALLTYPE ResetTimer() override { return S_OK; }
            HRESULT STDMETHODCALLTYPE PauseTimer() override { return S_OK; }
            HRESULT STDMETHODCALLTYPE ResumeTimer() override { return S_OK; }

            // 结果访问器：PerformOperations 返回后读取。
            bool topLevelSeen() const { return m_topLevelSeen; }
            HRESULT topLevelResult() const { return m_topLevelResult; }
            bool recycled() const { return m_recycled; }
            HRESULT childResult() const { return m_childResult; }
            bool linkRefused() const { return m_linkRefused; }

        private:
            // 析构只经 Release 发生。
            ~DeleteItemSink() = default;

            LONG m_refCount = 1;               // m_refCount：COM 引用计数。
            std::wstring m_path;               // m_path：登记的完整路径。
            std::wstring m_shellPath;          // m_shellPath：Shell 项给出的长文件名路径；取不到时为空。
            bool m_refusePermanent = false;    // m_refusePermanent：是否拒绝无法进回收站的项（退出阶段）。
            const DirectoryPins* m_pins = nullptr; // m_pins：删除期间固定的上级目录（不归本对象所有，由调用方在 PerformOperations 之后释放）。
            bool m_linkRefused = false;        // m_linkRefused：是否因上级目录变成挂载点而拒绝了删除。
            bool m_topLevelSeen = false;       // m_topLevelSeen：是否收到过本项的删除回调。
            HRESULT m_topLevelResult = S_OK;   // m_topLevelResult：本项的删除结果。
            bool m_recycled = false;           // m_recycled：本项是否进了回收站。
            HRESULT m_childResult = S_OK;      // m_childResult：子项的第一个失败结果。
        };

        // FileSystemItemExists 作用：判断文件或目录是否仍存在；无法判断时按存在处理。
        bool FileSystemItemExists(const std::wstring& path)
        {
            const DWORD attributes = ::GetFileAttributesW(path.c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES)
            {
                return true;
            }
            const DWORD error = ::GetLastError();
            return !(IsError(error, ERROR_FILE_NOT_FOUND) || IsError(error, ERROR_PATH_NOT_FOUND));
        }

        // IsNotFoundResult 作用：判断 HRESULT 是否表示文件或路径不存在。
        bool IsNotFoundResult(HRESULT result)
        {
            return result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || result == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
        }

        // IsRecycleRefusal 作用：判断 HRESULT 是否表示回收站不可用或用户拒绝了彻底删除警告。
        bool IsRecycleRefusal(HRESULT result)
        {
            return result == COPYENGINE_E_USER_CANCELLED || result == COPYENGINE_E_CANCELLED
                || result == COPYENGINE_E_RECYCLE_UNKNOWN_ERROR || result == COPYENGINE_E_RECYCLE_FORCE_NUKE
                || result == COPYENGINE_E_RECYCLE_SIZE_TOO_BIG || result == COPYENGINE_E_RECYCLE_PATH_TOO_LONG
                || result == COPYENGINE_E_RECYCLE_BIN_NOT_FOUND || result == HRESULT_FROM_WIN32(ERROR_CANCELLED)
                || result == E_ABORT;
        }

        // ClassifyRecycleResult 作用：PerformOperations 之后按“是否还存在 + 回调结果”给出本项结论。
        // 传入：path 为该项路径；sink 为它的接收器；aborted 为是否有操作被中止；performResult 为整体返回值；elevated 为是否已提权；
        //       linkRefused 为同一操作里是否有项因上级目录变成挂载点被拒绝（Shell 随之取消其后的全部项）。
        ItemResult ClassifyRecycleResult(const std::wstring& path, const DeleteItemSink& sink, bool aborted, HRESULT performResult, bool elevated,
            bool linkRefused)
        {
            // 已不存在：按回调区分回收站与彻底删除；没有收到回调时只计为已删除。
            if (!FileSystemItemExists(path))
            {
                ItemResult result = ItemRemoved();
                if (sink.topLevelSeen())
                {
                    result.recycled = sink.recycled();
                    result.permanent = !sink.recycled();
                }
                return result;
            }

            // 上级目录在检查后变成了挂载点：本项与被一并取消的项都按“位置是链接”跳过，未做修改。
            if (linkRefused)
            {
                return ItemSkipped(RemoveFailure::IsLink, 0);
            }

            // cause：本项未删除的原因；没有失败结果时取整体返回值或中止标记。
            HRESULT cause = sink.topLevelSeen() ? sink.topLevelResult() : sink.childResult();
            if (SUCCEEDED(cause))
            {
                cause = FAILED(performResult) ? performResult : (aborted ? COPYENGINE_E_USER_CANCELLED : E_FAIL);
            }
            const std::uint32_t code = static_cast<std::uint32_t>(cause);

            // 共享冲突 → 被占用；回收站拒绝或中止 → 回收站不可用；其余按错误码。
            if (cause == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) || cause == HRESULT_FROM_WIN32(ERROR_LOCK_VIOLATION)
                || cause == COPYENGINE_E_SHARING_VIOLATION_SRC)
            {
                return ItemFailed(RemoveFailure::InUse, code);
            }
            if (IsRecycleRefusal(cause) || aborted)
            {
                return ItemFailed(RemoveFailure::RecycleBinUnavailable, code);
            }
            if ((cause == E_ACCESSDENIED || cause == COPYENGINE_E_ACCESS_DENIED_SRC || cause == COPYENGINE_E_REQUIRES_ELEVATION) && !elevated)
            {
                return ItemFailed(RemoveFailure::NeedsAdmin, code);
            }
            return ItemFailed(RemoveFailure::Win32Error, code);
        }

        // IsOnFixedVolume 作用：判断路径所在的卷是否为固定磁盘（可移动盘、网络盘没有回收站，Shell 会改为询问是否彻底删除）。
        // 调用方式：只在退出阶段回收前调用。传入：path 为 “X:\...” 形式的完整路径。传出：固定磁盘返回 true。
        bool IsOnFixedVolume(const std::wstring& path)
        {
            // volumeRoot：GetVolumePathNameW 输出缓冲（卷挂载根是路径的前缀，再留末尾反斜杠与结尾空字符）。
            std::vector<wchar_t> volumeRoot(path.size() + 2, L'\0');
            // root：卷挂载根（含末尾反斜杠）；取不到时退回盘符根 “X:\”。
            std::wstring root;
            if (::GetVolumePathNameW(path.c_str(), volumeRoot.data(), static_cast<DWORD>(volumeRoot.size())) != FALSE)
            {
                root.assign(volumeRoot.data());
            }
            if (root.empty() && path.size() >= 3)
            {
                root = path.substr(0, 3);
            }
            return !root.empty() && ::GetDriveTypeW(root.c_str()) == DRIVE_FIXED;
        }

        // RecycleInCurrentApartment 作用：在当前单线程套间里用 IFileOperation 把一组路径移到回收站。
        // 传入：paths 为完整路径；owner 为 Shell 警告框父窗口；elevated 为是否已提权；
        //       exitPhase 为是否退出阶段（退出后没有窗口：不在固定磁盘上的项直接跳过，Shell 判定不能进回收站的项拒绝删除）；
        //       pins 为删除期间固定的上级目录（可为 nullptr）；results 为与 paths 对齐的输出。
        void RecycleInCurrentApartment(const std::vector<std::wstring>& paths, HWND owner, bool elevated, bool exitPhase,
            const DirectoryPins* pins, std::vector<ItemResult>* results)
        {
            // operation：Shell 文件操作对象；只按 HKLM 登记且位于 System32 的进程内服务器创建。
            IFileOperation* operation = nullptr;
            HRESULT result = ks::autostart::com_support::CreateMachineRegisteredObject(__uuidof(FileOperation), IID_PPV_ARGS(&operation));
            if (SUCCEEDED(result) && operation != nullptr)
            {
                result = operation->SetOperationFlags(kRecycleOperationFlags);
            }
            if (FAILED(result) || operation == nullptr)
            {
                // 创建或设置失败：全部按失败返回，绝不改用其它删除方式。
                const HRESULT failure = FAILED(result) ? result : E_NOINTERFACE;
                for (ItemResult& item : *results)
                {
                    item = ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(failure));
                }
                if (operation != nullptr)
                {
                    operation->Release();
                }
                return;
            }
            if (owner != nullptr)
            {
                (void)operation->SetOwnerWindow(owner);
            }

            // sinks：与 paths 对齐的接收器；未登记成功的项为空。
            std::vector<DeleteItemSink*> sinks(paths.size(), nullptr);
            bool anyQueued = false;  // anyQueued：是否至少登记了一项删除。
            for (std::size_t index = 0; index < paths.size(); ++index)
            {
                // 退出阶段：可移动盘、网络盘没有回收站，Shell 会弹出彻底删除警告而无人应答，直接跳过不交给 Shell。
                if (exitPhase && !IsOnFixedVolume(paths[index]))
                {
                    (*results)[index] = ItemSkipped(RemoveFailure::RecycleBinUnavailable, 0);
                    continue;
                }

                // item：该路径的 Shell 项；Shell 报不存在且按原路径复查也确实不在时才视为已删除。
                IShellItem* item = nullptr;
                result = ::SHCreateItemFromParsingName(paths[index].c_str(), nullptr, IID_PPV_ARGS(&item));
                if (FAILED(result) || item == nullptr)
                {
                    const bool gone = IsNotFoundResult(result) && !FileSystemItemExists(paths[index]);
                    (*results)[index] = gone
                        ? ItemRemoved()
                        : ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(FAILED(result) ? result : E_FAIL));
                    continue;
                }

                // shellPath：Shell 项自己给出的完整路径（长文件名形式），回调里用它识别本项；取不到时为空。
                std::wstring shellPath;
                PWSTR shellPathText = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &shellPathText)) && shellPathText != nullptr)
                {
                    shellPath.assign(shellPathText);
                }
                ::CoTaskMemFree(shellPathText);

                // sink：本项专用接收器；DeleteItem 会自行持有引用。
                DeleteItemSink* sink = new (std::nothrow) DeleteItemSink(paths[index], std::move(shellPath), exitPhase, pins);
                if (sink == nullptr)
                {
                    item->Release();
                    (*results)[index] = ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(E_OUTOFMEMORY));
                    continue;
                }
                result = operation->DeleteItem(item, sink);
                item->Release();
                if (FAILED(result))
                {
                    sink->Release();
                    (*results)[index] = ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(result));
                    continue;
                }
                sinks[index] = sink;
                anyQueued = true;
            }

            // 执行全部登记项，再逐项按“是否还存在 + 回调结果”给结论。
            if (anyQueued)
            {
                const HRESULT performResult = operation->PerformOperations();
                BOOL aborted = FALSE;
                if (FAILED(operation->GetAnyOperationsAborted(&aborted)))
                {
                    aborted = FALSE;
                }
                // linkRefused：是否有项因上级目录变成挂载点被拒绝；Shell 会一并取消其后的项，它们同样按链接跳过。
                bool linkRefused = false;
                for (const DeleteItemSink* sink : sinks)
                {
                    linkRefused = linkRefused || (sink != nullptr && sink->linkRefused());
                }
                for (std::size_t index = 0; index < paths.size(); ++index)
                {
                    if (sinks[index] == nullptr)
                    {
                        continue;
                    }
                    (*results)[index] = ClassifyRecycleResult(paths[index], *sinks[index], aborted != FALSE, performResult, elevated, linkRefused);
                    sinks[index]->Release();
                    sinks[index] = nullptr;
                }
            }
            operation->Release();
        }

        // RecycleFileSystemItems 作用：把一组文件或目录移到回收站，返回与 paths 对齐的结果。
        // 调用方式：只对已通过允许根、重解析点与可信检查，且上级目录已固定的路径调用。
        // 处理：交互删除一次交给 Shell（彻底删除警告可“全部应用”）；
        //       退出阶段每项单独一个 IFileOperation：某项在 PreDeleteItem 被拒绝时 Shell 会取消同一操作里其后的全部项，
        //       单独执行让拒绝只影响这一项；每项开始前检查 10 秒上限，超时的项按“超时放弃”跳过。
        // 传入：paths 为完整路径；owner 为 Shell 警告框父窗口；elevated 为是否已提权；exitPhase 为是否退出阶段；
        //       deadlineTick 为退出阶段截止时刻（0 表示不限）；pins 为已固定的上级目录（可为 nullptr）。
        std::vector<ItemResult> RecycleFileSystemItems(const std::vector<std::wstring>& paths, HWND owner, bool elevated, bool exitPhase,
            std::uint64_t deadlineTick, const DirectoryPins* pins)
        {
            // results：默认全部失败；只有真正执行后才改写。
            std::vector<ItemResult> results(paths.size(), ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(E_UNEXPECTED)));
            (void)RunInStaApartment([&paths, owner, elevated, exitPhase, deadlineTick, pins, &results]()
            {
                if (!exitPhase)
                {
                    RecycleInCurrentApartment(paths, owner, elevated, false, pins, &results);
                    return;
                }
                for (std::size_t index = 0; index < paths.size(); ++index)
                {
                    if (deadlineTick != 0 && ::GetTickCount64() >= deadlineTick)
                    {
                        results[index] = ItemSkipped(RemoveFailure::DeadlineReached, 0);
                        continue;
                    }
                    // single / singleResult：只含这一项的路径与结果。
                    const std::vector<std::wstring> single(1, paths[index]);
                    std::vector<ItemResult> singleResult(1, ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(E_UNEXPECTED)));
                    RecycleInCurrentApartment(single, owner, elevated, true, pins, &singleResult);
                    results[index] = singleResult.front();
                }
            });
            return results;
        }

        // RemoveEmptyDirectory 作用：空容器目录固定上级后以句柄删除（非空即失败，不递归，不跟随链接）。
        // 传入：locate 为根目录集合；path 为目录；elevated 为是否已提权。传出：子项结果。
        ItemResult RemoveEmptyDirectory(const LocateContext& locate, const std::wstring& path, bool elevated)
        {
            DWORD error = ERROR_SUCCESS;
            switch (RemoveEmptyDirectoryBound(locate, path, &error))
            {
            case EmptyDirectoryRemoval::Removed:
                return ItemRemoved();
            case EmptyDirectoryRemoval::Missing:
                // 某一级不存在：按原路径复查确实不在才算已删除。
                return FileSystemItemExists(path)
                    ? ItemFailed(FailureForError(error, elevated), static_cast<std::uint32_t>(error))
                    : ItemRemoved();
            case EmptyDirectoryRemoval::NotEmpty:
                // 检查后又写进了内容：不再是空容器，按位置已变化跳过。
                return ItemSkipped(RemoveFailure::LocationChanged, static_cast<std::uint32_t>(error));
            case EmptyDirectoryRemoval::Link:
                return ItemSkipped(RemoveFailure::IsLink, 0);
            case EmptyDirectoryRemoval::Failed:
            default:
                return ItemFailed(FailureForError(error, elevated), static_cast<std::uint32_t>(error));
            }
        }

        // IsUnsafeComponent 作用：判断路径的一段是否不能安全交给 Win32 路径接口。
        // 说明：Win32 会去掉每段末尾的点和空格，“X ”“X.”会被解析成同级的“X”，“...”会被解析成上级目录，
        //       检查与删除就会落到别的对象上；这类名称只能经 \\?\ 路径创建，KSword 从不写这种名称。
        // 传入：component 为路径的一段（不含反斜杠）。传出：为空、以点或空格结尾时返回 true（含 “.”“..”“...”）。
        bool IsUnsafeComponent(std::wstring_view component)
        {
            if (component.empty())
            {
                return true;
            }
            const wchar_t last = component.back();
            return last == L'.' || last == L' ';
        }

        // IsUnsafeFileSystemPath 作用：拒绝卷根、UNC 与设备路径、通配符、末尾分隔符，以及任一段为空或以点、空格结尾
        //       （含 “.”“..” 相对段与 “...”）的路径。
        bool IsUnsafeFileSystemPath(const std::wstring& path)
        {
            if (path.size() < 4 || path[1] != L':' || path[2] != L'\\')
            {
                return true;
            }
            if (path.back() == L'\\' || path.find(L'/') != std::wstring::npos)
            {
                return true;
            }
            if (path.find(L'*') != std::wstring::npos || path.find(L'?') != std::wstring::npos)
            {
                return true;
            }
            // 从盘符后的第一段起逐段检查。
            std::size_t start = 3;
            while (start <= path.size())
            {
                const std::size_t separator = path.find(L'\\', start);
                const std::size_t end = separator == std::wstring::npos ? path.size() : separator;
                if (IsUnsafeComponent(std::wstring_view(path).substr(start, end - start)))
                {
                    return true;
                }
                if (separator == std::wstring::npos)
                {
                    break;
                }
                start = separator + 1;
            }
            return false;
        }

        // IsBelowDirectory 作用：判断 path 是否严格位于 directory 之下（不区分大小写；directory 不带末尾反斜杠）。
        // 传入：path 为完整路径；directory 为目录（为空时恒为 false）。传出：位于其下返回 true。
        bool IsBelowDirectory(const std::wstring& path, const std::wstring& directory)
        {
            if (directory.empty() || path.size() <= directory.size() + 1 || path[directory.size()] != L'\\')
            {
                return false;
            }
            return SameLocation(std::wstring_view(path).substr(0, directory.size()), directory);
        }

        // TrustedPrincipals：可信账户集合：SYSTEM、Administrators、TrustedInstaller、当前账户，以及只在继承时起作用的
        //       CREATOR OWNER 与代表所有者本人的 OWNER RIGHTS（所有者另行要求可信）。
        // 调用方式：每次检查构造一次，逐个 SID 调用 isTrusted；析构时释放转换出的 SID。
        class TrustedPrincipals final
        {
        public:
            // 构造函数作用：把当前账户与 TrustedInstaller 的 SID 文本转换成 SID；转换失败时对应项为空（不可信）。
            explicit TrustedPrincipals(const std::wstring& accountSid)
            {
                if (!accountSid.empty())
                {
                    (void)::ConvertStringSidToSidW(accountSid.c_str(), &m_account);
                }
                (void)::ConvertStringSidToSidW(kTrustedInstallerSid, &m_trustedInstaller);
            }

            // 析构函数作用：释放 ConvertStringSidToSidW 分配的 SID。
            ~TrustedPrincipals()
            {
                if (m_account != nullptr)
                {
                    ::LocalFree(m_account);
                }
                if (m_trustedInstaller != nullptr)
                {
                    ::LocalFree(m_trustedInstaller);
                }
            }

            TrustedPrincipals(const TrustedPrincipals&) = delete;
            TrustedPrincipals& operator=(const TrustedPrincipals&) = delete;

            // isTrusted 作用：判断 SID 是否属于可信账户。传入：sid 可为 nullptr。传出：可信返回 true。
            bool isTrusted(PSID sid) const
            {
                if (sid == nullptr || ::IsValidSid(sid) == FALSE)
                {
                    return false;
                }
                if (::IsWellKnownSid(sid, WinLocalSystemSid) != FALSE
                    || ::IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE
                    || ::IsWellKnownSid(sid, WinCreatorOwnerSid) != FALSE
                    || ::IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != FALSE)
                {
                    return true;
                }
                if (m_account != nullptr && ::EqualSid(sid, m_account) != FALSE)
                {
                    return true;
                }
                return m_trustedInstaller != nullptr && ::EqualSid(sid, m_trustedInstaller) != FALSE;
            }

        private:
            PSID m_account = nullptr;           // m_account：当前账户 SID（LocalFree 释放）。
            PSID m_trustedInstaller = nullptr;  // m_trustedInstaller：TrustedInstaller SID（LocalFree 释放）。
        };

        // HasUntrustedGrant 作用：判断 DACL 里是否有向不可信账户授予 rights 中任一权限的允许项。
        // 说明：只看作用于对象本身的允许项（跳过仅继承项）；拒绝项不抵扣（保守处理）；
        //       对象类或复合类允许项（文件上不应出现）一律按不可信处理；DACL 为空指针表示所有人完全控制，同样不可信。
        // 传入：dacl 为 GetSecurityInfo 取得的 DACL；rights 为要检查的权限；principals 为可信账户。传出：有不可信授予返回 true。
        bool HasUntrustedGrant(PACL dacl, ACCESS_MASK rights, const TrustedPrincipals& principals)
        {
            if (dacl == nullptr)
            {
                return true;
            }
            for (DWORD index = 0; index < dacl->AceCount; ++index)
            {
                LPVOID aceAddress = nullptr;
                if (::GetAce(dacl, index, &aceAddress) == FALSE || aceAddress == nullptr)
                {
                    return true;
                }
                const ACE_HEADER* header = static_cast<const ACE_HEADER*>(aceAddress);
                if ((header->AceFlags & INHERIT_ONLY_ACE) != 0)
                {
                    continue;
                }
                // 普通允许项与带条件的允许项：同一布局（头、权限、SID），按 SID 判断。
                if (header->AceType == ACCESS_ALLOWED_ACE_TYPE || header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE)
                {
                    const ACCESS_ALLOWED_ACE* allowed = static_cast<const ACCESS_ALLOWED_ACE*>(aceAddress);
                    if ((allowed->Mask & rights) == 0)
                    {
                        continue;
                    }
                    PSID sid = const_cast<DWORD*>(&allowed->SidStart);
                    if (!principals.isTrusted(sid))
                    {
                        return true;
                    }
                    continue;
                }
                if (header->AceType == ACCESS_ALLOWED_COMPOUND_ACE_TYPE || header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE
                    || header->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE)
                {
                    return true;
                }
            }
            return false;
        }

        // ComponentTrust 作用：一级位置的可信检查结果。
        enum class ComponentTrust : std::uint8_t
        {
            Trusted = 0,  // 所有者可信，其他账户也不能删除、改名或改权限
            Missing,      // 位置不存在
            Link,         // 位置本身是重解析点
            Untrusted,    // 所有者不可信，或其他账户持有删除、改名、改权限的权限
            Error         // 无法读取，错误码见输出参数
        };

        // CheckComponentTrust 作用：打开一级位置，经同一句柄读取属性、所有者与 DACL 并判断是否可信。
        // 传入：path 为完整路径；followLink 为是否跟随重解析点（只有所属根本身跟随）；rights 为其他账户不得持有的权限；
        //       principals 为可信账户；errorOut 接收无法读取时的错误码。
        ComponentTrust CheckComponentTrust(const std::wstring& path, bool followLink, ACCESS_MASK rights,
            const TrustedPrincipals& principals, std::uint32_t* errorOut)
        {
            // argument：路径过长时加 \\?\ 前缀（调用方已保证是 “X:\...” 形式）。
            const std::wstring argument = path.size() >= static_cast<std::size_t>(MAX_PATH - 12) ? L"\\\\?\\" + path : path;
            DWORD flags = static_cast<DWORD>(FILE_FLAG_BACKUP_SEMANTICS);
            if (!followLink)
            {
                flags |= static_cast<DWORD>(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            const HANDLE handle = ::CreateFileW(argument.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, flags, nullptr);
            if (handle == INVALID_HANDLE_VALUE)
            {
                const DWORD openError = ::GetLastError();
                if (IsError(openError, ERROR_FILE_NOT_FOUND) || IsError(openError, ERROR_PATH_NOT_FOUND))
                {
                    return ComponentTrust::Missing;
                }
                *errorOut = static_cast<std::uint32_t>(openError);
                return ComponentTrust::Error;
            }

            // tagInfo：经同一句柄读到的属性；owner / dacl / descriptor：经同一句柄读到的所有者与 DACL，
            // descriptor 用 LocalFree 释放，owner 与 dacl 指向其内部。
            FILE_ATTRIBUTE_TAG_INFO tagInfo{};
            const BOOL tagRead = ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tagInfo, static_cast<DWORD>(sizeof(tagInfo)));
            const DWORD tagError = tagRead != FALSE ? static_cast<DWORD>(ERROR_SUCCESS) : ::GetLastError();
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            const DWORD securityStatus = ::GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &dacl, nullptr, &descriptor);
            ::CloseHandle(handle);

            // result：先看能否读取，再看是否链接，最后看所有者与授予。
            ComponentTrust result = ComponentTrust::Trusted;
            if (tagRead == FALSE)
            {
                *errorOut = static_cast<std::uint32_t>(tagError);
                result = ComponentTrust::Error;
            }
            else if (!IsError(securityStatus, ERROR_SUCCESS))
            {
                *errorOut = static_cast<std::uint32_t>(securityStatus);
                result = ComponentTrust::Error;
            }
            else if (!followLink && (tagInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                result = ComponentTrust::Link;
            }
            else if (!principals.isTrusted(owner) || HasUntrustedGrant(dacl, rights, principals))
            {
                result = ComponentTrust::Untrusted;
            }
            if (descriptor != nullptr)
            {
                ::LocalFree(descriptor);
            }
            return result;
        }

        // TrustRootOf 作用：返回 path 所在的允许根（最长匹配，不含固定卷）；不在允许根之下返回空串。
        std::wstring TrustRootOf(const LocateContext& locate, const std::wstring& path)
        {
            const std::wstring candidates[] = {
                locate.exeDir,
                locate.localAppData,
                locate.roamingAppData,
                locate.temp,
                locate.programData,
                locate.startupFolder,
                locate.systemRoot.empty() ? std::wstring() : locate.systemRoot + L"\\Temp",
                locate.lightDir,
                locate.desktop,
                locate.userCache,
            };
            // best：目前找到的最长匹配根。
            std::wstring best;
            for (const std::wstring& candidate : candidates)
            {
                if (!candidate.empty() && candidate.size() > best.size() && IsBelowDirectory(path, candidate))
                {
                    best = candidate;
                }
            }
            return best;
        }

        // VerifyTrustedChain 作用：从所属根到目标本身逐级确认：所有者是 SYSTEM / Administrators / TrustedInstaller / 当前账户，
        //       且其他账户不能删除或改名这一级、不能改它的权限；作为上级的目录还要求其他账户不能删除其中的子项。
        // 说明：其他账户能改名某一级或清空它，就能在检查之后把它换成链接，让按路径删除落到允许根之外；
        //       %TEMP% 指向 C:\Temp 这类人人可改的目录时，这里会拒绝。
        //       主程序目录与 Light 目录不逐级核对：其他账户能改那里时主程序本身都能被替换，核对其下内容没有意义。
        //       目标本身不存在时放行（随后按“已不存在”处理）；上级不存在时同样放行，由固定上级目录时得出“已不存在”。
        // 传入：locate 为根目录集合；path 为完整路径；errorOut 接收无法读取时的错误码。
        ComponentTrust VerifyTrustedChain(const LocateContext& locate, const std::wstring& path, std::uint32_t* errorOut)
        {
            if (IsBelowDirectory(path, locate.exeDir) || IsBelowDirectory(path, locate.lightDir))
            {
                return ComponentTrust::Trusted;
            }
            const std::wstring root = TrustRootOf(locate, path);
            if (root.empty())
            {
                return ComponentTrust::Untrusted;
            }
            const TrustedPrincipals principals(locate.accountSid);

            // 所属根本身：跟随链接打开；其他账户不能删除、改名它，也不能删除它的子项。
            const ComponentTrust rootTrust = CheckComponentTrust(root, true, kTakeoverRights | FILE_DELETE_CHILD, principals, errorOut);
            if (rootTrust == ComponentTrust::Missing)
            {
                return ComponentTrust::Trusted;
            }
            if (rootTrust != ComponentTrust::Trusted)
            {
                return rootTrust;
            }

            // position：当前一级结束处的反斜杠位置；从根之后的第一级开始逐级检查到路径本身。
            std::size_t position = root.size();
            while (position < path.size())
            {
                const std::size_t next = path.find(L'\\', position + 1);
                const bool isTarget = next == std::wstring::npos;
                const std::wstring component = path.substr(0, isTarget ? path.size() : next);
                // rights：目标本身只看删除、改名与改权限；作为上级的目录另外不能让其他账户删除子项。
                const ACCESS_MASK rights = isTarget ? kTakeoverRights : (kTakeoverRights | FILE_DELETE_CHILD);
                const ComponentTrust trust = CheckComponentTrust(component, false, rights, principals, errorOut);
                if (trust == ComponentTrust::Missing)
                {
                    return ComponentTrust::Trusted;
                }
                if (trust != ComponentTrust::Trusted)
                {
                    return trust;
                }
                if (isTarget)
                {
                    break;
                }
                position = next;
            }
            return ComponentTrust::Trusted;
        }

        // CheckFileSystemOperand 作用：检查一个文件系统子项可安全删除。
        // 规则：路径形式安全且严格位于已解析根之下，否则位置已变化（整行放弃）；
        //       自身或到根之间任一级是重解析点则按链接拒绝；逐级所有者或权限不可信则按“其他账户可修改”拒绝；
        //       后两种只排除这一项，其余子项照常删除。
        // 传入：locate 为根目录集合；path 为重新生成的子项；errorOut 接收无法读取时的错误码。传出：None 表示可删除。
        RemoveFailure CheckFileSystemOperand(const LocateContext& locate, const std::wstring& path, std::uint32_t* errorOut)
        {
            if (IsUnsafeFileSystemPath(path) || !IsInsideAllowedRoot(locate, path))
            {
                return RemoveFailure::LocationChanged;
            }

            // ownLink：自身是否带重解析点属性（再由 HasReparsePointOnPath 检查到根之间的各级上级）。
            const DWORD attributes = ::GetFileAttributesW(path.c_str());
            const bool ownLink = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (ownLink || HasReparsePointOnPath(locate, path))
            {
                return RemoveFailure::IsLink;
            }

            // 逐级可信检查：不管是否已提权都做（未提权时被换成链接同样会删到当前用户别处的文件）。
            switch (VerifyTrustedChain(locate, path, errorOut))
            {
            case ComponentTrust::Trusted:
            case ComponentTrust::Missing:
                return RemoveFailure::None;
            case ComponentTrust::Link:
                return RemoveFailure::IsLink;
            case ComponentTrust::Untrusted:
                return RemoveFailure::UntrustedLocation;
            case ComponentTrust::Error:
            default:
                return RemoveFailure::Win32Error;
            }
        }

        // ------------------------------------------------------------
        // 注册表
        // ------------------------------------------------------------

        // RegistryDepth 作用：返回子键路径的段数（"Software\Ksword\X" 为 3）。
        std::size_t RegistryDepth(const std::wstring& subKey)
        {
            if (subKey.empty())
            {
                return 0;
            }
            std::size_t depth = 1;
            for (const wchar_t character : subKey)
            {
                if (character == L'\\')
                {
                    ++depth;
                }
            }
            return depth;
        }

        // PrepareRegistryItem 作用：拆分注册表位置并检查最少段数（链接检查在逐级打开时完成）。
        // 传入：location 为规范位置；minimumDepth 为最少段数；root/subKey 为输出；rejection 为不通过时的结果。
        // 传出：检查通过返回 true；否则写 rejection 并返回 false。
        bool PrepareRegistryItem(const std::wstring& location, std::size_t minimumDepth, HKEY* root, std::wstring* subKey, ItemResult* rejection)
        {
            if (!SplitRegistryLocation(location, root, subKey) || *root == nullptr || RegistryDepth(*subKey) < minimumDepth)
            {
                *rejection = ItemSkipped(RemoveFailure::LocationChanged, 0);
                return false;
            }
            return true;
        }

        // OpenRegistryTarget 作用：逐级不跟随链接打开目标键，把打开结果换成子项结果。
        // 传入：root/subKey 为位置；access 为目标键的访问权限；elevated 为是否已提权；key 为输出句柄；rejection 为未打开时的结果。
        // 传出：打开成功返回 true（key 由调用方关闭）；目标不存在、任一级是链接或打开失败时写 rejection 并返回 false。
        bool OpenRegistryTarget(HKEY root, const std::wstring& subKey, REGSAM access, bool elevated, HKEY* key, ItemResult* rejection)
        {
            LSTATUS error = ERROR_SUCCESS;
            switch (OpenRegistryKeyBound(root, subKey, access, key, &error))
            {
            case RegistryChainStatus::Opened:
                return true;
            case RegistryChainStatus::Missing:
                // 键已不在：要删的内容自然也不在。
                *rejection = ItemRemoved();
                return false;
            case RegistryChainStatus::Link:
                *rejection = ItemSkipped(RemoveFailure::IsLink, 0);
                return false;
            case RegistryChainStatus::Failed:
            default:
                *rejection = RegistryFailed(error, elevated);
                return false;
            }
        }

        // EnumerateSubKeyNames 作用：列出键的全部直接子键名（先全部取出再处理，删除期间不再按序号枚举）。
        // 传入：key 带 KEY_ENUMERATE_SUB_KEYS；names 为输出。传出：ERROR_SUCCESS 或错误码。
        LSTATUS EnumerateSubKeyNames(HKEY key, std::vector<std::wstring>* names)
        {
            for (DWORD index = 0;; ++index)
            {
                // name：键名缓冲（注册表键名最长 255 个字符）。
                wchar_t name[256] = {};
                DWORD length = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
                const LSTATUS status = ::RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
                if (status == ERROR_NO_MORE_ITEMS)
                {
                    return ERROR_SUCCESS;
                }
                if (status != ERROR_SUCCESS)
                {
                    return status;
                }
                names->push_back(std::wstring(name, length));
            }
        }

        // OpenSubKeyNoLink 作用：相对父句柄、以 REG_OPTION_OPEN_LINK 打开一个子键，并经它自己的句柄确认不是链接。
        // 传入：parent 为父句柄；name 为子键名；access 为访问权限；keyOut 为输出；errorOut 接收失败时的错误码。
        // 传出：Opened（keyOut 由调用方关闭）、Missing、Link 或 Failed。
        RegistryChainStatus OpenSubKeyNoLink(HKEY parent, const std::wstring& name, REGSAM access, HKEY* keyOut, LSTATUS* errorOut)
        {
            *keyOut = nullptr;
            HKEY key = nullptr;
            const LSTATUS status = ::RegOpenKeyExW(parent, name.c_str(), REG_OPTION_OPEN_LINK,
                access | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
            if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
            {
                return RegistryChainStatus::Missing;
            }
            if (status != ERROR_SUCCESS)
            {
                *errorOut = status;
                return RegistryChainStatus::Failed;
            }
            const RegistryChainStatus linkStatus = IsRegistryLinkKey(key, errorOut);
            if (linkStatus != RegistryChainStatus::Opened)
            {
                ::RegCloseKey(key);
                return linkStatus;
            }
            *keyOut = key;
            return RegistryChainStatus::Opened;
        }

        // ScanTreeForLinks 作用：只读遍历整棵子树，确认没有任何一级子键是注册表链接。
        // 说明：RegDeleteTreeW 会跟随子树里的链接，把链接目标（例如只读的策略键）连同内容删掉；
        //       KSword 从不创建注册表链接，子树里出现链接说明内容不是 KSword 写的，整行拒绝，不做任何修改。
        // 传入：key 带 KEY_ENUMERATE_SUB_KEYS；depth 为当前层数；errorOut 接收失败时的错误码。传出：Opened 表示没有链接。
        RegistryChainStatus ScanTreeForLinks(HKEY key, int depth, LSTATUS* errorOut)
        {
            if (depth > kMaxRegistryTreeDepth)
            {
                *errorOut = ERROR_NOT_SUPPORTED;
                return RegistryChainStatus::Failed;
            }
            std::vector<std::wstring> names;
            const LSTATUS enumStatus = EnumerateSubKeyNames(key, &names);
            if (enumStatus != ERROR_SUCCESS)
            {
                *errorOut = enumStatus;
                return RegistryChainStatus::Failed;
            }
            for (const std::wstring& name : names)
            {
                HKEY child = nullptr;
                const RegistryChainStatus status = OpenSubKeyNoLink(key, name, KEY_ENUMERATE_SUB_KEYS, &child, errorOut);
                if (status == RegistryChainStatus::Missing)
                {
                    continue;
                }
                if (status != RegistryChainStatus::Opened)
                {
                    return status;
                }
                const RegistryChainStatus childStatus = ScanTreeForLinks(child, depth + 1, errorOut);
                ::RegCloseKey(child);
                if (childStatus != RegistryChainStatus::Opened)
                {
                    return childStatus;
                }
            }
            return RegistryChainStatus::Opened;
        }

        // DeleteTreeChildren 作用：自下而上删除 key 的全部子键：每个子键相对父句柄不跟随链接打开、确认不是链接，
        //       删完它自己的子键后经它自己的句柄删除；删除期间才出现的链接同样立即停止。
        // 传入：key 带 KEY_ENUMERATE_SUB_KEYS；depth 为当前层数；errorOut 接收失败时的错误码。传出：Opened 表示子键已全部删除。
        RegistryChainStatus DeleteTreeChildren(HKEY key, int depth, LSTATUS* errorOut)
        {
            if (depth > kMaxRegistryTreeDepth)
            {
                *errorOut = ERROR_NOT_SUPPORTED;
                return RegistryChainStatus::Failed;
            }
            std::vector<std::wstring> names;
            const LSTATUS enumStatus = EnumerateSubKeyNames(key, &names);
            if (enumStatus != ERROR_SUCCESS)
            {
                *errorOut = enumStatus;
                return RegistryChainStatus::Failed;
            }
            for (const std::wstring& name : names)
            {
                HKEY child = nullptr;
                RegistryChainStatus status = OpenSubKeyNoLink(key, name, KEY_ENUMERATE_SUB_KEYS | DELETE, &child, errorOut);
                if (status == RegistryChainStatus::Missing)
                {
                    continue;
                }
                if (status != RegistryChainStatus::Opened)
                {
                    return status;
                }
                status = DeleteTreeChildren(child, depth + 1, errorOut);
                if (status == RegistryChainStatus::Opened)
                {
                    const LSTATUS deleteStatus = DeleteRegistryKeyByHandle(child);
                    if (deleteStatus != ERROR_SUCCESS)
                    {
                        *errorOut = deleteStatus;
                        status = RegistryChainStatus::Failed;
                    }
                }
                ::RegCloseKey(child);
                if (status != RegistryChainStatus::Opened)
                {
                    return status;
                }
            }
            return RegistryChainStatus::Opened;
        }

        // DeleteRegistryTree 作用：删除注册表键及其全部子键，从不跟随链接。
        // 处理：逐级不跟随链接打开目标键 → 只读确认整棵子树没有链接（有则整行拒绝、不做修改）
        //       → 自下而上经各自的句柄删除子键 → 最后经目标键自己的句柄删除它。
        ItemResult DeleteRegistryTree(const std::wstring& location, bool elevated)
        {
            HKEY root = nullptr;          // root：HKCU 或 HKLM。
            std::wstring subKey;          // subKey：根下的子键路径。
            ItemResult rejection;         // rejection：检查不通过或未打开时的结果。
            if (!PrepareRegistryItem(location, kTreeMinimumDepth, &root, &subKey, &rejection))
            {
                return rejection;
            }
            HKEY key = nullptr;           // key：目标键本身（带枚举与删除权限）。
            if (!OpenRegistryTarget(root, subKey, KEY_ENUMERATE_SUB_KEYS | DELETE, elevated, &key, &rejection))
            {
                return rejection;
            }

            // 先只读确认子树里没有链接；发现链接时还没有删除任何内容。
            LSTATUS error = ERROR_SUCCESS;
            const RegistryChainStatus scanStatus = ScanTreeForLinks(key, 0, &error);
            if (scanStatus != RegistryChainStatus::Opened)
            {
                ::RegCloseKey(key);
                return scanStatus == RegistryChainStatus::Link
                    ? ItemSkipped(RemoveFailure::IsLink, 0)
                    : RegistryFailed(error, elevated);
            }

            // 再自下而上删除；删除期间才出现链接时已删掉一部分，按失败记录。
            RegistryChainStatus status = DeleteTreeChildren(key, 0, &error);
            if (status == RegistryChainStatus::Opened)
            {
                const LSTATUS deleteStatus = DeleteRegistryKeyByHandle(key);
                if (deleteStatus != ERROR_SUCCESS)
                {
                    error = deleteStatus;
                    status = RegistryChainStatus::Failed;
                }
            }
            ::RegCloseKey(key);
            if (status == RegistryChainStatus::Opened)
            {
                return ItemRemoved();
            }
            if (status == RegistryChainStatus::Link)
            {
                return ItemFailed(RemoveFailure::IsLink, 0);
            }
            return RegistryFailed(error, elevated);
        }

        // DeleteEmptyRegistryKey 作用：空容器键只在子键数与值数都为 0 时删除；检查与删除经同一个不跟随链接打开的句柄。
        ItemResult DeleteEmptyRegistryKey(const std::wstring& location, bool elevated)
        {
            HKEY root = nullptr;
            std::wstring subKey;
            ItemResult rejection;
            if (!PrepareRegistryItem(location, kEmptyKeyMinimumDepth, &root, &subKey, &rejection))
            {
                return rejection;
            }
            HKEY key = nullptr;
            if (!OpenRegistryTarget(root, subKey, DELETE, elevated, &key, &rejection))
            {
                return rejection;
            }

            // 确认已空：RegQueryInfoKeyW 子键数与值数都为 0。
            DWORD subKeyCount = 0;  // subKeyCount：直接子键数。
            DWORD valueCount = 0;   // valueCount：值数。
            LSTATUS status = ::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subKeyCount, nullptr, nullptr, &valueCount, nullptr, nullptr, nullptr, nullptr);
            if (status != ERROR_SUCCESS)
            {
                ::RegCloseKey(key);
                return RegistryFailed(status, elevated);
            }
            if (subKeyCount != 0 || valueCount != 0)
            {
                ::RegCloseKey(key);
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 经同一句柄删除这个空键（期间又有了子键时删除会失败）。
            status = DeleteRegistryKeyByHandle(key);
            ::RegCloseKey(key);
            if (status == ERROR_SUCCESS)
            {
                return ItemRemoved();
            }
            return RegistryFailed(status, elevated);
        }

        // DeleteRegistryValues 作用：删除键下清单列出的值（值名只取自清单），不删键本身。
        // 说明：HKCU\Environment 只有一段，按 kUserEnvironmentMinimumDepth 检查；其余键仍要求至少三段。
        ItemResult DeleteRegistryValues(const std::wstring& location, const std::vector<std::wstring>& valueNames, bool elevated)
        {
            if (valueNames.empty())
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }
            HKEY root = nullptr;
            std::wstring subKey;
            ItemResult rejection;
            // minimumDepth：本键要求的最少段数（环境变量键例外地允许一段）。
            const std::size_t minimumDepth = IsUserEnvironmentKey(location) ? kUserEnvironmentMinimumDepth : kTreeMinimumDepth;
            if (!PrepareRegistryItem(location, minimumDepth, &root, &subKey, &rejection))
            {
                return rejection;
            }

            // 逐级不跟随链接、以设置值权限打开键；键已不在时值自然也不在。
            HKEY key = nullptr;
            if (!OpenRegistryTarget(root, subKey, KEY_SET_VALUE, elevated, &key, &rejection))
            {
                return rejection;
            }

            // firstError：第一个删除失败；值本来不存在算已删除。
            LSTATUS firstError = ERROR_SUCCESS;
            for (const std::wstring& valueName : valueNames)
            {
                const LSTATUS status = ::RegDeleteValueW(key, valueName.c_str());
                if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND && firstError == ERROR_SUCCESS)
                {
                    firstError = status;
                }
            }
            ::RegCloseKey(key);
            return firstError == ERROR_SUCCESS ? ItemRemoved() : RegistryFailed(firstError, elevated);
        }

        // ------------------------------------------------------------
        // 服务、ETW 会话
        // ------------------------------------------------------------

        // DeleteStoppedKswordArkService 作用：只删除名为 KswordARK、已停止且允许 SCM 管理的服务；从不停止服务。
        ItemResult DeleteStoppedKswordArkService(const std::wstring& serviceName, bool elevated)
        {
            if (!::ksword::ark::isKswordArkService(serviceName))
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 存储控制器方式安装时 SCM 不得管理该服务，交给原页面说明。
            const ::ksword::ark::ServiceProfileResult profile = ::ksword::ark::queryServiceProfile();
            if (!profile.scmManagementAllowed())
            {
                return ItemSkipped(RemoveFailure::OwnerPage, static_cast<std::uint32_t>(profile.error));
            }

            // 必须已停止；服务已不存在算已删除。
            ::ks::service::ServiceStatus status;
            std::string errorText;         // errorText：服务层给出的错误说明（本模块不显示，只为满足接口）。
            std::uint32_t errorCode = 0;   // errorCode：服务层给出的 Win32 错误码。
            if (!::ks::service::QueryServiceStatus(serviceName, &status, &errorText, &errorCode))
            {
                if (errorCode == static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST))
                {
                    return ItemRemoved();
                }
                return ItemFailed(FailureForError(static_cast<DWORD>(errorCode), elevated), errorCode);
            }
            if (status.currentState != static_cast<std::uint32_t>(SERVICE_STOPPED))
            {
                return ItemSkipped(RemoveFailure::ServiceRunning, 0);
            }

            // stopFirst = false：服务层还会再核对一次已停止，否则返回 ERROR_BUSY。
            errorText.clear();
            errorCode = 0;
            if (!::ks::service::DeleteServiceByName(serviceName, false, 0, &errorText, &errorCode))
            {
                if (errorCode == static_cast<std::uint32_t>(ERROR_BUSY))
                {
                    return ItemSkipped(RemoveFailure::ServiceRunning, errorCode);
                }
                if (errorCode == static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST))
                {
                    return ItemRemoved();
                }
                return ItemFailed(FailureForError(static_cast<DWORD>(errorCode), elevated), errorCode);
            }
            return ItemRemoved();
        }

        // StopEtwSession 作用：按名称停止一个 ETW 会话；会话已不存在算已停止。
        ItemResult StopEtwSession(const std::wstring& sessionName, bool elevated)
        {
            if (sessionName.empty())
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // buffer：EVENT_TRACE_PROPERTIES 加会话名与日志文件名空间。
            std::vector<unsigned char> buffer(sizeof(EVENT_TRACE_PROPERTIES) + 2 * kEtwNameChars * sizeof(wchar_t), 0);
            EVENT_TRACE_PROPERTIES* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data());
            properties->Wnode.BufferSize = static_cast<ULONG>(buffer.size());
            properties->LoggerNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES));
            properties->LogFileNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + kEtwNameChars * sizeof(wchar_t));

            // ERROR_MORE_DATA：属性缓冲不够但会话已停止，同样算成功。
            const ULONG status = ::ControlTraceW(0, sessionName.c_str(), properties, EVENT_TRACE_CONTROL_STOP);
            if (IsError(status, ERROR_SUCCESS) || IsError(status, ERROR_WMI_INSTANCE_NOT_FOUND) || IsError(status, ERROR_MORE_DATA))
            {
                return ItemRemoved();
            }
            return ItemFailed(FailureForError(status, elevated), static_cast<std::uint32_t>(status));
        }

        // ------------------------------------------------------------
        // 证书
        // ------------------------------------------------------------

        // CertificateLocation：解析后的证书位置。
        struct CertificateLocation
        {
            std::wstring storeName;          // storeName：系统存储名（"MY"、"ROOT" 或 "TRUSTEDPUBLISHER"）。
            std::vector<BYTE> thumbprint;    // thumbprint：20 字节 SHA-1 指纹。
            bool machine = false;            // machine：是否为本机（LocalMachine）存储；本机只允许 ROOT 与 TRUSTEDPUBLISHER。
        };

        // HexValue 作用：返回十六进制字符的值；不是十六进制字符返回 -1。
        int HexValue(wchar_t character)
        {
            if (character >= L'0' && character <= L'9')
            {
                return static_cast<int>(character - L'0');
            }
            const wchar_t upper = static_cast<wchar_t>(std::towupper(character));
            if (upper >= L'A' && upper <= L'F')
            {
                return static_cast<int>(upper - L'A') + 10;
            }
            return -1;
        }

        // ParseCertificateLocation 作用：解析 "CurrentUser\<My|Root|TrustedPublisher>\<40 位指纹>"，
        //       或 "LocalMachine\<Root|TrustedPublisher>\<指纹>"（只用于构建脚本导入的驱动测试证书，删除需要管理员）。
        // 传入：location 为重新检查得到的规范位置；parsed 为输出。传出：格式与存储名都在白名单内返回 true。
        bool ParseCertificateLocation(const std::wstring& location, CertificateLocation* parsed)
        {
            // userPrefix / machinePrefix：两种存储位置前缀；prefixLength：识别出的前缀长度。
            const std::wstring userPrefix = L"CurrentUser\\";
            const std::wstring machinePrefix = L"LocalMachine\\";
            std::size_t prefixLength = 0;
            if (location.size() > userPrefix.size()
                && ::_wcsnicmp(location.c_str(), userPrefix.c_str(), userPrefix.size()) == 0)
            {
                prefixLength = userPrefix.size();
                parsed->machine = false;
            }
            else if (location.size() > machinePrefix.size()
                && ::_wcsnicmp(location.c_str(), machinePrefix.c_str(), machinePrefix.size()) == 0)
            {
                prefixLength = machinePrefix.size();
                parsed->machine = true;
            }
            else
            {
                return false;
            }

            // rest：存储名与指纹，形如 "My\ABCD..."。
            const std::wstring rest = location.substr(prefixLength);
            const std::size_t separator = rest.find(L'\\');
            if (separator == std::wstring::npos)
            {
                return false;
            }
            const std::wstring store = rest.substr(0, separator);
            const std::wstring hex = rest.substr(separator + 1);
            // 存储白名单：当前用户 MY / ROOT / TRUSTEDPUBLISHER；本机只允许 ROOT 与 TRUSTEDPUBLISHER（从不碰本机个人存储）。
            if (!parsed->machine && ::_wcsicmp(store.c_str(), L"MY") == 0)
            {
                parsed->storeName = L"MY";
            }
            else if (::_wcsicmp(store.c_str(), L"ROOT") == 0)
            {
                parsed->storeName = L"ROOT";
            }
            else if (::_wcsicmp(store.c_str(), L"TRUSTEDPUBLISHER") == 0)
            {
                parsed->storeName = L"TRUSTEDPUBLISHER";
            }
            else
            {
                return false;
            }

            // 指纹：恰好 40 个十六进制字符。
            if (hex.size() != 40)
            {
                return false;
            }
            parsed->thumbprint.clear();
            for (std::size_t index = 0; index < hex.size(); index += 2)
            {
                const int high = HexValue(hex[index]);
                const int low = HexValue(hex[index + 1]);
                if (high < 0 || low < 0)
                {
                    return false;
                }
                parsed->thumbprint.push_back(static_cast<BYTE>((high << 4) | low));
            }
            return true;
        }

        // OpenCurrentUserStore 作用：打开当前用户自己的物理证书存储（"<存储>\.Default"）。
        // 说明：当前用户的逻辑存储 Root 还会列出本机（LocalMachine）的受信任根证书，按指纹删除时可能删到全机的信任；
        //       只开 .Default 物理存储，检查与删除都只涉及当前用户自己写入的证书。
        // 传入：storeName 为 "MY" 或 "ROOT"；readOnly 为是否只读。传出：句柄或 nullptr。
        HCERTSTORE OpenCurrentUserStore(const std::wstring& storeName, bool readOnly)
        {
            DWORD flags = static_cast<DWORD>(CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG);
            if (readOnly)
            {
                flags |= static_cast<DWORD>(CERT_STORE_READONLY_FLAG);
            }
            // physicalName：系统存储名与物理存储名，用反斜杠分隔。
            const std::wstring physicalName = storeName + L"\\.Default";
            return ::CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, flags, physicalName.c_str());
        }

        // OpenLocalMachineStore 作用：打开本机的物理证书存储（"<存储>\.Default"），只用于删除驱动测试证书。
        // 说明：只开 .Default 物理存储，不涉及组策略或企业分发的证书；可写打开需要管理员，未提权时由调用方按需管理员处理。
        // 传入：storeName 为 "ROOT" 或 "TRUSTEDPUBLISHER"；readOnly 为是否只读。传出：句柄或 nullptr。
        HCERTSTORE OpenLocalMachineStore(const std::wstring& storeName, bool readOnly)
        {
            DWORD flags = static_cast<DWORD>(CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG);
            if (readOnly)
            {
                flags |= static_cast<DWORD>(CERT_STORE_READONLY_FLAG);
            }
            // physicalName：系统存储名与物理存储名，用反斜杠分隔。
            const std::wstring physicalName = storeName + L"\\.Default";
            return ::CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, flags, physicalName.c_str());
        }

        // FindByThumbprint 作用：在存储里按 SHA-1 指纹查找证书。传出：证书上下文（调用方释放）或 nullptr。
        PCCERT_CONTEXT FindByThumbprint(HCERTSTORE store, const std::vector<BYTE>& thumbprint)
        {
            // hashBytes：指纹副本；CRYPT_HASH_BLOB 需要可写指针。
            std::vector<BYTE> hashBytes = thumbprint;
            CRYPT_HASH_BLOB hashBlob{};
            hashBlob.cbData = static_cast<DWORD>(hashBytes.size());
            hashBlob.pbData = hashBytes.data();
            return ::CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hashBlob, nullptr);
        }

        // CertificateExistsInStore 作用：只读判断某存储里是否有该指纹的证书。
        bool CertificateExistsInStore(const std::wstring& storeName, const std::vector<BYTE>& thumbprint)
        {
            HCERTSTORE store = OpenCurrentUserStore(storeName, true);
            if (store == nullptr)
            {
                return false;
            }
            PCCERT_CONTEXT context = FindByThumbprint(store, thumbprint);
            const bool exists = context != nullptr;
            if (context != nullptr)
            {
                ::CertFreeCertificateContext(context);
            }
            ::CertCloseStore(store, 0);
            return exists;
        }

        // ReadKeyProvInfo 作用：读取证书关联的私钥信息（CRYPT_KEY_PROV_INFO 及其字符串，指针指向同一缓冲区）。
        std::vector<BYTE> ReadKeyProvInfo(PCCERT_CONTEXT context)
        {
            DWORD size = 0;
            if (::CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size) == FALSE
                || size < sizeof(CRYPT_KEY_PROV_INFO))
            {
                return std::vector<BYTE>();
            }
            std::vector<BYTE> buffer(size, 0);
            if (::CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, buffer.data(), &size) == FALSE)
            {
                return std::vector<BYTE>();
            }
            return buffer;
        }

        // DeleteCngKey 作用：删除 CNG 私钥。传入：info 为私钥信息。传出：0 表示成功或已不存在，否则为错误码。
        std::uint32_t DeleteCngKey(const CRYPT_KEY_PROV_INFO& info)
        {
            NCRYPT_PROV_HANDLE provider = 0;
            SECURITY_STATUS status = ::NCryptOpenStorageProvider(&provider, info.pwszProvName, 0);
            if (status != ERROR_SUCCESS)
            {
                return static_cast<std::uint32_t>(status);
            }

            // openFlags：静默打开；机器密钥集要带机器标志。
            const bool machineKey = (info.dwFlags & static_cast<DWORD>(CRYPT_MACHINE_KEYSET)) != 0;
            const DWORD openFlags = static_cast<DWORD>(NCRYPT_SILENT_FLAG) | (machineKey ? static_cast<DWORD>(NCRYPT_MACHINE_KEY_FLAG) : 0u);
            // legacySpec：旧式密钥类型；CNG 原生密钥（含 CERT_NCRYPT_KEY_SPEC）按 0 打开。
            const bool legacyKey = info.dwKeySpec == static_cast<DWORD>(AT_KEYEXCHANGE) || info.dwKeySpec == static_cast<DWORD>(AT_SIGNATURE);
            const DWORD legacySpec = legacyKey ? info.dwKeySpec : 0u;
            NCRYPT_KEY_HANDLE key = 0;
            status = ::NCryptOpenKey(provider, &key, info.pwszContainerName, legacySpec, openFlags);
            if (status == NTE_BAD_KEYSET && legacySpec != 0)
            {
                // 按 CNG 原生密钥再试一次。
                status = ::NCryptOpenKey(provider, &key, info.pwszContainerName, 0, openFlags);
            }
            if (status == NTE_BAD_KEYSET)
            {
                (void)::NCryptFreeObject(provider);
                return 0;
            }
            if (status == ERROR_SUCCESS)
            {
                // 成功时 NCryptDeleteKey 会释放 key；失败时由这里释放。
                status = ::NCryptDeleteKey(key, NCRYPT_SILENT_FLAG);
                if (status != ERROR_SUCCESS)
                {
                    (void)::NCryptFreeObject(key);
                }
            }
            (void)::NCryptFreeObject(provider);
            return status == ERROR_SUCCESS ? 0 : static_cast<std::uint32_t>(status);
        }

        // DeleteCapiKey 作用：删除 CSP 私钥容器。传出：0 表示成功或已不存在，否则为错误码。
        std::uint32_t DeleteCapiKey(const CRYPT_KEY_PROV_INFO& info)
        {
            HCRYPTPROV provider = 0;
            const bool machineKey = (info.dwFlags & static_cast<DWORD>(CRYPT_MACHINE_KEYSET)) != 0;
            const DWORD flags = static_cast<DWORD>(CRYPT_DELETEKEYSET | CRYPT_SILENT)
                | (machineKey ? static_cast<DWORD>(CRYPT_MACHINE_KEYSET) : 0u);
            if (::CryptAcquireContextW(&provider, info.pwszContainerName, info.pwszProvName, info.dwProvType, flags) != FALSE)
            {
                return 0;
            }
            const DWORD error = ::GetLastError();
            return IsError(error, NTE_BAD_KEYSET) ? 0 : static_cast<std::uint32_t>(error);
        }

        // SameOptionalText 作用：不区分大小写比较两个可能为空的宽字符串；任一为空时只有两者都为空才相同。
        bool SameOptionalText(const wchar_t* left, const wchar_t* right)
        {
            if (left == nullptr || right == nullptr)
            {
                return left == right;
            }
            return ::_wcsicmp(left, right) == 0;
        }

        // IsUserSoftwareKey 作用：判断私钥是否位于当前用户的微软软件密钥提供程序里（KSword 生成的证书只会是这种）。
        // 说明：机器密钥集、智能卡与 TPM 等提供程序上的私钥不是 KSword 建的，删除证书时一律保留。
        // 传入：info 为证书的 CRYPT_KEY_PROV_INFO。传出：是当前用户软件私钥返回 true。
        bool IsUserSoftwareKey(const CRYPT_KEY_PROV_INFO& info)
        {
            if ((info.dwFlags & static_cast<DWORD>(CRYPT_MACHINE_KEYSET)) != 0 || info.pwszProvName == nullptr)
            {
                return false;
            }
            const wchar_t* const providers[] = {
                MS_KEY_STORAGE_PROVIDER,
                MS_ENHANCED_PROV_W,
                MS_STRONG_PROV_W,
                MS_DEF_PROV_W,
                MS_ENH_RSA_AES_PROV_W,
                MS_DEF_RSA_SCHANNEL_PROV_W,
            };
            for (const wchar_t* provider : providers)
            {
                if (::_wcsicmp(info.pwszProvName, provider) == 0)
                {
                    return true;
                }
            }
            return false;
        }

        // KeyContainerShared 作用：判断当前用户 My 存储里是否还有别的证书引用同一个私钥容器（同一提供程序、同一容器名）。
        // 说明：续订时沿用旧密钥的证书共用容器，删掉容器会让另一张证书失去私钥；无法确认时按共用处理，保留私钥。
        // 传入：info 为要删除的私钥信息；thumbprint 为被删证书的指纹（同指纹的副本不算别的证书）。传出：共用返回 true。
        bool KeyContainerShared(const CRYPT_KEY_PROV_INFO& info, const std::vector<BYTE>& thumbprint)
        {
            HCERTSTORE store = OpenCurrentUserStore(L"MY", true);
            if (store == nullptr)
            {
                return !IsError(::GetLastError(), ERROR_FILE_NOT_FOUND);
            }
            // shared：是否找到共用容器的别的证书；certificate：枚举游标（提前结束时另行释放）。
            bool shared = false;
            PCCERT_CONTEXT certificate = nullptr;
            while (!shared && (certificate = ::CertEnumCertificatesInStore(store, certificate)) != nullptr)
            {
                // 同指纹的证书是被删证书本身，跳过。
                BYTE hash[20] = {};
                DWORD hashSize = static_cast<DWORD>(sizeof(hash));
                if (::CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, hash, &hashSize) != FALSE
                    && hashSize == thumbprint.size() && std::memcmp(hash, thumbprint.data(), hashSize) == 0)
                {
                    continue;
                }
                const std::vector<BYTE> otherBuffer = ReadKeyProvInfo(certificate);
                if (otherBuffer.empty())
                {
                    continue;
                }
                const CRYPT_KEY_PROV_INFO* other = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(otherBuffer.data());
                shared = SameOptionalText(other->pwszContainerName, info.pwszContainerName)
                    && SameOptionalText(other->pwszProvName, info.pwszProvName);
            }
            if (certificate != nullptr)
            {
                ::CertFreeCertificateContext(certificate);
            }
            ::CertCloseStore(store, 0);
            return shared;
        }

        // DeletePrivateKey 作用：按私钥信息选择 CNG（dwProvType 为 0）或 CSP 删除私钥。
        std::uint32_t DeletePrivateKey(const std::vector<BYTE>& keyInfoBuffer)
        {
            const CRYPT_KEY_PROV_INFO* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(keyInfoBuffer.data());
            if (info->pwszContainerName == nullptr || info->pwszContainerName[0] == L'\0')
            {
                return 0;
            }
            return info->dwProvType == 0 ? DeleteCngKey(*info) : DeleteCapiKey(*info);
        }

        // DeleteCertificate 作用：按指纹删除证书，成功后删除它的私钥。
        // 说明：先删证书再删私钥，用户拒绝受信任根证书的系统确认时私钥保持不动；
        //       Root 存储里的副本若在 My 里还有同指纹证书，私钥归 My 那张，不在这里删。
        ItemResult DeleteCertificate(const std::wstring& location, bool elevated)
        {
            CertificateLocation parsed;
            if (!ParseCertificateLocation(location, &parsed))
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 以可写方式打开已有存储（本机存储需要管理员）；存储不存在时证书自然也不存在。
            HCERTSTORE store = parsed.machine
                ? OpenLocalMachineStore(parsed.storeName, false)
                : OpenCurrentUserStore(parsed.storeName, false);
            if (store == nullptr)
            {
                const DWORD error = ::GetLastError();
                if (IsError(error, ERROR_FILE_NOT_FOUND))
                {
                    return ItemRemoved();
                }
                return ItemFailed(FailureForError(error, elevated), static_cast<std::uint32_t>(error));
            }
            PCCERT_CONTEXT context = FindByThumbprint(store, parsed.thumbprint);
            if (context == nullptr)
            {
                ::CertCloseStore(store, 0);
                return ItemRemoved();
            }

            // keyInfo：删除证书前读出的私钥信息；deleteKey：是否随证书删除私钥；keepForeignKey：私钥不是 KSword 会建的那种，保留并记为残留。
            // 本机存储里只登记了不带私钥的驱动测试证书，即使读到私钥信息也从不删（那不是当前用户的私钥）。
            const std::vector<BYTE> keyInfo = ReadKeyProvInfo(context);
            bool deleteKey = !keyInfo.empty() && !parsed.machine;
            bool keepForeignKey = false;
            if (deleteKey && parsed.storeName == L"ROOT" && CertificateExistsInStore(L"MY", parsed.thumbprint))
            {
                deleteKey = false;
            }
            if (deleteKey)
            {
                const CRYPT_KEY_PROV_INFO* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(keyInfo.data());
                if (!IsUserSoftwareKey(*info))
                {
                    // 机器密钥集或硬件提供程序上的私钥：不删，结果里如实记为私钥未删除。
                    deleteKey = false;
                    keepForeignKey = true;
                }
                else if (KeyContainerShared(*info, parsed.thumbprint))
                {
                    // 还有别的证书在用同一个私钥：私钥归那张证书，不删。
                    deleteKey = false;
                }
            }

            // CertDeleteCertificateFromStore 总会释放传入的上下文，所以传副本，原上下文另行释放。
            const BOOL deleted = ::CertDeleteCertificateFromStore(::CertDuplicateCertificateContext(context));
            const DWORD deleteError = deleted != FALSE ? static_cast<DWORD>(ERROR_SUCCESS) : ::GetLastError();
            ::CertFreeCertificateContext(context);
            ::CertCloseStore(store, 0);
            if (deleted == FALSE)
            {
                return ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(deleteError));
            }

            // 证书已删；私钥删除失败或按规则保留了外来私钥时记为残留。
            ItemResult result = ItemRemoved();
            if (keepForeignKey)
            {
                result.residue = true;
                result.failure = RemoveFailure::Win32Error;
                result.errorCode = static_cast<std::uint32_t>(NTE_PERM);
            }
            if (deleteKey)
            {
                const std::uint32_t keyError = DeletePrivateKey(keyInfo);
                if (keyError != 0)
                {
                    result.residue = true;
                    result.failure = RemoveFailure::Win32Error;
                    result.errorCode = keyError;
                }
            }
            return result;
        }

        // ------------------------------------------------------------
        // 目标处理
        // ------------------------------------------------------------

        // MakeOutcome 作用：生成一个目标的初始回执（复制 entryId、instanceKey、location）。
        RemoveOutcome MakeOutcome(const RemoveTarget& target)
        {
            RemoveOutcome outcome;
            outcome.entryId = target.entryId;
            outcome.instanceKey = target.instanceKey;
            outcome.location = target.location;
            return outcome;
        }

        // SkipOutcome 作用：把回执写成“跳过、未做修改”。传入：failure 为原因；errorCode 为错误码。
        RemoveOutcome SkipOutcome(RemoveOutcome outcome, const RemoveTarget& target, RemoveFailure failure, std::uint32_t errorCode)
        {
            outcome.status = RemoveStatus::Skipped;
            outcome.failure = failure;
            outcome.errorCode = errorCode;
            outcome.failedItems = static_cast<std::uint32_t>(target.items.size());
            return outcome;
        }

        // FindRow 作用：在复核结果里找实例键相同的行（不区分大小写）。传出：行指针或 nullptr。
        const ScanRow* FindRow(const std::vector<ScanRow>& rows, const std::wstring& instanceKey)
        {
            for (const ScanRow& row : rows)
            {
                const bool bothEmpty = row.instanceKey.empty() && instanceKey.empty();
                if (bothEmpty || (!row.instanceKey.empty() && !instanceKey.empty() && SameLocation(row.instanceKey, instanceKey)))
                {
                    return &row;
                }
            }
            return nullptr;
        }

        // AllRowsNotFound 作用：复核结果是否全部为“未发现”（或没有行）。
        bool AllRowsNotFound(const std::vector<ScanRow>& rows)
        {
            for (const ScanRow& row : rows)
            {
                if (row.state != RowState::NotFound)
                {
                    return false;
                }
            }
            return true;
        }

        // AllItemsInsideDirectory 作用：判断目标的全部子项是否都严格位于某目录之下（例如主程序目录）。
        // 传入：items 为目标子项；directory 为目录。传出：子项非空且全部位于其下返回 true；注册表位置等一律返回 false。
        bool AllItemsInsideDirectory(const std::vector<std::wstring>& items, const std::wstring& directory)
        {
            if (items.empty() || directory.empty())
            {
                return false;
            }
            for (const std::wstring& item : items)
            {
                if (!IsBelowDirectory(item, directory))
                {
                    return false;
                }
            }
            return true;
        }

        // MatchTargetItems 作用：目标的每个子项都必须落在复核行的 items 里；输出复核行里对应的那份写法（去重）。
        // 说明：登记退出时删除后，文件或目录可能在退出前已被正常清理（或已在页面上删掉）；
        //       这类子项不在重新生成的集合里且确实已不存在，按已删除计入 vanished，继续处理其余子项；
        //       仍然存在却不在集合里的子项说明位置已变化，整行放弃；
        //       到所属根之间有重解析点（上级被换成链接，数据可能只是被移走或重定向）或不在允许根之内的子项，
        //       即使按路径找不到也不算已删除，同样整行放弃。
        // 传入：locate 为根目录集合；fileSystem 为本行是否文件系统单元（只有文件系统子项能按路径复查是否还在）；
        //       vanished 为已不存在的子项数输出。
        bool MatchTargetItems(const LocateContext& locate, const RemoveTarget& target, const ScanRow& row, bool fileSystem,
            std::vector<std::wstring>* operands, std::uint32_t* vanished)
        {
            if (target.items.empty())
            {
                return false;
            }
            for (const std::wstring& wanted : target.items)
            {
                // regenerated：重新生成的位置集合里与 wanted 相同的那一项。
                const std::wstring* regenerated = nullptr;
                for (const std::wstring& candidate : row.items)
                {
                    if (!candidate.empty() && SameLocation(candidate, wanted))
                    {
                        regenerated = &candidate;
                        break;
                    }
                }
                if (regenerated == nullptr)
                {
                    // 已不存在的文件或目录按已删除计数；路径写法不安全、不在允许根之内，
                    // 或到根之间有重解析点（无法确认是被删除而不是被重定向）的一律按位置已变化处理。
                    const bool plainLocation = fileSystem
                        && !IsUnsafeFileSystemPath(wanted)
                        && IsInsideAllowedRoot(locate, wanted)
                        && !HasReparsePointOnPath(locate, wanted);
                    if (plainLocation && !FileSystemItemExists(wanted))
                    {
                        ++(*vanished);
                        continue;
                    }
                    return false;
                }
                bool duplicate = false;
                for (const std::wstring& existing : *operands)
                {
                    duplicate = duplicate || SameLocation(existing, *regenerated);
                }
                if (!duplicate)
                {
                    operands->push_back(*regenerated);
                }
            }
            return true;
        }

        // IsEligible 作用：判断复核行现在能否删除。
        // 规则：交互删除用 IsRemovableNow；退出阶段允许“可删除”与“退出时删除”，且状态为存在、子项非空。
        bool IsEligible(const ScanRow& row, bool exitPhase)
        {
            if (!exitPhase)
            {
                return IsRemovableNow(row);
            }
            const bool handlingAllowed = row.handling == Handling::Deletable || row.handling == Handling::ExitOnly;
            const bool stateAllowed = row.state == RowState::Exists || row.state == RowState::QueuedForExit;
            return handlingAllowed && stateAllowed && !row.items.empty();
        }

        // FailureForRow 作用：不能删除时按复核行的状态与处理方式给出跳过原因。
        RemoveFailure FailureForRow(const ScanRow& row, bool elevated)
        {
            if (row.state == RowState::NotFound)
            {
                return RemoveFailure::NoLongerExists;
            }
            if (row.state == RowState::IsLink)
            {
                return RemoveFailure::IsLink;
            }
            // 复核时读不到：先按读取错误给原因（检查流程会把这类行改成“仅查看”，不能说成“需在原页面处理”）；
            // 清单本来就交原页面的条目保持原页面原因。
            if (row.state == RowState::Unreadable && row.handling != Handling::OwnerPage)
            {
                // needsAdmin：未提权时被拒绝访问，或检查流程已标为需管理员。
                const bool needsAdmin = FailureForError(static_cast<DWORD>(row.errorCode), elevated) == RemoveFailure::NeedsAdmin
                    || row.reason == HandlingReason::NeedsAdmin;
                return needsAdmin ? RemoveFailure::NeedsAdmin : RemoveFailure::Win32Error;
            }
            if (row.handling == Handling::OwnerPage || row.handling == Handling::ViewOnly || row.state == RowState::CannotCheck)
            {
                return RemoveFailure::OwnerPage;
            }
            switch (row.handling)
            {
            case Handling::Deletable:
                return row.items.empty() ? RemoveFailure::NoLongerExists : RemoveFailure::InUse;
            case Handling::ExitOnly:
                return RemoveFailure::ExitOnly;
            case Handling::CloseAppFirst:
                return RemoveFailure::ProcessRunning;
            case Handling::AfterRestart:
                return RemoveFailure::AfterRestart;
            case Handling::OwnerPage:
                return RemoveFailure::OwnerPage;
            case Handling::ViewOnly:
                return RemoveFailure::OwnerPage;
            case Handling::NeedsAdmin:
                return RemoveFailure::NeedsAdmin;
            default:
                return RemoveFailure::OwnerPage;
            }
        }

        // QueryProcessCommandLine 作用：读取另一个进程的命令行（NtQueryInformationProcess 的 ProcessCommandLineInformation）。
        // 传入：pid 为进程 ID。传出：命令行；读不到（权限不足、进程已退出、系统不支持）时返回空串。
        std::wstring QueryProcessCommandLine(std::uint32_t pid)
        {
            // QueryInformationFunction：ntdll 导出的进程信息查询函数原型；kCommandLineClass：ProcessCommandLineInformation 编号。
            using QueryInformationFunction = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            constexpr ULONG kCommandLineClass = 60;
            // kMaxCommandLineBytes：命令行缓冲上限（Windows 命令行最长 32767 个字符）。
            constexpr ULONG kMaxCommandLineBytes = 0x20000;

            const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
            if (ntdll == nullptr)
            {
                return std::wstring();
            }
            const FARPROC queryAddress = ::GetProcAddress(ntdll, "NtQueryInformationProcess");
            if (queryAddress == nullptr)
            {
                return std::wstring();
            }
            QueryInformationFunction query = nullptr;
            static_assert(sizeof(query) == sizeof(queryAddress));
            std::memcpy(&query, &queryAddress, sizeof(query));

            const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
            if (process == nullptr)
            {
                return std::wstring();
            }
            // 先探测所需长度，再按长度分配并读取。
            ULONG required = 0;
            (void)query(process, kCommandLineClass, nullptr, 0, &required);
            std::wstring commandLine;
            if (required > 0 && required <= kMaxCommandLineBytes)
            {
                // buffer：结果缓冲，开头是 UNICODE_STRING（长度、最大长度、指向本缓冲内部的文字指针）。
                std::vector<BYTE> buffer(required, 0);
                ULONG returned = 0;
                const LONG status = query(process, kCommandLineClass, buffer.data(), required, &returned);
                // UnicodeStringView：与 UNICODE_STRING 同布局的只读视图。
                struct UnicodeStringView
                {
                    USHORT length;         // length：文字字节数（不含结尾空字符）。
                    USHORT maximumLength;  // maximumLength：缓冲字节数。
                    PWSTR text;            // text：文字指针。
                };
                if (status >= 0 && buffer.size() >= sizeof(UnicodeStringView))
                {
                    UnicodeStringView view{};
                    std::memcpy(&view, buffer.data(), sizeof(view));
                    // 文字必须完整落在缓冲之内，否则不信任返回值。
                    const std::uintptr_t begin = reinterpret_cast<std::uintptr_t>(buffer.data());
                    const std::uintptr_t textAddress = reinterpret_cast<std::uintptr_t>(view.text);
                    const bool inside = view.text != nullptr
                        && textAddress >= begin + sizeof(UnicodeStringView)
                        && textAddress + view.length <= begin + buffer.size()
                        && (view.length % sizeof(wchar_t)) == 0;
                    if (inside)
                    {
                        commandLine.assign(view.text, view.length / sizeof(wchar_t));
                    }
                }
            }
            ::CloseHandle(process);
            return commandLine;
        }

        // IsRestartSuccessorOf 作用：判断进程是否为正在等待本进程退出的重启接力实例。
        // 说明：提权、缩放、语言等协调重启会先启动接替实例再退出本进程；接替实例带
        //       “--ksword-crash-restart-wait-pid <本进程 PID>”，在本进程退出前不读取任何设置、不生成缓存，
        //       所以退出时删除不必因它跳过。
        // 传入：pid 为候选进程；selfPid 为本进程 PID。传出：命令行里明确在等待本进程时返回 true；读不到命令行返回 false。
        bool IsRestartSuccessorOf(std::uint32_t pid, std::uint32_t selfPid)
        {
            const std::wstring commandLine = QueryProcessCommandLine(pid);
            if (commandLine.empty() || selfPid == 0)
            {
                return false;
            }
            int argumentCount = 0;
            LPWSTR* arguments = ::CommandLineToArgvW(commandLine.c_str(), &argumentCount);
            if (arguments == nullptr)
            {
                return false;
            }
            // waiting：是否找到等待本进程 PID 的参数对。
            bool waiting = false;
            for (int index = 1; index + 1 < argumentCount && !waiting; ++index)
            {
                if (::_wcsicmp(arguments[index], L"--ksword-crash-restart-wait-pid") != 0)
                {
                    continue;
                }
                // value / end：等待的 PID（与重启方一致，接受十进制与 0x 十六进制）及解析停止位置。
                wchar_t* end = nullptr;
                const unsigned long long value = std::wcstoull(arguments[index + 1], &end, 0);
                const bool numeric = end != nullptr && end != arguments[index + 1] && *end == L'\0';
                waiting = numeric && value == static_cast<unsigned long long>(selfPid);
            }
            ::LocalFree(arguments);
            return waiting;
        }

        // RemovalMatchesUnit 作用：本页只用与单元相符的删除方法；计划任务、防火墙、系统值从不在此删除。
        bool RemovalMatchesUnit(UnitKind unit, Removal removal)
        {
            switch (unit)
            {
            case UnitKind::File:
            case UnitKind::Directory:
            case UnitKind::FileSet:
                return removal == Removal::Recycle;
            case UnitKind::RegistryKey:
                return removal == Removal::DeleteKey;
            case UnitKind::RegistryValue:
                return removal == Removal::DeleteValues;
            case UnitKind::Service:
                return removal == Removal::DeleteStoppedService;
            case UnitKind::Certificate:
                return removal == Removal::DeleteCertificate;
            case UnitKind::EtwSession:
                return removal == Removal::StopSession;
            case UnitKind::ScheduledTask:
            case UnitKind::FirewallRule:
            case UnitKind::SystemValue:
                return false;
            default:
                return false;
            }
        }

        // ApplyItemResult 作用：把一个子项结果累加进回执。传入：attempted 为“真正尝试过”的计数。
        void ApplyItemResult(const ItemResult& result, RemoveOutcome* outcome, std::uint32_t* attempted)
        {
            if (result.attempted)
            {
                ++(*attempted);
            }
            const bool failedPart = !result.removed || result.residue;
            if (result.removed)
            {
                ++outcome->removedItems;
                outcome->recycledItems += result.recycled ? 1u : 0u;
                outcome->permanentItems += result.permanent ? 1u : 0u;
            }
            if (failedPart)
            {
                ++outcome->failedItems;
                if (outcome->failure == RemoveFailure::None)
                {
                    outcome->failure = result.failure == RemoveFailure::None ? RemoveFailure::Win32Error : result.failure;
                    outcome->errorCode = result.errorCode;
                }
            }
        }

        // RecyclePinned 作用：先固定每个子项到所属根之间的各级上级目录，再交给 Shell 回收；固定失败的子项不交给 Shell。
        // 说明：固定期间这些目录不能被改名、删除，Shell 按路径解析一定经过检查过的同一批目录；
        //       Shell 完成后立即释放，之后的空上级清理才能删除这些目录。
        // 传入：session 为共用环境；operands 为已通过检查的子项。传出：与 operands 对齐的子项结果。
        std::vector<ItemResult> RecyclePinned(const RemoveSession& session, const std::vector<std::wstring>& operands)
        {
            const RemoveOptions& options = *session.options;
            // results：默认全部失败；pins：所有子项共用的上级目录句柄（同一目录只持有一个句柄；
            // 某个子项固定失败时它本次打开的句柄立即关闭，不影响其它子项在 Shell 删除前的复核）。
            std::vector<ItemResult> results(operands.size(), ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(E_UNEXPECTED)));
            DirectoryPins pins;
            // pinnedPaths / pinnedIndexes：上级已固定、要交给 Shell 的子项及其在 operands 里的序号。
            std::vector<std::wstring> pinnedPaths;
            std::vector<std::size_t> pinnedIndexes;
            for (std::size_t index = 0; index < operands.size(); ++index)
            {
                DWORD pinError = ERROR_SUCCESS;
                const PinStatus status = pins.pinParents(session.locate, operands[index], &pinError);
                switch (status)
                {
                case PinStatus::Pinned:
                    pinnedPaths.push_back(operands[index]);
                    pinnedIndexes.push_back(index);
                    break;
                case PinStatus::Missing:
                    // 某一级上级已不存在：按原路径复查确实不在才算已删除。
                    results[index] = FileSystemItemExists(operands[index])
                        ? ItemSkipped(RemoveFailure::LocationChanged, static_cast<std::uint32_t>(pinError))
                        : ItemRemoved();
                    break;
                case PinStatus::Link:
                    results[index] = ItemSkipped(RemoveFailure::IsLink, 0);
                    break;
                case PinStatus::Failed:
                default:
                    results[index] = ItemSkipped(FailureForError(pinError, options.elevated), static_cast<std::uint32_t>(pinError));
                    break;
                }
            }

            // 只把上级已固定的子项交给 Shell；Shell 删除每项前还会经句柄复核一次上级目录。
            if (!pinnedPaths.empty())
            {
                const std::vector<ItemResult> recycled = RecycleFileSystemItems(pinnedPaths, options.owner, options.elevated,
                    options.exitPhase, options.deadlineTick, &pins);
                for (std::size_t position = 0; position < pinnedIndexes.size() && position < recycled.size(); ++position)
                {
                    results[pinnedIndexes[position]] = recycled[position];
                }
            }
            pins.release();
            return results;
        }

        // DeleteOperands 作用：按单元删除已复核的子项，并对删掉的文件与注册表键清理确认已空的上级。
        // 传入：session 为共用环境；entry 为清单定义；row 为复核行；operands 为重新生成的子项；outcome 为回执。
        // 传出：真正尝试删除的子项数。
        std::uint32_t DeleteOperands(const RemoveSession& session, const EntryDef& entry, const ScanRow& row,
            const std::vector<std::wstring>& operands, RemoveOutcome* outcome)
        {
            const RemoveOptions& options = *session.options;
            const bool elevated = options.elevated;
            // emptyOnly：空容器条目只在确认为空时删除（目录固定上级后以句柄删除、键核对子键数与值数）。
            const bool emptyOnly = entry.validator == ValidatorId::EmptyContainer;
            std::uint32_t attempted = 0;

            // results：与 operands 对齐的子项结果。
            std::vector<ItemResult> results;
            results.reserve(operands.size());
            if (IsFileSystemUnit(row.unit) && !emptyOnly)
            {
                results = RecyclePinned(session, operands);
            }
            else
            {
                // valueNames：注册表值单元要删的值名，只取自清单。
                const std::vector<std::wstring> valueNames = row.unit == UnitKind::RegistryValue
                    ? SplitList(entry.valueNames) : std::vector<std::wstring>();
                for (const std::wstring& operand : operands)
                {
                    switch (row.unit)
                    {
                    case UnitKind::File:
                    case UnitKind::Directory:
                    case UnitKind::FileSet:
                        results.push_back(RemoveEmptyDirectory(session.locate, operand, elevated));
                        break;
                    case UnitKind::RegistryKey:
                        results.push_back(emptyOnly ? DeleteEmptyRegistryKey(operand, elevated) : DeleteRegistryTree(operand, elevated));
                        break;
                    case UnitKind::RegistryValue:
                        results.push_back(DeleteRegistryValues(operand, valueNames, elevated));
                        break;
                    case UnitKind::Service:
                        results.push_back(DeleteStoppedKswordArkService(operand, elevated));
                        break;
                    case UnitKind::Certificate:
                        results.push_back(DeleteCertificate(operand, elevated));
                        break;
                    case UnitKind::EtwSession:
                        results.push_back(StopEtwSession(operand, elevated));
                        break;
                    default:
                        results.push_back(ItemSkipped(RemoveFailure::OwnerPage, 0));
                        break;
                    }
                }
            }

            // 累加结果；删掉的文件与注册表键向上清理确认已空的父级（只在允许根之内）。
            const bool cleanParents = IsFileSystemUnit(row.unit) || row.unit == UnitKind::RegistryKey;
            // environmentChanged：本次是否删掉了 HKCU\Environment 下的值（需要通知各窗口重新读取环境变量）。
            bool environmentChanged = false;
            for (std::size_t index = 0; index < results.size() && index < operands.size(); ++index)
            {
                ApplyItemResult(results[index], outcome, &attempted);
                if (cleanParents && results[index].removed)
                {
                    RemoveEmptyParents(session.locate, operands[index]);
                }
                if (row.unit == UnitKind::RegistryValue && results[index].removed && IsUserEnvironmentKey(operands[index]))
                {
                    environmentChanged = true;
                }
            }
            // 交互删除时广播环境变量已变化；退出阶段不广播，避免在 10 秒上限内等待无响应的窗口。
            if (environmentChanged && !options.exitPhase)
            {
                NotifyEnvironmentChanged();
            }
            return attempted;
        }

        // FinalizeOutcome 作用：按子项计数给出删除结论。
        void FinalizeOutcome(std::uint32_t attempted, RemoveOutcome* outcome)
        {
            if (outcome->removedItems > 0)
            {
                outcome->status = outcome->failedItems == 0 ? RemoveStatus::Removed : RemoveStatus::PartlyRemoved;
                if (outcome->status == RemoveStatus::Removed)
                {
                    outcome->failure = RemoveFailure::None;
                    outcome->errorCode = 0;
                }
                return;
            }
            outcome->status = attempted == 0 ? RemoveStatus::Skipped : RemoveStatus::Failed;
            if (outcome->failure == RemoveFailure::None)
            {
                outcome->failure = RemoveFailure::Win32Error;
            }
        }

        // ProcessTarget 作用：处理一个目标：清单 ID → 退出阶段实例检查 → 重新检查复核 → 资格 → 删除 → 汇总。
        RemoveOutcome ProcessTarget(RemoveSession* session, const RemoveTarget& target)
        {
            const RemoveOptions& options = *session->options;
            RemoveOutcome outcome = MakeOutcome(target);

            // 清单 ID 必须存在。
            const EntryDef* entry = FindEntry(target.entryId);
            if (entry == nullptr)
            {
                return SkipOutcome(outcome, target, RemoveFailure::LocationChanged, 0);
            }

            // 退出阶段：还有别的主程序实例在运行时跳过主程序（及与 Light 共用）的条目。
            // 子项全在主程序目录内的目标只看同一映像路径的实例；其余目标（注册表、LocalAppData、TEMP 等）
            // 由同一账户的所有副本共用，任意目录的主程序副本在运行都要跳过。
            // 每个目标前都重新判断：守卫执行期间用户可能又启动了 KSword，新实例马上会用到这些内容。
            const bool mainProgramEntry = entry->program == Program::Main || entry->program == Program::SharedWithLight;
            if (options.exitPhase && mainProgramEntry)
            {
                const bool sharedScope = !AllItemsInsideDirectory(target.items, options.exeDir);
                if (OtherMainInstanceRunning(options.exeDir, options.selfPid, sharedScope))
                {
                    return SkipOutcome(outcome, target, RemoveFailure::OtherInstanceRunning, 0);
                }
            }

            // 复核：按 entryId 重新检查，找实例键相同的行。
            const std::vector<ScanRow> rows = ScanEntryRows(session->verifyRequest, *entry);
            const ScanRow* row = FindRow(rows, target.instanceKey);
            if (row == nullptr)
            {
                return SkipOutcome(outcome, target, AllRowsNotFound(rows) ? RemoveFailure::NoLongerExists : RemoveFailure::LocationChanged, 0);
            }
            if (row->state == RowState::NotFound)
            {
                return SkipOutcome(outcome, target, RemoveFailure::NoLongerExists, 0);
            }
            if (row->unit != target.unit)
            {
                return SkipOutcome(outcome, target, RemoveFailure::LocationChanged, 0);
            }

            // 每个子项都必须落在重新生成的位置集合里；operands 取重新生成的那份写法；
            // 登记后已不存在的文件或目录计入 vanished，按已删除处理。
            std::vector<std::wstring> operands;
            std::uint32_t vanished = 0;
            if (!MatchTargetItems(session->locate, target, *row, IsFileSystemUnit(row->unit), &operands, &vanished))
            {
                return SkipOutcome(outcome, target, RemoveFailure::LocationChanged, 0);
            }
            if (operands.empty())
            {
                return SkipOutcome(outcome, target, RemoveFailure::NoLongerExists, 0);
            }
            if (row->state == RowState::IsLink)
            {
                return SkipOutcome(outcome, target, RemoveFailure::IsLink, 0);
            }
            // 退出阶段不删受信任的根证书：删除时 Windows 会弹出确认框，退出后无人应答会一直卡住退出。
            if (options.exitPhase && (row->rowFlags & row_flag::TrustedRootStore) != 0)
            {
                return SkipOutcome(outcome, target, RemoveFailure::OwnerPage, 0);
            }
            // excluded：逐项检查未通过、本次不交给系统删除的子项结果（是链接或其他账户可修改）；其余子项照常删除。
            std::vector<ItemResult> excluded;
            if (IsFileSystemUnit(row->unit))
            {
                // accepted：通过检查的子项。
                std::vector<std::wstring> accepted;
                for (const std::wstring& operand : operands)
                {
                    std::uint32_t checkError = 0;
                    const RemoveFailure pathFailure = CheckFileSystemOperand(session->locate, operand, &checkError);
                    if (pathFailure == RemoveFailure::LocationChanged)
                    {
                        // 路径形式不安全或不在允许根之内：清单或位置有问题，整行放弃。
                        return SkipOutcome(outcome, target, pathFailure, 0);
                    }
                    if (pathFailure == RemoveFailure::None)
                    {
                        accepted.push_back(operand);
                    }
                    else
                    {
                        excluded.push_back(ItemSkipped(pathFailure, checkError));
                    }
                }
                if (accepted.empty())
                {
                    return SkipOutcome(outcome, target, excluded.front().failure, excluded.front().errorCode);
                }
                operands.swap(accepted);
            }
            // 注册表子项同样必须严格位于允许根之内（HKCU\Software、HKLM\SOFTWARE、KswordARK 服务键），
            // 与文件系统的允许根检查对称；清单位置都满足，这里只防将来清单写错。
            // 唯一例外：“删指定值”的行可以是 HKCU\Environment 本身（只删清单列出的 KSword 专用变量，键与其它值不动）。
            if (row->unit == UnitKind::RegistryKey || row->unit == UnitKind::RegistryValue)
            {
                for (const std::wstring& operand : operands)
                {
                    // environmentValues：本项是否为环境变量键下的指定值删除。
                    const bool environmentValues = row->unit == UnitKind::RegistryValue && IsUserEnvironmentKey(operand);
                    if (!environmentValues && !IsInsideAllowedRoot(session->locate, operand))
                    {
                        return SkipOutcome(outcome, target, RemoveFailure::LocationChanged, 0);
                    }
                }
            }

            // 资格：交互删除只删“可删除”；退出阶段另外允许“退出时删除”。
            if (!IsEligible(*row, options.exitPhase))
            {
                const RemoveFailure failure = FailureForRow(*row, options.elevated);
                if (failure == RemoveFailure::ProcessRunning)
                {
                    outcome.blockingProcess = row->blockingProcess;
                }
                const std::uint32_t errorCode = row->state == RowState::Unreadable ? row->errorCode : 0;
                return SkipOutcome(outcome, target, failure, errorCode);
            }
            if (!RemovalMatchesUnit(row->unit, row->removal))
            {
                return SkipOutcome(outcome, target, RemoveFailure::OwnerPage, 0);
            }

            // 删除并汇总：先计入被排除的子项（失败原因优先显示它们），再计入登记后已不存在的子项（算已删除），最后删除其余子项。
            std::uint32_t attempted = 0;
            for (const ItemResult& skipped : excluded)
            {
                ApplyItemResult(skipped, &outcome, &attempted);
            }
            for (std::uint32_t index = 0; index < vanished; ++index)
            {
                ItemResult gone = ItemRemoved();
                gone.attempted = false;
                ApplyItemResult(gone, &outcome, &attempted);
            }
            attempted += DeleteOperands(*session, *entry, *row, operands, &outcome);
            FinalizeOutcome(attempted, &outcome);
            return outcome;
        }
    }

    // Remove 作用：按顺序删除一组目标，每个目标给一条回执；从不抛异常。
    // 调用方式：std::vector<RemoveOutcome> outcomes = Remove(targets, options);
    // 传入：targets 为删除目标；options 为环境（退出阶段带 10 秒截止时刻）。传出：与 targets 顺序相同的回执。
    std::vector<RemoveOutcome> Remove(const std::vector<RemoveTarget>& targets, const RemoveOptions& options)
    {
        std::vector<RemoveOutcome> outcomes;
        try
        {
            outcomes.reserve(targets.size());
        }
        catch (...)
        {
        }

        // session：所有目标共用的根目录与复核请求；准备失败时每个目标都按失败返回。
        RemoveSession session;
        bool sessionReady = false;
        try
        {
            session.options = &options;
            session.locate = BuildLocateContext(options.exeDir);
            session.verifyRequest.exeDir = options.exeDir;
            session.verifyRequest.elevated = options.elevated;
            session.verifyRequest.rescue = false;
            session.verifyRequest.selfPid = options.selfPid;
            session.verifyRequest.exitQueueKeys.clear();
            session.verifyRequest.measureSizes = false;
            sessionReady = true;
        }
        catch (...)
        {
            sessionReady = false;
        }

        // 逐个目标处理；超过截止时刻后剩余目标全部按“超时放弃”跳过。
        bool deadlineReached = false;
        for (const RemoveTarget& target : targets)
        {
            try
            {
                if (!deadlineReached && options.deadlineTick != 0 && ::GetTickCount64() >= options.deadlineTick)
                {
                    deadlineReached = true;
                }
                if (deadlineReached)
                {
                    outcomes.push_back(SkipOutcome(MakeOutcome(target), target, RemoveFailure::DeadlineReached, 0));
                    continue;
                }
                if (!sessionReady)
                {
                    outcomes.push_back(SkipOutcome(MakeOutcome(target), target, RemoveFailure::Win32Error,
                        static_cast<std::uint32_t>(ERROR_NOT_ENOUGH_MEMORY)));
                    continue;
                }
                outcomes.push_back(ProcessTarget(&session, target));
            }
            catch (...)
            {
                // 单个目标出错不影响其余目标；回执按失败记录。
                try
                {
                    RemoveOutcome failed = MakeOutcome(target);
                    failed.status = RemoveStatus::Failed;
                    failed.failure = RemoveFailure::Win32Error;
                    failed.errorCode = static_cast<std::uint32_t>(E_UNEXPECTED);
                    failed.failedItems = static_cast<std::uint32_t>(target.items.size());
                    outcomes.push_back(failed);
                }
                catch (...)
                {
                }
            }
        }
        return outcomes;
    }

    // IsProcessElevatedNative 作用：读当前进程令牌的 TokenElevation 判断是否已提权。
    // 调用方式：退出守卫在没有 Qt 的场合调用。传出：已提权返回 true；查询失败返回 false。
    bool IsProcessElevatedNative()
    {
        HANDLE token = nullptr;
        if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE)
        {
            return false;
        }
        TOKEN_ELEVATION elevation{};
        DWORD returned = 0;
        const BOOL queried = ::GetTokenInformation(token, TokenElevation, &elevation, static_cast<DWORD>(sizeof(elevation)), &returned);
        ::CloseHandle(token);
        return queried != FALSE && elevation.TokenIsElevated != 0;
    }

    // OtherMainInstanceRunning 作用：判断是否还有别的进程运行着主程序。
    // 调用方式：退出守卫执行前（经 Remove）调用。
    // 传入：exeDir 为主程序目录；selfPid 为当前进程 PID；
    //       anyCopy 为 true 时任意目录的主程序副本都算（按映像文件名 Ksword5.1.exe 或本进程映像文件名比对），
    //       为 false 时只算同一映像路径的实例。
    // 传出：有别的实例返回 true；无法确定时返回 true（保守跳过）。
    bool OtherMainInstanceRunning(const std::wstring& exeDir, std::uint32_t selfPid, bool anyCopy)
    {
        try
        {
            if (exeDir.empty())
            {
                return true;
            }

            // imagePaths：要比对的主程序映像路径；本进程映像在同目录但被改名时一并比对。
            std::vector<std::wstring> imagePaths;
            imagePaths.push_back(exeDir + L"\\Ksword5.1.exe");
            const std::wstring selfPath = CurrentModulePath();
            if (!selfPath.empty() && SameLocation(ParentDirectory(selfPath), exeDir) && !SameLocation(selfPath, imagePaths.front()))
            {
                imagePaths.push_back(selfPath);
            }

            // imageNames：任意目录副本按映像文件名比对；只在 anyCopy 时使用（本进程被改名时一并比对改名后的文件名）。
            // 主程序文件名取自上面的标准映像路径，避免再写一个会被文案抽取当成界面文字的裸文件名。
            std::vector<std::wstring> imageNames;
            if (anyCopy)
            {
                imageNames.push_back(FileNameOf(imagePaths.front()));
                const std::wstring selfName = selfPath.empty() ? std::wstring() : FileNameOf(selfPath);
                if (!selfName.empty() && !SameLocation(selfName, imageNames.front()))
                {
                    imageNames.push_back(selfName);
                }
            }

            // processes：当前进程快照；取不到快照时无法确定。
            const std::vector<ProcessInfo> processes = SnapshotProcesses();
            if (processes.empty())
            {
                return true;
            }
            for (const ProcessInfo& process : processes)
            {
                if (process.pid == selfPid || process.pid == 0)
                {
                    continue;
                }
                // matched：该进程是否为主程序实例或副本。
                bool matched = false;
                // 任意目录的副本：映像文件名相同即算（不看所在目录）。
                for (const std::wstring& imageName : imageNames)
                {
                    matched = matched || SameLocation(process.imageName, imageName);
                }
                for (const std::wstring& imagePath : imagePaths)
                {
                    // 读得到映像路径时按完整路径比对；读不到（权限不足）时按文件名比对，宁可多跳过。
                    const bool samePath = process.imagePath.empty()
                        ? SameLocation(process.imageName, FileNameOf(imagePath))
                        : SameLocation(process.imagePath, imagePath);
                    matched = matched || samePath;
                }
                // 正在等待本进程退出的重启接替实例不算：它在本进程退出前不读设置、不生成缓存，
                // 否则每次提权或缩放重启都会让登记的退出时删除全部跳过。
                if (matched && !IsRestartSuccessorOf(process.pid, selfPid))
                {
                    return true;
                }
            }
            return false;
        }
        catch (...)
        {
            return true;
        }
    }
}
