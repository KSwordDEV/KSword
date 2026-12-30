#include "persist_remove.h"

// ============================================================
// ksword/persist/persist_remove.cpp
// 命名空间：ks::persist
// 作用：
// - 删除清单目标：文件与目录进回收站（IFileOperation，带彻底删除警告，失败从不改用永久删除），
//   注册表删键或删指定值，服务只删已停止的 KswordARK，证书按指纹删并删私钥，ETW 会话按名称停止；
// - 每个目标先按 entryId 重新检查一遍，目标的每个子项都必须落在重新生成的位置集合里，
//   真正交给系统删除的是重新生成的那份写法，而不是调用方传来的字符串；
// - 不跟随重解析点与注册表链接；空容器只在确认为空时删除；删除后只清理确认已空的上级。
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

        // kEtwNameChars 用途：停止 ETW 会话时为会话名与日志文件名各预留的宽字符数。
        constexpr std::size_t kEtwNameChars = 1024;

        // kLinkValueName 用途：注册表链接键保存目标的值名（值名不区分大小写，写成小写）。
        constexpr const wchar_t* kLinkValueName = L"symboliclinkvalue";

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
            bool otherInstanceKnown = false;         // otherInstanceKnown：是否已判断过同一映像路径的别的主程序实例。
            bool otherInstanceRunning = false;       // otherInstanceRunning：同一映像路径的别的主程序实例是否在运行。
            bool otherCopyKnown = false;             // otherCopyKnown：是否已判断过任意目录的别的主程序副本。
            bool otherCopyRunning = false;           // otherCopyRunning：任意目录的别的主程序副本是否在运行（共用 HKCU、LocalAppData、TEMP 等）。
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
            //       refusePermanent 为是否拒绝无法进回收站的项（退出阶段为 true：退出后没有窗口，不能彻底删除也不能弹框）。
            DeleteItemSink(std::wstring path, std::wstring shellPath, bool refusePermanent)
                : m_path(std::move(path))
                , m_shellPath(std::move(shellPath))
                , m_refusePermanent(refusePermanent)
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
            // PreDeleteItem 作用：退出阶段拒绝无法进回收站的项（Shell 不带 TSF_DELETE_RECYCLE_IF_POSSIBLE 时即将彻底删除）。
            // 传入：flags 为本次删除的传输标志。传出：继续返回 S_OK；拒绝时返回 ERROR_CANCELLED，该项保持不动。
            HRESULT STDMETHODCALLTYPE PreDeleteItem(DWORD flags, IShellItem*) override
            {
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

        private:
            // 析构只经 Release 发生。
            ~DeleteItemSink() = default;

            LONG m_refCount = 1;               // m_refCount：COM 引用计数。
            std::wstring m_path;               // m_path：登记的完整路径。
            std::wstring m_shellPath;          // m_shellPath：Shell 项给出的长文件名路径；取不到时为空。
            bool m_refusePermanent = false;    // m_refusePermanent：是否拒绝无法进回收站的项（退出阶段）。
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
        // 传入：path 为该项路径；sink 为它的接收器；aborted 为是否有操作被中止；performResult 为整体返回值；elevated 为是否已提权。
        ItemResult ClassifyRecycleResult(const std::wstring& path, const DeleteItemSink& sink, bool aborted, HRESULT performResult, bool elevated)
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
        //       results 为与 paths 对齐的输出。
        void RecycleInCurrentApartment(const std::vector<std::wstring>& paths, HWND owner, bool elevated, bool exitPhase,
            std::vector<ItemResult>* results)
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

                // item：该路径的 Shell 项；不存在时视为已删除。
                IShellItem* item = nullptr;
                result = ::SHCreateItemFromParsingName(paths[index].c_str(), nullptr, IID_PPV_ARGS(&item));
                if (FAILED(result) || item == nullptr)
                {
                    (*results)[index] = IsNotFoundResult(result)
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
                DeleteItemSink* sink = new (std::nothrow) DeleteItemSink(paths[index], std::move(shellPath), exitPhase);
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
                for (std::size_t index = 0; index < paths.size(); ++index)
                {
                    if (sinks[index] == nullptr)
                    {
                        continue;
                    }
                    (*results)[index] = ClassifyRecycleResult(paths[index], *sinks[index], aborted != FALSE, performResult, elevated);
                    sinks[index]->Release();
                    sinks[index] = nullptr;
                }
            }
            operation->Release();
        }

        // RecycleFileSystemItems 作用：把一组文件或目录移到回收站，返回与 paths 对齐的结果。
        // 调用方式：只对已通过允许根与重解析点检查的路径调用。
        // 传入：paths 为完整路径；owner 为 Shell 警告框父窗口；elevated 为是否已提权；exitPhase 为是否退出阶段。
        std::vector<ItemResult> RecycleFileSystemItems(const std::vector<std::wstring>& paths, HWND owner, bool elevated, bool exitPhase)
        {
            // results：默认全部失败；只有真正执行后才改写。
            std::vector<ItemResult> results(paths.size(), ItemFailed(RemoveFailure::Win32Error, static_cast<std::uint32_t>(E_UNEXPECTED)));
            (void)RunInStaApartment([&paths, owner, elevated, exitPhase, &results]()
            {
                RecycleInCurrentApartment(paths, owner, elevated, exitPhase, &results);
            });
            return results;
        }

        // RemoveEmptyDirectory 作用：空容器目录只用 RemoveDirectoryW 删除（非空即失败，不递归）。
        ItemResult RemoveEmptyDirectory(const std::wstring& path, bool elevated)
        {
            if (::RemoveDirectoryW(path.c_str()) != FALSE)
            {
                return ItemRemoved();
            }
            const DWORD error = ::GetLastError();
            if (IsError(error, ERROR_FILE_NOT_FOUND) || IsError(error, ERROR_PATH_NOT_FOUND))
            {
                return ItemRemoved();
            }
            if (IsError(error, ERROR_DIR_NOT_EMPTY))
            {
                // 检查后又写进了内容：不再是空容器，按位置已变化跳过。
                return ItemSkipped(RemoveFailure::LocationChanged, static_cast<std::uint32_t>(error));
            }
            return ItemFailed(FailureForError(error, elevated), static_cast<std::uint32_t>(error));
        }

        // IsUnsafeFileSystemPath 作用：拒绝卷根、UNC 与设备路径、相对段、通配符和末尾分隔符。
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
            const bool endsWithParent = path.size() >= 3 && path.compare(path.size() - 3, 3, L"\\..") == 0;
            return path.find(L"\\..\\") != std::wstring::npos || endsWithParent;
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

        // SharedWritableRoot 作用：返回 path 所在的“其它账户也能建子目录”的根：%SystemRoot%\Temp 或 %ProgramData%。
        // 说明：这两个根下的子目录可能由普通账户预先建好并归它所有，它能在检查之后把目录换成链接。
        // 传入：locate 为根目录集合；path 为完整路径。传出：根路径；不在这两个根之下返回空串。
        std::wstring SharedWritableRoot(const LocateContext& locate, const std::wstring& path)
        {
            // systemTemp：Windows 临时目录（%SystemRoot%\Temp）；取不到 Windows 目录时为空。
            const std::wstring systemTemp = locate.systemRoot.empty() ? std::wstring() : locate.systemRoot + L"\\Temp";
            if (IsBelowDirectory(path, systemTemp))
            {
                return systemTemp;
            }
            if (IsBelowDirectory(path, locate.programData))
            {
                return locate.programData;
            }
            return std::wstring();
        }

        // IsTrustedOwner 作用：判断所有者是否为 SYSTEM、Administrators 或当前账户（普通账户无法伪造这几种所有者）。
        // 传入：owner 为所有者 SID；accountSid 为当前账户 SID 文本（可为空）。传出：可信返回 true。
        bool IsTrustedOwner(PSID owner, const std::wstring& accountSid)
        {
            if (owner == nullptr || ::IsValidSid(owner) == FALSE)
            {
                return false;
            }
            if (::IsWellKnownSid(owner, WinLocalSystemSid) != FALSE || ::IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != FALSE)
            {
                return true;
            }
            if (accountSid.empty())
            {
                return false;
            }

            // ownerText：所有者 SID 文本，用 LocalFree 释放。
            LPWSTR ownerText = nullptr;
            if (::ConvertSidToStringSidW(owner, &ownerText) == FALSE || ownerText == nullptr)
            {
                return false;
            }
            const bool sameAccount = SameLocation(std::wstring_view(ownerText), accountSid);
            ::LocalFree(ownerText);
            return sameAccount;
        }

        // CheckTrustedComponent 作用：不跟随链接打开一级位置，确认它不是重解析点且所有者可信。
        // 传入：path 为完整路径；accountSid 为当前账户 SID 文本。
        // 传出：ERROR_SUCCESS 表示通过；位置不存在时返回打开失败的错误码；不是可信普通项时返回 ERROR_ACCESS_DENIED 或其它错误码。
        DWORD CheckTrustedComponent(const std::wstring& path, const std::wstring& accountSid)
        {
            // argument：路径过长时加 \\?\ 前缀（调用方已保证是 “X:\...” 形式）。
            const std::wstring argument = path.size() >= static_cast<std::size_t>(MAX_PATH - 12) ? L"\\\\?\\" + path : path;
            const HANDLE handle = ::CreateFileW(argument.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (handle == INVALID_HANDLE_VALUE)
            {
                const DWORD openError = ::GetLastError();
                return IsError(openError, ERROR_SUCCESS) ? static_cast<DWORD>(ERROR_ACCESS_DENIED) : openError;
            }

            // tagInfo：经同一句柄读到的属性，确认这一级本身不是链接。
            FILE_ATTRIBUTE_TAG_INFO tagInfo{};
            const BOOL tagRead = ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tagInfo, static_cast<DWORD>(sizeof(tagInfo)));
            // owner / descriptor：经同一句柄读到的所有者；descriptor 用 LocalFree 释放，owner 指向其内部。
            PSID owner = nullptr;
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            const DWORD securityStatus = ::GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                &owner, nullptr, nullptr, nullptr, &descriptor);
            ::CloseHandle(handle);

            const bool plain = tagRead != FALSE && (tagInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
            const bool trusted = IsError(securityStatus, ERROR_SUCCESS) && IsTrustedOwner(owner, accountSid);
            if (descriptor != nullptr)
            {
                ::LocalFree(descriptor);
            }
            return (plain && trusted) ? static_cast<DWORD>(ERROR_SUCCESS) : static_cast<DWORD>(ERROR_ACCESS_DENIED);
        }

        // VerifySharedRootChain 作用：已提权删除位于 %SystemRoot%\Temp 或 %ProgramData% 之下的项前，
        //       从根的下一级到目标本身逐级确认：不是链接、所有者是 SYSTEM / Administrators / 当前账户。
        // 说明：这类根下普通账户可以预先建目录并归自己所有，检查通过后再把目录换成链接，
        //       让 Shell 按路径重新解析时把别处的文件移进回收站；可信所有者的目录与文件普通账户无法改名或删除，
        //       目录里留着可信文件也就无法清空后改成挂载点，检查结论在执行前保持有效。
        //       只有目标本身不存在（已被删掉）时放行，Shell 会按“已不存在”处理；上级不存在一律拒绝。
        // 传入：locate 为根目录集合；path 为完整路径。传出：通过或不在这两个根之下返回 true。
        bool VerifySharedRootChain(const LocateContext& locate, const std::wstring& path)
        {
            const std::wstring root = SharedWritableRoot(locate, path);
            if (root.empty())
            {
                return true;
            }

            // position：当前一级结束处的反斜杠位置；从根之后的第一级开始逐级检查到路径本身。
            std::size_t position = root.size();
            while (position < path.size())
            {
                const std::size_t next = path.find(L'\\', position + 1);
                const bool isTarget = next == std::wstring::npos;
                const std::wstring component = path.substr(0, isTarget ? path.size() : next);
                const DWORD status = CheckTrustedComponent(component, locate.accountSid);
                if (!IsError(status, ERROR_SUCCESS))
                {
                    const bool missing = IsError(status, ERROR_FILE_NOT_FOUND) || IsError(status, ERROR_PATH_NOT_FOUND);
                    return missing && isTarget;
                }
                if (isTarget)
                {
                    break;
                }
                position = next;
            }
            return true;
        }

        // CheckFileSystemOperands 作用：逐项检查文件系统路径可安全删除。
        // 规则：路径形式安全且严格位于已解析根之下，否则位置已变化；自身或到根之间任一级是重解析点则拒绝；
        //       已提权时，位于其它账户也能建子目录的根之下的项还要逐级确认所有者可信，否则同样按链接拒绝。
        // 传入：locate 为根目录集合；operands 为重新生成的子项；elevated 为当前是否已提权。
        RemoveFailure CheckFileSystemOperands(const LocateContext& locate, const std::vector<std::wstring>& operands, bool elevated)
        {
            for (const std::wstring& path : operands)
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

                // 已提权：可能被其它账户换成链接的位置不交给 Shell 按路径删除。
                if (elevated && !VerifySharedRootChain(locate, path))
                {
                    return RemoveFailure::IsLink;
                }
            }
            return RemoveFailure::None;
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

        // SplitParentLeaf 作用：把子键路径拆成父路径与最后一段。传出：格式正确返回 true。
        bool SplitParentLeaf(const std::wstring& subKey, std::wstring* parent, std::wstring* leaf)
        {
            const std::size_t separator = subKey.find_last_of(L'\\');
            if (separator == std::wstring::npos || separator == 0 || separator + 1 >= subKey.size())
            {
                return false;
            }
            *parent = subKey.substr(0, separator);
            *leaf = subKey.substr(separator + 1);
            return true;
        }

        // LinkCheck 作用：注册表链接检查结果。
        enum class LinkCheck : std::uint8_t
        {
            NotLink = 0,  // 不是链接（或该路径不存在）
            Link,         // 是注册表链接
            Error         // 无法判断
        };

        // CheckRegistryKeyLink 作用：以 REG_OPTION_OPEN_LINK 打开键本身，读取 SymbolicLinkValue 判断它是否为链接。
        // 传入：root 为根键；subKey 为子键路径；errorOut 接收无法判断时的错误码。
        LinkCheck CheckRegistryKeyLink(HKEY root, const std::wstring& subKey, LSTATUS* errorOut)
        {
            HKEY key = nullptr;
            const LSTATUS openStatus = ::RegOpenKeyExW(root, subKey.c_str(), REG_OPTION_OPEN_LINK, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
            if (openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND)
            {
                return LinkCheck::NotLink;
            }
            if (openStatus != ERROR_SUCCESS)
            {
                *errorOut = openStatus;
                return LinkCheck::Error;
            }

            // valueType：链接键的 SymbolicLinkValue 类型为 REG_LINK。
            DWORD valueType = REG_NONE;
            const LSTATUS queryStatus = ::RegQueryValueExW(key, kLinkValueName, nullptr, &valueType, nullptr, nullptr);
            ::RegCloseKey(key);
            if ((queryStatus == ERROR_SUCCESS || queryStatus == ERROR_MORE_DATA) && valueType == REG_LINK)
            {
                return LinkCheck::Link;
            }
            return LinkCheck::NotLink;
        }

        // CheckRegistryPathLinks 作用：检查目标键本身以及第 3 段起的每一级上级都不是链接。
        // 说明：前两段（如 Software\Classes、SYSTEM\CurrentControlSet）是系统自己的链接，不在检查范围内。
        LinkCheck CheckRegistryPathLinks(HKEY root, const std::wstring& subKey, LSTATUS* errorOut)
        {
            std::size_t depth = 0;
            for (std::size_t position = 0; position <= subKey.size(); ++position)
            {
                if (position != subKey.size() && subKey[position] != L'\\')
                {
                    continue;
                }
                ++depth;
                const bool isLeaf = position == subKey.size();
                if (depth < kTreeMinimumDepth && !isLeaf)
                {
                    continue;
                }

                // check：这一级前缀的链接检查结果；是链接或无法判断时立即返回。
                const LinkCheck check = CheckRegistryKeyLink(root, subKey.substr(0, position), errorOut);
                if (check != LinkCheck::NotLink)
                {
                    return check;
                }
            }
            return LinkCheck::NotLink;
        }

        // PrepareRegistryItem 作用：拆分注册表位置并完成深度与链接检查。
        // 传入：location 为规范位置；minimumDepth 为最少段数；root/subKey 为输出；elevated 为是否已提权。
        // 传出：检查通过返回 true；否则写 rejection 并返回 false。
        bool PrepareRegistryItem(const std::wstring& location, std::size_t minimumDepth, HKEY* root, std::wstring* subKey, bool elevated, ItemResult* rejection)
        {
            if (!SplitRegistryLocation(location, root, subKey) || *root == nullptr || RegistryDepth(*subKey) < minimumDepth)
            {
                *rejection = ItemSkipped(RemoveFailure::LocationChanged, 0);
                return false;
            }
            LSTATUS linkError = ERROR_SUCCESS;
            const LinkCheck check = CheckRegistryPathLinks(*root, *subKey, &linkError);
            if (check == LinkCheck::Link)
            {
                *rejection = ItemSkipped(RemoveFailure::IsLink, 0);
                return false;
            }
            if (check == LinkCheck::Error)
            {
                *rejection = RegistryFailed(linkError, elevated);
                return false;
            }
            return true;
        }

        // DeleteRegistryTree 作用：删除注册表键及其全部子键（RegDeleteTreeW 后再删键本身）。
        ItemResult DeleteRegistryTree(const std::wstring& location, bool elevated)
        {
            HKEY root = nullptr;          // root：HKCU 或 HKLM。
            std::wstring subKey;          // subKey：根下的子键路径。
            ItemResult rejection;         // rejection：检查不通过时的结果。
            if (!PrepareRegistryItem(location, kTreeMinimumDepth, &root, &subKey, elevated, &rejection))
            {
                return rejection;
            }
            std::wstring parentPath;      // parentPath：父键路径。
            std::wstring leaf;            // leaf：要删除的键名。
            if (!SplitParentLeaf(subKey, &parentPath, &leaf))
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 打开父键（64 位视图）；父键不存在时目标自然也不存在。
            HKEY parent = nullptr;
            const LSTATUS openStatus = ::RegOpenKeyExW(root, parentPath.c_str(), 0, KEY_READ | DELETE | KEY_WOW64_64KEY, &parent);
            if (openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND)
            {
                return ItemRemoved();
            }
            if (openStatus != ERROR_SUCCESS)
            {
                return RegistryFailed(openStatus, elevated);
            }

            // 先删整棵子树（带子键名时连同该键），再确认键本身已不在。
            LSTATUS status = ::RegDeleteTreeW(parent, leaf.c_str());
            if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND)
            {
                status = ::RegDeleteKeyExW(parent, leaf.c_str(), KEY_WOW64_64KEY, 0);
            }
            ::RegCloseKey(parent);
            if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND)
            {
                return ItemRemoved();
            }
            return RegistryFailed(status, elevated);
        }

        // DeleteEmptyRegistryKey 作用：空容器键只在子键数与值数都为 0 时删除（RegDeleteKeyExW 本身也不删有子键的键）。
        ItemResult DeleteEmptyRegistryKey(const std::wstring& location, bool elevated)
        {
            HKEY root = nullptr;
            std::wstring subKey;
            ItemResult rejection;
            if (!PrepareRegistryItem(location, kEmptyKeyMinimumDepth, &root, &subKey, elevated, &rejection))
            {
                return rejection;
            }
            std::wstring parentPath;
            std::wstring leaf;
            if (!SplitParentLeaf(subKey, &parentPath, &leaf))
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 确认已空：RegQueryInfoKeyW 子键数与值数都为 0。
            HKEY key = nullptr;
            LSTATUS status = ::RegOpenKeyExW(root, subKey.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
            if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
            {
                return ItemRemoved();
            }
            if (status != ERROR_SUCCESS)
            {
                return RegistryFailed(status, elevated);
            }
            DWORD subKeyCount = 0;  // subKeyCount：直接子键数。
            DWORD valueCount = 0;   // valueCount：值数。
            status = ::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subKeyCount, nullptr, nullptr, &valueCount, nullptr, nullptr, nullptr, nullptr);
            ::RegCloseKey(key);
            if (status != ERROR_SUCCESS)
            {
                return RegistryFailed(status, elevated);
            }
            if (subKeyCount != 0 || valueCount != 0)
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }

            // 打开父键删除这个空键。
            HKEY parent = nullptr;
            status = ::RegOpenKeyExW(root, parentPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &parent);
            if (status != ERROR_SUCCESS)
            {
                return RegistryFailed(status, elevated);
            }
            status = ::RegDeleteKeyExW(parent, leaf.c_str(), KEY_WOW64_64KEY, 0);
            ::RegCloseKey(parent);
            if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND)
            {
                return ItemRemoved();
            }
            return RegistryFailed(status, elevated);
        }

        // DeleteRegistryValues 作用：删除键下清单列出的值（值名只取自清单），不删键本身。
        ItemResult DeleteRegistryValues(const std::wstring& location, const std::vector<std::wstring>& valueNames, bool elevated)
        {
            if (valueNames.empty())
            {
                return ItemSkipped(RemoveFailure::LocationChanged, 0);
            }
            HKEY root = nullptr;
            std::wstring subKey;
            ItemResult rejection;
            if (!PrepareRegistryItem(location, kTreeMinimumDepth, &root, &subKey, elevated, &rejection))
            {
                return rejection;
            }

            // 以设置值权限打开键；键已不在时值自然也不在。
            HKEY key = nullptr;
            const LSTATUS openStatus = ::RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &key);
            if (openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND)
            {
                return ItemRemoved();
            }
            if (openStatus != ERROR_SUCCESS)
            {
                return RegistryFailed(openStatus, elevated);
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
            std::wstring storeName;          // storeName：系统存储名（"MY" 或 "ROOT"）。
            std::vector<BYTE> thumbprint;    // thumbprint：20 字节 SHA-1 指纹。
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

        // ParseCertificateLocation 作用：解析 "CurrentUser\My\<40 位指纹>" 或 "CurrentUser\Root\<指纹>"。
        bool ParseCertificateLocation(const std::wstring& location, CertificateLocation* parsed)
        {
            const std::wstring prefix = L"CurrentUser\\";
            if (location.size() <= prefix.size() || ::_wcsnicmp(location.c_str(), prefix.c_str(), prefix.size()) != 0)
            {
                return false;
            }

            // rest：存储名与指纹，形如 "My\ABCD..."。
            const std::wstring rest = location.substr(prefix.size());
            const std::size_t separator = rest.find(L'\\');
            if (separator == std::wstring::npos)
            {
                return false;
            }
            const std::wstring store = rest.substr(0, separator);
            const std::wstring hex = rest.substr(separator + 1);
            if (::_wcsicmp(store.c_str(), L"MY") == 0)
            {
                parsed->storeName = L"MY";
            }
            else if (::_wcsicmp(store.c_str(), L"ROOT") == 0)
            {
                parsed->storeName = L"ROOT";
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

        // OpenCurrentUserStore 作用：打开当前用户的已有系统证书存储。传入：readOnly 为是否只读。传出：句柄或 nullptr。
        HCERTSTORE OpenCurrentUserStore(const std::wstring& storeName, bool readOnly)
        {
            DWORD flags = static_cast<DWORD>(CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG);
            if (readOnly)
            {
                flags |= static_cast<DWORD>(CERT_STORE_READONLY_FLAG);
            }
            return ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, storeName.c_str());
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

            // 以可写方式打开已有存储；存储不存在时证书自然也不存在。
            HCERTSTORE store = OpenCurrentUserStore(parsed.storeName, false);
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

            // keyInfo：删除证书前读出的私钥信息；deleteKey：是否随证书删除私钥。
            const std::vector<BYTE> keyInfo = ReadKeyProvInfo(context);
            bool deleteKey = !keyInfo.empty();
            if (deleteKey && parsed.storeName == L"ROOT" && CertificateExistsInStore(L"MY", parsed.thumbprint))
            {
                deleteKey = false;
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

            // 证书已删；私钥删除失败时记为残留。
            ItemResult result = ItemRemoved();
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
        bool MatchTargetItems(const RemoveTarget& target, const ScanRow& row, std::vector<std::wstring>* operands)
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

        // DeleteOperands 作用：按单元删除已复核的子项，并对删掉的文件与注册表键清理确认已空的上级。
        // 传入：session 为共用环境；entry 为清单定义；row 为复核行；operands 为重新生成的子项；outcome 为回执。
        // 传出：真正尝试删除的子项数。
        std::uint32_t DeleteOperands(const RemoveSession& session, const EntryDef& entry, const ScanRow& row,
            const std::vector<std::wstring>& operands, RemoveOutcome* outcome)
        {
            const RemoveOptions& options = *session.options;
            const bool elevated = options.elevated;
            // emptyOnly：空容器条目只在确认为空时删除（目录 RemoveDirectoryW、键核对子键数与值数）。
            const bool emptyOnly = entry.validator == ValidatorId::EmptyContainer;
            std::uint32_t attempted = 0;

            // results：与 operands 对齐的子项结果。
            std::vector<ItemResult> results;
            results.reserve(operands.size());
            if (IsFileSystemUnit(row.unit) && !emptyOnly)
            {
                results = RecycleFileSystemItems(operands, options.owner, elevated, options.exitPhase);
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
                        results.push_back(RemoveEmptyDirectory(operand, elevated));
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
            for (std::size_t index = 0; index < results.size() && index < operands.size(); ++index)
            {
                ApplyItemResult(results[index], outcome, &attempted);
                if (cleanParents && results[index].removed)
                {
                    RemoveEmptyParents(session.locate, operands[index]);
                }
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

            // 退出阶段：还有别的主程序实例在运行时跳过主程序（及与 Light 共用）的条目，每种范围整次调用只判断一次。
            // 子项全在主程序目录内的目标只看同一映像路径的实例；其余目标（注册表、LocalAppData、TEMP 等）
            // 由同一账户的所有副本共用，任意目录的主程序副本在运行都要跳过。
            const bool mainProgramEntry = entry->program == Program::Main || entry->program == Program::SharedWithLight;
            if (options.exitPhase && mainProgramEntry)
            {
                const bool sharedScope = !AllItemsInsideDirectory(target.items, options.exeDir);
                bool* const known = sharedScope ? &session->otherCopyKnown : &session->otherInstanceKnown;
                bool* const running = sharedScope ? &session->otherCopyRunning : &session->otherInstanceRunning;
                if (!*known)
                {
                    *running = OtherMainInstanceRunning(options.exeDir, options.selfPid, sharedScope);
                    *known = true;
                }
                if (*running)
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

            // 每个子项都必须落在重新生成的位置集合里；operands 取重新生成的那份写法。
            std::vector<std::wstring> operands;
            if (!MatchTargetItems(target, *row, &operands))
            {
                return SkipOutcome(outcome, target, RemoveFailure::LocationChanged, 0);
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
            if (IsFileSystemUnit(row->unit))
            {
                const RemoveFailure pathFailure = CheckFileSystemOperands(session->locate, operands, options.elevated);
                if (pathFailure != RemoveFailure::None)
                {
                    return SkipOutcome(outcome, target, pathFailure, 0);
                }
            }
            // 注册表子项同样必须严格位于允许根之内（HKCU\Software、HKLM\SOFTWARE、KswordARK 服务键），
            // 与文件系统的允许根检查对称；清单位置都满足，这里只防将来清单写错。
            if (row->unit == UnitKind::RegistryKey || row->unit == UnitKind::RegistryValue)
            {
                for (const std::wstring& operand : operands)
                {
                    if (!IsInsideAllowedRoot(session->locate, operand))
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

            // 删除并汇总。
            const std::uint32_t attempted = DeleteOperands(*session, *entry, *row, operands, &outcome);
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
                // 任意目录的副本：映像文件名相同即算（不看所在目录）。
                for (const std::wstring& imageName : imageNames)
                {
                    if (SameLocation(process.imageName, imageName))
                    {
                        return true;
                    }
                }
                for (const std::wstring& imagePath : imagePaths)
                {
                    // 读得到映像路径时按完整路径比对；读不到（权限不足）时按文件名比对，宁可多跳过。
                    const bool matched = process.imagePath.empty()
                        ? SameLocation(process.imageName, FileNameOf(imagePath))
                        : SameLocation(process.imagePath, imagePath);
                    if (matched)
                    {
                        return true;
                    }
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
