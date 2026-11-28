#include "ProcessLiveDump.h"

#include <Windows.h>
#include <QDir>
#include <QFileInfo>
#include <QScopeGuard>
#include <array>
#include <bit>
#include <chrono>
#include <string_view>
#include <thread>

namespace ksword::detection
{
    namespace
    {
#if defined(_M_X64)
        // Windows live dump ABI, cross-referenced against phnt/include/ntexapi.h.
        // Full captures use the V1 fields under both versions. V2 adds selective control.
        struct LiveDumpControlV1
        {
            ULONG version;
            ULONG reportCode;
            ULONG_PTR reportParameters[4];
            HANDLE file;
            HANDLE cancelEvent;
            ULONG flags;
            ULONG additionalPages;
        };

        struct LiveDumpControlV2
        {
            LiveDumpControlV1 control;
            void* selectiveControl;
        };

        static_assert(sizeof(LiveDumpControlV1) == 64);
        static_assert(sizeof(LiveDumpControlV2) == 72);
        constexpr ULONG liveDumpCommand = 37;
        constexpr ULONG liveSystemDumpReport = 0x161;
        constexpr ULONG includeUserSpaceMemory = 1u << 2;
        constexpr ULONG abortIfMemoryPressure = 1u << 3;
        constexpr ULONG statusInfoLengthMismatch = 0xC0000004;
        constexpr ULONG statusInvalidParameter = 0xC000000D;
        constexpr ULONG statusRevisionMismatch = 0xC0000059;
        constexpr ULONG statusCancelled = 0xC0000120;
        constexpr ULONG statusRequestAborted = 0xC0000240;
        using SystemDebugControl = LONG (NTAPI*)(ULONG, void*, ULONG, void*, ULONG, ULONG*);

        QString win32Failure(const QString& message, DWORD error)
        {
            return QStringLiteral("%1 (Win32 %2)").arg(message).arg(error);
        }

        // Only the capture thread receives SeDebugPrivilege, and only if its existing
        // security context already includes it. Restore any prior impersonation token.
        class CapturePrivilege final
        {
        public:
            CapturePrivilege() = default;
            CapturePrivilege(const CapturePrivilege&) = delete;
            CapturePrivilege& operator=(const CapturePrivilege&) = delete;

            ~CapturePrivilege()
            {
                if (m_active)
                    SetThreadToken(nullptr, m_previous);
                if (m_previous)
                    CloseHandle(m_previous);
            }

            DWORD enable()
            {
                HANDLE source = nullptr;
                if (OpenThreadToken(GetCurrentThread(), TOKEN_DUPLICATE | TOKEN_IMPERSONATE, TRUE, &m_previous))
                    source = m_previous;
                else
                {
                    const DWORD error = GetLastError();
                    if (error != ERROR_NO_TOKEN)
                        return error;
                    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &source))
                        return GetLastError();
                }
                const auto closeSource = qScopeGuard([&] {
                    if (source != m_previous)
                        CloseHandle(source);
                });
                HANDLE token = nullptr;
                if (!DuplicateTokenEx(source, TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE, nullptr,
                    SecurityImpersonation, TokenImpersonation, &token))
                    return GetLastError();
                const auto closeToken = qScopeGuard([&] { CloseHandle(token); });
                TOKEN_PRIVILEGES privilege{};
                privilege.PrivilegeCount = 1;
                if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &privilege.Privileges[0].Luid))
                    return GetLastError();
                privilege.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                SetLastError(ERROR_SUCCESS);
                if (!AdjustTokenPrivileges(token, FALSE, &privilege, 0, nullptr, nullptr) ||
                    GetLastError() != ERROR_SUCCESS)
                    return GetLastError();
                if (!SetThreadToken(nullptr, token))
                    return GetLastError();
                m_active = true;
                return ERROR_SUCCESS;
            }

        private:
            HANDLE m_previous = nullptr;
            bool m_active = false;
        };
#endif
    }

    ProcessLiveDumpResult CaptureProcessLiveDump(const QString& destination, bool includeUserPages,
        const std::function<bool()>& stop)
    {
        if (stop && stop())
            return {.cancelled = true};
#if !defined(_M_X64)
        Q_UNUSED(destination);
        Q_UNUSED(includeUserPages);
        return {.detail = QStringLiteral("实时内核转储需要 Windows x64。")};
#else
        const auto ntdll = GetModuleHandleW(L"ntdll.dll");
        const auto debugControl = ntdll
            ? std::bit_cast<SystemDebugControl>(GetProcAddress(ntdll, "NtSystemDebugControl")) : nullptr;
        if (!debugControl)
            return {.detail = QStringLiteral("Windows 未提供实时内核转储接口。")};

        CapturePrivilege privilege;
        if (const DWORD error = privilege.enable(); error != ERROR_SUCCESS)
            return {.detail = win32Failure(QStringLiteral("无法启用实时内核转储所需的调试权限。"), error)};

        const QFileInfo target(destination);
        const auto directory = QDir::toNativeSeparators(target.absolutePath()).toStdWString();
        std::array<wchar_t, MAX_PATH> volume{};
        if (!target.isAbsolute() || !GetVolumePathNameW(directory.c_str(), volume.data(), MAX_PATH) ||
            GetDriveTypeW(volume.data()) == DRIVE_REMOTE)
            return {.detail = QStringLiteral("实时内核转储需要本地绝对路径。")};
        const auto path = QDir::toNativeSeparators(destination).toStdWString();
        const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            return {.detail = win32Failure(QStringLiteral("无法创建临时转储文件。"), GetLastError())};

        bool keepFile = false;
        const auto closeFile = qScopeGuard([&] {
            if (!keepFile)
            {
                FILE_DISPOSITION_INFO remove{TRUE};
                SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
            }
            CloseHandle(file);
        });
        const HANDLE cancelEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!cancelEvent)
            return {.detail = win32Failure(QStringLiteral("无法建立转储取消事件。"), GetLastError())};
        const auto closeCancelEvent = qScopeGuard([&] { CloseHandle(cancelEvent); });
        if (stop && stop())
            return {.cancelled = true};
        std::jthread cancellation;
        if (stop)
        {
            cancellation = std::jthread([&stop, cancelEvent](std::stop_token complete) {
                while (!complete.stop_requested())
                {
                    if (stop())
                    {
                        SetEvent(cancelEvent);
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            });
        }

        LiveDumpControlV2 request{};
        request.control.version = 2;
        request.control.reportCode = liveSystemDumpReport;
        request.control.file = file;
        request.control.cancelEvent = cancelEvent;
        request.control.flags = abortIfMemoryPressure | (includeUserPages ? includeUserSpaceMemory : 0);
        LONG status = debugControl(liveDumpCommand, &request, sizeof(request), nullptr, 0, nullptr);
        LARGE_INTEGER size{};
        const ULONG firstStatus = static_cast<ULONG>(status);
        if ((firstStatus == statusInfoLengthMismatch || firstStatus == statusRevisionMismatch ||
            firstStatus == statusInvalidParameter) &&
            GetFileSizeEx(file, &size) && size.QuadPart == 0 && !(stop && stop()))
        {
            request.control.version = 1;
            status = debugControl(liveDumpCommand, &request.control, sizeof(request.control), nullptr, 0, nullptr);
        }
        cancellation.request_stop();
        if ((stop && stop()) || static_cast<ULONG>(status) == statusCancelled)
            return {.cancelled = true};
        if (static_cast<ULONG>(status) == statusRequestAborted)
            return {.detail = QStringLiteral("Windows 中止了实时内核转储。请检查可用内存后重试（NTSTATUS 0xc0000240）。")};
        if (status < 0)
            return {.detail = QStringLiteral("Windows 实时内核转储失败（NTSTATUS 0x%1）。")
                .arg(static_cast<ULONG>(status), 8, 16, QLatin1Char('0'))};

        const LARGE_INTEGER beginning{};
        std::array<char, 8> header{};
        DWORD bytesRead = 0;
        if (!GetFileSizeEx(file, &size) || size.QuadPart <= 8192 ||
            !SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN) ||
            !ReadFile(file, header.data(), static_cast<DWORD>(header.size()), &bytesRead, nullptr) ||
            bytesRead != header.size() || std::string_view(header.data(), header.size()) != "PAGEDU64")
            return {.detail = QStringLiteral("Windows 未生成有效的 64 位内核转储。")};
        keepFile = true;
        return {.path = destination};
#endif
    }
}
