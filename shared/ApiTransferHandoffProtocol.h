#pragma once
#include "ApiMonitorInjectionProtocol.h"
#include "ApiWindowHookModule.h"
#include <memory>

namespace ks::winapi_monitor {
// 独立于原观察包ABI。调度请求在原API前交接；新执行区域在成功分配/改保护后、返回调用者前交接。
inline constexpr DWORD kTransferHandoffVersion = 11; // v11仅为明确拒绝且未登记的保护begin回包增加终结豁免；请求布局不变。
inline constexpr DWORD kProcessCreateMonitorSuspend = 1; // 仅ProcessCreate：源wrapper持有且只归还一次的启动挂起。
inline constexpr DWORD kTransferHandoffPaused = ERROR_IO_INCOMPLETE; // 非成功ACK；仅延长用户暂停期间的客户端预算。
inline constexpr DWORD kImageProtectionBeginNotRegistered = 1; // v11 response.reserved：明确未登记，不代表保护/执行成功。
enum class TransferHandoffKind : DWORD {
    ThreadCreate = 1, Apc = 2, Context = 3, ExecutableRegion = 4,
    ExecutableWritePrepare = 5, // 写前请求范围设防，不代表原写入成功或实际完成长度。
    ThreadResume = 6, // 恢复调用前读取到的真实线程IP；不证明恢复成功或线程已执行。
    ProcessCreate = 7, // address为0；冷态入口设防且CREATE事件释放后ACK允许原API返回；真实入口停点仍等待Agent Ready/scope Applied。
    ContextRestore = 8, // 当前线程恢复请求的输入IP；ACK仅设防，不代表请求接受或最终取指。
    CallbackEntry = 9, // AACB1调用前的精确callback入口；注册资格独立核验，ACK不证明执行。
    WindowHook = 10, // 线程限定User32注册；address必须为0，真实LOAD_DLL独立绑定目的地址。
    ImageProtection = 11, // 同一次protect的MEM_IMAGE范围前后交接；仅撤写/恢复账，不授执行入口。
    SectionObservation = 12, // 成功返回包入队后等待原进程观察；address/targetTid必须为0，不创建执行站点。
    WriteObservationPrepare = 13 // 原写入前等待目的Agent及scope；address/targetTid为0，不授内存或执行资格。
};
struct TransferHandoffRequest {
    DWORD size = sizeof(TransferHandoffRequest), version = kTransferHandoffVersion;
    DWORD kind = 0, targetPid = 0;
    std::uint64_t sourceCreation = 0, targetCreation = 0, address = 0, operationId = 0; // 同源同入口的独立API调用编号，Pending重连沿用。
    DWORD sourceTid = 0, reserved = 0; // 调用线程编号与协议保留位。
    std::uint64_t sourceThreadCreation = 0; // 从实际调用线程对象读取的强线程代次。
    wchar_t token[128]{};
    std::uint64_t requestedUtc = 0; // 附加在v4原布局尾部；一次调用的全部重连保持同一时刻。
    DWORD targetTid = 0; // v6原创建初始线程或APC/Context/Resume原句柄的目标TID，缺强身份保持0。
    DWORD creationFlags = 0; // v6仅ProcessCreate可声明原调用flags，其它请求始终0。
    std::uint64_t targetThreadCreation = 0; // v6与targetTid配对的原线程创建FILETIME，不从入口IP猜对象。
    DWORD creationFlagsKnown = 0; // v6仅有原创建观察事实时置1；旧创建入口缺flags时保持0。
    DWORD reservedV6 = 0; // v6必须为0；v7仅ProcessCreate允许kProcessCreateMonitorSuspend。
};
struct TransferHandoffResponse {
    DWORD size = sizeof(TransferHandoffResponse), version = kTransferHandoffVersion;
    DWORD error = ERROR_INVALID_DATA, reserved = 0;
    std::uint64_t rangeBase = 0, rangeBytes = 0;
};
inline constexpr DWORD kTransferHandoffLegacyRequestSize = 304;
inline constexpr DWORD kTransferHandoffThreadRequestSize = 320; // v4有强线程，但没有调用UTC。
inline constexpr DWORD kTransferHandoffUtcRequestSize = 328; // v5保留原调用UTC，尚无目标线程及创建flags尾部。
static_assert(offsetof(TransferHandoffRequest, targetTid) == kTransferHandoffUtcRequestSize);
static_assert(sizeof(TransferHandoffRequest) == 352 && sizeof(TransferHandoffResponse) == 32);
inline bool monitorSuspendedProcessCreate(const TransferHandoffRequest& request) noexcept
{
    return request.version >= 7 && request.version <= kTransferHandoffVersion &&
        request.kind == static_cast<DWORD>(TransferHandoffKind::ProcessCreate) &&
        request.reservedV6 == kProcessCreateMonitorSuspend;
}
inline bool coldProcessCreate(const TransferHandoffRequest& request) noexcept
{
    return request.kind == static_cast<DWORD>(TransferHandoffKind::ProcessCreate) && request.creationFlagsKnown &&
        request.targetTid && request.targetThreadCreation &&
        ((request.creationFlags & CREATE_SUSPENDED) || monitorSuspendedProcessCreate(request));
}
struct WindowHookHandoffRequest {
    TransferHandoffRequest request;
    WindowHookModule module;
};
struct ImageProtectionHandoffFields {
    std::uint64_t bytes = 0;
    DWORD protection = 0, phase = 0; // 0=成功返回；v8: 1=调用前，2=原调用失败。范围与操作号保持一致。
    bool operator==(const ImageProtectionHandoffFields&) const = default;
};
struct ImageProtectionHandoffRequest {
    TransferHandoffRequest request;
    ImageProtectionHandoffFields protection;
};
static_assert(sizeof(ImageProtectionHandoffRequest) == 368);

inline std::uint64_t transferProcessCreation(HANDLE process)
{
    // 输入持有的真实进程句柄，输出创建FILETIME；读取失败返回0，不用PID补身份。
    FILETIME created{}, exited{}, kernel{}, user{};
    return GetProcessTimes(process, &created, &exited, &kernel, &user)
        ? (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime : 0;
}

inline std::uint64_t transferThreadCreation(HANDLE thread)
{
    // 输入调用方真实线程句柄，输出创建FILETIME；读取失败返回0，不用TID冒充实例。
    FILETIME created{}, exited{}, kernel{}, user{};
    return GetThreadTimes(thread, &created, &exited, &kernel, &user)
        ? (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime : 0;
}

inline bool requestTransferHandoff(const InjectionEndpoint& endpoint, TransferHandoffRequest request,
    TransferHandoffResponse& response, const WindowHookModule* windowHook = nullptr,
    const ImageProtectionHandoffFields* imageProtection = nullptr, bool* protectionTerminalRequired = nullptr)
{
    if (protectionTerminalRequired) *protectionTerminalRequired = true; // 未知、丢包、旧回包均保留原终结责任。
    // 输入本轮配置端点与冻结目标请求；同步等待目标外布防回执，输出成功/原生错误。
    if (endpoint.pipeName.empty() || endpoint.token.empty() || endpoint.token.size() >= 128 ||
        !endpoint.hostPid || !endpoint.hostCreation) { SetLastError(ERROR_INVALID_PARAMETER); return false; }
    HANDLE host = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, endpoint.hostPid);
    const bool sameHost = host && transferProcessCreation(host) == endpoint.hostCreation;
    if (host) CloseHandle(host);
    if (!sameHost) { SetLastError(ERROR_INVALID_HANDLE); return false; }
    wcscpy_s(request.token, endpoint.token.c_str());
    request.sourceCreation = transferProcessCreation(GetCurrentProcess());
    request.sourceTid = GetCurrentThreadId();
    request.sourceThreadCreation = transferThreadCreation(GetCurrentThread());
    if (!request.sourceCreation || !request.sourceTid || !request.sourceThreadCreation)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return false;
    }
    // AACR1已在入口冻结原时点；保留该来源，与同操作号的请求正文精确关联。
    // 其它旧调用方未提供时才在首次连接前取时，Pending重连始终使用同一值。
    if (!request.requestedUtc) {
        FILETIME requested{};
        GetSystemTimePreciseAsFileTime(&requested);
        request.requestedUtc = (std::uint64_t(requested.dwHighDateTime) << 32) | requested.dwLowDateTime;
    }
    std::unique_ptr<WindowHookHandoffRequest> hookWire;
    if (windowHook) {
        hookWire = std::make_unique<WindowHookHandoffRequest>();
        hookWire->request = request;
        hookWire->request.size = sizeof(WindowHookHandoffRequest);
        hookWire->module = *windowHook;
    }
    ImageProtectionHandoffRequest protectionWire;
    if (imageProtection) {
        if (windowHook || request.kind != static_cast<DWORD>(TransferHandoffKind::ImageProtection)) {
            SetLastError(ERROR_INVALID_PARAMETER); return false;
        }
        protectionWire.request = request;
        protectionWire.request.size = sizeof(protectionWire);
        protectionWire.protection = *imageProtection;
    }
    auto deadline = GetTickCount64() + 15000; // 普通Pending仍受原15秒预算限制。
    // Pending仅释放单客户端连接，Hook继续等待最终ACK；让后台安装期间的其它交接也能被主worker服务。
    while (GetTickCount64() < deadline) {
        HANDLE pipe = CreateFileW(endpoint.pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            const auto error = GetLastError();
            if (error != ERROR_PIPE_BUSY) { SetLastError(error); return false; }
            WaitNamedPipeW(endpoint.pipeName.c_str(), 20);
            continue;
        }
        ULONG server = 0;
        DWORD mode = PIPE_READMODE_MESSAGE;
        const auto beforeWrite = GetTickCount64();
        const auto remaining = static_cast<DWORD>(deadline > beforeWrite ? deadline - beforeWrite : 0);
        SetLastError(ERROR_SUCCESS); // 同宿主PID不匹配时给出本次认证错误，不继承上次PipeBusy。
        bool ok = remaining && GetNamedPipeServerProcessId(pipe, &server) && server == endpoint.hostPid &&
            SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);
        if (ok) ok = injectionPipeTransfer(pipe, imageProtection ? static_cast<void*>(&protectionWire) :
            hookWire ? static_cast<void*>(hookWire.get()) : static_cast<void*>(&request),
            imageProtection ? sizeof(protectionWire) : hookWire ? sizeof(WindowHookHandoffRequest) : sizeof(request), true, nullptr, remaining);
        const auto now = GetTickCount64();
        if (ok) ok = now < deadline && injectionPipeTransfer(pipe, &response, sizeof(response), false, nullptr,
            static_cast<DWORD>(deadline - now));
        const auto nativeError = GetLastError();
        DWORD error = ok ? ERROR_SUCCESS : GetTickCount64() >= deadline ? ERROR_TIMEOUT :
            nativeError ? nativeError : ERROR_ACCESS_DENIED;
        CloseHandle(pipe);
        const bool notRegistered = ok && response.version >= 11 && request.version >= 11 &&
            imageProtection && imageProtection->phase == 1 && response.error == ERROR_NOT_SUPPORTED &&
            response.reserved == kImageProtectionBeginNotRegistered && !response.rangeBase && !response.rangeBytes;
        if (ok && (response.size != sizeof(response) || !response.version || response.version > kTransferHandoffVersion ||
            (response.reserved && !notRegistered))) {
            ok = false; error = ERROR_INVALID_DATA;
        }
        if (ok && notRegistered && protectionTerminalRequired) *protectionTerminalRequired = false;
        if (ok && response.error == kTransferHandoffPaused) {
            // 已核对宿主进程/管道且结构匹配的暂停回包才延长；不将暂停解释为成功接管。
            // 控制器死亡/断连仍由下一轮CreateFile和IO失败即时结束，不无限等待普通Pending。
            deadline = GetTickCount64() + 15000;
            Sleep(5);
            continue;
        }
        if (ok && response.error == ERROR_IO_PENDING) { Sleep(5); continue; }
        if (ok && response.error) { ok = false; error = response.error; }
        SetLastError(error);
        return ok;
    }
    SetLastError(ERROR_TIMEOUT);
    return false;
}
}
