#include "ApiMonitorCapture.h"
#include "ApiMonitorInjection.h"
#include "ApiMonitorInjectionProtocol.h"
#include "evidence/ApiThreadResumeFields.h"
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
#include "ApiMonitorInjectionBroker.h"
#ifdef _WIN64
#include "ApiMonitorR0Injection.h"
#endif
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <cwchar>
#include <stdexcept>
#include <set>
#include <thread>

namespace ks::winapi_monitor {
bool CaptureAgentLoaderIdentity(HANDLE process, HANDLE thread, CaptureAgentLoaderThread& out)
{
    out = {};
    const auto pid = GetProcessId(process), tid = GetThreadId(thread);
    if (!pid || !tid || GetProcessIdOfThread(thread) != pid) { SetLastError(ERROR_INVALID_HANDLE); return false; }
    FILETIME pc{}, pe{}, pk{}, pu{}, tc{}, te{}, tk{}, tu{};
    if (!GetProcessTimes(process, &pc, &pe, &pk, &pu) ||
        !GetThreadTimes(thread, &tc, &te, &tk, &tu)) return false;
    const auto number = [](FILETIME value) { return (std::uint64_t{value.dwHighDateTime} << 32) | value.dwLowDateTime; };
    if (!number(pc) || number(tc) < number(pc)) { SetLastError(ERROR_INVALID_DATA); return false; }
    HANDLE retainedProcess = nullptr, retainedThread = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &retainedProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) return false;
    std::shared_ptr<void> processPin(retainedProcess, [](void* value) { CloseHandle(value); });
    if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &retainedThread,
        THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) return false;
    std::shared_ptr<void> threadPin(retainedThread, [](void* value) { CloseHandle(value); });
    out = {pid, tid, number(pc), number(tc), std::move(processPin), std::move(threadPin)};
    return true;
}
#ifdef _WIN64
namespace {
struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE v = nullptr) : value(v) {}
    ~Handle() { reset(); }
    void reset(HANDLE v = nullptr) { if (value && value != INVALID_HANDLE_VALUE) ::CloseHandle(value); value = v; }
};
bool processAlive(HANDLE process) {
    return ::WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}
template<std::size_t N> std::wstring text(const wchar_t (&s)[N]) {
    return {s, std::find(s, s + N, L'\0')};
}
std::wstring uniqueSession() {
    LARGE_INTEGER counter{}; ::QueryPerformanceCounter(&counter);
    return L"cli_" + std::to_wstring(::GetCurrentProcessId()) + L"_" + std::to_wstring(counter.QuadPart);
}
// Publish a complete UTF-16 INI in one rename. Never expose a partially written
// config to a resident Agent, and never leave a failed temp file in the namespace.
bool publish(const std::wstring& path, const std::wstring& body, DWORD pid, std::wstring& error,
             HANDLE residentTarget = nullptr) {
    const std::wstring data = L"\xfeff" + body; // 先分配完整UTF16文本，失败时尚未创建临时文件。
    if (data.size() > (std::numeric_limits<std::size_t>::max)() / sizeof(wchar_t))
        return platformFailure(&error, L"session config byte count overflow", ERROR_ARITHMETIC_OVERFLOW);
    const auto temporary = path + L"." + uniqueSession() + L".tmp";
    Handle file(::CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) return platformFailure(&error, L"create session config", ::GetLastError());
    const auto bytes = data.size() * sizeof(wchar_t); // 总字节数保留size_t，每次Win32写入才收窄到DWORD。
    std::size_t offset = 0; // 已写字节数，短写继续推进，零进度明确失败而不无限等待。
    bool ok = true;
    while (offset < bytes)
    {
        const auto count = static_cast<DWORD>((std::min)(bytes - offset,
            static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
        DWORD written = 0; // 本次实际写入量，不能以请求量代替平台回执。
        if (!::WriteFile(file.value, reinterpret_cast<const BYTE*>(data.data()) + offset, count, &written, nullptr))
        {
            ok = false;
            break;
        }
        if (!written || written > count)
        {
            ::SetLastError(ERROR_WRITE_FAULT);
            ok = false;
            break;
        }
        offset += written; // written<=count<=remaining，累计不会回绕。
    }
    if (ok) ok = ::FlushFileBuffers(file.value) != FALSE;
    const DWORD failure = ok ? ERROR_SUCCESS : ::GetLastError(); file.reset();
    if (ok) ok = grantSessionFileRead(temporary, pid, &error, residentTarget);
    if (ok) {
        // GetPrivateProfileString may briefly open a resident Agent's old INI
        // without delete sharing. Retry the atomic rename, never truncate it.
        const auto deadline = ::GetTickCount64() + 2000;
        while (true) {
            if (residentTarget && !processAlive(residentTarget)) {
                ok = platformFailure(&error, L"resident target exited before config publication", ERROR_PROCESS_ABORTED);
                break;
            }
            if (::MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) break;
            const auto code = ::GetLastError();
            if ((code != ERROR_ACCESS_DENIED && code != ERROR_SHARING_VIOLATION) || ::GetTickCount64() >= deadline) {
                ok = platformFailure(&error, L"publish session config", code); break;
            }
            ::Sleep(10);
        }
    }
    if (!ok) { ::DeleteFileW(temporary.c_str()); if (error.empty()) platformFailure(&error, L"write session config", failure ? failure : ERROR_WRITE_FAULT); }
    return ok;
}
struct Reader {
    CaptureProcess evidence;
    Handle process, pipe;
    std::wstring pipeName;
    SessionLease lease;
    std::unique_ptr<CoverageSnapshotReceiver> receiver;
    ApiMonitorEventPacket packet{};
    DWORD offset = 0; // 当前未拼完的原包字节数，EOF仍按此字段判定截断。
    std::array<unsigned char, sizeof(ApiMonitorEventPacket) * 64> readBuffer{}; // 同一字节管道的有界预读，不改变原包顺序。
    DWORD readOffset = 0, readBytes = 0; // 时间片结束后保留尚未交付的原字节，下一轮先消费再读管道。
    bool agentFailed = false;
    std::uint64_t installRevision = 0;
    DWORD pendingEofError = 0; // 包边界EOF先留原错误，沿既有清退流程等待同一进程对象的最终退出事实。
};

// 沿原采集轮询确认同一已保留进程对象的终态；不重开PID，不延长采集或等待目标结束。
void observeProcessExit(Reader& reader)
{
    auto& state = reader.evidence; // 退出和读码失败均归属此reader已核验的强实例。
    if (!state.exited)
    {
        state.exited = ::WaitForSingleObject(reader.process.value, 0) == WAIT_OBJECT_0;
    }
    if (!state.exited || state.exitCode.has_value() || state.exitCodeError != ERROR_SUCCESS)
    {
        return; // 活目标无退出码；终态已读或首次读错后不在每轮反复查询。
    }
    DWORD code = 0; // 进程对象已signaled，因此259也可作为实际退出码，不能按STILL_ACTIVE再次推断存活。
    if (::GetExitCodeProcess(reader.process.value, &code))
    {
        state.exitCode = code;
    }
    else
    {
        const auto error = ::GetLastError(); // 在任何后续系统调用前冻结查询失败。
        state.exitCodeError = error ? error : ERROR_GEN_FAILURE;
    }
}

bool hasActiveObservation(const CaptureProcess& process) {
    return std::any_of(process.coverage.begin(), process.coverage.end(), [](const auto& item) {
        const auto kind = static_cast<HookKind>(item.hookKind);
        const auto state = static_cast<CoverageState>(item.coverageState);
        return item.apiId && item.hookAddress
            && (kind == HookKind::Strong || kind == HookKind::Raw || kind == HookKind::DynamicExtension)
            && (state == CoverageState::Installed || state == CoverageState::SharedEntry);
    });
}

void finishPipeRead(Reader& reader, CaptureResult& result, DWORD failure) {
    auto& state = reader.evidence;
    const bool eof = failure == ERROR_BROKEN_PIPE || failure == ERROR_PIPE_NOT_CONNECTED || failure == ERROR_HANDLE_EOF;
    // 读包期间目标可能已退出；EOF按保留的同一进程对象重读，不能用本轮读包前的存活快照误记故障。
    if (eof)
    {
        observeProcessExit(reader);
    }
    if (reader.offset) { ++result.invalidPackets; state.coverageStale = true; }
    // 关闭管道可能先于进程对象置为signaled；只有完整包EOF延后归因，不能延后真实读错或截断包。
    if (eof && !reader.offset)
    {
        reader.pendingEofError = failure ? failure : ERROR_HANDLE_EOF;
    }
    else
    {
        state.pipeError = failure ? failure : ERROR_HANDLE_EOF;
        state.coverageStale = true;
    }
    if (reader.receiver->stale() || (state.finalRevision && state.revision < state.finalRevision))
        state.coverageStale = true;
    state.cleanPipeEof = eof && !reader.offset;
    reader.pipe.reset(); state.pipeDisconnected = true;
}
class Capture final : public CaptureCleanup {
public:
    Capture(const CaptureRequest& r, const std::atomic_bool& c) : request(r), cancel(&c) {}
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
    ~Capture() { if (broker) broker->stop(); }
#endif
    CaptureResult run(CaptureResult& failed);
    CaptureCleanupStatus Retry() override;
    CaptureCleanupStatus Read() const override;
    bool Complete() const noexcept override { return cleanupConfirmed.load(); } // 端侧退出判据不依赖回执分配。
    // 回执生成异常时由入口调用；解除调用栈借用，保留原异常及全部原生所有权。
    void retainException(std::exception_ptr failure) noexcept;
    void failureReceipt(CaptureResult& failed) noexcept; // 异常后搬运已冻结事实；原配置身份和reader仍归原控制器。
private:
    CaptureRequest request; // 原配置拥有型拷贝；返回前清除全部借用回调。
    const std::atomic_bool* cancel; // 仅首次run借用，返回前解除，不参与恢复。
    CaptureResult result;
    std::mutex retryMutex; // 串行化原管道的清退尝试，不阻塞UI读取已发布快照。
    mutable std::mutex cleanupMutex; // 仅保护已发布的值快照，不覆盖原生清退等待。
    CaptureCleanupStatus cleanupStatus; // 不改变首次返回的CaptureResult。
    std::atomic_bool cleanupConfirmed{false}; // 完整快照发布之后才确认，发布失败保持原控制器。
    std::uint64_t recoveryAttempts = 0, latePackets = 0; // 只由原串行worker更新，发布时再复制。
    bool recovering = false; // 恢复包只更新原reader，不再入档、过滤或调用业务回调。
    SessionLease rootLease;
    CooperativeSessionDirectory cooperativeDirectory;
#ifndef KSWORD_APIMON_COOPERATIVE_ONLY
    Handle cancelEvent;
#ifndef KSWORD_APIMON_STRICT_CAPTURE_ONLY
    std::unique_ptr<InjectionBroker> broker;
    std::vector<InjectionParticipant> brokerParticipants; // 原broker交出的强对象，reader建立失败仍保留以便重试。
#endif
#endif
    std::vector<std::unique_ptr<Reader>> readers;
    std::vector<DWORD> pendingChildren;
    bool stopping = false, callbackFailed = false;
    std::wstring configBody;
    std::uint64_t scopePublished = 0;
    std::uint64_t startedAt = ::GetTickCount64();
    bool residentOnly() const { return request.residentCreationFileTime != 0; }
    bool attaching() const { return request.attachCreationFileTime != 0; }
    bool strictObservation() const { return residentOnly() || attaching(); }
    bool cancelled() const { return cancel && cancel->load(); } // 恢复阶段已解除借用取消源。
    // 输入已完成阶段，输出通知是否成功；不查询新进程、不增加采集线程或轮询。
    bool reportStartup(CaptureStartupStage stage);
    bool start(CaptureResult& failed);
    bool addReader(DWORD pid, std::uint64_t expected = 0, HANDLE retainedProcess = nullptr);
    bool poll(); // 仅返回原管道是否仍有实际可读积压，不能替代来源/清退事实。
    bool publishThreadScope();
    bool pollReader(Reader& reader);
    void consume(Reader& reader, const ApiMonitorEventPacket& packet);
    void discoverChildren();
    bool writeStop(DWORD pid, std::uint64_t creation, bool root, bool* written = nullptr);
    void cleanup();
    void detachCallbacks(); // run返回前解除全部调用端引用，不触碰原句柄和租约。
    void snapshotCleanup(); // 内部短锁发布原reader事实，调用方不能持cleanupMutex。
    void error(const std::wstring& value) { result.errors.push_back(value); }
};

bool Capture::reportStartup(CaptureStartupStage stage)
{
    if (!strictObservation() || stopping || callbackFailed)
    {
        return !callbackFailed; // 清退只排空原包，不能追认新的启动里程碑。
    }
    if (result.startup && stage <= result.startup->stage)
    {
        return true; // 重复控制包不触发相同阶段的显示和回调。
    }
    const auto& root = readers.front()->evidence; // 启动只属于已固定的根目标。
    CaptureStartupProgress progress; // 本次阶段的累计事实，全部来自同一控制器。
    progress.stage = stage;
    progress.pid = root.pid;
    progress.creationFileTime = root.creation;
    progress.elapsedMs = ::GetTickCount64() - startedAt;
    FILETIME utc{}; ::GetSystemTimePreciseAsFileTime(&utc);
    progress.utc100ns = (std::uint64_t{utc.dwHighDateTime} << 32) | utc.dwLowDateTime;
    LARGE_INTEGER counter{}, frequency{};
    if (::QueryPerformanceCounter(&counter)) progress.qpc = counter.QuadPart;
    if (::QueryPerformanceFrequency(&frequency)) progress.qpcFrequency = frequency.QuadPart;
    progress.session = root.connected ? root.session : 0;
    progress.coverageRevision = result.readyCoverageRevision.value_or(0);
    progress.attachmentIdentityVerified = result.attachmentIdentityVerified;
    progress.agentLoadAttempted = result.agentLoadAttempted;
    progress.agentModuleVerified = result.agentModuleVerified;
    progress.reusedResident = result.reusedResident;
    progress.configPublished = result.configPublished;
    result.startup = progress;
    if (request.onStartupProgress)
    {
        try
        {
            request.onStartupProgress(progress); // 调用端仅借用值，不获得目标句柄或装载权。
        }
        catch (...)
        {
            callbackFailed = true;
            error(L"startup progress callback failed");
            return false;
        }
    }
    return true;
}

bool Capture::addReader(DWORD pid, std::uint64_t expected, HANDLE retainedProcess) {
    for (const auto& reader : readers) {
        if (reader->evidence.pid == pid && (!expected || reader->evidence.creation == expected)) return true;
    }
    if (readers.size() >= 8192) { error(L"child reader capacity exceeded"); return false; }
    auto reader = std::make_unique<Reader>(); reader->evidence.pid = pid;
    if (retainedProcess) {
        HANDLE duplicate = nullptr; // 复制原对象句柄；不以同PID的后来对象代替。
        if (::DuplicateHandle(::GetCurrentProcess(), retainedProcess, ::GetCurrentProcess(), &duplicate,
            0, FALSE, DUPLICATE_SAME_ACCESS)) reader->process.reset(duplicate);
    } else {
        // 行为分析只在本次既有准入打开时附带所需权限，不逐API包重新打开来源或当前子PID。
        constexpr DWORD readerAccess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE; // 原监控的必要查询权限。
        if (strictObservation() && request.retainProcessImageReadAccess && pid == request.pid)
        {
            constexpr DWORD imageReadAccess = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE;
            const DWORD optionalDuplicate = request.captureCreatedProcessImages ? PROCESS_DUP_HANDLE : 0;
            reader->process.reset(::OpenProcess(imageReadAccess | optionalDuplicate, FALSE, pid));
            if (!reader->process.value && optionalDuplicate)
                reader->process.reset(::OpenProcess(imageReadAccess, FALSE, pid));
        }
        if (!reader->process.value && strictObservation() && request.captureCreatedProcessImages)
        {
            reader->process.reset(::OpenProcess(readerAccess | PROCESS_DUP_HANDLE, FALSE, pid));
        }
        if (!reader->process.value)
        {
            // 可选映像资料不能扩大原采集的准入门槛；权限不足时沿用原只查询对象及未知名称。
            reader->process.reset(::OpenProcess(readerAccess, FALSE, pid));
        }
    }
    if (!reader->process.value) { error(L"open capture target " + std::to_wstring(pid) + L"; error=" + std::to_wstring(::GetLastError())); return false; }
    reader->evidence.creation = processCreationIdentity(reader->process.value);
    if (!reader->evidence.creation || (expected && reader->evidence.creation != expected)) {
        error(L"capture target identity changed: " + std::to_wstring(pid)); return false;
    }
    std::wstring session = result.sessionId;
    if (pid != request.pid) {
        DWORD failure = 0;
        if (!reader->lease.acquire(pid, &failure)) { error(L"child session lease unavailable: " + std::to_wstring(pid)); return false; }
        wchar_t value[1024]{};
        ::GetPrivateProfileStringW(L"monitor", L"session_id", L"", value, 1024, buildConfigPathForPid(pid).c_str());
        session = value;
        if (session.rfind(result.sessionId + L"_", 0) != 0) { error(L"foreign child session rejected"); return false; }
    }
    reader->evidence.session = sessionIdentity(session);
    reader->pipeName = buildPipeNameForPid(pid);
    // A previous session can still be closing its fixed-PID pipe. Use the
    // existing configurable endpoint so it cannot mask this session's handshake.
    if (strictObservation()) reader->pipeName += L"_" + session;
    reader->receiver = std::make_unique<CoverageSnapshotReceiver>(pid, reader->evidence.session);
    readers.push_back(std::move(reader)); return true;
}
bool Capture::start(CaptureResult& failed) {
    result.sessionId = uniqueSession();
    failed.sessionId = result.sessionId; // 原生发布前预留原会话身份，异常返回不再分配身份字符串。
    DWORD failure = 0;
    if (!rootLease.acquire(request.pid, &failure)) { error(L"session lease unavailable; error=" + std::to_wstring(failure)); return false; }
    if (!addReader(request.pid, attaching() ? request.attachCreationFileTime : request.residentCreationFileTime)) return false;
    const auto& rootReader = *readers.front();
    failed.processes.push_back(rootReader.evidence); // 先保留强实例身份；完整当前事实仍可从原cleanup读取。
    if (attaching()) {
        if (!processAlive(rootReader.process.value)) { error(L"attachment target exited before admission"); return false; }
        result.attachmentIdentityVerified = true;
    }
    if (!reportStartup(CaptureStartupStage::IdentityVerified)) return false;
    std::wstring detail;
    if (!resolveAgentPath(request.pid, request.agentPath, &result.agentPath, &detail)) { error(detail); return false; }
    failed.agentPath = result.agentPath; // 只在产生原生采集责任前复制路径。
    if (!reportStartup(CaptureStartupStage::AgentResolved)) return false;
    if (residentOnly()) {
        if (cancelled()) return false;
        if (!processAlive(rootReader.process.value)) { error(L"resident capture target exited"); return false; }
        DWORD moduleError = ERROR_SUCCESS;
        if (!remoteImageLoaded(request.pid, result.agentPath, &moduleError)) {
            error(L"resident product Agent not verified; error=" + std::to_wstring(moduleError));
            return false;
        }
        result.reusedResident = true;
        result.agentModuleVerified = true; // 合作模式只核对已有模块，不尝试装载。

        // 合作采集只读已启用 Agent，专用目录属于本轮，不能走旧入口的共享目录授权。
        const auto selection = cooperativeDirectory.open(failure);
        if (selection == CooperativeSessionDirectory::Selection::Unset) {
            error(L"KSWORD_APIMON_COOPERATIVE_SESSION_V1 must name a private session directory");
            return false;
        }
        if (selection == CooperativeSessionDirectory::Selection::Rejected) {
            error(L"cooperative session directory rejected; error=" + std::to_wstring(failure));
            return false;
        }
        if (!cooperativeDirectory.matchesUser(request.pid)) {
            error(L"cooperative session requires the same user as the resident target");
            return false;
        }
        result.configPath = cooperativeDirectory.configPath(request.pid, request.residentCreationFileTime);
        result.stopPath = cooperativeDirectory.stopPath(request.pid, request.residentCreationFileTime);
    }
#ifndef KSWORD_APIMON_COOPERATIVE_ONLY
    else {
        if (!addSessionDirectoryReader(request.pid, &detail)) { error(detail); return false; }
        result.configPath = buildConfigPathForPid(request.pid);
        result.stopPath = buildStopFlagPathForPid(request.pid);
        cancelEvent.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!cancelEvent.value) { error(L"create cancellation event failed"); return false; }
    }
#endif
    failed.configPath = result.configPath;
    failed.stopPath = result.stopPath; // 异常回执与恢复控制器都保留原配置和停止标记身份。
    // 桌面严格观察可显式附加一个实例，始终不生成子进程装载端点。
    InjectionEndpoint endpoint; // 合作路径保持空端点，沿用现有 Agent 配置格式。
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
    if (request.autoChildren) {
        broker = std::make_unique<InjectionBroker>();
        InjectionBroker::Injector childInjector;
        if (request.useR0Injection) childInjector = [](DWORD pid, const std::wstring& path, std::wstring* error,
                std::uint64_t creation, HANDLE stop) { return injectAgentR0(pid, path, error, stop, creation); };
        if (!broker->start(request.pid, result.agentPath, result.sessionId, result.stopPath, &detail, std::move(childInjector))) { error(detail); return false; }
        endpoint = broker->endpoint();
    }
#endif
    std::wstring sid;
    if (!currentProcessUserSidString(&sid)) { error(L"read controller SID failed"); return false; }
    std::wstring body = L"[monitor]\r\n";
    auto append = [&](const std::wstring& key, const std::wstring& value) { body += key + L"=" + value + L"\r\n"; };
    for (const auto& option : request.options) append(option.first, option.second);
    if (strictObservation()) {
        append(L"fake_success_enabled", L"0");
        append(L"fake_success_raw_fallback", L"0");
        append(L"clipboard_read_action", L"allow");
        append(L"clipboard_write_action", L"allow");
        append(L"clipboard_enum_action", L"allow");
    }
    append(L"pipe_name", rootReader.pipeName); append(L"session_id", result.sessionId);
    append(L"stop_flag_path", result.stopPath); append(L"root_stop_flag_path", result.stopPath);
    append(L"controller_sid", sid); append(L"agent_dll_path", result.agentPath);
    append(L"auto_inject_child", request.autoChildren ? L"1" : L"0");
    append(L"injection_broker_pipe", endpoint.pipeName); append(L"injection_broker_token", endpoint.token);
    append(L"injection_broker_pid", std::to_wstring(endpoint.hostPid)); append(L"injection_broker_creation", std::to_wstring(endpoint.hostCreation));
    append(L"transfer_handoff_pipe", request.transferHandoff.pipeName);
    append(L"transfer_handoff_token", request.transferHandoff.token);
    append(L"transfer_handoff_pid", std::to_wstring(request.transferHandoff.hostPid));
    append(L"transfer_handoff_creation", std::to_wstring(request.transferHandoff.hostCreation));
    // 保护同步独立发布，普通PID附加无需开放自动跨进程接续。
    append(L"image_protection_handoff_pipe", request.imageProtectionHandoff.pipeName);
    append(L"image_protection_handoff_token", request.imageProtectionHandoff.token);
    append(L"image_protection_handoff_pid", std::to_wstring(request.imageProtectionHandoff.hostPid));
    append(L"image_protection_handoff_creation", std::to_wstring(request.imageProtectionHandoff.hostCreation));
    append(L"image_protection_self_main_only", request.imageProtectionSelfMainOnly ? L"1" : L"0");
    append(L"image_protection_self_owner_enabled", request.imageProtectionSelfOwnerEnabled ? L"1" : L"0");
    if (cancelled() || !processAlive(rootReader.process.value)) return false;
    if (strictObservation() && request.beforeResidentPublish) {
        request.beforeResidentPublish(rootReader.process.value);
        if (cancelled() || !processAlive(rootReader.process.value)) return false;
    }
    configBody = std::move(body);
    if (!publishThreadScope()) return false;
    result.configPublished = true;
    if (!reportStartup(CaptureStartupStage::ConfigPublished)) return false;
    if (strictObservation() && (cancelled() || !processAlive(rootReader.process.value))) return false;
    if (!::DeleteFileW(result.stopPath.c_str()) && ::GetLastError() != ERROR_FILE_NOT_FOUND) { error(L"remove old stop marker failed"); return false; }
#ifndef KSWORD_APIMON_COOPERATIVE_ONLY
    if (!residentOnly()) result.reusedResident = remoteImageLoaded(request.pid, result.agentPath);
    if (!residentOnly() && !result.reusedResident) {
        result.agentLoadAttempted = true;
        if (!reportStartup(CaptureStartupStage::AgentLoadStarted)) return false;
        // The injector has a bounded native wait; a watcher translates Ctrl+C to
        // its cancellation handle without ever closing handles from another thread.
        std::atomic_bool done{false};
        std::thread watcher([&] { while (!done.load()) { if (cancelled()) { ::SetEvent(cancelEvent.value); break; } ::Sleep(10); } });
        bool injected = false;
        try {
#ifdef KSWORD_APIMON_STRICT_CAPTURE_ONLY
            // 复用原双架构 R3 装载器；WOW64 由目标 PE 导出和既有 x86 stub 处理。
            injected = injectAgent(request.pid, result.agentPath, &detail, cancelEvent.value,
                readers.front()->evidence.creation, request.onAgentLoaderThread);
#else
            injected = request.useR0Injection
                ? injectAgentR0(request.pid, result.agentPath, &detail, cancelEvent.value, readers.front()->evidence.creation)
                : injectAgent(request.pid, result.agentPath, &detail, cancelEvent.value, readers.front()->evidence.creation,
                    request.onAgentLoaderThread);
#endif
        }
        catch (...) { done.store(true); watcher.join(); throw; }
        done.store(true); watcher.join();
        if (!injected) { error(detail); return false; }
    }
    if (attaching()) {
        result.agentModuleVerified = processAlive(rootReader.process.value)
            && processCreationIdentity(rootReader.process.value) == request.attachCreationFileTime
            && remoteImageLoaded(request.pid, result.agentPath);
        if (!result.agentModuleVerified) { error(L"attached product Agent module not verified on the frozen target"); return false; }
    }
#endif
    if (strictObservation() && result.agentModuleVerified &&
        !reportStartup(CaptureStartupStage::AgentModuleVerified)) return false;
    const auto deadline = ::GetTickCount64() + request.startupTimeoutMs;
    while (::GetTickCount64() < deadline && !cancelled()) {
        const bool pipeBacklog = poll();
        const auto& root = rootReader.evidence;
        if (callbackFailed) return false;
        if (request.threadScope && !request.threadScope->Ready()) {
            error(request.threadScope->Error()); return false;
        }
        const bool scopeTransportReady = !request.threadScope || request.threadScope->TransportReady();
        if (strictObservation()) {
            if (root.exited || root.installFailed || rootReader.agentFailed || root.pipeError || root.removed
                || !processAlive(rootReader.process.value)) return false;
            if (cancelled() || ::GetTickCount64() >= deadline) break;
            if (root.installed) {
                // 配置驱动的附加安装先于首个覆盖快照发出 HooksInstalled，安装回执本身
                // 没有修订。此时仍须由当前完整快照和活动观察 Hook 完成同一核验，
                // 不能用未知修订直接判定启动失败。
                const bool revisionCoversInstall = !rootReader.installRevision
                    || root.revision >= rootReader.installRevision;
                // The sender can supersede a snapshot before transmitting it. A newer
                // complete snapshot is sufficient when it still confirms active coverage.
                if (scopeTransportReady && root.coverageComplete && !root.coverageStale && root.revision && revisionCoversInstall) {
                    if (!hasActiveObservation(root)) {
                        error(L"resident Agent coverage has no active observational hook");
                        return false;
                    }
                    result.readyCoverageRevision = root.revision;
                    return reportStartup(CaptureStartupStage::Ready);
                }
            }
        } else {
            if (root.installed && scopeTransportReady) return true;
            if (root.exited || root.installFailed || root.pipeError || root.removed) return false;
        }
        if (!pipeBacklog) {
            if (!request.controlWakeEvent || ::WaitForSingleObject(request.controlWakeEvent, 5) == WAIT_FAILED) ::Sleep(5);
        }
    }
    error(cancelled() ? L"startup cancelled" : request.threadScope && !request.threadScope->TransportReady()
        ? L"timed out waiting for authenticated Agent thread-scope transport confirmation" : strictObservation()
        ? L"timed out waiting for resident Agent installation and verified coverage"
        : L"timed out waiting for HooksInstalled");
    return false;
}
void Capture::consume(Reader& reader, const ApiMonitorEventPacket& packet) {
    auto& state = reader.evidence;
    if (packet.size != sizeof(packet) || packet.version != kProtocolVersion || packet.pid != state.pid || packet.sessionIdentity != state.session) {
        ++result.invalidPackets; return;
    }
    if (recovering) ++latePackets; // 晚到原会话包只用于下方控制/覆盖确认，永不重新入档。
    if (request.threadScope && state.pid == request.pid &&
        packet.category == static_cast<std::uint32_t>(EventCategory::Internal) &&
        wcsncmp(packet.moduleName, L"Agent", std::size(packet.moduleName)) == 0 &&
        wcsncmp(packet.apiName, L"ThreadScopeApplied", std::size(packet.apiName)) == 0) {
        if (packet.eventKind == static_cast<std::uint32_t>(EventKind::ApiCall) &&
            packet.resultKind == static_cast<std::uint32_t>(EventResultKind::StatusCode) && packet.resultCode == 0 &&
            packet.snapshotRevision == kThreadScopeMappingVersion) {
            request.threadScope->Acknowledge(packet.operationId, packet.snapshotRevision);
        } else {
            const auto detail = L"Agent thread-scope transport unsupported or rejected; version=" +
                std::to_wstring(packet.snapshotRevision) + L"; status=" + std::to_wstring(packet.resultCode) +
                L"; " + text(packet.detailText);
            request.threadScope->RejectPublication(detail);
            reader.agentFailed = true;
            error(detail);
        }
    }
    const auto resumeApi = Ksword::Evidence::ApiThreadResumeDeclarationIndex(packet);
    if (resumeApi && !recovering) ++state.resumeReceived[*resumeApi];
    if (request.onVerifiedPacket && !callbackFailed) {
        try {
            request.onVerifiedPacket(packet);
            if (resumeApi && !recovering) ++state.resumeCallbackReturned[*resumeApi];
        } catch (...) {
            callbackFailed = true;
            error(L"verified packet callback failed");
        }
    }
    if (Ksword::Evidence::DeclaresApiResumeProducerState(packet)) {
        if (!Ksword::Evidence::ReadApiResumeProducerState(packet)) {
            ++result.invalidPackets;
            error(L"invalid Resume producer state packet");
        }
        return; // 原核验回调已逐字节交writer；不参与coverage快照、业务scope/preFilter或调用计数。
    }
    if (isCoverageEvent(packet.eventKind)) {
        if (reader.receiver->consume(packet)) {
            state.coverage = reader.receiver->items(); state.revision = reader.receiver->revision(); state.coverageComplete = true;
        }
        state.coverageStale = reader.receiver->stale(); return;
    }
    ++result.received;
    if (packet.category == static_cast<std::uint32_t>(EventCategory::Internal) && text(packet.moduleName) == L"Agent"
        && (!strictObservation() || (packet.eventKind == static_cast<std::uint32_t>(EventKind::ApiCall)
            && packet.resultKind == static_cast<std::uint32_t>(EventResultKind::StatusCode)))) {
        const auto name = text(packet.apiName);
        if (name == L"SessionReady" && packet.resultCode == 0)
        {
            state.sessionReady = true;
            if (state.pid == request.pid) reportStartup(CaptureStartupStage::SessionReady);
        }
        if (name == L"HooksInstalled" && (!strictObservation() || (state.sessionReady && packet.resultCode == 0))) {
            state.installed = true;
            reader.installRevision = packet.snapshotRevision;
            if (state.pid == request.pid) reportStartup(CaptureStartupStage::HooksInstalled);
        }
        // ACK必须来自本会话的成功通知；目标退出只更新exited，不写removed。
        if (name == L"HooksRemoved" && packet.resultCode == 0 && (!strictObservation() || state.sessionReady)) {
            state.removed = true;
            state.finalRevision = packet.snapshotRevision;
        }
        if (name == L"InstallHooksFailed") state.installFailed = true;
        if (name == L"AgentFailure") {
            reader.agentFailed = true;
            error(L"Agent failure: " + text(packet.detailText));
        }
        if (name == L"TransferReturnDeliveryIncomplete") {
            // 同一可信Agent的实际排空失败/跳过诊断进入原errors，使本次覆盖保持partial，不虚增丢包。
            // 不把未确认改成该返回必丢，也不停止仍可继续的原采集或原已准入目的责任。
            error(L"destination return delivery unconfirmed; status=" + std::to_wstring(packet.resultCode) +
                L"; " + text(packet.detailText));
        }
        if (name == L"HooksPartial") state.partialHooks = true;
        if (name == L"AutoInjectChild" && request.autoChildren && !stopping) {
            const auto detail = text(packet.detailText); const auto marker = detail.find(L"childPid=");
            if (marker != std::wstring::npos) {
                const auto begin = detail.c_str() + marker + 9; wchar_t* end = nullptr;
                const auto pid = std::wcstoul(begin, &end, 10);
                if (end != begin && pid > 4) pendingChildren.push_back(static_cast<DWORD>(pid));
            }
        }
        if (name == L"EventsDropped") {
            const auto value = text(packet.detailText); wchar_t* end = nullptr;
            const auto count = ::_wcstoui64(value.c_str(), &end, 10);
            if (!value.empty() && end && !*end) state.agentDropped = std::max(state.agentDropped, count);
        }
    }
    // Control was consumed above and cannot be excluded. Pre-filtering happens
    // before the bounded event buffer and does not masquerade as packet loss.
    if (recovering) return;
    if (request.preFilter.excludes(packet) || request.importedPreFilter.excludes(packet)) {
        ++result.preFiltered;
        if (resumeApi) ++state.resumePreFiltered[*resumeApi];
        return;
    }
    if (request.collectTimeline) result.timeline.append(packet);
    if (!request.eventLimit) return;
    if (result.events.size() == request.eventLimit) { result.events.pop_front(); ++result.bufferDropped; }
    result.events.push_back(packet);
}
bool Capture::pollReader(Reader& reader) {
    const CaptureIntervalScope interval(result.workerTiming[2]);
    auto& state = reader.evidence;
    observeProcessExit(reader);
    if (!reader.pipe.value) {
        if (state.exited || state.pipeDisconnected || state.pipeError) return false;
        const DWORD flags = strictObservation() ? SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION : 0;
        HANDLE pipe = ::CreateFileW(reader.pipeName.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, flags, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            const auto failure = ::GetLastError();
            if (failure != ERROR_FILE_NOT_FOUND && failure != ERROR_PIPE_BUSY) state.pipeError = failure;
            return false;
        }
        reader.pipe.reset(pipe); ULONG serverPid = 0;
        if (!::GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid != state.pid
            || processCreationIdentity(reader.process.value) != state.creation
            || (strictObservation() && !processAlive(reader.process.value))) {
            state.pipeError = ERROR_ACCESS_DENIED; reader.pipe.reset(); return false;
        }
        state.connected = true;
        if (state.pid == request.pid && !reportStartup(CaptureStartupStage::PipeConnected)) return false;
    }
    // 严格观察回调同步解析符号并归档混合来源；原包上限之外保留时间片，及时让出控制轮询。
    const auto turnStarted = ::GetTickCount64(); // 本轮读包开始时刻，不参与原事件时间或来源身份。
    for (unsigned budget = 0; budget < 512; ++budget) {
        if (budget && strictObservation() && ::GetTickCount64() - turnStarted >= 10) break;
        if (reader.readOffset == reader.readBytes) {
            DWORD available = 0; // 仅缓冲耗尽时查询水位；不为每个1000字节原包重复两个系统调用。
            if (!::PeekNamedPipe(reader.pipe.value, nullptr, 0, nullptr, &available, nullptr)) {
                finishPipeRead(reader, result, ::GetLastError()); return false;
            }
            if (!available) return false;
            DWORD count = 0; // 一次读取同一原管道中已经可读的字节，不等待填满缓冲。
            if (!::ReadFile(reader.pipe.value, reader.readBuffer.data(),
                (std::min)(static_cast<DWORD>(reader.readBuffer.size()), available), &count, nullptr)) {
                finishPipeRead(reader, result, ::GetLastError()); return false;
            }
            if (!count) {
                finishPipeRead(reader, result, ERROR_HANDLE_EOF);
                return false;
            }
            reader.readOffset = 0;
            reader.readBytes = count;
        }
        const auto remaining = static_cast<DWORD>(sizeof(reader.packet)) - reader.offset;
        const auto count = (std::min)(remaining, reader.readBytes - reader.readOffset); // 包边界可跨任意短读，不按ReadFile次数解释事件。
        std::memcpy(reinterpret_cast<unsigned char*>(&reader.packet) + reader.offset,
            reader.readBuffer.data() + reader.readOffset, count);
        reader.readOffset += count;
        reader.offset += count;
        if (reader.offset == sizeof(reader.packet)) { consume(reader, reader.packet); reader.offset = 0; }
    }
    // 512次拼包/10ms只让出到下一轮控制和其它reader；有原字节可读时不能再当作空闲睡眠。
    // 时间片耗尽本身不证明积压，必须沿同一pipe实读水位；读错仍走原终态处理。
    if (reader.readOffset != reader.readBytes) return true; // 已预读但尚未交付的真实积压也不能触发空闲等待。
    DWORD available = 0;
    if (!::PeekNamedPipe(reader.pipe.value, nullptr, 0, nullptr, &available, nullptr)) {
        finishPipeRead(reader, result, ::GetLastError()); return false;
    }
    return available != 0;
}
void Capture::discoverChildren() {
    // Only the authenticated broker can register an injected descendant. Events
    // are notifications; verify the child INI session and retained process ID.
    std::vector<DWORD> candidates; candidates.swap(pendingChildren);
    for (const auto pid : candidates) addReader(pid);
}
bool Capture::poll() {
    if (request.onControlPoll) {
        const CaptureIntervalScope interval(result.workerTiming[0]);
        request.onControlPoll(); // 先接纳/推进控制，再进入可能耗时的符号及混采归档回调。
    }
    if (!stopping && result.configPublished && !callbackFailed) {
        const CaptureIntervalScope interval(result.workerTiming[1]);
        if (!publishThreadScope()) callbackFailed = true;
    }
    bool pipeBacklog = false;
    for (auto& reader : readers) {
        const bool readerBacklog = pollReader(*reader); // 不短路：每个原reader仍按原顺序获得一次时间片。
        pipeBacklog = pipeBacklog || readerBacklog;
    }
    if (request.autoChildren && !stopping) discoverChildren();
    return pipeBacklog;
}
bool Capture::publishThreadScope() {
    if (request.threadScope && !request.threadScope->Ready()) {
        error(request.threadScope->Error()); return false;
    }
    if (request.threadScope && request.threadScope->Revision() == scopePublished) return true;
    if (!request.threadScope && result.configPublished) return true;
    auto body = configBody;
    std::uint64_t revision = 0;
    if (request.threadScope) {
        std::wstring detail;
        if (!request.threadScope->Bind(readers.front()->process.value, result.sessionId, &detail)) {
            error(detail); return false;
        }
        const auto scope = request.threadScope->Read();
        if (scopePublished == scope.revision) return true;
        const auto encoded = scope.Encode();
        if (scope.processCreation != readers.front()->evidence.creation || encoded.size() >= 30000 ||
            scope.included.size() > 1024 || scope.excluded.size() > 1024) {
            error(L"Agent thread scope exceeds the session configuration limit or has a different process identity");
            return false;
        }
        body += L"thread_scope=" + encoded + L"\r\n";
        body += L"thread_scope_mapping=" + request.threadScope->MappingName() + L"\r\n";
        body += L"thread_scope_mapping_session=" + result.sessionId + L"\r\n";
        revision = scope.revision;
    } else if (result.configPublished) return true;
    std::wstring detail;
    if (!publish(result.configPath, body, request.pid, detail,
        strictObservation() ? readers.front()->process.value : nullptr)) {
        if (request.threadScope) request.threadScope->RejectPublication(detail);
        error(detail); return false;
    }
    if (request.threadScope && !request.threadScope->ConfirmPublished(result.sessionId)) {
        error(request.threadScope->Error()); return false;
    }
    scopePublished = revision;
    return true;
}
bool Capture::writeStop(DWORD pid, std::uint64_t creation, bool root, bool* markerWritten) {
    if (markerWritten) *markerWritten = false;
    const bool resident = root && strictObservation();
    const auto retained = std::find_if(readers.begin(), readers.end(), [&](const auto& reader) {
        return reader->evidence.pid == pid && reader->evidence.creation == creation;
    }); // 恢复只能使用首次持有的强对象；未纳入reader的旧子进程只允许首次处理。
    HANDLE process = retained != readers.end() ? (*retained)->process.value : nullptr; // 优先使用原reader强对象。
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
    if (!process) {
        for (const auto& child : brokerParticipants) {
            if (child.pid == pid && child.creation == creation) process = child.process.get();
        }
    }
#endif
    if (!process) return false; // 停止只使用首次准入的原对象，不能按裸PID重开或以对象缺失追认成功。
    if (!resident && (processCreationIdentity(process) != creation || ::WaitForSingleObject(process, 0) == WAIT_OBJECT_0)) return true;
    const auto config = root ? result.configPath : buildConfigPathForPid(pid);
    wchar_t session[1024]{}; ::GetPrivateProfileStringW(L"monitor", L"session_id", L"", session, 1024, config.c_str());
    if (root ? result.sessionId != session : std::wstring(session).rfind(result.sessionId + L"_", 0) != 0) return false;
    const auto path = root ? result.stopPath : buildStopFlagPathForPid(pid);
    Handle file(::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written = 0;
    if (file.value == INVALID_HANDLE_VALUE || !::WriteFile(file.value, "stop", 4, &written, nullptr) || written != 4 || !::FlushFileBuffers(file.value)) return false;
    if (markerWritten) *markerWritten = true;
    file.reset(); std::wstring detail;
    // Even after target exit, disarm the published PID-scoped INI before
    // releasing the retained process handle and lease. No target ACL is
    // needed once that exact process has exited.
    if (resident && ::WaitForSingleObject(process, 0) == WAIT_OBJECT_0) return true;
    if (grantSessionFileRead(path, pid, &detail, process))
    {
        return root || grantSessionFileRead(result.stopPath, pid, &detail, process);
    }
    return resident && ::WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
}
void Capture::cleanup() {
    stopping = true;
    if (!result.configPublished) { result.cleanupComplete = true; return; }
    // 已确认的原对象退出不依赖配置文件仍存在；存活对象仍必须重发原会话停止标记。
    observeProcessExit(*readers.front());
    const auto& root = readers.front()->evidence; // 原强对象的当前退出及管道排空事实。
    const bool rootSettled = root.CleanupSettled();
    const bool rootStopFailed = !rootSettled && !writeStop(request.pid, root.creation, true, &result.stopWritten); // 本次写标记失败保留诊断，最终责任仍按原对象事实判断。
    if (strictObservation() && rootStopFailed) error(L"could not confirm the exact target stop marker");
    // 首次清退及显式恢复都覆盖已知子reader，避免broker名单再次向同一对象写STOP。
    {
        for (const auto& reader : readers)
        {
            observeProcessExit(*reader);
            const auto& child = reader->evidence; // 只按原对象和原管道判断已经完成的子责任。
            const bool settled = child.CleanupSettled();
            if (child.pid != request.pid && !settled &&
                !writeStop(child.pid, child.creation, false))
            {
                error(L"cannot retry original child stop " + std::to_wstring(reader->evidence.pid));
            }
        }
    }
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
    if (broker) {
        brokerParticipants = broker->stopAndTakeParticipants(); // 完整接管后才销毁broker，异常仍保留其原状态。
        broker.reset();
    }
    for (const auto& child : brokerParticipants) {
            const auto known = std::find_if(readers.begin(), readers.end(), [&](const auto& reader) {
                return reader->evidence.pid == child.pid && reader->evidence.creation == child.creation;
            }); // 匹配原创建身份；已建立reader的重试由上方统一处理，不能再次写STOP。
            const bool exited = child.process && ::WaitForSingleObject(child.process.get(), 0) == WAIT_OBJECT_0;
            if (known != readers.end() || exited) continue;
            if (!writeStop(child.pid, child.creation, false)) {
                error(L"cannot stop child " + std::to_wstring(child.pid));
            }
            if (!addReader(child.pid, child.creation, child.process.get())) {
                error(L"original broker participant reader unavailable; retained process remains pending");
            }
    }
#endif
    const auto deadline = ::GetTickCount64() + request.stopTimeoutMs;
    do {
        const bool pipeBacklog = poll();
        bool complete = true; // 停止请求错误保留在errors；原对象随后退出并排空时允许结清责任。
        for (const auto& reader : readers) {
            const auto& process = reader->evidence; // 三端投影和显式恢复共用同一终态判据。
            // 目标退出时已建立的管道仍可能有可读包；继续读取剩余缓冲，直到端点终止或原有清退超时。
            complete = complete && process.CleanupSettled();
        }
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
        // reader建立失败仍保留broker原句柄；只有确认退出才能结束未接管责任，不能按空reader清单成功。
        complete = complete && !broker;
        for (const auto& child : brokerParticipants) // 原broker参与者，包含本轮未能建立reader的对象。
        {
            const auto known = std::find_if(readers.begin(), readers.end(), [&](const auto& reader) {
                return reader->evidence.pid == child.pid && reader->evidence.creation == child.creation;
            }); // 已建立reader的对象由上方统一判定和排空。
            if (known == readers.end())
            {
                complete = complete && child.process && ::WaitForSingleObject(child.process.get(), 0) == WAIT_OBJECT_0;
            }
        }
#endif
        if (complete) { result.cleanupComplete = true; break; }
        if (!pipeBacklog) {
            if (!request.controlWakeEvent || ::WaitForSingleObject(request.controlWakeEvent, 5) == WAIT_FAILED) ::Sleep(5);
        }
    } while (::GetTickCount64() < deadline);
    if (!result.cleanupComplete)
        error(residentOnly() ? L"resident target stop and drain not confirmed" : L"stop not confirmed for every target; stop markers retained for Agent retry");
    // The persistent marker must remain: a late loader or resident worker must
    // never restart this session after the controller has released its lease.
}
CaptureResult Capture::run(CaptureResult& failed) {
    std::optional<ULONGLONG> readyAt; // 即使采样循环有异常，也在清退之前结束计时。
    try {
        result.started = start(failed);
        if (result.started) {
            readyAt = ::GetTickCount64();
            result.readyAfterMs = *readyAt - startedAt;
            const bool continuous = request.durationMs == 0;
            const auto deadline = *readyAt + request.durationMs; // 有限时模式保留从就绪起算的截止点。
            // 采集线程在启动屏障成立后发布一次值回执，终态仍由原流程排空并确认。
            if (result.readyCoverageRevision && request.onResidentReady) {
                request.onResidentReady(readers.front()->evidence.session, *result.readyCoverageRevision);
            }
            bool endedEarly = false;
            // 常驻映像工作可跨多个allocation；只让出控制仍会饿死根管道中的业务返回。
            // 与外层相同的cancel/期限/来源门，原worker沿原reader核验、回调、归档，不另建队列或writer。
            const CaptureServicePoll serviceResident = [&] {
                if (cancelled() || (!continuous && ::GetTickCount64() >= deadline)) return false;
                poll(); // 不调用resident，避免扫描重入；业务回调只在调用方交还内存游标后运行。
                const auto& reader = *readers.front();
                const auto& root = reader.evidence;
                return !cancelled() && (continuous || ::GetTickCount64() < deadline) &&
                    !callbackFailed && !root.exited && !root.pipeError && !root.removed &&
                    !root.pipeDisconnected && !reader.agentFailed;
            };
            while (!cancelled() && (continuous || ::GetTickCount64() < deadline)) {
                const bool pipeBacklog = poll();
                const auto& reader = *readers.front();
                const auto& root = reader.evidence;
                if (strictObservation() && root.exited && reader.pipe.value && !callbackFailed &&
                    !root.pipeError && !reader.agentFailed) {
                    // 根强对象已退出，但原已连接管道仍可能留完整业务包；先沿原session/scope接收，
                    // 再调用onBeforeCleanup撤来源资格。只用原期限，无等待新连接、重开来源或额外宽限。
                    const auto drainDeadline = ::GetTickCount64() + request.stopTimeoutMs; // 复用原清退预算，连续模式也不无限等尾。
                    while (!cancelled() && ::GetTickCount64() < drainDeadline &&
                        (continuous || ::GetTickCount64() < deadline) &&
                        reader.pipe.value && !root.CleanupSettled() && !callbackFailed && !root.pipeError) {
                        if (request.onControlPoll) {
                            const CaptureIntervalScope interval(result.workerTiming[0]);
                            request.onControlPoll(); // 原worker推进既有责任，不向死根重发scope配置。
                        }
                        const bool tailBacklog = pollReader(*readers.front()); // 原512次读取/10ms时间片及同步commit不变。
                        if (!tailBacklog) {
                            if (!request.controlWakeEvent || ::WaitForSingleObject(request.controlWakeEvent, 5) == WAIT_FAILED) ::Sleep(5);
                        } // 只在实际无积压时沿原节奏让出CPU，不延长原预算。
                    }
                }
                if (callbackFailed || root.exited || root.pipeError || root.removed || root.pipeDisconnected
                    || (strictObservation() && reader.agentFailed)) {
                    if (root.removed) error(L"Agent stopped before requested interval");
                    endedEarly = true;
                    break;
                }
                if (strictObservation() && request.onResidentPoll) {
                    const CaptureIntervalScope interval(result.workerTiming[3]);
                    request.onResidentPoll(serviceResident); // 长扫描的安全让出点也消费原管道，不需要额外线程。
                }
                if (!pipeBacklog) {
                    if (!request.controlWakeEvent || ::WaitForSingleObject(request.controlWakeEvent, 5) == WAIT_FAILED) ::Sleep(5);
                }
            }
            result.completedInterval = !continuous && ::GetTickCount64() >= deadline
                && (!strictObservation() || (!endedEarly && !cancelled()));
        }
    } catch (const std::exception&) { result.exception = std::current_exception(); error(L"capture controller exception"); }
    catch (...) { result.exception = std::current_exception(); error(L"unknown capture controller exception; original session retained until cleanup"); }
    if (readyAt) {
        result.intervalElapsedMs = ::GetTickCount64() - *readyAt;
    }
    result.cancelled = cancelled();
    std::exception_ptr beforeCleanupFailure; // 暂存业务清退异常，原API清退执行后再追加可读诊断。
    try {
        if (request.onBeforeCleanup) request.onBeforeCleanup();
    } catch (...) {
        beforeCleanupFailure = std::current_exception();
        if (!result.exception) result.exception = beforeCleanupFailure;
    }
    // 原生Held先由业务owner清退；回调失败也必须尝试原管道STOP、卸钩和排空。
    try { cleanup(); }
    catch (...) { result.exception = std::current_exception(); error(L"capture cleanup exception; stop confirmation unavailable"); }
    if (beforeCleanupFailure) error(L"capture before-cleanup callback exception; API cleanup attempted");
    bool partial = !result.completedInterval || result.cancelled || !result.cleanupComplete || result.bufferDropped || result.invalidPackets || !result.errors.empty();
    // 自动接管已通过同一严格Ready屏障时，HooksPartial保留为覆盖诊断；
    // 根来源与递归来源使用相同语义，不能在最终退出码又把该诊断升级成采集失败。
    const bool handoffReady = strictObservation() && result.started && result.readyCoverageRevision &&
        !request.transferHandoff.pipeName.empty();
    for (auto& reader : readers) {
        observeProcessExit(*reader); // 清退末尾再观察一次原对象，补齐最后一轮读包后才发生的退出，不增加等待。
        auto& state = reader->evidence; // 清退已按原超时排空，最终EOF只由同一个保留进程对象解释。
        if (reader->pendingEofError && !state.exited && !state.removed)
        {
            // 活目标断开不能冒充正常退出；原管道错误和覆盖失效仍写入最终回执。
            state.pipeError = reader->pendingEofError;
            state.coverageStale = true;
        }
        partial = partial || state.pipeError || state.agentDropped || (state.partialHooks && !handoffReady) ||
            state.installFailed || !state.installed || !state.coverageComplete || state.coverageStale;
        result.processes.push_back(reader->evidence); // 首次事实独立冻结，原reader留给恢复。
    }
    result.code = result.started ? (partial ? 6 : 0) : result.cancelled ? 6 : 3;
    result.elapsedMs = ::GetTickCount64() - startedAt;
    detachCallbacks();
    snapshotCleanup();
    return result; // 不移动配置身份及原reader；内部result不持有指向自身的cleanup。
}

// 首次run结束时解除所有调用栈引用；恢复不再触及writer、UI、handoff或外部取消源。
void Capture::detachCallbacks() {
    request.controlWakeEvent = nullptr; // 原handoff借用终止，后续显式Retry仅沿原管道清退，不等待已销毁的event。
    request.onVerifiedPacket = {};
    request.beforeResidentPublish = {};
    request.onResidentReady = {};
    request.onResidentPoll = {};
    request.onStartupProgress = {};
    request.onControlPoll = {};
    request.onAgentLoaderThread = {};
    request.onBeforeCleanup = {}; // 返回后原Capture可保留恢复；不再借用调用端的handoff/启动栈。
    request.threadScope.reset();
    cancel = nullptr;
}

// 原串行worker更新纯值快照；锁仅由Read与本次复制共享。
void Capture::snapshotCleanup() {
    CaptureCleanupStatus next; // 先准备完整副本，分配失败不能留下半份已发布状态。
    next.sessionId = result.sessionId;
    next.attempts = recoveryAttempts;
    next.latePackets = latePackets;
    next.complete = result.cleanupComplete;
    next.stopWritten = result.stopWritten;
    next.errors = result.errors;
    next.exception = result.exception;
    for (const auto& reader : readers) next.processes.push_back(reader->evidence);
#if !defined(KSWORD_APIMON_COOPERATIVE_ONLY) && !defined(KSWORD_APIMON_STRICT_CAPTURE_ONLY)
    next.brokerTransferPending = broker != nullptr;
    for (const auto& child : brokerParticipants)
    {
        const auto found = std::find_if(readers.begin(), readers.end(), [&](const auto& reader) {
            return reader->evidence.pid == child.pid && reader->evidence.creation == child.creation;
        }); // 未建立reader的参与者也必须在当前责任清单中可见。
        if (found != readers.end()) continue;
        CaptureProcess pending; // 只有原broker强对象的退出事实，没有虚构管道或停钩确认。
        pending.pid = child.pid;
        pending.creation = child.creation;
        pending.readerAvailable = false;
        pending.exited = child.process && ::WaitForSingleObject(child.process.get(), 0) == WAIT_OBJECT_0;
        next.processes.push_back(std::move(pending));
    }
#endif
    const std::lock_guard lock(cleanupMutex); // 仅移动完整快照；Read不会等stopTimeoutMs。
    cleanupStatus = std::move(next);
    cleanupConfirmed.store(cleanupStatus.complete); // 只发布完整、同源回执的确认位。
}

void Capture::retainException(std::exception_ptr failure) noexcept {
    detachCallbacks();
    result.exception = std::move(failure);
    const std::lock_guard lock(cleanupMutex); // 无分配地保留失败；后续Retry仍处理原reader和broker。
    cleanupStatus.complete = false;
    cleanupStatus.exception = result.exception;
    cleanupConfirmed.store(false); // 回执生成失败仍待显式恢复，原生完成位不受影响。
}

// 输入预留的失败回执；无分配地保存运行事实，不移动恢复仍需使用的配置身份和原reader。
void Capture::failureReceipt(CaptureResult& failed) noexcept {
    failed.code = result.started ? 6 : 3;
    failed.configPublished = result.configPublished;
    failed.reusedResident = result.reusedResident;
    failed.cancelled = result.cancelled;
    failed.completedInterval = result.completedInterval;
    failed.stopWritten = result.stopWritten;
    failed.cleanupComplete = false; // 发布失败本身尚待显式恢复确认，原生完成位另留在控制器内。
    failed.elapsedMs = ::GetTickCount64() - startedAt;
    failed.received = result.received;
    failed.bufferDropped = result.bufferDropped;
    failed.invalidPackets = result.invalidPackets;
    failed.preFiltered = result.preFiltered;
    failed.readyAfterMs = result.readyAfterMs;
    failed.readyCoverageRevision = result.readyCoverageRevision;
    failed.intervalElapsedMs = result.intervalElapsedMs;
    failed.started = result.started;
    failed.attachmentIdentityVerified = result.attachmentIdentityVerified;
    failed.agentLoadAttempted = result.agentLoadAttempted;
    failed.agentModuleVerified = result.agentModuleVerified;
    failed.startup = result.startup; // 阶段只含纯值；首错与完整归档内容保持原事实。
    failed.events.swap(result.events);
    std::swap(failed.timeline, result.timeline); // map移动不分配，原时间线仍随首次失败回执返回。
    if (!result.processes.empty()) failed.processes.swap(result.processes);
    if (!result.errors.empty()) failed.errors.swap(result.errors);
}

// 输入为已有原会话；每次调用只重发原停止标记并按原超时排空，不重新启动采集。
CaptureCleanupStatus Capture::Retry() {
    const std::lock_guard lock(retryMutex);
    CaptureCleanupStatus failed; // 在任何原生重试前预留失败会话身份；分配失败时原owner仍未改变。
    failed.sessionId = result.sessionId;
    try
    {
        if (!result.cleanupComplete)
        {
            recovering = true;
            ++recoveryAttempts;
            result.errors.clear(); // 首次回执已独立冻结；当前错误只解释这次显式恢复。
            result.exception = {};
            result.stopWritten = false;
            cleanup();
        }
        else result.exception = {}; // 原生已清退，只需重新发布当前快照；首次异常仍在原回执中。
        // 原生已完成时只重发快照；发布异常不能重新写STOP或产生新的采集责任。
        snapshotCleanup();
        return Read();
    }
    catch (...)
    {
        retainException(std::current_exception()); // 快照分配失败仍保留原会话与可再试异常。
        // 不再次复制刚失败的大快照；异常对象和原会话身份明确标记未确认。
        failed.attempts = recoveryAttempts;
        failed.latePackets = latePackets;
        failed.exception = result.exception;
        return failed;
    }
}

// 只读内存；调用方不借用reader或原生句柄。
CaptureCleanupStatus Capture::Read() const {
    const std::lock_guard lock(cleanupMutex);
    return cleanupStatus;
}
}
CaptureResult captureApiMonitor(const CaptureRequest& request, const std::atomic_bool& cancel,
    CaptureResult* retainedResult) {
    const std::set<std::wstring> observational{L"enable_file",L"enable_registry",L"enable_network",L"enable_process",L"enable_memory",L"enable_thread",L"enable_service",L"enable_security",L"enable_crypto",L"enable_com",L"enable_window",L"enable_gui",L"enable_loader",L"enable_clipboard",
        L"capture_call_stack",L"enable_raw_fallback",L"raw_use_default_denylist",L"raw_modules",L"raw_denylist",L"detail_limit"};
    const std::set<std::wstring> behavioral{L"fake_success_enabled",L"fake_success_raw_fallback",L"fake_success_rules",
        L"clipboard_read_action",L"clipboard_write_action",L"clipboard_enum_action"};
    const bool resident = request.residentCreationFileTime != 0;
    const bool attached = request.attachCreationFileTime != 0;
    const bool strict = resident || attached;
    bool valid = request.pid > 4 && request.pid != ::GetCurrentProcessId() && !request.agentPath.empty()
        && request.eventLimit <= 100000
        && (request.eventLimit || (strict && request.onVerifiedPacket))
        && request.startupTimeoutMs >= 1000 && request.startupTimeoutMs <= 120000 && request.stopTimeoutMs >= 1000 && request.stopTimeoutMs <= 120000;
#ifdef KSWORD_APIMON_COOPERATIVE_ONLY
    // 桌面目标的创建时间不能为空；错误输入不允许落入旧捕获模式。
    valid = valid && resident && !attached;
#endif
#ifdef KSWORD_APIMON_STRICT_CAPTURE_ONLY
    // 正式桌面只开放合作驻留或已确认的精确实例附加，不开放普通监控入口。
    valid = valid && strict;
#endif
    // An incomplete opt-in must never fall into the legacy monitor path.
    if (attached || request.attachConfirmed || request.strictReadOnlyObservation) {
        valid = valid && attached && !resident && request.attachConfirmed && request.strictReadOnlyObservation;
    }
    if (strict) {
        const auto agentName = request.agentPath.substr(request.agentPath.find_last_of(L"\\/") + 1);
        valid = valid && !request.autoChildren && !request.useR0Injection
            && request.agentPath.find_first_of(L"\r\n\0", 0, 3) == std::wstring::npos
            && (_wcsicmp(agentName.c_str(), agentFileName(IMAGE_FILE_MACHINE_AMD64)) == 0
                || _wcsicmp(agentName.c_str(), agentFileName(IMAGE_FILE_MACHINE_I386)) == 0);
    }
    for (const auto& [key, value] : request.options)
        valid = valid && (observational.count(key) || (!strict && behavioral.count(key)))
            && (isRawObservationOption(key) || value.size() <= 16000)
            && value.find_first_of(L"\r\n\0", 0, 3) == std::wstring::npos; // 仅四Raw键取消长度门槛，原只读资格与其它字段不扩。
    // 可选端点作为INI值发布；四字段必须同时有效，禁止换行、NUL或非本机管道注入配置。
    for (const auto* endpoint : {&request.transferHandoff, &request.imageProtectionHandoff})
    {
        const auto& handoff = *endpoint; // 两种可选端点都必须属于本控制器，不能通过配置文本扩大权限。
        if (handoff.pipeName.empty() && handoff.token.empty() && !handoff.hostPid && !handoff.hostCreation)
            continue;
        valid = valid && handoff.pipeName.starts_with(L"\\\\.\\pipe\\KswordTransfer_") &&
            handoff.pipeName.size() <= 256 && !handoff.token.empty() && handoff.token.size() < 128 &&
            handoff.hostPid == GetCurrentProcessId() && handoff.hostCreation == processCreationIdentity(GetCurrentProcess()) &&
            handoff.pipeName.find_first_of(L"\r\n\0", 0, 3) == std::wstring::npos &&
            handoff.token.find_first_of(L"\r\n\0", 0, 3) == std::wstring::npos && request.onControlPoll;
    }
    if (!valid) {
        CaptureResult result; // 尚未产生原生责任，拒绝请求不留下虚假的未清会话。
        result.code = 1;
        result.cleanupComplete = true;
        result.errors.push_back(L"invalid capture request");
        if (retainedResult) *retainedResult = result;
        return result;
    }
    // 在任何原生责任产生前预留失败回执；run的证据复制/快照异常也不能销毁原控制器。
    CaptureResult failed;
    failed.errors.emplace_back(L"capture result publication failed; original session retained for explicit cleanup");
    const auto controller = std::make_shared<Capture>(request, cancel);
    if (retainedResult) retainedResult->cleanup = controller; // 先登记责任，再允许发布配置/启动管道。
    try
    {
        auto result = controller->run(failed);
        if (!result.cleanupComplete) result.cleanup = controller;
        if (retainedResult) {
            *retainedResult = std::move(result); // 原槽不依赖外层返回对象的复制或JSON投影。
            // 返回副本在异常处理之外发布，不能把复制失败改写成另一份首次采集回执。
        }
        else return result;
    }
    catch (...)
    {
        failed.exception = std::current_exception();
        controller->retainException(failed.exception);
        controller->failureReceipt(failed);
        failed.cleanup = controller; // 原控制器直到调用端接收回执前始终有强owner。
        if (retainedResult) {
            *retainedResult = std::move(failed);
        }
        else return failed;
    }
    return *retainedResult; // 调用端已持有原结果与controller；此复制失败也不丢责任。
}
#else
CaptureResult captureApiMonitor(const CaptureRequest&, const std::atomic_bool&, CaptureResult* retainedResult) {
    CaptureResult result; result.code = 5;
    result.cleanupComplete = true; // 此平台未启动来源。
    result.errors.push_back(L"API Monitor capture requires an x64 host");
    if (retainedResult) *retainedResult = result;
    return result;
}
#endif
}
