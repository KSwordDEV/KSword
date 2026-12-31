#pragma once
#include "ApiMonitorCoverage.h"
#include "ApiMonitorCliView.h"
#include "ApiMonitorInjectionProtocol.h"
#include <deque>
#include <array>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <exception>

namespace ks::winapi_monitor {
// 仅借给本轮常驻工作：原worker在无归档事务的让出点服务控制及已认证管道，不递归进入常驻工作。
using CaptureServicePoll = std::function<bool()>;
// 本控制器现有装载调用返回的真实对象；副本仅查询/同步，不提供执行或线程范围资格。
struct CaptureAgentLoaderThread {
    DWORD pid = 0, tid = 0;
    std::uint64_t processCreation = 0, threadCreation = 0;
    std::shared_ptr<void> process, thread;
};
bool CaptureAgentLoaderIdentity(HANDLE process, HANDLE thread, CaptureAgentLoaderThread& out);
// Set同步发布控制值；既有Agent worker仍通过认证管道确认，不访问范围句柄账。
class CaptureThreadScope final {
public:
    explicit CaptureThreadScope(std::uint64_t creation);
    ~CaptureThreadScope();
    bool Set(MonitorThreadScope value); // 返回时新范围已进入共享页；false禁止放行目标。
    bool Bind(HANDLE target, const std::wstring& session, std::wstring* error);
    bool Ready() const { std::lock_guard lock(mutex_); return error_.empty() && mapping_ && view_; }
    bool Published() const { std::lock_guard lock(mutex_); return error_.empty() && advertised_ && written_ == value_.revision; }
    bool ConfirmPublished(const std::wstring& session); // 仅Capture在完整INI成功发布后调用，不代表Agent ACK。
    void RejectPublication(std::wstring error); // INI/transport失败撤销共享页，不掩盖原错误。
    std::wstring Error() const { std::lock_guard lock(mutex_); return error_; }
    std::wstring MappingName() const { std::lock_guard lock(mutex_); return mappingName_; }
    MonitorThreadScope Read() const { std::lock_guard lock(mutex_); return value_; }
    std::uint64_t Revision() const { std::lock_guard lock(mutex_); return value_.revision; }
    void Acknowledge(std::uint64_t revision, std::uint64_t transportVersion) {
        std::lock_guard lock(mutex_);
        if (transportVersion == kThreadScopeMappingVersion && advertised_ && error_.empty() && revision && revision <= value_.revision) {
            transportReady_ = true;
            if (revision == value_.revision) applied_ = revision;
        }
    }
    bool TransportReady() const { std::lock_guard lock(mutex_); return error_.empty() && transportReady_; }
    bool Applied() const { std::lock_guard lock(mutex_); return error_.empty() && applied_ == value_.revision; }
private:
    bool createMapping(const std::wstring& session = {});
    bool fail(const wchar_t* operation, DWORD code);
    void writeMapping(bool valid);
    mutable std::mutex mutex_;
    MonitorThreadScope value_;
    std::uint64_t applied_ = 0;
    std::uint64_t written_ = 0;
    bool advertised_ = false;
    bool transportReady_ = false;
    HANDLE mapping_ = nullptr;
    MonitorThreadScopeMapping* view_ = nullptr;
    std::wstring mappingName_, session_, error_;
    DWORD targetPid_ = 0;
};
// 该控制值也被只链接CaptureTargetScope的现有工具使用，保留原header-only链接边界。
inline CaptureThreadScope::CaptureThreadScope(std::uint64_t creation) {
    value_.processCreation = creation;
    value_.revision = 1;
    if (!creation) { fail(L"thread scope requires process creation identity", ERROR_INVALID_PARAMETER); return; }
    if (createMapping()) writeMapping(true);
}
inline CaptureThreadScope::~CaptureThreadScope() {
    if (view_) ::UnmapViewOfFile(view_);
    if (mapping_) ::CloseHandle(mapping_);
}
inline bool CaptureThreadScope::fail(const wchar_t* operation, DWORD code) {
    platformFailure(&error_, operation, code);
    if (view_) writeMapping(false);
    return false;
}
inline bool CaptureThreadScope::createMapping(const std::wstring& session) {
    std::wstring sid;
    if (!currentProcessUserSidString(&sid)) return fail(L"read thread scope controller SID", ::GetLastError());
    // 使用系统已有密码随机源，不增加库或采集依赖。
    using Random = BOOLEAN (WINAPI*)(PVOID, ULONG);
    const auto random = reinterpret_cast<Random>(::GetProcAddress(::GetModuleHandleW(L"advapi32.dll"), "SystemFunction036"));
    unsigned char nonce[16]{};
    if (!random || !random(nonce, sizeof(nonce))) return fail(L"create thread scope random identity", ERROR_GEN_FAILURE);
    mappingName_ = L"Local\\KSwordApiThreadScope_";
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (const auto byte : nonce) { mappingName_ += digits[byte >> 4]; mappingName_ += digits[byte & 15]; }
    if (!session.empty()) mappingName_ += L"_" + session;
    // 仅创建时取得的句柄可写；按名字重开只授予用户读权限，不授Everyone/管理员组写。
    const auto sddl = L"D:P(A;;0x00020004;;;" + sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        return fail(L"create thread scope security descriptor", ::GetLastError());
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    mapping_ = ::CreateFileMappingW(INVALID_HANDLE_VALUE, &attributes, PAGE_READWRITE, 0,
        sizeof(MonitorThreadScopeMapping), mappingName_.c_str());
    const DWORD code = ::GetLastError();
    ::LocalFree(descriptor);
    if (!mapping_) return fail(L"create thread scope mapping", code);
    if (code == ERROR_ALREADY_EXISTS) {
        ::CloseHandle(mapping_); mapping_ = nullptr;
        return fail(L"thread scope mapping identity already exists", ERROR_ALREADY_EXISTS);
    }
    view_ = static_cast<MonitorThreadScopeMapping*>(::MapViewOfFile(mapping_, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0,
        sizeof(MonitorThreadScopeMapping)));
    if (!view_) return fail(L"map thread scope writer", ::GetLastError());
    return true;
}
inline void CaptureThreadScope::writeMapping(bool valid) {
    MonitorThreadScopeSnapshot snapshot;
    snapshot.pid = targetPid_;
    snapshot.valid = valid ? 1 : 0;
    snapshot.processCreation = value_.processCreation;
    snapshot.revision = value_.revision;
    snapshot.wholeProcess = value_.wholeProcess ? 1 : 0;
    if (!session_.empty()) wcscpy_s(snapshot.session, session_.c_str());
    snapshot.includedCount = static_cast<DWORD>(value_.included.size());
    snapshot.excludedCount = static_cast<DWORD>(value_.excluded.size());
    for (std::size_t i = 0; i < value_.included.size(); ++i)
        snapshot.included[i] = {value_.included[i].first, 0, value_.included[i].second};
    for (std::size_t i = 0; i < value_.excluded.size(); ++i)
        snapshot.excluded[i] = {value_.excluded[i].first, 0, value_.excluded[i].second};
    WriteMonitorThreadScope(view_, snapshot);
    written_ = valid ? value_.revision : 0;
}
inline bool CaptureThreadScope::ConfirmPublished(const std::wstring& session) {
    std::lock_guard lock(mutex_);
    if (!error_.empty()) return false;
    if (!view_ || session_ != session || !targetPid_ || written_ != value_.revision)
        return fail(L"thread scope configuration publication identity mismatch", ERROR_INVALID_DATA);
    advertised_ = true;
    return true;
}
inline void CaptureThreadScope::RejectPublication(std::wstring error) {
    std::lock_guard lock(mutex_);
    if (error_.empty()) error_ = std::move(error);
    if (error_.empty()) platformFailure(&error_, L"thread scope configuration publication failed", ERROR_WRITE_FAULT);
    if (view_) writeMapping(false);
}
inline bool CaptureThreadScope::Set(MonitorThreadScope value) {
    std::lock_guard lock(mutex_);
    if (!error_.empty() || !view_) return false;
    value.revision = value_.revision;
    if (value.processCreation != value_.processCreation || value.included.size() > kThreadScopeLimit ||
        value.excluded.size() > kThreadScopeLimit || value.Encode().size() >= 30000 ||
        std::any_of(value.included.begin(), value.included.end(), [](const auto& entry) { return !entry.first || !entry.second; }) ||
        std::any_of(value.excluded.begin(), value.excluded.end(), [](const auto& entry) { return !entry.first || !entry.second; }))
        return fail(L"invalid thread scope identity or configuration limit", ERROR_INVALID_DATA);
    if (value == value_) return true;
    if (value_.revision == (std::numeric_limits<std::uint64_t>::max)())
        return fail(L"thread scope revision exhausted", ERROR_ARITHMETIC_OVERFLOW);
    ++value.revision;
    if (value.Encode().size() >= 30000) return fail(L"thread scope configuration limit", ERROR_BUFFER_OVERFLOW);
    value_ = std::move(value);
    writeMapping(true);
    return true;
}
inline bool CaptureThreadScope::Bind(HANDLE target, const std::wstring& session, std::wstring* error) {
    std::lock_guard lock(mutex_);
    const auto rejected = [&](const wchar_t* operation, DWORD code) {
        fail(operation, code); if (error) *error = error_; return false;
    };
    if (!error_.empty() || !view_) { if (error) *error = error_; return false; }
    const DWORD pid = ::GetProcessId(target);
    if (!pid) return rejected(L"read thread scope target PID", ::GetLastError());
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!::GetProcessTimes(target, &created, &exited, &kernel, &user))
        return rejected(L"read thread scope target creation", ::GetLastError());
    if (((std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) != value_.processCreation ||
        session.empty() || session.size() >= 128 || session.find_first_of(L"\\/\r\n") != std::wstring::npos ||
        (!session_.empty() && (session_ != session || targetPid_ != pid)))
        return rejected(L"thread scope binding identity mismatch", ERROR_INVALID_PARAMETER);
    if (!session_.empty()) return true;
    DWORD controllerSession = 0, targetSession = 0;
    if (!::ProcessIdToSessionId(::GetCurrentProcessId(), &controllerSession) || !::ProcessIdToSessionId(pid, &targetSession))
        return rejected(L"query thread scope Windows session", ::GetLastError());
    if (controllerSession != targetSession) return rejected(L"thread scope requires same Windows session", ERROR_NOT_SUPPORTED);
    // 预备页尚无Agent读者；首次发布前换为完整会话名，后续Set始终写同一页。
    if (view_) { ::UnmapViewOfFile(view_); view_ = nullptr; }
    if (mapping_) { ::CloseHandle(mapping_); mapping_ = nullptr; }
    written_ = 0;
    if (!createMapping(session)) { if (error) *error = error_; return false; }
    std::vector<unsigned char> sid;
    if (!queryProcessUserSid(pid, &sid, error, target))
        return rejected(L"read thread scope target SID", ::GetLastError());
    HANDLE token = nullptr;
    if (!::OpenProcessToken(target, TOKEN_QUERY, &token)) return rejected(L"open thread scope target token", ::GetLastError());
    // 按真实token用户授权；AppContainer只另授其精确package SID读，不泛授能力组。
    DWORD isContainer = 0, bytes = 0;
    bool tokenOk = ::GetTokenInformation(token, TokenIsAppContainer, &isContainer, sizeof(isContainer), &bytes) != FALSE;
    std::vector<unsigned char> container;
    if (tokenOk && isContainer) {
        ::GetTokenInformation(token, TokenAppContainerSid, nullptr, 0, &bytes);
        container.resize(bytes);
        tokenOk = bytes && ::GetTokenInformation(token, TokenAppContainerSid, container.data(), bytes, &bytes);
    }
    const DWORD tokenError = tokenOk ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(token);
    if (!tokenOk) return rejected(L"read thread scope target AppContainer identity", tokenError);
    EXPLICIT_ACCESSW access[2]{};
    const DWORD count = container.empty() ? 1 : 2;
    for (DWORD i = 0; i < count; ++i) {
        access[i].grfAccessPermissions = FILE_MAP_READ;
        access[i].grfAccessMode = GRANT_ACCESS;
        access[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        access[i].Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        access[i].Trustee.ptstrName = reinterpret_cast<LPWSTR>(i ?
            reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION*>(container.data())->TokenAppContainer : sid.data());
    }
    PACL existing = nullptr, updated = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD code = ::GetSecurityInfo(mapping_, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &existing, nullptr, &descriptor);
    if (!code) code = ::SetEntriesInAclW(count, access, existing, &updated);
    if (!code) code = ::SetSecurityInfo(mapping_, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, updated, nullptr);
    if (updated) ::LocalFree(updated);
    if (descriptor) ::LocalFree(descriptor);
    if (code) return rejected(L"grant thread scope target read", code);
    targetPid_ = pid; session_ = session;
    writeMapping(true);
    return true;
}
// 严格采集的启动里程碑；输入为控制器已完成的真实动作，不把模块存在当作Hook就绪。
enum class CaptureStartupStage {
    IdentityVerified,
    AgentResolved,
    ConfigPublished,
    AgentLoadStarted,
    AgentModuleVerified,
    PipeConnected,
    SessionReady,
    HooksInstalled,
    Ready
};

// 输入启动阶段，返回稳定诊断名；桌面负责翻译显示，CLI可直接输出同一名称。
inline const char* CaptureStartupStageName(CaptureStartupStage stage) noexcept
{
    switch (stage)
    {
    case CaptureStartupStage::IdentityVerified: return "identity-verified";
    case CaptureStartupStage::AgentResolved: return "agent-resolved";
    case CaptureStartupStage::ConfigPublished: return "config-published";
    case CaptureStartupStage::AgentLoadStarted: return "agent-load-started";
    case CaptureStartupStage::AgentModuleVerified: return "agent-module-verified";
    case CaptureStartupStage::PipeConnected: return "pipe-connected";
    case CaptureStartupStage::SessionReady: return "session-ready";
    case CaptureStartupStage::HooksInstalled: return "hooks-installed";
    case CaptureStartupStage::Ready: return "ready";
    }
    return "unknown";
}

// 采集线程发布的纯值快照；失败和取消保留最后到达阶段，不由清退期晚到消息补成Ready。
struct CaptureStartupProgress {
    CaptureStartupStage stage = CaptureStartupStage::IdentityVerified; // 最后实际到达的启动阶段。
    DWORD pid = 0; // 原请求目标PID。
    std::uint64_t creationFileTime = 0; // 已保留对象核验的创建时间。
    std::uint64_t elapsedMs = 0; // 从控制器调用开始到当前阶段的耗时。
    std::uint64_t utc100ns = 0, qpc = 0, qpcFrequency = 0; // 各时钟独立记录，零表示不可用。
    std::uint64_t session = 0; // 管道服务端核验后发布本轮会话；此前为零。
    std::uint64_t coverageRevision = 0; // Ready时确认的完整覆盖修订；安装回执不能代替它。
    bool attachmentIdentityVerified = false; // 普通附加是否通过实例准入。
    bool agentLoadAttempted = false; // 本轮是否调用装载器。
    bool agentModuleVerified = false; // 对应产品模块已在原实例核对。
    bool reusedResident = false; // 本轮复用已存在模块，没有重新装载。
    bool configPublished = false; // 本轮完整配置已原子发布。

    bool operator==(const CaptureStartupProgress&) const = default;
};

// Value-only, Qt-free controller. Injection, leases and wire decoding are the
// same implementations used by WinAPIDock; callers own output and cancellation.
struct CaptureRequest {
    DWORD pid = 0;
    std::wstring agentPath;
    // durationMs=0 持续至停止或来源退出，正数为 Ready 后有限区间；启动及清退仍分别限时。
    DWORD durationMs = 1000, startupTimeoutMs = 30000, stopTimeoutMs = 15000;
    // A strict observational request with a packet callback may skip retention.
    std::size_t eventLimit = 5000;
    bool autoChildren = false;
    // Explicitly selected injection mechanism; never silently fall back.
    // A resident Agent may be reused without a new injection.
    bool useR0Injection = false;
    CliEventFilter preFilter, postFilter, importedPreFilter, importedPostFilter;
    bool collectTimeline = false;
    std::map<std::wstring, std::wstring> options;
    // Nonzero selects diagnostics for an authorized, cooperating target with
    // this exact creation FILETIME and an already loaded product Agent. The
    // caller owns authorization and supplies the trusted product agentPath.
    // Requires the private cooperative directory. R0, remote loading, child
    // capture and behavior-changing options are disabled.
    std::uint64_t residentCreationFileTime = 0;
    // Called synchronously on the capture thread for every packet that passes
    // framing, protocol version, PID and session checks on the verified pipe.
    // Includes control and raw coverage packets before CLI filtering/retention;
    // the coverage receiver validates snapshot sequencing separately. The packet
    // is borrowed for this call. Keep work bounded; a throw stops the capture
    // and further callbacks while the controller still drains for cleanup.
    std::function<void(const ApiMonitorEventPacket&)> onVerifiedPacket;
    // 严格观察模式调用。借用已核验的进程句柄，在发布配置前启动配套只读采集。
    std::function<void(HANDLE)> beforeResidentPublish;
    // 严格观察模式就绪时调用一次，提供同一管道会话及完整覆盖修订。
    std::function<void(std::uint64_t session, std::uint64_t coverageRevision)> onResidentReady;
    // 严格观察采样每轮读管道后调用；长工作须在安全边界借service推进原管道，false停止新增工作。
    // service仅在本次同步调用内有效，不能保存或转交其它线程；不调用onResidentPoll自身。
    std::function<void(const CaptureServicePoll& service)> onResidentPoll;
    // Explicit R3 attachment is separate from resident cooperative admission.
    // All three fields are required together. The same exact process is retained
    // through publication, loading, pipe verification and stop/drain.
    std::uint64_t attachCreationFileTime = 0;
    bool attachConfirmed = false;
    bool strictReadOnlyObservation = false;
    // 同一采集线程仅在阶段前进时调用；借用本次快照，异常走原停止及排空链。
    std::function<void(const CaptureStartupProgress&)> onStartupProgress;
    // 仅既有R3装载线程成功返回柄时同步通知；返回错误仍完成原装载清理。
    std::function<DWORD(HANDLE, HANDLE)> onAgentLoaderThread;
    InjectionEndpoint transferHandoff; // Optional BehaviorAnalysis external owner; separate from child injection.
    InjectionEndpoint imageProtectionHandoff; // 已受监控映像的保护同步端点；不授予自动发现或接续资格。
    bool imageProtectionSelfMainOnly = false; // 冻结owner仅接纳自身主映像时，在Agent排除自身其它DLL；远程请求仍由owner核验。
    bool imageProtectionSelfOwnerEnabled = true; // 已知原owner无映像写页责任时关闭自身保护交接；未知和普通Monitor保持原行为。
    std::function<void()> onControlPoll; // 同一采集线程启动/采集/排空均服务目标外同步交接，不新建轮询线程。
    // 可选原生快照通知，由onControlPoll在读值前复位；只打断原空闲等待，不改变期限或清退。
    HANDLE controlWakeEvent = nullptr;
    // 同一采集线程在首次cleanup前同步调用一次，无参数和返回值；供原控制者撤销放行并清退Held。
    // 回调异常不跳过API停止/卸钩/排空；run返回前解除借用，显式Retry不再调用业务方。
    std::function<void()> onBeforeCleanup;
    std::shared_ptr<CaptureThreadScope> threadScope; // 可选BehaviorAnalysis前置范围；空值维持普通API监控原语义。
    bool captureCreatedProcessImages = false; // 原来源首次打开时可选申请复制返回句柄的权限；无权限仍保留原只读采集。
    bool retainProcessImageReadAccess = false; // 原根准入可选保留只读VM_READ；失败仍沿原API准入，不在后续按PID另开。
};
struct CaptureProcess {
    DWORD pid = 0, pipeError = 0;
    std::uint64_t creation = 0, session = 0, revision = 0, finalRevision = 0, agentDropped = 0;
    bool connected = false, installed = false, removed = false, exited = false;
    bool pipeDisconnected = false; // 原reader已读到端点终止或读错；与正常包边界EOF分别保留。
    bool installFailed = false, partialHooks = false, coverageComplete = false, coverageStale = true;
    std::vector<ApiMonitorEventPacket> coverage;
    // 原reader实际观察；顺序1=ResumeThread/2=NtResumeThread，不包含Agent累计producer包。
    std::array<std::uint64_t, 2> resumeReceived{}, resumeCallbackReturned{}, resumePreFiltered{};
    bool sessionReady = false; // 同一已核验管道报告 SessionReady，不代表 Hook 安装成功。
    bool cleanPipeEof = false; // 只在管道正常到达包边界 EOF 后为真，不等同于目标退出。
    std::optional<DWORD> exitCode; // 仅原进程对象已signaled且GetExitCodeProcess成功时保存，0和259均为真实值。
    DWORD exitCodeError = ERROR_SUCCESS; // 已确认退出但读退出码失败的原始错误；不以null或0伪造正常退出。
    bool readerAvailable = true; // broker原对象尚未建立reader时为false，责任仍留在原控制器。

    // 输入当前冻结事实，输出本会话已无活动Hook的确认；退出不能补造Agent卸钩ACK。
    bool HooksInactive() const noexcept
    {
        return removed || exited;
    }
    // 输入同一原对象和管道事实，输出单进程责任终态；读错可结束退出对象责任，但不补成完整采样。
    bool CleanupSettled() const noexcept
    {
        return (removed && cleanPipeEof) || (exited && (!connected || pipeDisconnected));
    }
    // 调用端只展示稳定依据ID；两种证据同时存在时保留更明确的成功卸钩ACK。
    const char* TerminationBasis() const noexcept
    {
        return removed ? "hooks-removed-ack" : exited ? "process-exit" : "unconfirmed";
    }
};
// 原会话清退的当前回执；与首次采集及已封存归档分开，不反写原退出码和首错。
struct CaptureCleanupStatus {
    std::wstring sessionId; // 原配置和认证管道的会话身份。
    std::uint64_t attempts = 0; // 返回后由显式动作触发的实际重试次数。
    std::uint64_t latePackets = 0; // 归档封存后仅用于清退确认的有效包数。
    bool complete = false; // 同一原对象及管道已确认清退。
    bool stopWritten = false; // 最近一次尝试实际写入原停止标记。
    std::vector<std::wstring> errors; // 最近恢复尝试的故障，不覆盖首次采集错误。
    std::vector<CaptureProcess> processes; // 原reader当前事实，不按PID重开对象。
    bool brokerTransferPending = false; // broker交接异常时其原参与者仍由原broker持有。
    std::exception_ptr exception; // 原清退/快照异常保留异常对象，不能以空错误冒充成功。
};

// 调用端保留此对象至清退确认；Retry只在原串行工作线程显式调用，Read仅复制内存。
class CaptureCleanup {
public:
    virtual ~CaptureCleanup() = default;
    virtual CaptureCleanupStatus Retry() = 0;
    virtual CaptureCleanupStatus Read() const = 0;
    virtual bool Complete() const noexcept = 0; // 不复制大快照；只读最近一次完整发布的清退确认。
};

// 原同步采集边界的实际耗时；包含等待/嵌套调用，不能求和当CPU时间或逐事件送达时间。
struct CaptureIntervalTiming {
    std::uint64_t calls = 0, totalMs = 0, maxMs = 0;
    std::uint64_t maxBegin100ns = 0, maxEnd100ns = 0;
};
class CaptureIntervalScope final {
public:
    explicit CaptureIntervalScope(CaptureIntervalTiming& value) noexcept : value_(value) {
        const auto error = ::GetLastError();
        started_ = ::GetTickCount64();
        FILETIME now{}; ::GetSystemTimeAsFileTime(&now);
        begin_ = (std::uint64_t{now.dwHighDateTime} << 32) | now.dwLowDateTime;
        ::SetLastError(error);
    }
    ~CaptureIntervalScope() noexcept {
        const auto error = ::GetLastError();
        const auto elapsed = ::GetTickCount64() - started_;
        ++value_.calls;
        value_.totalMs += elapsed;
        if (value_.calls == 1 || elapsed > value_.maxMs) {
            FILETIME now{}; ::GetSystemTimeAsFileTime(&now);
            value_.maxMs = elapsed;
            value_.maxBegin100ns = begin_;
            value_.maxEnd100ns = (std::uint64_t{now.dwHighDateTime} << 32) | now.dwLowDateTime;
        }
        ::SetLastError(error);
    }
    CaptureIntervalScope(const CaptureIntervalScope&) = delete;
    CaptureIntervalScope& operator=(const CaptureIntervalScope&) = delete;
private:
    CaptureIntervalTiming& value_;
    std::uint64_t started_ = 0, begin_ = 0;
};

struct CaptureResult {
    int code = 3;
    std::wstring sessionId, agentPath, configPath, stopPath;
    std::vector<std::wstring> errors;
    bool configPublished = false, reusedResident = false, cancelled = false;
    // completedInterval 仅表示有限时区间已足时；持续模式停止不伪造到时完成。
    bool completedInterval = false, stopWritten = false, cleanupComplete = false;
    std::uint64_t elapsedMs = 0, received = 0, bufferDropped = 0, invalidPackets = 0, preFiltered = 0;
    // 同一reader worker串行写入：control、scope publication、pipe+callbacks、resident。
    std::array<CaptureIntervalTiming, 4> workerTiming{};
    std::optional<std::uint64_t> readyAfterMs; // 启动屏障成立时距调用开始的时间。
    std::optional<std::uint64_t> readyCoverageRevision; // 合作模式在启动时实际核验的完整覆盖修订。
    std::optional<std::uint64_t> intervalElapsedMs; // 从就绪到结束采样，不含清退。
    std::deque<ApiMonitorEventPacket> events;
    std::vector<CaptureProcess> processes;
    CliTimeline timeline;
    // Capture passed the startup barrier. A late install during cleanup can
    // appear in processes[].installed even if started is false.
    bool started = false;
    bool attachmentIdentityVerified = false;
    bool agentLoadAttempted = false;
    bool agentModuleVerified = false; // Module presence only; never Hook readiness.
    std::optional<CaptureStartupProgress> startup; // 最后启动事实；最终清退不改写其阶段或耗时。
    std::shared_ptr<CaptureCleanup> cleanup; // 未清退时持有原控制器；不持有调用端回调或取消引用。
    std::exception_ptr exception; // 控制器或首次回执生成异常，保留原异常且不释放未结清责任。
};
// retainedResult非空时，原生启动之前即登记原controller；返回投影异常不释放调用端的清退责任。
CaptureResult captureApiMonitor(const CaptureRequest& request, const std::atomic_bool& cancel,
    CaptureResult* retainedResult = nullptr);
}
