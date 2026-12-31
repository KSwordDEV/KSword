#pragma once
#include "../WinApiMonitorProtocol.h"
#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {

// AATR1 保存恢复前读取的线程 IP 和原调用返回，不把恢复请求当作执行事实。
inline constexpr std::uint32_t kApiThreadResumeFieldsMarker = 0x54525631u;
inline constexpr std::wstring_view kApiThreadResumeFieldsPrefix = L"AATR1|";

enum ApiThreadResumeFieldFlag : std::uint64_t {
    ApiThreadResumeActorIdentity = 1ull << 0, // 源进程创建代次有效。
    ApiThreadResumeTargetIdentity = 1ull << 1, // 原线程所属进程实例有效。
    ApiThreadResumeThreadIdentity = 1ull << 2, // 原线程对象的创建代次有效。
    ApiThreadResumeTargetStable = 1ull << 3, // 原调用前后目标进程及线程实例一致。
    ApiThreadResumeControlIp = 1ull << 4, // 原恢复调用前成功读取本 ABI 的控制 IP。
    ApiThreadResumePreviousSuspendCount = 1ull << 5, // 成功返回且原挂起计数已采集。
    ApiThreadResumeContextTargetMatched = 1ull << 6, // 同一强目标的实际 machine 与所取 CONTEXT 匹配。
};

// 恢复前观察的真实停止阶段；与原 Resume 返回及其错误域独立。
enum class ApiThreadResumeContextStatus : std::uint64_t {
    NotRecorded, Captured, IdentityUnavailable, CurrentThread, ProcessOpenFailed,
    ProcessIdentityQueryFailed, IdentityChanged, ArchitectureQueryFailed, ArchitectureMismatch,
    ContextApiUnavailable, ContextReadFailed, ThreadIdentityQueryFailed
};

inline std::string_view ApiThreadResumeContextStatusName(ApiThreadResumeContextStatus status) noexcept
{
    switch (status) {
    case ApiThreadResumeContextStatus::Captured: return "captured";
    case ApiThreadResumeContextStatus::IdentityUnavailable: return "strong-identity-unavailable";
    case ApiThreadResumeContextStatus::CurrentThread: return "current-thread-context-unreliable";
    case ApiThreadResumeContextStatus::ProcessOpenFailed: return "process-open-failed";
    case ApiThreadResumeContextStatus::ProcessIdentityQueryFailed: return "process-identity-query-failed";
    case ApiThreadResumeContextStatus::IdentityChanged: return "target-identity-changed";
    case ApiThreadResumeContextStatus::ArchitectureQueryFailed: return "target-architecture-query-failed";
    case ApiThreadResumeContextStatus::ArchitectureMismatch: return "target-context-architecture-mismatch";
    case ApiThreadResumeContextStatus::ContextApiUnavailable: return "context-api-unavailable";
    case ApiThreadResumeContextStatus::ContextReadFailed: return "context-read-failed";
    case ApiThreadResumeContextStatus::ThreadIdentityQueryFailed: return "thread-identity-query-failed";
    default: return "not-recorded";
    }
}

struct ApiThreadResumeFieldsV1 {
    std::uint64_t flags = 0; // 各独立字段的有效位，不由失败或缺字段补值。
    std::uint64_t actorCreationFileTime = 0; // 包头来源 PID 的创建 FILETIME。
    std::uint64_t targetPid = 0; // 原线程句柄所属的目标进程 PID。
    std::uint64_t targetCreationFileTime = 0; // 目标进程创建 FILETIME。
    std::uint64_t targetTid = 0; // 原线程对象的 TID。
    std::uint64_t targetThreadCreationFileTime = 0; // 目标线程创建 FILETIME。
    std::uint64_t observedIp = 0; // 恢复前读取的 IP，不是请求设置的 IP 或取指证明。
    std::uint64_t contextArchitecture = 0; // 源 Agent 实际使用的 CONTEXT ABI：32 或 64。
    std::uint64_t enterQpc = 0; // 原恢复 API 调用前时点，不包含同步交接等待。
    std::uint64_t returnQpc = 0; // 原恢复 API 刚返回的时点。
    std::uint64_t inputThreadHandle = 0; // 原输入句柄位模式，不单独作为对象身份。
    std::uint64_t previousSuspendCount = 0; // 原成功返回计数；缺失时必须核对有效位。
    std::uint64_t targetMachine = 0; // 同一强进程查询所得 IMAGE_FILE_MACHINE，不以 caller 位数补造。
    ApiThreadResumeContextStatus contextStatus = ApiThreadResumeContextStatus::NotRecorded;
    std::uint64_t contextError = 0; // 上述观察阶段失败的原 Win32 错误；不覆盖 Resume 的错误。
};

// 旧十二字段仍严格可读；缺少目标架构核验的历史 IP 不授予新执行资格。
inline constexpr std::size_t kApiThreadResumeLegacyValueCount = 12;
inline constexpr std::size_t kApiThreadResumeLegacyTextLength =
    kApiThreadResumeFieldsPrefix.size() + kApiThreadResumeLegacyValueCount * 17 - 1;
inline constexpr std::size_t kApiThreadResumeValueCount = 15;
inline constexpr std::size_t kApiThreadResumeTextLength =
    kApiThreadResumeFieldsPrefix.size() + kApiThreadResumeValueCount * 17 - 1;
static_assert(kApiThreadResumeTextLength < ks::winapi_monitor::kMaxDetailChars);

inline bool ApiThreadResumeHasMatchedControlIp(const ApiThreadResumeFieldsV1& fields) noexcept
{
    constexpr auto required = ApiThreadResumeControlIp | ApiThreadResumeContextTargetMatched;
    return (fields.flags & required) == required && fields.contextStatus == ApiThreadResumeContextStatus::Captured && !fields.contextError &&
        ((fields.contextArchitecture == 64 && fields.targetMachine == IMAGE_FILE_MACHINE_AMD64) ||
         (fields.contextArchitecture == 32 && fields.targetMachine == IMAGE_FILE_MACHINE_I386));
}

// 固定宽度编码复用原事件的独立 detail 槽，不调整包 ABI、返回值槽或耗时字段。
inline void StoreApiThreadResumeFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiThreadResumeFieldsV1& fields) noexcept
{
    const std::array<std::uint64_t, kApiThreadResumeValueCount> values{
        fields.flags, fields.actorCreationFileTime, fields.targetPid, fields.targetCreationFileTime,
        fields.targetTid, fields.targetThreadCreationFileTime, fields.observedIp, fields.contextArchitecture,
        fields.enterQpc, fields.returnQpc, fields.inputThreadHandle, fields.previousSuspendCount,
        fields.targetMachine, static_cast<std::uint64_t>(fields.contextStatus), fields.contextError};
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiThreadResumeFieldsPrefix.begin(), kApiThreadResumeFieldsPrefix.end(), packet.detailText);
    std::size_t cursor = kApiThreadResumeFieldsPrefix.size(); // 本次字段写入位置。
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit) {
            packet.detailText[cursor++] = digits[(values[index] >> ((15 - digit) * 4)) & 15];
        }
    }
    packet.coverageState = kApiThreadResumeFieldsMarker;
}

// 严格解码已声明的 AATR1；接口、模块及原返回的一致性由下面的 outcome 独立判断。
inline std::optional<ApiThreadResumeFieldsV1> ReadApiThreadResumeFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace monitor = ks::winapi_monitor;
    if (packet.size != sizeof(packet) || packet.version != monitor::kProtocolVersion ||
        packet.eventKind != static_cast<std::uint32_t>(monitor::EventKind::ApiCall) ||
        packet.category != static_cast<std::uint32_t>(monitor::EventCategory::Thread) ||
        packet.hookKind != static_cast<std::uint32_t>(monitor::HookKind::Strong) ||
        packet.snapshotIndex != monitor::kApiCallReturnValueMarker ||
        packet.coverageState != kApiThreadResumeFieldsMarker ||
        !std::equal(kApiThreadResumeFieldsPrefix.begin(), kApiThreadResumeFieldsPrefix.end(), packet.detailText)) return {};

    const bool legacy = packet.detailText[kApiThreadResumeLegacyTextLength] == L'\0';
    if (!legacy && packet.detailText[kApiThreadResumeTextLength] != L'\0') return {};
    const auto valueCount = legacy ? kApiThreadResumeLegacyValueCount : kApiThreadResumeValueCount;

    std::array<std::uint64_t, kApiThreadResumeValueCount> values{}; // 核验完成前不发布局部字段。
    std::size_t cursor = kApiThreadResumeFieldsPrefix.size(); // 本次字段读取位置。
    for (std::size_t index = 0; index < valueCount; ++index) {
        if (index && packet.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const auto character = packet.detailText[cursor++]; // 规范小写十六进制字符。
            if (!((character >= L'0' && character <= L'9') || (character >= L'a' && character <= L'f'))) return {};
            values[index] = (values[index] << 4) |
                static_cast<std::uint64_t>(character <= L'9' ? character - L'0' : character - L'a' + 10);
        }
    }
    const auto flags = values[0]; // 各有效位与存储值一一对应。
    if ((flags & ~(legacy ? 63ull : 127ull)) || values[2] > UINT32_MAX || values[4] > UINT32_MAX ||
        (values[7] != 32 && values[7] != 64) || !values[8] || values[9] < values[8] ||
        ((flags & ApiThreadResumeActorIdentity) ? !values[1] : values[1] != 0) ||
        ((flags & ApiThreadResumeTargetIdentity) ? (!values[2] || !values[3]) : (values[2] || values[3])) ||
        ((flags & ApiThreadResumeThreadIdentity) ? (!values[4] || !values[5]) : (values[4] || values[5])) ||
        (!(flags & ApiThreadResumeControlIp) && values[6]) ||
        (values[7] == 32 && values[6] > UINT32_MAX) ||
        ((flags & ApiThreadResumePreviousSuspendCount) ? values[11] >= UINT32_MAX : values[11] != 0) ||
        ((flags & ApiThreadResumeTargetStable) &&
            (flags & (ApiThreadResumeTargetIdentity | ApiThreadResumeThreadIdentity)) !=
                (ApiThreadResumeTargetIdentity | ApiThreadResumeThreadIdentity))) return {};

    ApiThreadResumeFieldsV1 fields{flags, values[1], values[2], values[3], values[4], values[5],
        values[6], values[7], values[8], values[9], values[10], values[11], values[12],
        static_cast<ApiThreadResumeContextStatus>(values[13]), values[14]};
    if (values[12] > UINT16_MAX || values[13] > static_cast<std::uint64_t>(ApiThreadResumeContextStatus::ThreadIdentityQueryFailed) ||
        values[14] > UINT32_MAX) return {};
    if (fields.contextStatus == ApiThreadResumeContextStatus::Captured) {
        constexpr auto identity = ApiThreadResumeTargetIdentity | ApiThreadResumeThreadIdentity;
        if (!ApiThreadResumeHasMatchedControlIp(fields) || fields.contextError || (flags & identity) != identity) return {};
    } else if ((flags & ApiThreadResumeContextTargetMatched) ||
        (fields.contextStatus != ApiThreadResumeContextStatus::NotRecorded && (flags & ApiThreadResumeControlIp))) return {};
    if (fields.contextStatus == ApiThreadResumeContextStatus::NotRecorded && (fields.targetMachine || fields.contextError)) return {};
    return fields;
}

enum class ApiThreadResumeOutcome {
    Unknown, // 缺协议、返回槽、来源或返回状态矛盾。
    Failed, // 原调用明确失败，不表示目标已经恢复。
    Succeeded, // 原调用成功；计数仍决定是否实际消减了最后一次挂起。
};

// 只辨认原包的AATR1声明及精确API，供实际传输计数使用；不授予正文有效或成功返回资格。
inline std::optional<std::size_t> ApiThreadResumeDeclarationIndex(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    if (packet.category != static_cast<std::uint32_t>(m::EventCategory::Thread) ||
        packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.coverageState != kApiThreadResumeFieldsMarker) return {};
    constexpr wchar_t resume[] = L"ResumeThread", native[] = L"NtResumeThread";
    if (std::equal(std::begin(resume), std::end(resume), packet.apiName)) return 0;
    if (std::equal(std::begin(native), std::end(native), packet.apiName)) return 1;
    return {};
}

// 原Agent管道的累计producer观察，不是一次OS调用或AATR1的替代。
// 仍用1000B Internal/ApiCall包；独立coverage原档保留它，不进入业务计数或快照收集器。
enum class ApiResumeProducerStage : std::size_t {
    Entered, StorageUnavailable, InternalBypass, Reentrant, Observed, CategoryDisabled,
    Stopping, Paused, ScopeRejected, Built, InvalidFormat, DrainEligible, Queued, QueueRejected,
    Written, WriteFailed, DrainIncomplete, Count
};
inline constexpr std::size_t kApiResumeProducerCounterCount = static_cast<std::size_t>(ApiResumeProducerStage::Count);
inline constexpr std::array<std::string_view, kApiResumeProducerCounterCount> kApiResumeProducerCounterNames{
    "entered", "storageUnavailable", "internalBypass", "reentrant", "observed", "categoryDisabled",
    "stopping", "paused", "scopeRejected", "built", "invalidFormat", "drainEligible", "queued", "queueRejected",
    "written", "writeFailed", "drainIncomplete"};
inline constexpr std::wstring_view kApiResumeProducerPrefix = L"ARPS1|";
inline constexpr std::uint32_t kApiResumeProducerMarker = 0x31535052u;
inline constexpr std::size_t kApiResumeProducerTextLength = kApiResumeProducerPrefix.size() +
    kApiResumeProducerCounterCount * 17 - 1;
using ApiResumeProducerCounters = std::array<std::uint64_t, kApiResumeProducerCounterCount>;
static_assert(kApiResumeProducerTextLength < ks::winapi_monitor::kMaxDetailChars);

inline bool DeclaresApiResumeProducerState(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    constexpr wchar_t name[] = L"ResumeProducerState";
    return packet.category == static_cast<std::uint32_t>(ks::winapi_monitor::EventCategory::Internal) &&
        std::equal(std::begin(name), std::end(name), packet.apiName);
}

inline void StoreApiResumeProducerCounters(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiResumeProducerCounters& counts) noexcept
{
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiResumeProducerPrefix.begin(), kApiResumeProducerPrefix.end(), packet.detailText);
    std::size_t cursor = kApiResumeProducerPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t index = 0; index < counts.size(); ++index) {
        if (index) packet.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit)
            packet.detailText[cursor++] = digits[(counts[index] >> ((15 - digit) * 4)) & 15];
    }
    packet.coverageState = kApiResumeProducerMarker;
}

inline std::optional<ApiResumeProducerCounters> ReadApiResumeProducerState(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    constexpr wchar_t module[] = L"Agent";
    if (!DeclaresApiResumeProducerState(packet) || packet.size != sizeof(packet) || packet.version != m::kProtocolVersion ||
        packet.pid <= 4 || !packet.sessionIdentity || !packet.timestamp100ns || !packet.snapshotRevision ||
        (packet.operationId != 1 && packet.operationId != 2) || packet.resultCode ||
        packet.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        packet.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        packet.coverageState != kApiResumeProducerMarker ||
        packet.apiId || packet.hookKind || packet.snapshotIndex || packet.snapshotCount || packet.hookAddress ||
        !std::equal(std::begin(module), std::end(module), packet.moduleName) ||
        !std::equal(kApiResumeProducerPrefix.begin(), kApiResumeProducerPrefix.end(), packet.detailText) ||
        packet.detailText[kApiResumeProducerTextLength]) return {};
    ApiResumeProducerCounters counts{};
    std::size_t cursor = kApiResumeProducerPrefix.size();
    for (std::size_t index = 0; index < counts.size(); ++index) {
        if (index && packet.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const auto ch = packet.detailText[cursor++];
            if (!((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f'))) return {};
            counts[index] = (counts[index] << 4) | static_cast<std::uint64_t>(ch <= L'9' ? ch - L'0' : ch - L'a' + 10);
        }
    }
    return counts; // 分别采样的原子累计值，不宣称跨计数器事务快照或补调用真值。
}

// 两种接口独立解释 DWORD／NTSTATUS；仅在成功时允许发布已采原挂起计数。
inline ApiThreadResumeOutcome ApiThreadResumeCallOutcome(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace monitor = ks::winapi_monitor;
    const auto fields = ReadApiThreadResumeFields(packet); // 原结构字段，不读目标或请求指针。
    if (!fields || !packet.pid || !packet.sessionIdentity ||
        packet.resultKind != static_cast<std::uint32_t>(monitor::EventResultKind::StatusCode))
        return ApiThreadResumeOutcome::Unknown;
    const auto text = [](const auto& buffer) -> std::wstring_view {
        const auto* end = std::find(std::begin(buffer), std::end(buffer), L'\0');
        return end == std::end(buffer) ? std::wstring_view{} : std::wstring_view(buffer, end - buffer);
    };
    const auto api = text(packet.apiName); // 完整原导出名。
    const auto module = text(packet.moduleName); // 仅模块名，不接受路径或子串。
    const auto moduleIs = [&](std::wstring_view expected) {
        return module.size() == expected.size() && std::equal(module.begin(), module.end(), expected.begin(),
            [](wchar_t character, wchar_t lower) {
                return (character >= L'A' && character <= L'Z' ? character + L'a' - L'A' : character) == lower;
            });
    };
    bool succeeded = false; // 从各接口的真实返回约定推导，不使用 LastError 推定成功。
    if (api == L"NtResumeThread") {
        if ((!moduleIs(L"ntdll") && !moduleIs(L"ntdll.dll")) ||
            static_cast<std::uint32_t>(packet.hookAddress) != static_cast<std::uint32_t>(packet.resultCode))
            return ApiThreadResumeOutcome::Unknown;
        succeeded = packet.resultCode >= 0;
    } else if (api == L"ResumeThread") {
        if ((!moduleIs(L"kernel32") && !moduleIs(L"kernel32.dll") &&
             !moduleIs(L"kernelbase") && !moduleIs(L"kernelbase.dll")) || packet.hookAddress > UINT32_MAX)
            return ApiThreadResumeOutcome::Unknown;
        succeeded = packet.hookAddress != UINT32_MAX;
        if (succeeded && (packet.resultCode != 0 ||
            !(fields->flags & ApiThreadResumePreviousSuspendCount) ||
            fields->previousSuspendCount != packet.hookAddress)) return ApiThreadResumeOutcome::Unknown;
    } else return ApiThreadResumeOutcome::Unknown;

    if (!succeeded && (fields->flags & ApiThreadResumePreviousSuspendCount)) return ApiThreadResumeOutcome::Unknown;
    return succeeded ? ApiThreadResumeOutcome::Succeeded : ApiThreadResumeOutcome::Failed;
}

} // namespace Ksword::Evidence
