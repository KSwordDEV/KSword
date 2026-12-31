#pragma once

// AASM2 保存原生节映射的请求与真实返回。AASM1 的 sectionOffset 始终仍是输入，不在此重解释。
// 官方依据：Microsoft Learn ZwMapViewOfSection 与 ZwMapViewOfSectionEx；具体地址见独立fixture README。
#include "../ApiMonitorCallStack.h"
#include "ApiSectionMapFields.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

namespace Ksword::Evidence {

inline constexpr std::uint32_t kApiSectionMapReturnMarker = 0x534d5632u; // SMV2，与旧SMV1互斥。
inline constexpr std::wstring_view kApiSectionMapReturnPrefix = L"AASM2|";

enum class ApiSectionMapReturnOperation : std::uint64_t {
    NtMapViewOfSection = 1,
    NtMapViewOfSectionEx = 2, // 独立九参数API，不按普通版十参数解释。
};

enum ApiSectionMapReturnFlag : std::uint64_t {
    ApiSectionMapReturnActorIdentity = 1ull << 0,
    ApiSectionMapReturnTargetIdentity = 1ull << 1,
    ApiSectionMapReturnTargetStable = 1ull << 2,
    ApiSectionMapReturnRequestedBase = 1ull << 3,
    ApiSectionMapReturnRequestedBytes = 1ull << 4,
    ApiSectionMapReturnRequestedOffset = 1ull << 5,
    ApiSectionMapReturnMappedBase = 1ull << 6,
    ApiSectionMapReturnMappedBytes = 1ull << 7,
    ApiSectionMapReturnActualOffset = 1ull << 8,
    ApiSectionMapReturnPointer32 = 1ull << 9, // 源Agent ABI，必须二选一，不采用读档者位宽。
    ApiSectionMapReturnPointer64 = 1ull << 10,
    ApiSectionMapReturnEnterQpc = 1ull << 11, // 已知零值合法；缺位时数值必须零。
    ApiSectionMapReturnReturnQpc = 1ull << 12,
    // 成功后的每个原输出槽独立给出Read / NullPointer / Unreadable，不用零值冒充已读。
    ApiSectionMapReturnBaseNull = 1ull << 13,
    ApiSectionMapReturnBaseUnreadable = 1ull << 14,
    ApiSectionMapReturnBytesNull = 1ull << 15,
    ApiSectionMapReturnBytesUnreadable = 1ull << 16,
    ApiSectionMapReturnOffsetNull = 1ull << 17,
    ApiSectionMapReturnOffsetUnreadable = 1ull << 18,
};
inline constexpr std::uint64_t kApiSectionMapReturnKnownFlags = (1ull << 19) - 1;

enum class ApiSectionMapReturnOutputState { NotRead, NullPointer, Unreadable, Read };
enum class ApiSectionMapReturnOutcome { Unknown, Failed, Accepted };

struct ApiSectionMapReturnFieldsV2 {
    // 编码前15槽保持AASM1字段顺序，只有新版本的flags/operation解释由AASM2单独拥有。
    ApiSectionMapReturnOperation operation = ApiSectionMapReturnOperation::NtMapViewOfSection;
    std::uint64_t flags = 0;
    std::uint64_t actorCreationFileTime = 0;
    std::uint64_t targetPid = 0;
    std::uint64_t targetCreationFileTime = 0;
    std::uint64_t requestedBase = 0;
    std::uint64_t requestedBytes = 0;
    std::uint64_t mappedBase = 0;
    std::uint64_t mappedBytes = 0;
    std::uint64_t sectionOffset = 0; // 原调用前的LARGE_INTEGER完整64位位模式。
    std::uint64_t inputSectionHandle = 0; // 原句柄数值诊断，绝不是对象身份或pin。
    std::uint64_t requestedProtection = 0; // 普通版Win32Protect / Ex版PageProtection的原ULONG。
    std::uint64_t enterQpc = 0;
    std::uint64_t returnQpc = 0;
    std::uint64_t inputProcessHandle = 0;
    std::uint64_t actualSectionOffset = 0; // 第16槽：原成功返回后安全读到的完整64位offset。
    // 以下两项从原返回包头核验/取值，不占文本槽，不从默认零NTSTATUS推断成功。
    std::int32_t ntStatus = 0;
    bool returnValid = false;
    bool operator==(const ApiSectionMapReturnFieldsV2&) const = default;
};

inline constexpr std::size_t kApiSectionMapReturnValueCount = 16;
inline constexpr std::size_t kApiSectionMapReturnTextLength =
    kApiSectionMapReturnPrefix.size() + kApiSectionMapReturnValueCount * 17 - 1;
static_assert(kApiSectionMapReturnTextLength == 277);
static_assert(ks::winapi_monitor::kStackTrailerStart == 284);
static_assert(kApiSectionMapReturnTextLength + 1 <= ks::winapi_monitor::kStackTrailerStart);
static_assert(sizeof(ks::winapi_monitor::ApiMonitorEventPacket) == 1000);
static_assert(sizeof(ks::winapi_monitor::ApiMonitorEventPacket::detailText) == 640);
static_assert(std::is_trivially_copyable_v<ApiSectionMapReturnFieldsV2>);

inline std::uint32_t ApiSectionMapReturnPointerBits(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    const auto bits = f.flags & (ApiSectionMapReturnPointer32 | ApiSectionMapReturnPointer64);
    return bits == ApiSectionMapReturnPointer32 ? 32u : bits == ApiSectionMapReturnPointer64 ? 64u : 0u;
}

namespace ApiSectionMapReturnDetail {
inline ApiSectionMapReturnOutputState OutputState(std::uint64_t flags,
    std::uint64_t read, std::uint64_t null, std::uint64_t unreadable) noexcept
{
    if (flags & read) return ApiSectionMapReturnOutputState::Read;
    if (flags & null) return ApiSectionMapReturnOutputState::NullPointer;
    if (flags & unreadable) return ApiSectionMapReturnOutputState::Unreadable;
    return ApiSectionMapReturnOutputState::NotRead;
}

template<std::size_t N>
inline std::wstring_view Text(const wchar_t (&value)[N]) noexcept
{
    const auto end = std::find(std::begin(value), std::end(value), L'\0');
    return end == std::end(value) ? std::wstring_view{} : std::wstring_view(value, end - value);
}
} // namespace ApiSectionMapReturnDetail

inline ApiSectionMapReturnOutputState ApiSectionMapReturnBaseState(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    return ApiSectionMapReturnDetail::OutputState(f.flags, ApiSectionMapReturnMappedBase,
        ApiSectionMapReturnBaseNull, ApiSectionMapReturnBaseUnreadable);
}
inline ApiSectionMapReturnOutputState ApiSectionMapReturnBytesState(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    return ApiSectionMapReturnDetail::OutputState(f.flags, ApiSectionMapReturnMappedBytes,
        ApiSectionMapReturnBytesNull, ApiSectionMapReturnBytesUnreadable);
}
inline ApiSectionMapReturnOutputState ApiSectionMapReturnOffsetState(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    return ApiSectionMapReturnDetail::OutputState(f.flags, ApiSectionMapReturnActualOffset,
        ApiSectionMapReturnOffsetNull, ApiSectionMapReturnOffsetUnreadable);
}

// 校验读取有效位而非推断映射语义。已读输出为零仍是已读；后续范围/offset消费必须独立校验。
inline bool ValidApiSectionMapReturnFields(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    const auto has = [&](std::uint64_t bit) { return (f.flags & bit) != 0; };
    const auto bits = ApiSectionMapReturnPointerBits(f);
    if (!f.returnValid || (f.operation != ApiSectionMapReturnOperation::NtMapViewOfSection &&
        f.operation != ApiSectionMapReturnOperation::NtMapViewOfSectionEx) ||
        (f.flags & ~kApiSectionMapReturnKnownFlags) || !bits || f.targetPid >= UINT32_MAX ||
        f.requestedProtection > UINT32_MAX ||
        (has(ApiSectionMapReturnActorIdentity) ? !f.actorCreationFileTime : f.actorCreationFileTime != 0) ||
        (has(ApiSectionMapReturnTargetIdentity) ? (!f.targetPid || !f.targetCreationFileTime) :
            (f.targetPid || f.targetCreationFileTime)) ||
        (has(ApiSectionMapReturnTargetStable) && !has(ApiSectionMapReturnTargetIdentity)) ||
        (!has(ApiSectionMapReturnRequestedBase) && f.requestedBase) ||
        (!has(ApiSectionMapReturnRequestedBytes) && f.requestedBytes) ||
        (!has(ApiSectionMapReturnRequestedOffset) && f.sectionOffset) ||
        (!has(ApiSectionMapReturnEnterQpc) && f.enterQpc) ||
        (!has(ApiSectionMapReturnReturnQpc) && f.returnQpc) ||
        (has(ApiSectionMapReturnEnterQpc) && has(ApiSectionMapReturnReturnQpc) && f.returnQpc < f.enterQpc))
        return false;
    const bool success = f.ntStatus >= 0; // 原NT_SUCCESS语义，绝不使用LastError代替。
    const auto output = [&](std::uint64_t read, std::uint64_t null, std::uint64_t unreadable,
        std::uint64_t inputRead, std::uint64_t value) {
        const auto state = f.flags & (read | null | unreadable);
        if (!(f.flags & read) && value) return false;
        if (!success) return state == 0; // 失败调用完全不读输出，不能带陈旧的输出或读取状态。
        return state && !(state & (state - 1)) && !((state & null) && (f.flags & inputRead));
    };
    if (!output(ApiSectionMapReturnMappedBase, ApiSectionMapReturnBaseNull, ApiSectionMapReturnBaseUnreadable,
            ApiSectionMapReturnRequestedBase, f.mappedBase) ||
        !output(ApiSectionMapReturnMappedBytes, ApiSectionMapReturnBytesNull, ApiSectionMapReturnBytesUnreadable,
            ApiSectionMapReturnRequestedBytes, f.mappedBytes) ||
        !output(ApiSectionMapReturnActualOffset, ApiSectionMapReturnOffsetNull, ApiSectionMapReturnOffsetUnreadable,
            ApiSectionMapReturnRequestedOffset, f.actualSectionOffset)) return false;
    // LARGE_INTEGER不是size_t；两个offset即使来自32位Agent也必须保留完整64位，不在此截断。
    return bits != 32 || (f.requestedBase <= UINT32_MAX && f.requestedBytes <= UINT32_MAX &&
        f.mappedBase <= UINT32_MAX && f.mappedBytes <= UINT32_MAX && f.inputSectionHandle <= UINT32_MAX &&
        f.inputProcessHandle <= UINT32_MAX);
}

namespace ApiSectionMapReturnDetail {
inline bool Envelope(const ks::winapi_monitor::ApiMonitorEventPacket& p,
    const ApiSectionMapReturnFieldsV2& f) noexcept
{
    namespace m = ks::winapi_monitor;
    if (!ValidApiSectionMapReturnFields(f) || p.size != sizeof(p) || p.version != m::kProtocolVersion ||
        !p.pid || !p.tid || p.pid == UINT32_MAX || p.tid == UINT32_MAX || !p.sessionIdentity || !p.operationId ||
        p.eventKind != static_cast<std::uint32_t>(m::EventKind::ApiCall) ||
        p.category != static_cast<std::uint32_t>(m::EventCategory::Memory) ||
        p.hookKind != static_cast<std::uint32_t>(m::HookKind::Strong) ||
        p.resultKind != static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
        p.snapshotIndex != m::kApiCallReturnValueMarker || p.resultCode != f.ntStatus ||
        p.hookAddress != static_cast<std::uint32_t>(p.resultCode)) return false;
    const auto module = Text(p.moduleName);
    const auto moduleIs = [&](std::wstring_view expected) {
        return module.size() == expected.size() && std::equal(module.begin(), module.end(), expected.begin(),
            [](wchar_t a, wchar_t b) { return (a >= L'A' && a <= L'Z' ? a + L'a' - L'A' : a) == b; });
    };
    const auto expected = f.operation == ApiSectionMapReturnOperation::NtMapViewOfSection ?
        L"NtMapViewOfSection" : L"NtMapViewOfSectionEx";
    if ((!moduleIs(L"ntdll") && !moduleIs(L"ntdll.dll")) || Text(p.apiName) != expected) return false;
    // 同进程视图不能同时声称两个不同的进程创建代次；缺actor强身份仍保持其独立Unknown。
    return !(f.flags & ApiSectionMapReturnActorIdentity) || !(f.flags & ApiSectionMapReturnTargetIdentity) ||
        f.targetPid != p.pid || f.targetCreationFileTime == f.actorCreationFileTime;
}
} // namespace ApiSectionMapReturnDetail

// 输入已填原头部/返回/耗时/会话的包与字段；失败不改包，成功只写AASM2正文，保留原KST1。
inline bool StoreApiSectionMapReturnFields(ks::winapi_monitor::ApiMonitorEventPacket& p,
    const ApiSectionMapReturnFieldsV2& f) noexcept
{
    if (!ApiSectionMapReturnDetail::Envelope(p, f)) return false;
    const std::array<std::uint64_t, kApiSectionMapReturnValueCount> values{
        static_cast<std::uint64_t>(f.operation), f.flags, f.actorCreationFileTime, f.targetPid,
        f.targetCreationFileTime, f.requestedBase, f.requestedBytes, f.mappedBase, f.mappedBytes,
        f.sectionOffset, f.inputSectionHandle, f.requestedProtection, f.enterQpc, f.returnQpc,
        f.inputProcessHandle, f.actualSectionOffset};
    std::fill(std::begin(p.detailText), std::begin(p.detailText) + ks::winapi_monitor::kStackTrailerStart, L'\0');
    std::copy(kApiSectionMapReturnPrefix.begin(), kApiSectionMapReturnPrefix.end(), p.detailText);
    std::size_t cursor = kApiSectionMapReturnPrefix.size();
    constexpr wchar_t digits[] = L"0123456789abcdef";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) p.detailText[cursor++] = L'|';
        for (unsigned digit = 0; digit < 16; ++digit)
            p.detailText[cursor++] = digits[(values[i] >> ((15 - digit) * 4)) & 15];
    }
    p.coverageState = kApiSectionMapReturnMarker;
    return true;
}

// marker或前缀任一声明新格式即进入严格V2分支；两者矛盾不能降级为旧包或普通摘要。
inline bool DeclaresApiSectionMapReturn(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    return packet.coverageState == kApiSectionMapReturnMarker ||
        std::equal(kApiSectionMapReturnPrefix.begin(), kApiSectionMapReturnPrefix.end(), packet.detailText);
}

// 严格读取AASM2；不读AASM1/摘要、不回查当前地址、不补对象身份或原offset。
inline std::optional<ApiSectionMapReturnFieldsV2> ReadApiSectionMapReturnFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& p) noexcept
{
    if (p.coverageState != kApiSectionMapReturnMarker ||
        !std::equal(kApiSectionMapReturnPrefix.begin(), kApiSectionMapReturnPrefix.end(), p.detailText) ||
        p.detailText[kApiSectionMapReturnTextLength] != L'\0') return {};
    std::array<std::uint64_t, kApiSectionMapReturnValueCount> v{};
    std::size_t cursor = kApiSectionMapReturnPrefix.size();
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i && p.detailText[cursor++] != L'|') return {};
        for (unsigned digit = 0; digit < 16; ++digit) {
            const auto c = p.detailText[cursor++];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return {};
            v[i] = (v[i] << 4) | static_cast<std::uint64_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
        }
    }
    ApiSectionMapReturnFieldsV2 f{static_cast<ApiSectionMapReturnOperation>(v[0]), v[1], v[2], v[3], v[4],
        v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15], p.resultCode, true};
    return ApiSectionMapReturnDetail::Envelope(p, f) ? std::optional{f} : std::nullopt;
}

inline std::optional<ApiSectionMapReturnFieldsV2> ReadApiSectionMapReturnFields(std::span<const std::byte> bytes) noexcept
{
    if (bytes.size() != sizeof(ks::winapi_monitor::ApiMonitorEventPacket)) return {};
    ks::winapi_monitor::ApiMonitorEventPacket packet{};
    std::memcpy(&packet, bytes.data(), sizeof(packet));
    return ReadApiSectionMapReturnFields(packet);
}

inline ApiSectionMapReturnOutcome ApiSectionMapReturnCallOutcome(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    if (!ValidApiSectionMapReturnFields(f)) return ApiSectionMapReturnOutcome::Unknown;
    return f.ntStatus >= 0 ? ApiSectionMapReturnOutcome::Accepted : ApiSectionMapReturnOutcome::Failed;
}
inline ApiSectionMapReturnOutcome ApiSectionMapReturnCallOutcome(const ks::winapi_monitor::ApiMonitorEventPacket& p) noexcept
{
    const auto f = ReadApiSectionMapReturnFields(p);
    return f ? ApiSectionMapReturnCallOutcome(*f) : ApiSectionMapReturnOutcome::Unknown;
}

// 仅给既有范围/身份消费者投影公共字段；不是AASM1原包，也不承载实际offset或Ex的ABI。
// sectionOffset仍为调用前输入；新有效位、源位宽及真实输出offset必须从伴随AASM2读取。
inline ApiSectionMapFieldsV1 ProjectApiSectionMapReturnCommon(const ApiSectionMapReturnFieldsV2& f) noexcept
{
    ApiSectionMapFieldsV1 common{};
    if (!ValidApiSectionMapReturnFields(f)) return common;
    common.flags = f.flags & 0xffull;
    common.actorCreationFileTime = f.actorCreationFileTime;
    common.targetPid = f.targetPid;
    common.targetCreationFileTime = f.targetCreationFileTime;
    common.requestedBase = f.requestedBase;
    common.requestedBytes = f.requestedBytes;
    common.mappedBase = f.mappedBase;
    common.mappedBytes = f.mappedBytes;
    common.sectionOffset = f.sectionOffset;
    common.inputSectionHandle = f.inputSectionHandle;
    common.requestedProtection = f.requestedProtection;
    common.enterQpc = f.enterQpc;
    common.returnQpc = f.returnQpc;
    common.inputProcessHandle = f.inputProcessHandle;
    return common;
}

// 原队列构包及历史投影共用的拥有型原包元数据；不产生操作号/时点，也不承载控制资格。
struct ApiSectionMapReturnPacketMetadata {
    std::uint32_t pid = 0; // 原调用进程ID，不是映射目标ID。
    std::uint32_t tid = 0; // 原调用线程ID，不是执行关联线程。
    std::uint32_t apiId = 0; // 原定义目录的精确API条目。
    std::uint64_t timestamp100ns = 0; // 原业务包FILETIME，不从请求或读档时点补值。
    std::uint64_t sessionIdentity = 0; // 原采集会话声明，不代表认证或控制资格。
    std::uint64_t operationId = 0; // 原共享操作号空间中的本次调用标识。
    bool hasDuration = false; // 原包是否明确保存耗时，已知零耗时合法。
    std::uint64_t duration100ns = 0; // 原调用耗时，不含输出读取和范围交接。
    std::array<char, 65> definitionSha256{}; // 拥有型目录摘要，包含定长结尾NUL。
};

struct ApiSectionMapEvidence {
    std::optional<ApiSectionMapFieldsV1> common; // 旧原字段或新协议公共投影，不改变原包。
    std::optional<ApiSectionMapReturnFieldsV2> returned; // 仅严格AASM2保留真实offset/状态/源位宽。
    std::optional<ApiSectionMapReturnPacketMetadata> packet; // 严格新包原会话/操作号/时间/定义，不从当前会话补造。
    ApiSectionMapOutcome outcome = ApiSectionMapOutcome::Unknown;
};

// 三端共用入口。新marker解码失败不得降级摘要/旧协议；旧档继续使用原AASM1解释。
inline ApiSectionMapEvidence ReadApiSectionMapEvidence(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    ApiSectionMapEvidence evidence; // 本次分派的拥有型结果，损坏新声明保持全部未知。
    if (DeclaresApiSectionMapReturn(packet)) {
        evidence.returned = ReadApiSectionMapReturnFields(packet);
        if (evidence.returned) {
            evidence.common = ProjectApiSectionMapReturnCommon(*evidence.returned);
            evidence.outcome = evidence.returned->ntStatus >= 0 ? ApiSectionMapOutcome::Accepted : ApiSectionMapOutcome::Failed;
            // 只复制同一已核验包的拥有型值；原坐标与文件摘要仍由归档行保留。
            auto& source = evidence.packet.emplace();
            source.pid = packet.pid;
            source.tid = packet.tid;
            source.apiId = packet.apiId;
            source.timestamp100ns = packet.timestamp100ns;
            source.sessionIdentity = packet.sessionIdentity;
            source.operationId = packet.operationId;
            source.hasDuration = packet.snapshotCount == ks::winapi_monitor::kApiCallDurationMarker;
            source.duration100ns = source.hasDuration ? packet.snapshotRevision : 0;
            std::copy(std::begin(packet.definitionSha256), std::end(packet.definitionSha256), source.definitionSha256.begin());
        }
    } else {
        evidence.common = ReadApiSectionMapFields(packet);
        evidence.outcome = ApiSectionMapCallOutcome(packet);
    }
    return evidence;
}

// 构造完整包供原QueueMonitorPacket使用；失败不改out，不借普通摘要detailLimit路径截断正文。
inline bool TryBuildApiSectionMapReturnPacket(const ApiSectionMapReturnFieldsV2& f,
    const ApiSectionMapReturnPacketMetadata& metadata, ks::winapi_monitor::ApiMonitorEventPacket& out) noexcept
{
    namespace m = ks::winapi_monitor;
    if (!metadata.hasDuration && metadata.duration100ns) return false;
    m::ApiMonitorEventPacket packet{};
    packet.pid = metadata.pid;
    packet.tid = metadata.tid;
    packet.timestamp100ns = metadata.timestamp100ns;
    packet.sessionIdentity = metadata.sessionIdentity;
    packet.operationId = metadata.operationId;
    packet.apiId = metadata.apiId;
    packet.category = static_cast<std::uint32_t>(m::EventCategory::Memory);
    packet.hookKind = static_cast<std::uint32_t>(m::HookKind::Strong);
    packet.resultCode = f.ntStatus;
    packet.hookAddress = static_cast<std::uint32_t>(f.ntStatus);
    packet.snapshotIndex = m::kApiCallReturnValueMarker;
    if (metadata.hasDuration) {
        packet.snapshotCount = m::kApiCallDurationMarker;
        packet.snapshotRevision = metadata.duration100ns;
    }
    std::copy(metadata.definitionSha256.begin(), metadata.definitionSha256.end(), packet.definitionSha256);
    constexpr std::wstring_view module = L"ntdll";
    const std::wstring_view api = f.operation == ApiSectionMapReturnOperation::NtMapViewOfSection ?
        L"NtMapViewOfSection" : L"NtMapViewOfSectionEx";
    std::copy(module.begin(), module.end(), packet.moduleName);
    std::copy(api.begin(), api.end(), packet.apiName);
    if (!StoreApiSectionMapReturnFields(packet, f)) return false;
    out = packet;
    return true;
}

} // namespace Ksword::Evidence
