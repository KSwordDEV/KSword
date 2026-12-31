#pragma once
#include "../WinApiMonitorProtocol.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string_view>

namespace Ksword::Evidence {
// AACR1只记录原CONTEXT中的恢复请求；设防、原调用返回及实际进入均不由本协议证明。
// 与AACT1独立，不使用其返回marker、returnQpc或调用前后Stable位。
inline constexpr std::uint32_t kApiContextRestoreFieldsMarker = 0x43525631u;
inline constexpr std::wstring_view kApiContextRestoreFieldsPrefix = L"AACR1|";

enum class ApiContextRestoreOperation : std::uint64_t {
    NtContinue = 1,
    RtlRestoreContext = 2,
};

enum ApiContextRestoreFieldFlag : std::uint64_t {
    ApiContextRestoreContextFlags = 1ull << 0, // 已安全读取原ContextFlags，零值也可为原始输入。
    ApiContextRestoreControlRegisters = 1ull << 1, // 已安全读取本ABI CONTROL组的原IP/SP。
    ApiContextRestoreRequestedUtc = 1ull << 2, // 原请求FILETIME有效，不借包发送时刻补造。
    ApiContextRestoreEnterQpc = 1ull << 3, // 调用前请求QPC有效，没有对应的返回时点。
};

struct ApiContextRestoreFieldsV1 {
    ApiContextRestoreOperation operation = ApiContextRestoreOperation::NtContinue;
    std::uint64_t flags = 0;
    std::uint64_t currentPid = 0; // 必须等于包头pid，不能借另一目标进程身份。
    std::uint64_t currentProcessCreationFileTime = 0;
    std::uint64_t currentTid = 0; // 必须等于包头tid，不能用请求IP猜测目标线程。
    std::uint64_t currentThreadCreationFileTime = 0;
    std::uint64_t contextArchitecture = 0; // 原生CONTEXT ABI，32或64；不按消费者ABI解释。
    std::uint64_t contextFlags = 0; // DWORD原值，不要求非法原请求冒充有效CONTROL组。
    std::uint64_t requestedIp = 0; // 原CONTEXT中的请求值，可为零；不声明最终恢复目标。
    std::uint64_t requestedSp = 0;
    std::uint64_t requestedUtc = 0;
    std::uint64_t enterQpc = 0;
    std::uint64_t operationId = 0; // 本次请求编号，必须与包头相同；不表示handoff成功。
    std::uint64_t inputContextAddress = 0; // 原参数位模式；不可读或null请求也保留，不解引用。
};

inline constexpr std::size_t kApiContextRestoreValueCount = 14;
inline constexpr std::size_t kApiContextRestoreTextLength =
    kApiContextRestoreFieldsPrefix.size() + kApiContextRestoreValueCount * 17 - 1;
static_assert(kApiContextRestoreTextLength < ks::winapi_monitor::kMaxDetailChars);

namespace ApiContextRestoreDetail {
// 只读定长包内的首个NUL；模块接受完整ntdll/ntdll.dll的ASCII大小写，不接受路径或前后缀。
template<std::size_t N>
inline std::wstring_view Text(const wchar_t (&value)[N]) noexcept
{
    const auto end = std::find(std::begin(value), std::end(value), L'\0');
    return end == std::end(value) ? std::wstring_view{} :
        std::wstring_view(value, static_cast<std::size_t>(end - std::begin(value)));
}

inline bool ModuleIs(std::wstring_view module, std::wstring_view expected) noexcept
{
    return module.size() == expected.size() &&
        std::equal(module.begin(), module.end(), expected.begin(), [](wchar_t value, wchar_t lower) {
            return (value >= L'A' && value <= L'Z' ? value + (L'a' - L'A') : value) == lower;
        });
}

// 调用前包没有返回位或耗时；拒绝残留值，而不是清掉旧返回标记后把它伪装成请求。
inline bool Envelope(const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    namespace m = ks::winapi_monitor;
    const auto module = Text(packet.moduleName);
    return packet.size == sizeof(packet) && packet.version == m::kProtocolVersion &&
        packet.eventKind == static_cast<std::uint32_t>(m::EventKind::ApiCall) &&
        packet.category == static_cast<std::uint32_t>(m::EventCategory::Thread) &&
        packet.hookKind == static_cast<std::uint32_t>(m::HookKind::Strong) &&
        packet.resultKind == static_cast<std::uint32_t>(m::EventResultKind::EntryOnly) &&
        packet.resultCode == 0 && packet.snapshotIndex == 0 && packet.snapshotCount == 0 &&
        packet.snapshotRevision == 0 && packet.hookAddress == 0 &&
        (ModuleIs(module, L"ntdll") || ModuleIs(module, L"ntdll.dll"));
}

inline bool Fields(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiContextRestoreFieldsV1& fields) noexcept
{
    const auto api = Text(packet.apiName);
    if ((fields.operation == ApiContextRestoreOperation::NtContinue ? api != L"NtContinue" :
            fields.operation == ApiContextRestoreOperation::RtlRestoreContext ? api != L"RtlRestoreContext" : true) ||
        !fields.currentPid || fields.currentPid >= UINT32_MAX || fields.currentPid != packet.pid ||
        !fields.currentTid || fields.currentTid >= UINT32_MAX || fields.currentTid != packet.tid ||
        !fields.currentProcessCreationFileTime || !fields.currentThreadCreationFileTime ||
        fields.currentThreadCreationFileTime < fields.currentProcessCreationFileTime ||
        !fields.operationId || fields.operationId != packet.operationId ||
        (fields.contextArchitecture != 32 && fields.contextArchitecture != 64) ||
        fields.contextFlags > UINT32_MAX) {
        return false;
    }
    constexpr std::uint64_t known = ApiContextRestoreContextFlags | ApiContextRestoreControlRegisters |
        ApiContextRestoreRequestedUtc | ApiContextRestoreEnterQpc;
    if ((fields.flags & ~known) ||
        !(fields.flags & (ApiContextRestoreRequestedUtc | ApiContextRestoreEnterQpc))) {
        return false;
    }
    const bool utc = (fields.flags & ApiContextRestoreRequestedUtc) != 0;
    const bool qpc = (fields.flags & ApiContextRestoreEnterQpc) != 0;
    if ((utc ? !fields.requestedUtc : fields.requestedUtc != 0) ||
        (qpc ? !fields.enterQpc : fields.enterQpc != 0) ||
        (utc && (fields.requestedUtc < fields.currentThreadCreationFileTime ||
            !packet.timestamp100ns || fields.requestedUtc > packet.timestamp100ns))) {
        return false;
    }
    const bool flagsRead = (fields.flags & ApiContextRestoreContextFlags) != 0;
    const bool controlRead = (fields.flags & ApiContextRestoreControlRegisters) != 0;
    if ((!flagsRead && fields.contextFlags) || (flagsRead && !fields.inputContextAddress) ||
        (!controlRead && (fields.requestedIp || fields.requestedSp))) {
        return false;
    }
    // 仅CONTROL有效位要求正确的原生架构位；原始错误flags仍可作为无寄存器的请求观察保留。
    const std::uint64_t architecture = fields.contextArchitecture == 64 ? 0x00100000ull : 0x00010000ull;
    if (controlRead && (!flagsRead || (fields.contextFlags & 0x00ff0000ull) != architecture ||
        (fields.contextFlags & (architecture | 1ull)) != (architecture | 1ull))) {
        return false;
    }
    // 32位原参数/寄存器不能容纳高32位；不对64位非法原地址补作可执行或规范地址认证。
    return fields.contextArchitecture != 32 ||
        (fields.inputContextAddress <= UINT32_MAX && fields.requestedIp <= UINT32_MAX &&
            fields.requestedSp <= UINT32_MAX);
}
} // namespace ApiContextRestoreDetail

// 调用方先填写原包身份/时刻/API及EntryOnly；失败不改包，不触及Win32 LastError。
// 本函数只写本协议文本和marker，不查询线程、不读context、不新建队列或伪造原返回。
inline bool StoreApiContextRestoreFields(ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiContextRestoreFieldsV1& fields) noexcept
{
    if (!ApiContextRestoreDetail::Envelope(packet) ||
        (packet.coverageState != 0 && packet.coverageState != kApiContextRestoreFieldsMarker) ||
        !ApiContextRestoreDetail::Fields(packet, fields)) {
        return false;
    }
    const std::array<std::uint64_t, kApiContextRestoreValueCount> values{
        static_cast<std::uint64_t>(fields.operation), fields.flags,
        fields.currentPid, fields.currentProcessCreationFileTime,
        fields.currentTid, fields.currentThreadCreationFileTime,
        fields.contextArchitecture, fields.contextFlags, fields.requestedIp, fields.requestedSp,
        fields.requestedUtc, fields.enterQpc, fields.operationId, fields.inputContextAddress,
    };
    std::fill(std::begin(packet.detailText), std::end(packet.detailText), L'\0');
    std::copy(kApiContextRestoreFieldsPrefix.begin(), kApiContextRestoreFieldsPrefix.end(), packet.detailText);
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::size_t cursor = kApiContextRestoreFieldsPrefix.size();
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i) packet.detailText[cursor++] = L'|';
        for (unsigned d = 0; d < 16; ++d)
            packet.detailText[cursor++] = digits[(values[i] >> ((15 - d) * 4)) & 15];
    }
    packet.coverageState = kApiContextRestoreFieldsMarker;
    return true;
}

// 精确长度、分隔符和小写hex；正文NUL之后允许独立调用栈尾部，不把尾部当作请求字段。
// 强身份一致只证明包内自洽；来源认证及真正NX/执行仍由原会话与owner验证。
inline std::optional<ApiContextRestoreFieldsV1> ReadApiContextRestoreFields(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    if (!ApiContextRestoreDetail::Envelope(packet) ||
        packet.coverageState != kApiContextRestoreFieldsMarker ||
        !std::equal(kApiContextRestoreFieldsPrefix.begin(), kApiContextRestoreFieldsPrefix.end(), packet.detailText) ||
        packet.detailText[kApiContextRestoreTextLength] != L'\0') {
        return std::nullopt;
    }
    std::array<std::uint64_t, kApiContextRestoreValueCount> values{};
    std::size_t cursor = kApiContextRestoreFieldsPrefix.size();
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i && packet.detailText[cursor++] != L'|') return std::nullopt;
        for (unsigned d = 0; d < 16; ++d) {
            const wchar_t value = packet.detailText[cursor++];
            if (!((value >= L'0' && value <= L'9') || (value >= L'a' && value <= L'f')))
                return std::nullopt;
            values[i] = (values[i] << 4) | static_cast<std::uint64_t>(
                value <= L'9' ? value - L'0' : value - L'a' + 10);
        }
    }
    const ApiContextRestoreFieldsV1 fields{
        static_cast<ApiContextRestoreOperation>(values[0]), values[1],
        values[2], values[3], values[4], values[5], values[6], values[7],
        values[8], values[9], values[10], values[11], values[12], values[13],
    };
    if (!ApiContextRestoreDetail::Fields(packet, fields)) return std::nullopt;
    return fields;
}

// 请求包没有原返回。即使结构有效、范围ACK成功或之后有原生事件，也不由此API推导调用结果。
enum class ApiContextRestoreOutcome {
    Unknown,
};

inline ApiContextRestoreOutcome ApiContextRestoreCallOutcome(
    const ks::winapi_monitor::ApiMonitorEventPacket&) noexcept
{
    return ApiContextRestoreOutcome::Unknown;
}
} // namespace Ksword::Evidence
