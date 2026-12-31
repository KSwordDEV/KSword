#pragma once

#include "../ApiMonitorCallStack.h"
#include <algorithm>
#include <limits>
#include <string_view>

namespace Ksword::Evidence {

// AACS1只占原包未用尾部，既有文本、KST2和KST1均保留原位置与解释。
// 此版本仅由两个既有调试查询入口产生；不是回溯首帧或实际branch来源。
inline constexpr std::uint32_t kApiCallerMagic = 0x31534341u;
enum ApiCallerCaptureFlag : std::uint32_t {
    CallerReturnRead = 1, CallerBoundsRead = 2, CallerRegionRead = 4,
    CallerModuleRead = 8, CallerProcessIdentity = 16, CallerThreadIdentity = 32
};
struct ApiCallerSnapshotV1 {
    std::uint32_t magic = kApiCallerMagic;
    std::uint16_t version = 1;
    std::uint8_t pointerBits = 64, phase = 1; // 1=原API调用前，包本身仍是返回阶段。
    std::uint32_t flags = 0, pid = 0, tid = 0;
    std::uint32_t slotReadException = 0, regionQueryError = 0, moduleQueryError = 0;
    std::uint64_t processCreation = 0, threadCreation = 0, captureStart = 0, captureEnd = 0;
    std::uint64_t returnAddress = 0, entrySp = 0, stackLimit = 0, stackBase = 0;
    std::uint64_t regionBase = 0, regionBytes = 0, allocationBase = 0;
    std::uint64_t moduleBase = 0, moduleBytes = 0;
    std::uint32_t memoryState = 0, memoryType = 0, protection = 0, boundsReadException = 0;
    std::uint32_t processIdentityError = 0, threadIdentityError = 0;
};
static_assert(sizeof(ApiCallerSnapshotV1) == 160);
static_assert(std::is_trivially_copyable_v<ApiCallerSnapshotV1>);
inline constexpr std::size_t kApiCallerSnapshotOffset =
    ks::winapi_monitor::kStackSnapshotStart * sizeof(wchar_t) - sizeof(ApiCallerSnapshotV1);
static_assert(kApiCallerSnapshotOffset == 136);

inline bool ApiCallerRange(std::uint64_t base, std::uint64_t bytes) noexcept
{
    return bytes && base <= (std::numeric_limits<std::uint64_t>::max)() - bytes;
}
inline bool ApiCallerContains(std::uint64_t base, std::uint64_t bytes, std::uint64_t address) noexcept
{
    return ApiCallerRange(base, bytes) && address >= base && address - base < bytes;
}

inline bool ValidApiCallerSnapshot(const ApiCallerSnapshotV1& s) noexcept
{
    constexpr auto all = CallerReturnRead | CallerBoundsRead | CallerRegionRead | CallerModuleRead |
        CallerProcessIdentity | CallerThreadIdentity;
    if (s.magic != kApiCallerMagic || s.version != 1 || s.pointerBits != 64 || s.phase != 1 ||
        (s.flags & ~all) || !s.pid || !s.tid || !s.entrySp || !s.captureStart || s.captureEnd < s.captureStart)
        return false;
    if (s.flags & CallerProcessIdentity) {
        if (!s.processCreation || s.processCreation > s.captureStart || s.processIdentityError) return false;
    } else if (s.processCreation || !s.processIdentityError) return false;
    if (s.flags & CallerThreadIdentity) {
        if (!s.threadCreation || s.threadCreation > s.captureStart || s.threadIdentityError ||
            (s.processCreation && s.threadCreation < s.processCreation)) return false;
    } else if (s.threadCreation || !s.threadIdentityError) return false;
    if (s.flags & CallerReturnRead) {
        if (s.slotReadException) return false; // 原槽中的零值同样保存，不伪造成功地址。
    } else if (s.returnAddress || !s.slotReadException) return false;
    if (s.flags & CallerBoundsRead) {
        if (s.boundsReadException) return false; // 原TIB也可能损坏；保其原值，由分析层将无效声明范围置Unknown。
    } else if (s.stackLimit || s.stackBase || !s.boundsReadException) return false;
    if (s.flags & CallerRegionRead) {
        if (!(s.flags & CallerReturnRead) || !s.returnAddress || s.regionQueryError ||
            !ApiCallerContains(s.regionBase, s.regionBytes, s.returnAddress) ||
            (s.memoryState != MEM_COMMIT && s.memoryState != MEM_RESERVE && s.memoryState != MEM_FREE) ||
            (s.memoryState == MEM_FREE ? s.memoryType || s.allocationBase || s.protection :
                !s.allocationBase || s.allocationBase > s.regionBase ||
                (s.memoryType != MEM_IMAGE && s.memoryType != MEM_MAPPED && s.memoryType != MEM_PRIVATE))) return false;
    } else if (s.regionBase || s.regionBytes || s.allocationBase || s.memoryState || s.memoryType || s.protection ||
        !s.regionQueryError) return false;
    if (s.flags & CallerModuleRead) {
        if (!(s.flags & CallerRegionRead) || s.memoryType != MEM_IMAGE || s.moduleQueryError) return false;
        // 两次查询不具原子性；真实不同base/范围仍保存，不能伪造一个Win32失败或当作版本连续。
    } else if (s.moduleBase || s.moduleBytes || !s.moduleQueryError) return false;
    return true;
}

// 只识别本批真实生产入口；尾记不得被复制到别的API后仍获得调用点语义。
inline bool ApiCallerPacketKind(const ks::winapi_monitor::ApiMonitorEventPacket& p) noexcept
{
    namespace m = ks::winapi_monitor;
    const auto equal = [](const auto& text, std::wstring_view expected) {
        const auto* end = std::find(std::begin(text), std::end(text), L'\0');
        if (end == std::end(text) || static_cast<std::size_t>(end - text) != expected.size()) return false;
        return std::equal(std::begin(text), end, expected.begin(), [](wchar_t a, wchar_t b) {
            return (a >= L'A' && a <= L'Z' ? a + L'a' - L'A' : a) == b;
        });
    };
    return p.size == sizeof(p) && p.version == m::kProtocolVersion && p.pid && p.tid && p.sessionIdentity &&
        p.eventKind == static_cast<std::uint32_t>(m::EventKind::ApiCall) &&
        p.category == static_cast<std::uint32_t>(m::EventCategory::Process) &&
        p.hookKind == static_cast<std::uint32_t>(m::HookKind::Strong) && p.snapshotIndex == m::kApiCallReturnValueMarker &&
        (p.resultKind == static_cast<std::uint32_t>(m::EventResultKind::StatusCode) ||
         p.resultKind == static_cast<std::uint32_t>(m::EventResultKind::StatusUnknown)) &&
        (equal(p.moduleName, L"kernelbase") || equal(p.moduleName, L"kernelbase.dll") ||
         equal(p.moduleName, L"kernel32") || equal(p.moduleName, L"kernel32.dll")) &&
        (equal(p.apiName, L"isdebuggerpresent") || equal(p.apiName, L"checkremotedebuggerpresent"));
}

// 缺省与坏声明分别返回Absent/Invalid；旧档随机文本及其它既有尾记不作为AACS1声明。
enum class ApiCallerSnapshotStatus { Absent, Valid, Invalid };
inline ApiCallerSnapshotStatus ReadApiCallerSnapshot(const ks::winapi_monitor::ApiMonitorEventPacket& p,
    ApiCallerSnapshotV1& out, std::uint64_t expectedCreation = 0) noexcept
{
    const auto* bytes = reinterpret_cast<const unsigned char*>(p.detailText);
    const auto chars = kApiCallerSnapshotOffset / sizeof(wchar_t);
    if (std::find(p.detailText, p.detailText + chars, L'\0') == p.detailText + chars)
        return ApiCallerSnapshotStatus::Absent;
    std::uint32_t magic = 0;
    std::memcpy(&magic, bytes + kApiCallerSnapshotOffset, sizeof(magic));
    if (magic != kApiCallerMagic) return ApiCallerSnapshotStatus::Absent;
    ApiCallerSnapshotV1 s;
    std::memcpy(&s, bytes + kApiCallerSnapshotOffset, sizeof(s));
    if (!ApiCallerPacketKind(p) || !ValidApiCallerSnapshot(s) || s.pid != p.pid || s.tid != p.tid ||
        s.captureEnd > p.timestamp100ns || (expectedCreation && (s.flags & CallerProcessIdentity) &&
            s.processCreation != expectedCreation))
        return ApiCallerSnapshotStatus::Invalid;
    out = s;
    return ApiCallerSnapshotStatus::Valid;
}

inline bool StoreApiCallerSnapshot(ks::winapi_monitor::ApiMonitorEventPacket& p,
    const ApiCallerSnapshotV1& s) noexcept
{
    if (!ApiCallerPacketKind(p) || !ValidApiCallerSnapshot(s) || s.pid != p.pid || s.tid != p.tid ||
        s.captureEnd > p.timestamp100ns) return false;
    auto* bytes = reinterpret_cast<unsigned char*>(p.detailText);
    const auto chars = kApiCallerSnapshotOffset / sizeof(wchar_t);
    if (std::find(p.detailText, p.detailText + chars, L'\0') == p.detailText + chars ||
        !std::all_of(bytes + kApiCallerSnapshotOffset, bytes + kApiCallerSnapshotOffset + sizeof(s),
            [](unsigned char value) { return value == 0; })) return false;
    std::memcpy(bytes + kApiCallerSnapshotOffset, &s, sizeof(s));
    return true;
}

} // namespace Ksword::Evidence
