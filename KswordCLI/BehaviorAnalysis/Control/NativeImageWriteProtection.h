#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace ks::cli::behavior_analysis::control {

// 纯保护值规则：不查询工作集、不推断物理共享、写者、字节变化或执行。
// 输入必须是完整保护值；GUARD/缓存/CFG等修饰位不在此处被掩掉。
[[nodiscard]] bool NativeImageWriteReadonlyProtection(DWORD protection, DWORD& readonlyProtection) noexcept;
// A write watch may additionally remove X while qualifying observed changed code.
[[nodiscard]] bool NativeImageWriteArmedProtection(DWORD original, DWORD armed) noexcept;
[[nodiscard]] bool NativeImageExecutionNxProtection(DWORD memoryType, DWORD protection, DWORD& nxProtection) noexcept;
[[nodiscard]] bool NativeImageProtectionAllowsWrite(DWORD protection) noexcept;
[[nodiscard]] bool NativeImageCopyProtectionTransition(DWORD before, DWORD after) noexcept;

// 仅用于同一已核验MEM_IMAGE页，本端VirtualProtectEx成功且previous精确相等后的立即回读。
// 请求与回读分别保存；匹配不表示系统确已复制，也不把恢复请求改成READWRITE。
[[nodiscard]] bool NativeImageProtectionRequestMatches(DWORD requested, DWORD observed) noexcept;

struct NativeImageWriteProtectionChange {
    bool attempted = false; // 原Change调用已开始；前置核验失败时不表示调用过VirtualProtectEx。
    DWORD requested = 0;
    DWORD expectedBefore = 0; // 原owner在本次Change前保存的保护账。
    std::optional<DWORD> observedBefore; // 同一次Change中实际核验原页后的回读。
    bool nativeAttempted = false;
    bool nativeSucceeded = false;
    std::optional<DWORD> returnedPrevious; // 只有原生Set成功才有有效输出。
    std::optional<DWORD> observedAfter;
    DWORD nativeError = ERROR_SUCCESS;
    DWORD queryError = ERROR_SUCCESS;
    DWORD error = ERROR_SUCCESS; // 本次Change最终返回值；重试/Close不能抹掉首次失败。
    bool verified = false; // 该次请求已核实；不等于写指令完成或字节改变。
};

struct NativeImageWriteProtectionPage {
    std::uint64_t address = 0; // 页起点，仍绑定原目标/原owner，不是新的准入范围。
    std::uint64_t allocationBase = 0;
    std::uint64_t mappingGeneration = 0; // 0保持未知，不用事件序号补造系统映射代次。
    DWORD memoryType = 0; // 原查询的MEM_IMAGE，COW后仍精确核验该类型。
    DWORD allocationProtection = 0;
    DWORD originalProtection = 0; // 首次冻结的恢复请求，永不因WC->RW改写。
    DWORD armedProtection = 0;
    NativeImageWriteProtectionChange open;
    NativeImageWriteProtectionChange rearm;
};

// 与原NativeImageWriteObservation.sequence一对一，供原owner复制进同一写前/写后停点。
// 两页来自现有单目标最大64字节指令的几何跨度，不是采集数量门槛。
// 没有Shared/PFN/复制已发生/踩踏/传播结论；before/after和completed仍只由原写观察负责。
struct NativeImageWriteProtectionObservation {
    std::uint64_t sequence = 0;
    std::uint64_t writeEventSerial = 0;
    DWORD pid = 0;
    DWORD tid = 0;
    std::uint64_t threadCreation = 0;
    std::uint64_t writeAddress = 0;
    std::uint32_t writeBytes = 0;
    std::array<NativeImageWriteProtectionPage, 2> pages{};
    std::size_t pageCount = 0;
    bool invalidated = false; // 不完整窗口已失效；不能由后续无关事件补写完成事实。
};

struct NativeImageWriteUnresolvedProtectionCall {
    std::uint64_t base = 0, bytes = 0, operationId = 0;
    DWORD protection = 0, sourcePid = 0, sourceTid = 0;
    std::uint64_t sourceCreation = 0, sourceThreadCreation = 0, imageLoadSerial = 0;
    bool mappingRevoked = false;
};

// Validate original per-page open/rearm receipts, independent of a later execution claim.
[[nodiscard]] bool NativeImageWriteProtectionSpanMatches(
    const NativeImageWriteProtectionObservation& protection, bool completed) noexcept;

// 最终Restore与写指令open/rearm分开；每次原恢复尝试追加，首错及冻结值永不覆盖。
struct NativeImageWriteRestoreAttempt {
    NativeImageWriteProtectionChange change;
    DWORD beforeQueryError = ERROR_SUCCESS;
    DWORD mappingQueryError = ERROR_SUCCESS;
    std::optional<DWORD> memoryState; // 只在原柄查询完整区域时保存，不从error推断MEM_FREE。
    bool wholePageFree = false;
    bool conflict = false;
    bool responsibilityOutstanding = true;
    std::optional<NativeImageWriteUnresolvedProtectionCall> blockedByProtectionCall; // Frozen at this attempt, retained after return.
};

// Successful application protection verified in the original native stop.
// Baseline replacement is distinct from a product restoration attempt.
struct NativeImageWriteApplicationProtection {
    std::uint64_t operationId = 0, eventSerial = 0;
    DWORD requested = 0, observed = 0;
    bool operator==(const NativeImageWriteApplicationProtection&) const = default;
};

struct NativeImageWriteRestorePage {
    std::uint64_t address = 0, allocationBase = 0, mappingGeneration = 0;
    DWORD memoryType = 0, allocationProtection = 0, originalProtection = 0, armedProtection = 0;
    std::vector<NativeImageWriteRestoreAttempt> attempts;
    bool responsibilityOutstanding = false;
    bool processExited = false; // 真实EXIT_PROCESS只结资源债，不是活体恢复证明。
    std::uint64_t pageRecord = 0, baselineRevision = 0; // Receipt order, not a mapping generation.
    bool retired = false;
    std::optional<NativeImageWriteApplicationProtection> applicationProtection;
    std::optional<NativeImageWriteApplicationProtection> supersededBy;
};

struct NativeImageWriteRestoration {
    std::vector<NativeImageWriteRestorePage> pages;
    DWORD receiptError = ERROR_SUCCESS; // 回执分配失败不能伪装成完整/成功恢复。
    std::vector<NativeImageWriteUnresolvedProtectionCall> unresolvedProtectionCalls;
};

// 只对最后一次实际回执求值；不会因资源清退/已退出而补造恢复。
[[nodiscard]] bool NativeImageWriteRestoreExact(const NativeImageWriteRestorePage& page) noexcept;
[[nodiscard]] bool NativeImageWriteRestoreRequestMatched(const NativeImageWriteRestorePage& page) noexcept;

} // namespace ks::cli::behavior_analysis::control
