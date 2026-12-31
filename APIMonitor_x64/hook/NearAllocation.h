#pragma once
#include <Windows.h>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include "../core/MonitorDiagnostics.h"

namespace apimon::detail {
using StopCheck = bool(*)();

// Walk VAD regions, not every 64KiB address inside an occupied region. Query
// and Allocate are parameters so boundary/race behavior is tested without hooks.
template<class Query, class Allocate>
unsigned char* FindNearFreeRegion(std::uintptr_t target, std::uintptr_t minimum,
    std::uintptr_t maximum, std::uintptr_t granularity, Query query, Allocate allocate, StopCheck stop) {
    constexpr std::uintptr_t radius = 0x7fff0000;
    constexpr std::uintptr_t page = 4096;
    // granularity必须是系统使用的二次幂；先核对再对齐，避免零值或无效掩码。
    if (!granularity || (granularity & (granularity - 1)) ||
        maximum < page || minimum > maximum - page) return nullptr;
    const auto center = target & ~(granularity - 1);
    const auto lower = center > radius ? (std::max)(minimum, center - radius) : minimum;
    const auto upper = (std::min)(maximum - page, center > UINTPTR_MAX - radius ? UINTPTR_MAX : center + radius);
    if (lower > upper || lower > UINTPTR_MAX - (granularity - 1)) return nullptr;
    const auto nextUp = center > UINTPTR_MAX - granularity ? UINTPTR_MAX : center + granularity;
    std::uintptr_t up = (std::max)(nextUp, (lower + granularity - 1) & ~(granularity - 1));
    std::uintptr_t down = (std::min)(center >= granularity ? center - granularity : 0, upper & ~(granularity - 1));
    bool upValid = up > center && up <= upper && up <= maximum - page;
    bool downValid = down >= lower && down < center;
    while (upValid || downValid) {
        if (stop && stop()) return nullptr;
        const bool forward = upValid && (!downValid || up - center <= center - down);
        auto& cursor = forward ? up : down;
        MEMORY_BASIC_INFORMATION region{};
        if (!query(reinterpret_cast<void*>(cursor), &region)) {
            if (forward) upValid = false; else downValid = false;
            continue;
        }
        if (region.State == MEM_FREE) {
            // 查询可能跨过取消时刻；执行实际分配前再次观察，避免取消后取得新页责任。
            if (stop && stop()) return nullptr;
            if (auto* result = allocate(reinterpret_cast<void*>(cursor))) return result;
            // A concurrent reservation can invalidate this one candidate. Keep
            // searching the remaining free interval rather than skipping it.
            if (forward) {
                if (cursor > upper - (std::min)(upper, granularity)) upValid = false;
                else cursor += granularity;
            } else {
                if (cursor < granularity || cursor - granularity < lower) downValid = false;
                else cursor -= granularity;
            }
        } else if (forward) {
            const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            if (!region.RegionSize || base > maximum || region.RegionSize > maximum - base) { upValid = false; continue; }
            const auto end = base + region.RegionSize;
            if (end > maximum - (granularity - 1)) { upValid = false; continue; }
            const auto next = (end + granularity - 1) & ~(granularity - 1);
            if (next <= cursor) { upValid = false; continue; }
            cursor = next;
        } else {
            const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
            if (base < granularity) { downValid = false; continue; }
            const auto next = (base - 1) & ~(granularity - 1);
            if (next >= cursor) { downValid = false; continue; }
            cursor = next;
        }
        upValid = upValid && up >= lower && up <= upper && up <= maximum - page;
        downValid = downValid && down >= lower && down <= upper && down <= maximum - page;
    }
    return nullptr;
}

// Bounds describe complete allocations, not merely an address near the entry.
// Relocated RIP operands can narrow this interval to one side of the entry.
inline unsigned char* AllocateNearAddress(const void* address, StopCheck stop,
    std::uintptr_t lowest = 0, std::uintptr_t highest = UINTPTR_MAX) {
    if (stop && stop()) return nullptr;
    SYSTEM_INFO info{}; ::GetSystemInfo(&info);
    const auto target = reinterpret_cast<std::uintptr_t>(address);
    const auto systemMinimum = reinterpret_cast<std::uintptr_t>(info.lpMinimumApplicationAddress);
    const auto systemMaximum = reinterpret_cast<std::uintptr_t>(info.lpMaximumApplicationAddress);
    const auto minimum = (std::max)(systemMinimum, lowest);
    const auto maximum = (std::min)(systemMaximum, highest);
    if (target < systemMinimum || target > systemMaximum || maximum < 4096 || minimum > maximum - 4096) return nullptr;
    const auto granularity = static_cast<std::uintptr_t>(info.dwAllocationGranularity);
    if (!granularity || (granularity & (granularity - 1))) return nullptr;
    // walker保留完整页边界；系统分配器因64KiB结束对齐遗漏的尾部也从这里搜索。
    const auto walk = [&](std::uintptr_t start) {
        return FindNearFreeRegion(target, start, maximum, granularity,
            [](const void* location, MEMORY_BASIC_INFORMATION* region) {
                APIMON_DIAG_ADD(NearQueries, 1);
                return ::VirtualQuery(location, region, sizeof(*region)) != 0;
            },
            [](void* location) {
                return static_cast<unsigned char*>(::VirtualAlloc(location, 4096,
                    MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
            }, stop);
    };
    using Allocate2 = PVOID(WINAPI*)(HANDLE,PVOID,SIZE_T,ULONG,ULONG,MEM_EXTENDED_PARAMETER*,ULONG);
    static const Allocate2 systemAllocate = [] {
        const auto module = ::GetModuleHandleW(L"KernelBase.dll");
        const auto symbol = module ? ::GetProcAddress(module,"VirtualAlloc2") : nullptr;
        Allocate2 function = nullptr;
        static_assert(sizeof(function) == sizeof(symbol));
        std::memcpy(&function,&symbol,sizeof(function)); return function;
    }();
    if (systemAllocate) {
        constexpr std::uintptr_t radius = 0x7fff0000;
        const auto center = target & ~(granularity - 1);
        MEM_ADDRESS_REQUIREMENTS requirements{};
        const auto lower = center > radius ? (std::max)(minimum,center-radius) : minimum;
        if (lower > UINTPTR_MAX - (granularity - 1)) return nullptr;
        const auto alignedLower = (lower + granularity - 1) & ~(granularity - 1);
        requirements.LowestStartingAddress = reinterpret_cast<void*>(alignedLower);
        // HighestEndingAddress is inclusive and must be one LESS than an
        // allocation-granularity boundary. An aligned upper bound is rejected
        // with ERROR_INVALID_PARAMETER on Win10, silently forcing the walker.
        const auto upper = (std::min)(maximum, center > UINTPTR_MAX-radius ? UINTPTR_MAX : center+radius);
        const auto alignedUpper = upper & ~(granularity-1);
        // VirtualAlloc2的结束地址还需按64KiB对齐；舍入后不足一页时由精确walker接手。
        // 不直接判耗尽，否则最后一个满足disp32的可用页可能被舍掉。
        if (alignedUpper <= alignedLower) return walk(minimum);
        requirements.HighestEndingAddress = reinterpret_cast<void*>(alignedUpper-1);
        requirements.Alignment = granularity;
        MEM_EXTENDED_PARAMETER parameter{};parameter.Type=MemExtendedParameterAddressRequirements;parameter.Pointer=&requirements;
        // 系统信息和符号解析也可能跨过取消时刻，不能只依赖函数入口的检查。
        if (stop && stop()) return nullptr;
        if (auto* memory=systemAllocate(nullptr,nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE,&parameter,1))
            return static_cast<unsigned char*>(memory);
        const auto error=::GetLastError();
        // 普通耗尽只补搜系统结束对齐裁掉的尾页，不重复扫描系统已经搜索的区间。
        // 不支持接口时才回退完整walker；取消仍在每次查询前检查。
        if (error!=ERROR_INVALID_PARAMETER && error!=ERROR_NOT_SUPPORTED && error!=ERROR_CALL_NOT_IMPLEMENTED) {
            return upper - alignedUpper >= 4096 ? walk((std::max)(minimum, alignedUpper)) : nullptr;
        }
    }
    return walk(minimum);
}
}
