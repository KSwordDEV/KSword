#include "BehaviorMemoryChain.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <numeric>
#include <tuple>
#include <utility>

// ============================================================
// BehaviorMemoryChain.cpp
// 作用：内存加载链分析的实现。按进程维护“区域”表，按时间顺序回放事件：
//       分配建立区域，修改保护更新区域状态并统计可执行切换，释放/取消映射让区域失效，
//       线程入口与上下文指令地址落在会话内分配或改为可执行的区域时记为执行。
// ============================================================

namespace Ksword::Evidence::MemoryChain
{
namespace
{
    // kPageSize：按 4 KiB 页对齐区域基址，VirtualProtect 传入的未对齐地址与分配基址对得上。
    constexpr std::uint64_t kPageSize = 0x1000;

    // kMaxEvidencePerFinding：单条结论最多保留的依据条数，防止反复切换时依据无限增长。
    constexpr std::size_t kMaxEvidencePerFinding = 256;

    // kCyclingTransitions：判定“反复切换”所需的可执行/不可执行切换次数（两个完整来回）。
    constexpr std::uint32_t kCyclingTransitions = 4;

    // kSleepContextRestores：睡眠混淆特征所需的最少上下文恢复次数。
    constexpr std::size_t kSleepContextRestores = 2;

    // AlignDown：地址向下对齐到页。
    std::uint64_t AlignDown(const std::uint64_t address) noexcept
    {
        return address & ~(kPageSize - 1);
    }

    // Region：一个进程内被跟踪的内存区域。
    struct Region
    {
        std::uint64_t base = 0;              // 页对齐基址。
        std::uint64_t bytes = 0;             // 长度，未知为 0（此时只按基址精确匹配）。
        bool protectionKnown = false;        // 当前保护是否已知。
        std::uint32_t protection = 0;        // 当前保护。
        bool everWritable = false;           // 会话内是否出现过可写状态。
        bool allocatedInSession = false;     // 会话内由本进程分配。
        bool mappedExecutable = false;       // 以可执行权限映射的节视图。
        bool becameExecutable = false;       // 会话内从不可执行改为可执行（W→X）。
        bool remote = false;                 // 依据里有跨进程操作。
        bool freed = false;                  // 已释放或取消映射，之后不再匹配。
        std::uint32_t transitions = 0;       // 可执行/不可执行切换次数。
        std::uint32_t writeThenExecuteCount = 0; // W→X 次数。
        bool rwxAllocation = false;          // 以可读写执行权限分配。
        std::vector<std::size_t> history;    // 作用于本区域的事件下标（分配、修改、映射）。
        std::vector<std::size_t> executions; // 落在本区域的线程入口或上下文恢复事件下标。
        std::vector<std::size_t> writeThenExecuteEvents; // 构成 W→X 的修改事件下标。
    };

    // ProcessKey：进程身份（PID + 创建时间）。
    using ProcessKey = std::pair<std::uint32_t, std::uint64_t>;

    // ProcessState：单个进程的区域表与上下文恢复记录。
    struct ProcessState
    {
        std::vector<Region> regions;            // 区域表（数量通常很小，线性查找即可）。
        std::vector<std::size_t> contextRestores; // 全部上下文恢复事件下标（不论地址）。
    };

    // Contains：区域是否包含 address。
    bool Contains(const Region& region, const std::uint64_t address) noexcept
    {
        if (region.freed)
        {
            return false;
        }
        if (region.bytes == 0)
        {
            return AlignDown(address) == region.base;
        }
        return address >= region.base && address - region.base < region.bytes;
    }

    // FindRegion：在进程区域表里找包含 address 的最近建立的区域；找不到返回 nullptr。
    Region* FindRegion(ProcessState& state, const std::uint64_t address) noexcept
    {
        for (auto it = state.regions.rbegin(); it != state.regions.rend(); ++it)
        {
            if (Contains(*it, address))
            {
                return &*it;
            }
        }
        return nullptr;
    }

    // RoundUpBytes：把长度向上取整到页（起点按页对齐后的实际跨度）。
    std::uint64_t PageSpan(const std::uint64_t base, const std::uint64_t bytes) noexcept
    {
        if (bytes == 0)
        {
            return 0;
        }
        const std::uint64_t alignedBase = AlignDown(base);           // 起点页。
        const std::uint64_t end = base + bytes;                      // 结束地址（不含）。
        const std::uint64_t alignedEnd = (end + kPageSize - 1) & ~(kPageSize - 1); // 结束页。
        return alignedEnd > alignedBase ? alignedEnd - alignedBase : 0;
    }

    // EnsureRegion：找到或新建覆盖 event.base 的区域；新建时用事件给出的范围。
    Region& EnsureRegion(ProcessState& state, const MemoryEvent& event)
    {
        if (Region* existing = FindRegion(state, event.base))
        {
            // 已知区域长度为 0 而本次给出长度时补上，后续按范围匹配。
            if (existing->bytes == 0 && event.bytesKnown && event.bytes != 0)
            {
                existing->bytes = PageSpan(event.base, event.bytes);
            }
            return *existing;
        }
        Region region; // 新区域。
        region.base = AlignDown(event.base);
        region.bytes = event.bytesKnown ? PageSpan(event.base, event.bytes) : 0;
        state.regions.push_back(std::move(region));
        return state.regions.back();
    }

    // AppendLimited：追加依据下标，超过上限后只保留最早的部分。
    void AppendLimited(std::vector<std::size_t>& target, const std::size_t index)
    {
        if (target.size() < kMaxEvidencePerFinding)
        {
            target.push_back(index);
        }
    }

    // FillTimes：按依据下标填写首末时间，并把依据按时间排序。
    void FillTimes(Finding& finding, std::span<const MemoryEvent> events)
    {
        std::sort(finding.evidence.begin(), finding.evidence.end());
        finding.evidence.erase(std::unique(finding.evidence.begin(), finding.evidence.end()), finding.evidence.end());
        std::stable_sort(finding.evidence.begin(), finding.evidence.end(), [&](const std::size_t left, const std::size_t right)
        {
            return std::tie(events[left].time, events[left].order) < std::tie(events[right].time, events[right].order);
        });
        if (finding.evidence.size() > kMaxEvidencePerFinding)
        {
            finding.evidence.resize(kMaxEvidencePerFinding);
        }
        if (!finding.evidence.empty())
        {
            finding.firstTime = events[finding.evidence.front()].time;
            finding.lastTime = events[finding.evidence.back()].time;
        }
    }

    // MakeFinding：按区域生成一条结论的公共部分。
    Finding MakeFinding(const FindingKind kind, const int severity, const ProcessKey& process, const Region& region)
    {
        Finding finding; // 新结论。
        finding.kind = kind;
        finding.severity = severity;
        finding.pid = process.first;
        finding.processCreation = process.second;
        finding.remoteTarget = region.remote;
        finding.regionBase = region.base;
        finding.regionBytes = region.bytes;
        return finding;
    }

    // ApplyEvent：把一条事件回放到所属进程的区域表。
    void ApplyEvent(ProcessState& state, const MemoryEvent& event, const std::size_t index)
    {
        switch (event.kind)
        {
        case MemoryEventKind::Allocate:
        {
            if (!event.succeeded || !event.baseKnown)
            {
                return;
            }
            Region& region = EnsureRegion(state, event); // 分配建立的区域。
            region.allocatedInSession = true;
            region.freed = false;
            region.remote = region.remote || event.remoteTarget;
            if (event.newProtectionKnown)
            {
                region.protectionKnown = true;
                region.protection = event.newProtection;
                region.everWritable = region.everWritable || IsWritableProtection(event.newProtection);
                if (IsWritableProtection(event.newProtection) && IsExecutableProtection(event.newProtection))
                {
                    region.rwxAllocation = true;
                }
            }
            region.history.push_back(index);
            return;
        }
        case MemoryEventKind::Protect:
        {
            if (!event.succeeded || !event.baseKnown || !event.newProtectionKnown)
            {
                return;
            }
            Region& region = EnsureRegion(state, event); // 被修改的区域。
            region.remote = region.remote || event.remoteTarget;
            // previous：修改前的保护。优先用调用返回的旧保护，其次用区域已知状态。
            bool previousKnown = false;          // 修改前状态是否已知。
            std::uint32_t previous = 0;          // 修改前保护。
            if (event.oldProtectionKnown)
            {
                previousKnown = true;
                previous = event.oldProtection;
            }
            else if (region.protectionKnown)
            {
                previousKnown = true;
                previous = region.protection;
            }
            const bool nowExecutable = IsExecutableProtection(event.newProtection); // 修改后可执行。
            if (previousKnown)
            {
                const bool wasExecutable = IsExecutableProtection(previous); // 修改前可执行。
                if (wasExecutable != nowExecutable)
                {
                    ++region.transitions;
                }
                // W→X：修改前不可执行，且修改前可写、或会话内写过、或是本会话分配的区域。
                if (nowExecutable && !wasExecutable &&
                    (IsWritableProtection(previous) || region.everWritable || region.allocatedInSession))
                {
                    region.becameExecutable = true;
                    ++region.writeThenExecuteCount;
                    AppendLimited(region.writeThenExecuteEvents, index);
                }
                region.everWritable = region.everWritable || IsWritableProtection(previous);
            }
            region.protectionKnown = true;
            region.protection = event.newProtection;
            region.everWritable = region.everWritable || IsWritableProtection(event.newProtection);
            AppendLimited(region.history, index);
            return;
        }
        case MemoryEventKind::Free:
        case MemoryEventKind::Unmap:
        {
            if (!event.succeeded || !event.baseKnown)
            {
                return;
            }
            if (Region* region = FindRegion(state, event.base))
            {
                region->freed = true;
            }
            return;
        }
        case MemoryEventKind::MapView:
        {
            if (!event.succeeded || !event.baseKnown || !event.newProtectionKnown ||
                !IsExecutableProtection(event.newProtection))
            {
                return;
            }
            Region& region = EnsureRegion(state, event); // 可执行视图。
            region.mappedExecutable = true;
            region.freed = false;
            region.remote = region.remote || event.remoteTarget;
            region.protectionKnown = true;
            region.protection = event.newProtection;
            region.history.push_back(index);
            return;
        }
        case MemoryEventKind::ThreadStart:
        case MemoryEventKind::ContextRestore:
        {
            if (event.kind == MemoryEventKind::ContextRestore)
            {
                state.contextRestores.push_back(index);
            }
            if (!event.baseKnown)
            {
                return;
            }
            Region* region = FindRegion(state, event.base); // 目标地址所在区域。
            if (region != nullptr &&
                (region->allocatedInSession || region->becameExecutable || region->mappedExecutable))
            {
                region->remote = region->remote || event.remoteTarget;
                AppendLimited(region->executions, index);
            }
            return;
        }
        }
    }

    // CollectFindings：回放结束后把区域状态整理成结论。
    void CollectFindings(const ProcessKey& process, const ProcessState& state,
        std::span<const MemoryEvent> events, std::vector<Finding>& findings)
    {
        // cyclingRegions：本进程里反复切换的区域，用来判断睡眠混淆。
        std::vector<const Region*> cyclingRegions;
        for (const Region& region : state.regions)
        {
            if (region.transitions >= kCyclingTransitions)
            {
                cyclingRegions.push_back(&region);
            }
        }
        const bool sleepPattern = !cyclingRegions.empty() && state.contextRestores.size() >= kSleepContextRestores; // 睡眠混淆特征。

        for (const Region& region : state.regions)
        {
            const bool cycling = region.transitions >= kCyclingTransitions; // 本区域反复切换。

            // 申请可读写执行内存：跨进程为高危，自身为可疑。
            if (region.rwxAllocation)
            {
                Finding finding = MakeFinding(FindingKind::RwxAllocation, region.remote ? 3 : 2, process, region);
                for (const std::size_t index : region.history)
                {
                    if (events[index].kind == MemoryEventKind::Allocate)
                    {
                        AppendLimited(finding.evidence, index);
                    }
                }
                finding.count = static_cast<std::uint32_t>(finding.evidence.size());
                FillTimes(finding, events);
                findings.push_back(std::move(finding));
            }

            // 可写改为可执行：反复切换的区域由“反复切换/睡眠混淆”一条说明，不重复列出。
            if (region.writeThenExecuteCount > 0 && !cycling)
            {
                Finding finding = MakeFinding(FindingKind::WriteThenExecute, 3, process, region);
                for (const std::size_t index : region.history)
                {
                    if (events[index].kind == MemoryEventKind::Allocate)
                    {
                        AppendLimited(finding.evidence, index);
                    }
                }
                for (const std::size_t index : region.writeThenExecuteEvents)
                {
                    AppendLimited(finding.evidence, index);
                }
                finding.count = region.writeThenExecuteCount;
                FillTimes(finding, events);
                findings.push_back(std::move(finding));
            }

            // 在新可执行区域上执行：只有映射视图依据时为可疑，其余为高危。
            if (!region.executions.empty())
            {
                const bool strong = region.allocatedInSession || region.becameExecutable; // 会话内分配或改为可执行。
                Finding finding = MakeFinding(FindingKind::ExecuteInLoadedRegion, strong ? 3 : 2, process, region);
                finding.targetAddress = events[region.executions.front()].base;
                for (const std::size_t index : region.history)
                {
                    AppendLimited(finding.evidence, index);
                }
                for (const std::size_t index : region.executions)
                {
                    AppendLimited(finding.evidence, index);
                }
                finding.count = static_cast<std::uint32_t>(region.executions.size());
                FillTimes(finding, events);
                findings.push_back(std::move(finding));
            }

            // 反复切换：同时有多次上下文恢复时并入睡眠混淆一条，这里只报单独切换的情况。
            if (cycling && !sleepPattern)
            {
                Finding finding = MakeFinding(FindingKind::ProtectionCycling, 2, process, region);
                for (const std::size_t index : region.history)
                {
                    AppendLimited(finding.evidence, index);
                }
                finding.count = region.transitions / 2;
                FillTimes(finding, events);
                findings.push_back(std::move(finding));
            }

            // 可执行视图：单独出现只作提示；落到执行时由上面的执行结论说明。
            if (region.mappedExecutable && region.executions.empty() && !region.allocatedInSession)
            {
                Finding finding = MakeFinding(FindingKind::ExecutableMapView, 1, process, region);
                for (const std::size_t index : region.history)
                {
                    if (events[index].kind == MemoryEventKind::MapView)
                    {
                        AppendLimited(finding.evidence, index);
                    }
                }
                finding.count = static_cast<std::uint32_t>(finding.evidence.size());
                FillTimes(finding, events);
                findings.push_back(std::move(finding));
            }
        }

        // 睡眠混淆：反复切换保护的区域 + 多次恢复线程上下文，合成一条高危结论。
        if (sleepPattern)
        {
            const Region& first = *cyclingRegions.front(); // 代表区域（最早建立的反复切换区域）。
            Finding finding = MakeFinding(FindingKind::SleepObfuscation, 3, process, first);
            std::uint32_t cycles = 0; // 全部反复切换区域的来回次数。
            for (const Region* region : cyclingRegions)
            {
                cycles += region->transitions / 2;
                finding.remoteTarget = finding.remoteTarget || region->remote;
                for (const std::size_t index : region->history)
                {
                    AppendLimited(finding.evidence, index);
                }
            }
            for (const std::size_t index : state.contextRestores)
            {
                AppendLimited(finding.evidence, index);
            }
            finding.count = cycles;
            FillTimes(finding, events);
            findings.push_back(std::move(finding));
        }
    }
}

AnalysisResult Analyze(std::span<const MemoryEvent> events)
{
    AnalysisResult result; // 返回值。
    result.eventInChain.assign(events.size(), false);
    if (events.empty())
    {
        return result;
    }

    // ordered：按时间、顺序号排序的事件下标，回放必须按发生顺序进行。
    std::vector<std::size_t> ordered(events.size());
    std::iota(ordered.begin(), ordered.end(), std::size_t{0});
    std::stable_sort(ordered.begin(), ordered.end(), [&](const std::size_t left, const std::size_t right)
    {
        return std::tie(events[left].time, events[left].order) < std::tie(events[right].time, events[right].order);
    });

    // processes：按进程身份分开的区域表；std::map 让输出顺序稳定。
    std::map<ProcessKey, ProcessState> processes;
    for (const std::size_t index : ordered)
    {
        const MemoryEvent& event = events[index]; // 当前事件。
        ApplyEvent(processes[{event.pid, event.processCreation}], event, index);
    }
    for (const auto& [process, state] : processes)
    {
        CollectFindings(process, state, events, result.findings);
    }

    // 排序：严重程度降序，其次首次时间升序，再按进程与区域稳定排序。
    std::stable_sort(result.findings.begin(), result.findings.end(), [](const Finding& left, const Finding& right)
    {
        if (left.severity != right.severity)
        {
            return left.severity > right.severity;
        }
        return std::tie(left.firstTime, left.pid, left.regionBase) < std::tie(right.firstTime, right.pid, right.regionBase);
    });
    for (const Finding& finding : result.findings)
    {
        for (const std::size_t index : finding.evidence)
        {
            result.eventInChain[index] = true;
        }
    }
    return result;
}

bool IsExecutableProtection(const std::uint32_t protection) noexcept
{
    // 低 8 位是基本保护；0x10/0x20/0x40/0x80 四种允许执行。
    return (protection & 0xF0u) != 0;
}

bool IsWritableProtection(const std::uint32_t protection) noexcept
{
    // 0x04 读写、0x08 写时复制、0x40 读写执行、0x80 执行写时复制。
    return (protection & (0x04u | 0x08u | 0x40u | 0x80u)) != 0;
}

std::string ProtectionShortName(const std::uint32_t protection)
{
    // base：去掉修饰位后的基本保护；modifiers：GUARD/NOCACHE/WRITECOMBINE 后缀。
    const std::uint32_t base = protection & 0xFFu;
    std::string name;
    switch (base)
    {
    case 0x01: name = "NA"; break;
    case 0x02: name = "R"; break;
    case 0x04: name = "RW"; break;
    case 0x08: name = "WC"; break;
    case 0x10: name = "X"; break;
    case 0x20: name = "RX"; break;
    case 0x40: name = "RWX"; break;
    case 0x80: name = "XWC"; break;
    default:
    {
        char buffer[16] = {}; // 未知组合按十六进制显示。
        std::snprintf(buffer, sizeof(buffer), "0x%X", protection);
        return buffer;
    }
    }
    if ((protection & 0x100u) != 0)
    {
        name += "+G";
    }
    if ((protection & 0x200u) != 0)
    {
        name += "+NC";
    }
    if ((protection & 0x400u) != 0)
    {
        name += "+WCB";
    }
    return name;
}

std::string_view FindingKindKey(const FindingKind kind) noexcept
{
    switch (kind)
    {
    case FindingKind::RwxAllocation: return "rwx-allocation";
    case FindingKind::WriteThenExecute: return "write-then-execute";
    case FindingKind::ExecuteInLoadedRegion: return "execute-in-loaded-region";
    case FindingKind::ProtectionCycling: return "protection-cycling";
    case FindingKind::SleepObfuscation: return "sleep-obfuscation";
    case FindingKind::ExecutableMapView: return "executable-map-view";
    }
    return "unknown";
}

std::string_view FindingAttackTechnique(const FindingKind kind) noexcept
{
    switch (kind)
    {
    case FindingKind::RwxAllocation: return "T1055";
    case FindingKind::WriteThenExecute: return "T1620";
    case FindingKind::ExecuteInLoadedRegion: return "T1620";
    case FindingKind::ProtectionCycling: return "T1027";
    case FindingKind::SleepObfuscation: return "T1497.003";
    case FindingKind::ExecutableMapView: return "T1055";
    }
    return {};
}
}
