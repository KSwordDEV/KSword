// 内存加载链分析（shared/evidence/BehaviorMemoryChain.h）的离线测试。
//
// 这组规则决定报告里“进程对自身的内存操作”是折叠成常见活动，还是升级为加载链：
//   * 分配 RW → 写入 → 改 RX → 在该区域建线程：经典 shellcode 加载，必须报高危；
//   * 同一区域反复 RX↔RW 并多次 NtContinue：睡眠混淆特征，必须报出来，不能被当成普通改保护；
//   * 只改一次自身映像保护、线程入口落在系统模块里：不是加载链，必须保持沉默。
// 断言原则：期望值写死，不从被测函数反算；正反用例成对出现。

#include "TestSupport.h"

#include "../shared/evidence/BehaviorMemoryChain.h"

#include <string>
#include <vector>

namespace
{
using namespace Ksword::Evidence::MemoryChain;

// 保护属性常量（与 Windows PAGE_* 数值一致，测试里独立写死）。
constexpr std::uint32_t kRW = 0x04;
constexpr std::uint32_t kRX = 0x20;
constexpr std::uint32_t kRWX = 0x40;
constexpr std::uint32_t kR = 0x02;

// Builder：按时间递增追加事件，省去每条都写 time/order/pid。
struct Builder
{
    std::vector<MemoryEvent> events; // 构造出的事件序列。
    std::uint64_t clock = 100;       // 下一条事件的时间。
    std::uint32_t pid = 4242;        // 默认进程。

    // allocate：成功分配 base/bytes，初始保护 protection。
    Builder& allocate(std::uint64_t base, std::uint64_t bytes, std::uint32_t protection, bool remote = false)
    {
        MemoryEvent event = next(MemoryEventKind::Allocate, "NtAllocateVirtualMemory");
        event.baseKnown = true;
        event.base = base;
        event.bytesKnown = true;
        event.bytes = bytes;
        event.newProtectionKnown = true;
        event.newProtection = protection;
        event.remoteTarget = remote;
        events.push_back(event);
        return *this;
    }

    // protect：修改 base 处保护；oldKnown 为 false 时不给旧保护。
    Builder& protect(std::uint64_t base, std::uint32_t newProtection, bool oldKnown, std::uint32_t oldProtection,
        bool succeeded = true, const char* api = "VirtualProtect")
    {
        MemoryEvent event = next(MemoryEventKind::Protect, api);
        event.baseKnown = true;
        event.base = base;
        event.bytesKnown = true;
        event.bytes = 0x1000;
        event.newProtectionKnown = true;
        event.newProtection = newProtection;
        event.oldProtectionKnown = oldKnown;
        event.oldProtection = oldProtection;
        event.succeeded = succeeded;
        events.push_back(event);
        return *this;
    }

    // thread：请求在 address 创建线程。
    Builder& thread(std::uint64_t address)
    {
        MemoryEvent event = next(MemoryEventKind::ThreadStart, "CreateRemoteThreadEx");
        event.baseKnown = true;
        event.base = address;
        events.push_back(event);
        return *this;
    }

    // context：NtContinue，请求指令地址 address（addressKnown=false 时地址未采）。
    Builder& context(std::uint64_t address, bool addressKnown = true)
    {
        MemoryEvent event = next(MemoryEventKind::ContextRestore, "NtContinue");
        event.baseKnown = addressKnown;
        event.base = address;
        events.push_back(event);
        return *this;
    }

    // free：释放 base 处区域。
    Builder& free(std::uint64_t base)
    {
        MemoryEvent event = next(MemoryEventKind::Free, "NtFreeVirtualMemory");
        event.baseKnown = true;
        event.base = base;
        events.push_back(event);
        return *this;
    }

    // map：以 protection 映射节视图。
    Builder& map(std::uint64_t base, std::uint32_t protection)
    {
        MemoryEvent event = next(MemoryEventKind::MapView, "NtMapViewOfSection");
        event.baseKnown = true;
        event.base = base;
        event.bytesKnown = true;
        event.bytes = 0x2000;
        event.newProtectionKnown = true;
        event.newProtection = protection;
        events.push_back(event);
        return *this;
    }

private:
    // next：生成带递增时间与顺序号的空事件。
    MemoryEvent next(MemoryEventKind kind, const char* api)
    {
        MemoryEvent event;
        event.kind = kind;
        event.time = clock;
        event.order = clock;
        clock += 10;
        event.pid = pid;
        event.processCreation = 7;
        event.api = api;
        return event;
    }
};

// CountKind：结论里某种模式的条数。
int CountKind(const AnalysisResult& result, FindingKind kind)
{
    int count = 0;
    for (const auto& finding : result.findings)
    {
        count += finding.kind == kind ? 1 : 0;
    }
    return count;
}

// FindKind：第一条某种模式的结论；没有时返回 nullptr。
const Finding* FindKind(const AnalysisResult& result, FindingKind kind)
{
    for (const auto& finding : result.findings)
    {
        if (finding.kind == kind)
        {
            return &finding;
        }
    }
    return nullptr;
}

// ------------------------------------------------------------
// 一、经典加载：分配 RW → 改 RX → 在区域内建线程。
// ------------------------------------------------------------
void TestClassicLoad(KswordTests::Suite& suite)
{
    Builder b;
    b.allocate(0x20000000, 0x3000, kRW).protect(0x20000000, kRX, true, kRW).thread(0x20000120);
    const auto result = Analyze(b.events);
    suite.expect(CountKind(result, FindingKind::WriteThenExecute) == 1, L"memory chain: RW->RX on a fresh allocation is write-then-execute");
    const Finding* exec = FindKind(result, FindingKind::ExecuteInLoadedRegion);
    suite.expect(exec != nullptr, L"memory chain: thread start inside the flipped region is execution");
    suite.expect(exec != nullptr && exec->severity == 3, L"memory chain: execution in a fresh flipped region is high severity");
    suite.expect(exec != nullptr && exec->targetAddress == 0x20000120, L"memory chain: finding keeps the thread entry address");
    suite.expect(exec != nullptr && exec->regionBase == 0x20000000 && exec->regionBytes == 0x3000,
        L"memory chain: finding keeps the allocated region range");
    suite.expect(exec != nullptr && exec->evidence.size() == 3, L"memory chain: execution evidence has allocate, protect and thread");
    suite.expect(result.eventInChain.size() == 3 && result.eventInChain[0] && result.eventInChain[1] && result.eventInChain[2],
        L"memory chain: all three events are marked as part of the chain");
    suite.expect(!result.findings.empty() && result.findings.front().severity == 3, L"memory chain: findings are sorted by severity");
}

// ------------------------------------------------------------
// 二、RWX 分配：自身为可疑，跨进程为高危；只读分配不报。
// ------------------------------------------------------------
void TestRwxAllocation(KswordTests::Suite& suite)
{
    Builder self;
    self.allocate(0x30000000, 0x1000, kRWX);
    const auto selfResult = Analyze(self.events);
    const Finding* selfRwx = FindKind(selfResult, FindingKind::RwxAllocation);
    suite.expect(selfRwx != nullptr && selfRwx->severity == 2, L"memory chain: self RWX allocation is suspicious");
    suite.expect(selfRwx != nullptr && !selfRwx->remoteTarget, L"memory chain: self RWX allocation is not remote");

    Builder remote;
    remote.allocate(0x30000000, 0x1000, kRWX, true);
    const auto remoteResult = Analyze(remote.events);
    const Finding* remoteRwx = FindKind(remoteResult, FindingKind::RwxAllocation);
    suite.expect(remoteRwx != nullptr && remoteRwx->severity == 3, L"memory chain: remote RWX allocation is high severity");
    suite.expect(remoteRwx != nullptr && remoteRwx->remoteTarget, L"memory chain: remote RWX allocation keeps the remote flag");

    Builder readOnly;
    readOnly.allocate(0x30000000, 0x1000, kR).allocate(0x31000000, 0x1000, kRW);
    suite.expect(Analyze(readOnly.events).findings.empty(), L"memory chain: R and RW allocations alone produce nothing");
}

// ------------------------------------------------------------
// 三、睡眠混淆：同一区域反复 RX↔RW，并多次 NtContinue。
// ------------------------------------------------------------
void TestSleepObfuscation(KswordTests::Suite& suite)
{
    Builder b;
    // 自身映像 .text：RX→RW→RX 三个来回，每次之间一次 NtContinue（地址未采）。
    for (int cycle = 0; cycle < 3; ++cycle)
    {
        b.protect(0x7FF600001000, kRW, true, kRX, true, "NtProtectVirtualMemory");
        b.context(0, false);
        b.protect(0x7FF600001000, kRX, true, kRW, true, "NtProtectVirtualMemory");
    }
    const auto result = Analyze(b.events);
    const Finding* sleep = FindKind(result, FindingKind::SleepObfuscation);
    suite.expect(sleep != nullptr, L"memory chain: RX<->RW cycling plus NtContinue is sleep obfuscation");
    suite.expect(sleep != nullptr && sleep->severity == 3, L"memory chain: sleep obfuscation is high severity");
    suite.expect(sleep != nullptr && sleep->count == 3, L"memory chain: sleep obfuscation counts three full cycles");
    suite.expect(sleep != nullptr && sleep->evidence.size() == 9, L"memory chain: evidence keeps six protects and three contexts");
    suite.expect(CountKind(result, FindingKind::WriteThenExecute) == 0,
        L"memory chain: a cycling region is not listed again as write-then-execute");
    suite.expect(CountKind(result, FindingKind::ProtectionCycling) == 0,
        L"memory chain: cycling merged into sleep obfuscation is not listed twice");

    // 同样的反复切换，但没有上下文恢复：只报反复切换（可疑）。
    Builder noContext;
    for (int cycle = 0; cycle < 3; ++cycle)
    {
        noContext.protect(0x7FF600001000, kRW, true, kRX);
        noContext.protect(0x7FF600001000, kRX, true, kRW);
    }
    const auto cyclingOnly = Analyze(noContext.events);
    const Finding* cycling = FindKind(cyclingOnly, FindingKind::ProtectionCycling);
    suite.expect(cycling != nullptr && cycling->severity == 2, L"memory chain: cycling without NtContinue is suspicious cycling");
    suite.expect(CountKind(cyclingOnly, FindingKind::SleepObfuscation) == 0,
        L"memory chain: no sleep obfuscation without context restores");
}

// ------------------------------------------------------------
// 四、不该报的情况：单次改保护、系统地址上的线程、失败调用、释放后的地址。
// ------------------------------------------------------------
void TestQuietCases(KswordTests::Suite& suite)
{
    // 自身映像 RX→RW 一次（例如重定位），没有回到可执行：不是加载链。
    Builder once;
    once.protect(0x7FF600001000, kRW, true, kRX);
    suite.expect(Analyze(once.events).findings.empty(), L"memory chain: one RX->RW change alone produces nothing");

    // 线程入口在未被跟踪的地址（系统模块）：不是加载链。
    Builder systemThread;
    systemThread.allocate(0x20000000, 0x1000, kRW).thread(0x7FFE00010000);
    suite.expect(Analyze(systemThread.events).findings.empty(), L"memory chain: thread entry outside tracked regions is quiet");

    // 改保护调用失败：区域状态不变，不构成 W→X。
    Builder failed;
    failed.allocate(0x20000000, 0x1000, kRW).protect(0x20000000, kRX, true, kRW, false);
    suite.expect(CountKind(Analyze(failed.events), FindingKind::WriteThenExecute) == 0,
        L"memory chain: a failed protect change is not write-then-execute");

    // 释放后再在同一地址建线程：区域已失效，不算在加载区域上执行。
    Builder freed;
    freed.allocate(0x20000000, 0x1000, kRW).protect(0x20000000, kRX, true, kRW).free(0x20000000).thread(0x20000010);
    const auto freedResult = Analyze(freed.events);
    suite.expect(CountKind(freedResult, FindingKind::ExecuteInLoadedRegion) == 0,
        L"memory chain: a thread on a freed region is not execution in a loaded region");
    suite.expect(CountKind(freedResult, FindingKind::WriteThenExecute) == 1,
        L"memory chain: the earlier write-then-execute is still reported after free");
}

// ------------------------------------------------------------
// 五、旧保护未采、未对齐地址、上下文地址与可执行映射。
// ------------------------------------------------------------
void TestPartialFields(KswordTests::Suite& suite)
{
    // 旧保护未采：按区域已知的分配保护判断，仍是 W→X；VirtualProtect 传入区域内未对齐地址也要对上。
    Builder b;
    b.allocate(0x40000000, 0x2000, kRW).protect(0x40000010, kRX, false, 0).context(0x40001008);
    const auto result = Analyze(b.events);
    suite.expect(CountKind(result, FindingKind::WriteThenExecute) == 1,
        L"memory chain: missing old protection falls back to the allocation protection");
    const Finding* exec = FindKind(result, FindingKind::ExecuteInLoadedRegion);
    suite.expect(exec != nullptr && exec->targetAddress == 0x40001008,
        L"memory chain: NtContinue target inside the region counts as execution");

    // 区域状态与旧保护都未知：不能断定 W→X。
    Builder unknown;
    unknown.protect(0x50000000, kRX, false, 0);
    suite.expect(Analyze(unknown.events).findings.empty(), L"memory chain: unknown previous state is not write-then-execute");

    // 可执行映射视图：单独出现只作提示；在视图上执行为可疑。
    Builder mapOnly;
    mapOnly.map(0x60000000, kRX);
    const Finding* view = FindKind(Analyze(mapOnly.events), FindingKind::ExecutableMapView);
    suite.expect(view != nullptr && view->severity == 1, L"memory chain: an executable view alone is a notice");
    Builder mapExec;
    mapExec.map(0x60000000, kRX).thread(0x60000400);
    const Finding* viewExec = FindKind(Analyze(mapExec.events), FindingKind::ExecuteInLoadedRegion);
    suite.expect(viewExec != nullptr && viewExec->severity == 2, L"memory chain: execution on an executable view is suspicious");
}

// ------------------------------------------------------------
// 六、进程隔离与辅助函数。
// ------------------------------------------------------------
void TestHelpers(KswordTests::Suite& suite)
{
    // 另一进程的线程入口落在同一数值地址：不属于本进程的区域。
    Builder b;
    b.allocate(0x20000000, 0x1000, kRW).protect(0x20000000, kRX, true, kRW);
    MemoryEvent other;
    other.kind = MemoryEventKind::ThreadStart;
    other.time = 999;
    other.order = 999;
    other.pid = 9999;
    other.baseKnown = true;
    other.base = 0x20000010;
    b.events.push_back(other);
    suite.expect(CountKind(Analyze(b.events), FindingKind::ExecuteInLoadedRegion) == 0,
        L"memory chain: regions are tracked per process");

    suite.expect(IsExecutableProtection(0x20) && IsExecutableProtection(0x40) && IsExecutableProtection(0x10),
        L"memory chain: X, RX and RWX are executable");
    suite.expect(!IsExecutableProtection(0x04) && !IsExecutableProtection(0x02) && !IsExecutableProtection(0x104),
        L"memory chain: RW, R and RW+GUARD are not executable");
    suite.expect(IsWritableProtection(0x04) && IsWritableProtection(0x40) && !IsWritableProtection(0x20),
        L"memory chain: RW and RWX are writable, RX is not");
    suite.expect(ProtectionShortName(0x40) == "RWX" && ProtectionShortName(0x20) == "RX" && ProtectionShortName(0x104) == "RW+G",
        L"memory chain: protection short names");
    suite.expect(ProtectionShortName(0x3) == "0x3", L"memory chain: unknown protection prints as hex");
    suite.expect(FindingKindKey(FindingKind::SleepObfuscation) == "sleep-obfuscation",
        L"memory chain: stable key for sleep obfuscation");
    suite.expect(FindingAttackTechnique(FindingKind::WriteThenExecute) == "T1620",
        L"memory chain: write-then-execute maps to T1620");
    suite.expect(Analyze({}).findings.empty(), L"memory chain: empty input gives empty result");
}
}

int RunBehaviorMemoryChainTests()
{
    KswordTests::Suite suite(L"BA memory chain");
    TestClassicLoad(suite);
    TestRwxAllocation(suite);
    TestSleepObfuscation(suite);
    TestQuietCases(suite);
    TestPartialFields(suite);
    TestHelpers(suite);
    suite.report();
    return suite.failures();
}
