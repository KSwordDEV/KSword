#pragma once

// ============================================================
// BehaviorMemoryChain.h
// 作用：从一次采样里同一进程的内存与执行事件中找出“代码加载链”：
//       申请可写可执行内存、可写区域改为可执行、在这些区域上创建线程或切换上下文、
//       同一区域反复在可执行与不可执行之间切换（睡眠混淆特征）、以可执行权限映射节视图。
// 用途：行为报告不再把“进程对自身的内存操作”一律当常见活动折叠；
//       只有按区域串起来确实构成加载链的调用才升级为值得关注，其余保持原样。
// 约束：
// - 纯计算，不依赖 Qt 与 Win32，不读文件、不访问进程；可在工作线程与单元测试中调用；
// - 只使用调用方给出的已采字段；缺少的地址、长度、保护属性一律按未知处理，不补猜；
// - 结论只表示“观察到的调用序列符合某种加载模式”，不代表已确认执行或恶意。
// ============================================================

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Evidence::MemoryChain
{
    // MemoryEventKind：参与分析的事件种类。
    enum class MemoryEventKind : int
    {
        Allocate = 0,   // 申请内存（NtAllocateVirtualMemory / VirtualAlloc[Ex]）。
        Protect,        // 修改保护属性（NtProtectVirtualMemory / VirtualProtect[Ex]）。
        Free,           // 释放（NtFreeVirtualMemory / VirtualFree[Ex]）。
        Unmap,          // 取消映射（NtUnmapViewOfSection[Ex]）。
        MapView,        // 映射节视图（NtMapViewOfSection）。
        ThreadStart,    // 创建线程，address 为请求的线程入口。
        ContextRestore  // 恢复/设置线程上下文（NtContinue / SetThreadContext），address 为请求的指令地址。
    };

    // MemoryEvent：一条已采的内存或执行事件。
    // - base/bytes：区域范围；ThreadStart/ContextRestore 只用 base 表示目标地址，bytes 为 0；
    // - 各 *Known 标志为 false 时对应字段视为未知，不参与判断；
    // - order：调用方的稳定顺序号（同一时间的事件按它排序），evidence 下标指回调用方数组。
    struct MemoryEvent
    {
        MemoryEventKind kind = MemoryEventKind::Allocate; // 事件种类。
        std::uint64_t time = 0;                // 事件时间（任意单调单位，只用于排序和首末时间）。
        std::uint64_t order = 0;               // 同一时间内的稳定顺序。
        std::uint32_t pid = 0;                 // 执行调用的进程 PID。
        std::uint64_t processCreation = 0;     // 该进程创建时间，区分 PID 复用；未知为 0。
        std::string api;                       // 原导出名，报告展示用。
        bool remoteTarget = false;             // 目标是其它进程（跨进程操作）。
        bool baseKnown = false;                // base 是否已采。
        std::uint64_t base = 0;                // 区域基址或目标地址。
        bool bytesKnown = false;               // bytes 是否已采。
        std::uint64_t bytes = 0;               // 区域长度。
        bool newProtectionKnown = false;       // newProtection 是否已采。
        std::uint32_t newProtection = 0;       // 分配初始保护或修改后的保护。
        bool oldProtectionKnown = false;       // oldProtection 是否已采。
        std::uint32_t oldProtection = 0;       // 修改前的保护。
        bool succeeded = true;                 // 调用是否成功；失败的调用不改变区域状态。
    };

    // FindingKind：找到的加载模式。
    enum class FindingKind : int
    {
        RwxAllocation = 0,       // 申请可读写执行内存。
        WriteThenExecute,        // 可写区域改为可执行。
        ExecuteInLoadedRegion,   // 在新可执行区域上创建线程或切换上下文。
        ProtectionCycling,       // 同一区域反复在可执行与不可执行之间切换。
        SleepObfuscation,        // 反复切换保护，同时多次恢复线程上下文（睡眠混淆特征）。
        ExecutableMapView        // 以可执行权限映射节视图。
    };

    // Finding：一条找到的加载模式及其依据。
    struct Finding
    {
        FindingKind kind = FindingKind::RwxAllocation; // 模式。
        int severity = 1;                    // 1 提示、2 可疑、3 高危。
        std::uint32_t pid = 0;               // 进程 PID。
        std::uint64_t processCreation = 0;   // 进程创建时间（未知为 0）。
        bool remoteTarget = false;           // 依据里有跨进程操作。
        std::uint64_t regionBase = 0;        // 相关区域基址（执行类为目标地址所在区域）。
        std::uint64_t regionBytes = 0;       // 相关区域长度（未知为 0）。
        std::uint64_t targetAddress = 0;     // 执行类：线程入口或上下文指令地址；其它为 0。
        std::uint64_t firstTime = 0;         // 依据中最早的时间。
        std::uint64_t lastTime = 0;          // 依据中最晚的时间。
        std::uint32_t count = 0;             // 次数（切换次数、上下文恢复次数等，含义随模式）。
        std::vector<std::size_t> evidence;   // 依据事件在输入数组中的下标，按时间排序。
    };

    // AnalysisResult：分析结果。
    struct AnalysisResult
    {
        std::vector<Finding> findings;       // 按严重程度降序、再按首次时间升序。
        std::vector<bool> eventInChain;      // 与输入等长：该事件是否出现在任一结论的依据里。
    };

    // Analyze：
    // - 作用：按进程、按区域串起内存事件，找出上面列出的加载模式；
    // - 传入 events：同一次采样的事件，顺序不限（内部按 time、order 排序）；
    // - 传出：结论与“哪些事件属于加载链”的标记；输入为空时返回空结果。
    AnalysisResult Analyze(std::span<const MemoryEvent> events);

    // IsExecutableProtection：保护属性是否允许执行（去掉 GUARD/NOCACHE/WRITECOMBINE 修饰位后判断）。
    bool IsExecutableProtection(std::uint32_t protection) noexcept;

    // IsWritableProtection：保护属性是否允许写（含写时复制）。
    bool IsWritableProtection(std::uint32_t protection) noexcept;

    // ProtectionShortName：保护属性的短写，例如 0x40 → "RWX"、0x20 → "RX"、0x04 → "RW"；未知组合返回十六进制。
    std::string ProtectionShortName(std::uint32_t protection);

    // FindingKindKey：模式的稳定英文键（JSON 与测试使用），例如 "write-then-execute"。
    std::string_view FindingKindKey(FindingKind kind) noexcept;

    // FindingAttackTechnique：模式对应的 MITRE ATT&CK 技术编号，例如 "T1055"；没有对应时返回空。
    std::string_view FindingAttackTechnique(FindingKind kind) noexcept;
}
