#pragma once

#include "PassiveEtwSource.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <memory>
#include <variant>

namespace ks::r3::monitor {

struct EtwRecordReplay;
struct EtwKernelLifecycleDecodeResult;

enum class EtwKernelEventKind {
    Unrelated, SyscallEnter, SyscallExit, ContextSwitch, ProcessLifecycle, ThreadLifecycle,
};
enum class EtwKernelLifecyclePhase { Start, End, DcStart, DcEnd };
enum class EtwKernelFactsStatus { Unknown, Decoded, DecodedPrefix };
enum class EtwKernelUnknownReason {
    None, UnrelatedEvent, IncompleteHeaderMetadata, IncompatibleEncoding,
    MissingPointerWidth, ConflictingPointerWidths, UnsupportedVersion,
    MalformedPayload, StoredLengthExceedsOriginal, TruncatedPayload,
    UnexpectedPayloadLength, FixedPrefixTooShort, VariableTailTooShort,
    InvalidSidLayout, UnterminatedVariableTail, VariableTailNotDecoded,
};

// 仅诊断本条来源字段；None不表示系统零loss、时序完整或强实例已建立。
// 字节事实与来源连续性分别表达：缺CPU/时钟不会把真实已读的同条字段抹成Unknown。
enum class EtwKernelContextIssue : std::uint32_t {
    MissingSourceEpoch = 1u << 0,
    InvalidSourceEpoch = 1u << 1,
    MissingBufferContext = 1u << 2,
    CpuLayoutConflict = 1u << 3,
    MissingCaptureContext = 1u << 4,
    InvalidSourceSequence = 1u << 5,
    UnknownSourceQpcFrequency = 1u << 6,
    SourceClockConflict = 1u << 7,
    ReceiveClockConflict = 1u << 8,
    LocalQueueLossReported = 1u << 9,
};

struct EtwKernelSyscallEnterFact {
    std::uint64_t kernelServiceAddress = 0; // 内核NT服务地址，绝不是用户syscall IP、参数或目标地址。
};
struct EtwKernelSyscallExitFact {
    std::uint32_t ntStatus = 0; // 原始32位位模式；不关联其它enter，不推导写入/迁移成功。
};
struct EtwKernelContextSwitchFact {
    std::uint32_t newThreadId = 0, oldThreadId = 0; // 同条负载原值，非线程实例。
    std::int8_t newThreadPriority = 0, oldThreadPriority = 0;
    std::uint8_t previousCState = 0;
    std::int8_t spareByte = 0, oldThreadWaitReason = 0;
    std::optional<std::int8_t> oldThreadWaitMode; // v2偏移13；v4是ThreadFlags，不能按整个字节当wait mode。
    std::int8_t oldThreadState = 0, oldThreadWaitIdealProcessor = 0;
    std::uint32_t newThreadWaitTime = 0, reserved = 0;
    std::optional<std::int8_t> threadFlags; // 仅v4偏移13，按MOF SInt8原值保留，不推测位域/保留位语义。
};
struct EtwKernelProcessLifecycleFact {
    EtwKernelLifecyclePhase phase = EtwKernelLifecyclePhase::Start;
    std::uint64_t uniqueProcessKey = 0; // 原内核对象地址，不是强创建FILETIME，也不声明跨代唯一。
    std::uint32_t processId = 0, parentId = 0, sessionId = 0, exitStatus = 0; // ExitStatus保32位模式。
    std::optional<std::uint64_t> directoryTableBase; // 仅已知v3/v4前缀包含。
    std::optional<std::uint32_t> flags; // 仅v4前缀包含。
    std::optional<std::uint64_t> processCreationFileTime; // 本模块支持的经典布局没有该字段，保持nullopt。
};
struct EtwKernelThreadLifecycleFact {
    EtwKernelLifecyclePhase phase = EtwKernelLifecyclePhase::Start;
    std::uint32_t processId = 0, threadId = 0; // 仅同条payload，绝不从报头补actor/parent。
    std::uint64_t stackBase = 0, stackLimit = 0, userStackBase = 0, userStackLimit = 0;
    std::optional<std::uint64_t> startAddress; // v2执行地址；v3相同位置是Affinity，不能冒执行地址。
    std::optional<std::uint64_t> affinity; // v3精确布局的线程亲和性掩码。
    std::uint64_t win32StartAddress = 0, tebBase = 0;
    std::uint32_t subProcessTag = 0;
    std::optional<std::uint8_t> basePriority, pagePriority, ioPriority, threadFlags; // v3完整四字节组。
    std::optional<std::uint64_t> processCreationFileTime, threadCreationFileTime; // 无对应字节，保持nullopt。
};

using EtwKernelTypedFact = std::variant<std::monostate, EtwKernelSyscallEnterFact, EtwKernelSyscallExitFact,
    EtwKernelContextSwitchFact, EtwKernelProcessLifecycleFact, EtwKernelThreadLifecycleFact>;

struct EtwKernelEventFacts {
    PassiveEtwRecord raw; // 自持有原头、原前缀、完整性声明、CPU/QPC/epoch/seq/drop及已采schema；失败也保留。
    bool headerMetadataComplete = false;
    EtwKernelEventKind kind = EtwKernelEventKind::Unrelated; // 类别不是事实解码成功。
    EtwKernelFactsStatus status = EtwKernelFactsStatus::Unknown;
    EtwKernelUnknownReason unknownReason = EtwKernelUnknownReason::UnrelatedEvent;
    std::optional<std::uint8_t> pointerBytes; // 仅来自原事件32/64位标志，不取sizeof(void*)。
    std::size_t decodedPayloadBytes = 0; // DecodedPrefix后面的原字节尚未解释。
    std::uint32_t contextIssues = 0;
    EtwKernelTypedFact fact; // Unknown必为monostate；类别识别不足以确认syscallObserved。
    // 仅精确process v4/thread v3的完整字段与失败诊断；raw由本外壳唯一保留，不重复载荷。
    std::shared_ptr<const EtwKernelLifecycleDecodeResult> lifecycle;

    bool hasContextIssue(EtwKernelContextIssue issue) const noexcept {
        return (contextIssues & static_cast<std::uint32_t>(issue)) != 0;
    }
};

// 原生拥有型记录的同条解码；调用者须提供真实完整头。无API调用、TDH、符号查询或跨事件状态。
[[nodiscard]] EtwKernelEventFacts DecodeEtwKernelEventFacts(const PassiveEtwRecord& record);
// 归档消费者用此重载：核headerMetadataComplete，不依赖旧manifest桥的layoutKnown标志。
[[nodiscard]] EtwKernelEventFacts DecodeEtwKernelEventFacts(const EtwRecordReplay& replay);
// 同一结果的共享投影：u64为十进制字符串；缺CPU/capture/强创建时间为null，原字节为hex。
// Document.kind="etw-kernel-event-facts-v1"；Unknown的fact为null，前缀结果明确decoded-prefix。
[[nodiscard]] Ksword::Evidence::JsonValue EtwKernelEventFactsDocument(const EtwKernelEventFacts& facts);

} // namespace ks::r3::monitor
