#pragma once

#include "NativeDebugOwner.h"

namespace ks::cli::behavior_analysis::control {

enum class NativeExecutionKind { EnterAttempt, InstructionCompleted };

// 同一绑定内的实际取指地址：单地址必须精确相等，NX范围采用无溢出的半开区间。
bool NativeExecutionAddressInBinding(const NativeBreakpointBinding& binding, std::uint64_t address,
    std::uint32_t tid = 0, std::uint64_t threadCreation = 0) noexcept;
const NativeExecutionRange* NativeExecutionRangeFor(const NativeBreakpointBinding& binding, std::uint64_t address,
    std::uint32_t tid, std::uint64_t threadCreation) noexcept;

// 本对象只能由原生所有者回读适配器构造；不会将 API 请求入口、线程创建或内存变化视为执行。
struct NativeExecutionEvidence {
    NativeExecutionKind kind = NativeExecutionKind::EnterAttempt; // DR0/NX执行停点或真实TF步进完成。
    std::uint32_t pid = 0; // 冻结的执行进程身份。
    std::uint64_t processCreationFileTime = 0;
    NativeFrozenThread thread; // 原生事件核对的实际执行线程，不是 API 创建者或写入者。
    NativeEventKey event; // 支撑本观测的精确原生事件。
    std::string groupId; // 当前实际仍持有的停止组。
    std::string stopId; // 当前事件停止令牌。
    std::uint64_t stateRevision = 0; // 该观测对应的实时停止组修订。
    std::uint64_t instructionAddress = 0; // 尝试进入或确认完成的指令起点。
    std::optional<std::uint64_t> nextInstructionAddress; // TF 完成时实际回读的下一 RIP。
    std::optional<std::uint64_t> observedQpc; // 所有者观察本事件的时刻，不伪造 CPU 精确取指时刻。
    std::uint64_t qpcFrequency = 0;
    std::optional<NativeStopRegisters> registers; // 同一事件线程的冻结值；失败保持空，不由历史字节重建。
    std::optional<NativeExceptionDebugContext> hardwareDebugContext; // 原事件修改前的真实DR/flags，只为独立入口归档。
    std::uint32_t hardwareContextMachine = 0, hardwareExceptionCode = 0;
    std::optional<NativeBreakpointBinding> binding; // 同一事件原绑定的值副本，记录当时实际NX范围和实测文件散列。
    std::optional<NativeThreadEnrollment> threadEnrollment; // 同次事件原owner已冻结的实际执行线程登记来源。
    std::shared_ptr<const NativeStopStack> stack; // 同停点原采栈；历史写入不会重新展开或解析。
    std::shared_ptr<const NativeImageLoadEvidence> imageLoads; // 同原事件观察区间的loader源，不是映射实例证书。
    std::shared_ptr<const NativeImageEntryRead> imageEntryRead; // 本次enter的原读取，缺失保持Unknown。
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations; // 原绑定配置，不是本事件检查失败。
    std::shared_ptr<const NativeExecutionEntryRead> executionEntryRead;
    std::uint32_t executionEntryReadError = 0;
    // 仅EnterAttempt原命中冻结的owner本地准入代；缺失未知，不从binding/后续Query补造。
    std::optional<std::uint64_t> mappingGeneration;
    std::shared_ptr<const NativeImageContentExecution> imageContentExecution;
};

// 仅选择该EnterAttempt原绑定已登记的载荷范围；NX映像取命中的目录项及其修订，
// 单点映像DR沿原区域裁到入口页。无读取/新准入，返回值仍须原owner CheckMapping及Held核验。
std::optional<NativeExecutionRange> NativeExecutionPayloadRange(const NativeExecutionEvidence& execution,
    std::uint32_t pageSize);

// 内部原生边界：输入必须是同一活 NativeDebugOwner 的 Query/Step 回执，禁止用于外来 JSON 解码。
// 仅确认精确当前执行DR0/NX或Into、非CALL Over完成的单指令TF；CALL返回/跳出不升级成指令已执行。
std::optional<NativeExecutionEvidence> NativeExecutionFromOwnedStop(const NativeControlResult& state);

// 与执行证据分开的页写事实；只承接原owner当前持有事件及同强线程的原始观察。
struct NativeImageWriteEvidence {
    std::uint32_t pid = 0;
    std::uint64_t processCreationFileTime = 0;
    NativeFrozenThread thread;
    NativeEventKey event;
    std::string groupId, stopId;
    std::uint64_t stateRevision = 0;
    std::optional<std::uint64_t> observedQpc;
    std::uint64_t qpcFrequency = 0;
    NativeBreakpointBinding binding;
    NativeImageWriteObservation write;
    std::optional<NativeThreadEnrollment> threadEnrollment;
    std::shared_ptr<const NativeImageLoadEvidence> imageLoads;
    std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations; // 同强进程的初次绑定策略。
};

std::optional<NativeImageWriteEvidence> NativeImageWriteFromOwnedStop(const NativeControlResult& state);

} // namespace ks::cli::behavior_analysis::control
