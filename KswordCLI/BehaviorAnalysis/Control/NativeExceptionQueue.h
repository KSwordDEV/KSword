#pragma once

#include "NativeDebugOwner.h"

#include <list>

namespace ks::cli::behavior_analysis::control {

// 仅由原debug线程或其已结束后的串行Invoke访问；不执行I/O或创建控制线程。
class NativeExceptionQueue final {
public:
    bool ObserveImageExecutionEnd(const OwnerIdentity& owner, std::string_view processInstanceId,
        std::uint64_t processCreationTime, const NativePendingEvent& event,
        std::shared_ptr<const NativeImageExecutionEnd> end) noexcept;
    bool ObserveImageWriteContinuity(const NativePendingEvent& event, NativeImageWriteContinuity fact,
        const char* stage, const NativeImageWriteObservation* write = nullptr) noexcept;
    void ImageWriteContinuityLost(std::uint64_t event, std::uint32_t error) noexcept { Missing(event, false, error); }
    struct ContinuationReservation {
        std::shared_ptr<NativeExceptionRecord> record; // 发布前可填原系统回执，发布后只暴露const视图。
        std::list<std::shared_ptr<const NativeExceptionRecord>> node; // 系统调用前预留链表节点，发布时splice不分配。
    };
    struct ImageExecutionEndReservation {
        std::shared_ptr<NativeExceptionRecord> record;
        std::list<std::shared_ptr<const NativeExceptionRecord>> node;
    };
    ImageExecutionEndReservation PrepareImageExecutionEnd(const OwnerIdentity& owner, std::string_view processInstanceId,
        std::uint64_t processCreationTime, const NativePendingEvent& event) noexcept;
    bool PublishImageExecutionEnd(ImageExecutionEndReservation& reservation,
        std::shared_ptr<const NativeImageExecutionEnd> end) noexcept;

    // 输入事件内冻结事实；分配失败仅记明确coverage，既有队列与原控制责任保持。
    void Observe(const OwnerIdentity& owner, std::string_view processInstanceId,
        std::uint64_t processCreationTime, const NativePendingEvent& event,
        std::shared_ptr<const NativeStopStack> stack, std::uint32_t stackCaptureError,
        std::optional<std::uint64_t> observedQpc, std::uint64_t qpcFrequency,
        std::shared_ptr<const NativeProcessMitigationSnapshot> processMitigations = {}) noexcept;
    // 独立保存已有入口RPM及校验首错；不改变当前异常事实、observedEvents或继续来源。
    void ObserveImageEntryFailure(const OwnerIdentity& owner, std::string_view processInstanceId,
        std::uint64_t processCreationTime, const NativePendingEvent& event, NativeImageEntryRead read,
        std::string_view bindingRequestId, std::uint64_t bindingRevision,
        std::string_view validationStage, std::uint32_t validationError) noexcept;
    // 在原ContinueDebugEvent之前调用；返回空时已记录缺口，不能事后补造成功回执。
    ContinuationReservation PrepareContinuation(const NativeEventKey& event,
        const ReleaseAttempt* release = nullptr, const ThreadIdentity* eventThread = nullptr) noexcept;
    // 只填系统实际结果并移动已预留节点；不分配、不抛出、不改变异常处置。
    void PublishContinuation(ContinuationReservation& reservation, std::uint32_t disposition,
        bool continued, std::uint32_t error) noexcept;
    // 返回不可变原项副本；失败交原调用者处理，不清除队列或伪装成功空结果。
    NativeExceptionBatch Read(const OwnerIdentity& owner) const;
    NativeExceptionCoverageSnapshot ReadCoverage(const OwnerIdentity& owner) const;
    std::shared_ptr<const NativeExceptionRecord> ActiveObservation() const noexcept { return activeObservation_; }
    // 输入精确队首键；重复最后成功ACK幂等，其余乱序或冲突不移除任何项。
    bool Acknowledge(const NativeExceptionRecordKey& key) noexcept;
    const NativeExceptionCoverage& Coverage() const noexcept { return coverage_; } // 无分配的累计覆盖观察。
    std::size_t Pending() const noexcept { return records_.size(); } // 未确认事实与回执数量。

private:
    void Missing(std::uint64_t event, bool continuation, std::uint32_t error) noexcept; // 记录真实资源缺口。
    void Increment(std::uint64_t& count) noexcept; // 饱和计数并报告实际字段耗尽。
    bool AssignSequence(NativeExceptionRecord& record) noexcept; // 原owner流序号不回绕。

    std::list<std::shared_ptr<const NativeExceptionRecord>> records_; // 无人为条数上限，不淘汰未ACK原项。
    std::shared_ptr<const NativeExceptionSnapshot> active_; // 当前事件事实，后续回执只引用它。
    std::shared_ptr<const NativeExceptionRecord> activeObservation_; // 同一次实际入队项；分配失败不能借上一事件的ACK。
    NativeExceptionCoverage coverage_; // 即使节点分配失败也不再分配诊断对象。
    std::shared_ptr<const NativeExceptionRecord> acknowledged_; // 保留最后ACK原项，幂等确认不再分配键文本。
    std::uint64_t sequence_ = 0; // 已实际发布记录的高水位。
};

} // namespace ks::cli::behavior_analysis::control
