#include "NativeImageWriteContinuity.h"
#include "NativeImageWriteInstruction.h"

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr std::uint64_t UserEnd = 0x0000800000000000ULL;
bool Span(std::uint64_t base, std::uint64_t bytes) noexcept {
    return base && base < UserEnd && bytes && bytes <= UserEnd - base;
}
bool Inside(const NativeImageWriteWatch& watch, std::uint64_t base, std::uint64_t bytes = 1) noexcept {
    return Span(base, bytes) && bytes <= watch.bytes && base >= watch.address && base - watch.address <= watch.bytes - bytes;
}
}

bool SameNativeImageWriteWatch(const std::shared_ptr<const NativeImageWriteWatch>& left,
    const std::shared_ptr<const NativeImageWriteWatch>& right) noexcept {
    return bool(left) == bool(right) && (!left || *left == *right);
}

const char* NativeImageWriteContinuityKindName(NativeImageWriteContinuityKind kind) noexcept {
    switch (kind) {
    case NativeImageWriteContinuityKind::FollowInstalled: return "follow-installed";
    case NativeImageWriteContinuityKind::WriteBefore: return "write-before";
    case NativeImageWriteContinuityKind::WriteCompleted: return "write-completed";
    case NativeImageWriteContinuityKind::EntryRead: return "entry-read";
    case NativeImageWriteContinuityKind::ApplicationException: return "application-exception";
    case NativeImageWriteContinuityKind::MappingInvalidated: return "mapping-invalidated";
    case NativeImageWriteContinuityKind::ThreadExited: return "thread-exited";
    case NativeImageWriteContinuityKind::RecoveryRequired: return "recovery-required";
    case NativeImageWriteContinuityKind::Retiring: return "retiring";
    case NativeImageWriteContinuityKind::Restored: return "restored";
    case NativeImageWriteContinuityKind::ContinueFailed: return "continue-failed";
    case NativeImageWriteContinuityKind::Cancelled: return "cancelled";
    case NativeImageWriteContinuityKind::ProcessExited: return "process-exited";
    case NativeImageWriteContinuityKind::WriteInterrupted: return "write-interrupted";
    }
    return "invalid";
}
bool NativeImageWriteContinuityKindFromName(std::string_view name, NativeImageWriteContinuityKind& out) noexcept {
    using K = NativeImageWriteContinuityKind;
    for (const auto kind : {K::FollowInstalled, K::WriteBefore, K::WriteCompleted, K::EntryRead,
        K::ApplicationException, K::MappingInvalidated, K::ThreadExited, K::RecoveryRequired,
        K::Retiring, K::Restored, K::ContinueFailed, K::Cancelled, K::ProcessExited, K::WriteInterrupted}) {
        if (name == NativeImageWriteContinuityKindName(kind)) { out = kind; return true; }
    }
    return false;
}

bool ValidNativeImageWriteContinuity(const NativeImageWriteContinuity& value) noexcept {
    using K = NativeImageWriteContinuityKind;
    if (!value.source || value.stage.empty() || value.stage.find('\0') != value.stage.npos ||
        !Span(value.watch.address, value.watch.bytes) || !value.watch.allocationBase ||
        !Span(value.watch.regionBase, value.watch.regionBytes) || value.watch.address % 4096 || value.watch.bytes % 4096 ||
        value.watch.allocationBase > value.watch.address || value.watch.regionBase > value.watch.address ||
        value.watch.address - value.watch.regionBase >= value.watch.regionBytes) return false;
    const auto& source = *value.source;
    const auto& stop = source.receipt.request.stop;
    const auto& owner = stop.owner;
    if (!source.receipt.converted || !source.receipt.rollbackComplete || !source.receipt.sourceImageWriteSequence ||
        !*source.receipt.sourceImageWriteSequence ||
        !source.receipt.sourceImageWriteEvent || *source.receipt.sourceImageWriteEvent != stop.event ||
        !source.receipt.sourceImageWriteTid || !*source.receipt.sourceImageWriteTid || !source.receipt.sourceImageWriteThreadCreation ||
        *source.receipt.sourceImageWriteThreadCreation < source.processCreationTime ||
        !source.pid || !source.processCreationTime || source.processInstanceId.empty() || !source.entryAddress ||
        source.bindingRequestId.empty() || !source.bindingRevision || stop.requestId.empty() ||
        source.receipt.request.address != source.entryAddress ||
        owner.sampleId.empty() || owner.sessionId.empty() || owner.epoch.empty() || owner.backendInstanceId.empty() ||
        stop.groupId.empty() || stop.stopId.empty() || !stop.expectedStateRevision || !Span(source.entryAddress, 1) ||
        stop.event.backendInstanceId != owner.backendInstanceId || !stop.event.serial ||
        value.anchor.backendInstanceId != owner.backendInstanceId || value.anchor.serial < stop.event.serial || !value.eventTid ||
        (value.eventThreadCreation && *value.eventThreadCreation < source.processCreationTime)) return false;
    const bool writeKind = value.kind == K::WriteBefore || value.kind == K::WriteCompleted || value.kind == K::WriteInterrupted;
    if (writeKind != value.write.has_value() || (value.kind == K::EntryRead) != bool(value.entry)) return false;
    if (value.kind == K::FollowInstalled && (value.anchor != stop.event || value.error ||
        !value.protectionOwned || !value.debugSlotsOwned || value.stepResourcesOwned)) return false;
    if ((value.kind == K::RecoveryRequired || value.kind == K::ContinueFailed) && !value.error) return false;
    if (value.kind == K::Restored && (value.error || value.protectionOwned || value.stepResourcesOwned || value.debugSlotsOwned)) return false;
    if (value.write) {
        const auto& write = *value.write;
        if (value.anchor.serial <= stop.event.serial || write.sequence <= *source.receipt.sourceImageWriteSequence ||
            !write.tid || write.threadCreation < source.processCreationTime || !write.instructionAddress ||
            !Inside(value.watch, write.faultAddress) || write.completed != (value.kind == K::WriteCompleted) ||
            (value.kind != K::WriteInterrupted && (write.tid != value.eventTid ||
        !value.eventThreadCreation || write.threadCreation != *value.eventThreadCreation))) return false;
        if (!Span(write.instructionAddress, 1)) return false;
        if (write.advanceSupported) {
            if (write.decodeError || !NativeImageWriteWidth(write.before.size()) ||
                !Inside(value.watch, write.writeAddress, write.before.size()) || write.faultAddress < write.writeAddress ||
                write.faultAddress - write.writeAddress >= write.before.size() ||
                (write.completed ? write.after.size() != write.before.size() : !write.after.empty())) return false;
        } else if (write.completed || !write.decodeError || write.writeAddress || !write.before.empty() || !write.after.empty()) return false;
        if (write.decodeEvidence && !ValidNativeImageWriteDecodeEvidence(*write.decodeEvidence,
            write.instructionAddress, write.faultAddress, write.decodeError, write.advanceSupported,
            write.writeAddress, write.before.size())) return false;
        if (write.protection && (write.protection->pid != source.pid || !write.protection->writeEventSerial ||
            write.protection->writeEventSerial <= stop.event.serial || write.protection->writeEventSerial > value.anchor.serial)) return false;
    }
    if (value.entry) {
        const auto& read = *value.entry;
        if (value.anchor.serial <= stop.event.serial || read.owner != owner || read.event != value.anchor ||
            read.pid != source.pid || read.processCreationTime != source.processCreationTime ||
            read.thread.identity.processInstanceId != source.processInstanceId || read.thread.identity.threadId.empty() ||
            read.thread.tid != value.eventTid || !value.eventThreadCreation || read.thread.creationTime != *value.eventThreadCreation ||
            !read.thread.tid || read.thread.creationTime < source.processCreationTime || read.address != source.entryAddress ||
             !read.attempted || !Span(read.address, read.requestedBytes) || read.requestedBytes > 16 ||
             read.transferredBytes > read.requestedBytes || read.bytes.size() != read.transferredBytes ||
             read.initialImageWindow || (read.succeeded && read.nativeError)) return false;
        // read失败/短读、变化字节、不可用时钟均可保存；codec另核真实时钟形状。
    }
    K parsed;
    return NativeImageWriteContinuityKindFromName(NativeImageWriteContinuityKindName(value.kind), parsed);
}
} // namespace ks::cli::behavior_analysis::control
