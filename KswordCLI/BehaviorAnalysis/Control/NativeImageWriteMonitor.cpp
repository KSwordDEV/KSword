#include "NativeImageWriteMonitor.h"
#include "NativeImageWriteDecoder.h"
#include "NativeImageWriteProtection.h"

namespace ks::cli::behavior_analysis::control {
namespace {

// 输入原写观察；只接受完整覆盖真实写跨度的一或两张映像页，不靠故障地址猜宽度。
bool ProtectionSpan(const NativeImageWriteObservation& write, std::uint32_t pid) noexcept
{
    if (!write.protection || write.protection->invalidated) return false;
    const auto& protection = *write.protection; // 写前原事件冻结，写后只追加本端open/rearm事实。
    if (protection.sequence != write.sequence || !protection.writeEventSerial || protection.pid != pid ||
        protection.tid != write.tid || protection.threadCreation != write.threadCreation ||
        protection.writeAddress != write.writeAddress || protection.writeBytes != write.before.size()) return false;
    return NativeImageWriteProtectionSpanMatches(protection, write.completed);
}
} // namespace

const char* NativeImageWriteMonitorState::Check(const NativeImageWriteObservation& write,
    std::uint64_t eventSerial, std::uint32_t pid) const noexcept
{
    if (!eventSerial || eventSerial <= lastEvent_) return "image-monitor-event-replayed";
    if (!write.sequence || !write.tid || !write.threadCreation || !write.instructionAddress ||
        !write.faultAddress) return "image-monitor-write-identity-missing";
    if (write.decodeEvidence && !ValidNativeImageWriteDecodeEvidence(*write.decodeEvidence,
        write.instructionAddress, write.faultAddress, write.decodeError, write.advanceSupported,
        write.writeAddress, write.before.size())) return "image-monitor-decode-evidence-invalid";
    if (!write.advanceSupported || write.decodeError)
        return write.decodeEvidence ? write.decodeEvidence->stage.c_str() : "image-monitor-instruction-unsupported";
    const auto width = write.before.size(); // 原解码和RPM实际长度，不采用指令最大宽度。
    if (!NativeImageWriteWidth(width) || !write.writeAddress || width - 1 > UINT64_MAX - write.writeAddress ||
        write.faultAddress < write.writeAddress || write.faultAddress - write.writeAddress >= width ||
        (write.completed ? write.after.size() != width : !write.after.empty()))
        return "image-monitor-write-bytes-incomplete";
    if (!ProtectionSpan(write, pid)) return "image-monitor-protection-unverified";
    if (!write.completed) {
        if (pending_ || write.sequence <= lastWrite_ || beforeCount_ == UINT64_MAX)
            return "image-monitor-before-sequence-conflict";
        if (write.protection->writeEventSerial != eventSerial) return "image-monitor-before-event-conflict";
        return nullptr;
    }
    // 完成必须来自本次已保存的同一写前；即使字节未变化，也保留实际执行完成事实。
    if (!pending_ || write.sequence != pending_->sequence || write.tid != pending_->tid ||
        write.threadCreation != pending_->threadCreation || write.instructionAddress != pending_->instructionAddress ||
        write.faultAddress != pending_->faultAddress || write.writeAddress != pending_->writeAddress ||
        write.before != pending_->before || write.decodeEvidence != pending_->decodeEvidence || completedCount_ == UINT64_MAX ||
        write.protection->writeEventSerial != pending_->protection->writeEventSerial ||
        write.protection->writeEventSerial >= eventSerial)
        return "image-monitor-completion-source-conflict";
    for (std::size_t index = 0; index < write.protection->pageCount; ++index) {
        const auto& before = pending_->protection->pages[index]; // 原页身份/恢复请求不能由完成事件替换。
        const auto& after = write.protection->pages[index];
        if (before.address != after.address || before.allocationBase != after.allocationBase ||
            before.mappingGeneration != after.mappingGeneration || before.memoryType != after.memoryType ||
            before.allocationProtection != after.allocationProtection ||
            before.originalProtection != after.originalProtection || before.armedProtection != after.armedProtection)
            return "image-monitor-completion-page-conflict";
    }
    return nullptr;
}

void NativeImageWriteMonitorState::Commit(const NativeImageWriteObservation& write, std::uint64_t eventSerial)
{
    if (write.completed) {
        pending_.reset(); // 先结束唯一原事务，后续写必须有新的写前序号及独立原事件。
        ++completedCount_;
    } else {
        pending_ = write; // 保存真实before及页账；拷贝失败不得继续原指令。
        lastWrite_ = write.sequence;
        ++beforeCount_;
    }
    lastEvent_ = eventSerial;
}

} // namespace ks::cli::behavior_analysis::control
