#pragma once

#include "NativeMappingAdmissionLedger.h"
#include "NativeImageWriteProtection.h"
#include "../../../shared/WinApiMonitorProtocol.h"
#include <memory>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace ks::cli::behavior_analysis::control {

struct NativeImageWriteEvidence;

enum class NativeImageLoadKind { Other, ProcessCreate, ModuleLoad, ModuleUnload, ProcessExit };
enum class NativeImageLoadFile { NotApplicable, Missing, PresentInOriginalEvent };
enum class NativeImageLoadGap {
    None, UnverifiedSource, IdentityMismatch, InvalidEvent, InvalidBase, EventGap,
    ReorderedEvent, ConflictingEvent, ExplicitLoss, ObserverClosed, ResourceFailure, ObservationInterrupted
};

// 调用方只能在原owner已核验进程对象/创建时间及PID后给Verified。它不是归档sourceValidated。
struct NativeImageLoadSource {
    NativeMappingOwnerLocalIdentity identity;
    NativeMappingOwnerLocalTrust trust = NativeMappingOwnerLocalTrust::Unverified;
    NativeEventKey event;
    bool operator==(const NativeImageLoadSource&) const = default;
};

// 原DEBUG_EVENT及原文件头的纯值投影。没有持有/重开文件句柄、路径或本地装载代次。
// CREATE在附加既有进程时也是调试器首次观察，不能据此声称进程刚创建/早期完整覆盖。
struct NativeImageLoadObservation {
    NativeImageLoadSource source;
    NativeImageLoadKind kind = NativeImageLoadKind::Other;
    std::uint32_t debugEventCode = 0, tid = 0;
    std::optional<std::uint64_t> imageBase;
    NativeImageLoadFile file = NativeImageLoadFile::NotApplicable;
    // 原事件的调试信息文件偏移/长度，不是映像虚拟大小或映射范围。
    std::optional<std::uint32_t> debugInfoFileOffset, debugInfoBytes;
    std::optional<std::uint32_t> exitCode;
    // 仅本次CREATE/LOAD所带文件的PE声明。缺失未知，不表示已核验实际内存映射。
    std::optional<std::uint32_t> fileDeclaredSizeOfImage;
    bool operator==(const NativeImageLoadObservation&) const = default;
};

struct NativeImageLoadCapture {
    NativeImageLoadGap gap = NativeImageLoadGap::None;
    std::optional<NativeImageLoadObservation> observation;
};

// 必须在Receive原imageFile关闭前调用，且CREATE须先过原对象/创建时间校验。
// 只读传入DEBUG_EVENT的值；hFile只记录当时是否存在，不把数值保存为日后可用句柄。
// 不调用目标/文件/保护API，不从稍后query或路径补造原事件字段。
[[nodiscard]] NativeImageLoadCapture CaptureNativeImageLoadEvent(const NativeImageLoadSource& source,
    const DEBUG_EVENT& event) noexcept;

// 借用尚未关闭的原文件句柄。只读数据视图，不移动文件指针，不接管句柄。
[[nodiscard]] std::optional<std::uint32_t> ReadFileDeclaredSizeOfImage(HANDLE file,
    std::uint64_t imageBase) noexcept;

enum class NativeImageLoadRecordState {
    EligibleInObservedStream, Unloaded, Superseded, ProcessExited, StreamUncertain, ObserverEnded
};

struct NativeImageLoadRecord {
    // 稳定身份是整个source.identity + 原load.source.event；不是字符串imageInstanceId。
    NativeImageLoadObservation load;
    NativeImageLoadRecordState state = NativeImageLoadRecordState::StreamUncertain;
    std::optional<NativeEventKey> endedBy;
    NativeImageLoadGap endGap = NativeImageLoadGap::None;
};

struct NativeImageLoadApply {
    NativeImageLoadGap gap = NativeImageLoadGap::None;
    bool applied = false, duplicate = false;
    std::optional<std::size_t> newLoadRecord;
};

enum class NativeImageLoadJournalKind { Events, Invalidate, Close };
struct NativeImageLoadJournalEntry {
    NativeImageLoadJournalKind kind = NativeImageLoadJournalKind::Events;
    // 同一tid/code的连续Other只保留首流水和末事件；loader事件从不合并。
    std::uint64_t firstSerial = 0;
    std::optional<NativeImageLoadObservation> observation;
    NativeImageLoadGap gap = NativeImageLoadGap::None;
    std::optional<NativeEventKey> at;
};

enum class NativeMappingInvalidationSource { ApiFree, ApiUnmap, HeldMemFreeQuery };
struct NativeMappingInvalidationObservation {
    std::uint64_t sequence = 0; // 此owner归档观察流水，不替代operationId或event serial。
    NativeMappingInvalidationSource source = NativeMappingInvalidationSource::ApiFree;
    NativeEventKey anchor; // API仅收包时最后已见event；query为本次持有event。
    std::optional<NativeMappingSpan> queriedRegion, registeredRange;
    std::uint64_t querySequence = 0, queryReturnedBytes = 0;
    std::uint32_t memoryState = 0;
    std::optional<std::uint64_t> beginQpc, endQpc;
    std::uint32_t actorPid = 0;
    std::uint64_t actorCreation = 0, actorSession = 0;
    std::optional<ks::winapi_monitor::ApiMonitorEventPacket> packet; // 原AAIM1全文，复用原解析器。
    bool qualificationRevoked = false, conflict = false;
};

// 原owner局部来源历史，不授予映射/ACK/执行资格，不替代NativeMappingAdmissionLedger。
// Observe必须收到每个原DEBUG_EVENT的投影（含Other），才可核事件流水空洞。
class NativeImageLoadEvidence final {
public:
    explicit NativeImageLoadEvidence(NativeMappingOwnerLocalIdentity identity);
    [[nodiscard]] NativeImageLoadApply Observe(const NativeImageLoadObservation& observation) noexcept;
    // 严格读回重放原Other压缩段，常数时间推进，不逐条扩张不可信大计数。
    [[nodiscard]] NativeImageLoadApply ObserveOtherRun(const NativeImageLoadObservation& last, std::uint64_t firstSerial) noexcept;
    // Wait/接入失败、归档漏保留、已知事件丢失时由原owner显式撤销；不以超时猜丢失。
    void Invalidate(NativeImageLoadGap reason, std::optional<NativeEventKey> at = {}) noexcept;
    void Close() noexcept;
    [[nodiscard]] const NativeMappingOwnerLocalIdentity& Identity() const noexcept { return identity_; }
    [[nodiscard]] const std::vector<NativeImageLoadRecord>& Loads() const noexcept { return loads_; }
    [[nodiscard]] const std::vector<NativeImageLoadObservation>& History() const noexcept { return history_; }
    [[nodiscard]] std::optional<NativeImageLoadRecord> ObservedLoadAt(std::uint64_t base) const;
    [[nodiscard]] std::optional<NativeEventKey> ObservedThrough() const;
    [[nodiscard]] bool Closed() const noexcept { return closed_; }
    [[nodiscard]] bool JournalComplete() const noexcept { return journalComplete_; }
    [[nodiscard]] const std::vector<NativeImageLoadJournalEntry>& Journal() const noexcept { return journal_; }
    // 同owner原caller冻结；失败不干预原控制，只撤本来源日志的完整性。
    bool ObserveMappingInvalidation(NativeMappingInvalidationObservation observation) noexcept;
    void MappingInvalidationLost() noexcept { journalComplete_ = false; }
    [[nodiscard]] const std::vector<NativeMappingInvalidationObservation>& MappingInvalidations() const noexcept { return mappingInvalidations_; }
    // 原owner快照附加原页恢复账；不影响loader重放/资格，也不创建第二个writer。
    void SetImageWriteRestoration(std::optional<NativeImageWriteRestoration> value) { restoration_ = std::move(value); }
    [[nodiscard]] const std::optional<NativeImageWriteRestoration>& ImageWriteRestoration() const noexcept { return restoration_; }

private:
    void EndAll(NativeImageLoadRecordState state, NativeImageLoadGap gap,
        const std::optional<NativeEventKey>& event) noexcept;
    void AppendEvent(const NativeImageLoadObservation& observation);
    NativeMappingOwnerLocalIdentity identity_;
    std::vector<NativeImageLoadRecord> loads_;
    std::vector<NativeImageLoadObservation> history_; // 原CREATE/LOAD/UNLOAD/EXIT，不保存每条Other。
    std::map<std::uint64_t, std::size_t> active_;
    std::optional<NativeImageLoadObservation> last_;
    std::vector<NativeImageLoadJournalEntry> journal_;
    bool journalComplete_ = true;
    bool closed_ = false;
    std::vector<NativeMappingInvalidationObservation> mappingInvalidations_;
    std::optional<NativeImageWriteRestoration> restoration_;
};

bool ValidNativeMappingInvalidation(const NativeMappingInvalidationObservation& value,
    const NativeMappingOwnerLocalIdentity& identity) noexcept;

enum class NativeImageLoadKnowledge { Unknown, Observed };
struct NativeImageLoadWriteRelation {
    NativeImageLoadGap gap = NativeImageLoadGap::None;
    NativeEventKey writeEvent;
    std::optional<NativeMappingSpan> completedWriteRange;
    // 只说明同一强进程/owner观察过该allocation地址的LOAD，不能称当前映射实例。
    std::optional<NativeImageLoadRecord> loadObservationAtAllocation;
    NativeImageLoadKnowledge loadSource = NativeImageLoadKnowledge::Unknown;
    NativeImageLoadKnowledge currentMappingBinding = NativeImageLoadKnowledge::Unknown;
    NativeImageLoadKnowledge fullLifetimeContinuity = NativeImageLoadKnowledge::Unknown;
    std::optional<std::uint64_t> contentVersion;
};

// 输入仍须来自原NativeImageWriteFromOwnedStop或严格认证源；本函数不制造完成证明。
// 原保护回执/PE快照/准入代不能连接LOAD到当前映射，故关系只发布观察级候选。
[[nodiscard]] NativeImageLoadWriteRelation RelateNativeImageLoadToWrite(
    const NativeImageLoadEvidence& loads, const OwnerIdentity& owner, const NativeImageWriteEvidence& write);

} // namespace ks::cli::behavior_analysis::control
