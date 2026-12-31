#pragma once

#include "EtwSessionController.h"
#include "KernelFileEvidenceProjection.h"
#include "../../../evidence/ArchivedEtwObservation.h"
#include "../../../evidence/ArchivedEtwContext.h"

#include <deque>
#include <array>
#include <condition_variable>
#include <unordered_set>

namespace ks::r3::monitor {

inline constexpr GUID kKernelFileProviderGuid{
    0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89},
};
inline constexpr GUID kKernelProcessProviderGuid{
    0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
};
inline constexpr std::size_t kPassiveEtwMaxPayloadBytes = 16U * 1024U;
inline constexpr std::size_t kPassiveEtwMaxQueuedRecords = 32768; // 短事件允许吸收突发，实际记录与载荷共用下方字节预算。
inline constexpr std::size_t kPassiveEtwMaxQueuedPayloadBytes = 32U * 1024U * 1024U;
inline constexpr std::size_t kPassiveEtwDrainNotifyRecords = 256; // CLI唤醒及排空资格共用阈值。

// 同锁取得的队列快照；生产者补回不应把已完成的消费误判为无进展。
struct PassiveEtwQueueProgress {
    std::uint64_t enqueued = 0;
    std::size_t queued = 0;
    constexpr bool HasPendingDrainSince(const PassiveEtwQueueProgress& before) const noexcept {
        return queued != 0 && enqueued - queued != before.enqueued - before.queued;
    }
};

enum class PassiveEtwQueueDropPhase { NoWait, TimedOut, Released };
enum class PassiveEtwQueueDropReason : std::size_t {
    RecordCapacity, ByteCapacity, WaitTimeoutRecordCapacity, WaitTimeoutByteCapacity,
    WaitReleasedRecordCapacity, WaitReleasedByteCapacity, RecordExceedsByteBudget, Count
};
struct PassiveEtwQueueDropCounts {
    std::array<std::uint64_t, static_cast<std::size_t>(PassiveEtwQueueDropReason::Count)> values{};
    // 仅在确实拒收时调用。单条超总预算优先；其它情况下条数/字节同时不足以条数为主因。
    void Record(bool recordCapacity, bool exceedsByteBudget, PassiveEtwQueueDropPhase phase) noexcept {
        const auto reason = exceedsByteBudget ? PassiveEtwQueueDropReason::RecordExceedsByteBudget :
            phase == PassiveEtwQueueDropPhase::Released ? (recordCapacity ?
                PassiveEtwQueueDropReason::WaitReleasedRecordCapacity : PassiveEtwQueueDropReason::WaitReleasedByteCapacity) :
            phase == PassiveEtwQueueDropPhase::TimedOut ? (recordCapacity ?
                PassiveEtwQueueDropReason::WaitTimeoutRecordCapacity : PassiveEtwQueueDropReason::WaitTimeoutByteCapacity) :
            (recordCapacity ? PassiveEtwQueueDropReason::RecordCapacity : PassiveEtwQueueDropReason::ByteCapacity);
        ++values[static_cast<std::size_t>(reason)];
    }
    bool AccountsFor(std::uint64_t dropped) const noexcept {
        for (const auto count : values) {
            if (count > dropped) return false;
            dropped -= count; // 不以可能溢出的求和接受伪造计数。
        }
        return dropped == 0;
    }
};

struct PassiveEtwRecord;
enum class PassiveEtwPayloadLayout { Unrelated, Unknown, Complete };
struct PassiveEtwOptions {
    GUID provider{};                             // 显式启用的唯一 provider。
    std::optional<std::uint32_t> headerPid;       // 初始报头过滤，仅未设置表示全量；零精确过滤 PID 0。
    std::uint8_t level = TRACE_LEVEL_VERBOSE;    // EnableTraceEx2 的 Level 上限。
    std::uint64_t matchAnyKeyword = 0;           // 原生关键字掩码，零沿用 Windows 语义。
    std::size_t maxPayloadBytes = 4096;          // 每条复制的 UserData 前缀上限。
    std::size_t maxQueuedRecords = 512;          // 队列满时丢弃新记录。
    std::vector<EtwProviderPreset> providers;    // 非空时冻结多Provider目录；空时沿用原单Provider调用。
    std::function<bool(const EVENT_RECORD&)> acceptRecord; // 原页面前置解释器的冻结谓词，在原消费线程执行。
    // 仅给payloadTargetRouting目录项：完整schema+载荷严格匹配才允许绕过header筛选。
    // 不授予目标范围；原worker仍须按已持有句柄的冻结授权目录核payload强进程实例。
    std::function<PassiveEtwPayloadLayout(const PassiveEtwRecord&)> acceptPayloadLayout;
    EtwTraceProfile traceProfile = EtwTraceProfile::Providers; // 仅显式helper选用system logger。
    // 只通知原宿主排空，不访问项目/writer；256条跨阈值时调用，须为线程安全非等待通知。
    std::function<void()> queueReady;
    // 仅显式kernel且有queueReady的串行归档宿主启用。满队列最多等50ms，超时照实记drop。
    bool waitForQueueSpace = false;
};

enum class PassiveEtwState {
    Idle, Starting, Running, Stopping, Stopped, AccessDenied, ProviderUnavailable, Failed, CleanupPending,
};

struct PassiveEtwStatus {
    PassiveEtwState state = PassiveEtwState::Idle; // Readiness/运行状态以原生消费阶段为准。
    ULONG inputError = ERROR_SUCCESS;             // 选项或本端启动准备错误。
    EtwSessionEvidence native;                    // Start/Enable/Open/Process/Stop 与系统丢失各自保留。
    std::string sourceEpoch;                      // 每次受理启动生成的 UUID；本端序号不等于内核序号。
    std::uint64_t providerEvents = 0;             // 匹配 provider 的回调，成功 Enable 可仍为零。
    std::uint64_t headerFiltered = 0;            // 本端报头范围抑制，仅供诊断。
    std::uint64_t preFiltered = 0;               // 原前置规则拒收数，与原生丢失和队列丢失分开。
    std::uint64_t enqueued = 0;                  // 累计进入本端队列。
    std::uint64_t queueDropped = 0;              // 本端队列满的丢失，与系统计数独立。
    std::uint64_t payloadTruncated = 0;          // 接纳记录中因前缀限制而截短的条数。
    std::uint64_t malformedPayload = 0;          // 接纳记录中负载指针与长度不一致的条数。
    std::size_t queued = 0;                      // 当前排队未读取条数。
    std::size_t queuedBytes = 0;                 // 队列持有的记录、来源文本和载荷容量计费，不包含已移出的批次。
    std::vector<std::uint32_t> headerPidFilters; // 当前报头 PID 集合的升序快照，含初始 PID（可为零）；空表示未设置的全量。
    std::uint64_t payloadLayoutUnknown = 0; // 所选payload路由Provider布局/schema/完整性不足，不当作已解析的范围外事件。
    std::uint64_t payloadUnrelatedFiltered = 0; // 所选Provider中的其它事件，明确不在本profile支持范围，非丢失。
    std::uint64_t systemSupportReceived = 0; // 必要system事件进入过滤前的本端序号；不是内核序号。
    bool systemSequenceExhausted = false; // 序号耗尽不得回绕为另一条事件。
    PassiveEtwQueueDropCounts queueDropReasons; // 互斥主因，与queueDropped同锁/同次递增。
    bool localQueueDiagnosticsKnown = false; // 真实start初始化为已知；旧/外部纯值状态不凭默认零补造分项。
    std::uint64_t stopPumpFallbacks = 0; // 有pump但辅助STOP线程创建失败，实际进入同步清退的次数。
    std::uint64_t stopPumpFallbackDropped = 0; // 同步fallback调用期间新增drop子集，不另加进总数。

    void RecordQueueDrop(bool recordCapacity, bool exceedsByteBudget, PassiveEtwQueueDropPhase phase,
        bool stopPumpFallback) noexcept {
        ++queueDropped;
        queueDropReasons.Record(recordCapacity, exceedsByteBudget, phase);
        if (stopPumpFallback) ++stopPumpFallbackDropped;
    }
};

struct PassiveEtwRecord {
    std::string sourceEpoch;                       // 随记录保留来源代次，借用式复制本身留空。
    GUID provider{};                               // 原生 provider GUID。
    KernelFileDescriptor descriptor;               // 通用 ETW EVENT_DESCRIPTOR 的各字段。
    std::uint16_t headerFlags = 0;                  // 原生头标志，含事件布局位宽。
    std::uint32_t headerPid = 0, headerTid = 0;     // 仅记录上下文，不声明 actor 或 target。
    std::uint64_t sourceFileTime100ns = 0;          // 默认ClientContext=2；有captureContext时未知，归档写null。
    std::optional<std::uint64_t> receivedQpc;       // 回调时实测的独立单调刻度。
    std::uint64_t qpcFrequencyHz = 0;               // 接收时钟频率，零表示不可得。
    GUID activityId{};                             // 原生头 ActivityId，零 GUID 原样保留。
    std::optional<GUID> relatedActivityId;           // 有效且唯一的 RelatedActivityId 扩展项。
    std::uint16_t extendedDataCount = 0;            // 保留原始项数，扩展负载未采。
    std::uint16_t originalPayloadBytes = 0;        // 原生 UserDataLength。
    bool malformedPayload = false;                 // 非空长度未提供负载指针。
    std::vector<std::uint8_t> payloadPrefix;        // 拥有的 UserData 字节，非文件实际内容。
    std::optional<Ksword::Evidence::EtwCapturedProcessName> headerProcessName; // 原worker核验窗口后冻结，裸回调不补查PID。
    std::optional<ULONG> tdhSchemaStatus; // 未请求为空，失败保留真实原码；成功时schema必须完整。
    std::vector<std::uint8_t> tdhSchema; // 同条原回调的TRACE_EVENT_INFO原字节，禁止读侧向本机补查。
    std::optional<Ksword::Evidence::EtwBufferContext> bufferContext; // 原四字节及ProcessorIndex解释；旧档缺失保持未知。
    std::optional<Ksword::Evidence::EtwCaptureContext> captureContext; // 显式system profile的原时钟/本端序号/队列丢失边界。
};

// 显式完整system profile；取消报头PID早筛，不授予actor/目标/控制或读取资格。
void ConfigureKernelSyscallEtwProfile(PassiveEtwOptions& options);
// 只确认必要经典PerfInfo/Thread/Process类别；未知版本仍保留原记录，语义解码另行严格判别。
bool IsKernelSyscallSupportRecord(const PassiveEtwRecord& record);

enum class PassiveEtwDecodeStatus { Decoded, RawOnly, UnsupportedLayout, Truncated, Malformed };

struct PassiveKernelFileDecode {
    PassiveEtwDecodeStatus status = PassiveEtwDecodeStatus::RawOnly; // 未支持的记录仍可用作原始证据。
    std::optional<KernelFileObservationKind> kind;                   // 成功解码后的精确观察种类。
    std::optional<std::uint64_t> irp, fileObject, fileKey, byteOffset; // 弱关联键及请求偏移。
    std::optional<std::uint32_t> requestedBytes, ntStatus;             // 各自只在相应阶段可用。
    std::optional<std::uint32_t> issuingThreadId;                     // v1 载荷线索，无线程实例证明。
};

// 借用实时 EVENT_RECORD，返回独立的报头、CPU上下文、时钟和负载前缀。
// 显式QPC模式不转成FILETIME；来源接纳后补本端序号，单独复制的sequence=0尚不能归档。
PassiveEtwRecord CopyPassiveEtwRecord(const EVENT_RECORD& record, std::size_t maxPayloadBytes,
    std::optional<std::uint64_t> receivedQpc = std::nullopt, std::uint64_t qpcFrequencyHz = 0,
    EtwTraceProfile profile = EtwTraceProfile::Providers);

// 按精确的 Kernel-File provider、任务、版本和位宽读取已登记的标量，不推导对象身份。
PassiveKernelFileDecode DecodePassiveKernelFileRecord(const PassiveEtwRecord& record);

// 严格解码后生成既有原始/规范投影。归档方提供本次来源、启动及接收时钟标识。
KernelFileProjection ProjectPassiveKernelFileRecord(const PassiveEtwRecord& record,
    const KernelFileSourceView& source, std::string_view receiveClockId);

// 各宿主持有独立实例。生命周期操作在其工作线程调用，追加报头 PID/排空/快照可在其他线程调用。
class PassiveEtwSource final {
public:
    PassiveEtwSource();
    ~PassiveEtwSource();
    PassiveEtwSource(const PassiveEtwSource&) = delete;
    PassiveEtwSource& operator=(const PassiveEtwSource&) = delete;

    // true 表示启动已受理，查询 status() 区分 Starting、Running、原生失败和任何生产者观测。
    bool start(const PassiveEtwOptions& options);
    // 线程安全地追加报头 PID；重复追加或全量来源返回 true，零及未启动/停止/失败状态返回 false。
    // 扩大本端及可用的Windows报头筛选，不证明强实例归属；保留同一会话/Provider和既有队列。
    bool appendHeaderPid(std::uint32_t pid);
    // 停止唯一自有会话，等回调排空，不丢弃已入队记录。false 需保留实例并重试清退。
    // 有pump时由调用线程继续消费原队列；临时清退线程仅执行原生STOP与join，不访问writer。
    bool stop(const std::function<void()>& pump = {});
    // 原worker封段前调用；等待当前回调退出后解除借用筛选，后续回调只丢弃，不再入队或归档。
    void sealCleanup() noexcept;
    // 按条数和实际载荷+schema的hex字节预算移出完整队首记录，不截断事件；预算小于首条时返回空。
    // 默认字节预算等于原队列最大预算，保留既有调用行为；完成排空后才能重启来源代次。
    std::vector<PassiveEtwRecord> drain(std::size_t maxRecords,
        std::size_t maxPayloadBytes = kPassiveEtwMaxQueuedPayloadBytes);
    // 仅回读本端队列深度，不复制Provider/原生回执；原worker空轮次及冻结排空预算使用此入口。
    std::size_t queuedRecords() const;
    // 归档失败/无pump清退/销毁时解除回调等待；不丢队列，不停来源，不修改丢失计数。
    void releaseQueueWait() noexcept;
    // 返回状态和分项计数，两类丢失不能混成单一事件数。
    PassiveEtwStatus status() const;

private:
    // 回调在 ETW 消费线程执行，报告报头筛选、深拷贝和队列结果。
    void accept(const EVENT_RECORD& record);

    mutable std::mutex lifecycleMutex_;   // 串行化 start 与 stop。
    mutable std::mutex acceptMutex_;      // 串行化前置谓词与sealCleanup，解码时不占用队列锁。
    mutable std::mutex dataMutex_;        // 保护本端状态和队列。
    PassiveEtwOptions options_;           // 当前来源冻结的选项。
    std::unordered_set<std::uint32_t> headerPids_; // dataMutex_ 保护的初始及追加报头 PID。
    PassiveEtwStatus counts_;             // 当前来源的本端计数及启动准备状态。
    std::deque<PassiveEtwRecord> queue_;  // 先进先出，容量按本次选项冻结。
    std::size_t queuedBytes_ = 0;        // 与queue_同锁维护；短事件不再预占每条16KiB。
    std::condition_variable queueSpace_; // 生产者有界等待；drain/失败/清退统一唤醒。
    bool queueWaitEnabled_ = false; // dataMutex_保护，失败解除后本代次不再启用。
    bool queueWaitReleased_ = false; // 本代次曾启用且已解除；与从未启用的即时拒收区分。
    bool stopPumpFallbackActive_ = false; // 仅覆盖实际同步STOP fallback的调用区间。
    std::uint64_t frequencyHz_ = 0;       // 启动时实测的 QPC 频率。
    bool nativeAttempted_ = false;        // 状态查询使用本次原生回执的许可。
    bool stopRequested_ = false;          // 区分主动停止和意外结束。
    bool stopInFlight_ = false;           // 状态查询不等待停止及排空完成。
    bool cleanupFailed_ = false;          // 保留原生清退失败，供宿主重试。
    bool cleanupOnly_ = false;            // 已封存的原会话只允许stop，不再执行借用回调。
    EtwSessionController controller_;     // 最先析构，回调关联成员仍处于生命周期内。
};

} // namespace ks::r3::monitor
