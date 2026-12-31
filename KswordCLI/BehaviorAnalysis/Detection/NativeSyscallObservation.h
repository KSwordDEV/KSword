#pragma once

#include "InjectionDiscovery.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis {
struct ArchivedNativeExecution; // 借用原严格raw-native读端的已核验记录，不创建第二读端。
}

namespace Ksword::BehaviorAnalysis::Detection {

// 调用方原读端的结果，不从JSON自称verified或文件存在推导；本模块不替代链核验。
enum class NativeSyscallReadState { NotRead, Verified, Incomplete, Failed, Canceled };
enum class NativeSyscallRecordSource { NativeExecution, Etw };
enum class NativeSyscallObservedOperation { Unknown, ExecutionEnterAttempt, InstructionCompleted, EtwEventReported,
    EtwSyscallEnter, EtwSyscallExit };
enum class NativeSyscallApiSearchState { NotRequested, Partial, Complete, Failed, Canceled };

// 每项均为证据缺口或适配拒绝，不代表攻击；未知采集和真实已报丢失分别保留。
enum class NativeSyscallObservationGap {
    ArchiveNotVerified, InvalidArchiveLocation, SourceIdentityMismatch, UnsupportedRecord,
    NativeIdentityInvalid, ClockInvalid, MachineBootNotBound, SourceQualityUnknown,
    SourceCollectionIncomplete, SourceLossReported, SourceAuthenticationUnknown,
    SyscallEntryNotEstablished, CallerOriginNotEstablished, EtwThreadInstanceNotCollected,
    EtwExtendedStackNotCollected, PayloadTruncated, PayloadMalformed,
    ApiSearchNotRequested, ApiSearchIncomplete, ApiSearchFailed, ApiSearchCanceled,
    ApiCoverageNotEstablished, ApiCollectionGapReported, ApiCandidateInvalid,
    ApiSameCallNotProven, NoApiCandidateInSuppliedWindow
};

// 原归档回读入口按实际值提供；完整质量文档和计数都拥有型保留，不把缺值补成零。
struct NativeSyscallArchiveContext {
    SampleScope scope; // 当前project/sample；machine/boot只有原可信采样实际提供时才填。
    EvidenceRef evidence; // 实际raw段/记录坐标及来源身份，不采用显示行号。
    std::string stream; // 原lane名称，native为raw-native，ETW为raw或raw-etw。
    std::string segmentSha256; // 同一严格回读句柄核验的原段SHA；只校格式不冒充认证。
    std::uint64_t recordOffset = 0; // 原记录头字节位置，零是合法位置。
    std::uint64_t blockOrdinal = 0; // 原Stored块号，原样保留。
    std::uint64_t inlineOffset = 0; // 原payload文件位置，不用段尾代替。
    NativeSyscallReadState readState = NativeSyscallReadState::NotRead; // 原链完整结果。
    std::optional<bool> sourceAuthenticated; // 来源认证独立于归档完整性，缺值仍Unknown。
    std::optional<bool> collectionComplete; // 原来源覆盖结果，不从读到末段推出。
    std::optional<std::uint64_t> sourceLostEvents; // 原来源统计，不归因到这一条事件。
    std::optional<std::uint64_t> queueDropped; // 原本地队列丢失，与来源丢失独立。
    Evidence::JsonValue sourceQuality; // 原计划/终态/解码质量文档，不裁掉其它原字段。
};

// 原API查询的候选引用，仅表明消费者提供了这条原档，不声称与独立事件为同一次调用。
struct NativeSyscallApiCandidate {
    EvidenceRef evidence; // 候选自己的来源和坐标，与原生/ETW来源不共用时钟或操作号。
    std::string segmentSha256; // 候选自己的已核验段摘要。
    Evidence::JsonValue sourceDocument; // 候选原文，由原严格API读端提供。
};

// 查询完整与Hook覆盖完整不是同一件事；即使两者均称完整，空候选也不证明绕Hook。
struct NativeSyscallApiSearch {
    NativeSyscallApiSearchState state = NativeSyscallApiSearchState::NotRequested; // 原查询终态。
    std::optional<bool> hookCoverageComplete; // 原Coverage消费者的结果，未查时为空。
    bool collectionGapReported = false; // 原采集是否明确报告缺口，不把空查询当缺口。
    std::vector<NativeSyscallApiCandidate> candidates; // 完整输入，不固定容量或淘汰旧项。
    Evidence::JsonValue sourceQuality; // 原查询范围/游标/覆盖/错误回执，保留其原时间域。
};

// 原生档的进程/线程强实例声明；machine/boot仍由archive.scope独立限定。
struct NativeSyscallThreadInstance {
    std::uint32_t pid = 0; // 原生实际执行进程，不从ETW头或API目标补值。
    std::uint64_t processCreationFileTime = 0; // 原进程创建代次。
    std::string processInstanceId; // 原owner冻结的实例键。
    std::uint32_t tid = 0; // 原生实际执行线程。
    std::uint64_t threadCreationFileTime = 0; // 原线程创建代次。
    std::string threadId; // 原owner冻结的线程键。
    std::string backendInstanceId; // 原事件后端身份，不改成当前owner。
    std::uint64_t eventSerial = 0; // 原事件序号，不用归档序号代替。
};

// 各时钟只保存不换算、不排序；observedQpc不是CPU精确取指时刻，receiveQpc不是来源时刻。
struct NativeSyscallOriginalTimes {
    std::optional<std::uint64_t> observedQpc; // 原生owner观察时点，合法零值保留。
    std::optional<std::uint64_t> observedQpcFrequency; // 原生原频率，已采零也不补值。
    std::optional<std::uint64_t> sourceFileTime100ns; // ETW ClientContext=2的原时间。
    std::optional<std::uint64_t> sourceQpc, sourceQpcFrequency; // 显式kernel profile的原QPC，独立于接收时钟。
    std::optional<std::uint64_t> receiveQpc; // ETW原回调接收时点，独立于来源时间。
    std::optional<std::uint64_t> receiveQpcFrequency; // ETW原接收频率。
};

// 最小证据边界分析结果；所有原输入拥有型保留，失败也不能借上一条成功事实。
struct NativeSyscallObservation {
    NativeSyscallRecordSource source = NativeSyscallRecordSource::NativeExecution; // 实际入口类型。
    NativeSyscallArchiveContext archive; // 含完整scope/原坐标/SHA/来源质量。
    NativeSyscallApiSearch apiSearch; // 完整候选及原查询回执，无数量截断。
    Evidence::JsonValue sourceDocument; // 完整原native正文或ETW metadata。
    Evidence::JsonValue kernelEventFacts; // 同条严格replay的经典内核事实投影；无关/旧记录不伪填。
    std::vector<std::uint8_t> payload; // ETW原payload副本；native不借后续现场内存。
    NativeSyscallObservedOperation operation = NativeSyscallObservedOperation::Unknown; // 仅可确认的原操作层。
    std::optional<NativeSyscallThreadInstance> thread; // 仅严格native事件提供完整线程实例。
    std::optional<std::uint32_t> headerPid, headerTid; // ETW上下文提示，零原样保存，不授强身份。
    NativeSyscallOriginalTimes times; // 原时间域的独立值，无跨源时间关联。
    std::optional<std::uint64_t> instructionAddress, nextInstructionAddress; // native原地址，非syscall发起点。
    bool observationIndependentOfApiPackets = false; // 本项观察由原native/ETW记录独立支撑，不代表调用来源已证。
    std::optional<bool> syscallObserved; // 仅完整解码出的经典syscall enter/exit可为true，其余Unknown。
    std::optional<bool> callerOriginIndependentlyProven; // 地址/栈在场不等于转换前调用来源已证。
    std::optional<bool> apiSameCallLinked; // 候选引用、相近时间和空API窗口均不能填true/false。
    std::optional<bool> hookBypassObserved; // API缺失不能填true，API存在也不能填false。
    std::optional<bool> malicious; // 技术操作和采集缺口都不单独判断恶意性。
    std::vector<NativeSyscallObservationGap> gaps; // 保真诊断，无固定数量上限。
};

// 原ReadNativeExecution/VisitNativeExecutionHistory严格成功后调用；输出原生操作层事实与P11缺口。
// archive必须指向同一record；本函数只作值分析，不能替代原reader或来源认证，也不访问目标。
[[nodiscard]] NativeSyscallObservation AnalyzeArchivedNativeSyscallObservation(
    const NativeSyscallArchiveContext& archive, const ArchivedNativeExecution& record,
    const NativeSyscallApiSearch& apiSearch = {});

// 原ETW检查点整链成功后，传该条原metadata和inlinePayload；使用既有ArchivedEtwObservation读侧。
// 仅精确支持的完整经典布局可确认syscall enter/exit；未知版本/截短不从名字升级事实。
[[nodiscard]] NativeSyscallObservation AnalyzeArchivedEtwSyscallObservation(
    const NativeSyscallArchiveContext& archive, const Evidence::JsonValue& metadata,
    std::span<const std::uint8_t> inlinePayload, const NativeSyscallApiSearch& apiSearch = {});

} // namespace Ksword::BehaviorAnalysis::Detection
