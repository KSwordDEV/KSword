#pragma once

#include "ProjectRawEvidence.h"
#include "../../../shared/driver/KswordArkCallbackMonitorIoctl.h"

#include <cstdint>
#include <span>
#include <vector>

namespace Ksword::BehaviorAnalysis {

inline constexpr char kProjectProcessCreateSourceId[] = "kswordark.callback.process-create";
inline constexpr char kProjectProcessCreateFactKind[] = "kswordark-process-create-fact-v1";

// 一个raw-process-create段一条原生v2响应；未关联ETW，绝不自称process.start。
struct ProjectProcessCreateEvidenceReceipt {
    std::string projectId; // 正式段头已核验的项目身份。
    std::string sampleId; // 正式段头已核验的采样身份。
    std::string descriptionHash; // 固定采样描述身份，不把其它采样正文借来关联。
    ProjectEvidenceLane lane = ProjectEvidenceLane::CallbackProcessCreate; // 必须传给EvidenceRef的独立流身份。
    std::uint64_t segmentOrdinal = 0; // 一段一条，流内连续，不能与其它lane混号。
    std::string prefixSha256; // 同一固定句柄全段验证后的SHA。
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary boundary; // 已刷盘完整边界。
    std::uint64_t rawSequence = 0; // 正式raw记录序号，与原callback sequence不同。
    std::uint64_t rawOffset = 0; // raw记录起点。
    std::uint64_t inlineOffset = 0; // 原生header起点，命令行再偏移sizeof(header)。
    KSWORD_ARK_PROCESS_CREATE_FACT_HEADER header{}; // 保留回调所见状态或明确原生缺失响应。
    std::vector<std::uint8_t> commandLineUtf16; // 原始字节；仅COMPLETE可形成完整命令行材料。
};

// 在既有归档工作线程同步调用；每段一条，ordinal>1使用该流ordinal-1作为前序。
// header和正文须来自同一次已校验原生响应；写后只发布正式严格回读回执。
// 正式worker须在同一project/sample作用域内冻结driver captureEpoch/sequence及目标PID+创建FILETIME，
// 并核验事实归属于本采样已授权对象的真实操作；不能仅据目标PID相等扩大范围，也不要求新目标创建时已获live跟踪scope。
// 创建者归属由上层核验：原ETW事件已按原scope接受、callback创建者PID/TID与ETW报头相同，
// callback原时间落入冻结的创建者scope窗口，且目标PID/原PEPROCESS创建FILETIME与ETW原载荷完全相等。
// 创建者报头不相同或缺可靠scope时保持Unknown且不归档；归档创建操作不授目标跟踪或后续读写权限。
// 本函数不接收全局批、不查询当前PID、不隐式控制用户监控会话；最终process.start仍须原实际ETW及双引用核验。
// driver的captureEpoch与ETW自身sourceEpoch各自独立；二者由同采样原始作用域关联，不能冒作同一个源代次。
ProjectResult WriteProcessCreateEvidence(ProjectDocument& project, std::string_view sampleId,
    std::uint64_t segmentOrdinal, const KSWORD_ARK_PROCESS_CREATE_FACT_HEADER& header,
    std::span<const std::uint8_t> commandLineUtf16, ProjectProcessCreateEvidenceReceipt& out);

// 指定流/采样/段精确读；旧档没有此流或事实时返回实际缺失，out清空且不得补造CommandLine。
ProjectResult ReadProcessCreateEvidence(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t segmentOrdinal, ProjectProcessCreateEvidenceReceipt& out);

} // namespace Ksword::BehaviorAnalysis
