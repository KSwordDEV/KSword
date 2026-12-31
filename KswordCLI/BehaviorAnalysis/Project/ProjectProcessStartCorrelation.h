#pragma once

#include "ProjectProcessCreateEvidence.h"
#include "CaptureTargetScope.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <functional>

namespace Ksword::BehaviorAnalysis {

inline constexpr char kProcessStartBindingsField[] = "processStartCorrelationsV1";

// 原worker一次只读取得的事实正文；原生header和命令行字节不转换、不追加终止符。
struct CapturedProcessCreateFact {
    KSWORD_ARK_PROCESS_CREATE_FACT_HEADER header{}; // 与同批驱动原代次、序号对应。
    std::vector<std::uint8_t> commandLineUtf16; // 原callback已保存的UTF-16LE字节。
};

struct ProcessCreateFactBatch {
    std::string unavailable; // 为空表示查询完成；不可用与已知零条分别保留。
    std::vector<CapturedProcessCreateFact> facts; // 只包含目标PID候选，随后仍严格核强身份及范围。
};

// 产品worker装配既有只读client；纯归档/fixture不隐式访问设备或安装采集器。
using ProcessCreateFactLookup = std::function<ProcessCreateFactBatch(std::span<const std::uint32_t>)>;
ProcessCreateFactBatch ReadExistingProcessCreateFacts(std::span<const std::uint32_t> candidatePids);

// 仅属于原ETW worker的独立事实流游标，不拥有驱动监控会话或额外线程。
struct ProcessStartCorrelationCursor {
    std::uint64_t factOrdinal = 0; // 最后成功写入的本采样独立段号。
    bool factCursorLoaded = false; // 原worker只恢复一次既有段端点。
    ProcessCreateFactLookup lookup; // 由产品入口显式注入，不在归档模块链接设备管理代码。
};

// 只有两侧原始身份、原范围和精确坐标核验成功后才能形成此只读规则材料。
struct ProcessStartRuleMaterial {
    std::optional<std::string> commandLine; // 完整空字符串与缺失分别表示；不保存部分可匹配文本。
    Evidence::JsonValue evidence; // 同时保留ETW和callback的原坐标、独立代次、时间及原生状态。
};

// 输入原worker已接受的同批ETW及冻结范围；仅查询既有驱动，不启动/停止监控。
// 独立事实落盘后返回本段计划绑定；不可用写明原因，真实存储失败返回错误。
ProjectResult CaptureProcessStartBindings(ProjectDocument& project, std::string_view sampleId,
    const CaptureScopeSnapshot* scope, std::span<const ks::r3::monitor::PassiveEtwRecord> records,
    std::uint64_t firstRecordSequence, ProcessStartCorrelationCursor& cursor, Evidence::JsonValue& out);

// 精确读取本条计划指向的独立事实；不扫全历史，不按PID查询当前现场。
// 没有关联时成功返回空；已声明关联但正文/范围/坐标不符则拒绝发布。
ProjectResult ReadProcessStartBinding(const ProjectDocument& project, std::string_view sampleId,
    const Evidence::JsonValue& bindings, const CaptureScopeSnapshot* scope,
    const ks::r3::monitor::EtwProcessStartIdentity& identity, std::uint32_t headerPid, std::uint32_t headerTid,
    std::uint64_t segmentOrdinal, std::uint64_t recordSequence, std::string_view stream,
    std::string_view etwSha256, std::optional<ProcessStartRuleMaterial>& out);

} // namespace Ksword::BehaviorAnalysis
