#pragma once

#include "ProjectRawEvidence.h"
#include "ProjectStorage.h"
#include "../../../shared/usermode/backend/monitor/PassiveEtwSource.h"

namespace Ksword::BehaviorAnalysis {

inline constexpr std::string_view KernelSyscallEtwProfileId = "kernel-syscall-v1";

// 系统调度支持记录不能冒充根PID报头筛选；写端和strict共同核对显式采集范围。
// 锚点仅声明原核验目标的生命期，不授予其它进程的读取或控制资格。
inline bool ReadKernelSyscallEtwPlan(const Evidence::JsonValue& plan, bool& enabled)
{
    using namespace ProjectStorage;
    enabled = false;
    if (!plan.find("etwProfile"))
        return !plan.find("captureScope") && !plan.find("attributionTarget");
    const auto* target = plan.find("attributionTarget");
    const auto* pid = target ? target->find("pid") : nullptr;
    std::uint64_t targetPid = 0, created = 0, declaredCreated = 0;
    if (!IsString(plan, "etwProfile", KernelSyscallEtwProfileId) ||
        !IsString(plan, "captureScope", "system-kernel") || !IsNull(plan, "headerPid") ||
        !IsString(plan, "sourceClock", "local-qpc") || !IsString(plan, "receiveClock", "local-qpc") ||
        plan.find("headerPidFilters") || plan.find("targetScope") || plan.find("targetScopeSnapshot") ||
        plan.find("protectionProfile") || plan.find("processMitigationProfile") || !target || !Fields(*target, {"pid", "creationFileTime"}) ||
        !pid || pid->type() != Evidence::JsonType::UInt || !pid->tryGetU64(targetPid) ||
        !targetPid || targetPid > UINT32_MAX || !GetNumber(*target, "creationFileTime", created) || !created ||
        !GetNumber(plan, "processCreationFileTime", declaredCreated) || declaredCreated != created)
        return false;
    enabled = true;
    return true;
}

// 在现有项目租约下将已停止的有限 ETW 采样写入指定流。plan 为冻结计划，reason 为结束原因。
// source 的队列由此函数排空。raw、checkpoint 分别返回写入与发布结果，函数返回 raw 写入及校验结果。
ProjectResult CommitFiniteEtwEvidence(ProjectDocument& project, std::string_view sampleId,
    ProjectEvidenceLane lane, const Evidence::JsonValue& plan, std::string_view reason,
    ks::r3::monitor::PassiveEtwSource& source, ks::cli::behavior_analysis::archive::RawEvidenceReceipt& raw,
    ProjectResult& checkpoint);

// 将只读 ETW 状态投影为活会话和归档共用的原生回执。
Evidence::JsonValue EtwSourceReceipt(const ks::r3::monitor::PassiveEtwStatus& status);

struct EtwLocalQueueDiagnostics {
    ks::r3::monitor::PassiveEtwQueueDropCounts reasons;
    std::uint64_t stopPumpFallbacks = 0, stopPumpFallbackDropped = 0;
};
// 缺整个扩展组是旧档Unknown；出现时必须完整、类型正确、分项总数等于原queueDropped。
bool ReadEtwLocalQueueDiagnostics(const Evidence::JsonValue& source,
    std::optional<EtwLocalQueueDiagnostics>& out);
// 同epoch累计分项/fallback不得回退，已知扩展不能在后段消失；旧档持续缺失仍可读。
bool EtwLocalQueueDiagnosticsContinue(const Evidence::JsonValue& previous, const Evidence::JsonValue& current);

// 向打开的 Stored 段追加一批 ETW 观察，并返回归档写入状态。
ProjectResult AppendEtwObservations(ks::cli::behavior_analysis::archive::RawEvidenceArchive& writer,
    std::span<const ks::r3::monitor::PassiveEtwRecord> rows);

} // namespace Ksword::BehaviorAnalysis
