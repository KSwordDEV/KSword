#include "BreakpointCommand.h"
#include "ExecutionGroupProtocol.h"
#include "../Project/NativeImageWriteContinuityDocument.h"
#include "../Project/NativeImageWriteProtectionDocument.h"
#include "../Control/NativeStackSlotObservation.h"
#include "BreakpointStepProtocol.h"
#include "BreakpointFollowProtocol.h"
#include "BreakpointRangeProtocol.h"
#include "BreakpointPauseProtocol.h"
#include "NativeExecutionJournal.h"
#include "ImageWriteMonitor.h"
#include "../Project/SampleImageDefinition.h"

#include "../Control/NativeDebugOwner.h"
#include "../Control/SuspendedImageLaunch.h"
#include "../Control/NativeStopCondition.h"
#include "../Control/NativeExecutionEvidence.h"
#include "../Control/CooperativeBreakpointGate.h"
#include "../Control/OwnedBreakpointGroup.h"
#include "../Detection/StackBehaviorAnalysis.h"
#include "../Detection/StackBehaviorRules.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/RuleExpression.h"
#include "../../CommandRegistry.h"
#include "../../../shared/usermode/backend/Common.h"
#include "Transport.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <future>
#include <iostream>
#include <limits>
#include <map>
#include <new>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace native = control;
namespace rules = Ksword::BehaviorAnalysis::Rules;
using V = JsonValue;
constexpr std::size_t kReleaseReplayEntries = 128;

// 条件在原生断点停止时求值，执行/写入字段按实际事件提供，缺失保持未知。
constexpr auto kConditionPhase = rules::Phase::Entry;

struct BreakpointCondition {
    std::string expression;
    rules::PreparedPredicate predicate;
};

BreakpointCondition PrepareCondition(std::wstring_view wide)
{
    if (wide.size() > rules::MaxPredicateExpressionBytes)
        throw std::invalid_argument("--condition expression-byte-limit (max 8192 UTF-8 bytes)");
    std::string expression;
    if (!wide.empty()) {
        const auto length = static_cast<int>(wide.size());
        const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), length, nullptr, 0, nullptr, nullptr);
        if (!bytes) throw std::invalid_argument("--condition invalid Unicode");
        expression.resize(bytes);
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), length, expression.data(), bytes, nullptr, nullptr) != bytes)
            throw std::invalid_argument("--condition invalid Unicode");
    }
    auto result = native::PrepareNativeStopCondition(expression, kConditionPhase);
    if (result.error != rules::ExpressionError::None) {
        std::string diagnostic(rules::ExpressionErrorId(result.error));
        switch (result.preparationError) {
        case rules::PrepareError::UnknownField: diagnostic += " (unknown-field)"; break;
        case rules::PrepareError::FieldNotInPhase: diagnostic += " (field-not-in-phase)"; break;
        case rules::PrepareError::TypeMismatch: diagnostic += " (type-mismatch)"; break;
        case rules::PrepareError::UnsupportedOperator: diagnostic += " (unsupported-operator)"; break;
        default: break;
        }
        const auto& at = result.location;
        throw std::invalid_argument("--condition " + diagnostic + " at UTF-8 byte " + std::to_string(at.offset) +
            " (length " + std::to_string(at.length) + ", line " + std::to_string(at.line) +
            ", byte column " + std::to_string(at.byteColumn) + ")");
    }
    return {std::move(expression), std::move(result.predicate)};
}

// 这条 CLI 入口只接绝对 DOS 路径和普通 EXE，不接受命令行或 shell 语法。
bool AbsoluteImage(std::wstring_view path)
{
    return path.size() > 3 && ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\' && path.find_first_of(L"\"\r\n") == std::wstring_view::npos;
}

V Text(std::string_view text) { return V::makeString(std::string(text)); }
V Count(std::uint64_t value) { return Text(std::to_string(value)); }
std::string ReleaseId(std::uint64_t sequence) { return std::string(native::kSequencedReleasePrefix) + std::to_string(sequence); }

// 64 位地址不经 JSON Number 传递。
V Address(std::uint64_t value)
{
    char buffer[19]{};
    std::snprintf(buffer, sizeof(buffer), "0x%016llx", static_cast<unsigned long long>(value));
    return Text(buffer);
}

const char* BindingState(native::NativeBreakpointState state)
{
    using enum native::NativeBreakpointState;
    switch (state) {
    case Installing: return "installing";
    case Armed: return "armed";
    case Held: return "held";
    case Retiring: return "retiring";
    case Retired: return "retired";
    case Rejected: return "rejected";
    case RecoveryRequired: return "recovery-required";
    }
    return "unknown";
}

const char* ControlState(native::NativeControlStatus state)
{
    using enum native::NativeControlStatus;
    switch (state) {
    case Idle: return "idle";
    case Accepted: return "accepted";
    case Held: return "held";
    case Released: return "released";
    case Detached: return "detached";
    case Ended: return "ended";
    case ClosePending: return "close-pending";
    case Closed: return "closed";
    case Rejected: return "rejected";
    case RecoveryRequired: return "recovery-required";
    }
    return "unknown";
}

const char* ReleaseState(native::ReleaseResult result)
{
    return result == native::ReleaseResult::Continued ? "continued" :
        result == native::ReleaseResult::StillPending ? "still-pending" : "indeterminate";
}

// 将账本中的停止组状态映射为协议名称。无法投影的原生持有仍保留独立状态。
const char* StopGroupState(native::GroupState state)
{
    using enum native::GroupState;
    switch (state) {
    case GroupBuilding: return "group-building";
    case OriginHeld: return "origin-held";
    case HeldComplete: return "held-complete";
    case HeldPartial: return "held-partial";
    case NotHeld: return "not-held";
    case ReleasePending: return "release-pending";
    case Released: return "released";
    case RecoveryRequired: return "recovery-required";
    case Ended: return "ended";
    case UnprojectableNativeHold: return "unprojectable-native-hold";
    }
    return "unknown";
}

// 从同一冻结组统计成员状态。附带线程及范围完整性不计入请求成员。
V ReportStopGroup(const native::StopGroupSnapshot& group)
{
    using native::MemberState;
    std::uint64_t held = 0; // 已核验受本事件覆盖的冻结线程。
    std::uint64_t unresolved = 0; // 收集待定或没有充分覆盖证据的成员。
    std::uint64_t exited = 0; // 已有退出观察的成员。
    std::uint64_t releasing = 0; // 已持有且等待继续或恢复回执的成员。
    for (const auto& member : group.members) {
        switch (member.state) {
        case MemberState::Held: ++held; break;
        case MemberState::Pending:
        case MemberState::Unknown: ++unresolved; break;
        case MemberState::Exited: ++exited; break;
        case MemberState::ReleasePending:
        case MemberState::RecoveryRequired: ++releasing; break;
        default: break;
        }
    }
    // 组在继续后仍可回读。历史投影不包含可再次提交的继续令牌。
    return V::makeObject({{"id", Text(group.groupId)}, {"state", Text(StopGroupState(group.state))},
        {"stateRevision", Count(group.stateRevision)}, {"membershipRevision", Count(group.membershipRevision)},
        {"membershipSha256", Text(group.membershipSha256)}, {"requestedMembers", Count(group.members.size())},
        {"heldMembers", Count(held)}, {"unresolvedMembers", Count(unresolved)}, {"exitedMembers", Count(exited)},
        {"releasePendingMembers", Count(releasing)}, {"incidentalMembers", Count(group.incidentalThreadIds.size())},
        {"incidentalQuality", Text(group.incidentalQuality == native::IncidentalQuality::Verified ? "verified" :
            group.incidentalQuality == native::IncidentalQuality::Partial ? "partial" : "not-collected")},
        {"historical", V::makeBool(group.historical)}});
}

// 由原生停点来源的稳定线程 ID 查找冻结成员。没有对应成员时不从当前 PID/TID 反查。
// 普通步进停点不带 phase 来源：其冻结线程取自同组步进回执已核验的强线程身份。
const native::NativeFrozenThread* FrozenOriginThread(const native::NativeControlResult& result)
{
    std::string id;
    if (const auto write = native::NativeImageWriteFromOwnedStop(result)) {
        id = write->thread.identity.threadId; // 页写没有执行/硬件写后origin，仍保留真实强线程供Step。
    } else if (result.group && result.group->origin) {
        id = result.group->origin->threadId;
    } else if (result.group && result.step && result.step->stopGroupId &&
        *result.step->stopGroupId == result.group->groupId) {
        id = result.step->request.thread.threadId;
    } else {
        return nullptr;
    }
    const auto thread = std::find_if(result.frozenThreads.begin(), result.frozenThreads.end(),
        [&](const auto& member) { return member.identity.threadId == id; });
    return thread == result.frozenThreads.end() ? nullptr : &*thread;
}

// 事件流水号仅在所属原生后端内唯一；没有事件凭据时保留空值。
V ReportNativeEvent(const std::optional<native::NativeEventKey>& event)
{
    return event ? V::makeObject({{"backendInstanceId", Text(event->backendInstanceId)},
        {"serial", Count(event->serial)}}) : V::makeNull();
}

// 将原生持有、命中、安装数量与可继续的精确令牌分别投影。
JsonObject ReportFields(const native::NativeControlResult& result, bool includeStop = true)
{
    JsonObject body{{"state", Text(ControlState(result.status))}, {"stage", Text(result.stage)},
        {"win32Error", V::makeUInt(result.win32Error)}, {"clean", V::makeBool(result.clean)},
        {"attached", V::makeBool(result.attached)}, {"pid", V::makeUInt(result.pid)},
        {"creationFileTime", result.processCreationTime ? Count(result.processCreationTime) : V::makeNull()},
        {"processInstanceId", result.processInstanceId.empty() ? V::makeNull() : Text(result.processInstanceId)}};
    body.emplace_back("nativeResourcesClean", V::makeBool(result.clean)); // 与位值恢复独立；clean原语义不变。
    body.emplace_back("imageWriteRestoration", Ksword::BehaviorAnalysis::NativeImageWriteRestorationDocument(
        result.imageLoads ? result.imageLoads->ImageWriteRestoration() : std::nullopt));
    // 与原生历史共用登记字段原文，仅供核对条件输入；不进入stopToken或赋予继续资格。
    body.emplace_back("threadEnrollment", Ksword::BehaviorAnalysis::NativeThreadEnrollmentDocument(result.threadEnrollment));
    body.emplace_back("debugThreadEntryIncomplete", V::makeBool(result.debugThreadEntryIncomplete));
    // 同停点只读栈与历史共用文档；不加入停止票据，也不在回执阶段查询目标或重做符号解析。
    body.emplace_back("stack", Ksword::BehaviorAnalysis::NativeStopStackDocument(result.stack));
    body.emplace_back("stopReason", Text(result.stopReason == native::NativeStopReason::BreakpointException ? "breakpoint-exception" :
        result.stopReason == native::NativeStopReason::DebugThreadCreate ? "debug-thread-create" :
        result.stopReason == native::NativeStopReason::ManualPause ? "manual-pause" :
        result.stopReason == native::NativeStopReason::Breakpoint ? "breakpoint" :
        result.stopReason == native::NativeStopReason::NativeStep ? "native-step" : "none"));
    if (result.armedPause)
    {
        body.emplace_back("armedPause", BreakpointPauseProtocol::Report(*result.armedPause));
    }
    if (const auto& binding = result.breakpoint) {
        JsonObject fields{{"state", Text(BindingState(binding->state))},
            {"stage", Text(binding->stage)}, {"win32Error", V::makeUInt(binding->win32Error)},
            {"address", binding->address ? Address(binding->address) : V::makeNull()},
            {"enrolledThreads", Count(binding->enrolledThreads)},
            {"privateExecutionFollowAvailable", V::makeBool(binding->privateExecutionFollowAvailable)}}; // 原绑定声明，调用时仍核验活停点。
        fields.emplace_back("imageSha256", binding->imageSha256 ? Text(*binding->imageSha256) : V::makeNull());
        if (binding->memoryType)
        {
            fields.emplace_back("memoryType", V::makeUInt(binding->memoryType)); // 真实PRIVATE/MAPPED/IMAGE，0沿旧字段语义。
        }
        fields.emplace_back("imageExecution", Ksword::BehaviorAnalysis::NativeImageExecutionBindingDocument(*binding));
        fields.emplace_back("debugConflict", Ksword::BehaviorAnalysis::NativeThreadDebugConflictDocument(binding->debugConflict));
        fields.emplace_back("waitingForModule", V::makeBool(binding->waitingForModule)); // 与Armed及已知地址分别报告，等待不能授予停止令牌。
        if (binding->imageWritePages || binding->imageWrite) {
            // 当前绑定用途与原事件写观察分别报告；转换保持Held时不能丢失原事务字节。
            fields.emplace_back("imageWritePages", V::makeBool(binding->imageWritePages));
            fields.emplace_back("imageWriteProcess", V::makeBool(binding->imageWriteProcess));
            if (binding->imageWriteProcess) {
                JsonArray selection;
                for (const auto& item : binding->imageWriteSelection) {
                    selection.push_back(V::makeObject({
                        {"imageBase", item.imageBase ? Address(item.imageBase) : V::makeNull()},
                        {"address", item.address ? Address(item.address) : V::makeNull()},
                        {"bytes", Count(item.bytes)}, {"eventSerial", Count(item.eventSerial)},
                        {"protection", V::makeUInt(item.protection)}, {"error", V::makeUInt(item.error)},
                        {"stage", Text(item.stage ? item.stage : "image-write-page-not-selected")},
                        {"selected", V::makeBool(item.selected)}}));
                }
                // Selection records are admission candidates and rejections. Only the
                // live armed imageWriteRanges establish current actual coverage.
                fields.emplace_back("imageWriteSelection", V::makeArray(std::move(selection)));
            }
            fields.emplace_back("imageWrite", Ksword::BehaviorAnalysis::NativeImageWriteObservationDocument(binding->imageWrite));
            fields.emplace_back("retainedImageWriteWatch", Ksword::BehaviorAnalysis::NativeImageWriteWatchDocument(binding->retainedImageWriteWatch));
        }
        if (binding->imageWritePages) {
            fields.emplace_back("siteKind", Text("image-page-write-before"));
            fields.emplace_back("rangeBytes", Count(binding->rangeBytes));
            fields.emplace_back("allocationBase", Address(binding->allocationBase));
            fields.emplace_back("regionBase", Address(binding->regionBase));
            fields.emplace_back("regionBytes", Count(binding->regionBytes));
            fields.emplace_back("regionProtection", V::makeUInt(binding->regionProtection));
            fields.emplace_back("allocationGenerationVerified", V::makeBool(false));
        } else if (binding->writeWatchBytes) {
            fields.emplace_back("watchedBytes", V::makeUInt(binding->writeWatchBytes));
            fields.emplace_back("siteKind", Text(result.selectedStack ? "selected-stack-address-write" : binding->explicitPrivateAddress ? "private-address-write" :
                binding->pointerExportAddress ? "private-pointer-export" : "image-data-export"));
        } else if (binding->explicitPrivateAddress) {
            fields.emplace_back("siteKind", Text(binding->rangeBytes ? "private-page-execution" : "private-address-execution"));
            fields.emplace_back("rangeBytes", Count(binding->rangeBytes));
        } else if (binding->executePointerExport) {
            // 私有执行使用实际指针目的地址，选择器导出本身不视为执行位置。
            fields.emplace_back("siteKind", Text("private-execution-pointer-export"));
            fields.emplace_back("executePointerExport", V::makeBool(true));
        } else {
            // 普通模块绑定单独回传实际映像坐标，不把模块RVA当私有分配身份。
            fields.emplace_back("siteKind", Text(binding->explicitImageAddress ? "image-exact-address-execution" : "image-execution"));
            fields.emplace_back("moduleBase", Address(binding->moduleBase));
            fields.emplace_back("rva", V::makeUInt(binding->rva));
        }
        if (binding->pointerExportAddress || binding->explicitPrivateAddress) {
            // 两种私有绑定都保留冻结的区域；这些字段不证明同址分配代次。
            if (binding->pointerExportAddress)
                fields.emplace_back("pointerExportAddress", Address(binding->pointerExportAddress));
            fields.emplace_back("explicitPrivateAddress", V::makeBool(binding->explicitPrivateAddress));
            fields.emplace_back("allocationBase", Address(binding->allocationBase));
            fields.emplace_back("regionBase", Address(binding->regionBase));
            fields.emplace_back("regionBytes", Count(binding->regionBytes));
            fields.emplace_back("regionProtection", V::makeUInt(binding->regionProtection));
            fields.emplace_back("allocationGenerationVerified", V::makeBool(false));
        }
        JsonArray ranges; // 成功纳入的真实范围，原始address/rangeBytes仍保留兼容。
        for (const auto& range : binding->executionRanges)
        {
            JsonObject value{{"base", Address(range.base)}, {"bytes", Count(range.bytes)},
                {"allocationBase", Address(range.allocationBase)}};
            if (range.memoryType)
            {
                value.emplace_back("memoryType", V::makeUInt(range.memoryType)); // 不以explicitPrivateAddress推断类型。
            }
            if (range.imageEntry)
            {
                JsonArray bytes;
                for (const auto byte : range.imageEntryBytes) bytes.push_back(V::makeUInt(byte));
                value.emplace_back("imageEntry", Address(range.imageEntry));
                value.emplace_back("imageRevision", Count(range.imageRevision));
                value.emplace_back("imageEntryBytes", V::makeArray(std::move(bytes)));
            }
            ranges.push_back(V::makeObject(std::move(value)));
        }
        fields.emplace_back(binding->imageWritePages ? "imageWriteRanges" : "executionRanges", V::makeArray(std::move(ranges)));
        body.emplace_back("breakpoint", V::makeObject(std::move(fields)));
    }
    if (const auto& hit = result.breakpointHit) {
        JsonObject fields{{"address", Address(hit->address)}};
        if (result.breakpoint && result.breakpoint->imageWritePages && result.breakpoint->imageWrite) {
            const auto& write = *result.breakpoint->imageWrite;
            fields.emplace_back("phase", Text(write.completed ? "image-page-write-completed" : "image-page-write-before"));
        }
        // 数据停点的身份从冻结组取，继续后仍可核对。
        V tid = !hit->dataChange && result.pending ? V::makeUInt(result.pending->tid) : V::makeNull();
        if (const auto& change = hit->dataChange) {
            fields.emplace_back("phase", Text("data-write-observed"));
            fields.emplace_back("watchedBytes", V::makeUInt(change->watchedBytes));
            fields.emplace_back("changedByteMask", V::makeUInt(change->changedByteMask));
            fields.emplace_back("enrolledAfterStop", Count(change->enrolledAfterStop));
            if (const auto* thread = FrozenOriginThread(result)) {
                tid = V::makeUInt(thread->tid);
                fields.emplace_back("threadId", Text(thread->identity.threadId));
                fields.emplace_back("threadCreationFileTime", Count(thread->creationTime));
            }
        }
        fields.emplace_back("tid", std::move(tid));
        body.emplace_back("hit", V::makeObject(std::move(fields)));
    }
    if (const auto execution = native::NativeExecutionFromOwnedStop(result)) {
        // 实际执行观测与 API 入口请求分列；TF 完成只确认所记录的单条原生指令。
        body.emplace_back("execution", V::makeObject({
            {"kind", Text(execution->kind == native::NativeExecutionKind::InstructionCompleted ?
                "instruction-completed" : "execution-enter-attempt")},
            {"instructionAddress", Address(execution->instructionAddress)},
            {"nextInstructionAddress", execution->nextInstructionAddress ? Address(*execution->nextInstructionAddress) : V::makeNull()},
            {"pid", V::makeUInt(execution->pid)}, {"processCreationFileTime", Count(execution->processCreationFileTime)},
            {"threadId", Text(execution->thread.identity.threadId)}, {"tid", V::makeUInt(execution->thread.tid)},
            {"threadCreationFileTime", Count(execution->thread.creationTime)},
            {"event", ReportNativeEvent(execution->event)}, {"groupId", Text(execution->groupId)},
            {"stopId", Text(execution->stopId)}, {"stateRevision", Count(execution->stateRevision)},
            {"observedQpc", execution->observedQpc ? Count(*execution->observedQpc) : V::makeNull()},
            {"qpcFrequency", Count(execution->qpcFrequency)}, {"source", Text("native-debug-owner")}}));
    }
    if (result.group) {
        body.emplace_back("stopGroup", ReportStopGroup(*result.group));
    }
    if (const auto* origin = FrozenOriginThread(result)) {
        body.emplace_back("originThread", V::makeObject({{"threadId", Text(origin->identity.threadId)},
            {"tid", V::makeUInt(origin->tid)}, {"creationFileTime", Count(origin->creationTime)}}));
    }
    if (const auto& registers = result.registers) {
        // 只投影原生事件冻结的寄存器，不在输出时查询运行中的线程。
        std::vector<std::pair<std::string, V>> values{{"threadId", Text(registers->thread.threadId)}};
        for (const auto& field : native::NativeStopRegisterFields) {
            const auto value = (*registers).*(field.value); // 同一冻结快照，地址字段保留原十六进制表示。
            values.emplace_back(field.name, field.value == &native::NativeStopRegisters::rip ||
                field.value == &native::NativeStopRegisters::rsp ? Address(value) : Count(value));
        }
        body.emplace_back("registers", V::makeObject(std::move(values)));
    }
    if (result.executionRange)
    {
        body.emplace_back("executionRange", BreakpointRangeProtocol::Report(*result.executionRange));
    }
    if (includeStop && result.group && result.responsibility) {
        body.emplace_back("stop", V::makeObject({{"id", Text(result.responsibility->stopId)},
            {"groupId", Text(result.group->groupId)}, {"stateRevision", Count(result.group->stateRevision)},
            {"memberCount", Count(result.group->members.size())}}));
    }
    if (result.release && result.release->receipt) {
        const auto& receipt = *result.release->receipt;
        body.emplace_back("release", V::makeObject({{"result", Text(ReleaseState(receipt.result))},
            {"exceptionDisposition", Text(native::ExceptionDispositionName(result.release->exceptionDisposition))},
            {"win32Error", receipt.nativeError ? V::makeUInt(*receipt.nativeError) : V::makeNull()}}));
    }
    // 清退成功和首次恢复失败可同时存在，两者均来自当前原生所有者。
    if (const auto& retirement = result.retirement) {
        const auto* kind = retirement->kind == native::NativeRetirementKind::Detached
            ? "detached" : "exit-event-continued"; // 区分主动脱离与消费进程退出事件。
        body.emplace_back("retirement", V::makeObject({{"kind", Text(kind)},
            {"backendInstanceId", Text(retirement->owner.backendInstanceId)},
            {"exitEvent", ReportNativeEvent(retirement->exitEvent)},
            {"exitCode", retirement->exitCode ? V::makeUInt(*retirement->exitCode) : V::makeNull()}}));
    }
    if (const auto& failure = result.firstRecoveryFailure) {
        body.emplace_back("firstRecoveryFailure", V::makeObject({{"stage", Text(failure->stage)},
            {"win32Error", V::makeUInt(failure->win32Error)},
            {"backendInstanceId", Text(failure->owner.backendInstanceId)},
            {"pendingEvent", ReportNativeEvent(failure->pendingEvent)},
            {"releaseRequestId", failure->releaseRequestId ? Text(*failure->releaseRequestId) : V::makeNull()},
            {"pageMapping", execution_group::NativePageMappingFailureDocument(failure->pageMapping)},
            {"registerWrite", execution_group::NativeRegisterWriteDiagnosticDocument(failure->registerWrite)}}));
    }
    return body;
}

// 将两个合作程序的原生状态和值化回执投影到同一个 CLI 会话。成员自己的令牌不对外发布。
JsonObject PairFields(const native::OwnedBreakpointGroupResult& result)
{
    using enum native::OwnedBreakpointGroupState;
    const char* state = "idle"; // 组级状态独立于两个原生所有者。
    switch (result.state) {
    case Idle: break;
    case Starting: state = "starting"; break;
    case Running: state = "running"; break;
    case HeldPartial: state = "held-partial"; break;
    case HeldComplete: state = "held-complete"; break;
    case Closing: state = "closing"; break;
    case Closed: state = "closed"; break;
    case Ended: state = "ended"; break;
    case Failed: state = "failed"; break;
    case RecoveryRequired: state = "recovery-required"; break;
    }
    JsonArray members; // 原生状态按成员启动顺序输出，位置与释放回执一致。
    for (const auto& member : result.members) {
        members.push_back(V::makeObject({{"pid", member.pid ? V::makeUInt(member.pid) : V::makeNull()},
            {"creationFileTime", member.creationFileTime ? Count(member.creationFileTime) : V::makeNull()},
            {"ready", V::makeBool(member.ready)}, {"gateOpened", V::makeBool(member.gateOpened)},
            {"held", V::makeBool(member.held)},
            {"exitCode", member.exitCode ? V::makeUInt(*member.exitCode) : V::makeNull()},
            {"control", member.control ? V::makeObject(ReportFields(*member.control, false)) : V::makeNull()}}));
    }
    JsonObject report{{"mode", Text("cooperative-pair")}, {"state", Text(state)}, {"stage", Text(result.stage)},
        {"win32Error", V::makeUInt(result.win32Error)}, {"clean", V::makeBool(result.clean)},
        {"outcomeMember", result.outcomeMember ? V::makeUInt(*result.outcomeMember) : V::makeNull()},
        {"frozen", V::makeBool(result.frozen)}, {"members", V::makeArray(std::move(members))}};
    // 清退原因在重试前已经冻结，独立于当前是否已清退。
    if (const auto reason = result.endReason) {
        using enum native::OwnedBreakpointGroupEndReason;
        const char* name = nullptr; // 原生所有者记录的初次结束原因。
        switch (*reason) {
        case Requested: name = "requested"; break;
        case native::OwnedBreakpointGroupEndReason::Failed: name = "failed"; break;
        case MemberEnded: name = "member-ended"; break;
        }
        report.emplace_back("endReason", name ? Text(name) : V::makeNull());
    }
    if (const auto& stop = result.stop) {
        report.emplace_back("stop", V::makeObject({{"id", Text(stop->stopId)},
            {"stateRevision", Count(stop->stateRevision)}}));
    }
    if (const auto& release = result.lastRelease) {
        JsonArray outcomes; // 即使部分继续失败，也保持每个目标的原始释放结果。
        for (const auto& member : release->members) {
            outcomes.push_back(V::makeObject(ReportFields(member, false)));
        }
        report.emplace_back("release", V::makeObject({{"stopId", Text(release->stop.stopId)},
            {"stateRevision", Count(release->stop.stateRevision)}, {"continued", V::makeBool(release->continued)},
            {"members", V::makeArray(std::move(outcomes))}}));
    }
    return report;
}

// REPL 和 JSONL 共用原生所有者。控制线程没有 stdout，也不借用管道来保持暂停状态。
class BreakpointSession {
public:
    BreakpointSession(bool jsonl, const native::OwnerIdentity& id, std::optional<BreakpointCondition> condition,
        bool cooperativePair, std::unique_ptr<NativeExecutionJournal> journal,
        std::optional<std::uint64_t> imageMonitorMs = std::nullopt)
        : jsonl_(jsonl), identity_(id), condition_(std::move(condition)),
          imageMonitor_(imageMonitorMs ? std::optional<ImageWriteMonitor>(*imageMonitorMs) : std::nullopt),
          journal_(std::move(journal)), owner_(id),
          pair_(cooperativePair ? std::make_unique<native::OwnedBreakpointGroup>(id) : nullptr) {}

    ~BreakpointSession()
    {
        apiCancel_.store(true);
        if (apiTask_.valid()) apiTask_.wait(); // 原owner/writer销毁前确保没有在途借用。
    }

    int Run(const std::wstring& executable, native::NativeBreakpointRequest request, bool suspendedLaunch = false)
    {
        if (const auto fault = transport_.Start(jsonl_)) {
            std::cerr << fault.message << '\n';
            return fault.code;
        }
        try {
            if (pair_) {
                return RunPair(executable, request.exportName);
            }
            return RunControl(executable, std::move(request), suspendedLaunch);
        } catch (const std::bad_alloc&) {
            if (StackActive()) StopStackAnalysis("stack-analysis-resource-failure", ERROR_NOT_ENOUGH_MEMORY);
            return End("breakpoint-processing-resource-failed", 6);
        } catch (const std::length_error&) {
            if (StackActive()) StopStackAnalysis("stack-analysis-capacity-failure", ERROR_ARITHMETIC_OVERFLOW);
            return End("breakpoint-processing-capacity-failed", 6);
        } catch (...) {
            // 求值、快照或输出异常都先走正式关闭路径，归还可能已被账本接纳的事件。
            if (StackActive()) StopStackAnalysis("stack-analysis-processing-failed", ERROR_UNHANDLED_EXCEPTION);
            return End(pair_ ? "cooperative-pair-processing-failed" : "breakpoint-processing-failed", 6);
        }
    }

private:
    // CLI只调度原Into；不持目标句柄、寄存器、帧账或恢复债。保留最近一轮及ID水位。
    struct StackAnalysis {
        std::string id, signature;
        native::NativeFrozenThread selected;
        std::uint32_t pid = 0;
        std::uint64_t processCreation = 0, windows = 0, instructions = 0, startedMs = 0, endedMs = 0;
        std::optional<native::NativeStepRequest> request;
        bool active = true, cancelling = false;
        const char* stage = "stack-analysis-ready";
        std::uint32_t error = 0;
        std::optional<native::NativeStackGap> gap;
    };

    static std::optional<std::uint64_t> StackDecimal(std::string_view text)
    {
        std::uint64_t number = 0;
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
        if (!number || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
            text != std::to_string(number)) return std::nullopt;
        return number;
    }

    bool StackActive() const noexcept { return stackAnalysis_ && stackAnalysis_->active; }

    V StackAnalysisReport() const
    {
        if (!stackAnalysis_) return V::makeNull();
        const auto& run = *stackAnalysis_;
        return V::makeObject({{"requestId", Text(run.id)}, {"active", V::makeBool(run.active)},
            {"cancelling", V::makeBool(run.cancelling)}, {"stage", Text(run.stage)},
            {"win32Error", V::makeUInt(run.error)}, {"pid", V::makeUInt(run.pid)},
            {"processCreationFileTime", Count(run.processCreation)},
            {"threadId", Text(run.selected.identity.threadId)}, {"tid", V::makeUInt(run.selected.tid)},
            {"threadCreationFileTime", Count(run.selected.creationTime)},
            {"windowsAcknowledged", Count(run.windows)}, {"instructionsCompleted", Count(run.instructions)},
            {"elapsedWallMs", Count((run.active ? GetTickCount64() : run.endedMs) - run.startedMs)},
            {"stepRequestId", run.request ? Text(run.request->release.requestId) : V::makeNull()},
            {"factGap", run.gap ? V::makeUInt(static_cast<unsigned>(*run.gap)) : V::makeNull()},
            {"scope", Text("selected-thread/native-owner-supported-into-scope/no-external-writer-coverage")},
            {"maximumWindows", V::makeNull()}});
    }

    void StopStackAnalysis(const char* stage, std::uint32_t error = 0) noexcept
    {
        if (!stackAnalysis_) return;
        stackAnalysis_->active = false;
        stackAnalysis_->stage = stage;
        stackAnalysis_->error = error;
        stackAnalysis_->endedMs = GetTickCount64();
    }

    bool StackHeld(const native::NativeControlResult& state, const native::NativeFrozenThread& selected) const
    {
        if (state.status != native::NativeControlStatus::Held || !state.group || !state.responsibility || !state.pending ||
            state.group->historical || state.group->state != native::GroupState::HeldComplete ||
            state.responsibility->state != native::EventState::Held || !state.pending->ledgerOwned ||
            state.pending->continuationIndeterminate || state.pending->event != state.responsibility->event ||
            state.responsibility->actualEventThread != selected.identity || state.pending->tid != selected.tid ||
            state.pending->pid != state.pid || state.pending->event.backendInstanceId != identity_.backendInstanceId ||
            state.stopReason == native::NativeStopReason::ManualPause) return false;
        return std::any_of(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& t) {
            return t.identity == selected.identity && t.tid == selected.tid && t.creationTime == selected.creationTime;
        });
    }

    // 一个Tick至多派发一个Into。接收取消输入的轮次不抢先派发下一步。
    // 返回false只表示输出交付失败；原Run/End继续保有owner及writer清退责任。
    bool PumpStackAnalysis(bool archiveOk)
    {
        if (!StackActive()) return true;
        auto& run = *stackAnalysis_;
        auto current = owner_.Query();
        if (current.pid != run.pid || current.processCreationTime != run.processCreation) {
            StopStackAnalysis("stack-analysis-target-identity-changed", ERROR_INVALID_DATA);
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        if (!archiveOk) {
            StopStackAnalysis("stack-analysis-archive-failed", ERROR_WRITE_FAULT);
            // 可能在Running时遇到原lane错误；立即走唯一关闭入口恢复，不能留着TF/同伴债。
            if (run.request && (!current.step || current.step->state == native::NativeStepState::Running ||
                !current.step->resourcesRestored)) current = CloseAndObserve(false);
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        if (current.firstRecoveryFailure || current.status == native::NativeControlStatus::RecoveryRequired) {
            StopStackAnalysis("stack-analysis-native-recovery-required", current.win32Error ? current.win32Error : ERROR_INVALID_STATE);
            current = CloseAndObserve(false); // 原失败保留；未clean继续由原status/quit恢复，绝不销毁owner。
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        if (run.request) {
            const auto result = owner_.QueryStep(run.request->release.requestId);
            if (!result.step || result.step->request != *run.request) {
                StopStackAnalysis("stack-analysis-step-receipt-changed", ERROR_INVALID_DATA);
                current = CloseAndObserve(false);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            const auto& step = *result.step;
            if (step.state == native::NativeStepState::Running) {
                run.stage = run.cancelling ? "stack-analysis-cancel-pending" : "stack-analysis-running";
                return true;
            }
            if (!step.resourcesRestored) {
                StopStackAnalysis("stack-analysis-step-restoration-failed", step.win32Error ? step.win32Error : ERROR_INVALID_STATE);
                current = CloseAndObserve(false);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            // 非空队列/旧ACK/入队失败均不能当成本窗口已保存；所有终态（包括中断）先归档。
            // debug worker可能在外层Drain与本次QueryStep之间刚刚发布终态；以终态为锚再排原队列。
            // 不能把这次尚未排空的新尾或旧Running快照当作ACK丢失/停止证书变化。
            if (!DrainExceptions()) {
                StopStackAnalysis("stack-analysis-archive-failed", ERROR_WRITE_FAULT);
                return Emit("stack-analysis", run.id, ReportControl(owner_.Query()));
            }
            current = owner_.Query();
            if (current.firstRecoveryFailure || current.status == native::NativeControlStatus::RecoveryRequired) {
                StopStackAnalysis("stack-analysis-native-recovery-required", current.win32Error ? current.win32Error : ERROR_INVALID_STATE);
                current = CloseAndObserve(false);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            const auto coverage = owner_.ReadStackInstructionCoverage();
            const auto event = step.observedEvent.value_or(run.request->release.event);
            const auto delivery = journal_->LastStackDelivery();
            if (coverage.owner != identity_ || coverage.coverage.missingRecords || coverage.coverage.counterOverflow ||
                !coverage.Acknowledges(event, run.request->release.requestId) ||
                !delivery || !delivery->record || !delivery->document || delivery->record->owner != identity_ ||
                delivery->record->pid != run.pid || delivery->record->processCreationTime != run.processCreation ||
                delivery->record->thread != run.selected.identity || delivery->record->tid != run.selected.tid ||
                delivery->record->threadCreationTime != run.selected.creationTime ||
                delivery->record->key.event != event || delivery->record->key.requestId != run.request->release.requestId ||
                !coverage.lastAcknowledged || delivery->record->key != *coverage.lastAcknowledged || !delivery->receipt.verified) {
                StopStackAnalysis("stack-analysis-exact-archive-ack-missing", coverage.coverage.firstError ?
                    coverage.coverage.firstError : ERROR_INVALID_DATA);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            const auto& facts = delivery->record->facts;
            run.gap = facts ? std::optional<native::NativeStackGap>{facts->gap} : std::nullopt;
            if (run.windows == UINT64_MAX || (facts && facts->instructionCompleted && run.instructions == UINT64_MAX)) {
                StopStackAnalysis("stack-analysis-counter-exhausted", ERROR_ARITHMETIC_OVERFLOW);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            ++run.windows;
            if (facts && facts->instructionCompleted) ++run.instructions;
            const auto* behavior = delivery->document->find("behaviorAnalysis");
            if (!behavior) {
                StopStackAnalysis("stack-analysis-archived-rules-missing", ERROR_INVALID_DATA);
                return Emit("stack-analysis", run.id, ReportControl(current));
            }
            // 交付真正写入且strict读回的原冻结规则结果，ACK后、下一步前；不在CLI重算。
            if (!Emit("stack-analysis-record", run.id, V::makeObject({
                {"analysis", StackAnalysisReport()}, {"eventSerial", Count(event.serial)},
                {"nativeStepRequestId", Text(run.request->release.requestId)},
                {"recordSequence", Count(delivery->record->key.sequence)},
                {"ordinal", Count(delivery->receipt.ordinal)}, {"sha256", Text(delivery->receipt.sha256)},
                // 原已验证正文及刚核对的真实ACK；不查询现场、不重新求值。
                {"record", *delivery->document},
                {"acknowledgement", V::makeObject({
                    {"coverage", Ksword::BehaviorAnalysis::NativeStackInstructionCoverageDocument(coverage)},
                    {"event", ReportNativeEvent(coverage.lastAcknowledged->event)},
                    {"requestId", Text(coverage.lastAcknowledged->requestId)},
                    {"recordSequence", Count(coverage.lastAcknowledged->sequence)}})},
                {"behaviorAnalysis", *behavior}}))) return false;
            if (step.state == native::NativeStepState::Exited) StopStackAnalysis("stack-analysis-selected-thread-or-process-exited");
            else if (run.cancelling) StopStackAnalysis("stack-analysis-cancelled");
            else if (step.state != native::NativeStepState::Completed && step.state != native::NativeStepState::IterationObserved)
                StopStackAnalysis("stack-analysis-interrupted", step.win32Error);
            else if (step.win32Error || !facts ||
                (facts->slotObservation ? !native::NativeStackSlotObservationAllowsNext(*facts) :
                    (facts->gap != native::NativeStackGap::None || !facts->lifetimeContinuous ||
                     !facts->evidence || (!facts->instructionCompleted && !facts->iterationObserved))))
                StopStackAnalysis("stack-analysis-fact-chain-ended", step.win32Error);
            else if (!StackHeld(current, run.selected) || !current.step || current.step->request != *run.request ||
                current.step->observedEvent != current.pending->event || current.step->stopGroupId != current.group->groupId)
                StopStackAnalysis("stack-analysis-stop-certificate-changed", ERROR_INVALID_DATA);
            if (!run.active) return Emit("stack-analysis", run.id, ReportControl(current));
            run.request.reset();
            run.stage = "stack-analysis-ready";
            return true; // 下一Tick才派发，先让输入reader交付取消；没有业务步数上限。
        }
        if (!current.attached || current.clean) {
            StopStackAnalysis("stack-analysis-owner-ended");
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        if (!StackHeld(current, run.selected)) {
            StopStackAnalysis("stack-analysis-stop-certificate-changed", ERROR_INVALID_DATA);
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        if (nativeReleaseSequence_ == UINT64_MAX) {
            StopStackAnalysis("stack-analysis-native-sequence-exhausted", ERROR_ARITHMETIC_OVERFLOW);
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        // 先持久保存本次完整请求，随后唯一原Step副作用；调用异常仍由Run的End恢复。
        run.request = native::NativeStepRequest{{identity_, current.group->groupId, current.responsibility->stopId,
            current.responsibility->event, ReleaseId(++nativeReleaseSequence_), current.group->stateRevision},
            run.selected.identity, run.selected.tid, run.selected.creationTime, native::NativeStepMode::Into};
        const auto submitted = owner_.Step(*run.request);
        if (submitted.status == native::NativeControlStatus::Rejected || !submitted.step || submitted.step->request != *run.request) {
            StopStackAnalysis("stack-analysis-into-rejected", submitted.win32Error ? submitted.win32Error : ERROR_INVALID_STATE);
            (void)DrainExceptions(); // 准备失败若已产生原gap，也走原writer；绝不改成普通Continue。
            current = owner_.Query();
            if (current.firstRecoveryFailure || (submitted.step && !submitted.step->resourcesRestored))
                current = CloseAndObserve(false);
            return Emit("stack-analysis", run.id, ReportControl(current));
        }
        run.stage = "stack-analysis-running";
        return true;
    }

    int DispatchStackAnalysis(const Request& request, bool start, bool cancel)
    {
        if (pair_ || !journal_ || condition_)
            return Invalid(request, "stack-analysis-unavailable", "Use a single-target --project session without --condition");
        if (jsonl_ && !request.session)
            return Invalid(request, "invalid-stack-analysis", "The live session identity is required");
        const auto* fields = request.params.asObject();
        const auto* args = request.params.asArray();
        if (!start) {
            std::string id;
            const auto* item = request.params.find("requestId");
            if (request.expected || (jsonl_ ? !fields || fields->size() != 1 || !item || !item->tryGetString(id) :
                !args || args->size() != 1 || !(*args)[0].tryGetString(id)))
                return Invalid(request, "invalid-stack-analysis-query", "Provide exactly the original stack/N requestId");
            if (!stackAnalysis_ || stackAnalysis_->id != id)
                return Invalid(request, "stack-analysis-replay-expired", "Only the most recent analysis is retained; no action attempted");
            if (cancel && StackActive() && !stackAnalysis_->cancelling) {
                stackAnalysis_->cancelling = true;
                stackAnalysis_->stage = "stack-analysis-cancel-pending";
                if (stackAnalysis_->request) {
                    // 已完成竞态同样沿原请求查询，Pump在资源恢复和原ACK后确认取消。
                    const auto cancelled = owner_.CancelStep(stackAnalysis_->request->release.requestId);
                    if (cancelled.status == native::NativeControlStatus::RecoveryRequired) {
                        StopStackAnalysis("stack-analysis-cancel-recovery-required", cancelled.win32Error);
                        (void)CloseAndObserve(false);
                    }
                } else StopStackAnalysis("stack-analysis-cancelled-held");
            }
            return Emit("response", request.id, ReportControl(owner_.Query())) ? 0 : 3;
        }
        std::string stop, revisionText, thread, creationText, tidText;
        std::uint64_t tid = 0;
        const auto text = [](const V& object, const char* key, std::string& out) {
            const auto* field = object.find(key); return field && field->tryGetString(out);
        };
        if (jsonl_) {
            const auto* expected = request.expected ? request.expected->asObject() : nullptr;
            const auto* tidValue = request.params.find("tid");
            if (!fields || fields->size() != 3 || !expected || expected->size() != 2 ||
                !text(request.params, "threadId", thread) || !text(request.params, "threadCreationFileTime", creationText) ||
                !tidValue || tidValue->type() != Ksword::Evidence::JsonType::UInt || !tidValue->tryGetU64(tid) ||
                !text(*request.expected, "stopId", stop) || !text(*request.expected, "stateRevision", revisionText))
                return Invalid(request, "invalid-stack-analysis", "Require frozen threadId/tid/threadCreationFileTime and exact expected stopId/stateRevision");
        } else {
            if (request.expected || !args || args->size() != 5 || !(*args)[0].tryGetString(stop) ||
                !(*args)[1].tryGetString(revisionText) || !(*args)[2].tryGetString(thread) ||
                !(*args)[3].tryGetString(tidText) || !(*args)[4].tryGetString(creationText) || !StackDecimal(tidText))
                return Invalid(request, "invalid-stack-analysis", "Usage: stack-analysis STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME");
            tid = *StackDecimal(tidText);
        }
        const auto revision = StackDecimal(revisionText), creation = StackDecimal(creationText);
        if (!revision || !creation || !tid || tid > UINT32_MAX || stop.empty() || stop.size() > kRequestIdBytes ||
            thread.empty() || thread.size() > kRequestIdBytes)
            return Invalid(request, "invalid-stack-analysis", "Invalid frozen identity or canonical positive decimal");
        const auto number = jsonl_ ? (request.id.starts_with("stack/") ? StackDecimal(std::string_view(request.id).substr(6)) :
            std::nullopt) : (stackAnalysisHighWater_ == UINT64_MAX ? std::nullopt :
                std::optional<std::uint64_t>{stackAnalysisHighWater_ + 1});
        if (!number) return Invalid(request, "invalid-stack-analysis-id", "Use stack/<next positive uint64 decimal>");
        const auto signature = CanonicalParams(V::makeArray({Text(stop), Count(*revision), Text(thread), Count(tid), Count(*creation)}));
        const auto id = "stack/" + std::to_string(*number);
        if (stackAnalysis_ && stackAnalysis_->id == id) {
            if (stackAnalysis_->signature != signature) return Invalid(request, "request-id-conflict", "Analysis ID identifies different arguments");
            return Emit("response", request.id, ReportControl(owner_.Query())) ? 0 : 3;
        }
        if (*number <= stackAnalysisHighWater_ || *number - stackAnalysisHighWater_ != 1)
            return Invalid(request, "invalid-stack-analysis-sequence", "Analysis requires the next stack/N; expired IDs never execute again");
        if (StackActive()) return Invalid(request, "stack-analysis-active", "Cancel the active analysis before starting another");
        auto current = owner_.Query();
        const auto* selected = FrozenOriginThread(current);
        if (!selected || selected->identity.threadId != thread || selected->tid != tid || selected->creationTime != *creation ||
            !StackHeld(current, *selected) || current.responsibility->stopId != stop || current.group->stateRevision != *revision ||
            current.firstRecoveryFailure || !journal_->ApiCleanupComplete())
            return Invalid(request, "stale-stop", "Use the current complete frozen origin stop without recovery obligations");
        const auto coverage = owner_.ReadStackInstructionCoverage();
        if (!DrainExceptions() || coverage.owner != identity_ || coverage.coverage.missingRecords || coverage.coverage.counterOverflow)
            return Invalid(request, "stack-analysis-archive-unavailable", "Original archive or record-loss state requires explicit recovery");
        StackAnalysis staged;
        staged.id = id; staged.signature = signature; staged.selected = *selected;
        staged.pid = current.pid; staged.processCreation = current.processCreationTime; staged.startedMs = GetTickCount64();
        stackAnalysis_ = std::move(staged); // 所有申请先于下一个Tick的Step。
        stackAnalysisHighWater_ = *number;
        return Emit("response", request.id, ReportControl(current)) ? 0 : 3;
    }

    // 只沿本单目标原owner排空异常；未配置项目时明确回报未归档，不借用或创建writer。
    bool DrainExceptions(bool retry = false, bool retired = false)
    {
        if (pair_)
        {
            return true; // 集合会话由原集合归档入口负责，不借单owner占号。
        }
        return journal_ ? journal_->DrainExceptions(owner_, retry, retired)
            : unarchivedExceptions_.Drain(nullptr, identity_.sampleId, unarchivedOrdinal_,
                unarchivedPrevious_, owner_, retry, retired);
    }

    // 为原有会话包络生成继续协议；两种控制模式复用请求序号和重放窗口。
    V ContinueProtocol() const
    {
        return jsonl_ ? V::makeObject({{"firstRequestId", Text(ReleaseId(1))},
            {"requestIdFormat", Text("continue/<next positive uint64 decimal>")},
            {"replayEntries", Count(kReleaseReplayEntries)},
            {"holdBreakpointExceptions", V::makeBool(holdBreakpointExceptions_)},
            {"exceptionDisposition", Text("optional default|handled|unhandled; only the current breakpoint-exception Held accepts an explicit disposition")}}) : V::makeNull();
    }

    // 启动两个主动合作的子程序。武装进度由下面的同一命令循环推进。
    int RunPair(const std::wstring& executable, const std::string& exportName)
    {
        const auto started = pair_->Start(executable, exportName); // 组启动回执包含实际创建的成员。
        if (!Emit("hello", {}, V::makeObject({{"control", ReportPair(started)}, {"continueProtocol", ContinueProtocol()}}))) {
            return End("output-lost", 3);
        }
        if (started.win32Error) {
            return End("cooperative-pair-start-failed", 3);
        }
        return RunCommands();
    }

    int RunControl(const std::wstring& executable, native::NativeBreakpointRequest request, bool suspendedLaunch)
    {
        holdBreakpointExceptions_ = request.holdBreakpointExceptions;
        privateWriteWatch_ = request.writeWatchBytes != 0 && (request.writeWatchPointerExport || request.privateAddress);
        if (suspendedLaunch)
        {
            // 普通EXE使用原调试owner；不继承合作句柄，武装前不得释放创建挂起。
            imageLaunch_ = std::make_unique<native::SuspendedImageLaunch>();
            const auto accepted = imageLaunch_->Start(owner_, std::move(request), executable);
            (void)DrainExceptions(); // 首次hello同样报告实际异常队列/未归档状态，不等客户端输入。
            if (!Emit("hello", {}, V::makeObject({{"targetPid", V::makeUInt(accepted.pid)},
                {"targetCreationFileTime", Count(accepted.processCreationTime)}, {"control", ReportControl(accepted)},
                {"targetMode", Text("launched-suspended-image")}, {"continueProtocol", ContinueProtocol()},
                {"executionArchive", journal_ ? journal_->Describe() : V::makeNull()},
                {"stepProtocol", steps_.Capabilities()}, {"pauseProtocol", pauses_.Capabilities()}})))
            {
                return End("output-lost", 3);
            }
            if (!imageLaunch_->Receipt().initialSuspendReleased)
            {
                return End("suspended-image-launch-failed", 3);
            }
            return RunCommands(); // 后续控制继续使用原事件、停止令牌和恢复账。
        }
        if (request.privateAddress || request.explicitImageAttachment) return BeginControl(request);
        // 子进程不继承控制管道或 console；关闭调试会话按约定继续子进程，不代为终止。
        STARTUPINFOEXW startup{}; // 私有区间模式先等待合作应用初始化指针，再由调试所有者武装。
        startup.StartupInfo.cb = sizeof(STARTUPINFOW);
        PROCESS_INFORMATION created{};
        auto line = L"\"" + executable + L"\"";
        if (request.writeWatchPointerExport || request.executePointerExport) {
            // 私有写入和私有执行都先初始化指针，再由真实Armed回执放行业务。
            launchGate_ = std::make_unique<native::CooperativeBreakpointGate>();
            if (const auto error = launchGate_->Prepare(startup, line)) {
                return LaunchFailed("prepare-private-data-gate", error, 0);
            }
        }
        const DWORD launchFlags = DETACHED_PROCESS | (launchGate_ ? EXTENDED_STARTUPINFO_PRESENT : 0);
        if (!CreateProcessW(executable.c_str(), line.data(), nullptr, nullptr, launchGate_ != nullptr, launchFlags,
                nullptr, nullptr, &startup.StartupInfo, &created)) {
            return LaunchFailed("create-process", GetLastError(), 0);
        }
        const ks::r3::common::UniqueHandle child(created.hProcess);
        const ks::r3::common::UniqueHandle initialThread(created.hThread);
        FILETIME start{}, exit{}, kernel{}, user{};
        if (!GetProcessTimes(child.get(), &start, &exit, &kernel, &user)) {
            return LaunchFailed("query-process-creation", GetLastError(), created.dwProcessId);
        }
        request.target.pid = created.dwProcessId;
        request.target.processCreationTime = (static_cast<std::uint64_t>(start.dwHighDateTime) << 32) | start.dwLowDateTime;
        if (launchGate_) {
            if (const auto error = launchGate_->AwaitReady(child.get())) {
                return LaunchFailed("private-data-target-not-ready", error, created.dwProcessId);
            }
        }
        return BeginControl(request);
    }

    int BeginControl(const native::NativeBreakpointRequest& request)
    {
        if (imageMonitor_) imageMonitor_->Start(GetTickCount64()); // 原Arm前计时；不在后台另起会话或修改预算。
        if (request.selectedStack)
            selectedStackRules_ = Ksword::BehaviorAnalysis::Detection::LoadStackBehaviorRuleDatabase(); // 准入前冻结一次真实规则包。
        const auto accepted = owner_.ArmBreakpoint(request);
        (void)DrainExceptions(); // 已有单owner初次武装后排空，Describe不临时读取规则包。
        if (!Emit("hello", {}, V::makeObject({{"targetPid", V::makeUInt(request.target.pid)},
                {"targetCreationFileTime", Count(request.target.processCreationTime)}, {"control", ReportControl(accepted)},
                   {"targetMode", Text(request.selectedStack ? "attached-selected-stack-address" : request.imageWriteProcess ? "attached-image-process-write" : request.imageWritePages ? "attached-image-page-write" : request.explicitImageAttachment ? "attached-image-execution" :
                       request.privateAddress ? "attached-private-address" : "launched-child")},
                 {"continueProtocol", ContinueProtocol()},
                 {"executionArchive", journal_ ? journal_->Describe() : V::makeNull()},
                    {"stepProtocol", request.selectedStack || imageMonitor_ ? V::makeNull() : steps_.Capabilities()},
                   {"selectedStackProtocol", request.selectedStack ? V::makeObject({{"registration", Text("startup-options")},
                       {"queryMethod", Text("control.stack-watch.query")}, {"saveMethod", Text("control.stack-watch.save")},
                       {"endMethod", Text("control.stack-watch.end")}, {"endIdentity", Text("original-session-and-leaseId")},
                       {"maximumLeaseMs", Count(60000)}, {"actualWriteRange", V::makeNull()},
                       {"semanticObjectAlive", V::makeNull()}}) : V::makeNull()},
                  {"followProtocol", privateWriteWatch_ ? follows_.Capabilities() : V::makeNull()},
                   {"rangeProtocol", request.privateRangeBytes && !request.imageWritePages ? ranges_.Capabilities() : V::makeNull()},
                   {"pauseProtocol", imageMonitor_ ? V::makeNull() : pauses_.Capabilities()}}))) {
            return End("output-lost", 3);
        }
        if (!accepted.breakpoint || accepted.status == native::NativeControlStatus::Rejected) return End("arm-rejected", 3);
        return RunCommands();
    }

    // 统一处理 REPL 和 JSONL；空闲时也推进组武装和清退。
    int RunCommands()
    {
        for (;;) {
            if (!CollectApi()) return End("output-lost", 3);
            const auto input = transport_.Next(true, StackActive() && !stackAnalysis_->request);
            switch (input.kind) {
            case InputKind::Eof: return End("eof", 0);
            case InputKind::Break: return End("ctrl-break", 6);
            case InputKind::OutputLost: return End("output-lost", 3);
            case InputKind::Fatal: return End("input-failed", input.fault.code);
            case InputKind::Tick:
            case InputKind::Line: break;
            }
            // 输入繁忙和空闲时都处理停点。命令分发沿用同一快照，不能绕过对新停点求值。
            std::optional<native::NativeControlResult> observed;
            std::optional<native::OwnedBreakpointGroupResult> pairObserved; // 本轮命令与条件使用同一组快照。
            if (launchGate_ && launchGate_->Waiting()) {
                const auto state = owner_.Query(); // 只有真实武装后才允许初始化完成的合作目标写入。
                if (const auto error = launchGate_->Observe(state)) {
                    return End("private-data-gate-release-failed", 6);
                }
            }
            if (pair_) {
                pairObserved = pair_->Query();
                if (condition_ && !closeRequested_) {
                    if (const char* failure = ApplyPairCondition(*pairObserved)) return End(failure, 6);
                }
            } else if (condition_ && !closeRequested_ && !StackActive() && !apiTask_.valid()) {
                observed = owner_.Query();
                if (const char* failure = ApplyCondition(*observed)) return End(failure, 6);
            }
            const bool archiveOk = apiTask_.valid() || DrainExceptions(); // API在途独占原writer；调试事件线程继续消费。
            if (imageMonitor_ && !closeRequested_) {
                // 有限持续模式只接当前原owner。每Tick最多推进一个已保存的写前/写后事件。
                if (!archiveOk) return End("image-monitor-archive-drain-failed", 6);
                // 已收到输入时先处理取消/查询，不在同一轮抢先放行目标指令。
                // 到期时仍归档当前已持有的真实写停点，Pump在保存后检查时限且绝不再Continue。
                if (input.kind == InputKind::Tick || imageMonitor_->Expired(GetTickCount64())) {
                    const auto current = owner_.Query(); // 不复用命令前可能已过期的投影。
                    std::optional<V> saved; // 原writer/strict正式坐标，输出失败也走原Close。
                    const auto failure = imageMonitor_->Pump(current, owner_, *journal_, identity_, nativeReleaseSequence_, saved);
                    if (saved && !Emit("image-write", {}, V::makeObject({{"saved", std::move(*saved)},
                        {"monitor", imageMonitor_->Describe()}}))) return End("output-lost", 3);
                    if (failure) return End(failure, imageMonitor_->Incomplete() ? 6 : 0);
                    if (imageMonitor_->Expired(GetTickCount64()))
                        return End("image-monitor-duration-elapsed", imageMonitor_->Incomplete() ? 6 : 0);
                    observed.reset(); // 自动Continue改变原事件，不能交命令分发使用旧停点。
                }
            }
            if (input.kind == InputKind::Tick) {
                if (!apiTask_.valid() && !PumpStackAnalysis(archiveOk)) return End("output-lost", 3);
                continue;
            }
            const auto decoded = jsonl_ ? DecodeJsonLine(input.line, RequestProfile::Live) : DecodeReplLine(input.line);
            if (decoded.error) {
                if (!Emit("error", decoded.request.id, FaultJson(decoded.error))) return End("output-lost", 3);
                continue;
            }
            if (decoded.request.method.empty()) continue;
            std::optional<V> closed; // 显式退出成功时携带已确认的清退回执。
            if (const int action = Dispatch(decoded.request, std::move(observed), std::move(pairObserved), closed); action != 0) {
                return closed ? WriteSummary("requested", 0, std::move(*closed), true) : End("output-lost", 3);
            }
        }
    }

    struct ConditionDecision {
        std::uint64_t eventSerial;
        std::string groupId;
        std::uint64_t stateRevision;
        rules::Evaluation evaluation;
        std::optional<native::ReleaseResult> release;
        const char* releaseStage = nullptr;
        std::uint32_t releaseError = 0;
    };

    // 单目标和双目标均只从真实持有的同一冻结快照取字段，不用现场枚举补身份。
    bool VerifiedConditionStop(const native::NativeControlResult& observed) const
    {
        return observed.status == native::NativeControlStatus::Held && observed.breakpointHit && observed.pending &&
            observed.pending->ledgerOwned && observed.group && observed.group->origin &&
            (observed.group->origin->phase == native::StopPhase::ExecutionEnterAttempt ||
                observed.group->origin->phase == native::StopPhase::DataWriteObserved) && observed.responsibility &&
            observed.responsibility->state == native::EventState::Held &&
            observed.responsibility->event == observed.pending->event;
    }

    // 调用方先核验真实停点；输出保留三值，不把缺少的寄存器补成零。
    rules::Evaluation EvaluateCondition(const native::NativeControlResult& observed) const
    {
        return native::EvaluateNativeStopCondition(condition_->predicate, kConditionPhase, observed);
    }

    const char* ApplyCondition(native::NativeControlResult& observed)
    {
        if (observed.status != native::NativeControlStatus::Held) return nullptr;
        // 单步完成或应用异常产生的新停点由调用方决定，不套用原执行断点的条件。
        if (!observed.breakpointHit) return nullptr;
        if (!VerifiedConditionStop(observed)) return "condition-stop-unverified";
        const auto& event = *observed.pending;
        if (lastCondition_ && lastCondition_->eventSerial == event.event.serial) return nullptr;
        const auto evaluation = EvaluateCondition(observed);
        lastCondition_ = ConditionDecision{event.event.serial, observed.group->groupId, observed.group->stateRevision,
            evaluation, std::nullopt};
        if (evaluation.truth == rules::Truth::True) {
            ++conditionTrue_;
            return nullptr;
        }
        if (evaluation.truth == rules::Truth::False) ++conditionFalse_;
        else ++conditionUnknown_;

        // 先通过同一个事件令牌释放，再向控制端投影结果。失败由 End/Close 接手。
        if (nativeReleaseSequence_ == std::numeric_limits<std::uint64_t>::max()) return "condition-release-sequence-exhausted";
        observed = ContinueStop(observed, ++nativeReleaseSequence_);
        if (observed.release && observed.release->receipt) lastCondition_->release = observed.release->receipt->result;
        lastCondition_->releaseStage = observed.stage;
        lastCondition_->releaseError = observed.win32Error;
        if (lastCondition_->release != native::ReleaseResult::Continued ||
            observed.status == native::NativeControlStatus::RecoveryRequired)
            return "condition-release-failed";
        return nullptr;
    }

    struct PairConditionDecision {
        native::OwnedBreakpointGroupToken stop; // 两成员全部持有后才冻结的组令牌。
        JsonArray members; // 启动顺序中的身份、原生代次与各自三值结果。
        bool hold = false; // 任一成员为真时保留整个组；否则整组自动继续。
        bool continued = false; // 原生组确认两份释放均成功后才置位。
    };

    // 部分持有不求值、不释放；完整组按同一表达式逐成员求值且每代只执行一次。
    const char* ApplyPairCondition(native::OwnedBreakpointGroupResult& observed)
    {
        if (!observed.stop) return nullptr;
        if (lastPairCondition_ && lastPairCondition_->stop == *observed.stop) return nullptr;
        PairConditionDecision decision{*observed.stop, {}};
        for (const auto& member : observed.members) {
            if (!member.held || !member.control || !VerifiedConditionStop(*member.control) ||
                member.control->pending->pid != member.pid ||
                member.control->pid != member.pid || member.control->processCreationTime != member.creationFileTime) {
                return "pair-condition-stop-unverified";
            }
            const auto& state = *member.control; // 字段与原生事件都来自此次组快照。
            const auto evaluation = EvaluateCondition(state);
            const auto truth = evaluation.truth;
            decision.hold |= truth == rules::Truth::True;
            if (truth == rules::Truth::True) ++conditionTrue_;
            else if (truth == rules::Truth::False) ++conditionFalse_;
            else ++conditionUnknown_;
            decision.members.push_back(V::makeObject({{"pid", V::makeUInt(member.pid)},
                {"creationFileTime", Count(member.creationFileTime)}, {"groupId", Text(state.group->groupId)},
                {"stateRevision", Count(state.group->stateRevision)}, {"eventSerial", Count(state.pending->event.serial)},
                {"truth", Text(truth == rules::Truth::True ? "true" : truth == rules::Truth::False ? "false" : "unknown")},
                {"evaluationFault", evaluation.fault == rules::EvaluationFault::None ? V::makeNull() :
                    Text(rules::EvaluationFaultId(evaluation.fault))}}));
        }
        lastPairCondition_ = std::move(decision);
        if (lastPairCondition_->hold) return nullptr;
        // 仅提交这次求值冻结的组令牌；组控制器继续核对两份真实原生责任。
        observed = pair_->Continue(lastPairCondition_->stop);
        lastPairCondition_->continued = observed.lastRelease &&
            observed.lastRelease->stop == lastPairCondition_->stop && observed.lastRelease->continued;
        return lastPairCondition_->continued ? nullptr : "pair-condition-release-failed";
    }

    // 组判定与清退回执并列保留，自动继续不占用客户端 continue/N 序号。
    V ReportPair(const native::OwnedBreakpointGroupResult& result) const
    {
        auto report = PairFields(result);
        if (!condition_) return V::makeObject(std::move(report));
        V last = V::makeNull(); // 尚未出现完整停点组时没有判定。
        if (lastPairCondition_) {
            const auto& decision = *lastPairCondition_;
            last = V::makeObject({{"stopId", Text(decision.stop.stopId)},
                {"stateRevision", Count(decision.stop.stateRevision)},
                {"action", Text(decision.hold ? "hold" : "auto-continue")},
                {"continued", V::makeBool(decision.continued)}, {"members", V::makeArray(decision.members)}});
        }
        report.emplace_back("condition", V::makeObject({{"profile", Text(rules::PredicateExpressionProfile)},
            {"expression", Text(condition_->expression)}, {"phase", Text("execution-enter-attempt")},
            {"aggregation", Text("any-true-holds-group")}, {"trueCount", Count(conditionTrue_)},
            {"falseCount", Count(conditionFalse_)}, {"unknownCount", Count(conditionUnknown_)}, {"last", std::move(last)}}));
        return V::makeObject(std::move(report));
    }

    V ReportControl(const native::NativeControlResult& result) const
    {
        auto report = ReportFields(result);
        if (imageMonitor_) report.emplace_back("imageWriteMonitor", imageMonitor_->Describe());
        report.emplace_back("selectedStackWatch", result.selectedStack && journal_ ?
            Ksword::BehaviorAnalysis::NativeSelectedStackDocument(journal_->ProjectId(), *result.selectedStack) : V::makeNull());
        report.emplace_back("selectedStackPendingRecords", Count(result.pendingSelectedStackRecords));
        report.emplace_back("selectedStackStreamIncomplete", V::makeBool(result.selectedStackIncomplete));
        if (result.selectedStack) {
            JsonArray evidence;
            for (const auto& record : result.selectedStackEvidence)
                evidence.push_back(Ksword::BehaviorAnalysis::NativeSelectedStackEvidenceDocument(journal_ ? journal_->ProjectId() : std::string{}, *record));
            report.emplace_back("selectedStackEvidence", V::makeArray(std::move(evidence)));
            report.emplace_back("selectedStackEvidenceIncomplete", V::makeBool(result.selectedStackEvidenceIncomplete));
            report.emplace_back("pendingSelectedStackEvidence", Count(result.pendingSelectedStackEvidence));
        }
        report.emplace_back("selectedStackBehavior", result.selectedStack ?
            Ksword::BehaviorAnalysis::Detection::NativeSelectedStackBehaviorDocument(*result.selectedStack, selectedStackRules_.get()) : V::makeNull());
        if (result.selectedStack && journal_) report.emplace_back("selectedStackArchive", journal_->Describe());
        report.emplace_back("stackAnalysis", StackAnalysisReport());
        report.emplace_back("stackAnalysisProtocol", V::makeObject({
            {"available", V::makeBool(!imageMonitor_ && !pair_ && journal_ && !condition_ && !result.selectedStack)}, {"firstRequestId", Text("stack/1")},
            {"startMethod", Text("control.stack-analysis.start")}, {"queryMethod", Text("control.stack-analysis.query")},
            {"cancelMethod", Text("control.stack-analysis.cancel")}, {"requiresProject", V::makeBool(true)},
            {"maximumWindows", V::makeNull()}, {"retainedAnalyses", V::makeUInt(1)}}));
        if (journal_)
        {
            report.emplace_back("apiCleanup", journal_->DescribeApiCleanup()); // 当前恢复不改写原生clean和首次API失败。
            report.emplace_back("sessionCleanupComplete", V::makeBool(result.clean && journal_->ApiCleanupComplete() &&
                journal_->ExceptionsComplete()));
        }
        report.emplace_back("exceptionArchive", journal_ ? journal_->DescribeExceptions() : unarchivedExceptions_.Describe());
        if (imageLaunch_)
        {
            // 明确记录首次Resume前的真实事实，入口DR0不授予TLS/loader或Agent Ready声明。
            const auto& launch = imageLaunch_->Receipt();
            report.emplace_back("launch", V::makeObject({{"createdSuspended", V::makeBool(launch.createdSuspended)},
                {"ownerAttachedBeforeResume", V::makeBool(launch.ownerAttachedBeforeResume)},
                {"breakpointArmedBeforeResume", V::makeBool(launch.breakpointArmedBeforeResume)},
                {"initialSuspendReleased", V::makeBool(launch.initialSuspendReleased)},
                {"initialThreadId", V::makeUInt(launch.initialThreadId)}, {"entryRva", V::makeUInt(launch.entryRva)},
                {"earliestTlsCovered", V::makeBool(launch.earliestTlsCovered)}, {"apiAgentReady", V::makeNull()},
                {"stage", Text(launch.stage)}, {"win32Error", V::makeUInt(launch.win32Error)}}));
        }
        if (result.step) report.emplace_back("step", steps_.Report(*result.step));
        if (result.executionFollow) report.emplace_back("executionFollow", follows_.Report(*result.executionFollow));
        if (!condition_) return V::makeObject(std::move(report));
        V last = V::makeNull();
        if (const auto& decision = lastCondition_) {
            const auto truth = decision->evaluation.truth;
            const auto fault = decision->evaluation.fault;
            last = V::makeObject({{"groupId", Text(decision->groupId)}, {"stateRevision", Count(decision->stateRevision)},
                {"truth", Text(truth == rules::Truth::True ? "true" : truth == rules::Truth::False ? "false" : "unknown")},
                {"evaluationFault", fault == rules::EvaluationFault::None ? V::makeNull() :
                    Text(rules::EvaluationFaultId(fault))},
                {"action", Text(truth == rules::Truth::True ? "hold" : "auto-continue")},
                {"release", decision->release ? Text(ReleaseState(*decision->release)) : V::makeNull()},
                {"releaseStage", decision->releaseStage ? Text(decision->releaseStage) : V::makeNull()},
                {"win32Error", decision->releaseStage ? V::makeUInt(decision->releaseError) : V::makeNull()}});
        }
        report.emplace_back("condition", V::makeObject({{"profile", Text(rules::PredicateExpressionProfile)},
            {"expression", Text(condition_->expression)}, {"phase", Text("execution-enter-attempt")},
            {"trueCount", Count(conditionTrue_)}, {"falseCount", Count(conditionFalse_)},
            {"unknownCount", Count(conditionUnknown_)}, {"last", std::move(last)}}));
        return V::makeObject(std::move(report));
    }

    native::NativeControlResult ContinueStop(const native::NativeControlResult& current, std::uint64_t sequence,
        native::ExceptionDisposition disposition = native::ExceptionDisposition::Default)
    {
        return owner_.Continue({identity_, current.group->groupId, current.responsibility->stopId,
            current.responsibility->event, ReleaseId(sequence), current.group->stateRevision, disposition});
    }

    bool Emit(std::string_view kind, std::string_view requestId, V result)
    {
        JsonObject frame{{"schemaVersion", V::makeUInt(1)}, {"type", Text(kind)},
            {"session", V::makeObject({{"id", Text(identity_.sessionId)}, {"epoch", Text(identity_.epoch)}})},
            {"streamSequence", Count(sequence_ + 1)}, {"requestId", requestId.empty() ? V::makeNull() : Text(requestId)},
            {"result", std::move(result)}};
        if (!transport_.Send(Ksword::Evidence::WriteJson(V::makeObject(std::move(frame))) + '\n')) return false;
        ++sequence_;
        return true;
    }

    int LaunchFailed(const char* stage, DWORD error, DWORD pid)
    {
        (void)Emit("summary", {}, V::makeObject({{"reason", Text(stage)}, {"win32Error", V::makeUInt(error)},
            {"targetPid", V::makeUInt(pid)}, {"clean", V::makeBool(true)}, {"exitCode", V::makeUInt(3)}}));
        (void)transport_.Finish();
        return 3;
    }

    // 在发终态前观察关闭结果。只有账本确认从未发出原生继续调用才做一次重试。
    native::NativeControlResult CloseAndObserve(bool explicitRetry)
    {
        closeRequested_ = true;
        if (imageMonitor_) imageMonitor_->Stop("closing"); // 清退只能经原Close，不因新Tick重开写窗口。
        if (StackActive()) StopStackAnalysis("stack-analysis-session-closing");
        if (launchGate_) launchGate_->Close(); // 尚未开门时以 EOF 取消目标业务，原生清退仍由 owner 执行。
        if (imageLaunch_) imageLaunch_->CancelUnreleased(); // 未完成启动只撤销自有子进程，不能遗留原始挂起。
        (void)DrainExceptions(explicitRetry); // 只有用户Close解锁一次；EOF/输出丢失仅沿原失败状态收尾。
        const auto deadline = GetTickCount64() + 3000; // 本次命令等待异步清退的上限。
        auto state = owner_.Close(); // 真实拥有者继续处理已登记的原生责任。
        if (imageLaunch_) state = imageLaunch_->Observe(std::move(state));
        bool retried = false; // 自动重试只执行一次，运行中的再次关闭由调用方决定。
        while (!state.clean && GetTickCount64() < deadline) {
            if (state.status == native::NativeControlStatus::RecoveryRequired) {
                if (retried || !state.responsibility || state.responsibility->state != native::EventState::Retryable) {
                    break;
                }
                retried = true;
                state = owner_.Close();
                if (imageLaunch_) state = imageLaunch_->Observe(std::move(state));
                continue;
            }
            Sleep(20);
            state = owner_.Query();
            if (imageLaunch_) state = imageLaunch_->Observe(std::move(state));
            (void)DrainExceptions(false, state.clean && !state.attached); // 只按实际清退状态标记retired。
        }
        (void)DrainExceptions(false, state.clean && !state.attached); // Close立即clean也排空最后继续回执。
        state = owner_.Query(); // 同一缓存快照，反映上述新恢复/ACK记录的真实排空水位。
        if (imageLaunch_) state = imageLaunch_->Observe(std::move(state));
        return state;
    }

    struct CloseReport {
        bool clean; // 由当前模式的原生所有者确认清退。
        V control; // 断开传输前保留真实控制状态。
    };

    V ApiTaskReport() const
    {
        return V::makeObject({{"running", V::makeBool(apiTask_.valid())},
            {"stopRequested", V::makeBool(apiCancel_.load())},
            {"requestId", Text(apiRequestId_)}, {"result", apiReply_},
            {"cleanup", apiTask_.valid() ? V::makeNull() : apiCleanup_}});
    }

    V ActiveApiReport() const
    {
        auto fields = *apiControl_.asObject(); // 启动前冻结的原控制快照，不访问正在使用的writer。
        for (auto& field : fields) {
            if (field.first == "sessionCleanupComplete") field.second = V::makeBool(false);
            if (field.first == "apiCleanup") field.second = V::makeObject({{"complete", V::makeBool(false)}, {"inFlight", V::makeBool(true)}});
        }
        fields.emplace_back("controlSnapshotRole", Text("before-api-capture"));
        fields.emplace_back("apiCaptureTask", ApiTaskReport());
        return V::makeObject(std::move(fields));
    }

    bool CollectApi(bool wait = false)
    {
        if (!apiTask_.valid()) return true;
        if (!wait && apiTask_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return true;
        try {
            auto reply = apiTask_.get(); // join完成后才把原writer归还控制线程。
            apiReply_ = std::move(reply.result);
        } catch (...) {
            apiReply_ = ControlError("api-capture-worker-failed", "Original API receipt and cleanup responsibility are retained");
        }
        apiCleanup_ = journal_->DescribeApiCleanup(); // 原采集回执不变，当前恢复值单独保存。
        return Emit("api-capture-complete", apiRequestId_, apiReply_);
    }

    // 发起清退后有限等待。两目标各自保留责任；显式再次关闭可重试未确认的清退。
    CloseReport CloseControl(bool explicitRetry = false)
    {
        closeRequested_ = true; // 单目标也立即关闭动作准入；API未清时只能查询和显式再次退出。
        apiCancel_.store(true);
        (void)CollectApi(true); // 原采集启动/停止预算仍有限；join后才重试清退及原writer。
        bool apiClean = false; // 只有原API缓存明确确认才允许终态退出。
        std::exception_ptr failure; // 独立清退全部尝试后再把首个异常交回已有终态入口。
        try { apiClean = !journal_ || journal_->RetryApiCleanup(); }
        catch (...) { failure = std::current_exception(); }
        CloseReport closed{false, V::makeNull()}; // 结果投影失败仍保留原native owner。
        try {
        if (!pair_) {
            const auto state = CloseAndObserve(explicitRetry); // 保留旧单目标原生规则，异常失败只显式重试。
            closed = {state.clean && apiClean && (!journal_ || journal_->ExceptionsComplete()), ReportControl(state)};
        }
        else {
        const auto deadline = GetTickCount64() + 3000; // 与单目标关闭等待预算相同。
        closeRequested_ = true; // 关闭重试期间也禁止组条件自动继续。
        auto state = pair_->Close(); // 先向全部已接管成员发出关闭，再等回执。
        while (!state.clean && state.state != native::OwnedBreakpointGroupState::RecoveryRequired &&
            GetTickCount64() < deadline) {
            Sleep(20);
            state = pair_->Query();
        }
        closed = {state.clean && apiClean, ReportPair(state)};
        }
        } catch (...) { if (!failure) failure = std::current_exception(); }
        if (failure) std::rethrow_exception(failure); // API异常不能跳过独立原生清退。
        return closed;
    }

    // 输入或输出已结束时，按实际关闭回执生成终态。
    int End(std::string_view reason, int code)
    {
        if (imageMonitor_) imageMonitor_->Stop(reason); // 在原恢复之前冻结结束原因与未完成写状态。
        CloseReport closed{false, V::makeNull()}; // 投影异常不能让原会话在栈退出时被销毁。
        try
        {
            closed = CloseControl(); // 清退在输出最终回执之前完成一次有界确认。
        }
        catch (...)
        {
            std::cerr << "breakpoint-cleanup-command-failed: original session and writer retained\n";
        }
        while (!closed.clean)
        {
            const auto input = transport_.Next(true); // EOF/输出丢失也保留原writer，只有显式quit触发下一次API尝试。
            (void)DrainExceptions(); // 原退出输入循环仍独立回读队列；失败锁不因Tick或EOF自动解除。
            if (input.kind == InputKind::Line)
            {
                try
                {
                    const auto decoded = jsonl_ ? DecodeJsonLine(input.line, RequestProfile::Live) : DecodeReplLine(input.line);
                    std::optional<V> terminal; // 接收原shutdown入口的全清回执，不建立新控制器。
                    if (decoded.error) (void)Emit("error", decoded.request.id, FaultJson(decoded.error));
                    else if (!decoded.request.method.empty()) (void)Dispatch(decoded.request, {}, {}, terminal);
                    if (terminal) return WriteSummary(reason, code, std::move(*terminal), true);
                }
                catch (...)
                {
                    std::cerr << "breakpoint-cleanup-command-failed: original API session and writer retained\n";
                }
            }
            else if (input.kind != InputKind::Tick) Sleep(100);
        }
        return WriteSummary(reason, code, std::move(closed.control), closed.clean);
    }

    int WriteSummary(std::string_view reason, int code, V control, bool clean)
    {
        if (!code && imageMonitor_ && imageMonitor_->Incomplete()) code = 6;
        if (!code && !clean) code = 6;
        const bool sent = Emit("summary", {}, V::makeObject({{"reason", Text(reason)},
            {"exitCode", V::makeUInt(code)}, {"control", std::move(control)}}));
        return sent && transport_.Finish() ? code : 3;
    }

    static V ControlError(const char* id, const char* message)
    {
        const Fault fault{id, message, std::nullopt, 1, "cli", 0, "breakpoint-control"};
        return FaultJson(fault);
    }

    int Invalid(const Request& request, const char* id, const char* message)
    {
        return Emit("error", request.id, ControlError(id, message)) ? 0 : 3;
    }

    int Dispatch(const Request& request, std::optional<native::NativeControlResult> observed,
          std::optional<native::OwnedBreakpointGroupResult> pairObserved,
          std::optional<V>& closed)
    {
        const auto* args = request.params.asArray();
        const auto* fields = request.params.asObject();
        const bool empty = jsonl_ ? fields && fields->empty() : args && args->empty();
        const auto method = std::string_view(request.method);
        const bool isContinue = method == "continue" || method == "control.continue";
        if (request.session && (request.session->id != identity_.sessionId || request.session->epoch != identity_.epoch))
            return Invalid(request, "wrong-session", "Session identity mismatch");
        if (jsonl_ && !isContinue && request.id.starts_with(native::kSequencedReleasePrefix))
            return Invalid(request, "reserved-request-id", "The continue/ request ID namespace is reserved for continue");
        const bool isStep = method == "step" || method == "control.step";
        const bool isStackStart = method == "stack-analysis" || method == "control.stack-analysis.start";
        const bool isStackQuery = method == "stack-analysis-status" || method == "control.stack-analysis.query";
        const bool isStackCancel = method == "stack-analysis-cancel" || method == "control.stack-analysis.cancel";
        if (jsonl_ && !isStackStart && request.id.starts_with("stack/"))
            return Invalid(request, "reserved-request-id", "The stack/ namespace is reserved for stack analysis start");
        if (jsonl_ && !isStep && request.id.starts_with("step/"))
            return Invalid(request, "reserved-request-id", "The step/ request ID namespace is reserved for step");
        const bool isFollow = method == "execution-follow" || method == "control.execution.follow";
        if (jsonl_ && !isFollow && request.id.starts_with("follow/"))
            return Invalid(request, "reserved-request-id", "The follow/ request ID namespace is reserved for execution follow");
        const bool isRange = method == "execution-range-add" || method == "control.execution.range.add";
        if (jsonl_ && !isRange && request.id.starts_with("range/"))
            return Invalid(request, "reserved-request-id", "The range/ request ID namespace is reserved for range addition");
        const bool isPause = method == "pause" || method == "control.pause";
        if (jsonl_ && !isPause && request.id.starts_with("pause/"))
            return Invalid(request, "reserved-request-id", "The pause/ request ID namespace is reserved for pause");
        const bool apiStop = method == "api-stop" || method == "control.api.stop";
        const bool apiQuery = method == "api-status" || method == "control.api.query";
        if (apiStop || apiQuery) {
            if (!empty || request.expected || (jsonl_ && !request.session))
                return Invalid(request, "invalid-api-control", "Require current session, empty params and no expected");
            if (apiStop) {
                apiCancel_.store(true); // 不关闭native owner、不继续停点。
                if (!apiTask_.valid() && journal_) {
                    journal_->RetryApiCleanup(); // 显式再次stop可恢复同一API责任，不要求关闭native。
                    apiCleanup_ = journal_->DescribeApiCleanup();
                }
            }
            return Emit("response", request.id, ApiTaskReport()) ? 0 : 3;
        }
        if (apiTask_.valid() && method != "status" && method != "control.query" &&
            method != "quit" && method != "controller.shutdown" && method != "help")
            return Invalid(request, "api-capture-active", "API capture owns the writer; use api-status, api-stop, status or quit");
        if (apiTask_.valid() && (method == "status" || method == "control.query") && empty && !request.expected)
            return Emit("response", request.id, ActiveApiReport()) ? 0 : 3;
        if (apiTask_.valid() && method == "help" && empty)
            return Emit("response", request.id, Text("api-status | api-stop | status | quit. API stop preserves the native session; completion reports actual archive and cleanup results.")) ? 0 : 3;
        if ((method == "quit" || method == "controller.shutdown") && empty && !request.expected) {
            if (imageMonitor_) imageMonitor_->Stop("requested");
            auto state = CloseControl(true); // 用户显式quit/shutdown允许原异常事务一次恢复。
            if (!state.clean) {
                return Emit("response", request.id, std::move(state.control)) ? 0 : 3;
            }
            closed = std::move(state.control);
            return 1;
        }
        if ((method == "status" || method == "control.query") && empty && !request.expected) {
            auto status = pair_ ? ReportPair(pairObserved ? *pairObserved : pair_->Query()) :
                ReportControl(observed ? *observed : owner_.Query());
            return Emit("response", request.id, std::move(status)) ? 0 : 3;
        }
        if (imageMonitor_ && method != "help")
            return Invalid(request, "image-monitor-controls-owned", "Continuous image monitoring owns save/continue; use status or quit");
        if (imageMonitor_ && method == "help" && !jsonl_ && empty)
            return Emit("response", {}, Text("status | quit. Continuous image monitoring saves each actual write-before/completed event through the original writer and strict reader before Continue. Unsupported instructions, archive/owner/protection failures stop monitoring and restore through the original Close. No execution or malicious-write conclusion is implied.")) ? 0 : 3;
        const bool stackWatchQuery = method == "stack-watch-status" || method == "control.stack-watch.query";
        const bool stackWatchSave = method == "stack-watch-save" || method == "control.stack-watch.save";
        const bool stackWatchEnd = method == "stack-watch-end" || method == "control.stack-watch.end";
        if (stackWatchQuery || stackWatchSave || stackWatchEnd) {
            if (pair_ || !journal_ || request.expected || (jsonl_ && !request.session))
                return Invalid(request, "selected-stack-session-required", "Requires the original single-target project session; no expected stop token");
            if (!owner_.Query().selectedStack)
                return Invalid(request, "selected-stack-not-registered", "This session has no selected stack address declaration");
            if (stackWatchEnd) {
                std::string lease;
                const auto* key = fields ? request.params.find("leaseId") : nullptr;
                if (!(jsonl_ ? fields && fields->size() == 1 && key && key->tryGetString(lease) :
                    args && args->size() == 1 && (*args)[0].tryGetString(lease)))
                    return Invalid(request, "selected-stack-lease-required", "stack-watch-end LEASE_UUID; JSON params:{leaseId:UUID}");
                const auto state = owner_.EndSelectedStackLease(identity_, lease);
                (void)DrainExceptions();
                const bool rejected = state.status == native::NativeControlStatus::Rejected;
                return Emit(rejected ? "error" : "response", request.id, ReportControl(rejected ? state : owner_.Query())) ? 0 : 3;
            }
            if (!empty) return Invalid(request, "selected-stack-empty-params", "stack-watch-status/save take empty params");
            const bool saved = DrainExceptions(); // 原writer已自动排空，本命令显式要求同一保存回执，不重采。
            return Emit(stackWatchSave && !saved ? "error" : "response", request.id, ReportControl(owner_.Query())) ? 0 : 3;
        }
        if (closeRequested_ && method != "help")
            return Invalid(request, "cleanup-pending", "Original session is closing; use status and quit to retry cleanup");
        if (isStackStart && !pair_ && owner_.Query().selectedStack)
            return Invalid(request, "selected-stack-ordinary-continue-required", "Selected stack address leases use ordinary Continue; per-instruction analysis is unavailable");
        if (isStackStart || isStackQuery || isStackCancel)
            return DispatchStackAnalysis(request, isStackStart, isStackCancel);
        if (StackActive() && method != "help")
            return Invalid(request, "stack-analysis-active", "Use status, stack-analysis-status, stack-analysis-cancel or quit during analysis");
        if (method == "help" && !jsonl_ && empty && !pair_ && owner_.Query().selectedStack)
            return Emit("response", {}, Text("stack-watch-status | stack-watch-save | stack-watch-end LEASE_UUID | status | continue STOP_ID STATE_REVISION | quit. Registration uses explicit --stack-watch-* startup options. Save drains immutable register/observed-write/retire records through the original raw-native writer and exact ACK. Same-value writes are observed with constraintViolated=false. Ordinary Continue retains the finite physical watch; semanticObjectAlive and actualWriteRange remain null. End/quit restore the original owner resources; pending recovery and archive failures remain visible.")) ? 0 : 3;
        if (method == "help" && !jsonl_ && empty && holdBreakpointExceptions_)
            return Emit("response", {}, Text("Ordinary breakpoint exceptions are explicitly Held for this session. continue STOP_ID STATE_REVISION [default|handled|unhandled]; JSONL control.continue params:{} or {exceptionDisposition:default|handled|unhandled}, original session and expected stopId/stateRevision. Default returns this exception to the application. Only stopReason=breakpoint-exception accepts handled/unhandled. Other commands: status | pause PID CREATION_FILETIME | execution-save STOP_ID STATE_REVISION | quit. Breakpoint exceptions are not execution hits; quit restores the original owner resources and returns exceptions unhandled.")) ? 0 : 3;
        if (method == "help" && !jsonl_ && empty)
            return Emit("response", {}, Text("pause PID CREATION_FILETIME | pause-status pause/N | status | continue STOP_ID STATE_REVISION | execution-save STOP_ID STATE_REVISION（显式保存执行或映像页写事实；写前/写后分别保存，不继续） | execution-follow ADDRESS STOP_ID STATE_REVISION | execution-range-add ADDRESS BYTES STOP_ID STATE_REVISION（规范正十进制；仅当前完整NX停点，无固定页数上限，不继续目标） | memory-snapshot BASE BYTES STOP_ID STATE_REVISION | api-capture PID FILETIME DURATION confirm [progress] [capture-progress]（0持续、正数有限毫秒；启动和清退另计；progress/capture-progress为stderr JSONL；api-status查询、api-stop仅停止API，终态另发api-capture-complete） | api-status | api-stop | step into|over-call|out STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME | step-status STEP_REQUEST_ID | step-cancel STEP_REQUEST_ID | stack-analysis STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME（仅单目标--project且无--condition；显式持续原Into，逐窗原归档ACK后推进，遇事实缺口即停） | stack-analysis-status stack/N | stack-analysis-cancel stack/N（原CancelStep恢复后确认，当前停点用原continue/quit恢复） | quit | status 另带 execution 执行观测（execution-enter-attempt / instruction-completed）及stackAnalysis；映像页写仅在breakpoint.imageWrite中报告，不是执行证据。主动暂停沿原owner，等待armedPause.state=held后用当前stop恢复，不产生执行证据。")) ? 0 : 3;
        if (method == "execution-save" || method == "control.execution.save") {
            if (pair_ || !journal_)
                return Invalid(request, "execution-save-unavailable", "Save requires --project in a single-target session and a current execution or image page write observation");
            auto saved = journal_->Save(request, jsonl_, identity_, owner_);
            return Emit(saved.ok ? "response" : "error", request.id, std::move(saved.result)) ? 0 : 3;
        }
        if (method == "memory-snapshot" || method == "control.memory.snapshot") {
            if (pair_ || !journal_)
                return Invalid(request, "memory-snapshot-unavailable", "Snapshot requires --project in a single-target breakpoint session");
            auto captured = journal_->CaptureMemory(request, jsonl_, identity_, owner_);
            return Emit(captured.ok ? "response" : "error", request.id, std::move(captured.result)) ? 0 : 3;
        }
        if (method == "api-capture" || method == "control.api.capture") {
            if (pair_ || !journal_) {
                return Invalid(request, "api-capture-unavailable", "API capture requires --project in a single-target native session");
            }
            if (request.expected || (jsonl_ && !request.session))
                return Invalid(request, "invalid-api-capture", "Require current session and no expected");
            const auto input = PrepareNativeSessionApi(request, jsonl_);
            if (!input.capture) return Emit("error", request.id, input.error) ? 0 : 3;
            apiControl_ = ReportControl(owner_.Query()); // writer仍归主线程时冻结完整状态。
            apiReply_ = V::makeNull();
            apiRequestId_ = request.id;
            apiCancel_.store(false);
            apiTask_ = std::async(std::launch::async, [this, request] {
                return journal_->CaptureApi(request, jsonl_, identity_, owner_, apiCancel_);
            });
            return Emit("response", request.id, ApiTaskReport()) ? 0 : 3;
        }
        if (const auto pause = pauses_.Dispatch(request, jsonl_, !pair_, identity_, owner_); pause.handled)
        {
            return pause.error ? (Emit("error", request.id, FaultJson(pause.error)) ? 0 : 3) :
                (Emit("response", request.id, ReportControl(*pause.control)) ? 0 : 3);
        }
        if (isStep && !pair_ && owner_.Query().stopReason == native::NativeStopReason::ManualPause)
        {
            return Invalid(request, "manual-pause-step-unavailable", "Continue or close the manual interruption; stepping requires an execution or native-step stop");
        }
        if (const auto step = steps_.Dispatch(request, jsonl_, !pair_,
            identity_, owner_, nativeReleaseSequence_); step.handled) {
            return step.error ? (Emit("error", request.id, FaultJson(step.error)) ? 0 : 3) :
                (Emit("response", request.id, ReportControl(*step.control)) ? 0 : 3);
        }
        if (const auto follow = follows_.Dispatch(request, jsonl_, !pair_ && privateWriteWatch_,
            identity_, owner_); follow.handled) {
            // 转换保留原写停点；后续保存只接受原生层提取的真实执行事件。
            return follow.error ? (Emit("error", request.id, FaultJson(follow.error)) ? 0 : 3) :
                (Emit("response", request.id, ReportControl(*follow.control)) ? 0 : 3);
        }
        if (const auto range = ranges_.Dispatch(request, jsonl_, !pair_, identity_, owner_); range.handled)
        {
            return range.error ? (Emit("error", request.id, FaultJson(range.error)) ? 0 : 3) :
                (Emit("response", request.id, ReportControl(*range.control)) ? 0 : 3);
        }
        if (!isContinue)
            return Invalid(request, "unsupported-method", "Use control.query, control.pause, control.pause.query, control.continue, control.execution.save, control.execution.follow, control.execution.range.add, control.memory.snapshot, control.api.capture, control.step, control.step.query, control.step.cancel, control.stack-analysis.start, control.stack-analysis.query, control.stack-analysis.cancel or controller.shutdown");

        std::string stop, revision, dispositionText = "default";
        if (jsonl_) {
            const auto* expected = request.expected ? request.expected->asObject() : nullptr;
            const auto* stopField = request.expected ? request.expected->find("stopId") : nullptr;
            const auto* revField = request.expected ? request.expected->find("stateRevision") : nullptr;
            const auto* disposition = request.params.find("exceptionDisposition");
            if (!request.session || !fields || (disposition ? fields->size() != 1 || !disposition->tryGetString(dispositionText) : !empty) ||
                !expected || expected->size() != 2 || !stopField || !revField ||
                !stopField->tryGetString(stop) || !revField->tryGetString(revision))
                return Invalid(request, "invalid-continue", "Continue requires session and expected stopId/stateRevision");
        } else if (!args || (args->size() != 2 && args->size() != 3) || !(*args)[0].tryGetString(stop) ||
            !(*args)[1].tryGetString(revision) || (args->size() == 3 && !(*args)[2].tryGetString(dispositionText))) {
            return Invalid(request, "invalid-continue", "Usage: continue STOP_ID STATE_REVISION [default|handled|unhandled]");
        }
        const auto disposition = native::ParseExceptionDisposition(dispositionText);
        if (!disposition || (pair_ && *disposition != native::ExceptionDisposition::Default))
            return Invalid(request, "invalid-exception-disposition", "Use default, handled or unhandled; explicit exception disposition requires a single-target breakpoint-exception stop");
        std::uint64_t expectedRevision = 0;
        const auto parsed = std::from_chars(revision.data(), revision.data() + revision.size(), expectedRevision);
        if (stop.empty() || stop.size() > kRequestIdBytes || !expectedRevision ||
            revision != std::to_string(expectedRevision) || parsed.ec != std::errc{})
            return Invalid(request, "invalid-continue", "Invalid stopId or canonical revision");

        // 请求序号的水位不随回执窗口滚动。窗口之外的 ID 永远不能成为新副作用。
        std::uint64_t releaseSequence = 0;
        if (jsonl_) {
            const auto number = native::SequencedReleaseId(request.id);
            if (!number) return Invalid(request, "invalid-continue-request-id", "Continue requestId must be continue/<positive uint64 decimal>");
            releaseSequence = *number;
            if (const auto cached = releases_.find(releaseSequence); cached != releases_.end()) {
                if (cached->second.stop != stop || cached->second.revision != expectedRevision || cached->second.disposition != *disposition)
                    return Invalid(request, "request-id-conflict", "Request ID already identifies another release");
                return Emit(cached->second.type, request.id, cached->second.response) ? 0 : 3;
            }
            if (releaseSequence <= releaseSequenceHighWater_)
                return Invalid(request, "release-replay-expired", "Original continue receipt is outside the retained window; no release was attempted");
            if (releaseSequence - releaseSequenceHighWater_ != 1)
                return Invalid(request, "invalid-continue-sequence", "Continue requires the next consecutive request ID, starting at continue/1");
        }

        bool live = false; // 只有当前令牌确实可用才返回控制回执。
        V report; // 保留模式自己的释放回执，失败也要落到共同的重放窗口。
        if (pair_) {
            const auto result = pair_->Continue({stop, expectedRevision}); // 只允许提交组冻结的两份原生令牌。
            live = result.ledgerResult == native::LedgerResult::Applied;
            if (live) {
                report = ReportPair(result);
            }
        } else {
            const auto current = observed ? std::move(*observed) : owner_.Query(); // 单目标沿用原生当前停点。
            live = current.group && current.responsibility && current.group->stateRevision == expectedRevision &&
                current.responsibility->stopId == stop;
            if (live) {
                // 客户端继续序号与自动继续隔离，原生账本仍接收严格递增的释放序列。
                if ((!jsonl_ && releaseSequenceHighWater_ == std::numeric_limits<std::uint64_t>::max()) ||
                    nativeReleaseSequence_ == std::numeric_limits<std::uint64_t>::max()) {
                    return Invalid(request, "continue-sequence-exhausted", "Native continue IDs are exhausted");
                }
                if (!jsonl_) {
                    releaseSequence = ++releaseSequenceHighWater_;
                }
                report = ReportControl(ContinueStop(current, ++nativeReleaseSequence_, *disposition));
            }
        }
        if (!live) {
            report = ControlError("stale-stop", "Query the active stop before continuing");
        }

        const auto type = live ? "response" : "error"; // 过期令牌不触发本轮释放。
        if (jsonl_) {
            // 对通过形状和序号校验的请求，连 stale-stop 也消费 ID，防止重放日后执行。
            releaseSequenceHighWater_ = releaseSequence;
            releases_.emplace(releaseSequence, SavedRelease{std::move(stop), expectedRevision, *disposition, type, report});
            if (releases_.size() > kReleaseReplayEntries) releases_.erase(releases_.begin());
        }
        return Emit(type, request.id, std::move(report)) ? 0 : 3;
    }

    struct SavedRelease {
        std::string stop;
        std::uint64_t revision;
        native::ExceptionDisposition disposition;
        const char* type;
        V response;
    };
    bool jsonl_;
    native::OwnerIdentity identity_;
    const std::optional<BreakpointCondition> condition_;
    std::optional<ConditionDecision> lastCondition_;
    std::optional<PairConditionDecision> lastPairCondition_; // 最近完整组判定在继续和清退后仍可回读。
    std::uint64_t conditionTrue_ = 0;
    std::uint64_t conditionFalse_ = 0;
    std::uint64_t conditionUnknown_ = 0;
    std::uint64_t nativeReleaseSequence_ = 0;
    BreakpointStepProtocol steps_;
    std::optional<StackAnalysis> stackAnalysis_;
    std::shared_ptr<const Ksword::BehaviorAnalysis::Detection::StackBehaviorRuleDatabase> selectedStackRules_; // 本session只读库及真实加载错误。
    std::uint64_t stackAnalysisHighWater_ = 0;
    BreakpointFollowProtocol follows_;
    BreakpointRangeProtocol ranges_; // 原owner范围事务的独立CLI重放窗口。
    BreakpointPauseProtocol pauses_; // 同一原生附加内的主动暂停及查询入口。
    bool privateWriteWatch_ = false; // 原请求的私有写入口；转换后只开放后续真实执行事件的Step。
    bool holdBreakpointExceptions_ = false;
    std::optional<ImageWriteMonitor> imageMonitor_; // 显式有限持续监控；不改变默认手动映像页写会话。
    std::unique_ptr<native::CooperativeBreakpointGate> launchGate_; // 私有写入/执行共用的指针初始化握手。
    std::unique_ptr<NativeExecutionJournal> journal_; // 晚于原生 owner 销毁，保持整个会话的项目写租约。
    std::atomic_bool apiCancel_{false}; // 本次API专用停止位，不能影响native停点。
    std::future<NativeSessionApiReply> apiTask_; // 单个在途API独占原writer，主循环继续接收停止。
    std::string apiRequestId_;
    V apiControl_ = V::makeObject({});
    V apiReply_ = V::makeNull();
    V apiCleanup_ = V::makeNull();
    Ksword::Evidence::NativeExceptionArchive unarchivedExceptions_; // 无项目仍发布真实coverage和未归档诊断。
    std::uint64_t unarchivedOrdinal_ = 1; // 未归档模式仅满足接口引用，绝不推进或生成坐标。
    std::optional<std::uint64_t> unarchivedPrevious_ = 0; // 未配置writer时保持零水位。
    Transport transport_;
    native::NativeDebugOwner owner_;
    std::unique_ptr<native::SuspendedImageLaunch> imageLaunch_; // 先于原owner销毁，兜住未释放的创建挂起。
    std::unique_ptr<native::OwnedBreakpointGroup> pair_; // 仅显式双目标模式创建组控制器。
    bool closeRequested_ = false; // 清退由拥有者处理，停掉会话中的自动条件继续。
    std::uint64_t sequence_ = 0;
    std::uint64_t releaseSequenceHighWater_ = 0;
    std::map<std::uint64_t, SavedRelease> releases_;
};

int Run(const Args& args)
{
    const bool attached = args.has(L"--pid");
    const bool imageWriteProcess = args.has(L"--image-write-process");
    const bool explicitImageWritePages = args.has(L"--image-write-pages");
    const bool imageWritePages = imageWriteProcess || explicitImageWritePages;
    const bool imageWriteMonitor = args.has(L"--image-write-monitor-ms"); // 显式开启原撤W后端的有限自动归档/继续。
    std::uint64_t imageMonitorMs = 0; // 未选择持续模式保持0，不能改变旧会话默认行为。
    if (imageWriteMonitor) {
        imageMonitorMs = args.integer(L"--image-write-monitor-ms");
        if (!imageWritePages || !args.has(L"--project") || imageMonitorMs > MAXDWORD ||
            args.has(L"--hold-breakpoint-exceptions"))
            throw std::invalid_argument("--image-write-monitor-ms requires --image-write-pages or --image-write-process, --project and 0..4294967295 milliseconds (0 continuous); no held application breakpoint policy");
    }
    const bool imageAttachment = args.has(L"--attach-image"); // 已有实例模块内执行入口，与私有地址选择分开。
    const bool suspendedLaunch = args.has(L"--launch-suspended"); // 显式普通EXE启动，默认PE入口无需导出。
    if (imageWriteProcess && (explicitImageWritePages || !attached || !args.has(L"--creation-filetime") ||
        args.has(L"--address") || args.has(L"--range-bytes") || imageAttachment || suspendedLaunch || args.has(L"--exe") ||
        args.has(L"--module") || args.has(L"--export") || args.has(L"--rva") || args.has(L"--definition") ||
        args.has(L"--watch-write-bytes") || args.has(L"--watch-pointer-export") ||
        args.has(L"--execute-pointer-export") || args.has(L"--cooperative-pair") || args.has(L"--condition")))
        throw std::invalid_argument("--image-write-process requires PID and creation FILETIME only; no page, address, module, execution, data watch, launch, pair or condition selectors");
    if (explicitImageWritePages && (!attached || !args.has(L"--creation-filetime") || !args.has(L"--address") ||
        !args.has(L"--range-bytes") || imageAttachment || suspendedLaunch || args.has(L"--exe") ||
        args.has(L"--module") || args.has(L"--export") || args.has(L"--rva") || args.has(L"--definition") ||
        args.has(L"--watch-write-bytes") || args.has(L"--watch-pointer-export") ||
        args.has(L"--execute-pointer-export") || args.has(L"--cooperative-pair") || args.has(L"--condition")))
    {
        throw std::invalid_argument("--image-write-pages requires PID, creation FILETIME, address and range bytes; no image/module/export/definition, data watch, launch, pair or automatic condition selectors");
    }
    if (suspendedLaunch && (attached || imageAttachment || args.has(L"--module") || args.has(L"--definition") ||
        args.has(L"--watch-write-bytes") || args.has(L"--watch-pointer-export") || args.has(L"--execute-pointer-export") ||
        args.has(L"--cooperative-pair") || args.has(L"--export")))
    {
        throw std::invalid_argument("--launch-suspended requires a plain EXE and optional --rva; no attachment, data watch, export or cooperative selectors");
    }
    const bool definition = args.has(L"--definition"); // 定义从同轮项目sample冻结配置读取，不从历史事件授控制。
    if (definition && (!imageAttachment || !attached || !args.has(L"--project")))
    {
        throw std::invalid_argument("--definition requires --attach-image, --pid and --project");
    }
    const auto executable = attached ? std::wstring{} : args.require(L"--exe");
    auto module = attached ? std::wstring{} : args.get(L"--module", executable);
    const auto input = args.get(L"--input", L"repl");
    if (!args.has(L"--confirm") || args.get(L"--disposition") != L"resume-detach" ||
        (input != L"repl" && input != L"jsonl")) {
        throw std::invalid_argument("Require --confirm, --disposition resume-detach and --input repl|jsonl");
    }
    if (attached) {
        if (!args.has(L"--creation-filetime") || args.has(L"--exe") ||
            args.has(L"--watch-pointer-export") || args.has(L"--execute-pointer-export") || args.has(L"--cooperative-pair"))
            throw std::invalid_argument("Explicit attachment requires PID and creation FILETIME; no EXE/pointer/pair selectors");
        if (imageAttachment)
        {
            module = args.require(L"--module"); // 对已有实例只选择目标已加载模块，不创建进程。
            const auto selectors = static_cast<unsigned>(args.has(L"--rva")) +
                static_cast<unsigned>(args.has(L"--export")) + static_cast<unsigned>(definition);
            if (!AbsoluteImage(module) || selectors != 1 ||
                args.has(L"--address") || args.has(L"--range-bytes") || args.has(L"--watch-write-bytes"))
            {
                throw std::invalid_argument("--attach-image requires an absolute module and exactly one export, RVA or saved definition; no private address or data watch");
            }
        }
        else if ((!imageWriteProcess && !args.has(L"--address")) || args.has(L"--module") || args.has(L"--export") || args.has(L"--rva"))
        {
            throw std::invalid_argument("Private attachment requires --address; use --attach-image for module export/RVA attachment");
        }
    } else if (!AbsoluteImage(executable) || !AbsoluteImage(module) ||
        (!suspendedLaunch && args.has(L"--rva") == args.has(L"--export")) || args.has(L"--address") || args.has(L"--creation-filetime") || imageAttachment) {
        throw std::invalid_argument("Require an explicitly authorized child EXE and exactly one export or RVA");
    }
    const bool cooperativePair = args.has(L"--cooperative-pair"); // 仅接本工具启动的同一合作 EXE 的两个实例。
    if (cooperativePair && (!args.has(L"--export") || args.has(L"--module") ||
        args.has(L"--watch-write-bytes"))) {
        throw std::invalid_argument("Cooperative pair requires one EXE execution export and no module or data watch");
    }
    native::NativeBreakpointRequest request;
    request.holdBreakpointExceptions = args.has(L"--hold-breakpoint-exceptions");
    if (request.holdBreakpointExceptions && (cooperativePair || args.has(L"--tid") || args.has(L"--stack-watch-id")))
        throw std::invalid_argument("--hold-breakpoint-exceptions requires one process-scoped native session; no pair or selected stack watch");
    request.modulePath = std::move(module);
    request.imageWritePages = imageWritePages;
    request.imageWriteProcess = imageWriteProcess;
    request.explicitImageAttachment = imageAttachment;
    request.target.explicitlyAuthorized = true;
    request.target.disposition = native::NativeTargetDisposition::ResumeAndDetach;
    if (attached) {
        request.target.pid = args.u32(L"--pid");
        request.target.processCreationTime = args.integer(L"--creation-filetime");
        if (!imageAttachment && !imageWriteProcess)
        {
            request.privateAddress = args.integer(L"--address"); // 显式地址；imageWritePages决定撤W或原私有执行用途。
        }
        if (args.has(L"--range-bytes"))
        {
            request.privateRangeBytes = args.integer(L"--range-bytes"); // 显式范围，实际映像/私有类型由原生层核验。
        }
        if (!request.target.pid || !request.target.processCreationTime || (!imageAttachment && !imageWriteProcess && !request.privateAddress))
            throw std::invalid_argument("PID, creation FILETIME and the selected address must be nonzero");
    }
    if ((!attached || imageAttachment) && args.has(L"--rva")) {
        const auto rva = args.u32(L"--rva");
        if (!rva) throw std::invalid_argument("Require a nonzero instruction-boundary RVA");
        request.rva = rva;
    } else if ((!attached || imageAttachment) && !definition && !suspendedLaunch) {
        const auto name = args.require(L"--export");
        if (name.empty() || name.size() > 255) throw std::invalid_argument("Invalid PE export name");
        for (const auto character : name) {
            if (character < 0x21 || character > 0x7e) throw std::invalid_argument("Require an ASCII PE export name");
            request.exportName.push_back(static_cast<char>(character));
        }
    }

    // 写关注接受导出或明确私有地址；条件按真实写入事件提供变化字段与冻结寄存器。
    if (args.has(L"--watch-write-bytes")) {
        const auto width = args.u32(L"--watch-write-bytes"); // 真实硬件关注宽度，单位字节。
        if ((width != 1 && width != 2 && width != 4 && width != 8) || args.has(L"--rva") ||
            args.has(L"--module") || request.privateRangeBytes) {
            throw std::invalid_argument("Data write watch requires a width of 1/2/4/8 and no module or RVA");
        }
        request.writeWatchBytes = width;
    }
    const bool selectedStack = args.has(L"--stack-watch-id");
    const bool anyStackOption = selectedStack || args.has(L"--stack-watch-expected") || args.has(L"--stack-watch-lease-ms") ||
        args.has(L"--stack-watch-rsp-min") || args.has(L"--stack-watch-rsp-max") ||
        args.has(L"--stack-watch-object-base") || args.has(L"--stack-watch-object-bytes");
    if (anyStackOption) {
        if (!selectedStack || !attached || !args.has(L"--project") || !request.writeWatchBytes ||
            !args.has(L"--tid") || !args.has(L"--thread-creation-filetime") || args.has(L"--condition") ||
            request.privateRangeBytes || imageAttachment || suspendedLaunch || cooperativePair)
            throw std::invalid_argument("Selected stack watch requires ID, explicit process/thread creation identities, address, hardware width and project; no automatic condition/range/launch");
        native::NativeSelectedStackDeclaration declaration;
        const auto id = args.require(L"--stack-watch-id");
        for (const auto ch : id) {
            if (ch < 0x21 || ch > 0x7e) throw std::invalid_argument("--stack-watch-id requires printable ASCII");
            declaration.declarationId.push_back(static_cast<char>(ch));
        }
        const auto hex = args.require(L"--stack-watch-expected");
        if (hex.size() != request.writeWatchBytes * 2) throw std::invalid_argument("--stack-watch-expected requires exactly width*2 hexadecimal digits in memory byte order");
        const auto nibble = [](wchar_t ch) -> unsigned {
            if (ch >= L'0' && ch <= L'9') return unsigned(ch - L'0');
            if (ch >= L'a' && ch <= L'f') return unsigned(ch - L'a' + 10);
            if (ch >= L'A' && ch <= L'F') return unsigned(ch - L'A' + 10);
            throw std::invalid_argument("Invalid expected byte hex");
        };
        for (std::size_t i = 0; i < hex.size(); i += 2)
            declaration.expected.push_back(static_cast<std::uint8_t>(nibble(hex[i]) * 16 + nibble(hex[i + 1])));
        declaration.leaseMs = args.integer(L"--stack-watch-lease-ms");
        declaration.rspMinimum = args.integer(L"--stack-watch-rsp-min");
        declaration.rspMaximum = args.integer(L"--stack-watch-rsp-max");
        if (args.has(L"--stack-watch-object-base") != args.has(L"--stack-watch-object-bytes"))
            throw std::invalid_argument("Caller object base/bytes must be supplied together");
        if (args.has(L"--stack-watch-object-base")) {
            declaration.objectBase = args.integer(L"--stack-watch-object-base");
            declaration.objectBytes = args.integer(L"--stack-watch-object-bytes");
        }
        request.monitoredTid = args.u32(L"--tid");
        request.monitoredThreadCreation = args.integer(L"--thread-creation-filetime");
        request.selectedStack = std::move(declaration);
    }
    if (!selectedStack && (args.has(L"--tid") || args.has(L"--thread-creation-filetime")))
        throw std::invalid_argument("Breakpoint selected thread arguments require --stack-watch-id");
    if (args.has(L"--watch-pointer-export")) {
        if (!request.writeWatchBytes) {
            throw std::invalid_argument("--watch-pointer-export requires --watch-write-bytes and the EXE's AMD64 pointer data export");
        }
        request.writeWatchPointerExport = true;
    }
    if (args.has(L"--execute-pointer-export")) {
        // 首版仅启动自有合作EXE，沿用唯一原生owner及单目标执行的条件、步进和归档。
        if (request.writeWatchBytes || request.writeWatchPointerExport || cooperativePair ||
            args.has(L"--rva") || args.has(L"--module")) {
            throw std::invalid_argument("--execute-pointer-export requires one EXE pointer data export and no data watch, module, RVA or pair");
        }
        request.executePointerExport = true;
    }
    if (args.has(L"--range-bytes") && (!attached || !request.privateRangeBytes))
    {
        throw std::invalid_argument("--range-bytes requires an explicit address and a nonzero page-aligned range");
    }
    if (explicitImageWritePages && (request.privateAddress % 4096 || request.privateRangeBytes % 4096 ||
        request.privateRangeBytes > UINT64_MAX - request.privateAddress))
        throw std::invalid_argument("--image-write-pages requires a 4096-byte-aligned address and nonzero aligned range without overflow");

    std::optional<BreakpointCondition> condition;
    if (args.has(L"--condition")) condition = PrepareCondition(args.require(L"--condition"));
    if (args.has(L"--sample") && !args.has(L"--project"))
        throw std::invalid_argument("--sample requires --project");
    if (args.has(L"--project") && cooperativePair)
        throw std::invalid_argument("--project requires a single-target breakpoint session");
    std::unique_ptr<NativeExecutionJournal> journal;
    if (args.has(L"--project")) {
        std::string sample;
        if (args.has(L"--sample")) {
            for (const auto ch : args.require(L"--sample")) {
                if (ch > 127) throw std::invalid_argument("--sample must be a canonical UUID");
                sample.push_back(static_cast<char>(ch));
            }
            if (!Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(sample))
                throw std::invalid_argument("--sample must be a canonical UUID");
        }
        journal = std::make_unique<NativeExecutionJournal>();
        if (const auto status = journal->Open(args.require(L"--project"), sample); !status) {
            std::cerr << Ksword::BehaviorAnalysis::ProjectErrorName(status.error) << ": " << status.detail
                << " (" << status.nativeError << ")\n";
            return 3;
        }
        if (definition)
        {
            std::string definitionId; // CLI定义ID仅接受ASCII规范UUID，不经过有损代码页转换。
            for (const auto character : args.require(L"--definition"))
            {
                if (character > 127)
                {
                    throw std::invalid_argument("--definition must be a canonical UUID");
                }
                definitionId.push_back(static_cast<char>(character));
            }
            std::uint32_t rva = 0; // 由冻结定义解析后才提交原native。
            std::optional<Ksword::BehaviorAnalysis::BreakpointCondition> frozenCondition; // 与本轮RVA来自同一冻结修订。
            if (const auto status = journal->ResolveImageDefinition(definitionId, request.modulePath, rva,
                request.imageSha256, frozenCondition); !status)
            {
                std::cerr << Ksword::BehaviorAnalysis::ProjectErrorName(status.error) << ": " << status.detail
                    << " (" << status.nativeError << ")\n";
                return 3;
            }
            if (frozenCondition)
            {
                std::wstring source = args.has(L"--condition") ? args.require(L"--condition") : L"";
                auto predicate = condition ? condition->predicate : rules::PreparedPredicate{}; // 成功才替换实际条件。
                const auto status = Ksword::BehaviorAnalysis::PrepareSampleImageCondition(frozenCondition, source, predicate, kConditionPhase);
                if (!status)
                {
                    throw std::invalid_argument(std::string("--definition condition: ") + status.detail);
                }
                condition = BreakpointCondition{frozenCondition->source, std::move(predicate)};
            }
            request.rva = rva;
        }
    }
    // 归档会话使用真实已提交采样，其余会话保持一次性身份。
    using Ksword::BehaviorAnalysis::ProjectStorage::NewId;
    native::OwnerIdentity id;
    if (!NewId(id.sampleId) || !NewId(id.sessionId) || !NewId(id.epoch) || !NewId(id.backendInstanceId) ||
        !NewId(request.target.requestId)) return 3;
    if (journal) id.sampleId = journal->SampleId();
    return BreakpointSession(input == L"jsonl", id, std::move(condition), cooperativePair, std::move(journal),
        imageWriteMonitor ? std::optional<std::uint64_t>(imageMonitorMs) : std::nullopt)
        .Run(executable, std::move(request), suspendedLaunch);
}
} // namespace

void RegisterBreakpointCommand()
{
    Command command;
    command.path = L"analyze breakpoint session";
    command.syntax = L"KswordCLI.exe analyze breakpoint session (--exe PATH --launch-suspended [--rva RVA] | --exe PATH [--module PATH] (--export NAME | --rva RVA) | --pid PID --creation-filetime N (--image-write-process | --address ADDR [--range-bytes N [--image-write-pages]] | --attach-image --module PATH (--export NAME | --rva RVA | --definition UUID))) --confirm --disposition resume-detach [--input repl|jsonl] [--condition EXPR] [--project PATH [--sample UUID]] [--watch-write-bytes 1|2|4|8 [--watch-pointer-export] | --execute-pointer-export | --cooperative-pair]";
    command.summary = L"Control execution or write breakpoints in an explicitly selected AMD64 process instance.";
    command.syntax += L" [--hold-breakpoint-exceptions]";
    command.syntax += L" [--image-write-monitor-ms 0..4294967295]";
    command.syntax += L" [--tid TID --thread-creation-filetime N --stack-watch-id ID --stack-watch-expected HEX --stack-watch-lease-ms 1..60000 --stack-watch-rsp-min ADDR --stack-watch-rsp-max ADDR [--stack-watch-object-base ADDR --stack-watch-object-bytes N]]";
    // 内置help与实际选择器及正式CLI文档同步。
    command.options = L"The EXE and optional loaded module use absolute DOS paths; module defaults to the EXE. Use an exact PE export or instruction-boundary RVA. --watch-pointer-export resolves an aligned AMD64 pointer data export to one committed writable private interval; the child must acknowledge inherited --ksword-breakpoint-ready and --ksword-breakpoint-gate handles after initializing the pointer and wait for byte '1'. Pointer/region changes retire the binding, with no automatic rebinding or verified allocation generation. Optional --condition uses predicate-expr-v3 at execution entry or data-write observation. Fields: stop.address, stop.exceptionCode, stop.pid, stop.tid, stop.thread.creationFileTime, stop.thread.rip, stop.thread.rax and stop.thread.rsp (u64), stop.firstChance (bool). Registers come from the actual event thread's frozen context; failed collection remains unknown. Write observations also provide stop.data.changedByteMask, stop.data.enrolledAfterStop and stop.data.watchedBytes (u64); execution events leave data fields unknown.";
    command.options += L" Numeric conditions support field-to-field comparisons, parentheses, unary ~ and +, multiplication/division/remainder, addition/subtraction, shifts and bitwise &, ^, | with C# precedence. Parenthesize bitwise expressions before comparison, for example (stop.thread.rax & 0xffu64) == 0u64 and stop.thread.rip >= stop.address. Unsigned overflow wraps; shift counts use their low six bits. Division or remainder by zero returns Unknown with evaluationFault=division-by-zero. Unknown fields are never treated as zero. Legacy v1/v2 profiles remain readable.";
    command.options += L" stop.thread.enrolledAfterStop and stop.thread.enrolledThreads (u64) expose the actual event thread's frozen owner-ledger enrollment sequence and registered-thread count. Zero enrolledAfterStop means enrollment before the first stop; missing or mismatched strong thread identity remains Unknown. A later enrollment does not by itself prove that the thread was newly created. These fields are shared by native single/pair/collection conditions. Live control replies include the same nullable threadEnrollment document as native v4 history; it is diagnostic only and is not part of a stop token.";
    command.options += L" Profile v3 also supports condition ? whenTrue : whenFalse below || precedence, with right association. The condition must be bool and both branches have the same bool/u64 type; the final predicate remains bool. Only the selected branch is evaluated. Unknown conditions return Unknown without reading branches. Example: (stop.firstChance ? stop.thread.rax : stop.thread.rbx) == 0u64. Legacy v1/v2 reject this syntax.";
    command.options += L" Operators &, ^ and | also accept two bool predicates in v3. Both operands are evaluated from left to right; unlike &&/|| these never short-circuit. Mixed bool/u64 operands are rejected. Any evaluated arithmetic or budget fault keeps the final result Unknown.";
    command.options += L" v3 == and != compare two bool fields or predicates, for example stop.firstChance == isKnown(stop.thread.rax). Both operands are evaluated left to right; either Unknown yields Unknown, including two unknown values. Bool ordering and bool/u64 comparisons are rejected; legacy field-to-null tests remain supported.";
    command.options += L" Full frozen AMD64 register fields under stop.thread are eflags, rax, rbx, rcx, rdx, rbp, rsi, rdi, rsp, rip and r8 through r15 (all u64). control.registers reports the same event snapshot; zero is a known value. Manual pause does not collect registers or evaluate breakpoint conditions. Example: (stop.thread.eflags & 0x40u64) != 0u64 && stop.thread.rcx == stop.thread.rdx.";
    command.options += L" Into uses the shared bounded AMD64 instruction decoder for supported memory, arithmetic, branch, near call/return and SSE/AVX encodings. It reads at most one 15-byte instruction and requires an actual TF event for completion. On ordinary hardware-breakpoint owners, explicit Into with complete stack capture also supports REP MOVS/STOS: an owned BS window with verified CPU progress returns iteration-observed while REP is pending, or completed only at its verified final boundary. Manual Step requires another explicit Into with the current stop token for each window. The separate explicit stack-analysis mode schedules those same Into requests for one selected strong thread only, after each original archive ACK, without rewriting registers. Stack string revision 2 retains actual prepare/dispatch/post reads and the observed iteration extent. NX/page advancement still rejects REP. Unknown encodings, POPF, SS changes, privileged transitions and competing debug state are rejected; Out still requires a proven frame or actual RET boundary.";
    command.options += L" Add private execution ranges at the current complete NX stop: REPL execution-range-add ADDRESS BYTES STOP_ID STATE_REVISION; JSONL control.execution.range.add requires params:{address,bytes} as positive decimal strings, exact expected:{stopId,stateRevision}, the live session and consecutive range/N IDs starting at range/1. The original owner retains 128 receipts independently of Continue/Step. New ranges may be disjoint or belong to different allocations; each range must cover committed executable private pages within one allocation. NX ranges have no fixed page limit; address overflow and overlaps are rejected, and allocation or system failures remain visible. hello.rangeProtocol.maximumTotalPages is null. No Continue occurs and the original event and initial binding.address/rangeBytes remain unchanged. binding.executionRanges lists successful ranges; control.executionRange separates added, rollbackComplete, stage and error. Cleanup retains unresolved protection responsibilities.";
    command.options += L" --execute-pointer-export uses the EXE's aligned AMD64 pointer data export to select one committed MEM_PRIVATE EXECUTE/RX/RWX destination. It requires the same Ready/Gate handshake and is exclusive with data watch, module, RVA and pair. The selector is image data; DR0 watches its frozen destination without changing page protection. Pointer or region changes retire the binding without rebinding. Single-target condition, step and project evidence commands remain available.";
    command.options += L" To attach to an existing AMD64 process, use --pid PID --creation-filetime FILETIME --address ADDR instead of --exe/module/export/rva/pointer/pair selectors. The selected address must be committed private memory: EXECUTE/RX/RWX for execution, or aligned RW/RWX for --watch-write-bytes. The default single-address mode uses DR0 without changing protection. No cooperative gate is needed. The original owner enrolls new threads, retains stop tokens and retires the binding if the frozen region changes. Addresses accept decimal or 0x notation. An existing target may execute before the armed receipt; this mode does not claim earliest-start coverage.";
    // 范围模式改变执行权限，必须与默认单地址DR0的说明分开呈现。
    command.options += L" Use the valueless switch --attach-image with --pid, --creation-filetime, an absolute --module path and exactly one --export or --rva to monitor execution in an already running process's loaded image. Do not supply a value after --attach-image. No child process or cooperative handshake is created. The native owner verifies the process instance and executable image site and uses its original DR0, thread enrollment, conditions, step, memory and execution archive paths. This selector excludes private addresses, NX ranges and data write watches. The export is an exact PE export; PDB symbols are not resolved.";
    command.options += L" --exe PATH --launch-suspended [--rva RVA] launches a non-cooperative AMD64 EXE with CREATE_SUSPENDED. Without --rva it uses PE AddressOfEntryPoint. The original NativeDebugOwner must confirm the executable site and thread DR0 enrollment before the single initial suspension is released. No PDB or cooperative marker is required. control.launch separately reports createdSuspended, ownerAttachedBeforeResume, breakpointArmedBeforeResume, initialSuspendReleased, entryRva and initialThreadId; earliestTlsCovered is false and apiAgentReady is null. Entry coverage does not cover earlier TLS/loader execution or imply that ordinary LoadLibrary injection works before first Resume. Startup failure terminates only this newly created, unreleased child and retains cleanup state. Normal entry hits use the existing stop tokens, conditions, Continue, Step and detach paths.";
    command.options += L" Without --image-write-pages, optional --range-bytes selects private NX execution monitoring, exclusive with data watch. Use a 4096-byte-aligned base and a nonzero page-aligned length accepted by the native owner. This temporarily removes execute permission while preserving the original read/write permissions, and restores protection during cleanup. binding.rangeBytes identifies the monitored range; hit.address is the actual instruction address within it. Continue advances the stopped instruction with native TF and rearms NX before releasing peer threads. Unsupported advancement retains the stop and reports its stage.";
    command.options += L" --image-write-pages is a valueless switch for an existing PID plus creation FILETIME, --address and --range-bytes. Base and nonzero length must be 4096-byte aligned without overflow. The original owner admits writable MEM_IMAGE RW/RWX/WRITECOPY/EXECUTE_WRITECOPY pages without protection modifiers and removes only write permission. This is exclusive with private NX monitoring, image/module/export/RVA/definition selectors, hardware watch widths, pointer selectors, launch, pair and --condition. siteKind=image-page-write-before and targetMode=attached-image-page-write identify it. A write AV is Held even for unsupported instructions. imageWrite reports actual sequence, thread identity, instruction/fault/write addresses, nullable before/after bytes, advanceSupported, completed and decodeError. Supported scalar instructions with one memory destination include MOV, integer read-modify-write, XCHG/CMPXCHG/XADD and SETcc. LOCK is accepted only for permitted forms; REP and unsupported encodings stay Held. Continue or supported Into/Over advances one decoded write using the original TF and peer suspension accounts. A new completed Held stop requires actual TF completion, rearmed protection and complete after bytes, including unchanged values. Continue that new stop separately. Pending writes reject Out; page writes create no execution-enter-attempt or instruction-completed evidence. COW requested and observed protections remain distinct; no physical-copy or malicious-write conclusion is inferred. External protection changes and observed unmap/unload revoke coverage; same-address remapping cannot be proven continuous. External/kernel/alias writes, unsupported instructions and cross-core window-free coverage are not guaranteed.";
    command.notes = L"Data write watch requires an aligned writable data export or an explicit private address. --cooperative-pair requires the EXE's execution export and two children that acknowledge inherited Ready/Gate handles. Pair conditions evaluate only a fully held group: any true member holds both; otherwise both auto-continue. REPL: status, continue STOP_ID STATE_REVISION, step into|over-call|out STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME, step-status STEP_REQUEST_ID, step-cancel STEP_REQUEST_ID, quit. Step requires a single-target session and its current frozen originThread; write stops use the actual event thread's current instruction, not the watched data address. JSONL adds control.step, control.step.query and control.step.cancel; independent step/N and continue/N IDs start at 1, with 128 retained receipts. Step modes support known native instructions/frames; unknown instructions or frames are rejected. A new step stop is held without reapplying the breakpoint condition. Shutdown reports confirmed cleanup or keeps the session open if cleanup is unresolved. Native retirement and the first recovery failure are reported independently when recorded.";
    command.notes += L" over-call uses the original owner's DR1 at a decoded CALL return boundary; for a supported non-CALL instruction it performs one real TF step with destination:null and preserves the requested mode. Only such single-instruction TF completion can produce instruction-completed; a CALL return boundary cannot. Qt, Light and execution groups use the same runtime.";
    // 映像页写的内部TF只完成写事务，不能沿用普通Into的执行证据语义。
    command.options += L" Image writes also admit supported SSE/VEX/unmasked-EVEX contiguous stores with actual 16/32/64-byte operands, scalar MOVSS/SD and MOVD/Q, non-temporal stores and CMPXCHG8B/16B. Encoding, direction, alignment and the full registered target range are verified. EVEX disp8 uses its memory tuple scale. before/after retain complete bytes; u64 stop.imageWrite.before/after remain Unknown above 8 bytes while address and width remain available. Masked/scatter and REP writes remain unsupported.";
    command.notes += L" Image page monitoring also supports decoded non-REP single-element MOVS/STOS through its original pre/Continue/post certificate; interrupted or repeated transactions never fabricate completion. Unsupported instructions stop advancement. Protection restoration and each original suspension increment remain owned until verified or the same object exits.";
    command.options += L" --image-write-process selects a process by PID and creation FILETIME; the same native owner selects admissible writable MEM_IMAGE pages. It does not require an address or range and is exclusive with --image-write-pages and other site selectors. Coverage is limited to pages actually admitted and armed; non-writable pages, later protection changes, external/kernel/alias writes and unobserved remapping are not guaranteed. This does not enable active monitoring in API capture.";
    command.options += L" Optional --image-write-monitor-ms 0..4294967295 explicitly enables continuous monitoring (0 until stop/exit, positive finite milliseconds) on --image-write-pages or --image-write-process with --project (and optional --sample). It reuses the same owner, writer and strict reader: each current write-before/completed Held event is saved and verified before exactly one original Continue. stdout type=image-write delivers original saved coordinates and monitor state; control.imageWriteMonitor reports reason, actual counts, pendingWrite and incomplete. The duration begins before Arm; archive and cleanup can exceed it. At expiry a currently owned write stop is saved but no further Continue is submitted; pending completion returns exitCode 6. status/control.query and quit/controller.shutdown remain available; EOF/Ctrl-Break also restore through original Close. Other control commands are unavailable in this mode. Unsupported decode, unexpected Held events, archive/Continue/protection failures end automatic advancement and preserve original recovery responsibilities. Failed archive transactions are never retried by idle ticks; explicit quit can retry original recovery. Keep stdin open for the duration; EOF cancels immediately. Default manual sessions retain explicit saves/continues. No target instrumentation, recompilation, restart or second collector is required.";
    command.options += L" control.clean/nativeResourcesClean report native responsibility release, not exact protection restoration. control.imageWriteRestoration separately reports pageResponsibilitiesComplete, originalRequestMatched and exactOriginalProtectionRestored with each page's frozen original protection and every final Restore attempt (requested, observedBefore, nativeAttempted/nativeSucceeded/nativeError, returnedPrevious, observedAfter/queryError). Final Restore receipts are distinct from each write's open/rearm receipts. MEM_IMAGE request/readback representation matching can be true while exact is false; it does not prove physical COW or guarantee identical protection bits. The retired loader journal preserves the same receipts through the existing raw-native writer and strict execution history/read. Old archives lacking receipts remain unknown. Failed/partial restoration retains original obligations and attempts; process exit or a confirmed missing page can end resource responsibility without proving live exact restoration.";
    command.options += L" Saved definition activation uses --attach-image --module PATH --definition UUID --project PATH, exclusive with --export and --rva. The definition is read from the session sample's frozen settings, not a later project revision. It must be saved, enabled, a nonzero RVA and have a matching module basename. Optional imageSha256 is verified against the actual CREATE_PROCESS/LOAD_DLL event file for the resolved module before DR0 is armed; missing files and mismatches reject activation. control.breakpoint.imageSha256 reports the measured hash. File identity does not authenticate modified runtime image pages. Debug-symbol resolution is not supported. hello.executionArchive.breakpointDefinitionId records the actual source definition. Existing stop tokens are never imported from the project.";
    command.options += L" A saved condition uses condition:{expressionProfile:predicate-expr-v3,source:TEXT}; it is prepared against native stop fields from the frozen sample before attachment. Omit --condition to inherit it, or supply the identical text; conflicting text rejects activation. Old unconditional definitions preserve explicit --condition behavior.";
    command.notes += L" Active single-target owners support REPL pause PID CREATION_FILETIME and pause-status pause/N. JSONL control.pause requires the current session, no expected, params:{targetPid:UInt,targetCreationFileTime:positive-decimal-string} and consecutive independent pause/N IDs (128 receipts). control.pause.query takes params:{requestId:pause/N} with an ordinary query ID. Acceptance means pending; armedPause.state=held and stopReason=manual-pause identify an actual interruption. Real target hits can preempt the interruption and retain their original identity. Continue uses the current exact stop token; manual pauses do not apply the breakpoint condition, create execution evidence or enable stepping on the interrupt helper. The original owner retains all breakpoint and page recovery responsibilities.";
    command.options += L" Selected stack address declaration: use --pid/--creation-filetime/--address/--watch-write-bytes plus --tid TID --thread-creation-filetime N --stack-watch-id ID --stack-watch-expected HEX --stack-watch-lease-ms MS --stack-watch-rsp-min ADDR --stack-watch-rsp-max ADDR and --project PATH. Width is aligned 1/2/4/8 bytes. Expected is exactly width*2 hex digits in memory byte order, frozen before DR0 installation and compared with a complete actual baseline. ID is nonempty printable ASCII, at most 128 bytes; lease is 1..60000ms. RSP bounds are inclusive, nonzero, physically within the strong thread's NT_TIB stack, and maximum must not exceed the watched address. Optional --stack-watch-object-base/--stack-watch-object-bytes must be supplied together and only declare a caller business boundary within the physical stack. No DIA/PDB/compiler object inference is used. This mode requires one attached AMD64 target and excludes automatic condition, launch, pair, ranges and per-instruction analysis. Only the selected strong thread receives DR0; peer threads remain in the original stop/recovery scope.";
    command.notes += L" Selected stack sessions support REPL stack-watch-status, stack-watch-save, stack-watch-end LEASE_UUID; JSONL control.stack-watch.query/save use empty params and control.stack-watch.end uses params:{leaseId:UUID}. All JSONL methods require the original session id/epoch and no expected stop token. Startup options register once per owner; no lease reuse or automatic rebinding. Original status/Continue/quit still apply. Immutable register/observed-write/retire facts drain automatically through the original project raw-native writer, strict readback and exact owner/lease/sequence ACK; stack-watch-save requests the same drain explicitly. Same-value writes remain observed with constraintViolated=false; a complete qualified after read differing from declared expected gives true, and unavailable qualification/read gives null. Actual instruction write range, C++ semantic object life, actual overflow and writes by other threads remain null. Ordinary Continue retains the finite physical watch without reviving CALL frame certification. The owner thread wakes to retire at the deadline even while Held; exit, changed physical bounds, observed RSP outside the conservative window, lost debug/mapping qualification, read/resource failure and explicit end/quit revoke qualification and retain original recovery debts. Historical native-selected-stack-watch-v1 records never grant live control.";
    command.notes += L" selectedStackEvidence contains independently sequenced native-selected-stack-evidence-v1 recovery/ack/complete records from the original operations. Recovery freezes DR0..3/DR6/DR7 backup, before, submitted and optional actual readback; missing readback/match remains null. Peer rows report only this owner's suspend increments/releases, actual ResumeThread return or null, and remaining responsibility. Exact ACK echoes follow formal strict persistence and the original ACK return, pinning the complete original record and ordinal/SHA/flushed boundary; same-key retries replay the receipt. selectedStackArchive.selectedStackEvidenceArchive.records supplies strict delivery coordinates. retire.recoveryPending is immutable; cleanupComplete is a later separate fact. Shutdown retains the writer while evidence is pending, incomplete or failed.";
    command.runStreaming = Run;
    command.options += L" --hold-breakpoint-exceptions is a valueless explicit opt-in for this single process session. After original attach/loader completion, ordinary STATUS_BREAKPOINT events from tracked non-helper threads become separate Held stops with stopReason=breakpoint-exception and their own event/stop/revision. Internal attach/interrupt/entry/DR/NX/TF responsibilities retain their original handling. No execution hit or start IP is inferred. REPL: continue STOP_ID STATE_REVISION [default|handled|unhandled]. JSONL control.continue accepts params:{} or params:{exceptionDisposition:default|handled|unhandled} plus the unchanged current session and expected:{stopId,stateRevision}. Default and unhandled return the ordinary exception to the application; handled explicitly uses DBG_CONTINUE. Explicit dispositions on any other stop reject. Disposition participates in request replay conflicts; duplicate requests never call ContinueDebugEvent twice. Without the switch, ordinary external breakpoints retain their original NOT_HANDLED behavior. Close/EOF/cancellation keep the original recovery path and do not implicitly handle an external exception. Both handled/unhandled actual BOOL and original error are archived as same-event native-exception-continuation-v1; failed Continue retains recovery responsibility, and successful handling does not prove application recovery or execution.";
    // 原status/quit承担恢复，不增加替代控制器或自动清退轮询。
    command.notes += L" Same-sample API cleanup retains the original capture session and writer until confirmed. status/control.query reports apiCleanup and sessionCleanupComplete independently of the frozen first capture/archive result. While closing, only queries/help and explicit quit/controller.shutdown retries are accepted; EOF, output loss and idle ticks do not retry API cleanup or start replacement capture. Recovery never appends late packets to a sealed archive.";
    command.notes += L" Single-owner sessions independently drain native exception facts and continuation receipts during idle polling and before/after Close. With --project, they use the original raw-native writer and ordinal: prepare one frozen transaction, flush and verify the full record, advance the chain once, then acknowledge the exact original queue key. Prepare/write/acknowledgement failures retain pending state and block execution-save from occupying that ordinal; only explicit quit/controller.shutdown retries unlock one attempt. ACK retry reuses the saved coordinates. exceptionArchive reports coverage and archive status independently of native clean; without a project it explicitly reports not archived and does not acknowledge records.";
    command.notes += L" Nonzero breakpoint.memoryType and executionRanges[].memoryType report the actual Windows MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE value as an unsigned integer. Missing/zero retains legacy semantics; explicitPrivateAddress continues to identify the original selector and does not establish the memory type.";
    command.options += L" Optional --project opens an existing project with an exclusive writer lease for this entire single-target session; --sample reuses a committed sample, otherwise creates one from the current revision. Startup verifies the complete raw-native chain before launching or attaching. Write sessions support held memory snapshots and same-sample API capture; execution-save requires an actual execution observation or an owned image page write observation.";
    command.notes += L" In default manual sessions, REPL execution-save STOP_ID STATE_REVISION / JSONL control.execution.save saves the current owned execution or image page write observation without continuing. JSONL requires the current session, empty params and exact expected stopId/stateRevision. Repeated saves of the same native event return its original coordinates. Any write/readback failure blocks further appends and retains written/flushed receipts. Read history with analyze execution read. Image writes use native-image-write-v1 in the same raw-native lane and writer, separate from native-execution-v1..v5. Save before advancing, then save the completed Held event separately; write.sequence links the transaction while each event retains its own identities and stop. The explicit --image-write-monitor-ms mode schedules these same saves and continues automatically. Neither mode reconstructs an unsaved earlier stop or unknown bytes; execution associations and site drafts exclude image write documents.";
    command.notes += L" Project sessions also provide REPL memory-snapshot BASE BYTES STOP_ID STATE_REVISION and JSONL control.memory.snapshot with params:{base,bytes} as canonical positive decimal strings and exact expected stopId/stateRevision. The same live owner must hold a complete stop before and after the read. No continue is issued. Each explicit read stores a new raw-memory segment (no fixed page quota; at most 4096 segments per sample), preserving readContext, actual bytes, SHA-256 and gaps. Response exitCode 6 means an incomplete range or changed stop; the session remains open. Memory write/readback failure blocks only raw-memory. Read/export with analyze memory read/export.";
    command.notes += L" breakpoint.imageExecution uses the same exact-image binding document as raw-native history: bindingRevision, frozen mapping/protection, thread scope, entryBytes and mappingContinuity=visible-attributes-only. An exact conversion reports siteKind=image-exact-address-execution; ordinary module/RVA bindings keep image-execution. These read-only fields do not grant control authority.";
    // 原写事实不因同Held转换而消失；该字段不能解释为新执行停点或再次写入。
    command.notes += L" When an image-write stop is converted while Held, breakpoint.imageWritePages becomes false and siteKind describes the actual execution binding, while breakpoint.imageWrite retains that stop's original write observation. The retained observation is not an execution hit or a new write; a later stop carries only its own observation.";
    command.notes += L" breakpoint.debugConflict retains the original rejected thread's TID/creation time, DR0..DR3/DR6/DR7 and EFlags, with hardwareSlotsEnabled/trapFlagSet. It identifies the observed reason for competing-thread-debug-state without clearing registers, retrying admission or attributing the state to a particular debugger.";
    command.notes += L" Same-sample API capture: REPL api-capture PID FILETIME DURATION confirm [progress] [capture-progress]; JSONL control.api.capture requires the current session, no expected, and params:{sourcePid:UInt,sourceCreationFileTime:decimal-string,durationMs:UInt,confirm:true} with optional startupProgress:bool and captureProgress:bool. The progress option writes original startup stages; capture-progress selects committed checkpoint/rule/candidate snapshots, using the same bounded stderr JSONL queue. Both may be combined; final captureProgress reports delivery separately. stdout emits the immediate running response and a separate terminal event. Source must differ from the native target. Duration is 0..4294967295 milliseconds after Ready: 0 continues until explicit stop or source exit; positive values are finite. Startup and stop/drain timeouts remain independently finite. Capture returns a running receipt; type=api-capture-complete publishes the original terminal result. REPL api-status/api-stop and JSONL control.api.query/control.api.stop use empty params, current session and no expected. Stop only requests API cancellation; it never closes native control. During capture status includes the frozen native control snapshot plus apiCaptureTask; other writer/control mutations are rejected until the API worker joins. Zero-duration never sets completedInterval=true. The independent debug thread retains any owned stop; API shutdown never continues or closes native control. Reuses the original project writer/sample, without Agent ETW; raw or checkpoints directory already present, including empty or damaged content, rejects capture. Response exitCode, capture, archive prefix, rule SHA, transfer counts and cleanup are independent. Explicitly use execution-save afterwards; no native event is saved automatically. Same-sample storage does not authenticate sources or establish causality.";
    command.notes += L" Private write-to-execution follow: REPL execution-follow ADDRESS STOP_ID STATE_REVISION; JSONL control.execution.follow requires the current session, exactly params:{address:positive-decimal-string}, exact expected:{stopId,stateRevision}, and independent consecutive follow/N IDs starting at follow/1 (128 retained receipts). Use a single-target private write watch and query breakpoint.privateExecutionFollowAvailable with the current complete write stop; confirm the exact original address, originally at the start of an RWX private region. The same owner verifies every live thread and rolls back failed conversion. The operation changes the same-address watch to execution without Continue or Step or changing page protection; the original held hit remains a write observation. hello.followProtocol describes the protocol; control.executionFollow reports converted, rollbackComplete, stage and native error. Continue explicitly with the current stop only after inspecting the result. Old validation does not cover this entry.";
    command.notes += L" Continuous selected-thread stack analysis is explicit and requires a single-target --project session without --condition. REPL: stack-analysis STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME; stack-analysis-status stack/N; stack-analysis-cancel stack/N. JSONL: control.stack-analysis.start with consecutive independent stack/N IDs, params:{threadId,tid:UInt,threadCreationFileTime:positive-decimal-string}, the live session and exact expected:{stopId,stateRevision}; control.stack-analysis.query/cancel use ordinary request IDs, the live session, params:{requestId:stack/N}, and no expected. Only the most recent analysis is retained; expired IDs never execute again. A repeated matching start ID returns current state without another Step. Each window uses the original NativeDebugOwner Into with its current strong origin thread and full stop certificate, then the original writer/strict readback/exact queue ACK. stdout stack-analysis-record delivers that same archived behaviorAnalysis and original ordinal/SHA before the next window; stack-analysis reports termination. No second owner/runtime/collector, instruction emulator, automatic ordinary Continue, business step limit or all-thread permanent stepping is introduced. Unsupported decoding may reject Prepare; an optional capture or completion gap found after an actual Into also ends this analysis immediately after preserving its original record. This is a supported-instruction scope, with temporary peer suspension, per-step capture/restore, archive IO and polling overhead; external writers, earlier unobserved CALLs, stack switches and unsupported instructions are not covered. Native stack write widths and CALL frame lifetimes remain authoritative. Cancelling stops further submissions and uses the original CancelStep if one is in flight; it waits for actual resource restoration and archive ACK, including a completion/cancel race. A clean held boundary remains available for explicit Continue or quit. Recovery failure invokes the original Close path and retains unresolved owner/writer state for status and explicit quit retries. EOF/output loss/shutdown also use original cleanup. While active, only query/help/cancel/shutdown are accepted. An analysis has no fixed instruction/window count; real resource, sequence, output-capacity or archive failure terminates it visibly. elapsedWallMs is measured session wall time, not a slowdown ratio or latency guarantee; throughput and CPU overhead have not been measured.";
    command.notes += L" New records may include facts.slotObservation revision 1: complete prepare/dispatch/post reads of all original CALL slots, independent of the ISA effect result. An effect-subset Unsupported remains Unsupported; the next original Into is eligible only after a restored certified window, complete slot capture and the same strict archive/exact ACK. After a semantic lifetime gap, retained addresses are historical snapshots with lifetimeCertified=false, never live frames or writer attribution. A new certified CALL can establish a new frame. Content equality does not prove no intervening write; a difference does not prove writer, maliciousness or mapping generation. Length-decoder and TF-safety rejections still stop before execution; exceptions, new-thread/control events, mapping changes, uncontrolled Continue, read/resource failure and lost continuity revoke observation eligibility. Snapshot failure also stops analysis when ISA effects succeeded. Cancellation and original cleanup obligations are unchanged.";
    command.notes += L" behaviorAnalysisRevision=3 also analyzes every original slotObservation endpoint independently of ISA support. saved-address-content-changed reports complete dispatch/post byte differences; return-slot-content-changed additionally requires the original certified CALL lifetime. Historical addresses remain historical. Equal endpoints do not prove no intervening write. These facts do not populate slotWrites, prove an executed write instruction, writer, maliciousness or OS mapping generation, or expand continuing-control qualification. Read captured behaviorAnalysis online and with execution read/history; --current-stack-rules analyzes verified historical slot observations through the same production rules.";
    addCommand(std::move(command));
}

} // namespace ks::cli::behavior_analysis
