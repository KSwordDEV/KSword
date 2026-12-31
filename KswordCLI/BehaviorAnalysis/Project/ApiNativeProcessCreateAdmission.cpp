#include "ApiNativeProcessCreateAdmission.h"

namespace Ksword::BehaviorAnalysis {
namespace {

// 输入一份完整ANPC1，输出全部成员的只读引用元组；仅用于同步比较，不保留跨对象借用。
// 逐成员比较不依赖结构填充字节，也不经JSON字符串或浮点数丢失原始位模式。
auto FieldValues(const Evidence::ApiNativeProcessCreateFieldsV1& fields) noexcept
{
    return std::tie(
        fields.magic, fields.version, fields.size, fields.flags,
        fields.operation, fields.architecture, fields.ntStatus,
        fields.processFlags, fields.threadFlags, fields.parentSource,
        fields.creatorPid, fields.creatorTid, fields.targetPid, fields.targetTid,
        fields.parentPid, fields.inheritedParentPid,
        fields.processDesiredAccess, fields.threadDesiredAccess,
        fields.processOutputState, fields.threadOutputState,
        fields.processOutputException, fields.threadOutputException,
        // parent读取和PBI状态也是原事实；不能因不参与kind7而忽略重复包中的矛盾。
        fields.parentReadError, fields.inheritedParentQueryStatus,
        fields.operationId, fields.requestedUtc, fields.enterQpc, fields.returnQpc,
        fields.creatorCreationFileTime, fields.creatorThreadCreationFileTime,
        fields.targetCreationFileTime, fields.targetThreadCreationFileTime,
        fields.parentCreationFileTime,
        fields.outputProcessHandle, fields.outputThreadHandle, fields.inputParentHandle,
        fields.processOutputAddress, fields.threadOutputAddress, fields.attributeListAddress,
        fields.inheritObjectTable, fields.reserved);
}

} // namespace

// 输入已认证来源参数和完整原包；严格读侧先决定合法性，再按强来源/操作号更新唯一历史。
bool ApiNativeProcessCreateAdmissions::Observe(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    std::uint32_t sourcePid, std::uint64_t processCreation, std::uint64_t sourceSession,
    ApiNativeProcessCreateTiming timing)
{
    const auto fields = Evidence::ReadApiNativeProcessCreateFields(packet); // 同包身份、原NT返回及格式的唯一严格读侧。
    if (!fields || !sourcePid || !processCreation || !sourceSession ||
        packet.pid != sourcePid || packet.sessionIdentity != sourceSession ||
        !(fields->flags & Evidence::NativeCreateCreatorProcess) ||
        fields->creatorPid != sourcePid || fields->creatorCreationFileTime != processCreation)
    {
        return false; // 不把未知creator代次、错来源或错会话的包绑定到认证来源。
    }

    const Key key{sourcePid, processCreation, fields->operationId}; // 请求先到或包先到均使用同一关联键。
    const auto previous = observations_.find(key); // 已有观察只作比较，不覆盖首次原值。
    if (previous != observations_.end())
    {
        // Even identical copies cannot attribute an observer time to one
        // archived sequence. Keep the original idempotence/conflict verdict.
        previous->second.timing = {};
        if (previous->second.sourceSession != sourceSession ||
            FieldValues(previous->second.fields) != FieldValues(*fields))
        {
            previous->second.conflict = true; // 合法正文或会话冲突永久保留，不被后续原值重发恢复。
        }
        return !previous->second.conflict;
    }

    // 无固定条数淘汰；emplace的资源失败直接交原worker，不能伪装成成功缓存或删除旧证据。
    observations_.emplace(key, ApiNativeProcessCreateObservation{*fields, sourceSession, false, packet.timestamp100ns, timing});
    return true;
}

bool ApiNativeProcessCreateTimingMatches(const ApiNativeProcessCreateObservation& observation,
    const ks::winapi_monitor::ApiMonitorEventPacket& archivedPacket) noexcept
{
    if (observation.conflict || !observation.sourceSession || archivedPacket.sessionIdentity != observation.sourceSession ||
        !observation.reportTimestamp100ns || observation.reportTimestamp100ns != archivedPacket.timestamp100ns)
        return false;
    const auto fields = Evidence::ReadApiNativeProcessCreateFields(archivedPacket);
    return fields && FieldValues(*fields) == FieldValues(observation.fields);
}

// 输入来源强实例和原操作号，输出可空的首次原观察；冲突标记由调用方一并读取。
const ApiNativeProcessCreateObservation* ApiNativeProcessCreateAdmissions::Find(std::uint32_t sourcePid,
    std::uint64_t processCreation, std::uint64_t operationId) const noexcept
{
    const auto found = observations_.find(Key{sourcePid, processCreation, operationId}); // 精确键，不扫描或猜目标。
    return found == observations_.end() ? nullptr : &found->second;
}

// 输入两份纯值，核对kind7身份、原调用编号/UTC及逐API的NT挂起转换；返回true也不产生准入动作。
bool ApiNativeProcessCreateRequestMatches(const ApiNativeProcessCreateObservation& observation,
    std::uint32_t sourcePid, const ks::winapi_monitor::TransferHandoffRequest& request) noexcept
{
    namespace monitor = ks::winapi_monitor;
    namespace evidence = Ksword::Evidence;
    const auto& fields = observation.fields; // 首次严格ANPC1原值，不按当前PID或线程状态补事实。
    constexpr auto required = evidence::NativeCreateCreatorProcess | evidence::NativeCreateCreatorThread |
        evidence::NativeCreateTargetProcess | evidence::NativeCreateRequestedUtc; // 与生产kind7构造相同的必要事实。
    if (observation.conflict || !observation.sourceSession || !sourcePid ||
        evidence::ApiNativeProcessCreateCallOutcome(fields) != evidence::ApiNativeProcessCreateOutcome::Succeeded ||
        (fields.flags & required) != required || fields.targetPid <= 4 ||
        request.size != sizeof(request) || (request.version != monitor::kTransferHandoffVersion && request.version != 10 && request.version != 6) ||
        request.kind != static_cast<DWORD>(monitor::TransferHandoffKind::ProcessCreate) ||
        request.address || request.reserved ||
        ((fields.flags & evidence::NativeCreateMonitorSuspended) != 0) != monitor::monitorSuspendedProcessCreate(request) ||
        (request.reservedV6 && !monitor::monitorSuspendedProcessCreate(request)))
    {
        return false; // 失败/未知原返回、矛盾或其它请求类型都不能进入匹配。
    }

    // creator是认证来源；请求parent及子进程继承parent均不能替代creator或初始线程。
    if (fields.creatorPid != sourcePid || request.sourceCreation != fields.creatorCreationFileTime ||
        request.sourceTid != fields.creatorTid || request.sourceThreadCreation != fields.creatorThreadCreationFileTime ||
        request.targetPid != fields.targetPid || request.targetCreation != fields.targetCreationFileTime ||
        request.operationId != fields.operationId || request.requestedUtc != fields.requestedUtc)
    {
        return false;
    }

    const bool hasInitialThread = (fields.flags & evidence::NativeCreateTargetThread) != 0; // 仅独立有效位授予线程身份。
    const auto targetTid = hasInitialThread ? fields.targetTid : std::uint32_t{0}; // 缺强线程或ProcessEx必须为零。
    const auto targetThreadCreation = hasInitialThread ? fields.targetThreadCreationFileTime : std::uint64_t{0}; // 与TID配对。
    if (request.targetTid != targetTid || request.targetThreadCreation != targetThreadCreation)
    {
        return false; // 普通UserProcess有强初始线程时也必须精确携带，不可任意省略。
    }

    // 共享转换器核对operation及原NT线程挂起位：仅成功UserProcess+强初始线程+NT位1输出语义4。
    // 普通创建、缺强线程或ProcessEx都必须known=0/flags=0，不位拷NT flags，也不允许额外Win32位。
    const auto cold = evidence::ApiNativeProcessCreateColdFlags(fields); // 纯值复用生产判据，不调用原Agent构造器。
    return request.creationFlagsKnown == (cold ? 1u : 0u) &&
        request.creationFlags == cold.value_or(0u);
}

} // namespace Ksword::BehaviorAnalysis
