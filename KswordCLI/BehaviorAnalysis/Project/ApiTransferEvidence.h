#pragma once

#include "../../../shared/ApiTransferHandoffProtocol.h"
#include "../../../shared/evidence/ApiInjectionFields.h"

namespace Ksword::BehaviorAnalysis {

// 四类原返回的共同身份投影；不是新wire协议，也不补造原字段缺失值。
struct ApiTransferTargetThread {
    std::uint64_t actorCreationFileTime = 0; // 原包来源进程代次。
    std::uint64_t targetPid = 0; // 原句柄核验的目标进程。
    std::uint64_t targetCreationFileTime = 0; // 目标进程代次。
    std::uint64_t targetTid = 0; // 真实目标线程，不是原包头来源线程。
    std::uint64_t targetThreadCreationFileTime = 0; // 目标线程代次。
    std::uint64_t address = 0; // 请求入口或恢复前读取的IP。
    bool complete = false; // 各协议独立核验的身份、稳定性和地址有效位齐全。
    bool identityComplete = false; // 观察准入只需原包双强目标；缺IP不等于缺线程身份。
};

// 仅投影既有创建/APC/Context/Resume原包，不消费归档或取得继续停点的权限。
struct ApiTransferThreadReturn {
    ks::winapi_monitor::TransferHandoffKind kind = ks::winapi_monitor::TransferHandoffKind::ThreadCreate; // 原API对应的既有交接种类。
    std::optional<ApiTransferTargetThread> fields; // 解码失败保持空，原调用结果保持Unknown。
    // Succeeded仅表示原API成功/接受请求，不证明创建线程运行、APC投递或Context已应用。
    Evidence::ApiInjectionOutcome outcome = Evidence::ApiInjectionOutcome::Unknown;
    bool executionEligible = false; // Resume还须AMD64且实际返回旧挂起计数为1。
    std::uint64_t enterQpc = 0; // 原调用实际进入QPC；同步handoff等待不算API已经进入。
    std::uint64_t returnQpc = 0; // 原包API返回后的同机QPC，仅核新准入时序，不冒充目的执行时间。
};

// 非上述原API（包括同operationId的TransferHandoff诊断包）返回nullopt。
// 真正的原API包即使协议缺失/损坏仍返回Unknown，由原关联器保留未知及冲突。
std::optional<ApiTransferThreadReturn> ReadApiTransferThreadReturn(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept;

// 同一原返回包的只观察投影；不要求IP、最后一次Resume或可执行ABI，也不授予执行关联资格。
std::optional<ApiTransferTargetThread> ReadApiTransferObservationTarget(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t sourceCreation) noexcept;

enum class ApiProcessObservationKind { SectionMap, MemoryWrite };
struct ApiProcessObservationTarget {
    std::uint32_t pid = 0;
    std::uint64_t creation = 0;
    ApiProcessObservationKind kind = ApiProcessObservationKind::SectionMap;
};
// 原成功跨进程映射或已确认非零完成前缀的写入；只发现目的实例，不推测线程或执行。
std::optional<ApiProcessObservationTarget> ReadApiProcessObservationTarget(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t sourceCreation) noexcept;

// 对同一原调用、目标入口及返回线程核验强身份；成功/可关联资格由调用方单独检查。
bool ApiTransferThreadIdentityMatches(DWORD sourcePid, std::uint64_t sourceCreation,
    const ks::winapi_monitor::TransferHandoffRequest& request,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    const ApiTransferThreadReturn& returned) noexcept;

} // namespace Ksword::BehaviorAnalysis
