#include "BehaviorPresetFields.h"

#include <algorithm>
#include <iterator>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// 不登记未投影的目标对象、执行或关联字段；缺值由解释器保留 NotCollected。
constexpr FieldBinding Catalog[] = {
    {"caller.analysisVersion", FieldType::Text, Phase::Observation},
    {"caller.phase", FieldType::Text, Phase::Observation},
    {"caller.threadCreation", FieldType::U64, Phase::Observation},
    {"caller.captureStart", FieldType::U64, Phase::Observation},
    {"caller.captureEnd", FieldType::U64, Phase::Observation},
    {"caller.returnAddress", FieldType::U64, Phase::Observation},
    {"caller.entrySp", FieldType::U64, Phase::Observation},
    {"caller.nonImageContinuation", FieldType::Bool, Phase::Observation},
    {"caller.spOutsideDeclared", FieldType::Bool, Phase::Observation},
    {"caller.candidate", FieldType::Bool, Phase::Observation},
    {"caller.tier", FieldType::Text, Phase::Observation},
    {"caller.instructionBoundary", FieldType::Text, Phase::Observation},
    {"api.family", FieldType::Text, Phase::Observation},
    {"api.name", FieldType::Text, Phase::Observation},
    {"sandbox.api", FieldType::Text, Phase::Observation},
    {"sandbox.operation", FieldType::Text, Phase::Observation},
    {"sandbox.operationName", FieldType::Text, Phase::Observation},
    {"sandbox.details", FieldType::Text, Phase::Observation},
    {"sandbox.eventType", FieldType::Text, Phase::Observation},
    {"sandbox.source", FieldType::Text, Phase::Observation},
    {"sandbox.eligible", FieldType::Bool, Phase::Observation},
    {"sandbox.sessionIdentity", FieldType::U64, Phase::Observation},
    {"sandbox.tid", FieldType::U64, Phase::Observation},
    {"result.returned", FieldType::Bool, Phase::Observation},
    {"result.win32Status", FieldType::U64, Phase::Observation},
    {"evidence.format", FieldType::Text, Phase::Observation},
    {"evidence.phase", FieldType::Text, Phase::Observation},
    {"result.succeeded", FieldType::Bool, Phase::Observation},
    // 进程和线程创建代次来自协议有效位，不能由读取器当前进程补齐。
    {"actor.pid", FieldType::U64, Phase::Observation},
    {"actor.creationFileTime", FieldType::U64, Phase::Observation},
    {"target.pid", FieldType::U64, Phase::Observation},
    {"target.creationFileTime", FieldType::U64, Phase::Observation},
    {"target.stable", FieldType::Bool, Phase::Observation},
    {"target.tid", FieldType::U64, Phase::Observation},
    {"target.threadCreationFileTime", FieldType::U64, Phase::Observation},
    {"actor.imagePath", FieldType::Text, Phase::Observation}, // 采集时冻结的调用方映像，与actor.pid同一强实例。
    {"target.imagePath", FieldType::Text, Phase::Observation}, // 采集时冻结的新进程映像，只在创建记录里发布。
    {"target.commandLine", FieldType::Text, Phase::Observation}, // 采集时从新进程读到的完整命令行；调用摘要里的命令行可能被截断。
    {"thread.previousSuspendCount", FieldType::U64, Phase::Observation}, // 成功挂起/恢复调用已采的旧计数，不是当前线程状态。
    {"thread.suspendOutputState", FieldType::Text, Phase::Observation}, // AATS1成功已知、空、不可读及原失败分别保留。
    {"thread.resumeIp", FieldType::U64, Phase::Observation}, // AATR1 有效位确认的原恢复调用前控制 IP。
    {"thread.resumeContextArchitecture", FieldType::U64, Phase::Observation}, // 采集控制 IP 所用的 CONTEXT ABI 位数。
    // 内存字段保留原请求／返回分工，不暴露“执行成功”派生字段。
    {"memory.operation", FieldType::U64, Phase::Observation},
    {"memory.newProtection", FieldType::U64, Phase::Observation},
    {"memory.oldProtection", FieldType::U64, Phase::Observation},
    {"memory.outputBase", FieldType::U64, Phase::Observation},
    {"memory.outputBytes", FieldType::U64, Phase::Observation},
    {"memory.allocationType", FieldType::U64, Phase::Observation},
    {"memory.writeAddress", FieldType::U64, Phase::Observation},
    {"memory.requestedBytes", FieldType::U64, Phase::Observation},
    {"memory.completedBytes", FieldType::U64, Phase::Observation},
    {"memory.mappingStatus", FieldType::U64, Phase::Observation},
    {"memory.mappingPrefixBytes", FieldType::U64, Phase::Observation},
    {"memory.type", FieldType::U64, Phase::Observation},
    {"memory.state", FieldType::U64, Phase::Observation},
    {"memory.allocationBase", FieldType::U64, Phase::Observation},
    {"memory.mappingQueryError", FieldType::U64, Phase::Observation},
    {"target.sameProcess", FieldType::Bool, Phase::Observation},
    // APC/context 的地址始终为请求值；map 的输出只在采到时发布。
    {"apc.requestedRoutine", FieldType::U64, Phase::Observation},
    {"context.requestedIp", FieldType::U64, Phase::Observation},
    {"context.requestedSp", FieldType::U64, Phase::Observation},
    // AACQ1仅有flags和缓冲ABI；未知请求/输出不发布零，未采IP/SP。
    {"context.pointerBits", FieldType::U64, Phase::Observation},
    {"context.requestedFlags", FieldType::U64, Phase::Observation},
    {"context.outputFlags", FieldType::U64, Phase::Observation},
    {"context.outputState", FieldType::Text, Phase::Observation},
    {"map.requestedProtection", FieldType::U64, Phase::Observation},
    {"map.outputBase", FieldType::U64, Phase::Observation},
    {"map.outputBytes", FieldType::U64, Phase::Observation},
    {"map.requestedOffset", FieldType::U64, Phase::Observation}, // 原输入完整64位，不当作真实返回。
    {"map.actualOffset", FieldType::U64, Phase::Observation}, // 仅AASM2独立ActualOffset有效位发布。
    {"map.pointerBits", FieldType::U64, Phase::Observation}, // 原Agent ABI，不采用读档进程位宽。
    // 普通强类型调用只发布显式返回；错误码域不混称 Win32 LastError。
    {"result.returnBits", FieldType::U64, Phase::Observation},
    {"result.status", FieldType::U64, Phase::Observation},
    {"result.statusDomain", FieldType::Text, Phase::Observation},
    {"registry.key", FieldType::Text, Phase::Observation},
    {"registry.rootHandle", FieldType::U64, Phase::Observation},
    {"registry.subkey", FieldType::Text, Phase::Observation},
    {"registry.valueName", FieldType::Text, Phase::Observation},
    {"registry.valueNameLower", FieldType::Text, Phase::Observation},
    {"registry.path", FieldType::Text, Phase::Observation},
    {"registry.pathLower", FieldType::Text, Phase::Observation},
    {"registry.valueType", FieldType::U64, Phase::Observation}, // 写入值的 REG_* 类型。
    {"registry.valueData", FieldType::Text, Phase::Observation}, // 写入数据：字符串原文，DWORD/QWORD 十六进制数值，其它类型为十六进制字节。
    {"registry.valueDataCut", FieldType::U64, Phase::Observation}, // 1 表示 valueData 只是前一部分。
    {"registry.disposition", FieldType::U64, Phase::Observation}, // 新建键的结果：1 新建，2 打开已有。
    // 参数仍区分请求文本与实际结果；精确匹配字段不采用宽松正则或当前系统补值。
    {"module.name", FieldType::Text, Phase::Observation},
    {"module.nameLower", FieldType::Text, Phase::Observation},
    {"system.informationClass", FieldType::U64, Phase::Observation},
    {"process.informationClass", FieldType::U64, Phase::Observation}, // NtQueryInformationProcess请求信息类。
    {"process.debugQueryOutputValid", FieldType::U64, Phase::Observation}, // 新版摘要的安全输出标量有效位，0不是输出数值。
    {"process.debugQueryOutputBits", FieldType::U64, Phase::Observation}, // 输出标量原生类型位数，指针类随调用端ABI位数。
    {"process.debugQueryOutput", FieldType::U64, Phase::Observation}, // 仅安全读取成功时存在，零值也是真实采样。
    {"process.debuggerPresent", FieldType::U64, Phase::Observation}, // Win32调试查询的规范0/1，不是API成功标记。
    {"process.debuggerOutputValid", FieldType::U64, Phase::Observation}, // CheckRemoteDebuggerPresent输出安全读取有效位。
    {"process.application", FieldType::Text, Phase::Observation},
    {"process.applicationBaseLower", FieldType::Text, Phase::Observation},
    {"process.commandLine", FieldType::Text, Phase::Observation},
    {"process.creationFlags", FieldType::U64, Phase::Observation}, // APC1原请求位，不从可能截断的摘要解析。
    {"process.nativeFlags", FieldType::U64, Phase::Observation}, // ANPC1原NT进程标志，与Win32域独立。
    {"thread.nativeFlags", FieldType::U64, Phase::Observation}, // 仅UserProcess具有NT初始线程标志。
    {"file.path", FieldType::Text, Phase::Observation},
    {"file.volumeSerial", FieldType::U64, Phase::Observation}, // 同步成功写入后原句柄FileIdInfo。
    {"file.fileId", FieldType::Text, Phase::Observation}, // 原128位ID的字节序小写hex。
    {"file.sourcePath", FieldType::Text, Phase::Observation},
    {"file.moveFlags", FieldType::U64, Phase::Observation}, // MoveFileEx 的标志，4 表示重启后才执行。
    {"file.desiredAccess", FieldType::U64, Phase::Observation},
    {"file.creationDisposition", FieldType::U64, Phase::Observation},
    // WriteFile 的请求及完成计数只来自成功返回的完整数值布局，不证明内容、路径或持久落盘。
    {"file.requestedBytes", FieldType::U64, Phase::Observation},
    {"file.transferredBytes", FieldType::U64, Phase::Observation},
    // 网络域名只来自当前调用；不将 WinHttpConnect 的句柄当作已建立 TCP 连接。
    {"service.name", FieldType::Text, Phase::Observation},
    {"service.nameLower", FieldType::Text, Phase::Observation},
    {"service.type", FieldType::U64, Phase::Observation},
    {"service.startType", FieldType::U64, Phase::Observation},
    {"service.binaryPath", FieldType::Text, Phase::Observation},
    {"network.host", FieldType::Text, Phase::Observation},
    {"network.hostLower", FieldType::Text, Phase::Observation},
    {"network.domainLower", FieldType::Text, Phase::Observation},
    {"network.port", FieldType::U64, Phase::Observation},
    {"network.method", FieldType::Text, Phase::Observation},
    {"network.object", FieldType::Text, Phase::Observation},
    {"network.remote", FieldType::Text, Phase::Observation}, // 套接字连接的对端，“地址:端口”。
    {"network.remoteAddress", FieldType::Text, Phase::Observation},
    {"network.remotePort", FieldType::U64, Phase::Observation},
    {"network.addresses", FieldType::Text, Phase::Observation}, // 域名解析得到的地址，逗号分隔。
    {"network.recordType", FieldType::U64, Phase::Observation}, // DnsQuery 请求的记录类型编号。
    {"network.socketType", FieldType::U64, Phase::Observation}, // 套接字类型：1 流式（TCP），2 数据报（UDP），0 未知。
    {"network.url", FieldType::Text, Phase::Observation}, // URLDownloadToFile 或已发送的 HTTP 请求的网址。
    {"network.urlCut", FieldType::U64, Phase::Observation}, // 1 表示 network.url 只有前一部分。
    // 外壳启动、互斥体、令牌特权与 COM 类。
    {"process.shellFile", FieldType::Text, Phase::Observation},
    {"process.shellVerb", FieldType::Text, Phase::Observation},
    {"process.shellParameters", FieldType::Text, Phase::Observation},
    {"mutex.name", FieldType::Text, Phase::Observation},
    {"token.enabledPrivileges", FieldType::Text, Phase::Observation}, // 确认已启用的特权编号，逗号分隔；没有全部启用时不采用。
    {"token.privilegesAssigned", FieldType::U64, Phase::Observation}, // 1 表示请求的特权全部生效。
    {"com.classId", FieldType::Text, Phase::Observation}, // 创建的 COM 类标识，带花括号的大写十六进制。
    // 仅同包已采地址和预算元数据；count是保存帧数，depth只在预算完整时存在。
    {"stack.count", FieldType::U64, Phase::Observation},
    {"stack.depth", FieldType::U64, Phase::Observation},
    {"stack.captureLimit", FieldType::U64, Phase::Observation},
    {"stack.attempted", FieldType::Bool, Phase::Observation},
    {"stack.failed", FieldType::Bool, Phase::Observation},
    {"stack.budgetKnown", FieldType::Bool, Phase::Observation},
    {"stack.truncated", FieldType::Bool, Phase::Observation},
    {"stack.complete", FieldType::Bool, Phase::Observation},
    {"stack.firstIP", FieldType::U64, Phase::Observation},
    {"stack.lastIP", FieldType::U64, Phase::Observation},
    {"stack.frame0", FieldType::U64, Phase::Observation},
    {"stack.frame1", FieldType::U64, Phase::Observation},
    {"stack.frame2", FieldType::U64, Phase::Observation},
    {"stack.frame3", FieldType::U64, Phase::Observation},
    {"stack.symbols", FieldType::TextList, Phase::Observation},
    {"stack.modules", FieldType::TextList, Phase::Observation},
    {"stack.resolvedTime", FieldType::U64, Phase::Observation}, // 独立解析观察的FILETIME，不是Hook采栈时刻。
};
// 总目录包含不同API的可选字段，由PreparePredicate按既有512项目录上限校验。
// 单事件只投影本包字段；PredicateInput继续执行既有128字段预算，不与总目录大小绑定。

// 小型投影器仅添加确知字段；有效位缺失时不发布零值或 false。
class Projection {
public:
    std::vector<FieldSample>& fields; // 借用调用方可复用的字段容器，文本借用参数或常量。

    // 追加一个类型已确定的已知字段；id 和文本值由调用方保持生命周期。
    template<class T>
    void Add(std::string_view id, T value)
    {
        fields.push_back({id, Quality::Known, value});
    }

    // 四类协议的身份有效位布局相同，稳定结果和线程身份由各自协议单独添加。
    template<class T>
    void Identity(const T& value)
    {
        if (value.flags & 1u) {
            Add("actor.creationFileTime", value.actorCreationFileTime);
        }
        if (value.flags & 2u) {
            Add("target.pid", value.targetPid);
            Add("target.creationFileTime", value.targetCreationFileTime);
        }
    }

    // 仅已知原 API 返回才发布返回阶段；无此字段时不允许结果规则命中。
    void Outcome(std::string_view format, bool succeeded)
    {
        Add("evidence.format", format);
        Add("evidence.phase", std::string_view{"return"});
        Add("result.succeeded", succeeded);
    }
};

} // namespace

// 原包解码复用协议闭集；普通返回只走精确导出的 formatter 布局，不做摘要子串判断。
ApiPresetEvidence ReadApiPresetEvidence(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
    Evidence::ApiStackNamesPtr stackNames)
{
    ApiPresetEvidence result; // 整条观察拥有的独立协议值。
    if (!Evidence::ClassifyApiMonitorCall(packet)) {
        return result;
    }
    result.actorPid = packet.pid;
    result.injection = Evidence::ReadApiInjectionFields(packet);
    if (result.injection) {
        result.injectionOutcome = Evidence::ApiInjectionCallOutcome(packet, *result.injection);
    }
    result.writeMapping = Evidence::ReadApiWriteMappingFields(packet);
    result.memory = Evidence::ReadApiMemoryLifecycleFields(packet);
    result.apc = Evidence::ReadApiApcFields(packet);
    result.apcOutcome = Evidence::ApiApcCallOutcome(packet);
    result.context = Evidence::ReadApiContextFields(packet);
    result.contextOutcome = Evidence::ApiContextCallOutcome(packet);
    result.contextRead = Evidence::ReadApiContextReadFields(packet); // 严格AACQ1返回独立于设置请求。
    result.suspend = Evidence::ReadApiThreadSuspendFields(packet); // 独立严格原挂起结果。
    const auto sectionMap = Evidence::ReadApiSectionMapEvidence(packet); // 两版本独立严格读取，坏V2不降级。
    result.map = sectionMap.common;
    result.mapReturn = sectionMap.returned;
    result.mapPacket = sectionMap.packet;
    result.mapOutcome = sectionMap.outcome;
    result.resume = Evidence::ReadApiThreadResumeFields(packet);
    result.resumeOutcome = Evidence::ApiThreadResumeCallOutcome(packet);
    result.processCreate = Evidence::ReadApiProcessCreateFields(packet);
    result.nativeProcessCreate = Evidence::ReadApiNativeProcessCreateFields(packet); // 原包独立严格读取。
    result.behavior = ReadApiBehaviorObservation(packet);
    if (result.suspend) {
        // 只复用统一返回字段容器，成功依据AATS1精确DWORD/NTSTATUS约定。
        ApiBehaviorObservation suspendReturn; // 同一原包的挂起返回值及独立状态域。
        suspendReturn.succeeded = Evidence::ApiThreadSuspendSucceeded(packet);
        suspendReturn.returnBits = packet.hookAddress;
        suspendReturn.status = static_cast<std::uint32_t>(packet.resultCode);
        suspendReturn.statusDomain = Evidence::ApiMonitorPacketText(packet.apiName) == L"NtSuspendThread" ? "ntstatus" : "win32";
        result.behavior = std::move(suspendReturn);
    }
    if (result.contextRead) {
        // 只规范化同包已核验原返回；不从flags推断寄存器有效或目的执行。
        ApiBehaviorObservation readReturn; // 复用既有返回投影，不增加第二种成功判据。
        readReturn.succeeded = Evidence::ApiContextReadSucceeded(packet);
        readReturn.returnBits = packet.hookAddress;
        readReturn.status = static_cast<std::uint32_t>(packet.resultCode);
        readReturn.statusDomain = Evidence::ApiMonitorPacketText(packet.apiName) == L"NtGetContextThread" ? "ntstatus" : "win32";
        result.behavior = std::move(readReturn);
    }
    if (result.injection && result.injection->operation == Evidence::ApiInjectionOperation::MemoryWrite &&
        result.injectionOutcome != Evidence::ApiInjectionOutcome::Unknown) {
        // AAIP1已核对精确导出及原返回；保留NTSTATUS/Win32各自的错误域，不从映射结果猜成败。
        ApiBehaviorObservation writeReturn;
        writeReturn.succeeded = result.injectionOutcome != Evidence::ApiInjectionOutcome::Failed;
        writeReturn.returnBits = packet.hookAddress;
        writeReturn.status = static_cast<std::uint32_t>(packet.resultCode);
        writeReturn.statusDomain = Evidence::ApiMonitorPacketText(packet.apiName) == L"NtWriteVirtualMemory" ? "ntstatus" : "win32";
        result.behavior = std::move(writeReturn);
    }
    // 每个返回仍由自己的协议核验；规范化只复用同包结果，不根据摘要猜成功。
    const bool verifiedReturn = result.nativeProcessCreate.has_value() || result.behavior.has_value() ||
        result.injectionOutcome != Evidence::ApiInjectionOutcome::Unknown ||
        (result.memory && result.memory->returnValid) ||
        result.apcOutcome != Evidence::ApiApcQueueOutcome::Unknown ||
        result.contextOutcome != Evidence::ApiContextOutcome::Unknown ||
        result.mapOutcome != Evidence::ApiSectionMapOutcome::Unknown ||
        result.resumeOutcome != Evidence::ApiThreadResumeOutcome::Unknown ||
        Evidence::ReadApiMonitorMemoryWriteReturn(packet).has_value();
    result.sandbox = ReadSandboxApiObservation(packet, verifiedReturn);
    Evidence::ApiCallerSnapshotV1 caller;
    if (Evidence::ReadApiCallerSnapshot(packet, caller) == Evidence::ApiCallerSnapshotStatus::Valid)
        result.caller = AnalyzeApiCallerAnomaly(caller);
    ks::winapi_monitor::CallStackSnapshot stack;
    if (ks::winapi_monitor::ReadCallStackSnapshot(packet, stack))
    {
        result.stack = stack;
        if (stackNames && Evidence::MatchesApiStackNames(*stackNames, packet, stackNames->creation))
        {
            result.stackNames = std::move(stackNames);
        }
    }
    return result;
}

ApiPresetEvidence ReadApiPresetEvidence(const Evidence::ArchivedApiMonitorClue& row)
{
    auto result = ReadApiPresetEvidence(row.packet, row.stackNames &&
        Evidence::MatchesApiStackNames(*row.stackNames, row.packet, row.readerCreation) ? row.stackNames : nullptr);
    // 归档读侧还须绑定原reader创建代次；缺身份不能靠包内自述授候选。
    if (result.caller && (!row.readerCreation || result.caller->original.processCreation != row.readerCreation))
        result.caller.reset();
    SetApiPresetImages(result, row.processImage ? &*row.processImage : nullptr,
        row.targetProcessImage ? &*row.targetProcessImage : nullptr);
    return result;
}

// 映像由归档读侧按同包强身份核对过，这里只复制路径文本。
void SetApiPresetImages(ApiPresetEvidence& evidence, const Evidence::CapturedProcessImage* actor,
    const Evidence::CapturedProcessImage* target)
{
    if (actor)
    {
        evidence.actorImagePath = actor->imagePath;
    }
    if (target)
    {
        evidence.targetImagePath = target->imagePath;
        if (target->details && !target->details->commandLineTruncated)
        {
            evidence.targetCommandLine = target->details->commandLine;
        }
    }
}

// 目录查询借用静态字段定义，不根据读端平台或当前数据行扩展类型。
std::span<const FieldBinding> ApiPresetBehaviorFields()
{
    return Catalog;
}

// 机器目录和编辑帮助可复用同一份来源边界；字符串均为静态存储。
std::string_view ApiPresetFieldSource(std::string_view id) noexcept
{
    if (id.starts_with("caller.")) {
        return "Optional same-packet AACS1 pre-call snapshot from x64 IsDebuggerPresent/CheckRemoteDebuggerPresent with capture_call_stack enabled. Fields include the compiler return slot, entry RSP, current TIB declared bounds, VirtualQuery and optional GetModuleInformation observations, strong process/thread creation times, a sequential time window and single/multiple-condition candidate labels. Missing legacy snapshots stay NotCollected.";
    }
    if (id.starts_with("map.")) {
        return "Strict same-packet AASM1 or AASM2 map return. requestedOffset is the original 64-bit input; actualOffset is AASM2's independently read successful output. pointerBits is the source Agent ABI; both offsets are 64-bit. Output ranges, identities, timing, section object identity and alias/binding evidence have separate fields.";
    }
    if (id == "memory.writeAddress" || id == "memory.requestedBytes" || id == "memory.completedBytes" ||
        id == "target.sameProcess") {
        return "Validated same-packet AAIP1 write request, successful safely-read completion count and strong actor/target identities. sameProcess compares both PID and process creation time.";
    }
    if (id == "memory.mappingStatus" || id == "memory.mappingPrefixBytes" || id == "memory.type" ||
        id == "memory.state" || id == "memory.allocationBase" || id == "memory.mappingQueryError") {
        return "AAIP1 MW1 post-success VirtualQueryEx observation through the original target handle, covering the actual completed prefix. Status: 1 call failed, 2 length unknown, 3 identity unknown, 4 invalid range, 5 query failed, 6 mapping boundary prefix, 7 complete, 8 prefix then query failed. Type/state/allocationBase describe a nonempty observed prefix; COW image pages retain MEM_IMAGE (0x1000000).";
    }
    if (id.starts_with("stack."))
    {
        return "Same-packet KST2 bounded stack-address snapshot or legacy KST1. count is the stored frame count. KST1 has unknown budget/completeness. depth is present with BudgetKnown and both Failed and Truncated clear. symbols/modules come from the matching same-record EXE resolution observation with a separate resolution time; missing names stay Unknown.";
    }
    if (id.starts_with("sandbox."))
    {
        return "ksword-api-call-v1 normalized single Strong business API return. api/operation/operationName are the same-call export in ASCII lowercase; details is the archived ASCII prefix with Truncated quality; session and thread come from that packet. eligible records the business-call admission result.";
    }
    if (id == "target.commandLine") {
        return "Complete command line read from the process created by this call when the collector first verified it. Missing when the process exited first or the text exceeded the archive limit.";
    }
    if (id == "actor.imagePath" || id == "target.imagePath") {
        return "Image path frozen by the collector for the same strong process instance: actor is the calling process, target is the process created by this call. Missing when the collector could not query it.";
    }
    if (id == "registry.pathLower") {
        return "Formatter-decoded HKLM/HKCU root plus subkey; ASCII case folding only; ordinary handles remain unknown; legacy text has no independent completeness flag.";
    }
    if (id == "registry.valueType" || id == "registry.valueData" || id == "registry.valueDataCut") {
        return "Value type and data of a successful RegSetValueEx/RegSetKeyValue call, read by the agent right after the call. valueDataCut is 1 when only the first part was kept. Older records omit them.";
    }
    if (id.starts_with("mutex.") || id.starts_with("token.") || id.starts_with("com.")) {
        return "Request fields decoded from CreateMutex, AdjustTokenPrivileges or CoCreateInstance. Privileges are LUID numbers as in winnt.h SE_*_PRIVILEGE.";
    }
    if (id.starts_with("registry.")) {
        return "Request fields decoded from the strict RegOpenKey/RegGetValue/RegSetKeyValue/RegQueryValueEx/RegSetValueEx formatter layout.";
    }
    if (id.starts_with("module.")) {
        return "Strict GetModuleHandle requested name or one successful Module32 returned entry.";
    }
    if (id.starts_with("system.")) {
        return "NtQuerySystemInformation input information class.";
    }
    if (id == "context.pointerBits" || id == "context.requestedFlags" ||
        id == "context.outputFlags" || id == "context.outputState") {
        return "Strict same-packet AACQ1 GetThreadContext/NtGetContextThread observation. pointerBits is the caller CONTEXT buffer ABI. requestedFlags comes from a safe pre-call read; outputFlags comes from a safe post-call read after original API success. Missing flags remain NotCollected.";
    }
    if (id == "thread.previousSuspendCount") {
        return "AATS1 successful SuspendThread/NtSuspendThread return with outputState=known, AATR1 successful ResumeThread/NtResumeThread return with the independent previous-count validity bit, or legacy successful ResumeThread DWORD return. Zero is valid; missing optional output remains NotCollected.";
    }
    if (id == "thread.suspendOutputState") {
        return "Strict same-packet AATS1 original suspend call: known, null-output, unreadable-output or call-failed. Win32 previous count is the original DWORD return; NT output comes from a safe read after original success.";
    }
    if (id == "thread.resumeIp") {
        return "Validated AATR1 and exact API/module outcome. The control IP comes from a safe read before the original resume call and is present with its validity bit.";
    }
    if (id == "thread.resumeContextArchitecture") {
        return "Validated AATR1 CONTEXT ABI width (32 or 64) used by the capturing Agent.";
    }
    if (id == "process.informationClass") {
        return "Strict NtQueryInformationProcess process/class/size formatter layout; input information class; appended debug output is separately marked; NTSTATUS is separate.";
    }
    if (id == "process.debuggerPresent") {
        return "Normalized 0/1 from IsDebuggerPresent Strong return, or successful CheckRemoteDebuggerPresent with outputValid=1 and safely read PBOOL. Zero means the query reports no debugger.";
    }
    if (id == "process.debuggerOutputValid") {
        return "CheckRemoteDebuggerPresent explicit outputValid marker; 0 means the output was not captured, including failure; 1 accompanies a successful safely read PBOOL; missing remains NotCollected.";
    }
    if (id == "process.debugQueryOutputValid") {
        return "Appended NtQueryInformationProcess output marker for classes 7/30/31; 1 means a successful, sufficiently sized, safely read scalar follows; 0 means no scalar was captured; legacy summaries omit this field.";
    }
    if (id == "process.debugQueryOutputBits") {
        return "Appended NtQueryInformationProcess scalar width; ProcessDebugPort (7) and ProcessDebugObjectHandle (30) use caller-ABI pointer width, ProcessDebugFlags (31) uses 32-bit ULONG.";
    }
    if (id == "process.debugQueryOutput") {
        return "Appended NtQueryInformationProcess scalar present with outputValid=1. Zero and nonzero are preserved; missing remains NotCollected.";
    }
    if (id == "process.creationFlags") {
        return "Validated same-packet APC1 CreateProcessA/W input flags, including CREATE_SUSPENDED (0x4), recorded for successful and failed calls. Legacy packets without APC1 keep this field NotCollected.";
    }
    if (id == "process.nativeFlags" || id == "thread.nativeFlags")
    {
        return "Validated ANPC1 original NT process/thread input flag domains. Thread flags are present for NtCreateUserProcess.";
    }
    if (id.starts_with("process.")) {
        return "Strict CreateProcess application/command-line layout; basename comes from the application argument.";
    }
    if (id == "file.requestedBytes" || id == "file.transferredBytes") {
        // 64 为现有生产配置的摘要长度下限；不发布可能落在截断边界的最终数字。
        return "Successful WriteFile return with a complete numeric handle/request/transferred layout shorter than the producer's 64-character minimum detail limit. Completion is reported for non-OVERLAPPED calls with safely read output; failure, unknown or longer detail omits both counts.";
    }
    if (id.starts_with("file.")) {
        return "Request fields decoded from the strict CreateFile or CopyFile formatter layout.";
    }
    if (id.starts_with("service.")) {
        return "Request fields decoded from the strict CreateService/OpenService layout and complete generated argument trailer.";
    }
    if (id == "network.domainLower") {
        return "Decoded GetAddrInfo/WinHttpConnect/InternetConnect host with valid ASCII DNS labels; one trailing dot removed; IP literals excluded.";
    }
    if (id.starts_with("network.")) {
        return "Network request fields decoded from the current-call formatter and generated argument trailer.";
    }
    if (id == "result.status" || id == "result.statusDomain" || id == "result.returnBits") {
        return "Explicit Strong API return marker; status follows the exact API contract; StatusUnknown omits status; GetAddrInfo uses its own return code.";
    }
        return "Validated packet/protocol fields or exact formatter layout; legacy text has no independent completeness flag; absent values remain NotCollected; single archived observation only.";
}

// 协议已由生产读侧核验；仍以原有效位区分已采零值与没有采到。
std::vector<FieldSample> ProjectApiPresetFields(std::string_view api, std::string_view family,
    std::optional<Evidence::ApiMonitorMemoryWriteReturn> returned, const ApiPresetEvidence& evidence)
{
    std::vector<FieldSample> fields;
    ProjectApiPresetFields(api, family, returned, evidence, fields);
    return fields;
}

void ProjectApiPresetFields(std::string_view api, std::string_view family,
    std::optional<Evidence::ApiMonitorMemoryWriteReturn> returned, const ApiPresetEvidence& evidence,
    std::vector<FieldSample>& fields)
{
    fields.clear(); // 只清除上一行视图，保留容量；不预填零、false或其它未采标量。
    Projection output{fields}; // 此行的唯一字段来源。
    output.Add("api.family", family);
    output.Add("api.name", api);
    if (const auto& caller = evidence.caller; caller) {
        const auto& s = caller->original;
        output.Add("caller.analysisVersion", std::string_view("ksword-api-caller-1"));
        output.Add("caller.phase", std::string_view("api-pre-call"));
        output.Add("caller.threadCreation", s.threadCreation);
        output.Add("caller.captureStart", s.captureStart); output.Add("caller.captureEnd", s.captureEnd);
        output.Add("caller.entrySp", s.entrySp);
        if (s.flags & Evidence::CallerReturnRead) output.Add("caller.returnAddress", s.returnAddress);
        if (caller->nonImageContinuation) output.Add("caller.nonImageContinuation", *caller->nonImageContinuation);
        if (caller->spOutsideDeclared) output.Add("caller.spOutsideDeclared", *caller->spOutsideDeclared);
        if (caller->candidate) output.Add("caller.candidate", *caller->candidate);
        output.Add("caller.tier", caller->tier);
        output.Add("caller.instructionBoundary", std::string_view("unknown-no-unique-predecessor-evidence"));
    }
    if (const auto& sandbox = evidence.sandbox; sandbox)
    {
        output.Add("sandbox.api", std::string_view(sandbox->apiLower));
        output.Add("sandbox.operation", std::string_view(sandbox->apiLower));
        output.Add("sandbox.operationName", std::string_view(sandbox->apiLower));
        output.Add("sandbox.eventType", std::string_view{"api.call"});
        output.Add("sandbox.source", std::string_view{"ksword-api-call-v1"});
        output.Add("sandbox.eligible", true); // 已核验业务来源；不声称样本归属、无噪声或恶意。
        output.Add("sandbox.sessionIdentity", sandbox->sessionIdentity);
        output.Add("sandbox.tid", static_cast<std::uint64_t>(sandbox->tid));
        if (!sandbox->detailsLower.empty())
        {
            output.fields.push_back({"sandbox.details", Quality::Truncated,
                std::string_view(sandbox->detailsLower)}); // 旧协议无完整长度，否定条件同样保持 Unknown。
        }
    }
    if (evidence.actorPid) {
        output.Add("actor.pid", static_cast<std::uint64_t>(evidence.actorPid));
    }
    if (!evidence.actorImagePath.empty()) {
        output.Add("actor.imagePath", std::string_view(evidence.actorImagePath));
    }
    if (!evidence.targetImagePath.empty()) {
        output.Add("target.imagePath", std::string_view(evidence.targetImagePath));
    }
    if (evidence.targetCommandLine) {
        output.Add("target.commandLine", std::string_view(*evidence.targetCommandLine));
    }
    if (const auto& stack = evidence.stack; stack && ks::winapi_monitor::ValidCallStackSnapshot(*stack))
    {
        namespace monitor = ks::winapi_monitor;
        output.Add("stack.count", std::uint64_t{stack->count});
        output.Add("stack.captureLimit", std::uint64_t{stack->captureLimit});
        output.Add("stack.attempted", (stack->flags & monitor::kStackCaptureAttempted) != 0);
        const bool budgetKnown = (stack->flags & monitor::kStackCaptureBudgetKnown) != 0;
        output.Add("stack.budgetKnown", budgetKnown);
        const bool failed = (stack->flags & monitor::kStackCaptureFailed) != 0; // 已声明失败无需依赖展开预算已知。
        if (failed)
        {
            output.Add("stack.failed", true);
            output.Add("stack.complete", false); // 失败不能冒充成功空栈，深度保持缺失。
        }
        if (budgetKnown)
        {
            const bool truncated = (stack->flags & monitor::kStackCaptureTruncated) != 0;
            const bool complete = !failed && !truncated;
            if (!failed)
            {
                output.Add("stack.failed", false);
                output.Add("stack.complete", complete);
            }
            output.Add("stack.truncated", truncated);
            if (complete)
            {
                output.Add("stack.depth", std::uint64_t{stack->count});
            }
        }
        if (stack->count)
        {
            output.Add("stack.firstIP", stack->frames[0]);
            output.Add("stack.lastIP", stack->frames[stack->count - 1]);
            constexpr std::string_view frameFields[] = {"stack.frame0", "stack.frame1", "stack.frame2", "stack.frame3"};
            for (std::size_t index = 0; index < std::size(frameFields) && index < stack->count; ++index)
            {
                output.Add(frameFields[index], stack->frames[index]);
            }
        }
        if (const auto& names = evidence.stackNames; names && names->count == stack->count)
        {
            output.Add("stack.resolvedTime", names->resolvedTime);
            const bool complete = budgetKnown && !failed &&
                !(stack->flags & monitor::kStackCaptureTruncated);
            const auto quality = complete ? Quality::Known : Quality::Truncated;
            fields.push_back({"stack.symbols", quality,
                TextCollection{std::span(names->symbols).first(names->count), complete}});
            fields.push_back({"stack.modules", quality,
                TextCollection{std::span(names->modules).first(names->count), complete}});
        }
    }
    if (returned) {
        output.Add("result.returned", returned->returned);
        output.Add("result.win32Status", static_cast<std::uint64_t>(returned->statusCode));
    }
    if (const auto& created = evidence.nativeProcessCreate; created)
    {
        // 正式ANPC1结果优先于普通摘要，NT成功零值不能按BOOL解释；不发布未知身份。
        const auto outcome = Evidence::ApiNativeProcessCreateCallOutcome(*created); // 原NT结果。
        if (outcome != Evidence::ApiNativeProcessCreateOutcome::Unknown)
        {
            output.Outcome("ANPC1", outcome == Evidence::ApiNativeProcessCreateOutcome::Succeeded);
            output.Add("result.returnBits", static_cast<std::uint64_t>(static_cast<std::uint32_t>(created->ntStatus)));
            output.Add("result.status", static_cast<std::uint64_t>(static_cast<std::uint32_t>(created->ntStatus)));
            output.Add("result.statusDomain", std::string_view{"ntstatus"});
        }
        if (created->operation != Evidence::ApiNativeProcessCreateOperation::NtCreateProcess)
        {
            output.Add("process.nativeFlags", static_cast<std::uint64_t>(created->processFlags));
        }
        if (created->operation == Evidence::ApiNativeProcessCreateOperation::NtCreateUserProcess)
        {
            output.Add("thread.nativeFlags", static_cast<std::uint64_t>(created->threadFlags));
        }
        if (created->flags & Evidence::NativeCreateCreatorProcess)
        {
            output.Add("actor.creationFileTime", created->creatorCreationFileTime);
        }
        if (created->flags & Evidence::NativeCreateTargetProcess)
        {
            output.Add("target.pid", static_cast<std::uint64_t>(created->targetPid));
            output.Add("target.creationFileTime", created->targetCreationFileTime);
        }
        if (created->flags & Evidence::NativeCreateTargetThread)
        {
            output.Add("target.tid", static_cast<std::uint64_t>(created->targetTid));
            output.Add("target.threadCreationFileTime", created->targetThreadCreationFileTime);
        }
    }
    else if (const auto& injection = evidence.injection; injection &&
        injection->operation == Evidence::ApiInjectionOperation::MemoryWrite &&
        evidence.injectionOutcome != Evidence::ApiInjectionOutcome::Unknown) {
        output.Outcome("AAIP1", evidence.injectionOutcome != Evidence::ApiInjectionOutcome::Failed);
        output.Identity(*injection);
        if (injection->flags & Evidence::ApiInjectionTargetStable) {
            output.Add("target.stable", true);
        }
        if ((injection->flags & (Evidence::ApiInjectionActorIdentity | Evidence::ApiInjectionTargetIdentity)) ==
            (Evidence::ApiInjectionActorIdentity | Evidence::ApiInjectionTargetIdentity) && evidence.actorPid &&
            injection->actorCreationFileTime && injection->targetPid && injection->targetCreationFileTime) {
            output.Add("target.sameProcess", injection->targetPid == evidence.actorPid &&
                injection->targetCreationFileTime == injection->actorCreationFileTime);
        }
        if (injection->flags & Evidence::ApiInjectionAddress) {
            output.Add("memory.writeAddress", injection->address);
        }
        output.Add("memory.requestedBytes", injection->requestedBytes);
        if (injection->flags & Evidence::ApiInjectionCompletedLength) {
            output.Add("memory.completedBytes", injection->completedBytes);
        }
        if (const auto& mapping = evidence.writeMapping; mapping) {
            output.Add("memory.mappingStatus", static_cast<std::uint64_t>(mapping->status));
            if (mapping->status == Evidence::ApiWriteMappingStatus::Complete || mapping->observedBytes) {
                output.Add("memory.mappingPrefixBytes", mapping->observedBytes);
            }
            if (mapping->observedBytes) {
                output.Add("memory.type", mapping->type);
                output.Add("memory.state", mapping->state);
                output.Add("memory.allocationBase", mapping->allocationBase);
            }
            if (mapping->status == Evidence::ApiWriteMappingStatus::QueryFailed ||
                mapping->status == Evidence::ApiWriteMappingStatus::PrefixQueryFailed) {
                output.Add("memory.mappingQueryError", mapping->queryError);
            }
        }
        // 原返回域仍由既有严格返回解码器提供，不因新增映射事实丢失。
        if (const auto& behavior = evidence.behavior; behavior) {
            output.Add("result.returnBits", behavior->returnBits);
            output.Add("result.statusDomain", behavior->statusDomain);
            if (behavior->status) {
                output.Add("result.status", static_cast<std::uint64_t>(*behavior->status));
            }
        }
    } else if (const auto& thread = evidence.injection; thread &&
        thread->operation == Evidence::ApiInjectionOperation::ThreadCreate &&
        evidence.injectionOutcome != Evidence::ApiInjectionOutcome::Unknown) {
        // 建线程与写内存共用 AAIP1 身份；这里只发布两侧实例与返回结果，不表示新线程已经执行。
        output.Outcome("AAIP1", evidence.injectionOutcome != Evidence::ApiInjectionOutcome::Failed);
        output.Identity(*thread);
        if (thread->flags & Evidence::ApiInjectionTargetStable) {
            output.Add("target.stable", true);
        }
    } else if (const auto& memory = evidence.memory; memory && memory->returnValid) {
        const auto format = memory->encodingVersion == 4 ? "AAIM4" :
            memory->encodingVersion == 3 ? "AAIM3" : memory->encodingVersion == 2 ? "AAIM2" : "AAIM1";
        output.Outcome(format, Evidence::ApiMemoryLifecycleSucceeded(*memory));
        output.Identity(*memory);
        output.Add("memory.operation", static_cast<std::uint64_t>(memory->operation));
        if (memory->flags & Evidence::ApiMemoryTargetStable) {
            output.Add("target.stable", true);
        }
        if (memory->operation == Evidence::ApiMemoryOperation::Allocate ||
            memory->operation == Evidence::ApiMemoryOperation::AllocateWin32 ||
            memory->operation == Evidence::ApiMemoryOperation::Protect ||
            memory->operation == Evidence::ApiMemoryOperation::ProtectWin32) {
            output.Add("memory.newProtection", memory->newProtection);
        }
        if (memory->operation == Evidence::ApiMemoryOperation::Allocate ||
            memory->operation == Evidence::ApiMemoryOperation::AllocateWin32) {
            output.Add("memory.allocationType", memory->allocationType);
        }
        if (memory->flags & Evidence::ApiMemoryOldProtection) {
            output.Add("memory.oldProtection", memory->oldProtection);
        }
        if (memory->flags & Evidence::ApiMemoryOutputBase) {
            output.Add("memory.outputBase", memory->outputBase);
        }
        if (memory->flags & Evidence::ApiMemoryOutputBytes) {
            output.Add("memory.outputBytes", memory->outputBytes);
        }
    } else if (const auto& apc = evidence.apc; apc && evidence.apcOutcome != Evidence::ApiApcQueueOutcome::Unknown) {
        output.Outcome("AAAP1", evidence.apcOutcome == Evidence::ApiApcQueueOutcome::Accepted);
        output.Identity(*apc);
        if (apc->flags & Evidence::ApiApcThreadIdentity) {
            output.Add("target.tid", apc->targetTid);
            output.Add("target.threadCreationFileTime", apc->targetThreadCreationFileTime);
        }
        if (apc->flags & Evidence::ApiApcTargetStable) {
            output.Add("target.stable", true);
        }
        if (apc->flags & Evidence::ApiApcRoutineAddress) {
            output.Add("apc.requestedRoutine", apc->routineAddress);
        }
    } else if (const auto& read = evidence.contextRead; read && evidence.behavior) {
        // AACQ1读取与AACT1设置分开；只投影安全采到的请求/输出flags和强目标。
        output.Outcome("AACQ1", evidence.behavior->succeeded);
        output.Identity(*read);
        output.Add("context.pointerBits", read->pointerBits);
        output.Add("context.outputState", std::string_view{Evidence::ApiContextReadOutputStateName(read->outputState)});
        if (read->flags & Evidence::ApiContextReadRequestFlagsKnown) {
            output.Add("context.requestedFlags", read->requestedFlags);
        }
        if (read->outputState == Evidence::ApiContextReadOutputState::Known) {
            output.Add("context.outputFlags", read->outputFlags);
        }
        // 线程代次及稳定标记分别来自AACQ1，不能由输入句柄或API成功补齐。
        if (read->flags & Evidence::ApiContextReadThreadIdentity) {
            output.Add("target.tid", read->targetTid);
            output.Add("target.threadCreationFileTime", read->targetThreadCreationFileTime);
        }
        constexpr auto strongTarget = Evidence::ApiContextReadTargetIdentity | Evidence::ApiContextReadThreadIdentity;
        if ((read->flags & strongTarget) == strongTarget) {
            output.Add("target.stable", (read->flags & Evidence::ApiContextReadTargetStable) != 0);
        }
        output.Add("result.returnBits", evidence.behavior->returnBits);
        output.Add("result.statusDomain", evidence.behavior->statusDomain);
        if (evidence.behavior->status) {
            output.Add("result.status", static_cast<std::uint64_t>(*evidence.behavior->status));
        }
    } else if (const auto& context = evidence.context; context && evidence.contextOutcome != Evidence::ApiContextOutcome::Unknown) {
        output.Outcome("AACT1", evidence.contextOutcome == Evidence::ApiContextOutcome::Accepted);
        output.Identity(*context);
        if (context->flags & Evidence::ApiContextThreadIdentity) {
            output.Add("target.tid", context->targetTid);
            output.Add("target.threadCreationFileTime", context->targetThreadCreationFileTime);
        }
        if (context->flags & Evidence::ApiContextTargetStable) {
            output.Add("target.stable", true);
        }
        if (context->flags & Evidence::ApiContextControlRegisters) {
            output.Add("context.requestedIp", context->requestedIp);
            output.Add("context.requestedSp", context->requestedSp);
        }
    } else if (const auto& map = evidence.map; map && evidence.mapOutcome != Evidence::ApiSectionMapOutcome::Unknown) {
        output.Outcome(evidence.mapReturn ? "AASM2" : "AASM1", evidence.mapOutcome == Evidence::ApiSectionMapOutcome::Accepted);
        output.Identity(*map);
        output.Add("map.requestedProtection", map->requestedProtection);
        if (map->flags & Evidence::ApiSectionMapTargetStable) {
            output.Add("target.stable", true);
        }
        if (map->flags & Evidence::ApiSectionMapMappedBase) {
            output.Add("map.outputBase", map->mappedBase);
        }
        if (map->flags & Evidence::ApiSectionMapMappedBytes) {
            output.Add("map.outputBytes", map->mappedBytes);
        }
        if (map->flags & Evidence::ApiSectionMapSectionOffset) {
            output.Add("map.requestedOffset", map->sectionOffset);
        }
        // 返回offset只来自新协议自身有效位，旧档及空指针都保持NotCollected。
        if (const auto& mapReturn = evidence.mapReturn) {
            output.Add("map.pointerBits", static_cast<std::uint64_t>(Evidence::ApiSectionMapReturnPointerBits(*mapReturn)));
            output.Add("result.returnBits", static_cast<std::uint64_t>(static_cast<std::uint32_t>(mapReturn->ntStatus)));
            output.Add("result.status", static_cast<std::uint64_t>(static_cast<std::uint32_t>(mapReturn->ntStatus)));
            output.Add("result.statusDomain", std::string_view{"ntstatus"});
            if (mapReturn->flags & Evidence::ApiSectionMapReturnActualOffset) {
                output.Add("map.actualOffset", mapReturn->actualSectionOffset);
            }
        }
    } else if (const auto& suspend = evidence.suspend; suspend && evidence.behavior) {
        // AATS1不复用AATR1 IP或恢复语义；计数来自成功的原返回或安全输出。
        output.Outcome("AATS1", evidence.behavior->succeeded);
        output.Identity(*suspend);
        output.Add("thread.suspendOutputState", std::string_view{Evidence::ApiThreadSuspendOutputStateName(suspend->outputState)});
        if (suspend->outputState == Evidence::ApiThreadSuspendOutputState::Known) {
            output.Add("thread.previousSuspendCount", suspend->previousSuspendCount);
        }
        if (suspend->flags & Evidence::ApiThreadSuspendThreadIdentity) {
            output.Add("target.tid", suspend->targetTid);
            output.Add("target.threadCreationFileTime", suspend->targetThreadCreationFileTime);
        }
        constexpr auto strongTarget = Evidence::ApiThreadSuspendTargetIdentity | Evidence::ApiThreadSuspendThreadIdentity;
        if ((suspend->flags & strongTarget) == strongTarget) {
            output.Add("target.stable", (suspend->flags & Evidence::ApiThreadSuspendTargetStable) != 0);
        }
        output.Add("result.returnBits", evidence.behavior->returnBits);
        output.Add("result.statusDomain", evidence.behavior->statusDomain);
        if (evidence.behavior->status) {
            output.Add("result.status", static_cast<std::uint64_t>(*evidence.behavior->status));
        }
    } else if (const auto& resume = evidence.resume; resume &&
        evidence.resumeOutcome != Evidence::ApiThreadResumeOutcome::Unknown) {
        output.Outcome("AATR1", evidence.resumeOutcome == Evidence::ApiThreadResumeOutcome::Succeeded);
        // 专用outcome决定成功语义；同包返回观察另保留DWORD/NTSTATUS及错误域，允许条件区分实际失败原因。
        if (const auto& resumeReturn = evidence.behavior; resumeReturn)
        {
            output.Add("result.returnBits", resumeReturn->returnBits);
            output.Add("result.statusDomain", resumeReturn->statusDomain);
            if (resumeReturn->status)
            {
                output.Add("result.status", static_cast<std::uint64_t>(*resumeReturn->status));
            }
        }
        output.Identity(*resume);
        // 身份、稳定性和读取到的 IP 各自按原有效位发布；失败不清除已采的调用前身份。
        if (resume->flags & Evidence::ApiThreadResumeThreadIdentity) {
            output.Add("target.tid", resume->targetTid);
            output.Add("target.threadCreationFileTime", resume->targetThreadCreationFileTime);
        }
        if (resume->flags & Evidence::ApiThreadResumeTargetStable) {
            output.Add("target.stable", true);
        }
        output.Add("thread.resumeContextArchitecture", resume->contextArchitecture);
        if (resume->flags & Evidence::ApiThreadResumeControlIp) {
            output.Add("thread.resumeIp", resume->observedIp);
        }
        // 原计数只有成功且独立有效位存在才发布；没有输出绝不补零。
        if (evidence.resumeOutcome == Evidence::ApiThreadResumeOutcome::Succeeded &&
            (resume->flags & Evidence::ApiThreadResumePreviousSuspendCount)) {
            output.Add("thread.previousSuspendCount", resume->previousSuspendCount);
        }
    } else if (const auto& behavior = evidence.behavior; behavior) {
        output.Outcome("api-typed-return-v1", behavior->succeeded);
        output.Add("result.returnBits", behavior->returnBits);
        output.Add("result.statusDomain", behavior->statusDomain);
        if (behavior->status) {
            output.Add("result.status", static_cast<std::uint64_t>(*behavior->status));
        }
        for (const auto& parameter : behavior->parameters) {
            if (const auto* number = std::get_if<std::uint64_t>(&parameter.value)) {
                output.Add(parameter.id, *number);
            } else {
                output.Add(parameter.id, std::string_view(std::get<std::string>(parameter.value)));
            }
        }
    }
    if (const auto& created = evidence.processCreate; created)
    {
        // 与普通返回和原参数并存，不改变已发布的evidence.format或从摘要补造创建代次。
        output.Identity(*created);
        output.Add("process.creationFlags", static_cast<std::uint64_t>(created->creationFlags));
        if (created->flags & Evidence::ApiProcessCreateThreadIdentity)
        {
            output.Add("target.tid", static_cast<std::uint64_t>(created->targetTid));
            output.Add("target.threadCreationFileTime", created->targetThreadCreationFileTime);
        }
        // APC1只核验原句柄对象，没有独立存活/执行有效位，不能发布target.stable或成功接续。
    }
    std::ranges::sort(output.fields, {}, &FieldSample::id);
}

// 展示生产规则实际使用的已知值；未知质量不伪装成空字符串或数值零。
std::string FormatApiPresetFields(std::span<const FieldSample> fields)
{
    std::vector<const FieldSample*> known; // 借用原投影字段，避免复制可变证据。
    known.reserve(fields.size());
    for (const auto& field : fields) // field为生产投影中的一项，不复制其借用文本。
    {
        if (field.quality == Quality::Known || (field.quality == Quality::Truncated &&
            std::holds_alternative<TextCollection>(field.value)))
        {
            known.push_back(&field);
        }
    }
    // 比较器参数分别指向待排序字段，按稳定字段ID排序而不改变同ID原顺序。
    std::stable_sort(known.begin(), known.end(), [](const FieldSample* left, const FieldSample* right)
    {
        return left->id < right->id;
    });

    std::string text; // 字段 ID 与文本值仍为 UTF-8，数字保持十进制。
    for (const auto* field : known) // field是当前显示项，后续按真实变体类型读取。
    {
        std::string value; // 当前字段的可显示标量。
        std::string_view type; // 与CLI observedFields相同的机器字段类型。
        if (const auto* boolean = std::get_if<bool>(&field->value)) // boolean保存已知布尔值。
        {
            value = *boolean ? "true" : "false";
            type = "bool";
        }
        else if (const auto* number = std::get_if<std::uint64_t>(&field->value)) // number保存完整无符号64位值。
        {
            value = std::to_string(*number);
            type = "u64";
        }
        else if (const auto* string = std::get_if<std::string_view>(&field->value)) // string借用规则输入UTF-8文本。
        {
            if (!string->empty())
            {
                value.assign(string->data(), string->size());
            }
            type = "text";
        }
        else if (const auto* names = std::get_if<TextCollection>(&field->value))
        {
            Evidence::JsonArray items; // 逐帧位置不压缩；缺名称用null表示，不能当作已知空串。
            for (const auto name : names->values)
            {
                items.push_back(name.empty() ? Evidence::JsonValue::makeNull() :
                    Evidence::JsonValue::makeString(std::string(name)));
            }
            value = Evidence::WriteJson(Evidence::JsonValue::makeObject({
                {"complete", Evidence::JsonValue::makeBool(names->complete)},
                {"values", Evidence::JsonValue::makeArray(std::move(items))}}));
            type = "text-list";
        }
        else
        {
            continue; // Known字段若没有标量仍不输出虚构值。
        }
        if (!text.empty())
        {
            text.push_back('\n');
        }
        text.append(field->id.data(), field->id.size());
        text += " [";
        text += type;
        text += "]=";
        text += value;
    }
    return text;
}

} // namespace Ksword::BehaviorAnalysis::Rules
