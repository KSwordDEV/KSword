#include "RuleVariableCatalog.h"

#include "BehaviorPresetFields.h"
#include "ExpressionVariables.h"
#include "../Control/NativeStopCondition.h"

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// ApiPresetFieldSourceZh：
// - 作用：给 API 观察字段提供中文来源说明，与 ApiPresetFieldSource 的英文分支一一对应；
// - 调用：只在本文件生成静态描述目录时调用；分支顺序必须与英文函数一致，先匹配的分支优先；
// - 入参 id：规范字段 ID，例如 memory.writeAddress；
// - 返回：静态存储的 UTF-8 中文说明，随程序生命周期有效。
std::string_view ApiPresetFieldSourceZh(std::string_view id) noexcept
{
    // 调用方快照与映射返回两组字段。
    if (id.starts_with("caller.")) {
        return "可选：同一调用包里的 AACS1 调用前快照，来自开启 capture_call_stack 的 x64 IsDebuggerPresent 或 CheckRemoteDebuggerPresent。包括编译器返回槽、入口 RSP、当前 TIB 声明的栈范围、VirtualQuery 及可选的 GetModuleInformation 观察、进程与线程创建时间、先后时间窗口，以及单条件或多条件候选标签。旧数据没有这份快照时记为未采集。";
    }
    if (id.starts_with("map.")) {
        return "同一调用包里的 AASM1 或 AASM2 映射返回。requestedOffset 是原 64 位输入；actualOffset 是 AASM2 单独读到的成功输出。pointerBits 是采集端 Agent 的位宽，两个偏移都按 64 位记录。输出范围、身份、时间、节对象身份和别名绑定证据各有单独字段。";
    }
    // 跨进程写入与写入后的内存查询。
    if (id == "memory.writeAddress" || id == "memory.requestedBytes" || id == "memory.completedBytes" ||
        id == "target.sameProcess") {
        return "同一调用包里已校验的 AAIP1 写入请求、安全读到的成功完成字节数，以及调用方和目标的进程身份。sameProcess 同时比较 PID 和进程创建时间。";
    }
    if (id == "memory.mappingStatus" || id == "memory.mappingPrefixBytes" || id == "memory.type" ||
        id == "memory.state" || id == "memory.allocationBase" || id == "memory.mappingQueryError") {
        return "AAIP1 写入成功后，通过原目标句柄对实际写入范围做的 VirtualQueryEx 查询。状态：1 调用失败，2 长度未知，3 身份未知，4 范围无效，5 查询失败，6 只覆盖到映射边界前的部分，7 完整，8 覆盖一部分后查询失败。type、state、allocationBase 描述已查询到的非空部分；写时复制的映像页仍记为 MEM_IMAGE（0x1000000）。";
    }
    // 调用栈与沙箱业务调用。
    if (id.starts_with("stack."))
    {
        return "同一调用包里有上限的 KST2 栈地址快照，或旧版 KST1。count 是保存的帧数；KST1 的预算和完整性未知。只有预算已知、且没有失败或截断标记时才有 depth。symbols 和 modules 来自同一条记录里 EXE 端的名称解析结果，带单独的解析时间；缺少的名称记为未知。";
    }
    if (id.starts_with("sandbox."))
    {
        return "ksword-api-call-v1 统一格式后的单次业务 API 返回。api、operation、operationName 是同一次调用的导出名（ASCII 小写）；details 是保存的 ASCII 前缀，可能被截断；session 和 thread 来自这条调用包。eligible 记录这次调用是否计入业务调用。";
    }
    // 两侧进程映像。
    if (id == "target.commandLine") {
        return "采集端首次核验新进程时读到的完整命令行。新进程已先退出，或命令行超过保存上限时记为未采集。";
    }
    if (id == "actor.imagePath" || id == "target.imagePath") {
        return "采集时保存的映像路径，与同一进程的 PID 和创建时间对应：actor 是发起调用的进程，target 是这次调用创建的新进程。采集时没能查到则记为未采集。";
    }
    // 注册表、模块与系统信息请求。
    if (id == "registry.pathLower") {
        return "按格式解码出的 HKLM 或 HKCU 根键加子键；只做 ASCII 大小写转换；普通句柄对应的路径保持未知；旧版文本没有单独的完整性标记。";
    }
    if (id == "registry.valueType" || id == "registry.valueData" || id == "registry.valueDataCut") {
        return "RegSetValueEx 或 RegSetKeyValue 成功后由采集端读到的值类型和数据。valueDataCut 为 1 表示只保存了前一部分。旧记录没有这些字段。";
    }
    if (id.starts_with("mutex.") || id.starts_with("token.") || id.starts_with("com.")) {
        return "从 CreateMutex、AdjustTokenPrivileges 或 CoCreateInstance 解码出的请求字段。特权写成编号，与 winnt.h 的 SE_*_PRIVILEGE 一致。";
    }
    if (id.starts_with("registry.")) {
        return "按 RegOpenKey、RegGetValue、RegSetKeyValue、RegQueryValueEx、RegSetValueEx 的固定格式解码出的请求字段。";
    }
    if (id.starts_with("module.")) {
        return "GetModuleHandle 请求的名称，或 Module32 成功返回的一项。";
    }
    if (id.starts_with("system.")) {
        return "NtQuerySystemInformation 传入的信息类别。";
    }
    // 线程上下文读取与挂起/恢复。
    if (id == "context.pointerBits" || id == "context.requestedFlags" ||
        id == "context.outputFlags" || id == "context.outputState") {
        return "同一调用包里的 AACQ1 GetThreadContext 或 NtGetContextThread 记录。pointerBits 是调用方 CONTEXT 缓冲区的位宽。requestedFlags 在调用前安全读取；outputFlags 在原调用成功后安全读取。缺少的标志记为未采集。";
    }
    if (id == "thread.previousSuspendCount") {
        return "来自 AATS1 中 outputState 为 known 的 SuspendThread 或 NtSuspendThread 成功返回、带单独有效标记的 AATR1 ResumeThread 或 NtResumeThread 成功返回，或旧版 ResumeThread 成功返回的 DWORD。0 是有效值；可选输出缺失时记为未采集。";
    }
    if (id == "thread.suspendOutputState") {
        return "同一调用包里 AATS1 记录的原挂起调用结果：known（已读到）、null-output（输出为空）、unreadable-output（输出不可读）或 call-failed（调用失败）。Win32 的原挂起计数取自 DWORD 返回值；NT 的输出在原调用成功后安全读取。";
    }
    if (id == "thread.resumeIp") {
        return "来自已校验的 AATR1 及对应 API 和模块的调用结果。控制 IP 在原恢复调用前安全读取，有效标记存在时才有值。";
    }
    if (id == "thread.resumeContextArchitecture") {
        return "已校验的 AATR1 中，采集端 Agent 使用的 CONTEXT 位宽（32 或 64）。";
    }
    // 进程信息查询与调试器检测。
    if (id == "process.informationClass") {
        return "按 NtQueryInformationProcess 的进程、类别、大小固定格式解码；值是传入的信息类别；附加的调试输出另有标记；NTSTATUS 单独记录。";
    }
    if (id == "process.debuggerPresent") {
        return "取 IsDebuggerPresent 的返回，或 CheckRemoteDebuggerPresent 成功且 outputValid=1 时安全读到的 PBOOL，统一为 0 或 1。0 表示查询结果为没有调试器。";
    }
    if (id == "process.debuggerOutputValid") {
        return "CheckRemoteDebuggerPresent 的 outputValid 标记：0 表示没有采到输出（包括调用失败）；1 表示附带安全读到的 PBOOL；缺失时记为未采集。";
    }
    if (id == "process.debugQueryOutputValid") {
        return "NtQueryInformationProcess 类别 7、30、31 附加的输出标记：1 表示后面有调用成功、长度足够且安全读到的数值；0 表示没有采到数值；旧版摘要没有这个字段。";
    }
    if (id == "process.debugQueryOutputBits") {
        return "NtQueryInformationProcess 附加数值的位宽：ProcessDebugPort（7）和 ProcessDebugObjectHandle（30）按调用方指针位宽，ProcessDebugFlags（31）为 32 位 ULONG。";
    }
    if (id == "process.debugQueryOutput") {
        return "outputValid=1 时附加的 NtQueryInformationProcess 数值，0 和非 0 都按原值保留；缺失时记为未采集。";
    }
    // 进程创建请求。
    if (id == "process.creationFlags") {
        return "同一调用包里已校验的 APC1 CreateProcessA/W 传入标志，包括 CREATE_SUSPENDED（0x4），调用成功和失败都会记录。没有 APC1 的旧数据这个字段记为未采集。";
    }
    if (id == "process.nativeFlags" || id == "thread.nativeFlags")
    {
        return "已校验的 ANPC1 中原 NT 进程和线程创建标志。NtCreateUserProcess 调用才有线程标志。";
    }
    if (id.starts_with("process.")) {
        return "按 CreateProcess 的程序名和命令行固定格式解码；文件名取自程序名参数。";
    }
    // 文件、服务与网络请求。
    if (id == "file.requestedBytes" || id == "file.transferredBytes") {
        return "WriteFile 成功返回，且句柄、请求字节数、实际写入字节数的数字格式完整、总长短于采集端 64 个字符的详情下限时才有值。非 OVERLAPPED 调用且输出安全读到时记录完成字节数；调用失败、结果未知或详情更长时两项都没有值。";
    }
    if (id.starts_with("file.")) {
        return "按 CreateFile 或 CopyFile 的固定格式解码出的请求字段。";
    }
    if (id.starts_with("service.")) {
        return "按 CreateService 或 OpenService 的固定格式和完整的参数尾部解码出的请求字段。";
    }
    if (id == "network.domainLower") {
        return "从 GetAddrInfo、WinHttpConnect、InternetConnect 解码出的主机名，要求是合法的 ASCII 域名标签；去掉一个结尾的点；不含 IP 地址。";
    }
    if (id.starts_with("network.")) {
        return "从本次调用的格式文本和参数尾部解码出的网络请求字段。";
    }
    // 调用返回与其它字段。
    if (id == "result.status" || id == "result.statusDomain" || id == "result.returnBits") {
        return "API 返回标记：status 按该 API 的返回约定解释；状态未知时没有 status；GetAddrInfo 使用它自己的返回码。";
    }
    return "来自已校验的调用包或协议字段，或固定格式文本；旧版文本没有单独的完整性标记；缺失的值记为未采集；只代表这一次保存的观察。";
}

// 字符串与描述符分开构造，所有拥有型存储完成后才创建视图，避免vector扩容使视图悬空。
struct StaticCatalog {
    std::vector<ExpressionVariable> variables;
    std::vector<std::string> names;
    std::vector<RuleVariableDescriptor> descriptors;

    explicit StaticCatalog(std::span<const FieldBinding> fields)
        : variables(DescribeExpressionVariables(Phase::Observation, fields))
    {
        names.reserve(variables.size());
        descriptors.reserve(variables.size());
        for (const auto& variable : variables)
        {
            // 无$根条目显示有限函数名称；准入仍由共享解析器负责。
            names.push_back(variable.root.empty() ? variable.member : variable.root + "." + variable.member);
        }
        for (std::size_t index = 0; index < variables.size(); ++index)
        {
            const auto& variable = variables[index];
            const bool available = variable.availability == VariableAvailability::Bindable;
            // 集合保留实际类型，Frames是有限lambda接收者，Function不是普通值字段。
            const auto type = variable.type == VariableType::Bool ? FieldType::Bool :
                variable.type == VariableType::U64 ? FieldType::U64 :
                variable.type == VariableType::TextList || variable.type == VariableType::FrameList
                    ? FieldType::TextList : FieldType::Text;
            const auto declaredType = variable.type == VariableType::Bool ? "bool" :
                variable.type == VariableType::U64 ? "ulong" :
                variable.type == VariableType::FrameList ? "StackFrame[]" :
                variable.type == VariableType::TextList ? "string[]" :
                variable.type == VariableType::Function ? "function" : "string"; // 展示保留真实类型，和绑定资格分开。
            // 中英文来源走同一判断：API 可绑定字段取逐字段说明，其余取变量元数据里的通用说明。
            const bool apiField = available && !variable.canonicalField.empty() &&
                variable.context == VariableContext::ApiObservation; // 是否使用逐字段的 API 来源说明。
            const std::string_view source = apiField
                ? ApiPresetFieldSource(variable.canonicalField) : std::string_view(variable.sourceEn);
            const std::string_view sourceZh = apiField
                ? ApiPresetFieldSourceZh(variable.canonicalField) : std::string_view(variable.sourceZh);
            descriptors.push_back({names[index], available ? std::string_view(variable.canonicalField) : std::string_view{},
                type, variable.descriptionZh, variable.descriptionEn, source, available, declaredType, sourceZh});
        }
    }
};

} // namespace

std::span<const RuleVariableDescriptor> RuleVariableCatalog(RuleVariableContext context)
{
    if (context == RuleVariableContext::NativeStop)
    {
        static constexpr auto fields = ks::cli::behavior_analysis::control::NativeStopConditionFields(Phase::Observation);
        static const StaticCatalog catalog(fields);
        return catalog.descriptors;
    }
    if (context == RuleVariableContext::ApiObservation)
    {
        static const StaticCatalog catalog(ApiPresetBehaviorFields());
        return catalog.descriptors;
    }
    return {};
}

} // namespace Ksword::BehaviorAnalysis::Rules
