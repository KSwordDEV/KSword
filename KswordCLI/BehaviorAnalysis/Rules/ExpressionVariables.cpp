#include "ExpressionVariables.h"

#include <algorithm>
#include <iterator>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

constexpr ExpressionVariableRoot Roots[] = {
    {"$process", "pid和创建时间指事件进程或API调用方；其它成员保留当前API参数含义，不是调用方映像", "PID and creation time identify the event process or API caller; other members retain current-call parameter meanings, not caller image identity"},
    {"$thread", "原生事件线程；API中的调用线程及明确标注的恢复观察", "Native event thread; API caller thread and explicitly named resume observations"},
    {"$register", "同一原生停点已冻结的寄存器", "Registers frozen at the same native stop"},
    {"$call", "当前归档API调用的名称与分类", "Name and family of the current archived API call"},
    {"$args", "当前API调用已严格解码的参数，保留原字段分组", "Strictly decoded parameters of the current API call, retaining canonical groups"},
    {"$return", "当前API返回值和原错误域", "Current API return value and its original status domain"},
    {"$memory", "当前API已记录的内存请求与输出标量", "Memory request and output scalars recorded by the current API"},
    {"$stack", "同一API原包或原生停点的有界栈与预算状态；求值和历史读取不补采", "Bounded stack and budget status from the same API packet or native stop; evaluation and history reads never capture additional frames"},
    {"$actor", "API原包中的调用方进程身份", "Caller process identity from the API packet"},
    {"$target", "当前API请求中的目标身份，不冒充调用方或执行结果", "Target identity of the current API request, not the caller or an execution result"},
    {"$api", "当前API原目录字段", "Canonical current-API fields"},
    {"$result", "当前API返回观察的原目录字段", "Canonical fields of the current API return observation"},
    {"$stop", "同一原生事件已冻结的停点事实", "Frozen stop facts from the same native event"},
    {"$sandbox", "自有API单包规范化字段，不做跨事件归因", "Normalized fields of one owned API packet, without cross-event attribution"},
    {"$evidence", "当前归档观察的协议格式与阶段", "Protocol format and phase of the current archived observation"},
    {"$registry", "当前API严格解码的注册表参数", "Strictly decoded registry parameters of the current API"},
    {"$module", "请求模块名或单条返回模块记录，不是完整模块清单", "Requested module name or one returned module entry, not a complete module inventory"},
    {"$system", "当前系统查询的请求信息类", "Requested information class of the current system query"},
    {"$file", "当前文件API请求与明确的返回计数", "Current file API request and explicit returned counts"},
    {"$service", "当前服务API请求参数，不推断运行状态", "Current service API request parameters, without inferred running state"},
    {"$network", "当前网络API严格解码的参数，不推断传输成功", "Strictly decoded current network API parameters, without inferred transport success"},
    {"$apc", "当前API已记录的请求值，不是执行事实", "Request values recorded by the current API, not execution facts"},
    {"$context", "当前上下文API请求的寄存器值，不是冻结执行寄存器", "Register values requested by the current context API, not frozen execution registers"},
    {"$map", "当前映射API的请求保护和有效输出", "Requested protection and valid outputs of the current mapping API"},
};

struct Alias {
    std::string_view path;
    std::string_view field;
    VariableContext context;
    std::string_view zh;
    std::string_view en;
};

// 相同变量在不同来源下只选择明确角色，不把API目标身份冒充调用方。
constexpr Alias Aliases[] = {
    {"$process.pid", "stop.pid", VariableContext::NativeStop, "本次原生事件的进程ID", "Process ID of this native event"},
    {"$process.pid", "actor.pid", VariableContext::ApiObservation, "本次API调用方进程ID", "Caller process ID of this API observation"},
    {"$process.creationFileTime", "actor.creationFileTime", VariableContext::ApiObservation, "协议有效位确认的调用方进程创建时间", "Caller process creation time confirmed by the protocol validity bit"},
    {"$thread.tid", "stop.tid", VariableContext::NativeStop, "本次原生事件的线程ID", "Thread ID of this native event"},
    {"$thread.tid", "sandbox.tid", VariableContext::ApiObservation, "同一已核验API原包的调用线程ID", "Caller thread ID from the same verified API packet"},
    {"$thread.creationFileTime", "stop.thread.creationFileTime", VariableContext::NativeStop, "匹配本次事件强实例的线程创建时间", "Thread creation time matched to this event's strong identity"},
    {"$thread.enrolledAfterStop", "stop.thread.enrolledAfterStop", VariableContext::NativeStop, "本事件线程登记时的停点序号，0为已知值", "Stop ordinal at event-thread enrollment; zero is a known value"},
    {"$thread.enrolledThreads", "stop.thread.enrolledThreads", VariableContext::NativeStop, "本次事件已采集的登记线程数", "Enrolled thread count captured for this event"},
    {"$call.name", "api.name", VariableContext::ApiObservation, "当前API导出名", "Current API export name"},
    {"$call.family", "api.family", VariableContext::ApiObservation, "当前API业务分类", "Current API business family"},
    {"$stack.Count", "stack.count", VariableContext::ApiObservation, "同包真正保存的帧地址数量，不是完整物理栈深度", "Number of frame addresses actually stored in the same packet, not full physical stack depth"},
    {"$stack.Depth", "stack.depth", VariableContext::ApiObservation, "预算完整且采集成功时的帧数；其它情况为Unknown", "Frame count only when capture succeeded within its known budget; otherwise Unknown"},
    {"$stack.Count", "stack.count", VariableContext::NativeStop, "同一真实停点保存的帧数，展开失败时也可保留已采前缀", "Number of frames stored at the same native stop, including a retained prefix after an unwind failure"},
    {"$stack.Depth", "stack.depth", VariableContext::NativeStop, "同一停点展开成功且完整、未截断时的帧数；其它情况为Unknown", "Frame count only for a successful complete untruncated unwind at the same native stop; otherwise Unknown"},
    {"$stack.Symbols", "stack.symbols", VariableContext::NativeStop, "同停点逐帧已采函数名，供Regex.AnyMatch；缺符号保持未知", "Captured per-frame function names at the same stop for Regex.AnyMatch; missing symbols remain unknown"},
    {"$stack.Modules", "stack.modules", VariableContext::NativeStop, "同停点逐帧已采模块名，供Regex.AnyMatch；缺模块保持未知", "Captured per-frame module names at the same stop for Regex.AnyMatch; missing modules remain unknown"},
    {"$stack.Symbols", "stack.symbols", VariableContext::ApiObservation, "同包地址已归档的EXE侧函数名观察；缺名称保持未知", "Archived EXE-side function-name observations of same-packet addresses; missing names remain unknown"},
    {"$stack.Modules", "stack.modules", VariableContext::ApiObservation, "同包地址已归档的EXE侧模块名观察；缺名称保持未知", "Archived EXE-side module-name observations of same-packet addresses; missing names remain unknown"},
};

struct MissingVariable {
    std::string_view member;
    VariableType type;
    VariableAvailability availability;
    std::string_view zh;
    std::string_view en;
};

constexpr MissingVariable MissingStack[] = {
    {"count", VariableType::U64, VariableAvailability::NotCollected, "当前原包或停点真正保存的帧数，不是完整物理栈深度", "Number of frames actually stored in the current packet or stop, not full physical stack depth"},
    {"depth", VariableType::U64, VariableAvailability::NotCollected, "预算已知、未失败且未截断时的帧数；其它情况为Unknown", "Frame count only when the budget is known and capture neither failed nor truncated; otherwise Unknown"},
    {"captureLimit", VariableType::U64, VariableAvailability::NotCollected, "当前来源的帧保存上限，KST1为8，KST2及原生停点最多32", "Frame storage limit for this source: 8 for KST1, up to 32 for KST2 and native stops"},
    {"attempted", VariableType::Bool, VariableAvailability::NotCollected, "原包是否记录已尝试采集栈", "Whether the packet records an attempted stack capture"},
    {"failed", VariableType::Bool, VariableAvailability::NotCollected, "原包显式失败为true；预算已知且成功为false，旧格式未声明则Unknown", "True for explicit packet capture failure; false for successful known-budget capture; Unknown when legacy metadata does not declare it"},
    {"budgetKnown", VariableType::Bool, VariableAvailability::NotCollected, "是否有预算完整性元数据，旧KST1为false", "Whether budget-completeness metadata exists; false for legacy KST1"},
    {"truncated", VariableType::Bool, VariableAvailability::NotCollected, "是否因采集预算截断；旧KST1为Unknown", "Whether capture was truncated by its budget; Unknown for legacy KST1"},
    {"complete", VariableType::Bool, VariableAvailability::NotCollected, "预算已知且未失败、未截断；不保证机器完整物理栈", "Known-budget capture without failure or truncation; not a guarantee of the entire physical stack"},
    {"firstIP", VariableType::U64, VariableAvailability::NotCollected, "已保存首帧地址，可能属于Hook DLL，不宣称用户调用者", "First stored frame address; may belong to the Hook DLL and is not labeled as the user caller"},
    {"lastIP", VariableType::U64, VariableAvailability::NotCollected, "已保存末帧地址；截断时不代表真实栈底", "Last stored frame address; not the actual stack bottom when truncated"},
    {"frame0", VariableType::U64, VariableAvailability::NotCollected, "原快照第0帧地址，无模块或符号推断", "Frame address at zero-based index 0 in the original snapshot; no module or symbol inference"},
    {"frame1", VariableType::U64, VariableAvailability::NotCollected, "原快照第1帧地址，无模块或符号推断", "Frame address at zero-based index 1 in the original snapshot; no module or symbol inference"},
    {"frame2", VariableType::U64, VariableAvailability::NotCollected, "原快照第2帧地址，无模块或符号推断", "Frame address at zero-based index 2 in the original snapshot; no module or symbol inference"},
    {"frame3", VariableType::U64, VariableAvailability::NotCollected, "原快照第3帧地址，无模块或符号推断", "Frame address at zero-based index 3 in the original snapshot; no module or symbol inference"},
    {"frames", VariableType::FrameList, VariableAvailability::Unsupported, "原包可保留最多32个地址；当前标量表达式不支持集合、索引或帧遍历", "The packet may retain up to 32 addresses; current scalar expressions do not support collections, indexing or frame iteration"},
    {"module", VariableType::Text, VariableAvailability::NotCollected, "原生快照可保存逐帧模块，当前标量表达式尚无逐帧模块输入", "Native snapshots can store per-frame modules; scalar expressions do not yet expose per-frame module inputs"},
    {"symbol", VariableType::Text, VariableAvailability::NotCollected, "原生快照可保存已解析函数名，当前标量表达式尚无逐帧符号输入", "Native snapshots can store resolved function names; scalar expressions do not yet expose per-frame symbol inputs"},
};

// 函数只开放声明式的有限匹配，不执行任意C#或外部委托。
constexpr MissingVariable MissingFunctions[] = {
    {"Regex.IsMatch", VariableType::Function, VariableAvailability::Bindable, "匹配完整已知文本；ASCII模式最多256字节，共享谓词工作预算", "Matches complete known text; ASCII patterns up to 256 bytes share the predicate work budget"},
    {"System.Text.RegularExpressions.Regex.IsMatch", VariableType::Function, VariableAvailability::Bindable, "Regex.IsMatch的完整名称；有限ASCII正则，不开放.NET执行器", "Fully qualified Regex.IsMatch alias; bounded ASCII regular expressions without a .NET runtime"},
    {"Regex.AnyMatch", VariableType::Function, VariableAvailability::Bindable, "对已采名称集合匹配；缺名称或范围不完整且无命中时为Unknown", "Matches captured name collections; missing names or incomplete scope without a match return Unknown"},
};

struct FieldDescription {
    std::string_view field;
    std::string_view zh;
    std::string_view en;
};

constexpr FieldDescription FieldDescriptions[] = {
    {"process.application", "CreateProcess的application参数；不是调用方进程映像", "CreateProcess application argument; not the caller process image"},
    {"process.applicationBaseLower", "application参数的文件名小写，不是已验证的可执行文件身份", "Lowercase basename of the application argument, not a verified executable identity"},
    {"process.commandLine", "CreateProcess的command-line请求参数", "Command-line request argument of CreateProcess"},
    {"process.creationFlags", "APC1原CreateProcess请求标志；不表示当前挂起、Agent就绪或执行", "APC1 original CreateProcess request flags; not current suspension, Agent readiness or execution"},
    {"process.informationClass", "NtQueryInformationProcess请求的信息类", "Requested information class of NtQueryInformationProcess"},
    {"process.debuggerPresent", "当前调试查询明确返回的0/1；不是API成功标志", "Explicit normalized 0/1 output of the current debugger query; not an API-success flag"},
    {"process.debugQueryOutput", "有效位确认的当前进程查询输出标量；未采集不补零", "Current process-query output scalar confirmed by its validity bit; missing does not become zero"},
    {"process.debugQueryOutputValid", "当前进程查询输出的安全读取有效位", "Safe-read validity marker for the current process-query output"},
    {"process.debugQueryOutputBits", "当前进程查询输出标量的原位宽", "Original bit width of the current process-query output scalar"},
    {"process.debuggerOutputValid", "当前CheckRemoteDebuggerPresent输出有效位", "Output-validity marker of the current CheckRemoteDebuggerPresent call"},
    {"thread.previousSuspendCount", "目标线程成功恢复调用的原挂起计数，不是当前挂起状态", "Previous suspend count returned by a successful target-thread resume call, not current suspend state"},
    {"thread.resumeIp", "目标线程原恢复调用前安全读取的IP，不是调用线程IP或执行证据", "Safely observed target-thread IP before the original resume call, not the caller-thread IP or execution evidence"},
    {"thread.resumeContextArchitecture", "读取目标线程恢复前IP所用的CONTEXT位数", "CONTEXT bit width used to observe the target-thread IP before resume"},
    {"memory.newProtection", "当前内存API请求的新保护值", "New protection requested by the current memory API"},
    {"memory.oldProtection", "当前内存API有效位确认的原保护输出", "Old-protection output confirmed by the current memory API validity bit"},
    {"memory.outputBase", "当前内存API有效位确认的输出基址", "Output base confirmed by the current memory API validity bit"},
    {"memory.outputBytes", "当前内存API有效位确认的输出长度", "Output byte count confirmed by the current memory API validity bit"},
    {"memory.allocationType", "当前内存分配请求的allocation-type标志", "Allocation-type flags requested by the current memory allocation call"},
    {"memory.operation", "当前原协议明确记录的内存操作类型", "Memory operation kind explicitly recorded by the current protocol"},
};

bool HasField(std::span<const FieldBinding> catalog, std::string_view id) noexcept
{
    return std::any_of(catalog.begin(), catalog.end(), [id](const auto& field) { return field.id == id; });
}

// 返回原目录中的ID和阶段，未到当前阶段的字段仍由同一个准备器拒绝。
ExpressionVariableBinding FindField(std::string_view id, Phase phase,
    std::span<const FieldBinding> catalog) noexcept
{
    ExpressionVariableBinding result;
    for (const auto& field : catalog)
    {
        if (field.id != id)
        {
            continue;
        }
        result = {field.id, VariableAvailability::NotInPhase};
        if (field.phase == phase)
        {
            result.availability = VariableAvailability::Bindable;
            break;
        }
    }
    return result;
}

// 参数名保留完整canonical分组，避免不同API中的同名参数发生碰撞。
bool ArgumentField(std::string_view id) noexcept
{
    constexpr std::string_view prefixes[] = {
        "registry.", "module.", "system.", "process.", "file.", "service.", "network.",
        "memory.", "apc.", "context.", "map.",
    };
    return std::any_of(std::begin(prefixes), std::end(prefixes),
        [id](std::string_view prefix) { return id.starts_with(prefix); });
}

// NativeStopRegisterFields的寄存器只按传入目录投影，未硬编码第二份寄存器清单。
bool RegisterField(std::string_view id) noexcept
{
    constexpr std::string_view prefix = "stop.thread.";
    if (!id.starts_with(prefix))
    {
        return false;
    }
    const auto name = id.substr(prefix.size());
    // 只承认AMD64寄存器形态；目录中的其它线程元数据不能变成寄存器变量。
    return name == "eflags" || (name.size() == 3 && name[0] == 'r' &&
        ((name[1] == 'a' || name[1] == 'b' || name[1] == 'c' || name[1] == 'd') && name[2] == 'x')) ||
        name == "rip" || name == "rsp" || name == "rbp" || name == "rsi" || name == "rdi" ||
        name == "r8" || name == "r9" || (name.size() == 3 && name[0] == 'r' && name[1] == '1' &&
            name[2] >= '0' && name[2] <= '5');
}

VariableType DescribeType(FieldType type) noexcept
{
    switch (type)
    {
    case FieldType::Bool: return VariableType::Bool;
    case FieldType::U64: return VariableType::U64;
    case FieldType::Text: return VariableType::Text;
    case FieldType::TextList: return VariableType::TextList;
    }
    return VariableType::U64;
}

void SourceDescription(ExpressionVariable& variable)
{
    if (variable.context == VariableContext::NativeStop)
    {
        variable.sourceZh = "只读取同一次原生事件冻结的快照；没采到的字段记为未采集；不读取现场，也不解析符号";
        variable.sourceEn = "Consumes only the frozen snapshot of the same native event; absent fields remain NotCollected; no live reads or symbol resolution";
        variable.cost = VariableCost::ExistingSnapshot;
    }
    else if (variable.context == VariableContext::ApiObservation)
    {
        variable.sourceZh = "只读取当前保存的 API 调用包及其已有的解码结果；有效标记和质量保持原样；不关联其它调用，也不查询现场";
        variable.sourceEn = "Consumes only the current archived API packet and its existing strict projection; retains validity bits and quality; no other-call joins or live queries";
        variable.cost = VariableCost::ExistingObservation;
    }
    else
    {
        variable.sourceZh = "只读取调用方提供的字段目录和同阶段样本；缺失的值保持原有质量";
        variable.sourceEn = "Consumes only the caller-provided catalog and same-phase samples; missing values retain their original quality";
        variable.cost = VariableCost::ExistingObservation;
    }
}

void AddVariable(std::vector<ExpressionVariable>& output, std::string path, const FieldBinding& field,
    Phase phase, VariableContext context, std::string_view zh = {}, std::string_view en = {})
{
    const auto dot = path.find('.');
    ExpressionVariable variable;
    variable.root = path.substr(0, dot);
    variable.member = dot == std::string::npos ? std::string{} : path.substr(dot + 1);
    variable.canonicalField = field.id;
    variable.type = DescribeType(field.type);
    variable.descriptionZh = zh.empty() ? "已登记字段：" + std::string(field.id) : std::string(zh);
    variable.descriptionEn = en.empty() ? "Registered field: " + std::string(field.id) : std::string(en);
    // 上下文语义比变量外观优先；例如process.application绝不能显示成调用方映像。
    for (const auto& description : FieldDescriptions)
    {
        if (description.field == field.id)
        {
            variable.descriptionZh = description.zh;
            variable.descriptionEn = description.en;
            break;
        }
    }
    variable.phase = field.phase;
    variable.context = context;
    variable.availability = field.phase == phase ? VariableAvailability::Bindable : VariableAvailability::NotInPhase;
    SourceDescription(variable);
    if (field.id.starts_with("stack."))
    {
        for (const auto& stack : MissingStack)
        {
            if (field.id.substr(6) == stack.member)
            {
                variable.descriptionZh = stack.zh;
                variable.descriptionEn = stack.en;
                break;
            }
        }
        if (context == VariableContext::NativeStop)
        {
            // 原owner已在事件内采集，编辑目录和条件判断只消费该不可变快照。
            variable.sourceZh = "同一次原生事件所在线程冻结的 R3 栈；地址和可用的本地符号在事件发生时采集，判断条件和查询时不再重新展开；完整性不足时结果为未知";
            variable.sourceEn = "R3 stack frozen for the same native event thread; the original owner captures addresses and available local symbols; evaluation and Query never unwind again; insufficient completeness remains Unknown";
        }
        else
        {
            variable.sourceZh = "同一 API 调用包里有上限的 KST2 或旧版 KST1 地址快照，以及同一条记录里接收时保存的名称；判断时不重新展开，也不查询现场；旧格式的完整性和缺少的名称记为未知";
            variable.sourceEn = "Bounded KST2 or legacy KST1 addresses and archived receive-time name observations from the same record; evaluation never unwinds or queries live state; legacy completeness and missing names remain Unknown";
        }
    }
    output.push_back(std::move(variable));
}

} // namespace

std::span<const ExpressionVariableRoot> ExpressionVariableRoots() noexcept
{
    return Roots;
}

VariableContext ExpressionVariableContext(std::span<const FieldBinding> catalog) noexcept
{
    if (HasField(catalog, "stop.pid"))
    {
        return VariableContext::NativeStop;
    }
    if (HasField(catalog, "api.name") || HasField(catalog, "api.family"))
    {
        return VariableContext::ApiObservation;
    }
    return VariableContext::FieldCatalog;
}

ExpressionVariableBinding BindExpressionVariable(std::string_view path, Phase phase,
    std::span<const FieldBinding> catalog) noexcept
{
    if (!path.starts_with('$'))
    {
        return {};
    }
    if (path.starts_with("$stack."))
    {
        const auto member = path.substr(7); // 同时接受canonical成员和编辑器展示的首字母大写成员。
        const auto matchesMember = [member](std::string_view canonical) noexcept
        {
            if (member == canonical)
            {
                return true;
            }
            // 只规范已登记成员的首字母，不把任意拼写或其它字段变成栈输入。
            return !member.empty() && member.size() == canonical.size() &&
                canonical.front() >= 'a' && canonical.front() <= 'z' &&
                member.front() == canonical.front() - ('a' - 'A') &&
                member.substr(1) == canonical.substr(1);
        };
        for (const auto& field : catalog)
        {
            if (field.id.starts_with("stack.") && matchesMember(field.id.substr(6)))
            {
                return FindField(field.id, phase, catalog);
            }
        }
        for (const auto& variable : MissingStack)
        {
            if (matchesMember(variable.member))
            {
                return {{}, variable.availability};
            }
        }
        return {};
    }
    const auto context = ExpressionVariableContext(catalog);
    for (const auto& alias : Aliases)
    {
        if (alias.path == path && alias.context == context)
        {
            return FindField(alias.field, phase, catalog);
        }
    }
    if (context == VariableContext::NativeStop && path.starts_with("$register."))
    {
        // 比较视图片段，不分配临时字符串，也不让任意thread字段冒充寄存器。
        for (const auto& field : catalog)
        {
            if (RegisterField(field.id) && field.id.substr(12) == path.substr(10))
            {
                return FindField(field.id, phase, catalog);
            }
        }
        return {};
    }
    if (context == VariableContext::ApiObservation && path.starts_with("$return."))
    {
        for (const auto& field : catalog)
        {
            if (field.id.starts_with("result.") && field.id.substr(7) == path.substr(8))
            {
                return FindField(field.id, phase, catalog);
            }
        }
        return {};
    }
    if (context == VariableContext::ApiObservation && path.starts_with("$args."))
    {
        const auto id = path.substr(6);
        return ArgumentField(id) ? FindField(id, phase, catalog) : ExpressionVariableBinding{};
    }
    // 通用形式保留canonical路径本身，例如$target.pid、$file.path和$stop.address。
    return FindField(path.substr(1), phase, catalog);
}

std::vector<ExpressionVariable> DescribeExpressionVariables(Phase phase,
    std::span<const FieldBinding> catalog)
{
    std::vector<ExpressionVariable> output;
    const auto context = ExpressionVariableContext(catalog);
    for (const auto& field : catalog)
    {
        const auto canonicalPath = "$" + std::string(field.id);
        const auto bound = BindExpressionVariable(canonicalPath, field.phase, catalog);
        // 上下文别名优先；不同canonical角色不得悄悄复用同一个输入变量名。
        if (bound.canonicalField == field.id)
        {
            AddVariable(output, canonicalPath, field, phase, context);
        }
        if (context == VariableContext::NativeStop && RegisterField(field.id))
        {
            AddVariable(output, "$register." + std::string(field.id.substr(12)), field, phase, context,
                "本事件线程已冻结的原寄存器值", "Original register value frozen for this event thread");
        }
        if (context == VariableContext::ApiObservation && field.id.starts_with("result."))
        {
            AddVariable(output, "$return." + std::string(field.id.substr(7)), field, phase, context,
                "当前API已记录的返回字段；错误域不转换", "Recorded return field of the current API; status domains are not converted");
        }
        if (context == VariableContext::ApiObservation && ArgumentField(field.id))
        {
            AddVariable(output, "$args." + std::string(field.id), field, phase, context,
                "当前API严格投影的字段；请求与实际输出按原字段名区分", "Strictly projected current-call field; canonical names distinguish requests from actual outputs");
        }
        for (const auto& alias : Aliases)
        {
            if (alias.context == context && alias.field == field.id)
            {
                AddVariable(output, std::string(alias.path), field, phase, context, alias.zh, alias.en);
            }
        }
    }
    const auto addMissing = [&](std::string_view root, const MissingVariable& missing)
    {
        ExpressionVariable variable;
        variable.root = root;
        variable.member = missing.member;
        variable.type = missing.type;
        variable.descriptionZh = missing.zh;
        variable.descriptionEn = missing.en;
        variable.sourceZh = "当前字段目录里没有对应的采集数据，不生成字段，也不生成空值样本";
        variable.sourceEn = "No corresponding collected fact exists in current catalogs; no canonical field or empty sample is synthesized";
        if (missing.availability == VariableAvailability::Bindable)
        {
            variable.sourceZh = missing.type == VariableType::Function
                ? "条件解释器自带的有限函数；只读取当前输入，计算量计入这条条件的预算"
                : "同一原生停点已采集的名称视图；只能作为 Frames.Any 的接收者，不复制栈，也不查询现场";
            variable.sourceEn = missing.type == VariableType::Function
                ? "Bounded declarative function of the shared evaluator; consumes current inputs within the original predicate work budget"
                : "Captured name view from the same native stop; only a Frames.Any receiver, without stack copying or live queries";
            variable.cost = missing.type == VariableType::Function ? VariableCost::None : VariableCost::ExistingSnapshot;
        }
        variable.phase = phase;
        variable.context = context;
        variable.availability = missing.availability;
        output.push_back(std::move(variable));
    };
    for (const auto& missing : MissingStack)
    {
        if (missing.member == "frames" && HasField(catalog, "stack.symbols"))
        {
            addMissing("$stack", {"Frames", VariableType::FrameList, VariableAvailability::Bindable,
                "仅支持Frames.Any(f => Regex.IsMatch(f.Symbol/Module, pattern))，不复制或重新展开栈",
                "Only Frames.Any(f => Regex.IsMatch(f.Symbol/Module, pattern)); no stack copying or live unwinding"});
            continue;
        }
        const auto existing = std::any_of(output.begin(), output.end(), [&](const auto& variable)
        {
            return variable.root == "$stack" && variable.member == missing.member;
        });
        if (!existing)
        {
            addMissing("$stack", missing);
        }
    }
    for (const auto& missing : MissingFunctions)
    {
        if (missing.member != "Regex.AnyMatch" || HasField(catalog, "stack.symbols"))
        {
            addMissing({}, missing);
        }
    }
    std::sort(output.begin(), output.end(), [](const auto& left, const auto& right)
    {
        if (left.root != right.root) return left.root < right.root;
        if (left.member != right.member) return left.member < right.member;
        return left.phase < right.phase;
    });
    return output;
}

} // namespace Ksword::BehaviorAnalysis::Rules
