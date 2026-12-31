#include "ProjectNativeException.h"
#include "NativeExceptionUnwindDocument.h"
#include "NativeImageWriteContinuityDocument.h"
#include "NativeProcessMitigationDocument.h"
#include "NativeImageEntryFailureDocument.h"

#include "ProjectStorage.h"
#include "../Rules/RuleExpression.h" // 严格核对规则输出声明的共享表达式版本，不加载任何规则。

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace native = ks::cli::behavior_analysis::control;
namespace archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 输入原可空数值，保留未知与已知零的区别。
template<class T>
V OptionalNumber(const std::optional<T>& value)
{
    return value ? Number(*value) : V::makeNull();
}

// 输入字段对象和键名，仅接纳真实JSON bool。
bool Boolean(const V& object, std::string_view key, bool& value)
{
    const auto* field = object.find(key); // 当前严格对象中的实际字段。
    return field && field->tryGetBool(value);
}

// 输入规范十进制字符串字段，限制原Win32无符号宽度。
bool Dword(const V& object, std::string_view key, std::uint32_t& value)
{
    std::uint64_t parsed = 0; // 无损中间值，防止窄化接受溢出。
    if (!GetNumber(object, key, parsed) || parsed > MAXDWORD)
    {
        return false;
    }
    value = static_cast<std::uint32_t>(parsed);
    return true;
}

bool ValidExceptionRelease(const native::NativeExceptionRecord& record)
{
    if (!record.release) return true; // 旧自动分派及旧包不补停止身份。
    if (!record.snapshot || record.key.kind != native::NativeExceptionRecordKind::Continuation) return false;
    const auto& source = *record.release;
    const auto& r = source.attempt.request;
    return r.owner == record.snapshot->owner && r.event == record.key.event &&
        IsUuid(r.groupId) && IsUuid(r.stopId) && !r.requestId.empty() && r.requestId.size() <= 128 &&
        r.expectedStateRevision && r.expectedStateRevision < UINT64_MAX &&
        source.attempt.issuedRevision == r.expectedStateRevision + 1 &&
        IsUuid(source.eventThread.threadId) && source.eventThread.processInstanceId == record.snapshot->processInstanceId &&
        IsUuid(source.eventThread.processInstanceId) && native::ValidExceptionDisposition(r.exceptionDisposition) &&
        ((r.exceptionDisposition == native::ExceptionDisposition::Default && record.continueDisposition == DBG_EXCEPTION_NOT_HANDLED) ||
            (record.snapshot->exception.exceptionCode == EXCEPTION_BREAKPOINT &&
                record.continueDisposition == (r.exceptionDisposition == native::ExceptionDisposition::Handled ?
                    DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED)));
}

V ContinuationDocument(const native::NativeExceptionRecord& record)
{
    Evidence::JsonObject fields{{"disposition", Number(record.continueDisposition)},
        {"error", Number(record.continueError)}, {"continued", V::makeBool(record.continued)}};
    if (record.release) {
        const auto& source = *record.release;
        const auto& r = source.attempt.request;
        fields.emplace_back("release", Object({{"groupId", Text(r.groupId)}, {"stopId", Text(r.stopId)},
            {"requestId", Text(r.requestId)}, {"expectedStateRevision", Number(r.expectedStateRevision)},
            {"issuedRevision", Number(source.attempt.issuedRevision)},
            {"exceptionDisposition", Text(native::ExceptionDispositionName(r.exceptionDisposition))},
            {"eventThread", Object({{"threadId", Text(source.eventThread.threadId)},
                {"processInstanceId", Text(source.eventThread.processInstanceId)}})}}));
    }
    return V::makeObject(std::move(fields));
}

bool ReadExceptionRelease(const V& value, native::NativeExceptionRecord& record)
{
    native::NativeExceptionRelease source;
    auto& r = source.attempt.request;
    r.owner = record.snapshot->owner; r.event = record.key.event;
    const auto* thread = value.find("eventThread");
    const auto* disposition = value.find("exceptionDisposition");
    const auto* request = value.find("requestId");
    std::string choice;
    if (!Fields(value, {"groupId", "stopId", "requestId", "expectedStateRevision", "issuedRevision", "exceptionDisposition", "eventThread"}) ||
        !GetUuid(value, "groupId", r.groupId) || !GetUuid(value, "stopId", r.stopId) ||
        !request || !request->tryGetString(r.requestId) || !disposition || !disposition->tryGetString(choice) ||
        !GetNumber(value, "expectedStateRevision", r.expectedStateRevision) ||
        !GetNumber(value, "issuedRevision", source.attempt.issuedRevision) || !thread ||
        !Fields(*thread, {"threadId", "processInstanceId"}) || !GetUuid(*thread, "threadId", source.eventThread.threadId) ||
        !GetUuid(*thread, "processInstanceId", source.eventThread.processInstanceId)) return false;
    const auto parsed = native::ParseExceptionDisposition(choice);
    if (!parsed) return false;
    r.exceptionDisposition = *parsed;
    record.release = std::move(source);
    return ValidExceptionRelease(record);
}

// 输入可空无损字段，未知不补零；已知值必须可表示为目标类型。
template<class T>
bool ReadOptional(const V& object, std::string_view key, std::optional<T>& out)
{
    if (IsNull(object, key))
    {
        out.reset();
        return true;
    }
    std::uint64_t value = 0; // 历史数值的完整64位表示。
    if (!GetNumber(object, key, value) || value > (std::numeric_limits<T>::max)())
    {
        return false;
    }
    out = static_cast<T>(value);
    return true;
}

// 输入修订1冻结记录，输出明确的机器/寄存器/TEB来源；Unknown不序列化零寄存器。
V CaptureDocument(const native::NativeExceptionCapture& capture)
{
    Evidence::JsonArray registers; // 原AX/CX/DX/BX/SP/BP/SI/DI顺序，无宿主宽度强转。
    for (const auto value : capture.gpr)
        registers.push_back(Number(value));
    return Object({
        {"revision", Number(capture.revision)}, {"targetMachine", Number(capture.targetMachine)},
        {"context", capture.contextMachine ? Object({
            {"machine", Number(capture.contextMachine)}, {"pointerBytes", Number(capture.pointerBytes)},
            {"source", Text("Wow64GetThreadContext")}, {"modeProof", Number(capture.modeProof)},
            {"gpr", V::makeArray(std::move(registers))}, {"ip", Number(capture.ip)},
            {"flags", Number(capture.flags)}, {"cs", Number(capture.cs)}, {"fs", Number(capture.fs)}
        }) : V::makeNull()},
        {"teb", capture.teb ? Object({{"address", Number(*capture.teb)},
            {"source", Text("Wow64GetThreadSelectorEntry/SegFs/NT_TIB32")}}) : V::makeNull()},
        {"modeError", Number(capture.modeError)}
    });
}

// 输入新采集正文及原异常，恢复纯值；严格拒未知修订、宿主宽度和事件IP/SP矛盾。
bool ReadCapture(const V& value, native::NativePendingEvent& event)
{
    native::NativeExceptionCapture capture; // 校验成功后才发布到历史快照。
    std::uint32_t revision = 0; // 规范十进制修订，不允许未知扩展静默降级。
    if (!Fields(value, {"revision", "targetMachine", "context", "teb", "modeError"}) ||
        !Dword(value, "revision", revision) || revision != 1 ||
        !Dword(value, "targetMachine", capture.targetMachine) || capture.targetMachine != IMAGE_FILE_MACHINE_I386 ||
        !Dword(value, "modeError", capture.modeError))
        return false;
    const auto& context = *value.find("context"); // null表示本事件模式或读取未能确认。
    if (context.isNull())
    {
        if (!capture.modeError || !event.exceptionContextError || capture.modeError != event.exceptionContextError ||
            event.exceptionThreadInstructionPointer || event.exceptionThreadStackPointer ||
            event.exceptionStackBase || event.exceptionStackLimit || event.exceptionStackAllocationBase ||
            event.exceptionStackBoundsAttempted || !IsNull(value, "teb"))
            return false;
    }
    else
    {
        const auto* registers = context.find("gpr"); // 八项32位寄存器，不能截断接受64位值。
        const auto* list = registers ? registers->asArray() : nullptr;
        std::uint32_t ip = 0; // 临时窄值只在完整范围核验后采用。
        if (!Fields(context, {"machine", "pointerBytes", "source", "modeProof", "gpr", "ip", "flags", "cs", "fs"}) ||
            !Dword(context, "machine", capture.contextMachine) || capture.contextMachine != IMAGE_FILE_MACHINE_I386 ||
            !Dword(context, "pointerBytes", capture.pointerBytes) || capture.pointerBytes != 4 ||
            !IsString(context, "source", "Wow64GetThreadContext") ||
            !Dword(context, "modeProof", capture.modeProof) || (capture.modeProof != 1 && capture.modeProof != 2) ||
            !Dword(context, "ip", ip) || !ip || !Dword(context, "flags", capture.flags) ||
            !Dword(context, "cs", capture.cs) || !capture.cs || capture.cs > UINT16_MAX ||
            !Dword(context, "fs", capture.fs) || !capture.fs || capture.fs > UINT16_MAX ||
            !list || list->size() != capture.gpr.size() || capture.modeError || event.exceptionContextError ||
            !event.exceptionThreadCreationTime || !*event.exceptionThreadCreationTime || !event.exceptionStackBoundsAttempted)
            return false;
        capture.ip = ip;
        for (std::size_t index = 0; index < list->size(); ++index)
        {
            const auto holder = Object({{"value", (*list)[index]}}); // 复用规范无损数值检查。
            std::uint32_t number = 0; // 当前实际32位原寄存器。
            if (!Dword(holder, "value", number))
                return false;
            capture.gpr[index] = number;
        }
        if (!capture.gpr[4] || event.exceptionThreadInstructionPointer != capture.ip ||
            event.exceptionThreadStackPointer != capture.gpr[4] ||
            (capture.modeProof == 2 && event.exceptionAddress != capture.ip))
            return false;
        const auto fits32 = [](const std::optional<std::uint64_t>& number) {
            return !number || (*number && *number <= UINT32_MAX);
        }; // 栈界/分配地址来自32位目标，不从64位现场窄化。
        if (!fits32(event.exceptionStackBase) || !fits32(event.exceptionStackLimit) ||
            !fits32(event.exceptionStackAllocationBase) ||
            (bool(event.exceptionStackBase) != bool(event.exceptionStackLimit)) ||
            (event.exceptionStackBase && *event.exceptionStackLimit >= *event.exceptionStackBase))
            return false;
        if (!IsNull(value, "teb"))
        {
            const auto& teb = *value.find("teb"); // 原FS描述符基址的来源记录。
            std::uint32_t address = 0; // NT_TIB32不能使用宿主地址宽度。
            if (!Fields(teb, {"address", "source"}) || !Dword(teb, "address", address) || !address ||
                !IsString(teb, "source", "Wow64GetThreadSelectorEntry/SegFs/NT_TIB32"))
                return false;
            capture.teb = address;
        }
        if ((!event.exceptionStackBoundsError && (!capture.teb || !event.exceptionStackBase ||
                !event.exceptionStackAllocationBase)) || (event.exceptionStackBase && !capture.teb))
            return false;
    }
    event.exceptionCapture = capture;
    return true;
}

// 输入冻结异常，输出原始异常字段；只写NumberParameters实际覆盖的参数。
V Exception(const native::NativePendingEvent& event)
{
    Evidence::JsonArray parameters; // 同事件有效参数，不序列化数组未使用的尾部。
    const auto count = (std::min)(event.exceptionParameterCount.value_or(0), std::uint32_t{15});
    for (std::uint32_t index = 0; index < count; ++index)
    {
        parameters.push_back(Number(event.exceptionInformation[index]));
    }
    Evidence::JsonObject document{
        {"eventCode", V::makeUInt(event.eventCode)},
        {"code", OptionalNumber(event.exceptionCode)},
        {"flags", OptionalNumber(event.exceptionFlags)},
        {"firstChance", event.exceptionFirstChance ? V::makeBool(*event.exceptionFirstChance) : V::makeNull()},
        {"address", OptionalNumber(event.exceptionAddress)},
        {"parameterCount", OptionalNumber(event.exceptionParameterCount)},
        {"parameters", V::makeArray(std::move(parameters))},
        {"instructionPointer", OptionalNumber(event.exceptionThreadInstructionPointer)},
        {"stackPointer", OptionalNumber(event.exceptionThreadStackPointer)},
        {"contextError", Number(event.exceptionContextError)},
        {"stackBase", OptionalNumber(event.exceptionStackBase)},
        {"stackLimit", OptionalNumber(event.exceptionStackLimit)},
        {"stackAllocationBase", OptionalNumber(event.exceptionStackAllocationBase)},
        {"stackBoundsError", Number(event.exceptionStackBoundsError)},
        {"stackBoundsAttempted", V::makeBool(event.exceptionStackBoundsAttempted)},
        {"ledgerOwned", V::makeBool(event.ledgerOwned)},
        {"continuationIndeterminate", V::makeBool(event.continuationIndeterminate)}
    };
    if (event.exceptionCapture)
        document.emplace_back("capture", CaptureDocument(*event.exceptionCapture));
    if (event.exceptionDebugContext)
        document.emplace_back("debugContext", NativeExceptionDebugContextDocument(event.exceptionDebugContext));
    return V::makeObject(std::move(document));
}

// 输入同一不可变snapshot，为现有纯值分析适配器提供实际字段；不创建活owner或读取现场。
V Behavior(const native::NativeExceptionSnapshot& snapshot,
    const Detection::StackBehaviorRuleDatabase* database,
    const native::NativeExceptionRecord* record = nullptr,
    const Detection::NativeExceptionContinuationSource* predecessor = nullptr,
    const V* mitigations = nullptr,
    unsigned contextRevision = Detection::NativeExceptionContextCallPeriod)
{
    native::NativeControlResult facts; // 仅作为既有纯值适配器的输入，不调用任何控制API。
    facts.pid = snapshot.exception.pid;
    facts.processInstanceId = snapshot.processInstanceId;
    facts.processCreationTime = snapshot.processCreationTime;
    facts.stack = snapshot.stack;
    auto evidence = Detection::NativeStackBehaviorEvidence(facts, snapshot.exception, contextRevision);
    if (record) {
        evidence.exceptionContext = Detection::MakeNativeExceptionContextEvidence(*record, predecessor, mitigations);
        evidence.exceptionContext->analysisRevision = contextRevision;
    }
    return Detection::StackBehaviorDocument(evidence, Detection::AnalyzeStackBehavior(evidence), database);
}

// 输入严格异常子文档，输出同事件原值；缺资料合法，但字段错型和矛盾状态拒绝。
bool ReadException(const V& value, native::NativePendingEvent& event)
{
    const bool captured = value.find("capture") != nullptr; // 旧档精确键集合保持，不补来源字段。
    const auto* debug = value.find("debugContext");
    const auto fields = [&](std::initializer_list<std::string_view> keys) {
        const auto* object = value.asObject();
        return object && object->size() == keys.size() + (debug ? 1 : 0) &&
            std::all_of(keys.begin(), keys.end(), [&](auto key) { return value.find(key) != nullptr; });
    };
    if (!(captured ? fields({"eventCode", "code", "flags", "firstChance", "address", "parameterCount",
        "parameters", "instructionPointer", "stackPointer", "contextError", "stackBase", "stackLimit",
        "stackAllocationBase", "stackBoundsError", "stackBoundsAttempted", "ledgerOwned", "continuationIndeterminate", "capture"}) :
        fields({"eventCode", "code", "flags", "firstChance", "address", "parameterCount",
        "parameters", "instructionPointer", "stackPointer", "contextError", "stackBase", "stackLimit",
        "stackAllocationBase", "stackBoundsError", "stackBoundsAttempted", "ledgerOwned", "continuationIndeterminate"})))
    {
        return false;
    }
    std::uint64_t eventCode = 0; // 原Windows DEBUG_EVENT类型，必须是异常。
    const auto* code = value.find("eventCode");
    if (!code || code->type() != Evidence::JsonType::UInt || !code->tryGetU64(eventCode) || eventCode != EXCEPTION_DEBUG_EVENT ||
        !ReadOptional(value, "code", event.exceptionCode) || !ReadOptional(value, "flags", event.exceptionFlags) ||
        !ReadOptional(value, "address", event.exceptionAddress) ||
        !ReadOptional(value, "parameterCount", event.exceptionParameterCount) ||
        !ReadOptional(value, "instructionPointer", event.exceptionThreadInstructionPointer) ||
        !ReadOptional(value, "stackPointer", event.exceptionThreadStackPointer) ||
        !ReadOptional(value, "stackBase", event.exceptionStackBase) ||
        !ReadOptional(value, "stackLimit", event.exceptionStackLimit) ||
        !ReadOptional(value, "stackAllocationBase", event.exceptionStackAllocationBase) ||
        !Dword(value, "contextError", event.exceptionContextError) ||
        !Dword(value, "stackBoundsError", event.exceptionStackBoundsError) ||
        !Boolean(value, "stackBoundsAttempted", event.exceptionStackBoundsAttempted) ||
        !Boolean(value, "ledgerOwned", event.ledgerOwned) ||
        !Boolean(value, "continuationIndeterminate", event.continuationIndeterminate))
    {
        return false;
    }
    event.eventCode = static_cast<std::uint32_t>(eventCode);
    if (!IsNull(value, "firstChance"))
    {
        bool firstChance = false; // 保留second chance的已知false。
        if (!Boolean(value, "firstChance", firstChance))
        {
            return false;
        }
        event.exceptionFirstChance = firstChance;
    }
    const auto* parameters = value.find("parameters")->asArray(); // 只允许实际参数前缀。
    const auto count = (std::min)(event.exceptionParameterCount.value_or(0), std::uint32_t{15});
    if (!parameters || parameters->size() != count)
    {
        return false;
    }
    for (std::size_t index = 0; index < parameters->size(); ++index)
    {
        const auto holder = Object({{"value", (*parameters)[index]}}); // 复用规范u64字符串校验。
        if (!GetNumber(holder, "value", event.exceptionInformation[index]))
        {
            return false;
        }
    }
    if (debug) {
        native::NativeExceptionDebugContext context;
        if (!ReadNativeExceptionDebugContextDocument(*debug, context) || event.exceptionContextError ||
            !event.exceptionThreadInstructionPointer || !event.exceptionThreadStackPointer ||
            !event.exceptionThreadCreationTime || !*event.exceptionThreadCreationTime) return false;
        event.exceptionDebugContext = context;
    }
    if (captured && !ReadCapture(*value.find("capture"), event)) return false;
    if (debug && event.exceptionCapture) {
        const auto& context = *event.exceptionDebugContext;
        const auto& capture = *event.exceptionCapture;
        if (capture.contextMachine != IMAGE_FILE_MACHINE_I386 || capture.flags != context.flags ||
            context.dr0 > UINT32_MAX || context.dr1 > UINT32_MAX || context.dr2 > UINT32_MAX ||
            context.dr3 > UINT32_MAX || context.dr6 > UINT32_MAX || context.dr7 > UINT32_MAX) return false;
    }
    return true;
}

// 输入异常专属栈文档，恢复纯历史值以核对同事件关系；不进行栈展开或符号解析。
bool ReadStack(const V& value, native::NativeExceptionSnapshot& snapshot)
{
    if (value.isNull())
    {
        return true;
    }
    const bool unwind = value.find("unwind") != nullptr; // 旧档保持原键集合及其未限帧声明。
    if (!(unwind ? Fields(value, {"thread", "event", "count", "depth", "captureLimit", "attempted", "budgetKnown",
        "failed", "truncated", "complete", "walkWin32Error", "symbolWin32Error", "frames", "unwind"}) :
        Fields(value, {"thread", "event", "count", "depth", "captureLimit", "attempted", "budgetKnown",
        "failed", "truncated", "complete", "walkWin32Error", "symbolWin32Error", "frames"})))
    {
        return false;
    }
    auto stack = std::make_shared<native::NativeStopStack>(); // 临时历史对象，只在整体验证成功时采用。
    const auto* thread = value.find("thread"); // 栈自行记录的强线程，不能从别的事件补齐。
    const auto* event = value.find("event");
    std::uint64_t tid = 0, count = 0, depth = 0, limit = 0; // 栈内实际身份及长度。
    bool budgetKnown = false; // 原采集入口是否声明预算语义。
    if (!Boolean(value, "failed", stack->failed) ||
        !Fields(*thread, {"processInstanceId", "threadId", "tid", "creationFileTime"}) ||
        !Fields(*event, {"backendInstanceId", "serial"}) ||
        !GetString(*thread, "processInstanceId", stack->thread.identity.processInstanceId) ||
        !GetString(*thread, "threadId", stack->thread.identity.threadId) ||
        thread->find("tid")->type() != Evidence::JsonType::UInt || !thread->find("tid")->tryGetU64(tid) ||
        tid > MAXDWORD || !GetNumber(*thread, "creationFileTime", stack->thread.creationTime) ||
        (!stack->thread.identity.threadId.empty() && !IsUuid(stack->thread.identity.threadId)) ||
        !GetString(*event, "backendInstanceId", stack->event.backendInstanceId) ||
        !GetNumber(*event, "serial", stack->event.serial) ||
        !GetNumber(value, "count", count) || !GetNumber(value, "captureLimit", limit) ||
        (unwind ? limit != native::NativeExceptionUnwindFrames || count > limit : limit != 0) ||
        !Boolean(value, "attempted", stack->attempted) || !Boolean(value, "budgetKnown", budgetKnown) || !budgetKnown ||
        !Boolean(value, "truncated", stack->truncated) || (!unwind && stack->truncated) ||
        !Boolean(value, "complete", stack->complete) || !Dword(value, "walkWin32Error", stack->walkWin32Error) ||
        !Dword(value, "symbolWin32Error", stack->symbolWin32Error))
    {
        return false;
    }
    stack->thread.tid = static_cast<std::uint32_t>(tid);
    if (unwind)
    {
        native::NativeExceptionUnwind receipt; // 只在完整严格解析后发布到历史快照。
        if (!exception_unwind_document::Read(*value.find("unwind"), receipt)) return false;
        stack->exceptionUnwind = std::move(receipt);
    }
    // 结果对象初始化本身可能资源失败；仅失败栈允许缺键值，已存在的键仍不可借其它事件或线程。
    if ((tid && tid != snapshot.exception.tid) ||
        (stack->thread.creationTime && (!snapshot.exception.exceptionThreadCreationTime ||
            stack->thread.creationTime != *snapshot.exception.exceptionThreadCreationTime)) ||
        (!stack->thread.identity.processInstanceId.empty() && stack->thread.identity.processInstanceId != snapshot.processInstanceId) ||
        (!stack->event.backendInstanceId.empty() && stack->event.backendInstanceId != snapshot.exception.event.backendInstanceId) ||
        (stack->event.serial && stack->event.serial != snapshot.exception.event.serial) ||
        (!stack->failed && (!tid || !stack->thread.creationTime ||
            stack->thread.identity.processInstanceId != snapshot.processInstanceId || stack->event != snapshot.exception.event)))
    {
        return false;
    }
    const auto* frames = value.find("frames")->asArray(); // 数量来自历史数组，不设置固定帧数上限。
    if (!frames || frames->size() != count || (stack->complete && (stack->failed || !count)) ||
        (!stack->attempted && (count || stack->complete || stack->failed)) ||
        (!stack->failed && stack->walkWin32Error) ||
        (stack->complete ? (!GetNumber(value, "depth", depth) || depth != count) : !IsNull(value, "depth")))
    {
        return false;
    }
    for (const auto& item : *frames)
    {
        native::NativeStopStackFrame frame; // 完整保留原地址和可空解析值。
        if (!Fields(item, {"address", "stackAddress", "symbol", "module", "displacement"}) ||
            !GetNumber(item, "address", frame.address) || (!frame.address && !stack->failed) ||
            !GetNumber(item, "stackAddress", frame.stackAddress) || !ReadOptional(item, "displacement", frame.displacement))
        {
            return false;
        }
        const auto readName = [&](std::string_view key, std::optional<std::string>& out) {
            if (IsNull(item, key))
            {
                return true;
            }
            std::string name; // 原采名称，不限制为执行记录旧名称预算。
            if (!GetString(item, key, name) || !IsText(name, name.size()))
            {
                return false;
            }
            out = std::move(name);
            return true;
        };
        if (!readName("symbol", frame.symbol) || !readName("module", frame.module) || (!frame.symbol && frame.displacement))
        {
            return false;
        }
        stack->frames.push_back(std::move(frame));
    }
    if (!stack->frames.empty() &&
        (!snapshot.exception.exceptionThreadInstructionPointer || !snapshot.exception.exceptionThreadStackPointer ||
            stack->frames.front().address != *snapshot.exception.exceptionThreadInstructionPointer ||
            stack->frames.front().stackAddress != *snapshot.exception.exceptionThreadStackPointer))
    {
        return false;
    }
    if (!exception_unwind_document::Valid(*stack, snapshot.exception)) return false;
    snapshot.stack = std::move(stack); // 架构、时钟、可信前缀和停止语义已核对，再供原分析严格重算。
    if (snapshot.exception.exceptionCapture)
    {
        const auto& capture = *snapshot.exception.exceptionCapture; // 新来源与全部实际地址宽度绑定。
        if (!capture.contextMachine)
            return snapshot.stack->failed && !snapshot.stack->complete && snapshot.stack->frames.empty();
        if (!snapshot.stack->frames.empty() && (snapshot.stack->event != snapshot.exception.event ||
            !snapshot.stack->thread.tid || !snapshot.stack->thread.creationTime ||
            snapshot.stack->thread.identity.threadId.empty() ||
            snapshot.stack->thread.identity.processInstanceId != snapshot.processInstanceId))
            return false; // 新档即使partial也不能撤去已经发布地址的强线程/事件绑定。
        for (const auto& frame : snapshot.stack->frames)
            if (frame.address > UINT32_MAX || frame.stackAddress > UINT32_MAX)
                return false;
    }
    return true;
}

// 输入保存的规则求值，严格验证固定结构、状态和命中子集；不加载或重新执行来源规则。
bool ValidRuleEvaluation(const V& value)
{
    if (!Fields(value, {"kind", "source", "load", "evaluation", "limitations", "rules", "matches"}) ||
        !IsString(value, "kind", "stack-behavior-rule-evaluation-v1"))
    {
        return false;
    }
    const auto& source = *value.find("source"); // 规则来源声明，不冒充已重新认证的文件。
    const auto& load = *value.find("load");
    const auto& evaluation = *value.find("evaluation");
    std::string text, loadError, evaluationError; // 状态相关原始诊断。
    std::uint64_t schema = 0, unknown = 0, budget = 0, workLimit = 0; // 规则数量及实际预算声明。
    if (!Fields(source, {"id", "sha256", "version", "schemaVersion", "expressionProfile"}) ||
        !IsString(source, "id", "ksword-stack-behavior") ||
        !IsString(source, "expressionProfile", Rules::PredicateExpressionProfile) ||
        (!IsNull(source, "sha256") && !GetHash(source, "sha256", text)) ||
        (!IsNull(source, "version") && !GetString(source, "version", text)) ||
        (!IsNull(source, "schemaVersion") && (source.find("schemaVersion")->type() != Evidence::JsonType::UInt ||
            !source.find("schemaVersion")->tryGetU64(schema) || !schema)) ||
        !Fields(load, {"state", "error"}) || !GetString(load, "error", loadError) ||
        (!IsString(load, "state", "ready") && !IsString(load, "state", "unknown")) ||
        (IsString(load, "state", "ready") != loadError.empty()) ||
        !Fields(evaluation, {"state", "error", "unknownRules", "budgetRules", "workLimitPerRule"}) ||
        !GetString(evaluation, "error", evaluationError) || !GetNumber(evaluation, "unknownRules", unknown) ||
        !GetNumber(evaluation, "budgetRules", budget) || !GetNumber(evaluation, "workLimitPerRule", workLimit) ||
        workLimit > Rules::MaxPredicateWork)
    {
        return false;
    }
    const auto* limitations = value.find("limitations"); // 未加载库时可无来源限制数组。
    // 坏包仍保留原limitations值及load错误；只有ready库才承诺其来源形状已经通过校验。
    if (loadError.empty() && !limitations->isNull())
    {
        if (!limitations->asArray())
        {
            return false;
        }
        for (const auto& item : *limitations->asArray())
        {
            if (!item.tryGetString(text) || text.empty())
            {
                return false;
            }
        }
    }
    const auto* rows = value.find("rules")->asArray(); // 全量三值结果，不设置规则条数门槛。
    const auto* matches = value.find("matches")->asArray();
    if (!rows || !matches || budget > unknown)
    {
        return false;
    }
    if (loadError.empty() && (IsNull(source, "sha256") ||
        !IsString(source, "version", Detection::StackBehaviorAnalysisProfile) || schema != 1 ||
        !limitations->asArray() || rows->empty()))
    {
        return false;
    }
    std::set<std::string> ids; // 稳定规则ID逐项去重。
    Evidence::JsonArray expectedMatches; // 只有明确true可以进入命中。
    std::uint64_t unknownCount = 0, budgetCount = 0; // 从实际行复核汇总。
    for (const auto& row : *rows)
    {
        if (!Fields(row, {"ruleId", "ruleSetVersion", "eventType", "condition", "finding", "confidence", "truth",
            "stage", "reason", "workUsed", "preparationError", "preparationBindingError", "conditionByteOffset", "originalRule"}))
        {
            return false;
        }
        for (const auto* key : {"ruleId", "ruleSetVersion", "eventType", "condition", "finding", "confidence",
            "truth", "stage", "reason", "preparationError"})
        {
            if (!GetString(row, key, text))
            {
                return false;
            }
        }
        std::string id; // 当前规则的真实来源ID。
        std::uint64_t work = 0, offset = 0, bindingError = 0; // 原共享解释器计量和准备诊断。
        if (!GetString(row, "ruleId", id) || id.empty() || !ids.insert(id).second ||
            !IsString(row, "ruleSetVersion", Detection::StackBehaviorAnalysisProfile) ||
            !GetNumber(row, "workUsed", work) || work > workLimit || !GetNumber(row, "conditionByteOffset", offset) ||
            row.find("preparationBindingError")->type() != Evidence::JsonType::UInt ||
            !row.find("preparationBindingError")->tryGetU64(bindingError) || bindingError > MAXDWORD ||
            !row.find("originalRule")->asObject() ||
            (!IsString(row, "stage", "load") && !IsString(row, "stage", "eligibility") &&
                !IsString(row, "stage", "evaluate") && !IsString(row, "stage", "budget")))
        {
            return false;
        }
        const auto& original = *row.find("originalRule"); // 行声明必须逐字段对应原规则，不能把别的条件挂在同ID。
        if (!Fields(original, {"id", "eventType", "when", "finding", "confidence"}))
        {
            return false;
        }
        for (const auto& names : {std::pair{"id", "ruleId"}, std::pair{"eventType", "eventType"},
            std::pair{"when", "condition"}, std::pair{"finding", "finding"}, std::pair{"confidence", "confidence"}})
        {
            if (!GetString(original, names.first, text) || !IsString(row, names.second, text))
            {
                return false;
            }
        }
        if ((!IsString(row, "truth", "unknown") && !IsString(row, "stage", "evaluate")) ||
            (!loadError.empty() && !IsString(row, "stage", "load")))
        {
            return false;
        }
        if (IsString(row, "truth", "true"))
        {
            if (!loadError.empty() || !evaluationError.empty())
            {
                return false;
            }
            expectedMatches.push_back(row);
        }
        else if (IsString(row, "truth", "unknown"))
        {
            ++unknownCount;
        }
        else if (!IsString(row, "truth", "false") || !loadError.empty() || !evaluationError.empty())
        {
            return false;
        }
        if (IsString(row, "stage", "budget"))
        {
            if (!IsString(row, "truth", "unknown"))
            {
                return false;
            }
            ++budgetCount;
        }
    }
    const auto state = !loadError.empty() || !evaluationError.empty() ? "unknown" : unknownCount ? "partial" : "complete";
    return unknown == unknownCount && budget == budgetCount && IsString(evaluation, "state", state) &&
        Evidence::WriteJson(V::makeArray(expectedMatches)) == Evidence::WriteJson(*value.find("matches"));
}

// 输入保存的事实分析，逐字段比对从同一snapshot重建的事实分级；规则结果另按固定结构校验。
bool ValidBehavior(const V& value, const native::NativeExceptionRecord& record, const V* mitigations)
{
    const auto* extension = value.find("exceptionContext");
    std::optional<Detection::NativeExceptionContinuationSource> predecessor;
    unsigned revision = Detection::NativeExceptionContextLegacy;
    if (extension && (!Detection::ReadNativeExceptionContextRevision(*extension, revision) ||
        !Detection::ReadNativeExceptionContextPredecessor(*extension, predecessor))) return false;
    const auto expected = Behavior(*record.snapshot, nullptr, extension ? &record : nullptr,
        predecessor ? &*predecessor : nullptr, mitigations, revision); // 按原修订重算，旧档不增加新判断。
    if (predecessor && (record.key.kind != native::NativeExceptionRecordKind::Observation ||
        !IsString(*expected.find("exceptionContext"), "sameThreadAfterAcceptedContinuation", "true"))) return false;
    const auto* fields = value.asObject(); // 顶层集合必须与共享事实分析一致，拒绝额外字段。
    if (!fields || fields->size() != expected.asObject()->size())
    {
        return false;
    }
    for (const auto& field : *expected.asObject())
    {
        const auto* actual = value.find(field.first); // 按键比对，不依赖顶层成员排序。
        if (!actual || (field.first == "ruleEvaluation" ? !ValidRuleEvaluation(*actual) :
            Evidence::WriteJson(*actual) != Evidence::WriteJson(field.second)))
        {
            return false;
        }
    }
    return true;
}
} // namespace

// Reuse the original exception and stack decoders for derived history facts.
// This validates the source of the prefix only. Document and chain verification
// remain the responsibility of the normal archive reader.
std::shared_ptr<const native::NativeStopStack> ReadNativeExceptionHistoryPrefix(const V& document)
{
    const auto* thread = document.find("thread");
    const auto* target = document.find("target");
    const auto* key = document.find("event");
    const auto* exception = document.find("exception");
    const auto* stack = document.find("stack");
    native::NativeExceptionSnapshot snapshot;
    auto& event = snapshot.exception;
    std::uint64_t pid = 0, tid = 0, created = 0;
    if (!thread || !target || !key || !exception || !stack || !stack->find("unwind") ||
        (!IsString(document, "kind", "native-exception-v1") && !IsString(document, "kind", "native-exception-continuation-v1")) ||
        !GetUuid(*key, "backendInstanceId", event.event.backendInstanceId) ||
        !GetNumber(*key, "serial", event.event.serial) || !event.event.serial ||
        !GetUuid(*target, "processInstanceId", snapshot.processInstanceId) ||
        !GetNumber(*target, "creationFileTime", snapshot.processCreationTime) || !snapshot.processCreationTime ||
        !GetNumber(*thread, "creationFileTime", created) || created < snapshot.processCreationTime ||
        !target->find("pid") || !target->find("pid")->tryGetU64(pid) || !pid || pid > MAXDWORD ||
        !thread->find("tid") || !thread->find("tid")->tryGetU64(tid) || !tid || tid > MAXDWORD)
        return {};
    event.pid = static_cast<std::uint32_t>(pid);
    event.tid = static_cast<std::uint32_t>(tid);
    event.exceptionThreadCreationTime = created;
    if (!ReadException(*exception, event) || event.exceptionContextError || !event.exceptionCode ||
        !ReadStack(*stack, snapshot) || !snapshot.stack || !snapshot.stack->exceptionUnwind ||
        snapshot.stack->event != event.event || snapshot.stack->thread.tid != tid ||
        snapshot.stack->thread.creationTime != created || snapshot.stack->thread.identity.threadId.empty() ||
        snapshot.stack->thread.identity.processInstanceId != snapshot.processInstanceId)
        return {};
    return snapshot.stack;
}

Evidence::JsonValue NativeExceptionDebugContextDocument(const std::optional<native::NativeExceptionDebugContext>& context)
{
    if (!context) return V::makeNull();
    const auto& c = *context;
    return Object({{"flags", Number(c.flags)}, {"dr0", Number(c.dr0)}, {"dr1", Number(c.dr1)},
        {"dr2", Number(c.dr2)}, {"dr3", Number(c.dr3)}, {"dr6", Number(c.dr6)}, {"dr7", Number(c.dr7)}});
}

bool ReadNativeExceptionDebugContextDocument(const V& document, native::NativeExceptionDebugContext& context)
{
    return Fields(document, {"flags", "dr0", "dr1", "dr2", "dr3", "dr6", "dr7"}) &&
        Dword(document, "flags", context.flags) && GetNumber(document, "dr0", context.dr0) &&
        GetNumber(document, "dr1", context.dr1) && GetNumber(document, "dr2", context.dr2) &&
        GetNumber(document, "dr3", context.dr3) && GetNumber(document, "dr6", context.dr6) &&
        GetNumber(document, "dr7", context.dr7);
}

// 本函数只组合原事实与冻结规则分析；无效输入返回null，由准备入口给出明确失败。
Evidence::JsonValue NativeExceptionDocument(std::string_view projectId,
    const native::NativeExceptionRecord& record, const Detection::StackBehaviorRuleDatabase* database,
    const std::optional<Evidence::CapturedProcessImage>& image,
    const Detection::NativeExceptionContinuationSource* predecessor)
{
    if (record.key.kind == native::NativeExceptionRecordKind::ImageEntryVerificationFailure)
        return NativeImageEntryFailureDocument(projectId, record, image);
    if (record.key.kind == native::NativeExceptionRecordKind::ImageWriteContinuity)
        return NativeImageWriteContinuityDocument(projectId, record);
    if (record.key.kind == native::NativeExceptionRecordKind::ImageExecutionEnd)
        return NativeImageExecutionEndDocument(projectId, record);
    if (record.imageExecutionEnd) return V{};
    if (record.imageWriteContinuity) return V{};
    if (record.imageEntryFailure) return V::makeNull(); // 两类应用异常不能混入映像拒绝来源。
    if (!record.snapshot)
    {
        return V::makeNull();
    }
    const auto& snapshot = *record.snapshot; // 本条队列项引用的不可变事实。
    const auto& event = snapshot.exception; // 所有地址和时钟均来自这一个DEBUG_EVENT。
    const bool continuation = record.key.kind == native::NativeExceptionRecordKind::Continuation;
    if (record.key.event != event.event || record.key.event.backendInstanceId != snapshot.owner.backendInstanceId ||
        (record.key.kind != native::NativeExceptionRecordKind::Observation && !continuation) ||
        !ValidExceptionRelease(record) ||
        (!continuation && (record.continueDisposition || record.continueError || record.continued)) ||
        (continuation && ((record.continueDisposition != DBG_EXCEPTION_NOT_HANDLED &&
            !(record.continueDisposition == DBG_CONTINUE && event.exceptionCode == EXCEPTION_BREAKPOINT && record.release)) ||
            (record.continued && record.continueError))))
    {
        return V::makeNull();
    }
    const auto mitigations = snapshot.processMitigations ? NativeProcessMitigationDocument(*snapshot.processMitigations) : V::makeNull();
    const auto document = Object({
        {"kind", Text(continuation ? "native-exception-continuation-v1" : "native-exception-v1")},
        {"projectId", Text(projectId)}, {"sampleId", Text(snapshot.owner.sampleId)},
        {"sessionId", Text(snapshot.owner.sessionId)}, {"epoch", Text(snapshot.owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", Text(continuation ? "application-exception-continuation" : "application-exception")},
        {"recordSequence", Number(record.key.sequence)},
        {"event", Object({{"backendInstanceId", Text(record.key.event.backendInstanceId)}, {"serial", Number(record.key.event.serial)}})},
        {"target", Object({{"processInstanceId", snapshot.processInstanceId.empty() ? V::makeNull() : Text(snapshot.processInstanceId)},
            {"pid", V::makeUInt(event.pid)},
            {"creationFileTime", snapshot.processCreationTime ? Number(snapshot.processCreationTime) : V::makeNull()},
            {"processImage", Evidence::CapturedProcessImageDocument(image)}})},
        {"thread", Object({{"tid", V::makeUInt(event.tid)},
            {"creationFileTime", OptionalNumber(event.exceptionThreadCreationTime)}})},
        {"exception", Exception(event)}, {"stack", NativeStopStackDocument(snapshot.stack)},
        {"stackCaptureError", Number(snapshot.stackCaptureError)},
        {"observedQpc", OptionalNumber(snapshot.observedQpc)}, {"qpcFrequency", Number(snapshot.qpcFrequency)},
        {"stackBehavior", Behavior(snapshot, database, &record, predecessor, &mitigations)},
        {"continuation", continuation ? ContinuationDocument(record) : V::makeNull()}
    });
    return WithNativeProcessMitigations(document, snapshot.processMitigations); // 事实/继续回执保留同一初始策略，不重查。
}

// 异常分型独立于执行与映像页写，不能通过其它kind的相似字段误认。
bool IsNativeExceptionDocument(const Evidence::JsonValue& document)
{
    return IsString(document, "kind", "native-exception-v1") ||
        IsString(document, "kind", "native-exception-continuation-v1") ||
        IsString(document, "kind", "native-image-entry-verification-failure-v1") ||
        IsString(document, "kind", "native-image-write-continuity-v1") ||
        IsString(document, "kind", "native-image-execution-end-v1");
}

// 输入完整异常归档，恢复仅用于校验的历史snapshot；不制造缺失的进程或线程强身份。
static bool ValidateExceptionBody(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId, const V* mitigations)
{
    if (!IsNativeExceptionDocument(document) || !IsUuid(projectId) || !IsUuid(sampleId) ||
        !NativeSamplingScopeFields(document, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "recordSequence", "event", "target", "thread", "exception", "stack", "stackCaptureError", "observedQpc",
            "qpcFrequency", "stackBehavior", "continuation"}) ||
        !IsString(document, "projectId", projectId) || !IsString(document, "sampleId", sampleId) ||
        !IsString(document, "source", "native-debug-owner"))
    {
        return false;
    }
    auto snapshotPointer = std::make_shared<native::NativeExceptionSnapshot>(); // 仅strict纯值，不恢复活owner。
    auto& snapshot = *snapshotPointer;
    native::NativeExceptionRecord record;
    record.snapshot = snapshotPointer;
    auto& event = snapshot.exception; // 后续分析和栈校验共同使用该事件。
    const auto& target = *document.find("target"); // 异常专属目标形状，允许未取得强身份资料。
    const auto& thread = *document.find("thread");
    const auto& eventKey = *document.find("event");
    bool historical = false; // 档案仅为历史事实，绝不恢复活令牌。
    std::uint64_t sequence = 0, pid = 0, tid = 0; // 不窄化原值后再判断范围。
    std::optional<std::uint64_t> processCreation; // null与已知零由原档区分，零不充当有效创建时间。
    if (!Boolean(document, "historical", historical) || !historical ||
        !GetUuid(document, "sessionId", snapshot.owner.sessionId) || !GetUuid(document, "epoch", snapshot.owner.epoch) ||
        !GetNumber(document, "recordSequence", sequence) || !sequence ||
        !Fields(eventKey, {"backendInstanceId", "serial"}) ||
        !GetUuid(eventKey, "backendInstanceId", event.event.backendInstanceId) ||
        !GetNumber(eventKey, "serial", event.event.serial) || !event.event.serial ||
        !Fields(target, {"processInstanceId", "pid", "creationFileTime", "processImage"}) ||
        (!IsNull(target, "processInstanceId") && !GetUuid(target, "processInstanceId", snapshot.processInstanceId)) ||
        target.find("pid")->type() != Evidence::JsonType::UInt || !target.find("pid")->tryGetU64(pid) || pid > MAXDWORD ||
        !ReadOptional(target, "creationFileTime", processCreation) || (processCreation && !*processCreation) ||
        !Fields(thread, {"tid", "creationFileTime"}) || thread.find("tid")->type() != Evidence::JsonType::UInt ||
        !thread.find("tid")->tryGetU64(tid) || tid > MAXDWORD ||
        !ReadOptional(thread, "creationFileTime", event.exceptionThreadCreationTime) ||
        !ReadException(*document.find("exception"), event) ||
        !Dword(document, "stackCaptureError", snapshot.stackCaptureError) ||
        !ReadOptional(document, "observedQpc", snapshot.observedQpc) ||
        !GetNumber(document, "qpcFrequency", snapshot.qpcFrequency) ||
        (snapshot.observedQpc && (!*snapshot.observedQpc || !snapshot.qpcFrequency)))
    {
        return false;
    }
    event.pid = static_cast<std::uint32_t>(pid);
    event.tid = static_cast<std::uint32_t>(tid);
    snapshot.processCreationTime = processCreation.value_or(0);
    snapshot.owner.sampleId = sampleId;
    snapshot.owner.backendInstanceId = event.event.backendInstanceId;
    record.key.sequence = sequence;
    record.key.event = event.event;
    if (event.exceptionCapture && (!event.pid || !event.tid || snapshot.processInstanceId.empty() ||
        !snapshot.processCreationTime || (event.exceptionCapture->contextMachine &&
            (!event.exceptionThreadCreationTime || *event.exceptionThreadCreationTime < snapshot.processCreationTime))))
        return false;
    const auto* image = target.find("processImage"); // 名称只能认证到本次实际目标创建时间。
    if ((!image->isNull() && !Evidence::ReadCapturedProcessImage(*image, event.pid, snapshot.processCreationTime)) ||
        !ReadStack(*document.find("stack"), snapshot))
    {
        return false;
    }
    if (event.exceptionCapture && !snapshot.stack && !snapshot.stackCaptureError)
        return false; // 未建栈对象须明确保留原失败，不能用null冒成功空栈。
    if (IsString(document, "kind", "native-exception-v1"))
    {
        return IsString(document, "observation", "application-exception") && IsNull(document, "continuation") &&
            ValidBehavior(*document.find("stackBehavior"), record, mitigations);
    }
    const auto& continuation = *document.find("continuation"); // 只有真正的系统调用回执允许该对象。
    std::uint32_t disposition = 0, error = 0; // 原实际提交值和Win32返回错误。
    bool continued = false; // 仅系统调用成功才代表continued。
    const bool valid = IsString(document, "observation", "application-exception-continuation") &&
        (continuation.find("release") ? Fields(continuation, {"disposition", "error", "continued", "release"}) :
            Fields(continuation, {"disposition", "error", "continued"})) &&
        Dword(continuation, "disposition", disposition) &&
        (disposition == DBG_EXCEPTION_NOT_HANDLED || (disposition == DBG_CONTINUE && event.exceptionCode == EXCEPTION_BREAKPOINT && continuation.find("release"))) &&
        Dword(continuation, "error", error) && Boolean(continuation, "continued", continued) &&
        (!continued || error == ERROR_SUCCESS); // 失败保留原GetLastError，含实际为零；不补造错误。
    if (!valid) return false;
    record.key.kind = native::NativeExceptionRecordKind::Continuation;
    record.continueDisposition = disposition;
    record.continueError = error;
    record.continued = continued;
    if (const auto* release = continuation.find("release"); release && !ReadExceptionRelease(*release, record)) return false;
    return ValidBehavior(*document.find("stackBehavior"), record, mitigations);
}

bool ValidateNativeExceptionDocument(const V& document, std::string_view projectId, std::string_view sampleId)
{
    if (IsString(document, "kind", "native-image-execution-end-v1")) {
        native::NativeImageExecutionEnd end;
        return ReadNativeImageExecutionEndDocument(document, projectId, sampleId, end);
    }
    if (IsString(document, "kind", "native-image-write-continuity-v1"))
        return ValidateNativeImageWriteContinuityDocument(document, projectId, sampleId);
    if (IsString(document, "kind", "native-image-entry-verification-failure-v1"))
        return ValidateNativeImageEntryFailureDocument(document, projectId, sampleId);
    // 原策略strict先核验完整外层；投影读回仍借用同份已核验快照，不查询当前进程策略。
    if (!ValidateNativeProcessMitigationExtension(document)) return false;
    const auto* mitigations = document.find("processMitigations");
    return mitigations ? ValidateExceptionBody(WithoutNativeProcessMitigations(document), projectId, sampleId, mitigations) :
        ValidateExceptionBody(document, projectId, sampleId, nullptr);
}

// 仅投影原队列计数及实际生命周期，不以原生clean或最后一次归档成功覆盖累计缺口。
Evidence::JsonValue NativeExceptionCoverageDocument(const native::OwnerIdentity& owner,
    const native::NativeExceptionCoverage& coverage, std::uint64_t pending, bool retired)
{
    const bool incomplete = coverage.missingObservations || coverage.missingContinuations ||
        coverage.firstMissingEvent || coverage.firstError || coverage.counterOverflow; // 任一真实缺口/饱和永久保留。
    const bool drained = pending == 0; // 由原队列所有者传入实际条数，不从可能饱和的累计数相减。
    const bool complete = retired && drained && !incomplete; // 活动空队列是已采且暂时排空，不是本轮结束。
    const auto state = incomplete ? "incomplete" : pending ? "pending" : retired ? "complete" : "collecting";
    return Object({
        {"kind", Text("native-exception-coverage-v1")},
        {"owner", Object({{"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)},
            {"epoch", Text(owner.epoch)}, {"backendInstanceId", Text(owner.backendInstanceId)}})},
        {"state", Text(state)}, {"retired", V::makeBool(retired)},
        {"queueEmpty", V::makeBool(drained)}, {"complete", V::makeBool(complete)},
        {"pendingRecords", Number(pending)},
        {"observedEvents", Number(coverage.observedEvents)},
        {"queuedRecords", Number(coverage.queuedRecords)},
        {"acknowledgedRecords", Number(coverage.acknowledgedRecords)},
        {"missingObservations", Number(coverage.missingObservations)},
        {"missingContinuations", Number(coverage.missingContinuations)},
        {"firstMissingEvent", Number(coverage.firstMissingEvent)},
        {"firstError", Number(coverage.firstError)},
        {"counterOverflow", V::makeBool(coverage.counterOverflow)}
    });
}

// 事务内部只有原串行writer可修改状态；正文准备成功后不再求值或替换。
struct ProjectNativeExceptionAppend::State {
    const ProjectDocument* project = nullptr; // 绑定调用方原项目对象，拒绝把事务移到另一个writer。
    std::string projectId; // 原项目身份，Close/Reopen后仍须再次核对。
    native::OwnerIdentity owner; // 原异常完整owner，不能以当前列表选择替代。
    native::NativeExceptionRecordKey key; // 原队列ACK键，包含sequence/event/kind。
    std::uint64_t ordinal = 0; // 调用方共享raw-native下一段号。
    std::optional<std::uint64_t> previousSequence; // 同lane原成功末序号。
    V document; // 只在Prepare写入的完整规范历史文档。
    std::string text; // 原始冻结序列化正文，重试逐字节比较。
    bool attempted = false; // 已进入底层写入，不因失败清除。
    ProjectNativeExecutionReceipt receipt; // 本事务实际写入、刷盘、核验端点，跨失败保留。
};

ProjectNativeExceptionAppend::ProjectNativeExceptionAppend() = default;
ProjectNativeExceptionAppend::~ProjectNativeExceptionAppend() = default;
ProjectNativeExceptionAppend::ProjectNativeExceptionAppend(ProjectNativeExceptionAppend&&) noexcept = default;
ProjectNativeExceptionAppend& ProjectNativeExceptionAppend::operator=(ProjectNativeExceptionAppend&&) noexcept = default;

// 状态查询不读文件或队列；已准备不表示已经保存。
bool ProjectNativeExceptionAppend::Prepared() const noexcept
{
    return state_ != nullptr;
}

// 只有完整生产归档回执可确认，调用者仍须单独ACK原队列。
bool ProjectNativeExceptionAppend::Verified() const noexcept
{
    return state_ && state_->receipt.verified;
}

// 准备期间发生资源或格式失败时不发布半成品事务；调用方保留同一原队列项即可重试。
ProjectResult PrepareNativeExceptionAppend(const ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence, const native::NativeExceptionRecord& record,
    ProjectNativeExceptionAppend& transaction, const Detection::StackBehaviorRuleDatabase* database,
    const std::optional<Evidence::CapturedProcessImage>& image,
    const Detection::NativeExceptionContinuationSource* predecessor)
{
    if (transaction.state_)
    {
        return Failure(ProjectError::InvalidArgument, "nativeExceptionTransactionAlreadyPrepared");
    }
    const auto* info = project.Info(); // 原writer实际持有的项目状态。
    if (!info)
    {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (info->access != ProjectAccess::ReadWrite)
    {
        return Failure(ProjectError::ReadOnly, "project");
    }
    if (!record.snapshot || !ordinal || !previousSequence ||
        (ordinal == 1 ? *previousSequence != 0 : *previousSequence == 0) || *previousSequence == UINT64_MAX)
    {
        return Failure(ProjectError::InvalidArgument, "nativeExceptionTransactionIdentity");
    }
    try
    {
        auto staged = std::make_unique<ProjectNativeExceptionAppend::State>(); // 所有分配完成后才发布事务。
        staged->project = &project;
        staged->projectId = info->projectId;
        staged->owner = record.snapshot->owner;
        staged->key = record.key;
        staged->ordinal = ordinal;
        staged->previousSequence = previousSequence;
        staged->document = WithNativeSamplingScope(
            NativeExceptionDocument(info->projectId, record, database, image, predecessor), project.FrozenSamplingEnvironment());
        if (!ValidateNativeExceptionDocument(staged->document, info->projectId, staged->owner.sampleId))
        {
            return Failure(ProjectError::InvalidArgument, "nativeExceptionMetadata");
        }
        SampleRecord sample; // 必须是本项目真实已登记采样，不从UUID外观推断存在。
        if (const auto status = project.ReadSample(staged->owner.sampleId, sample); !status)
        {
            return status;
        }
        staged->text = Evidence::WriteJson(staged->document);
        staged->receipt.ordinal = ordinal;
        transaction.state_ = std::move(staged);
        return {};
    }
    catch (const std::bad_alloc&)
    {
        return Failure(ProjectError::LimitExceeded, "nativeExceptionPrepareAllocation", ERROR_NOT_ENOUGH_MEMORY);
    }
    catch (const std::length_error&)
    {
        return Failure(ProjectError::LimitExceeded, "nativeExceptionPrepareCapacity", ERROR_NOT_ENOUGH_MEMORY);
    }
}

// 已存在段只核验，不调用CREATE_NEW；刷盘证明只能来自本事务底层实际返回的flushed端点。
ProjectResult WriteNativeException(ProjectDocument& project, ProjectNativeExceptionAppend& transaction,
    ProjectNativeExecutionReceipt& out)
{
    out = {};
    auto* state = transaction.state_.get(); // 未准备或跨项目使用直接拒绝，不能替调用者重建事实。
    const auto* info = project.Info();
    if (!state || !info || state->project != &project || info->projectId != state->projectId)
    {
        return Failure(ProjectError::InvalidArgument, "nativeExceptionTransactionProject");
    }
    if (info->access != ProjectAccess::ReadWrite)
    {
        return Failure(ProjectError::ReadOnly, "project");
    }
    out = state->receipt;
    if (state->receipt.verified)
    {
        return {}; // ACK失败只重用该成功坐标，不再次读取或写入原段。
    }
    try
    {
        ArchivedNativeExecution checked; // 先完整核验同ordinal已有段，防止盲目CREATE_NEW。
        auto read = ReadNativeExecution(project, state->owner.sampleId, state->ordinal, state->previousSequence, checked);
        if (!read && read.error == ProjectError::NotFound)
        {
            if (state->receipt.raw.written || state->receipt.raw.flushed)
            {
                return Failure(ProjectError::RecoveryRequired, "nativeExceptionWrittenSegmentMissing");
            }
            std::optional<archive::RawEvidenceReceipt> rejected; // Finish不能覆盖Append的输入/容量错误资料。
            const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
                const archive::RawEvidenceInput row{state->text, {}}; // 只写准备时冻结的原正文。
                const auto written = writer.Append(std::span(&row, 1));
                if (written.result.status != archive::SegmentWriteStatus::Ok)
                {
                    rejected = written;
                    return Failure(written.result.status == archive::SegmentWriteStatus::IoError ?
                        ProjectError::IoError : ProjectError::LimitExceeded,
                        "nativeExceptionWrite", written.result.error.win32Error);
                }
                return {};
            };
            const ProjectRawEvidenceWrite request{state->projectId, state->owner.sampleId, state->ordinal,
                state->previousSequence, append, ProjectEvidenceLane::NativeExecution};
            state->attempted = true;
            const auto written = project.WriteRawEvidenceSegment(request, state->receipt.raw);
            if (rejected)
            {
                state->receipt.raw.inputIssue = rejected->inputIssue;
                state->receipt.raw.rejectedInput = rejected->rejectedInput;
                state->receipt.raw.result = rejected->result;
            }
            out = state->receipt; // 首错回执先保留，不让读回分配失败抹去flushed。
            if (!written)
            {
                return written;
            }
            read = ReadNativeExecution(project, state->owner.sampleId, state->ordinal, state->previousSequence, checked);
        }
        if (!read)
        {
            return read; // 坏尾/暂时读取失败均保留事务和队列，不跳段、不覆盖。
        }
        if (Evidence::WriteJson(checked.document) != state->text)
        {
            return Failure(ProjectError::RecoveryRequired, "nativeExceptionExistingConflict");
        }
        if (!state->attempted || !state->receipt.raw.flushed)
        {
            return Failure(ProjectError::RecoveryRequired, "nativeExceptionFlushUnconfirmed");
        }
        const auto& flushed = *state->receipt.raw.flushed; // 只有原真实刷盘端点可以确认消费。
        if (checked.end.byteOffset != flushed.byteOffset || checked.end.blockOrdinal != flushed.blockOrdinal ||
            checked.end.lastSequence != flushed.lastSequence || !IsHash(checked.sha256))
        {
            return Failure(ProjectError::RecoveryRequired, "nativeExceptionWrittenBytes");
        }
        state->receipt.sha256 = std::move(checked.sha256);
        state->receipt.verified = true;
        out = state->receipt;
        return {};
    }
    catch (const std::bad_alloc&)
    {
        return Failure(ProjectError::LimitExceeded, "nativeExceptionAppendAllocation", ERROR_NOT_ENOUGH_MEMORY);
    }
    catch (const std::length_error&)
    {
        return Failure(ProjectError::LimitExceeded, "nativeExceptionAppendCapacity", ERROR_NOT_ENOUGH_MEMORY);
    }
}

} // namespace Ksword::BehaviorAnalysis
