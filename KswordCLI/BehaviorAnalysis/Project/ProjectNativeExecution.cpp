#include "ProjectNativeExecution.h"

#include "ProjectNativeException.h"
#include "NativeExceptionUnwindDocument.h"
#include "ProjectNativeStackInstruction.h"

#include "ProjectStorage.h"
#include "../Control/NativeImageWriteInstruction.h"
#include "NativeImageWriteProtectionDocument.h"
#include "NativeImageStoreDocument.h"
#include "NativeImageLoadDocument.h"
#include "NativeProcessMitigationDocument.h"
#include "../../../shared/evidence/ApiWindowHookFields.h"
#include "../Detection/NativeImageWriteExecutionAssociation.h"
#include "../Detection/NativeImageEntryByteComparison.h"
#include "../Detection/NativeExecutionEntryRead.h"
#include <algorithm>
#include <limits>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace native = ks::cli::behavior_analysis::control;
namespace archive = ks::cli::behavior_analysis::archive;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 新独立入口的原同事件硬件原因；缺失只保留旧档，不从历史入口地址补造DR6。
bool ValidHardwareExecution(const V& doc)
{
    const auto* proof = doc.find("hardwareExecution");
    const auto* binding = doc.find("binding");
    const auto* image = binding ? binding->find("imageExecution") : nullptr;
    const bool independent = image && image->find("hardwareSlot");
    if (!proof) return !independent;
    std::uint64_t machine = 0, slot = 0, address = 0, instruction = 0, exception = 0;
    native::NativeExceptionDebugContext debug;
    if (!independent || !IsString(doc, "kind", "native-execution-v5") ||
        !IsString(doc, "observation", "execution-enter-attempt") ||
        !Fields(*proof, {"targetMachine", "slot", "exceptionCode", "debugContext"}) ||
        !Detection::NativeEntryUnsigned(*proof, "targetMachine", machine) ||
        (machine != IMAGE_FILE_MACHINE_AMD64 && machine != IMAGE_FILE_MACHINE_I386) ||
        !Detection::NativeEntryUnsigned(*proof, "exceptionCode", exception) ||
        (exception != EXCEPTION_SINGLE_STEP && !(machine == IMAGE_FILE_MACHINE_I386 && exception == 0x4000001e)) ||
        !Detection::NativeEntryUnsigned(*proof, "slot", slot) || slot ||
        !proof->find("debugContext") || !ReadNativeExceptionDebugContextDocument(*proof->find("debugContext"), debug) ||
        !GetNumber(*binding, "address", address) || !GetNumber(doc, "instructionAddress", instruction) || address != instruction ||
        debug.dr0 != address || (debug.dr7 & 0xf0003) != 1 || (debug.dr6 & 0xe00f) != 1) return false;
    return machine != IMAGE_FILE_MACHINE_I386 || (address <= MAXDWORD && debug.dr0 <= MAXDWORD && debug.dr1 <= MAXDWORD &&
        debug.dr2 <= MAXDWORD && debug.dr3 <= MAXDWORD && debug.dr6 <= MAXDWORD && debug.dr7 <= MAXDWORD);
}

bool LoadFields(const V& value, std::initializer_list<std::string_view> fields, bool write)
{
    const bool source = value.find("imageLoads") != nullptr;
    const bool relation = value.find("imageLoadRelation") != nullptr;
    const bool imageFollow = value.find("imageWriteFollow") != nullptr;
    const bool entryRead = value.find("imageEntryRead") != nullptr;
    const bool executionEntryRead = value.find("executionEntryRead") != nullptr;
    const bool windowHook = value.find("windowHook") != nullptr;
    const bool hardware = value.find("hardwareExecution") != nullptr;
    const bool contentExecution = value.find("imageContentExecution") != nullptr;
    const auto* executionMapping = value.find("executionMapping");
    if (executionMapping) {
        const auto* binding = value.find("binding");
        std::uint64_t generation = 0;
        if (write || !IsString(value, "kind", "native-execution-v5") ||
            !IsString(value, "observation", "execution-enter-attempt") || !binding || binding->isNull() ||
            !Fields(*executionMapping, {"scope", "generation"}) ||
            !IsString(*executionMapping, "scope", "owner-local") ||
            !GetNumber(*executionMapping, "generation", generation) || !generation) return false;
    }
    if (relation != (source && write)) return false;
    const auto* object = value.asObject();
    std::optional<SamplingEnvironment> environment; // 可选scope只扩顶层，不改变原load/写事实。
    if (!ReadNativeSamplingScope(value, environment) || !object ||
        (imageFollow && (write || !Detection::ValidateNativeImageWriteFollowExtension(value))) ||
        (entryRead && (write || !Detection::ValidateNativeImageEntryReadExtension(value))) ||
        (executionEntryRead && (write || !Detection::ValidateNativeExecutionEntryReadExtension(value))) ||
        (windowHook && (write || !ValidateNativeWindowHookExtension(value))) ||
        (hardware && write) || (!write && !ValidHardwareExecution(value)) ||
        (contentExecution && (write || !ValidateNativeImageContentExecutionExtension(value))) ||
        object->size() != fields.size() + (source ? (write ? 2u : 1u) : 0u) +
            (value.find("samplingScope") ? 1u : 0u) + (imageFollow ? 1u : 0u) + (entryRead ? 1u : 0u) +
            (executionEntryRead ? 1u : 0u) + (executionMapping ? 1u : 0u) + (windowHook ? 1u : 0u) + (hardware ? 1u : 0u) +
            (contentExecution ? 1u : 0u) + (value.find("processMitigations") ? 1u : 0u)) return false;
    for (const auto field : fields) if (!value.find(field)) return false;
    return true;
}

// 新档可追加真实映射类型；旧档严格保留原字段集合，不接受其它附加键。
bool TypedFields(const V& value, std::initializer_list<std::string_view> keys, bool rangeSite = false)
{
    const auto* object = value.asObject(); // 不复制正文，仅检查当前对象的完整键集合。
    const bool typed = value.find("memoryType") != nullptr;
    const bool scoped = rangeSite && value.find("site");
    const bool threadEntry = rangeSite && value.find("threadEntry");
    if (!object || object->size() != keys.size() + static_cast<std::size_t>(typed) + static_cast<std::size_t>(scoped) + static_cast<std::size_t>(threadEntry)) return false;
    for (const auto key : keys)
        if (!value.find(key)) return false;
    for (const auto& field : *object)
    {
        if (field.first == "memoryType" || (scoped && field.first == "site") || (threadEntry && field.first == "threadEntry")) continue;
        bool found = false; // 已有必需键必须逐一匹配，不允许遗漏键被其它附加键替换。
        for (const auto key : keys) found = found || key == field.first;
        if (!found) return false;
    }
    return true;
}

// 类型缺失只表示旧格式；新类型必须是系统实际支持的三种映射，不能接受任意位组合。
bool MemoryType(const V& value, std::uint64_t& type)
{
    const auto* field = value.find("memoryType"); // 枚举按JSON无符号数保存，不窄化再判断。
    type = 0;
    return !field || (field->type() == Evidence::JsonType::UInt && field->tryGetU64(type) &&
        (type == MEM_PRIVATE || type == MEM_MAPPED || type == MEM_IMAGE));
}

// 将实际事件的完整寄存器按稳定目录写入当前版本；失败保持null，不使用全零对象替代。
V Registers(const native::NativeExecutionEvidence& observed)
{
    if (!observed.registers)
    {
        return V::makeNull();
    }
    JsonObject values; // 所有u64值保留无损十进制编码。
    for (const auto& field : native::NativeStopRegisterFields)
    {
        values.emplace_back(field.name, Number((*observed.registers).*(field.value)));
    }
    return Object({{"threadId", Text(observed.registers->thread.threadId)}, {"values", Object(std::move(values))}});
}

// 输入执行事件的原绑定副本，输出纯历史定位字段；不序列化停止票据或恢复责任。
V Binding(const native::NativeExecutionEvidence& observed)
{
    if (!observed.binding)
    {
        return V::makeNull();
    }
    const auto& binding = *observed.binding; // 同一事件被冻结的原owner绑定，不是下轮草稿。
    JsonArray ranges; // 按原接纳顺序保存初始范围和后续追加范围。
    for (const auto& range : binding.executionRanges)
    {
        JsonObject fields{{"base", Number(range.base)}, {"bytes", Number(range.bytes)},
            {"allocationBase", Number(range.allocationBase)}};
        if (range.memoryType) fields.emplace_back("memoryType", V::makeUInt(range.memoryType));
        if (range.mappingGeneration) fields.emplace_back("mappingGeneration", Number(range.mappingGeneration));
        if (range.automaticThreadEntry && range.threadEntryEventSerial) fields.emplace_back("threadEntry", Object({
            {"requestId", Text(range.siteRequestId)}, {"tid", V::makeUInt(range.monitoredTid)},
            {"threadCreationFileTime", Number(range.monitoredThreadCreation)}, {"eventSerial", Number(range.threadEntryEventSerial)}}));
        else if (!range.siteRequestId.empty()) fields.emplace_back("site", Object({{"requestId", Text(range.siteRequestId)},
            {"tid", V::makeUInt(range.monitoredTid)}, {"threadCreationFileTime", Number(range.monitoredThreadCreation)},
            {"imageSha256", Text(range.imageSha256)}, {"loadEventSerial", Number(range.imageLoadEventSerial)}}));
        if (range.imageEntry)
        {
            JsonArray bytes;
            for (const auto byte : range.imageEntryBytes) bytes.push_back(V::makeUInt(byte));
            fields.emplace_back("imageEntry", Number(range.imageEntry));
            fields.emplace_back("imageRevision", Number(range.imageRevision));
            fields.emplace_back("imageEntryBytes", V::makeArray(std::move(bytes)));
        }
        ranges.push_back(Object(std::move(fields)));
    }
    JsonObject fields{{"requestId", Text(binding.requestId)}, {"address", Number(binding.address)},
        {"rangeBytes", Number(binding.rangeBytes)}, {"moduleBase", Number(binding.moduleBase)},
        {"rva", Number(binding.rva)}, {"writeWatchBytes", V::makeUInt(binding.writeWatchBytes)},
        {"imageSha256", binding.imageSha256 ? Text(*binding.imageSha256) : V::makeNull()},
        {"executionRanges", V::makeArray(std::move(ranges))}}; // 旧v5绑定字段保持原义，精确映像仅追加专属事实。
    if (binding.memoryType) fields.emplace_back("memoryType", V::makeUInt(binding.memoryType));
    if (binding.explicitImageAddress)
    {
        fields.emplace_back("imageExecution", NativeImageExecutionBindingDocument(binding));
    }
    return Object(std::move(fields));
}

// 输入项目身份、原owner身份和已提取的执行事件，输出v5历史文档，不产生新控制能力。
V Document(const ProjectInfo& project, const native::OwnerIdentity& owner,
    const native::NativeExecutionEvidence& observed, const std::optional<Evidence::CapturedProcessImage>& image)
{
    auto document = Object({{"kind", Text("native-execution-v5")}, {"projectId", Text(project.projectId)},
        {"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)}, {"epoch", Text(owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", Text(observed.kind == native::NativeExecutionKind::InstructionCompleted ?
            "instruction-completed" : "execution-enter-attempt")},
        {"target", Object({{"processInstanceId", Text(observed.thread.identity.processInstanceId)},
            {"pid", V::makeUInt(observed.pid)}, {"creationFileTime", Number(observed.processCreationFileTime)},
            {"processImage", Evidence::CapturedProcessImageDocument(image)}})},
        {"thread", Object({{"processInstanceId", Text(observed.thread.identity.processInstanceId)},
            {"threadId", Text(observed.thread.identity.threadId)}, {"tid", V::makeUInt(observed.thread.tid)},
            {"creationFileTime", Number(observed.thread.creationTime)}})},
        {"event", Object({{"backendInstanceId", Text(observed.event.backendInstanceId)}, {"serial", Number(observed.event.serial)}})},
        {"groupId", Text(observed.groupId)}, {"stopId", Text(observed.stopId)}, {"stateRevision", Number(observed.stateRevision)},
        {"instructionAddress", Number(observed.instructionAddress)},
        {"nextInstructionAddress", observed.nextInstructionAddress ? Number(*observed.nextInstructionAddress) : V::makeNull()},
        {"observedQpc", observed.observedQpc ? Number(*observed.observedQpc) : V::makeNull()},
        {"qpcFrequency", Number(observed.qpcFrequency)}, {"registers", Registers(observed)},
        {"binding", Binding(observed)}, {"threadEnrollment", NativeThreadEnrollmentDocument(observed.threadEnrollment)},
        {"stack", NativeStopStackDocument(observed.stack)}, {"imageLoads", NativeImageLoadDocument(observed.imageLoads)}});
    if (observed.hardwareDebugContext) {
        auto fields = *document.asObject();
        fields.emplace_back("hardwareExecution", Object({{"targetMachine", V::makeUInt(observed.hardwareContextMachine)},
            {"slot", V::makeUInt(0)}, {"exceptionCode", V::makeUInt(observed.hardwareExceptionCode)},
            {"debugContext", NativeExceptionDebugContextDocument(observed.hardwareDebugContext)}}));
        document = Object(std::move(fields));
    }
    if (observed.mappingGeneration) {
        auto fields = *document.asObject();
        fields.emplace_back("executionMapping", Object({{"scope", Text("owner-local")},
            {"generation", Number(*observed.mappingGeneration)}}));
        document = Object(std::move(fields));
    }
    if (observed.binding && observed.binding->imageWriteFollow) {
        auto fields = *document.asObject();
        fields.emplace_back("imageWriteFollow", Detection::NativeImageWriteFollowDocument(*observed.binding->imageWriteFollow));
        document = Object(std::move(fields));
    }
    if (observed.imageEntryRead) {
        auto fields = *document.asObject();
        fields.emplace_back("imageEntryRead", Detection::NativeImageEntryReadDocument(*observed.imageEntryRead));
        document = Object(std::move(fields));
    }
    if (observed.executionEntryRead || observed.executionEntryReadError) {
        auto fields = *document.asObject();
        fields.emplace_back("executionEntryRead", observed.executionEntryReadError ?
            Detection::NativeExecutionEntryReadFailureDocument(observed.executionEntryReadError) :
            Detection::NativeExecutionEntryReadDocument(*observed.executionEntryRead));
        document = Object(std::move(fields));
    }
    if (observed.imageContentExecution) {
        auto fields = *document.asObject();
        fields.emplace_back("imageContentExecution", NativeImageContentExecutionDocument(*observed.imageContentExecution));
        document = Object(std::move(fields));
    }
    return WithNativeProcessMitigations(document, observed.processMitigations); // 可选原绑定策略随同一native正文保存。
}

V ImageWriteDocument(const ProjectInfo& project, const native::OwnerIdentity& owner,
    const native::NativeImageWriteEvidence& observed, const std::optional<Evidence::CapturedProcessImage>& image)
{
    const auto& binding = observed.binding;
    const auto document = Object({{"kind", Text("native-image-write-v1")}, {"projectId", Text(project.projectId)},
        {"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)}, {"epoch", Text(owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", Text(observed.write.completed ? "image-page-write-completed" : "image-page-write-before")},
        {"target", Object({{"processInstanceId", Text(observed.thread.identity.processInstanceId)},
            {"pid", V::makeUInt(observed.pid)}, {"creationFileTime", Number(observed.processCreationFileTime)},
            {"processImage", Evidence::CapturedProcessImageDocument(image)}})},
        {"thread", Object({{"processInstanceId", Text(observed.thread.identity.processInstanceId)},
            {"threadId", Text(observed.thread.identity.threadId)}, {"tid", V::makeUInt(observed.thread.tid)},
            {"creationFileTime", Number(observed.thread.creationTime)}})},
        {"event", Object({{"backendInstanceId", Text(observed.event.backendInstanceId)}, {"serial", Number(observed.event.serial)}})},
        {"groupId", Text(observed.groupId)}, {"stopId", Text(observed.stopId)}, {"stateRevision", Number(observed.stateRevision)},
        {"instructionAddress", Number(observed.write.instructionAddress)},
        {"observedQpc", observed.observedQpc ? Number(*observed.observedQpc) : V::makeNull()},
        {"qpcFrequency", Number(observed.qpcFrequency)},
        {"binding", Object({{"requestId", Text(binding.requestId)}, {"siteKind", Text("image-page-write-before")},
            {"address", Number(binding.address)}, {"rangeBytes", Number(binding.rangeBytes)},
            {"allocationBase", Number(binding.allocationBase)}, {"regionBase", Number(binding.regionBase)},
            {"regionBytes", Number(binding.regionBytes)}, {"regionProtection", V::makeUInt(binding.regionProtection)}})},
        {"threadEnrollment", NativeThreadEnrollmentDocument(observed.threadEnrollment)},
        {"imageWrite", NativeImageWriteObservationDocument(observed.binding.imageWrite)},
        {"imageLoads", NativeImageLoadDocument(observed.imageLoads)},
        {"imageLoadRelation", NativeImageLoadWriteRelationDocument(owner, observed)}});
    return WithNativeProcessMitigations(document, observed.processMitigations); // 仍为原writer/schema，不新增lane。
}

// v2寄存器必须全部存在且来自文档的实际线程；v1没有该字段，不补造未知寄存器。
bool ValidRegisters(const V& doc, const V& thread)
{
    const auto* registers = doc.find("registers"); // 当前版本已经核对顶层字段集合。
    if (!registers || registers->isNull())
    {
        return true;
    }
    std::string expectedThread, actualThread; // 与原生执行观察的实际强线程ID比较。
    if (!Fields(*registers, {"threadId", "values"}) || !GetString(thread, "threadId", expectedThread) ||
        !GetString(*registers, "threadId", actualThread) || actualThread != expectedThread)
    {
        return false;
    }
    const auto* values = registers->find("values"); // 固定18项，不忽略拼写错误或额外寄存器。
    const auto* object = values ? values->asObject() : nullptr;
    if (!object || object->size() != native::NativeStopRegisterFields.size())
    {
        return false;
    }
    for (const auto& field : native::NativeStopRegisterFields)
    {
        std::uint64_t value = 0; // 已校验的无符号寄存器值，零合法。
        if (!GetNumber(*values, field.name, value))
        {
            return false;
        }
    }
    std::uint64_t flags = 0, rip = 0, stoppedIp = 0; // RIP指向事件时现场，Into保存的是完成后的下一地址。
    return GetNumber(*values, "eflags", flags) && flags <= MAXDWORD && GetNumber(*values, "rip", rip) &&
        GetNumber(doc, IsString(doc, "observation", "instruction-completed") ? "nextInstructionAddress" : "instructionAddress", stoppedIp) &&
        rip == stoppedIp;
}

bool Positive(const V& object, std::string_view key, std::uint64_t* output = nullptr)
{
    std::uint64_t number = 0;
    if (!GetNumber(object, key, number) || !number) return false;
    if (output) *output = number;
    return true;
}

bool Identifier(const V& object, std::string_view key)
{
    std::string value;
    return GetString(object, key, value) && IsText(value, 1024) && !value.empty();
}

// 输入执行文档及其目标/线程，核对原版本字段与强进程归属；旧档不补造缺失身份。
bool ValidExecutionThread(const V& doc, const V& target, const V& thread, bool version5)
{
    const auto* binding = doc.find("binding"); // 精确映像转换只使用带完整强线程身份的新v5文档。
    bool imageExecution = binding && binding->find("imageExecution");
    const auto* ranges = binding ? binding->find("executionRanges") : nullptr;
    if (ranges && ranges->asArray())
    {
        for (const auto& range : *ranges->asArray())
        {
            if (range.find("imageEntry") || range.find("imageRevision") || range.find("imageEntryBytes")) imageExecution = true;
        }
    }
    if (Fields(thread, {"threadId", "tid", "creationFileTime"}))
    {
        return !imageExecution; // 保留既有v1..v5三字段线程；映像单site及追加入口都要求完整强身份。
    }
    if (!version5 || !Fields(thread, {"processInstanceId", "threadId", "tid", "creationFileTime"}))
    {
        return false;
    }
    std::string expectedProcess, actualProcess; // 不只接受多出的键，必须属于同文档目标的实际强实例。
    return GetString(target, "processInstanceId", expectedProcess) &&
        GetString(thread, "processInstanceId", actualProcess) && actualProcess == expectedProcess;
}

// v4登记账只能属于文档的同一精确线程；旧版本没有此字段，不从旧TID或修订推算。
bool ValidThreadEnrollment(const V& doc, const V& target, const V& thread)
{
    const auto* enrolled = doc.find("threadEnrollment"); // 当前版本必须显式保存来源或null。
    if (!enrolled)
    {
        return false;
    }
    if (enrolled->isNull())
    {
        return true;
    }
    const auto* binding = doc.find("binding"); // 登记来源来自原断点绑定槽账，不能单独伪装成绑定。
    const auto* tid = enrolled->find("tid");
    const auto* eventTid = thread.find("tid");
    std::string processId, threadId, expectedProcess, expectedThread, threadProcess;
    std::uint64_t number = 0, expectedNumber = 0, creation = 0, expectedCreation = 0, afterStop = 0;
    return Fields(*enrolled, {"processInstanceId", "threadId", "tid", "creationFileTime", "enrolledAfterStop", "enrolledThreads"}) &&
        binding && !binding->isNull() && GetString(target, "processInstanceId", expectedProcess) &&
        GetString(thread, "threadId", expectedThread) && GetString(*enrolled, "processInstanceId", processId) &&
        processId == expectedProcess && (!thread.find("processInstanceId") ||
            (GetString(thread, "processInstanceId", threadProcess) && threadProcess == expectedProcess)) &&
        GetString(*enrolled, "threadId", threadId) && threadId == expectedThread &&
        tid && tid->type() == Evidence::JsonType::UInt && tid->tryGetU64(number) && eventTid &&
        eventTid->tryGetU64(expectedNumber) && number == expectedNumber &&
        GetNumber(*enrolled, "creationFileTime", creation) && GetNumber(thread, "creationFileTime", expectedCreation) &&
        creation == expectedCreation && GetNumber(*enrolled, "enrolledAfterStop", afterStop) &&
        Positive(*enrolled, "enrolledThreads"); // afterStop接受0；已确认登记的当前绑定至少包含本线程。
}

// v5只接受同事件完整强线程身份的有界栈，历史读取不展开、不补符号，也不构造活控制对象。
bool ValidStack(const V& doc, const V& target, const V& thread, const V& event)
{
    const auto* stack = doc.find("stack"); // v5必须显式声明已采或null，旧档完全不补造。
    if (!stack || stack->isNull())
    {
        return stack != nullptr;
    }
    if (!Fields(*stack, {"thread", "event", "count", "depth", "captureLimit", "attempted", "budgetKnown",
        "failed", "truncated", "complete", "walkWin32Error", "symbolWin32Error", "frames"}))
    {
        return false;
    }
    const auto* stackThread = stack->find("thread"); // 与文档目标、线程和精确事件逐项比对。
    const auto* stackEvent = stack->find("event");
    std::string backend, expectedBackend; // 事件对象按字段值比较，JSON成员顺序不改变身份。
    std::uint64_t serial = 0, expectedSerial = 0;
    if (!stackThread || !Fields(*stackThread, {"processInstanceId", "threadId", "tid", "creationFileTime"}) ||
        !stackEvent || !Fields(*stackEvent, {"backendInstanceId", "serial"}) ||
        !GetString(*stackEvent, "backendInstanceId", backend) || !GetString(event, "backendInstanceId", expectedBackend) ||
        backend != expectedBackend || !GetNumber(*stackEvent, "serial", serial) ||
        !GetNumber(event, "serial", expectedSerial) || serial != expectedSerial)
    {
        return false;
    }
    std::string processId, expectedProcess, threadId, expectedThread; // 规范文档中的强实例键。
    std::uint64_t tid = 0, expectedTid = 0, creation = 0, expectedCreation = 0;
    if (!GetString(*stackThread, "processInstanceId", processId) || !GetString(target, "processInstanceId", expectedProcess) ||
        processId != expectedProcess || !GetString(*stackThread, "threadId", threadId) ||
        !GetString(thread, "threadId", expectedThread) || threadId != expectedThread ||
        !stackThread->find("tid") || stackThread->find("tid")->type() != Evidence::JsonType::UInt ||
        !stackThread->find("tid")->tryGetU64(tid) || !thread.find("tid")->tryGetU64(expectedTid) || tid != expectedTid ||
        !GetNumber(*stackThread, "creationFileTime", creation) || !GetNumber(thread, "creationFileTime", expectedCreation) ||
        creation != expectedCreation)
    {
        return false;
    }
    const auto boolean = [&](std::string_view key, bool& value) {
        const auto* field = stack->find(key); // 只接纳JSON bool，不能把0/缺失解释成false。
        return field && field->tryGetBool(value);
    };
    bool attempted = false, budgetKnown = false, failed = false, truncated = false, complete = false;
    std::uint64_t count = 0, limit = 0, walkError = 0, symbolError = 0;
    if (!boolean("attempted", attempted) || !attempted || !boolean("budgetKnown", budgetKnown) || !budgetKnown ||
        !boolean("failed", failed) || !boolean("truncated", truncated) || !boolean("complete", complete) ||
        complete != (!failed && !truncated) || !GetNumber(*stack, "count", count) ||
        !GetNumber(*stack, "captureLimit", limit) ||
        (limit && (count > limit || (truncated && count != limit))) || (!limit && truncated) ||
        !GetNumber(*stack, "walkWin32Error", walkError) || walkError > MAXDWORD ||
        (!failed && walkError) || !GetNumber(*stack, "symbolWin32Error", symbolError) || symbolError > MAXDWORD)
    {
        return false;
    }
    // captureLimit为0表示动态采集；旧档的正数声明仍约束count与截断，不能按当前常量拒绝旧32帧档。
    std::uint64_t depth = 0; // 只有完整成功栈才有depth，失败和截断必须保存null。
    if (complete ? (!GetNumber(*stack, "depth", depth) || depth != count) : !IsNull(*stack, "depth"))
    {
        return false;
    }
    const auto* frames = stack->find("frames")->asArray(); // 已由Fields保证该键存在，仍核对数组类型和数量。
    if (!frames || frames->size() != count || (complete && frames->empty()))
    {
        return false;
    }
    for (const auto& frame : *frames)
    {
        std::uint64_t address = 0, stackAddress = 0, displacement = 0; // 全部地址无损读取。
        if (!Fields(frame, {"address", "stackAddress", "symbol", "module", "displacement"}) ||
            !Positive(frame, "address", &address) || !GetNumber(frame, "stackAddress", stackAddress))
        {
            return false;
        }
        // 模块归属与函数符号分别解析：有模块而没有PDB/导出符号是合法的原采状态。
        // 位移仍只属于已解析函数，不能因模块可知而补成0或接纳无符号位移。
        if (!IsNull(frame, "module"))
        {
            std::string module; // 同帧已采模块名；不为归档查询现场或磁盘。
            if (!GetString(frame, "module", module) || module.empty() || !IsText(module, module.size()))
            {
                return false;
            }
        }
        if (IsNull(frame, "symbol"))
        {
            if (!IsNull(frame, "displacement"))
            {
                return false; // 未解析函数时，位移必须保持未知；模块可独立已知。
            }
        }
        else
        {
            std::string symbol; // 原采完整UTF-8名称，不按512字节裁剪或拒绝尾部帧名称。
            if (!GetString(frame, "symbol", symbol) || symbol.empty() || !IsText(symbol, symbol.size()) ||
                !GetNumber(frame, "displacement", displacement))
            {
                return false;
            }
        }
    }
    if (!frames->empty())
    {
        const auto* registers = doc.find("registers"); // 栈首帧必须对应同事件已经冻结的RIP/SP。
        const auto* values = registers ? registers->find("values") : nullptr;
        std::uint64_t rip = 0, rsp = 0, firstIp = 0, firstSp = 0;
        if (!values || !GetNumber(*values, "rip", rip) || !GetNumber(*values, "rsp", rsp) ||
            !GetNumber(frames->front(), "address", firstIp) || firstIp != rip ||
            !GetNumber(frames->front(), "stackAddress", firstSp) || firstSp != rsp)
        {
            return false;
        }
    }
    return true;
}

// 输入v3归档绑定，核对字段及可表示的真实范围；只验证历史自洽，不授予现场控制资格。
bool ValidBinding(const V& doc)
{
    const auto* binding = doc.find("binding"); // v3固定具有该字段，未知原绑定显式为null。
    if (!binding)
    {
        return false;
    }
    if (binding->isNull())
    {
        return !IsString(doc, "observation", "execution-enter-attempt");
    }
    std::uint64_t address = 0, bytes = 0, module = 0, rva = 0, width = 0; // 原绑定的定位与模式。
    const auto* widthField = binding->find("writeWatchBytes"); // 宽度沿原数值字段类型读取。
    std::uint64_t bindingType = 0; // 旧档缺失保持0，不追查当前进程填补历史类型。
    if (!(TypedFields(*binding, {"requestId", "address", "rangeBytes", "moduleBase", "rva", "writeWatchBytes", "imageSha256", "executionRanges"}) ||
          TypedFields(*binding, {"requestId", "address", "rangeBytes", "moduleBase", "rva", "writeWatchBytes", "imageSha256", "executionRanges", "imageExecution"})) ||
        !MemoryType(*binding, bindingType) ||
        !Identifier(*binding, "requestId") || !Positive(*binding, "address", &address) ||
        !GetNumber(*binding, "rangeBytes", bytes) || !GetNumber(*binding, "moduleBase", module) ||
        !GetNumber(*binding, "rva", rva) || rva > MAXDWORD || !widthField ||
        widthField->type() != Evidence::JsonType::UInt || !widthField->tryGetU64(width) ||
        (width != 0 && width != 1 && width != 2 && width != 4 && width != 8))
    {
        return false;
    }
    const auto* hash = binding->find("imageSha256"); // 仅实测成功值，不把配置中的期望值当作测量。
    std::string measured; // 规范小写SHA256；无约束或未取得时为null。
    if (!hash || (!hash->isNull() && (!module || !GetString(*binding, "imageSha256", measured) || !IsHash(measured))))
    {
        return false;
    }

    const auto* ranges = binding->find("executionRanges"); // 原接纳成功的完整NX范围目录。
    const auto* list = ranges ? ranges->asArray() : nullptr;
    const auto* exactImage = binding->find("imageExecution");
    const bool independent = exactImage && exactImage->find("hardwareSlot");
    const bool imagePages = bytes && binding->find("imageExecution"); // 精确映像入口也可由整页NX目录设防。
    if (!list || (!bytes && !list->empty() && !independent) || (independent && (bytes || list->size() != 1)) ||
        (bytes && width) || (bindingType && imagePages && bindingType != MEM_IMAGE) ||
        (bindingType == MEM_IMAGE && bytes && !imagePages))
    {
        return false;
    }
    if (const auto* image = binding->find("imageExecution"))
    {
        std::uint64_t allocation = 0, region = 0, regionBytes = 0, revision = 0; // 可见映射身份与原owner绑定代次分别校验。
        std::uint64_t protection = 0, allocationProtection = 0, monitoredTid = 0, monitoredCreation = 0; // 原冻结保护与线程范围。
        const auto* entry = image->find("entryBytes"); // 只认归档原字节，不回到当前目标读取。
        const auto* entryBytes = entry ? entry->asArray() : nullptr; // 固定预算和每个字节类型独立核验。
        if (!IsString(doc, "kind", "native-execution-v5") ||
            !(independent ? Fields(*image, {"bindingRevision", "allocationBase", "regionBase", "regionBytes", "regionProtection",
                "allocationProtection", "monitoredTid", "monitoredThreadCreationFileTime", "mappingContinuity", "entryBytes", "hardwareSlot"}) :
                Fields(*image, {"bindingRevision", "allocationBase", "regionBase", "regionBytes", "regionProtection",
                "allocationProtection", "monitoredTid", "monitoredThreadCreationFileTime", "mappingContinuity", "entryBytes"})) ||
            width || !module || module > address || rva != address - module ||
            !Positive(*image, "bindingRevision", &revision) || !Positive(*image, "allocationBase", &allocation) || allocation != module ||
            !Positive(*image, "regionBase", &region) || !Positive(*image, "regionBytes", &regionBytes) ||
            region > address || regionBytes > UINT64_MAX - region || address - region >= regionBytes ||
            !GetNumber(*image, "regionProtection", protection) || protection > MAXDWORD ||
            (protection & PAGE_GUARD) || ((protection & 0xff) != PAGE_EXECUTE && (protection & 0xff) != PAGE_EXECUTE_READ &&
                (protection & 0xff) != PAGE_EXECUTE_READWRITE && (protection & 0xff) != PAGE_EXECUTE_WRITECOPY) ||
            !GetNumber(*image, "allocationProtection", allocationProtection) || allocationProtection > MAXDWORD ||
            !GetNumber(*image, "monitoredTid", monitoredTid) || monitoredTid > MAXDWORD ||
            !GetNumber(*image, "monitoredThreadCreationFileTime", monitoredCreation) || bool(monitoredTid) != bool(monitoredCreation) ||
            !IsString(*image, "mappingContinuity", "visible-attributes-only") || !entryBytes ||
            entryBytes->empty() || entryBytes->size() > 16 || entryBytes->size() > regionBytes - (address - region))
        {
            return false;
        }
        if (independent) {
            std::uint64_t hardwareSlot = 0, actualTid = 0, actualCreation = 0;
            const auto* thread = doc.find("thread");
            if (!Detection::NativeEntryUnsigned(*image, "hardwareSlot", hardwareSlot) || hardwareSlot ||
                !monitoredTid || !monitoredCreation || !thread || !Detection::NativeEntryUnsigned(*thread, "tid", actualTid) ||
                !GetNumber(*thread, "creationFileTime", actualCreation) || actualTid != monitoredTid || actualCreation != monitoredCreation ||
                !ValidHardwareExecution(doc)) return false;
        }
        for (const auto& byte : *entryBytes)
        {
            std::uint64_t value = 0; // 数组仅接受真实无符号字节，字符串或负数不能隐式变换。
            if (byte.type() != Evidence::JsonType::UInt || !byte.tryGetU64(value) || value > 255)
            {
                return false;
            }
        }
    }
    std::uint64_t instruction = 0; // 被保存的实际执行地址；不再累计人为页数额度。
    if (!Positive(doc, "instructionAddress", &instruction))
    {
        return false;
    }
    const bool currentDirectory = std::any_of(list->begin(), list->end(), [](const auto& range) {
        return range.find("mappingGeneration") != nullptr;
    });
    std::uint64_t hitGeneration = 0;
    const auto* executionMapping = doc.find("executionMapping");
    if (currentDirectory && (!IsString(doc, "kind", "native-execution-v5") ||
        (IsString(doc, "observation", "execution-enter-attempt") && (!executionMapping ||
            !GetNumber(*executionMapping, "generation", hitGeneration) || !hitGeneration)))) return false;
    bool includesInstruction = !bytes && instruction == address; // DR0进入只接受精确原地址。
    bool includesGeneration = !currentDirectory;
    std::vector<std::string> siteIds;
    for (std::size_t i = 0; i < list->size(); ++i)
    {
        const auto& range = (*list)[i]; // 每个范围保持原分配基址，不能用句柄替代区域身份。
        std::uint64_t base = 0, length = 0, allocation = 0; // 无损半开区间与原分配定位。
        std::uint64_t rangeType = 0; // 新范围类型须与用途及首绑定一致。
        const bool imageRange = range.find("imageEntry") || range.find("imageRevision") || range.find("imageEntryBytes");
        std::uint64_t generation = 0;
        const bool fieldsValid = currentDirectory
            ? (imageRange ? TypedFields(range, {"base", "bytes", "allocationBase", "mappingGeneration", "imageEntry", "imageRevision", "imageEntryBytes"}, true) :
                TypedFields(range, {"base", "bytes", "allocationBase", "mappingGeneration"}))
            : (imageRange ? TypedFields(range, {"base", "bytes", "allocationBase", "imageEntry", "imageRevision", "imageEntryBytes"}) :
                TypedFields(range, {"base", "bytes", "allocationBase"}));
        if (!fieldsValid || (currentDirectory && !Positive(range, "mappingGeneration", &generation)) || !MemoryType(range, rangeType) ||
            (currentDirectory && !rangeType) ||
            (rangeType && (imageRange ? rangeType != MEM_IMAGE : rangeType == MEM_IMAGE)) ||
            (!currentDirectory && i == 0 && bindingType && rangeType && bindingType != rangeType) || !Positive(range, "base", &base) ||
            !Positive(range, "bytes", &length) || !Positive(range, "allocationBase", &allocation) ||
            base % 4096 || length % 4096 || allocation > base || length > UINT64_MAX - base ||
            (!currentDirectory && i == 0 && (length != bytes || (imagePages ? !imageRange : base != address))))
        {
            return false;
        }
        if (imageRange)
        {
            bool scopeMatches = true;
            if (const auto* site = range.find("site")) {
                std::uint64_t tid = 0, creation = 0, actualTid = 0, actualCreation = 0, loadSerial = 0, eventSerial = 0;
                std::string id, sha;
                const auto* thread = doc.find("thread"); const auto* event = doc.find("event");
                if (!currentDirectory || !Fields(*site, {"requestId", "tid", "threadCreationFileTime", "imageSha256", "loadEventSerial"}) ||
                    !GetString(*site, "requestId", id) || !IsText(id, 128) || !GetString(*site, "imageSha256", sha) || !IsHash(sha) ||
                    !site->find("tid") || site->find("tid")->type() != Evidence::JsonType::UInt || !site->find("tid")->tryGetU64(tid) || !tid || tid > MAXDWORD ||
                    !Positive(*site, "threadCreationFileTime", &creation) || !Positive(*site, "loadEventSerial", &loadSerial) ||
                    !thread || !thread->find("tid") || !thread->find("tid")->tryGetU64(actualTid) ||
                    !GetNumber(*thread, "creationFileTime", actualCreation) || !event || !GetNumber(*event, "serial", eventSerial)) return false;
                std::uint64_t processCreation = 0;
                const auto* target = doc.find("target");
                if (!target || !GetNumber(*target, "creationFileTime", processCreation) || creation < processCreation ||
                    loadSerial >= eventSerial || std::find(siteIds.begin(), siteIds.end(), id) != siteIds.end()) return false;
                std::shared_ptr<const native::NativeImageLoadEvidence> source;
                if (!ValidateNativeImageLoadExtension(doc, false, &source) || !source || !source->JournalComplete()) return false;
                const auto loaded = source->ObservedLoadAt(allocation);
                if (!loaded || loaded->state != native::NativeImageLoadRecordState::EligibleInObservedStream ||
                    loaded->load.kind != native::NativeImageLoadKind::ModuleLoad || loaded->load.debugEventCode != LOAD_DLL_DEBUG_EVENT ||
                    loaded->load.file != native::NativeImageLoadFile::PresentInOriginalEvent ||
                    loaded->load.source.event.serial != loadSerial) return false;
                siteIds.push_back(std::move(id));
                scopeMatches = actualTid == tid && actualCreation == creation;
            }
            // 主NX绑定也保存同owner其它活DR0入口目录；逐range检查原CREATE来源，
            // 当前hit仍由该range的精确地址、强线程scope及原mappingGeneration认证。
            if (const auto* source = range.find("threadEntry")) {
                std::uint64_t tid = 0, creation = 0, serial = 0, actualTid = 0, actualCreation = 0, eventSerial = 0, processCreation = 0;
                std::string id;
                const auto* thread = doc.find("thread"); const auto* event = doc.find("event"); const auto* target = doc.find("target");
                if (range.find("site") || !Fields(*source, {"requestId", "tid", "threadCreationFileTime", "eventSerial"}) ||
                    !GetString(*source, "requestId", id) || !IsText(id, 128) || !Detection::NativeEntryUnsigned(*source, "tid", tid) ||
                    !tid || tid > MAXDWORD || !Positive(*source, "threadCreationFileTime", &creation) || !Positive(*source, "eventSerial", &serial) ||
                    !thread || !Detection::NativeEntryUnsigned(*thread, "tid", actualTid) || !GetNumber(*thread, "creationFileTime", actualCreation) ||
                    !event || !GetNumber(*event, "serial", eventSerial) || serial >= eventSerial || !target ||
                    !GetNumber(*target, "creationFileTime", processCreation) || creation < processCreation) return false;
                scopeMatches = actualTid == tid && actualCreation == creation;
            }
            if (independent && !range.find("site") && !range.find("threadEntry")) return false;
            std::uint64_t entry = 0;
            const auto* savedBytes = range.find("imageEntryBytes");
            const auto* entryBytes = savedBytes ? savedBytes->asArray() : nullptr;
            if (!IsString(doc, "kind", "native-execution-v5") || !Positive(range, "imageEntry", &entry) ||
                !Positive(range, "imageRevision") || entry < base || entry - base >= length || !entryBytes ||
                entryBytes->empty() || entryBytes->size() > 16 || entry > UINT64_MAX - (entryBytes->size() - 1) ||
                (!currentDirectory && i == 0 && imagePages && (entry != address || allocation != module)) ||
                (independent && (entry != address || allocation != module || !scopeMatches)))
            {
                return false;
            }
            for (const auto& byte : *entryBytes)
            {
                std::uint64_t value = 0;
                if (byte.type() != Evidence::JsonType::UInt || !byte.tryGetU64(value) || value > 255) return false;
            }
            if (independent) {
                const auto* scope = range.find("site") ? range.find("site") : range.find("threadEntry");
                std::uint64_t bindingRevision = 0, rangeRevision = 0;
                std::string bindingId, scopeId;
                if (!scope || !GetString(*binding, "requestId", bindingId) || !GetString(*scope, "requestId", scopeId) ||
                    bindingId != scopeId || !GetNumber(*exactImage, "bindingRevision", bindingRevision) ||
                    !GetNumber(range, "imageRevision", rangeRevision) || bindingRevision != rangeRevision ||
                    Evidence::WriteJson(*savedBytes) != Evidence::WriteJson(*exactImage->find("entryBytes"))) return false;
            }
            // 页保护或硬件责任只按登记的精确入口保存执行事实。
            includesInstruction = includesInstruction || (instruction == entry && scopeMatches);
            includesGeneration = includesGeneration || (instruction == entry && scopeMatches && generation == hitGeneration);
        }
        else
        {
            includesInstruction = includesInstruction || (instruction >= base && instruction - base < length);
            includesGeneration = includesGeneration || (instruction >= base && instruction - base < length && generation == hitGeneration);
        }
    }
    // Into的指令可已离开原绑定；进入尝试必须落在保存的当时已纳入范围。
    return (!bytes || !list->empty()) &&
        (!IsString(doc, "observation", "execution-enter-attempt") || (!width && includesInstruction && includesGeneration));
}

bool Canonical(std::uint64_t address)
{
    return address <= 0x00007fffffffffffULL || address >= 0xffff800000000000ULL;
}

bool ValidImageWriteDocument(const V& doc, std::string_view projectId, std::string_view sampleId)
{
    if (!LoadFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
        "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress", "observedQpc",
        "qpcFrequency", "binding", "threadEnrollment", "imageWrite"}, true) || !IsNativeImageWriteDocument(doc) ||
        !IsString(doc, "projectId", projectId) || !IsString(doc, "sampleId", sampleId) ||
        !IsString(doc, "source", "native-debug-owner")) return false;
    std::string session, epoch, backend;
    bool historical = false;
    std::uint64_t instruction = 0, frequency = 0;
    if (!GetUuid(doc, "sessionId", session) || !GetUuid(doc, "epoch", epoch) ||
        !doc.find("historical")->tryGetBool(historical) || !historical || !Identifier(doc, "groupId") ||
        !Identifier(doc, "stopId") || !Positive(doc, "stateRevision") || !Positive(doc, "instructionAddress", &instruction) ||
        !Canonical(instruction) || !GetNumber(doc, "qpcFrequency", frequency) ||
        (!IsNull(doc, "observedQpc") && (!frequency || !Positive(doc, "observedQpc")))) return false;
    const auto& target = *doc.find("target");
    const auto& thread = *doc.find("thread");
    const auto& event = *doc.find("event");
    std::string targetProcessId, threadProcessId;
    std::uint64_t pid = 0, tid = 0, processTime = 0, threadTime = 0;
    if (!Fields(target, {"processInstanceId", "pid", "creationFileTime", "processImage"}) ||
        !Fields(thread, {"processInstanceId", "threadId", "tid", "creationFileTime"}) ||
        !Fields(event, {"backendInstanceId", "serial"}) || !Identifier(target, "processInstanceId") ||
        !GetString(target, "processInstanceId", targetProcessId) ||
        !GetString(thread, "processInstanceId", threadProcessId) || targetProcessId != threadProcessId ||
        !Identifier(thread, "threadId") || !GetUuid(event, "backendInstanceId", backend) || !Positive(event, "serial") ||
        target.find("pid")->type() != Evidence::JsonType::UInt || !target.find("pid")->tryGetU64(pid) || !pid || pid > MAXDWORD ||
        thread.find("tid")->type() != Evidence::JsonType::UInt || !thread.find("tid")->tryGetU64(tid) || !tid || tid > MAXDWORD ||
        !Positive(target, "creationFileTime", &processTime) || !Positive(thread, "creationFileTime", &threadTime) ||
        threadTime < processTime || (!IsNull(target, "processImage") &&
            !Evidence::ReadCapturedProcessImage(*target.find("processImage"), static_cast<std::uint32_t>(pid), processTime))) return false;
    const auto& binding = *doc.find("binding");
    std::uint64_t base = 0, bytes = 0, allocation = 0, region = 0, regionBytes = 0, protection = 0;
    if (!Fields(binding, {"requestId", "siteKind", "address", "rangeBytes", "allocationBase", "regionBase", "regionBytes", "regionProtection"}) ||
        !Identifier(binding, "requestId") || !IsString(binding, "siteKind", "image-page-write-before") ||
        !Positive(binding, "address", &base) || !Positive(binding, "rangeBytes", &bytes) || base % 4096 || bytes % 4096 ||
        bytes > UINT64_MAX - base || !Canonical(base) || !Canonical(base + bytes - 1) ||
        ((base ^ (base + bytes - 1)) & (std::uint64_t{1} << 47)) ||
        !Positive(binding, "allocationBase", &allocation) || allocation > base || !Canonical(allocation) ||
        !Positive(binding, "regionBase", &region) || region > base || !Canonical(region) ||
        !Positive(binding, "regionBytes", &regionBytes) || regionBytes > UINT64_MAX - region ||
        !Canonical(region + regionBytes - 1) || ((region ^ (region + regionBytes - 1)) & (std::uint64_t{1} << 47)) ||
        base - region >= regionBytes ||
        binding.find("regionProtection")->type() != Evidence::JsonType::UInt ||
        !binding.find("regionProtection")->tryGetU64(protection) || protection > MAXDWORD ||
        ((protection & 0xff) != PAGE_READWRITE && (protection & 0xff) != PAGE_EXECUTE_READWRITE &&
            (protection & 0xff) != PAGE_WRITECOPY && (protection & 0xff) != PAGE_EXECUTE_WRITECOPY) ||
        !ValidThreadEnrollment(doc, target, thread)) return false;
    const auto& write = *doc.find("imageWrite");
    // 新字段成对出现，旧档保留原集合；派生结果在原字段核验后从原始值重算。
    const bool storeExtension = write.find("layout") && write.find("storeAnalysis");
    if (bool(write.find("layout")) != bool(write.find("storeAnalysis"))) return false;
    const auto writeFields = [&](std::initializer_list<std::string_view> keys) {
        const auto* object = write.asObject();
        if (!object || object->size() != keys.size() + (storeExtension ? 2u : 0u) +
            (write.find("decodeEvidence") ? 1u : 0u) + (write.find("rangeContent") ? 1u : 0u)) return false;
        for (const auto key : keys) if (!write.find(key)) return false;
        return true;
    };
    bool supported = false, completed = false;
    std::uint64_t sequence = 0, writeInstruction = 0, fault = 0, writeTid = 0, creation = 0, error = 0;
    const auto* protectionFact = write.find("protection");
    if (!(protectionFact ? writeFields({"sequence", "instructionAddress", "faultAddress", "writeAddress", "writeBytes", "tid",
        "threadCreationFileTime", "before", "after", "advanceSupported", "completed", "decodeError", "protection"}) :
        writeFields({"sequence", "instructionAddress", "faultAddress", "writeAddress", "writeBytes", "tid",
        "threadCreationFileTime", "before", "after", "advanceSupported", "completed", "decodeError"})) ||
        !Positive(write, "sequence", &sequence) || !Positive(write, "instructionAddress", &writeInstruction) ||
        writeInstruction != instruction || !GetNumber(write, "faultAddress", fault) || fault < base || fault - base >= bytes ||
        write.find("tid")->type() != Evidence::JsonType::UInt || !write.find("tid")->tryGetU64(writeTid) || writeTid != tid ||
        !GetNumber(write, "threadCreationFileTime", creation) || creation != threadTime ||
        !write.find("advanceSupported")->tryGetBool(supported) || !write.find("completed")->tryGetBool(completed) ||
        write.find("decodeError")->type() != Evidence::JsonType::UInt || !write.find("decodeError")->tryGetU64(error) || error > MAXDWORD ||
        !IsString(doc, "observation", completed ? "image-page-write-completed" : "image-page-write-before")) return false;
    std::uint64_t address = 0, width = 0;
    if (!IsNull(write, "writeAddress") && (!Positive(write, "writeAddress", &address) || !Canonical(address))) return false;
    if (!supported) return !completed && error && IsNull(write, "writeAddress") && IsNull(write, "writeBytes") &&
        IsNull(write, "before") && IsNull(write, "after") && (!protectionFact || protectionFact->isNull()) &&
        ValidateNativeImageLoadExtension(doc, true);
    if (error || !address || !GetNumber(write, "writeBytes", width) || !native::NativeImageWriteWidth(width) ||
        address < base || address - base >= bytes || width > bytes - (address - base) ||
        fault < address || fault - address >= width) return false;
    const auto validBytes = [&](std::string_view key) {
        const auto* list = write.find(key)->asArray();
        if (!list || list->size() != width) return false;
        for (const auto& byte : *list) {
            std::uint64_t value = 0;
            if (byte.type() != Evidence::JsonType::UInt || !byte.tryGetU64(value) || value > 255) return false;
        }
        return true;
    };
    std::optional<native::NativeImageWriteProtectionObservation> frozen;
    std::uint64_t serial = 0;
    if (!ReadNativeImageWriteProtectionDocument(protectionFact, sequence, static_cast<DWORD>(tid), creation,
        address, static_cast<std::uint32_t>(width), frozen) || (frozen &&
        (frozen->pid != pid || !GetNumber(event, "serial", serial) || frozen->writeEventSerial > serial ||
            (!completed && frozen->writeEventSerial != serial)))) return false;
    return validBytes("before") && (completed ? validBytes("after") : IsNull(write, "after")) &&
        ValidateNativeImageLoadExtension(doc, true);
}

bool ValidDocument(const V& doc, std::string_view projectId, std::string_view sampleId)
{
    if (IsNativeSelectedStackEvidenceDocument(doc)) {
        native::NativeSelectedStackEvidence record;
        return IsString(doc, "projectId", projectId) && IsString(doc, "sampleId", sampleId) &&
            ReadNativeSelectedStackEvidenceDocument(doc, record);
    }
    if (IsNativeSelectedStackDocument(doc)) {
        native::NativeSelectedStackRecord record;
        return IsString(doc, "projectId", projectId) && IsString(doc, "sampleId", sampleId) &&
            ReadNativeSelectedStackDocument(doc, record);
    }
    if (IsNativeDebugThreadEntryDocument(doc)) return ValidateNativeDebugThreadEntryDocument(doc, projectId, sampleId);
    if (IsNativeDebugThreadContinueDocument(doc)) return ValidateNativeDebugThreadContinueDocument(doc, projectId, sampleId);
    // 异常strict须在剥离策略前接收完整正文：其上下文重算消费同份已绑定初次策略。
    // 专属validator仍完整核验策略来源/字段及异常正文，不借通用递归丢失来源。
    if (IsNativeExceptionDocument(doc)) return ValidateNativeExceptionDocument(doc, projectId, sampleId);
    // 扩展先严格绑定原owner/强目标，再沿原完整校验；原doc留在reader，不把SHA当来源认证。
    if (doc.find("processMitigations"))
    {
        if (!ValidateNativeProcessMitigationExtension(doc)) return false;
        // The hot image-write/v5 validators accept this already checked field
        // in their exact field count. Keep the original large loader journal
        // in place instead of copying it just to remove one extension.
        if (!IsNativeImageWriteDocument(doc) && !IsString(doc, "kind", "native-execution-v5"))
            return ValidDocument(WithoutNativeProcessMitigations(doc), projectId, sampleId);
    }
    if (IsNativeImageLoadJournalDocument(doc)) {
        std::optional<SamplingEnvironment> environment; // 终态日志复用原纯值validator，不给它增加writer依赖。
        if (!ReadNativeSamplingScope(doc, environment)) return false;
        auto fields = *doc.asObject(); // 只从validator输入移除已核验可选scope，真实归档正文完整保留。
        std::erase_if(fields, [](const auto& field) { return field.first == "samplingScope"; });
        const auto original = Object(std::move(fields));
        std::string project, sample, session, epoch, backend;
        return GetUuid(doc, "projectId", project) && GetUuid(doc, "sampleId", sample) &&
            GetUuid(doc, "sessionId", session) && GetUuid(doc, "epoch", epoch) &&
            GetUuid(doc, "backendInstanceId", backend) &&
            ValidateNativeImageLoadJournalDocument(original, projectId, sampleId);
    }
    if (IsNativeStackInstructionRecordDocument(doc)) return ValidateNativeStackInstructionRecordDocument(doc, projectId, sampleId);
    if (IsNativeImageWriteDocument(doc)) return ValidImageWriteDocument(doc, projectId, sampleId);
    const bool version5 = IsString(doc, "kind", "native-execution-v5"); // v5增加同次事件原采栈，不回填旧档。
    const bool version4 = IsString(doc, "kind", "native-execution-v4"); // v4增加同次事件的可空线程登记来源。
    const bool version3 = IsString(doc, "kind", "native-execution-v3"); // v3保存事件时绑定，旧v1/v2不补字段。
    const bool version2 = IsString(doc, "kind", "native-execution-v2"); // 版本严格分开，旧v1仍按原字段集合读取。
    const bool fieldsValid = version5 ? LoadFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress",
            "nextInstructionAddress", "observedQpc", "qpcFrequency", "registers", "binding", "threadEnrollment", "stack"}, false) :
        version4 ? NativeSamplingScopeFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress",
            "nextInstructionAddress", "observedQpc", "qpcFrequency", "registers", "binding", "threadEnrollment"}) :
        version3 ? NativeSamplingScopeFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress",
            "nextInstructionAddress", "observedQpc", "qpcFrequency", "registers", "binding"}) :
        version2 ? NativeSamplingScopeFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress",
            "nextInstructionAddress", "observedQpc", "qpcFrequency", "registers"}) :
        NativeSamplingScopeFields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical", "observation",
            "target", "thread", "event", "groupId", "stopId", "stateRevision", "instructionAddress",
            "nextInstructionAddress", "observedQpc", "qpcFrequency"});
    if (!fieldsValid || !IsNativeExecutionDocument(doc) || !IsString(doc, "projectId", projectId) ||
        !IsString(doc, "sampleId", sampleId) || !IsString(doc, "source", "native-debug-owner")) return false;
    std::string session, epoch, backend;
    const auto* historical = doc.find("historical");
    bool isHistorical = false;
    if (!GetUuid(doc, "sessionId", session) || !GetUuid(doc, "epoch", epoch) ||
        !historical || !historical->tryGetBool(isHistorical) || !isHistorical ||
        !Identifier(doc, "groupId") || !Identifier(doc, "stopId") ||
        !Positive(doc, "stateRevision") || !Positive(doc, "instructionAddress")) return false;
    const auto* target = doc.find("target");
    const auto* thread = doc.find("thread");
    const auto* event = doc.find("event");
    if (!target || !thread || !event ||
        !(Fields(*target, {"processInstanceId", "pid", "creationFileTime"}) ||
          Fields(*target, {"processInstanceId", "pid", "creationFileTime", "processImage"})) ||
        !ValidExecutionThread(doc, *target, *thread, version5) ||
        !Fields(*event, {"backendInstanceId", "serial"}) ||
        !Identifier(*target, "processInstanceId") || !Identifier(*thread, "threadId") ||
        !GetUuid(*event, "backendInstanceId", backend) || !Positive(*event, "serial")) return false;
    const auto* pid = target->find("pid");
    const auto* tid = thread->find("tid");
    std::uint64_t processId = 0, threadId = 0;
    std::uint64_t processTime = 0, threadTime = 0;
    if (!pid || pid->type() != Evidence::JsonType::UInt || !pid->tryGetU64(processId) || !processId || processId > MAXDWORD ||
        !tid || tid->type() != Evidence::JsonType::UInt || !tid->tryGetU64(threadId) || !threadId || threadId > MAXDWORD ||
        !Positive(*target, "creationFileTime", &processTime) || !Positive(*thread, "creationFileTime", &threadTime) ||
        threadTime < processTime || ((version2 || version3 || version4 || version5) && !ValidRegisters(doc, *thread)) ||
        ((version3 || version4 || version5) && !ValidBinding(doc)) ||
        ((version4 || version5) && !ValidThreadEnrollment(doc, *target, *thread)) ||
        (version5 && !ValidStack(doc, *target, *thread, *event))) return false;
    // 可选映像必须绑定本事件的精确强实例；旧档缺失或显式null均保持未知。
    if (const auto* image = target->find("processImage"); image && !image->isNull() &&
        !Evidence::ReadCapturedProcessImage(*image, static_cast<std::uint32_t>(processId), processTime))
    {
        return false;
    }
    std::uint64_t frequency = 0;
    if (!GetNumber(doc, "qpcFrequency", frequency) ||
        (!IsNull(doc, "observedQpc") && (!frequency || !Positive(doc, "observedQpc")))) return false;
    if (!ValidateNativeImageLoadExtension(doc, false)) return false;
    if (IsString(doc, "observation", "instruction-completed")) return Positive(doc, "nextInstructionAddress");
    return IsString(doc, "observation", "execution-enter-attempt") && IsNull(doc, "nextInstructionAddress");
}
} // namespace

bool ValidateNativeExecutionDocument(const V& document, std::string_view projectId, std::string_view sampleId)
{
    return ValidDocument(document, projectId, sampleId);
}

bool ValidateNativeWindowHookExtension(const V& document)
{
    const auto* hook = document.find("windowHook");
    if (!hook) return true;
    const auto* binding = document.find("binding");
    const auto* event = document.find("event");
    const auto* target = document.find("target");
    const auto* thread = document.find("thread");
    std::uint64_t revision = 0, pid = 0, tid = 0, hookId = 0, created = 0, threadCreated = 0;
    std::uint64_t sourceCreated = 0, sourceThreadCreated = 0, requestedUtc = 0;
    std::uint64_t loadSerial = 0, serial = 0, base = 0, address = 0, actual = 0, rva = 0, span = 0, width = 0;
    std::string hash, bindingId, session, epoch, backend;
    std::shared_ptr<const native::NativeImageLoadEvidence> loader;
    if (!Fields(*hook, {"revision", "sourcePid", "sourceCreationFileTime", "sourceTid", "sourceThreadCreationFileTime",
            "sourceSession", "operationId", "requestedUtc", "hookId", "loadEventSerial"}) ||
        !Detection::NativeEntryUnsigned(*hook, "revision", revision) || revision != 1 ||
        !Detection::NativeEntryUnsigned(*hook, "sourcePid", pid) || !pid || pid > MAXDWORD ||
        !Detection::NativeEntryUnsigned(*hook, "sourceTid", tid) || !tid || tid > MAXDWORD ||
        !Positive(*hook, "sourceCreationFileTime", &sourceCreated) ||
        !Positive(*hook, "sourceThreadCreationFileTime", &sourceThreadCreated) || sourceThreadCreated < sourceCreated ||
        !Positive(*hook, "sourceSession") || !Positive(*hook, "operationId") ||
        !Positive(*hook, "requestedUtc", &requestedUtc) || requestedUtc < sourceThreadCreated ||
        !Detection::NativeEntryUnsigned(*hook, "hookId", hookId) || !Evidence::SupportedWindowHook(hookId) ||
        !Positive(*hook, "loadEventSerial", &loadSerial) ||
        !IsString(document, "kind", "native-execution-v5") || !IsString(document, "observation", "execution-enter-attempt") ||
        !binding || !event || !target || !thread || !GetNumber(*target, "creationFileTime", created) ||
        !GetNumber(*thread, "creationFileTime", threadCreated) || threadCreated < created ||
        !Detection::NativeEntryUnsigned(*target, "pid", pid) || !pid || pid > MAXDWORD ||
        !Detection::NativeEntryUnsigned(*thread, "tid", tid) || !tid || tid > MAXDWORD ||
        !GetNumber(*event, "serial", serial) || loadSerial >= serial ||
        !GetString(document, "sessionId", session) || !GetString(document, "epoch", epoch) ||
        !GetString(*event, "backendInstanceId", backend) || !GetString(*binding, "requestId", bindingId) || bindingId.empty() ||
        !GetNumber(document, "instructionAddress", actual) || !GetNumber(*binding, "rangeBytes", span) ||
        !Detection::NativeEntryUnsigned(*binding, "writeWatchBytes", width) || width ||
        !ValidateNativeImageLoadExtension(document, false, &loader) || !loader || !loader->JournalComplete()) return false;
    const auto* exact = binding->find("imageExecution");
    const bool hardware = exact && exact->find("hardwareSlot");
    if (!span && !hardware) {
        if (!GetNumber(*binding, "moduleBase", base) || !base || !GetNumber(*binding, "rva", rva) || rva > MAXDWORD ||
            rva > UINT64_MAX - base || !GetNumber(*binding, "address", address) || address != base + rva || actual != address ||
            !GetString(*binding, "imageSha256", hash) || !IsHash(hash)) return false;
    } else {
        std::uint64_t sourcePid = 0, sourceSession = 0, operation = 0, hitGeneration = 0;
        if (!Detection::NativeEntryUnsigned(*hook, "sourcePid", sourcePid) || !GetNumber(*hook, "sourceSession", sourceSession) ||
            !GetNumber(*hook, "operationId", operation) || !document.find("executionMapping") ||
            !GetNumber(*document.find("executionMapping"), "generation", hitGeneration)) return false;
        const auto id = "window-hook/" + std::to_string(sourcePid) + "/" + std::to_string(sourceCreated) + "/" +
            std::to_string(sourceSession) + "/" + std::to_string(operation);
        const auto* rangesValue = binding->find("executionRanges");
        const auto* ranges = rangesValue ? rangesValue->asArray() : nullptr;
        bool found = false;
        if (!ranges) return false;
        for (const auto& range : *ranges) {
            const auto* site = range.find("site");
            if (!site || !IsString(*site, "requestId", id)) continue;
            std::uint64_t scopedTid = 0, scopedCreation = 0, scopedLoad = 0, generation = 0;
            if (found || !Detection::NativeEntryUnsigned(*site, "tid", scopedTid) || scopedTid != tid ||
                !GetNumber(*site, "threadCreationFileTime", scopedCreation) || scopedCreation != threadCreated ||
                !GetNumber(*site, "loadEventSerial", scopedLoad) || scopedLoad != loadSerial ||
                !GetNumber(range, "imageEntry", address) || address != actual ||
                !GetNumber(range, "allocationBase", base) || !base || address < base || address - base > MAXDWORD ||
                !GetNumber(range, "mappingGeneration", generation) || generation != hitGeneration ||
                !GetString(*site, "imageSha256", hash) || !IsHash(hash)) return false;
            found = true;
        }
        if (!found) return false;
    }
    const auto& identity = loader->Identity();
    if (!IsString(document, "sampleId", identity.owner.sampleId) || identity.owner.sessionId != session ||
        identity.owner.epoch != epoch || identity.owner.backendInstanceId != backend ||
        identity.pid != pid || identity.creationFileTime != created) return false;
    const auto load = loader->ObservedLoadAt(base);
    return load && load->state == native::NativeImageLoadRecordState::EligibleInObservedStream &&
        load->load.kind == native::NativeImageLoadKind::ModuleLoad && load->load.debugEventCode == LOAD_DLL_DEBUG_EVENT &&
        load->load.file == native::NativeImageLoadFile::PresentInOriginalEvent &&
        load->load.source.event.backendInstanceId == backend && load->load.source.event.serial == loadSerial;
}

bool IsNativeSelectedStackDocument(const V& document) {
    return IsString(document, "kind", "native-selected-stack-watch-v1");
}

Evidence::JsonValue NativeSelectedStackDocument(std::string_view projectId, const native::NativeSelectedStackRecord& r) {
    const auto bytes = [](const std::vector<std::uint8_t>& data) {
        Evidence::JsonArray values; for (const auto byte : data) values.push_back(V::makeUInt(byte));
        return V::makeArray(std::move(values));
    };
    const auto violated = native::SelectedStackConstraintViolated(r);
    return Object({{"kind", Text("native-selected-stack-watch-v1")}, {"projectId", Text(projectId)},
        {"sampleId", Text(r.owner.sampleId)}, {"sessionId", Text(r.owner.sessionId)}, {"epoch", Text(r.owner.epoch)},
        {"backendInstanceId", Text(r.owner.backendInstanceId)}, {"source", Text("native-debug-owner-selected-stack")},
        {"historical", V::makeBool(true)}, {"observation", Text(r.kind)}, {"sequence", Number(r.sequence)},
        {"target", Object({{"pid", V::makeUInt(r.pid)}, {"creationFileTime", Number(r.processCreation)},
            {"processInstanceId", Text(r.processInstanceId)}})},
        {"thread", Object({{"tid", V::makeUInt(r.thread.tid)}, {"creationFileTime", Number(r.thread.creationTime)},
            {"processInstanceId", Text(r.thread.identity.processInstanceId)}, {"threadId", Text(r.thread.identity.threadId)}})},
        {"binding", Object({{"requestId", Text(r.bindingRequestId)}, {"address", Number(r.address)},
            {"width", V::makeUInt(r.width)}, {"mappingGeneration", Number(r.mappingGeneration)},
            {"enrolledAfterStop", Number(r.enrolledAfterStop)}})},
        {"declaration", Object({{"id", Text(r.declaration.declarationId)}, {"expected", bytes(r.declaration.expected)},
            {"rspMinimum", Number(r.declaration.rspMinimum)}, {"rspMaximum", Number(r.declaration.rspMaximum)},
            {"objectBase", Number(r.declaration.objectBase)}, {"objectBytes", Number(r.declaration.objectBytes)},
            {"boundarySource", Text("caller-declaration; not compiler-inferred")}})},
        {"lease", Object({{"id", Text(r.leaseId)}, {"registeredTick", Number(r.registeredTick)},
            {"deadlineTick", Number(r.deadlineTick)}, {"durationMs", Number(r.declaration.leaseMs)}})},
        {"stack", Object({{"source", Text("strong-thread-nt-tib-and-virtual-query")}, {"base", Number(r.stackBase)},
            {"limit", Number(r.stackLimit)}, {"allocationBase", Number(r.stackAllocation)},
            {"readAttempted", V::makeBool(r.stackReadAttempted)}, {"readSucceeded", V::makeBool(r.stackReadSucceeded)},
            {"readError", V::makeUInt(r.stackReadError)}, {"teb", Number(r.teb)},
            {"observedBase", Number(r.observedStackBase)}, {"observedLimit", Number(r.observedStackLimit)},
            {"observedAllocationBase", Number(r.observedStackAllocation)}})},
        {"contextRead", Object({{"attempted", V::makeBool(r.contextReadAttempted)}, {"error", V::makeUInt(r.contextReadError)}})},
        {"registers", r.registersKnown ? Object({{"rip", Number(r.rip)}, {"rsp", Number(r.rsp)},
            {"dr0", Number(r.dr0)}, {"dr6", Number(r.dr6)}, {"dr7", Number(r.dr7)}}) : V::makeNull()},
        {"bytes", Object({{"baseline", bytes(r.baseline)}, {"before", bytes(r.before)}, {"after", bytes(r.after)},
            {"readAttempted", V::makeBool(r.readAttempted)}, {"readSucceeded", V::makeBool(r.readSucceeded)},
            {"readError", V::makeUInt(r.readError)}})},
        {"event", r.event ? Object({{"backendInstanceId", Text(r.event->backendInstanceId)}, {"serial", Number(r.event->serial)},
            {"pid", V::makeUInt(r.eventPid)}, {"tid", V::makeUInt(r.eventTid)}, {"code", V::makeUInt(r.eventCode)},
            {"exceptionCode", V::makeUInt(r.exceptionCode)}}) : V::makeNull()},
        {"timing", Object({{"tick", Number(r.observedTick)}, {"qpc", Number(r.observedQpc)}, {"frequency", Number(r.qpcFrequency)}})},
        {"qualified", V::makeBool(r.qualified)}, {"reason", Text(r.reason)}, {"error", V::makeUInt(r.error)},
        {"recoveryPending", V::makeBool(r.recoveryPending)},
        {"streamLoss", V::makeBool(r.streamLoss)},
        {"analysis", Object({{"profile", Text("selected-stack-immutable-bytes-v1")},
            {"constraintViolated", violated ? V::makeBool(*violated) : V::makeNull()},
            {"changedByteMask", r.kind == "observed-write" && r.readSucceeded && r.before.size() == r.width ?
                V::makeUInt(r.changedMask) : V::makeNull()},
            {"actualWriteRange", V::makeNull()}, {"semanticObjectAlive", V::makeNull()},
            {"otherThreadsCovered", V::makeNull()}, {"actualOverflow", V::makeNull()}})}});
}

bool ReadNativeSelectedStackDocument(const V& doc, native::NativeSelectedStackRecord& output) {
    output = {}; // 失败不能让调用方沿用上一次成功的typed事实。
    if (doc.find("samplingScope")) {
        std::optional<SamplingEnvironment> environment;
        if (!ReadNativeSamplingScope(doc, environment)) return false;
        auto fields = *doc.asObject();
        std::erase_if(fields, [](const auto& field) { return field.first == "samplingScope"; });
        return ReadNativeSelectedStackDocument(Object(std::move(fields)), output);
    }
    native::NativeSelectedStackRecord r;
    if (!Fields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "backendInstanceId", "source", "historical",
        "observation", "sequence", "target", "thread", "binding", "declaration", "lease", "stack", "contextRead", "registers", "bytes",
        "event", "timing", "qualified", "reason", "error", "recoveryPending", "streamLoss", "analysis"}) ||
        !IsNativeSelectedStackDocument(doc) || !IsString(doc, "source", "native-debug-owner-selected-stack")) return false;
    std::string project; bool historical = false;
    if (!GetUuid(doc, "projectId", project) || !GetUuid(doc, "sampleId", r.owner.sampleId) ||
        !GetUuid(doc, "sessionId", r.owner.sessionId) || !GetUuid(doc, "epoch", r.owner.epoch) ||
        !GetUuid(doc, "backendInstanceId", r.owner.backendInstanceId) || !doc.find("historical")->tryGetBool(historical) || !historical ||
        !GetString(doc, "observation", r.kind) || (r.kind != "register" && r.kind != "observed-write" && r.kind != "retire") ||
        !GetNumber(doc, "sequence", r.sequence) || !r.sequence || !GetString(doc, "reason", r.reason) || r.reason.empty() ||
        !doc.find("qualified")->tryGetBool(r.qualified) || !doc.find("recoveryPending")->tryGetBool(r.recoveryPending) ||
        !doc.find("streamLoss")->tryGetBool(r.streamLoss) || (r.streamLoss && r.kind != "retire")) return false;
    const auto readU32 = [](const V& value, std::string_view key, std::uint32_t& result) {
        const auto* field = value.find(key); std::uint64_t number = 0;
        if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(number) || number > UINT32_MAX) return false;
        result = static_cast<std::uint32_t>(number); return true;
    };
    const auto bytes = [](const V& value, std::string_view key, std::vector<std::uint8_t>& result) {
        const auto* field = value.find(key); const auto* array = field ? field->asArray() : nullptr;
        if (!array || array->size() > 8) return false;
        for (const auto& byte : *array) {
            std::uint64_t number = 0;
            if (byte.type() != Evidence::JsonType::UInt || !byte.tryGetU64(number) || number > 255) return false;
            result.push_back(static_cast<std::uint8_t>(number));
        }
        return true;
    };
    if (!readU32(doc, "error", r.error)) return false;
    const auto& target = *doc.find("target"); const auto& thread = *doc.find("thread");
    const auto& binding = *doc.find("binding"); const auto& declaration = *doc.find("declaration");
    const auto& lease = *doc.find("lease"); const auto& stack = *doc.find("stack");
    const auto& read = *doc.find("bytes"); const auto& timing = *doc.find("timing");
    if (!Fields(target, {"pid", "creationFileTime", "processInstanceId"}) ||
        !readU32(target, "pid", r.pid) || !r.pid || !GetNumber(target, "creationFileTime", r.processCreation) || !r.processCreation ||
        !GetUuid(target, "processInstanceId", r.processInstanceId) ||
        !Fields(thread, {"tid", "creationFileTime", "processInstanceId", "threadId"}) ||
        !readU32(thread, "tid", r.thread.tid) || !r.thread.tid || !GetNumber(thread, "creationFileTime", r.thread.creationTime) ||
        r.thread.creationTime < r.processCreation || !GetString(thread, "processInstanceId", r.thread.identity.processInstanceId) ||
        !GetString(thread, "threadId", r.thread.identity.threadId) ||
        !Fields(binding, {"requestId", "address", "width", "mappingGeneration", "enrolledAfterStop"}) ||
        !GetString(binding, "requestId", r.bindingRequestId) || r.bindingRequestId.empty() ||
        !GetNumber(binding, "address", r.address) || !r.address || !readU32(binding, "width", r.width) ||
        (r.width != 1 && r.width != 2 && r.width != 4 && r.width != 8) || r.address % r.width ||
        !GetNumber(binding, "mappingGeneration", r.mappingGeneration) || !GetNumber(binding, "enrolledAfterStop", r.enrolledAfterStop)) return false;
    if (!Fields(declaration, {"id", "expected", "rspMinimum", "rspMaximum", "objectBase", "objectBytes", "boundarySource"}) ||
        !IsString(declaration, "boundarySource", "caller-declaration; not compiler-inferred") ||
        !GetString(declaration, "id", r.declaration.declarationId) || r.declaration.declarationId.empty() || r.declaration.declarationId.size() > 128 ||
        !std::all_of(r.declaration.declarationId.begin(), r.declaration.declarationId.end(), [](unsigned char ch) { return ch >= 0x21 && ch <= 0x7e; }) ||
        !bytes(declaration, "expected", r.declaration.expected) || r.declaration.expected.size() != r.width ||
        !GetNumber(declaration, "rspMinimum", r.declaration.rspMinimum) || !r.declaration.rspMinimum ||
        !GetNumber(declaration, "rspMaximum", r.declaration.rspMaximum) || r.declaration.rspMinimum > r.declaration.rspMaximum ||
        r.declaration.rspMaximum > r.address || !GetNumber(declaration, "objectBase", r.declaration.objectBase) ||
        !GetNumber(declaration, "objectBytes", r.declaration.objectBytes) ||
        bool(r.declaration.objectBase) != bool(r.declaration.objectBytes) ||
        (r.declaration.objectBytes && (r.declaration.objectBase > r.address || r.address - r.declaration.objectBase >= r.declaration.objectBytes ||
            r.width > r.declaration.objectBytes - (r.address - r.declaration.objectBase) ||
            r.declaration.objectBytes > UINT64_MAX - r.declaration.objectBase)) ||
        !Fields(lease, {"id", "registeredTick", "deadlineTick", "durationMs"}) || !GetString(lease, "id", r.leaseId) ||
        (!IsUuid(r.leaseId) && !(r.kind == "retire" && r.leaseId.empty())) ||
        !GetNumber(lease, "registeredTick", r.registeredTick) || !GetNumber(lease, "deadlineTick", r.deadlineTick) ||
        !GetNumber(lease, "durationMs", r.declaration.leaseMs) || !r.declaration.leaseMs || r.declaration.leaseMs > 60000) return false;
    if (!Fields(stack, {"source", "base", "limit", "allocationBase", "readAttempted", "readSucceeded", "readError", "teb",
        "observedBase", "observedLimit", "observedAllocationBase"}) ||
        !IsString(stack, "source", "strong-thread-nt-tib-and-virtual-query") ||
        !GetNumber(stack, "base", r.stackBase) || !GetNumber(stack, "limit", r.stackLimit) ||
        !GetNumber(stack, "allocationBase", r.stackAllocation) ||
        !stack.find("readAttempted")->tryGetBool(r.stackReadAttempted) ||
        !stack.find("readSucceeded")->tryGetBool(r.stackReadSucceeded) || !readU32(stack, "readError", r.stackReadError) ||
        !GetNumber(stack, "teb", r.teb) || !GetNumber(stack, "observedBase", r.observedStackBase) ||
        !GetNumber(stack, "observedLimit", r.observedStackLimit) || !GetNumber(stack, "observedAllocationBase", r.observedStackAllocation) ||
        (!r.stackReadAttempted && (r.stackReadSucceeded || r.stackReadError || r.teb || r.observedStackBase || r.observedStackLimit || r.observedStackAllocation)) ||
        (r.stackReadSucceeded && (!r.stackReadAttempted || r.stackReadError || !r.teb ||
            !r.observedStackLimit || r.observedStackLimit >= r.observedStackBase || !r.observedStackAllocation ||
            r.observedStackAllocation > r.observedStackLimit)) ||
        !Fields(read, {"baseline", "before", "after", "readAttempted", "readSucceeded", "readError"}) ||
        !bytes(read, "baseline", r.baseline) || !bytes(read, "before", r.before) || !bytes(read, "after", r.after) ||
        !read.find("readAttempted")->tryGetBool(r.readAttempted) || !read.find("readSucceeded")->tryGetBool(r.readSucceeded) ||
        !readU32(read, "readError", r.readError) || r.baseline.size() > r.width || r.before.size() > r.width || r.after.size() > r.width ||
        (!r.readAttempted && (r.readSucceeded || r.readError || !r.after.empty())) ||
        (r.readSucceeded && (!r.readAttempted || r.readError ||
            (r.kind == "observed-write" ? r.after.size() != r.width : (r.baseline.size() != r.width && r.after.size() != r.width)))) ||
        !Fields(timing, {"tick", "qpc", "frequency"}) || !GetNumber(timing, "tick", r.observedTick) ||
         !GetNumber(timing, "qpc", r.observedQpc) || !GetNumber(timing, "frequency", r.qpcFrequency)) return false;
    if ((r.observedQpc && !r.qpcFrequency) ||
        (r.stackReadAttempted && !r.stackReadSucceeded && !r.stackReadError) ||
        (r.readAttempted && !r.readSucceeded && !r.readError) ||
        (r.streamLoss && (r.reason != "selected-stack-stream-resource-failure" || r.error != ERROR_NOT_ENOUGH_MEMORY)) ||
        (!r.thread.identity.threadId.empty() && !IsUuid(r.thread.identity.threadId)) ||
        (!r.thread.identity.processInstanceId.empty() && r.thread.identity.processInstanceId != r.processInstanceId) ||
        ((r.registeredTick || r.deadlineTick) &&
            (r.deadlineTick < r.registeredTick || r.deadlineTick - r.registeredTick != r.declaration.leaseMs ||
                r.observedTick < r.registeredTick))) return false;
    if (const auto& event = *doc.find("event"); !event.isNull()) {
        native::NativeEventKey key;
        if (!Fields(event, {"backendInstanceId", "serial", "pid", "tid", "code", "exceptionCode"}) || !GetString(event, "backendInstanceId", key.backendInstanceId) ||
            key.backendInstanceId != r.owner.backendInstanceId || !GetNumber(event, "serial", key.serial) || !key.serial ||
            !readU32(event, "pid", r.eventPid) || r.eventPid != r.pid || !readU32(event, "tid", r.eventTid) || !r.eventTid ||
            !readU32(event, "code", r.eventCode) || !r.eventCode || r.eventCode > 9 ||
            !readU32(event, "exceptionCode", r.exceptionCode) || (r.eventCode != 1 && r.exceptionCode)) return false;
        r.event = key;
    }
    if (const auto& registers = *doc.find("registers"); !registers.isNull()) {
        if (!Fields(registers, {"rip", "rsp", "dr0", "dr6", "dr7"}) || !GetNumber(registers, "rip", r.rip) ||
            !GetNumber(registers, "rsp", r.rsp) || !GetNumber(registers, "dr0", r.dr0) ||
            !GetNumber(registers, "dr6", r.dr6) || !GetNumber(registers, "dr7", r.dr7)) return false;
        r.registersKnown = true;
    }
    const auto& contextRead = *doc.find("contextRead");
    if (!Fields(contextRead, {"attempted", "error"}) || !contextRead.find("attempted")->tryGetBool(r.contextReadAttempted) ||
        !readU32(contextRead, "error", r.contextReadError) ||
        (!r.contextReadAttempted && (r.registersKnown || r.contextReadError)) ||
        (r.contextReadAttempted && !r.registersKnown && !r.contextReadError) || (r.registersKnown && r.contextReadError)) return false;
    if (r.kind != "retire" && (!r.event || r.thread.identity.threadId.empty() || r.thread.identity.processInstanceId != r.processInstanceId)) return false;
    if (r.kind == "retire" && r.qualified) return false;
    // 登记后的不变量独立于本次qualification；失效不能放宽原声明/期限/基线形状。
    if ((r.kind != "retire" || r.sequence > 1) &&
        (!IsUuid(r.leaseId) || !IsUuid(r.thread.identity.threadId) ||
            r.thread.identity.processInstanceId != r.processInstanceId || !r.mappingGeneration ||
            r.baseline != r.declaration.expected || !r.deadlineTick ||
            r.deadlineTick < r.registeredTick || r.deadlineTick - r.registeredTick != r.declaration.leaseMs ||
            !r.stackLimit || r.stackLimit >= r.stackBase || r.stackBase > 0x0000800000000000ULL ||
            !r.stackAllocation || r.stackAllocation > r.stackLimit || r.address < r.stackLimit ||
            r.address >= r.stackBase || r.width > r.stackBase - r.address ||
            r.declaration.rspMinimum < r.stackLimit ||
            (r.declaration.objectBytes && (r.declaration.objectBase < r.stackLimit ||
                r.declaration.objectBase >= r.stackBase || r.declaration.objectBytes > r.stackBase - r.declaration.objectBase)))) return false;
    if (r.qualified && (!r.stackReadSucceeded || !r.registersKnown || !r.mappingGeneration || r.baseline != r.declaration.expected ||
        r.dr0 != r.address || (r.dr7 & 0xf0003) != (1ULL | (1ULL << 16) |
            ((r.width == 1 ? 0ULL : r.width == 2 ? 1ULL : r.width == 4 ? 3ULL : 2ULL) << 18)) ||
        !r.stackLimit || r.stackLimit >= r.stackBase || r.stackBase > 0x0000800000000000ULL ||
        !r.stackAllocation || r.stackAllocation > r.stackLimit || r.address < r.stackLimit ||
        r.address >= r.stackBase || r.width > r.stackBase - r.address || r.rsp < r.declaration.rspMinimum ||
        r.rsp > r.declaration.rspMaximum || r.declaration.rspMinimum < r.stackLimit ||
        r.deadlineTick < r.registeredTick || r.deadlineTick - r.registeredTick != r.declaration.leaseMs ||
        r.observedTick < r.registeredTick || r.observedTick >= r.deadlineTick ||
        r.observedStackBase != r.stackBase || r.observedStackLimit != r.stackLimit || r.observedStackAllocation != r.stackAllocation ||
        (r.declaration.objectBytes && (r.declaration.objectBase < r.stackLimit || r.declaration.objectBase >= r.stackBase ||
            r.declaration.objectBytes > r.stackBase - r.declaration.objectBase)))) return false;
    if (r.kind == "register" && (r.sequence != 1 || !r.qualified || !r.readSucceeded || r.error ||
        !r.before.empty() || !r.after.empty() || r.reason != "selected-stack-registered")) return false;
    if (r.kind == "retire" && (!r.before.empty() || !r.after.empty())) return false;
    if (r.kind == "observed-write") {
        if (r.sequence < 2 || !r.event || r.eventTid != r.thread.tid || r.eventCode != 1 || r.exceptionCode != 0x80000004 ||
            !r.registersKnown || r.dr0 != r.address || (r.dr6 & 0xe00f) != 1 || r.before.size() != r.width ||
            (r.dr7 & 0xf0003) != (1ULL | ((1ULL | ((r.width == 1 ? 0ULL : r.width == 2 ? 1ULL : r.width == 4 ? 3ULL : 2ULL) << 2)) << 16))) return false;
        if (r.qualified && (!r.readSucceeded || r.error)) return false;
        if (r.readSucceeded) for (std::size_t index = 0; index < r.width; ++index)
            if (r.before[index] != r.after[index]) r.changedMask |= 1u << index;
    }
    // 同一生产规则重算nullable违反/差异掩码及所有不可推断项，额外键和伪造positive均拒绝。
    const auto expected = NativeSelectedStackDocument(project, r);
    if (Evidence::WriteJson(*expected.find("analysis")) != Evidence::WriteJson(*doc.find("analysis"))) return false;
    output = std::move(r); return true;
}

ProjectResult WriteNativeSelectedStackRecord(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence, const native::NativeSelectedStackRecord& record,
    ProjectNativeExecutionReceipt& out) {
    out = {}; out.ordinal = ordinal;
    if (!project.Info()) return Failure(ProjectError::NotOpen, "project");
    const auto document = WithNativeSamplingScope(NativeSelectedStackDocument(project.Info()->projectId, record), project.FrozenSamplingEnvironment());
    if (!ValidDocument(document, project.Info()->projectId, record.owner.sampleId))
        return Failure(ProjectError::InvalidArgument, "selectedStackMetadata");
    const auto text = Evidence::WriteJson(document);
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        const archive::RawEvidenceInput row{text, {}};
        const auto result = writer.Append(std::span(&row, 1));
        return result.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
            Failure(ProjectError::IoError, "selectedStackWrite", result.result.error.win32Error);
    };
    const ProjectRawEvidenceWrite request{project.Info()->projectId, record.owner.sampleId, ordinal, previousSequence,
        append, ProjectEvidenceLane::NativeExecution};
    if (const auto status = project.WriteRawEvidenceSegment(request, out.raw); !status) return status;
    if (!out.raw.flushed) return Failure(ProjectError::RecoveryRequired, "selectedStackFlush");
    ArchivedNativeExecution checked;
    if (const auto status = ReadNativeExecution(project, record.owner.sampleId, ordinal, previousSequence, checked); !status) return status;
    if (Evidence::WriteJson(checked.document) != text || checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "selectedStackWrittenBytes");
    out.sha256 = checked.sha256; out.verified = true; return {};
}

namespace {
V RecoveryRegistersDocument(const std::optional<native::NativeRecoveryRegisters>& registers) {
    if (!registers) return {};
    Evidence::JsonArray addresses;
    for (const auto address : registers->address) addresses.push_back(Number(address));
    return Object({{"address", V::makeArray(std::move(addresses))}, {"dr6", Number(registers->dr6)}, {"dr7", Number(registers->dr7)}});
}
template<class T> V RecoveryOptionalNumber(const std::optional<T>& value) { return value ? Number(*value) : V{}; }
V RecoveryOptionalBool(const std::optional<bool>& value) { return value ? V::makeBool(*value) : V{}; }
bool ReadRecoveryRegisters(const V& value, std::optional<native::NativeRecoveryRegisters>& out) {
    out.reset(); if (value.isNull()) return true;
    if (!Fields(value, {"address", "dr6", "dr7"})) return false;
    const auto* addresses = value.find("address")->asArray();
    if (!addresses || addresses->size() != 4) return false;
    native::NativeRecoveryRegisters r;
    for (std::size_t i = 0; i < 4; ++i) if (!(*addresses)[i].tryGetU64(r.address[i])) return false;
    if (!GetNumber(value, "dr6", r.dr6) || !GetNumber(value, "dr7", r.dr7)) return false;
    out = r; return true;
}
template<class T> bool ReadRecoveryOptionalNumber(const V& object, std::string_view key, std::optional<T>& out) {
    const auto* value = object.find(key); out.reset();
    if (!value) return false;
    if (value->isNull()) return true;
    std::uint64_t number = 0;
    if (!value->tryGetU64(number) || number > (std::numeric_limits<T>::max)()) return false;
    out = static_cast<T>(number); return true;
}
bool ReadRecoveryOptionalBool(const V& object, std::string_view key, std::optional<bool>& out) {
    const auto* value = object.find(key); out.reset();
    if (!value) return false;
    if (value->isNull()) return true;
    bool result = false; if (!value->tryGetBool(result)) return false;
    out = result; return true;
}
// JSON对象键序不授予语义；所有字段/类型必须与typed规范投影一致，拒绝额外伪造结论。
bool RecoveryJsonEqual(const V& left, const V& right) {
    if (left.type() != right.type()) return false;
    if (const auto* fields = left.asObject()) {
        const auto* other = right.asObject();
        if (!other || fields->size() != other->size()) return false;
        for (const auto& [key, value] : *other) { // 按规范键逐项查输入，重复键不能顶替缺失键。
            const auto* match = left.find(key);
            if (!match || !RecoveryJsonEqual(*match, value)) return false;
        }
        return true;
    }
    if (const auto* values = left.asArray()) {
        const auto* other = right.asArray();
        if (!other || values->size() != other->size()) return false;
        for (std::size_t i = 0; i < values->size(); ++i) if (!RecoveryJsonEqual((*values)[i], (*other)[i])) return false;
        return true;
    }
    return Evidence::WriteJson(left) == Evidence::WriteJson(right);
}
}

bool IsNativeSelectedStackEvidenceDocument(const V& document) {
    return IsString(document, "kind", "native-selected-stack-evidence-v1");
}

V NativeSelectedStackEvidenceDocument(std::string_view projectId, const native::NativeSelectedStackEvidence& r) {
    const auto& a = r.anchor;
    V recovery, ack;
    if (r.recovery) {
        const auto& v = *r.recovery;
        recovery = Object({{"thread", Object({{"tid", V::makeUInt(v.thread.tid)}, {"creationFileTime", Number(v.thread.creationTime)},
            {"processInstanceId", Text(v.thread.identity.processInstanceId)}, {"threadId", Text(v.thread.identity.threadId)}})},
            {"backup", RecoveryRegistersDocument(v.backup)}, {"before", RecoveryRegistersDocument(v.before)},
            {"submitted", RecoveryRegistersDocument(v.submitted)}, {"readback", RecoveryRegistersDocument(v.readback)},
            {"dr7Mask", Number(0xf0003)}, {"setSucceeded", RecoveryOptionalBool(v.setSucceeded)},
            {"readbackMatched", RecoveryOptionalBool(v.readbackMatched)}, {"scopeOnly", V::makeBool(v.scopeOnly)},
            {"threadExited", V::makeBool(v.threadExited)}, {"exitSource", Text(v.exitSource)},
            {"lifetimeWait", RecoveryOptionalNumber(v.lifetimeWait)},
            {"suspendOwnedBefore", V::makeBool(v.suspendOwnedBefore)}, {"suspendOwnedAfter", V::makeBool(v.suspendOwnedAfter)},
            {"suspendIncrements", Number(v.suspendIncrements)}, {"suspendReleases", Number(v.suspendReleases)},
            {"suspendReturn", RecoveryOptionalNumber(v.suspendReturn)}, {"resumeReturn", RecoveryOptionalNumber(v.resumeReturn)},
            {"slotRemaining", V::makeBool(v.slotRemaining)}, {"stage", Text(v.stage)}, {"error", V::makeUInt(v.error)},
            {"outcome", Text(native::SelectedStackRecoveryOutcome(v))}});
    }
    if (r.ack) {
        const auto& v = r.ack->location;
        ack = Object({{"accepted", V::makeBool(r.ack->accepted)}, {"ordinal", Number(v.ordinal)}, {"sha256", Text(v.sha256)},
            {"byteOffset", Number(v.byteOffset)}, {"blockOrdinal", Number(v.blockOrdinal)}, {"lastSequence", Number(v.lastSequence)}});
    }
    return Object({{"kind", Text("native-selected-stack-evidence-v1")}, {"projectId", Text(projectId)},
        {"sampleId", Text(a.owner.sampleId)}, {"sessionId", Text(a.owner.sessionId)}, {"epoch", Text(a.owner.epoch)},
        {"backendInstanceId", Text(a.owner.backendInstanceId)}, {"source", Text("original-selected-stack-responsibility")},
        {"historical", V::makeBool(true)}, {"target", Object({{"pid", V::makeUInt(a.pid)},
            {"creationFileTime", Number(a.processCreation)}, {"processInstanceId", Text(a.processInstanceId)}})},
        {"sequence", Number(r.sequence)}, {"operationId", Text(r.operationId)}, {"observation", Text(r.kind)},
        {"timing", Object({{"tick", Number(r.tick)}, {"qpc", Number(r.qpc)}, {"frequency", Number(r.frequency)}})},
        {"anchor", NativeSelectedStackDocument(projectId, a)}, {"recovery", std::move(recovery)},
        {"ack", std::move(ack)}, {"cleanupComplete", RecoveryOptionalBool(r.cleanupComplete)}});
}

bool ReadNativeSelectedStackEvidenceDocument(const V& doc, native::NativeSelectedStackEvidence& output) {
    output = {};
    const auto readU32 = [](const V& object, std::string_view key, std::uint32_t& out) {
        const auto* value = object.find(key); std::uint64_t number = 0;
        if (!value || value->type() != Evidence::JsonType::UInt || !value->tryGetU64(number) || number > UINT32_MAX) return false;
        out = static_cast<std::uint32_t>(number); return true;
    };
    if (doc.find("samplingScope")) {
        std::optional<SamplingEnvironment> scope;
        if (!ReadNativeSamplingScope(doc, scope)) return false;
        auto fields = *doc.asObject(); std::erase_if(fields, [](const auto& f) { return f.first == "samplingScope"; });
        return ReadNativeSelectedStackEvidenceDocument(Object(std::move(fields)), output);
    }
    if (!Fields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "backendInstanceId", "source", "historical", "target",
        "sequence", "operationId", "observation", "timing", "anchor", "recovery", "ack", "cleanupComplete"})) return false;
    native::NativeSelectedStackEvidence r;
    std::string project;
    if (!IsNativeSelectedStackEvidenceDocument(doc) || !GetUuid(doc, "projectId", project) ||
        !ReadNativeSelectedStackDocument(*doc.find("anchor"), r.anchor) ||
        !IsString(*doc.find("anchor"), "projectId", project) || !GetNumber(doc, "sequence", r.sequence) || !r.sequence ||
        !GetString(doc, "operationId", r.operationId) ||
        r.operationId != r.anchor.owner.backendInstanceId + "/selected-evidence/" + std::to_string(r.sequence) ||
        !GetString(doc, "observation", r.kind)) return false;
    const auto& timing = *doc.find("timing");
    if (!Fields(timing, {"tick", "qpc", "frequency"}) || !GetNumber(timing, "tick", r.tick) ||
        !GetNumber(timing, "qpc", r.qpc) || !GetNumber(timing, "frequency", r.frequency) ||
        r.tick < r.anchor.observedTick || (r.qpc == 0) != (r.frequency == 0)) return false;
    const auto& recovery = *doc.find("recovery");
    const auto& ack = *doc.find("ack");
    if (r.kind == "recovery") {
        if (!ack.isNull() || !doc.find("cleanupComplete")->isNull() || !recovery.asObject()) return false;
        r.recovery.emplace(); auto& v = *r.recovery;
        const auto* thread = recovery.find("thread");
        if (!thread || !Fields(*thread, {"tid", "creationFileTime", "processInstanceId", "threadId"}) ||
            !readU32(*thread, "tid", v.thread.tid) || !v.thread.tid ||
            !GetNumber(*thread, "creationFileTime", v.thread.creationTime) || v.thread.creationTime < r.anchor.processCreation ||
            !GetUuid(*thread, "processInstanceId", v.thread.identity.processInstanceId) ||
            v.thread.identity.processInstanceId != r.anchor.processInstanceId || !GetUuid(*thread, "threadId", v.thread.identity.threadId)) return false;
        if (v.thread.tid == r.anchor.thread.tid && !r.anchor.thread.identity.threadId.empty() && v.thread != r.anchor.thread) return false;
        for (const auto* key : {"backup", "before", "submitted", "readback"}) if (!recovery.find(key)) return false;
        if (!ReadRecoveryRegisters(*recovery.find("backup"), v.backup) || !ReadRecoveryRegisters(*recovery.find("before"), v.before) ||
            !ReadRecoveryRegisters(*recovery.find("submitted"), v.submitted) || !ReadRecoveryRegisters(*recovery.find("readback"), v.readback) ||
            !ReadRecoveryOptionalBool(recovery, "setSucceeded", v.setSucceeded) || !ReadRecoveryOptionalBool(recovery, "readbackMatched", v.readbackMatched) ||
            !ReadRecoveryOptionalNumber(recovery, "lifetimeWait", v.lifetimeWait) || !ReadRecoveryOptionalNumber(recovery, "resumeReturn", v.resumeReturn) ||
            !ReadRecoveryOptionalNumber(recovery, "suspendReturn", v.suspendReturn) ||
            !GetNumber(recovery, "suspendIncrements", v.suspendIncrements) || !GetNumber(recovery, "suspendReleases", v.suspendReleases) ||
            v.suspendReleases > v.suspendIncrements || !readU32(recovery, "error", v.error) ||
            !GetString(recovery, "stage", v.stage) || v.stage.empty() || !GetString(recovery, "exitSource", v.exitSource)) return false;
        for (const auto& field : {std::pair{"scopeOnly", &v.scopeOnly}, {"threadExited", &v.threadExited},
            {"suspendOwnedBefore", &v.suspendOwnedBefore}, {"suspendOwnedAfter", &v.suspendOwnedAfter}, {"slotRemaining", &v.slotRemaining}}) {
            const auto* value = recovery.find(field.first);
            if (!value || !value->tryGetBool(*field.second)) return false;
        }
        if (v.submitted.has_value() != v.setSucceeded.has_value() || (v.setSucceeded == false && v.readback) ||
            (v.readbackMatched.has_value() && (!v.readback || !v.backup)) ||
            (v.readback && (!v.readbackMatched.has_value() || v.setSucceeded != true)) || (v.scopeOnly && (v.before || v.submitted || v.readback)) ||
            (v.suspendOwnedAfter && !v.slotRemaining) || (v.error && !v.slotRemaining) ||
            (v.resumeReturn && !v.suspendOwnedBefore)) return false;
        if (v.threadExited) {
            if (v.before || v.submitted || v.readback || v.resumeReturn ||
                (v.lifetimeWait ? *v.lifetimeWait != WAIT_OBJECT_0 :
                    v.exitSource != "debug-exit-thread-event" && v.exitSource != "debug-exit-process-event")) return false;
        } else if (!v.lifetimeWait || (*v.lifetimeWait != WAIT_TIMEOUT && !v.error) || !v.exitSource.empty()) return false;
        if (!v.threadExited && !v.error && !v.scopeOnly && (!v.before || !v.backup ||
            (!v.submitted && (v.before->address[0] != v.backup->address[0] ||
                (v.before->dr7 & 0xf0003) != (v.backup->dr7 & 0xf0003))))) return false;
        if (v.submitted) {
            if (!v.before || !v.backup) return false;
            auto expected = *v.before; expected.address[0] = v.backup->address[0];
            expected.dr7 = (expected.dr7 & ~std::uint64_t{0xf0003}) | (v.backup->dr7 & 0xf0003);
            expected.dr6 &= ~std::uint64_t{1};
            if (*v.submitted != expected) return false;
        }
        if (v.readbackMatched) {
            const bool matched = v.readback->address[0] == v.backup->address[0] &&
                (v.readback->dr7 & 0xf0003) == (v.backup->dr7 & 0xf0003);
            if (*v.readbackMatched != matched || (!v.submitted && v.readback != v.before)) return false;
        }
    } else if (r.kind == "ack") {
        if (!recovery.isNull() || !doc.find("cleanupComplete")->isNull() || !ack.asObject()) return false;
        r.ack.emplace(); auto& v = *r.ack;
        const auto* accepted = ack.find("accepted");
        if (!accepted || !accepted->tryGetBool(v.accepted) || !GetNumber(ack, "ordinal", v.location.ordinal) || !v.location.ordinal ||
            !GetString(ack, "sha256", v.location.sha256) || !IsHash(v.location.sha256) ||
            !GetNumber(ack, "byteOffset", v.location.byteOffset) || !v.location.byteOffset ||
            !GetNumber(ack, "blockOrdinal", v.location.blockOrdinal) || !v.location.blockOrdinal ||
            !GetNumber(ack, "lastSequence", v.location.lastSequence) || !v.location.lastSequence) return false;
    } else if (r.kind == "complete") {
        if (!recovery.isNull() || !ack.isNull() || !ReadRecoveryOptionalBool(doc, "cleanupComplete", r.cleanupComplete) ||
            r.cleanupComplete != true || r.anchor.kind != "retire") return false;
    } else return false;
    if (!RecoveryJsonEqual(doc, NativeSelectedStackEvidenceDocument(project, r))) return false;
    output = std::move(r); return true;
}

ProjectResult WriteNativeSelectedStackEvidence(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence, const native::NativeSelectedStackEvidence& record,
    ProjectNativeExecutionReceipt& out) {
    out = {}; out.ordinal = ordinal;
    if (!project.Info()) return Failure(ProjectError::NotOpen, "project");
    const auto document = WithNativeSamplingScope(NativeSelectedStackEvidenceDocument(project.Info()->projectId, record), project.FrozenSamplingEnvironment());
    if (!ValidDocument(document, project.Info()->projectId, record.anchor.owner.sampleId))
        return Failure(ProjectError::InvalidArgument, "selectedStackEvidenceMetadata");
    const auto text = Evidence::WriteJson(document);
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        const archive::RawEvidenceInput row{text, {}};
        const auto result = writer.Append(std::span(&row, 1));
        return result.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
            Failure(ProjectError::IoError, "selectedStackEvidenceWrite", result.result.error.win32Error);
    };
    const ProjectRawEvidenceWrite request{project.Info()->projectId, record.anchor.owner.sampleId, ordinal, previousSequence,
        append, ProjectEvidenceLane::NativeExecution};
    if (const auto status = project.WriteRawEvidenceSegment(request, out.raw); !status) return status;
    if (!out.raw.flushed) return Failure(ProjectError::RecoveryRequired, "selectedStackEvidenceFlush");
    ArchivedNativeExecution checked;
    if (const auto status = ReadNativeExecution(project, record.anchor.owner.sampleId, ordinal, previousSequence, checked); !status) return status;
    if (Evidence::WriteJson(checked.document) != text || checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "selectedStackEvidenceWrittenBytes");
    out.sha256 = checked.sha256; out.verified = true; return {};
}

Evidence::JsonValue NativeExecutionObservationDocument(const ProjectInfo& project,
    const native::OwnerIdentity& owner, const native::NativeExecutionEvidence& observed,
    const std::optional<Evidence::CapturedProcessImage>& image)
{
    return Document(project, owner, observed, image); // 同一个原生产实现，不复制格式或绕过strict。
}

Evidence::JsonValue NativeImageWriteEvidenceDocument(const ProjectInfo& project,
    const native::OwnerIdentity& owner, const native::NativeImageWriteEvidence& observed,
    const std::optional<Evidence::CapturedProcessImage>& image)
{
    return ImageWriteDocument(project, owner, observed, image);
}

Evidence::JsonValue NativeImageExecutionBindingDocument(const native::NativeBreakpointBinding& binding)
{
    if (!binding.explicitImageAddress) return V::makeNull();
    JsonArray bytes; // 原转换时冻结的最多16字节，活回执也不重新读取可能变化的入口。
    for (const auto byte : binding.imageEntryBytes)
    {
        bytes.push_back(V::makeUInt(byte));
    }
    JsonObject fields{
        {"bindingRevision", Number(binding.imageBindingRevision)},
        {"allocationBase", Number(binding.allocationBase)},
        {"regionBase", Number(binding.regionBase)}, {"regionBytes", Number(binding.regionBytes)},
        {"regionProtection", Number(binding.regionProtection)},
        {"allocationProtection", Number(binding.allocationProtection)},
        {"monitoredTid", Number(binding.monitoredTid)},
        {"monitoredThreadCreationFileTime", Number(binding.monitoredThreadCreation)},
        {"mappingContinuity", Text("visible-attributes-only")}, {"entryBytes", V::makeArray(std::move(bytes))}};
    if (binding.independentImageEntry) fields.emplace_back("hardwareSlot", V::makeUInt(0));
    return Object(std::move(fields));
}

Evidence::JsonValue NativeThreadDebugConflictDocument(const std::optional<native::NativeThreadDebugConflict>& conflict)
{
    if (!conflict) return V::makeNull();
    const auto& observed = *conflict; // 字段只属于本次安装事件，不认证其它调试器或异常来源。
    return Object({{"tid", V::makeUInt(observed.tid)}, {"creationFileTime", Number(observed.creationFileTime)},
        {"DR0", Number(observed.addresses[0])}, {"DR1", Number(observed.addresses[1])},
        {"DR2", Number(observed.addresses[2])}, {"DR3", Number(observed.addresses[3])},
        {"DR6", Number(observed.dr6)}, {"DR7", Number(observed.dr7)}, {"EFlags", V::makeUInt(observed.flags)},
        {"hardwareSlotsEnabled", V::makeBool((observed.dr7 & 0xff) != 0)},
        {"trapFlagSet", V::makeBool((observed.flags & 0x100) != 0)}});
}

// 同一来源服务v4历史和CLI活诊断，避免计数0、64位身份或缺失值在不同入口发生变义。
Evidence::JsonValue NativeThreadEnrollmentDocument(const std::optional<native::NativeThreadEnrollment>& enrollment)
{
    if (!enrollment)
    {
        return V::makeNull();
    }
    const auto& enrolled = *enrollment; // 只消费原owner在事件内冻结的槽账，不枚举现场或构造停止令牌。
    return Object({{"processInstanceId", Text(enrolled.thread.identity.processInstanceId)},
        {"threadId", Text(enrolled.thread.identity.threadId)}, {"tid", V::makeUInt(enrolled.thread.tid)},
        {"creationFileTime", Number(enrolled.thread.creationTime)},
        {"enrolledAfterStop", Number(enrolled.enrolledAfterStop)}, {"enrolledThreads", Number(enrolled.enrolledThreads)}});
}

Evidence::JsonValue NativeStopStackDocument(const std::shared_ptr<const native::NativeStopStack>& stack)
{
    if (!stack)
    {
        return V::makeNull(); // 未采集与失败/成功空栈分别呈现。
    }
    JsonArray frames; // 保存全部原采帧，序列化不读取现场、不重新解析符号。
    for (const auto& frame : stack->frames)
    {
        frames.push_back(Object({{"address", Number(frame.address)}, {"stackAddress", Number(frame.stackAddress)},
            {"symbol", frame.symbol ? Text(*frame.symbol) : V::makeNull()},
            {"module", frame.module ? Text(*frame.module) : V::makeNull()},
            {"displacement", frame.displacement ? Number(*frame.displacement) : V::makeNull()}}));
    }
    auto document = Object({{"thread", Object({{"processInstanceId", Text(stack->thread.identity.processInstanceId)},
            {"threadId", Text(stack->thread.identity.threadId)}, {"tid", V::makeUInt(stack->thread.tid)},
            {"creationFileTime", Number(stack->thread.creationTime)}})},
        {"event", Object({{"backendInstanceId", Text(stack->event.backendInstanceId)}, {"serial", Number(stack->event.serial)}})},
        {"count", Number(stack->frames.size())}, {"depth", stack->complete ? Number(stack->frames.size()) : V::makeNull()},
        {"captureLimit", Number(stack->exceptionUnwind ? native::NativeExceptionUnwindFrames : native::NativeStopStackFrameLimit)},
        {"attempted", V::makeBool(stack->attempted)},
        {"budgetKnown", V::makeBool(true)}, {"failed", V::makeBool(stack->failed)},
        {"truncated", V::makeBool(stack->truncated)}, {"complete", V::makeBool(stack->complete)},
        {"walkWin32Error", Number(stack->walkWin32Error)}, {"symbolWin32Error", Number(stack->symbolWin32Error)},
        {"frames", V::makeArray(std::move(frames))}});
    if (stack->exceptionUnwind)
    {
        auto fields = *document.asObject(); // JsonValue仅暴露const视图；新正文仍保留原完整帧数组。
        fields.emplace_back("unwind", exception_unwind_document::Document(*stack->exceptionUnwind));
        return V::makeObject(std::move(fields));
    }
    return document; // 所有新字段来自原快照，执行历史读回不补采现场。
}

bool IsNativeExecutionDocument(const Evidence::JsonValue& document)
{
    return IsString(document, "kind", "native-execution-v1") || IsString(document, "kind", "native-execution-v2") ||
        IsString(document, "kind", "native-execution-v3") || IsString(document, "kind", "native-execution-v4") ||
        IsString(document, "kind", "native-execution-v5");
}

bool IsNativeImageWriteDocument(const Evidence::JsonValue& document)
{
    return IsString(document, "kind", "native-image-write-v1");
}

bool IsNativeImageLoadJournalDocument(const Evidence::JsonValue& document)
{
    return IsString(document, "kind", "native-image-load-journal-v1");
}

bool IsNativeDebugThreadContinueDocument(const V& doc) {
    return IsString(doc, "kind", "native-debug-thread-continue-v1");
}

V NativeDebugThreadContinueDocument(std::string_view projectId, const native::NativeDebugThreadContinue& r,
    const ProjectNativeExecutionReceipt& source) {
    const auto& request = r.release.request;
    return Object({{"kind", Text("native-debug-thread-continue-v1")}, {"projectId", Text(projectId)},
        {"sampleId", Text(request.owner.sampleId)}, {"sessionId", Text(request.owner.sessionId)},
        {"epoch", Text(request.owner.epoch)}, {"backendInstanceId", Text(request.owner.backendInstanceId)},
        {"source", Text("native-debug-owner-create-thread-continue")}, {"historical", V::makeBool(true)},
        {"observation", Text("thread-create-continue-result")},
        {"target", Object({{"pid", V::makeUInt(r.pid)}, {"creationFileTime", Number(r.processCreationTime)},
            {"processInstanceId", Text(r.processInstanceId)}})},
        {"thread", Object({{"threadId", Text(r.source.thread.identity.threadId)}, {"tid", V::makeUInt(r.source.thread.tid)},
            {"creationFileTime", Number(r.source.thread.creationTime)}})},
        {"event", Object({{"backendInstanceId", Text(request.event.backendInstanceId)}, {"serial", Number(request.event.serial)}})},
        {"stop", Object({{"groupId", Text(request.groupId)}, {"stopId", Text(request.stopId)},
            {"stateRevision", Number(request.expectedStateRevision)}})},
        {"release", Object({{"requestId", Text(request.requestId)}, {"issuedRevision", Number(r.release.issuedRevision)}})},
        {"continuation", Object({{"called", V::makeBool(r.called)}, {"disposition", V::makeUInt(r.disposition)},
            {"succeeded", V::makeBool(r.succeeded)}, {"nativeError", V::makeUInt(r.nativeError)},
            {"sourceAcknowledged", V::makeBool(r.sourceAcknowledged)}})},
        {"timing", Object({{"returnedQpc", r.returnedQpc ? Number(*r.returnedQpc) : V::makeNull()},
            {"qpcFrequency", r.qpcFrequency ? Number(*r.qpcFrequency) : V::makeNull()}})},
        {"createEvidence", Object({{"segmentOrdinal", Number(source.ordinal)},
            {"recordSequence", source.raw.flushed ? Number(source.raw.flushed->lastSequence) : V::makeNull()},
            {"sha256", Text(source.sha256)}})}});
}

bool ValidateNativeDebugThreadContinueDocument(const V& doc, std::string_view projectId, std::string_view sampleId) {
    if (!Fields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "backendInstanceId", "source", "historical",
        "observation", "target", "thread", "event", "stop", "release", "continuation", "timing", "createEvidence"}) ||
        !IsNativeDebugThreadContinueDocument(doc) || !IsString(doc, "projectId", projectId) || !IsString(doc, "sampleId", sampleId) ||
        !IsString(doc, "source", "native-debug-owner-create-thread-continue") ||
        !IsString(doc, "observation", "thread-create-continue-result")) return false;
    std::string value, backend, eventBackend;
    bool historical = false, called = false, succeeded = false, acknowledged = false;
    for (const auto key : {"projectId", "sampleId", "sessionId", "epoch", "backendInstanceId"})
        if (!GetUuid(doc, key, value)) return false;
    if (!GetUuid(doc, "backendInstanceId", backend) || !doc.find("historical")->tryGetBool(historical) || !historical) return false;
    const auto& target = *doc.find("target"); const auto& thread = *doc.find("thread");
    const auto& event = *doc.find("event"); const auto& stop = *doc.find("stop"); const auto& release = *doc.find("release");
    const auto& continuation = *doc.find("continuation"); const auto& timing = *doc.find("timing");
    const auto& original = *doc.find("createEvidence");
    const auto u32 = [](const V& object, const char* key, std::uint64_t& out) {
        const auto* field = object.find(key);
        return field && field->type() == Evidence::JsonType::UInt && field->tryGetU64(out) && out <= UINT32_MAX;
    };
    std::uint64_t pid = 0, tid = 0, creation = 0, threadCreation = 0, serial = 0, revision = 0, issued = 0;
    std::uint64_t disposition = 0, error = 0, ordinal = 0, sequence = 0, ticks = 0;
    if (!Fields(target, {"pid", "creationFileTime", "processInstanceId"}) ||
        !Fields(thread, {"threadId", "tid", "creationFileTime"}) || !Fields(event, {"backendInstanceId", "serial"}) ||
        !Fields(stop, {"groupId", "stopId", "stateRevision"}) || !Fields(release, {"requestId", "issuedRevision"}) ||
        !Fields(continuation, {"called", "disposition", "succeeded", "nativeError", "sourceAcknowledged"}) ||
        !Fields(timing, {"returnedQpc", "qpcFrequency"}) || !Fields(original, {"segmentOrdinal", "recordSequence", "sha256"}) ||
        !u32(target, "pid", pid) || !pid || !GetNumber(target, "creationFileTime", creation) || !creation ||
        !GetUuid(target, "processInstanceId", value) || !GetUuid(thread, "threadId", value) ||
        !u32(thread, "tid", tid) || !tid || !GetNumber(thread, "creationFileTime", threadCreation) || threadCreation < creation ||
        !GetUuid(event, "backendInstanceId", eventBackend) || eventBackend != backend || !GetNumber(event, "serial", serial) || !serial ||
        !GetString(stop, "groupId", value) || value.empty() || !GetString(stop, "stopId", value) || value.empty() ||
        !GetNumber(stop, "stateRevision", revision) || !revision || revision == UINT64_MAX ||
        !GetString(release, "requestId", value) || value.empty() || !GetNumber(release, "issuedRevision", issued) || issued != revision + 1 ||
        !continuation.find("called")->tryGetBool(called) || !called ||
        !continuation.find("succeeded")->tryGetBool(succeeded) || !continuation.find("sourceAcknowledged")->tryGetBool(acknowledged) ||
        !u32(continuation, "disposition", disposition) || disposition != DBG_CONTINUE || !u32(continuation, "nativeError", error) ||
        (succeeded && error) || !GetNumber(original, "segmentOrdinal", ordinal) || !ordinal ||
        !GetNumber(original, "recordSequence", sequence) || !sequence || !GetHash(original, "sha256", value)) return false;
    for (const auto key : {"returnedQpc", "qpcFrequency"})
        if (!IsNull(timing, key) && (!GetNumber(timing, key, ticks) || !ticks)) return false;
    return true; // false/0的原Win32错误也保真；不由结构有效授予成功或新的控制权。
}

namespace {
bool DebugThreadContinueMatchesSource(const V& continued, const ArchivedNativeExecution& source) {
    const auto& doc = source.document;
    if (!IsString(doc, "kind", "native-debug-thread-entry-v2")) return false;
    for (const auto key : {"projectId", "sampleId", "sessionId", "epoch", "backendInstanceId"})
        if (Evidence::WriteJson(*continued.find(key)) != Evidence::WriteJson(*doc.find(key))) return false;
    const auto same = [&](const char* name, std::initializer_list<const char*> fields) {
        for (const auto field : fields)
            if (Evidence::WriteJson(*continued.find(name)->find(field)) != Evidence::WriteJson(*doc.find(name)->find(field))) return false;
        return true;
    };
    if (!same("target", {"pid", "creationFileTime", "processInstanceId"}) ||
        !same("thread", {"threadId", "tid", "creationFileTime"}) || !same("event", {"backendInstanceId", "serial"}) ||
        !same("stop", {"groupId", "stopId"})) return false;
    std::uint64_t sourceRevision = 0, releaseRevision = 0;
    if (!GetNumber(*doc.find("stop"), "stateRevision", sourceRevision) ||
        !GetNumber(*continued.find("stop"), "stateRevision", releaseRevision) || releaseRevision < sourceRevision) return false;
    // 前置未调用失败可能推进原账本修订；后置记录保实际请求修订，不篡改旧来源revision。
    const auto& reference = *continued.find("createEvidence");
    std::uint64_t sequence = 0;
    return GetNumber(reference, "recordSequence", sequence) && sequence == source.end.lastSequence &&
        IsString(reference, "sha256", source.sha256);
}
}

ProjectResult WriteNativeDebugThreadContinue(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence, const native::NativeDebugThreadContinue& result,
    const ProjectNativeExecutionReceipt& source, ProjectNativeExecutionReceipt& out) {
    out = {}; out.ordinal = ordinal;
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (!native::NativeDebugThreadContinueValid(result) || !source.verified || !source.raw.flushed ||
        !source.ordinal || source.ordinal >= ordinal || !IsHash(source.sha256))
        return Failure(ProjectError::InvalidArgument, "debugThreadContinueActualResult");
    const auto document = NativeDebugThreadContinueDocument(info->projectId, result, source);
    if (!ValidateNativeDebugThreadContinueDocument(document, info->projectId, result.release.request.owner.sampleId))
        return Failure(ProjectError::InvalidArgument, "debugThreadContinueMetadata");
    ArchivedNativeExecution original;
    if (const auto read = ReadNativeExecution(project, result.release.request.owner.sampleId, source.ordinal, std::nullopt, original); !read) return read;
    if (!DebugThreadContinueMatchesSource(document, original)) return Failure(ProjectError::InvalidArgument, "debugThreadContinueSource");
    const auto& boundary = *result.source.establishedRelationship;
    const auto expectedRelationship = Object({
        {"event", Object({{"backendInstanceId", Text(boundary.event.backendInstanceId)}, {"serial", Number(boundary.event.serial)}})},
        {"thread", Object({{"threadId", Text(boundary.thread.identity.threadId)}, {"tid", V::makeUInt(boundary.thread.tid)},
            {"creationFileTime", Number(boundary.thread.creationTime)}})},
        {"completion", V::makeUInt(static_cast<unsigned>(boundary.completion))}});
    std::uint64_t reportedAddress = 0;
    if (!GetNumber(original.document, "reportedStartAddress", reportedAddress) || reportedAddress != result.source.reportedStartAddress ||
        Evidence::WriteJson(*original.document.find("establishedRelationship")) != Evidence::WriteJson(expectedRelationship))
        return Failure(ProjectError::InvalidArgument, "debugThreadContinueOriginalSource");
    const auto text = Evidence::WriteJson(document);
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        const archive::RawEvidenceInput row{text, {}};
        const auto written = writer.Append(std::span(&row, 1));
        return written.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
            Failure(ProjectError::IoError, "debugThreadContinueWrite", written.result.error.win32Error);
    };
    const ProjectRawEvidenceWrite request{info->projectId, result.release.request.owner.sampleId, ordinal, previousSequence,
        append, ProjectEvidenceLane::NativeExecution};
    if (const auto written = project.WriteRawEvidenceSegment(request, out.raw); !written) return written;
    if (!out.raw.flushed) return Failure(ProjectError::IoError, "debugThreadContinueFlush");
    ArchivedNativeExecution checked;
    if (const auto read = ReadNativeExecution(project, result.release.request.owner.sampleId, ordinal, previousSequence, checked); !read) return read;
    if (Evidence::WriteJson(checked.document) != text || checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "debugThreadContinueWrittenBytes");
    out.sha256 = std::move(checked.sha256); out.verified = true;
    return {};
}

bool IsNativeDebugThreadEntryDocument(const V& document) {
    return IsString(document, "kind", "native-debug-thread-entry-v1") || IsString(document, "kind", "native-debug-thread-entry-v2");
}

bool ValidateNativeDebugThreadEntryDocument(const V& doc, std::string_view projectId, std::string_view sampleId) {
    const bool relationshipRequired = IsString(doc, "kind", "native-debug-thread-entry-v2");
    const bool shape = relationshipRequired ? Fields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "backendInstanceId", "source",
        "historical", "observation", "target", "thread", "event", "stop", "reportedStartAddress", "mappingGeneration",
        "memoryType", "disposition", "admissionError", "timing", "establishedRelationship"}) :
        Fields(doc, {"kind", "projectId", "sampleId", "sessionId", "epoch", "backendInstanceId", "source",
        "historical", "observation", "target", "thread", "event", "stop", "reportedStartAddress", "mappingGeneration",
        "memoryType", "disposition", "admissionError", "timing"});
    if (!shape ||
        !IsNativeDebugThreadEntryDocument(doc) || !IsString(doc, "projectId", projectId) ||
        !IsString(doc, "sampleId", sampleId) || !IsString(doc, "source", "native-debug-owner-create-thread") ||
        !IsString(doc, "observation", "thread-create-stop")) return false;
    std::string project, sample, session, epoch, backend, process, threadId, group, stop, eventBackend, disposition;
    bool historical = false;
    if (!GetUuid(doc, "projectId", project) || !GetUuid(doc, "sampleId", sample) ||
        !GetUuid(doc, "sessionId", session) || !GetUuid(doc, "epoch", epoch) || !GetUuid(doc, "backendInstanceId", backend) ||
        !doc.find("historical")->tryGetBool(historical) || !historical) return false;
    const auto& target = *doc.find("target"); const auto& thread = *doc.find("thread");
    const auto& event = *doc.find("event"); const auto& held = *doc.find("stop"); const auto& timing = *doc.find("timing");
    std::uint64_t pid = 0, tid = 0, creation = 0, threadCreation = 0, serial = 0, revision = 0, address = 0, generation = 0;
    std::uint64_t type = 0, error = 0, ticks = 0;
    if (!Fields(target, {"pid", "creationFileTime", "processInstanceId"}) ||
        !Fields(thread, {"threadId", "tid", "creationFileTime"}) || !Fields(event, {"backendInstanceId", "serial"}) ||
        !Fields(held, {"groupId", "stopId", "stateRevision"}) || !Fields(timing, {"observedQpc", "qpcFrequency"}) ||
        target.find("pid")->type() != Evidence::JsonType::UInt || !target.find("pid")->tryGetU64(pid) || !pid || pid > UINT32_MAX ||
        !GetNumber(target, "creationFileTime", creation) || !creation || !GetUuid(target, "processInstanceId", process) ||
        thread.find("tid")->type() != Evidence::JsonType::UInt || !thread.find("tid")->tryGetU64(tid) || !tid || tid > UINT32_MAX || !GetUuid(thread, "threadId", threadId) ||
        !GetNumber(thread, "creationFileTime", threadCreation) || threadCreation < creation ||
        !GetUuid(event, "backendInstanceId", eventBackend) || eventBackend != backend ||
        !GetNumber(event, "serial", serial) || !serial || !GetString(held, "groupId", group) || group.empty() ||
        !GetString(held, "stopId", stop) || stop.empty() || !GetNumber(held, "stateRevision", revision) || !revision ||
        !GetNumber(doc, "reportedStartAddress", address) || !GetNumber(doc, "mappingGeneration", generation) ||
        doc.find("memoryType")->type() != Evidence::JsonType::UInt || !doc.find("memoryType")->tryGetU64(type) ||
        (type && type != MEM_IMAGE && type != MEM_PRIVATE && type != MEM_MAPPED) ||
        doc.find("admissionError")->type() != Evidence::JsonType::UInt || !doc.find("admissionError")->tryGetU64(error) ||
        error > UINT32_MAX || !GetString(doc, "disposition", disposition)) return false;
    for (const auto key : {"observedQpc", "qpcFrequency"})
        if (!IsNull(timing, key) && (!GetNumber(timing, key, ticks) || !ticks)) return false;
    if (relationshipRequired) {
        const auto& relationship = *doc.find("establishedRelationship");
        if (!Fields(relationship, {"event", "thread", "completion"})) return false;
        const auto* relationEvent = relationship.find("event");
        const auto* member = relationship.find("thread");
        std::string relationBackend, relationThread;
        std::uint64_t relationSerial = 0, relationTid = 0, relationCreation = 0, completion = 0;
        if (!Fields(*relationEvent, {"backendInstanceId", "serial"}) ||
            !Fields(*member, {"threadId", "tid", "creationFileTime"}) ||
            !GetUuid(*relationEvent, "backendInstanceId", relationBackend) || relationBackend != backend ||
            !GetNumber(*relationEvent, "serial", relationSerial) || !relationSerial || relationSerial >= serial ||
            !GetUuid(*member, "threadId", relationThread) || relationThread == threadId ||
            member->find("tid")->type() != Evidence::JsonType::UInt || !member->find("tid")->tryGetU64(relationTid) ||
            !relationTid || relationTid > UINT32_MAX || !GetNumber(*member, "creationFileTime", relationCreation) ||
            !relationCreation || relationCreation < creation || (relationTid == tid && relationCreation == threadCreation) ||
            relationship.find("completion")->type() != Evidence::JsonType::UInt ||
            !relationship.find("completion")->tryGetU64(completion) || completion < 1 || completion > 3) return false;
    }
    if (disposition == "armed") return address && address < 0x0000800000000000ULL && generation && type && !error;
    if (disposition == "product-agent-loader" || disposition == "observation-only") return !generation && !type && !error;
    return !generation && error && (disposition == "address-unavailable" || disposition == "unsupported" ||
        disposition == "binding-conflict" || disposition == "thread-exited" || disposition == "identity-unavailable" ||
        disposition == "tracking-stopped");
}

ProjectResult WriteNativeDebugThreadEntry(ProjectDocument& project, const native::OwnerIdentity& owner,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, const native::NativeControlResult& state,
    std::uint64_t generation, std::uint32_t type, std::string_view disposition, std::uint32_t error,
    ProjectNativeExecutionReceipt& out) {
    out = {}; out.ordinal = ordinal;
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (!native::NativeDebugThreadEntryHeld(state) || state.group->sampleId != owner.sampleId ||
        state.group->sessionId != owner.sessionId || state.group->epoch != owner.epoch ||
        state.pending->event.backendInstanceId != owner.backendInstanceId)
        return Failure(ProjectError::InvalidArgument, "debugThreadEntryActiveOwner");
    const auto& source = *state.debugThreadEntry;
    if (disposition == "observation-only" && (!state.breakpoint || !state.breakpoint->imageWriteProcess))
        return Failure(ProjectError::InvalidArgument, "debugThreadEntryObservationBinding");
    if (disposition == "armed" && (!state.breakpoint || state.breakpoint->writeWatchBytes ||
        !native::NativeExecutionAddressInBinding(*state.breakpoint, source.reportedStartAddress,
            source.thread.tid, source.thread.creationTime) || !generation ||
        std::none_of(state.breakpoint->executionRanges.begin(), state.breakpoint->executionRanges.end(), [&](const auto& range) {
            return source.reportedStartAddress >= range.base && source.reportedStartAddress - range.base < range.bytes &&
                (!range.imageEntry || range.imageEntry == source.reportedStartAddress) && range.mappingGeneration == generation &&
                range.memoryType == type;
        }))) return Failure(ProjectError::InvalidArgument, "debugThreadEntryArmedRange");
    const auto& boundary = *source.establishedRelationship; // Held谓词已要求原关系回执；旧票据不经writer升级。
    const auto document = Object({{"kind", Text("native-debug-thread-entry-v2")}, {"projectId", Text(info->projectId)},
        {"sampleId", Text(owner.sampleId)}, {"sessionId", Text(owner.sessionId)}, {"epoch", Text(owner.epoch)},
        {"backendInstanceId", Text(owner.backendInstanceId)}, {"source", Text("native-debug-owner-create-thread")},
        {"historical", V::makeBool(true)}, {"observation", Text("thread-create-stop")},
        {"target", Object({{"pid", V::makeUInt(state.pid)}, {"creationFileTime", Number(state.processCreationTime)},
            {"processInstanceId", Text(state.processInstanceId)}})},
        {"thread", Object({{"threadId", Text(source.thread.identity.threadId)}, {"tid", V::makeUInt(source.thread.tid)},
            {"creationFileTime", Number(source.thread.creationTime)}})},
        {"event", Object({{"backendInstanceId", Text(source.event.backendInstanceId)}, {"serial", Number(source.event.serial)}})},
        {"establishedRelationship", Object({
            {"event", Object({{"backendInstanceId", Text(boundary.event.backendInstanceId)}, {"serial", Number(boundary.event.serial)}})},
            {"thread", Object({{"threadId", Text(boundary.thread.identity.threadId)}, {"tid", V::makeUInt(boundary.thread.tid)},
                {"creationFileTime", Number(boundary.thread.creationTime)}})},
            {"completion", V::makeUInt(static_cast<unsigned>(boundary.completion))}})},
        {"stop", Object({{"groupId", Text(state.group->groupId)}, {"stopId", Text(state.responsibility->stopId)},
            {"stateRevision", Number(state.group->stateRevision)}})},
        {"reportedStartAddress", Number(source.reportedStartAddress)}, {"mappingGeneration", Number(generation)},
        {"memoryType", V::makeUInt(type)}, {"disposition", Text(disposition)}, {"admissionError", V::makeUInt(error)},
        {"timing", Object({{"observedQpc", state.timing.eventObservedQpc ? Number(*state.timing.eventObservedQpc) : V::makeNull()},
            {"qpcFrequency", state.timing.qpcFrequency ? Number(state.timing.qpcFrequency) : V::makeNull()}})}});
    if (!ValidateNativeDebugThreadEntryDocument(document, info->projectId, owner.sampleId))
        return Failure(ProjectError::InvalidArgument, "debugThreadEntryMetadata");
    const auto text = Evidence::WriteJson(document);
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        const archive::RawEvidenceInput row{text, {}};
        const auto written = writer.Append(std::span(&row, 1));
        return written.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
            Failure(ProjectError::IoError, "debugThreadEntryWrite", written.result.error.win32Error);
    };
    const ProjectRawEvidenceWrite request{info->projectId, owner.sampleId, ordinal, previousSequence, append, ProjectEvidenceLane::NativeExecution};
    if (const auto written = project.WriteRawEvidenceSegment(request, out.raw); !written) return written;
    if (!out.raw.flushed) return Failure(ProjectError::IoError, "debugThreadEntryFlush");
    ArchivedNativeExecution checked;
    if (const auto read = ReadNativeExecution(project, owner.sampleId, ordinal, previousSequence, checked); !read) return read;
    if (Evidence::WriteJson(checked.document) != text || checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "debugThreadEntryWrittenBytes");
    out.sha256 = std::move(checked.sha256); out.verified = true;
    return {};
}

namespace {
// Only the synchronous writers below may reuse their successful semantic check.
// Public reads always validate source semantics, even with expected bytes supplied.
enum class NativeReadPurpose { PublishDocument, VerifyValidatedWrite };

ProjectResult ReadNativeExecutionImpl(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedNativeExecution& out,
    ProjectRawContinuation* continuation, const ProjectRawContinuation* directoryOwner,
    std::string_view expectedMetadata, NativeReadPurpose purpose)
{
    out = {};
    const auto directoryPin = directoryOwner ? *directoryOwner : ProjectRawContinuation{};
    if (continuation) continuation->reset();
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    const bool validatedWrite = purpose == NativeReadPurpose::VerifyValidatedWrite;
    if (validatedWrite && expectedMetadata.empty())
        return Failure(ProjectError::InvalidArgument, "nativeExecutionValidatedWriteBytes");
    ArchivedNativeExecution staged;
    std::size_t count = 0;
    bool valid = true;
    const auto visit = [&](const auto&, const auto& block, const std::vector<archive::DecodedRecord>& records) {
        for (const auto& record : records) {
            const auto* body = std::get_if<archive::RawRecordV1>(&record.body);
            if (++count != 1 || !body || !body->inlineRawData.empty()) { valid = false; return false; }
            // The live writer supplies bytes serialized immediately after ValidDocument.
            // Reuse that semantic result only after comparing the entire persisted body.
            // Physical framing, strict JSON, sequence, lane, hash and flush checks remain.
            if (!expectedMetadata.empty() && body->metadataJson != expectedMetadata) { valid = false; return false; }
            // Borrow only the strict decoder's tree for this physical block.
            // Its lifetime ends with this callback; published readers take an
            // independent copy, while a synchronous writer needs only the
            // verified endpoint/hash and its already frozen input bytes.
            const auto* parsed = body->checkedMetadata;
            if (!parsed || (!validatedWrite && !ValidDocument(*parsed, info->projectId, sampleId))) { valid = false; return false; }
            // 异常允许创建时间未采；只投影本类型已核验的原资料，不借其它同PID记录补身份。
            const auto* target = parsed->find("target"); // 已通过ValidDocument的目标对象。
            std::uint64_t pid = 0, creation = 0; // 原生文档无损身份，随整段核验一起发布。
            target->find("pid")->tryGetU64(pid);
            if (!IsNativeExceptionDocument(*parsed) || !IsNull(*target, "creationFileTime"))
            {
                GetNumber(*target, "creationFileTime", creation);
                staged.processImage = Evidence::ReadRecordedProcessImage(*target, static_cast<std::uint32_t>(pid), creation);
            }
            if (!validatedWrite || IsNativeDebugThreadContinueDocument(*parsed)) staged.document = *parsed;
            staged.recordOffset = record.recordOffset; // 只随整段身份、正文及散列核验成功发布。
            staged.blockOrdinal = block.ordinal;
        }
        return true;
    };
    const ProjectRawEvidenceRead request{info->projectId, sampleId, ordinal, std::nullopt, previousSequence,
        visit, std::nullopt, ProjectEvidenceLane::NativeExecution, true,
        directoryOwner ? &directoryPin : nullptr}; // 输入输出可同游标，新段仍完整读取，不额外裁成64KiB。
    archive::RawEvidenceScanResult scanned;
    ProjectRawContinuation pinned;
    if (const auto read = project.ReadRawEvidenceSegment(request, scanned, &staged.sha256,
        continuation ? &pinned : nullptr); !read) return read;
    if (!valid || count != 1 || !scanned.checked || !scanned.VerifiedBoundary(*scanned.checked) || !IsHash(staged.sha256))
        return Failure(ProjectError::Corrupt, "nativeExecutionReadback");
    // File admission follows the raw lane's real capacity; dynamic source facts
    // and analyses are never truncated or rejected by a separate 64 KiB gate.
    staged.end = *scanned.checked;
    if (IsNativeDebugThreadContinueDocument(staged.document)) {
        std::uint64_t sourceOrdinal = 0;
        const auto& reference = *staged.document.find("createEvidence");
        if (!GetNumber(reference, "segmentOrdinal", sourceOrdinal) || !sourceOrdinal || sourceOrdinal >= ordinal)
            return Failure(ProjectError::Corrupt, "debugThreadContinueSourceOrdinal");
        ArchivedNativeExecution source;
        if (const auto read = ReadNativeExecution(project, sampleId, sourceOrdinal, std::nullopt, source); !read) return read;
        if (!DebugThreadContinueMatchesSource(staged.document, source))
            return Failure(ProjectError::Corrupt, "debugThreadContinueSourceReference");
    }
    out = std::move(staged);
    if (continuation) *continuation = std::move(pinned);
    return {};
}
} // namespace

ProjectResult ReadNativeExecution(const ProjectDocument& project, std::string_view sampleId,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence, ArchivedNativeExecution& out,
    ProjectRawContinuation* continuation, const ProjectRawContinuation* directoryOwner,
    std::string_view expectedMetadata)
{
    return ReadNativeExecutionImpl(project, sampleId, ordinal, previousSequence, out,
        continuation, directoryOwner, expectedMetadata, NativeReadPurpose::PublishDocument);
}

ProjectResult WriteNativeExecution(ProjectDocument& project, const native::OwnerIdentity& owner,
    std::uint64_t ordinal, std::optional<std::uint64_t> previousSequence,
    const native::NativeControlResult& state, ProjectNativeExecutionReceipt& out,
    const std::optional<Evidence::CapturedProcessImage>& image, const NativeWindowHookSource* windowHook,
    bool resume, bool* appendAttempted, ProjectRawContinuation* continuation)
{
    if (!resume) { out = {}; out.ordinal = ordinal; }
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (!ordinal || out.ordinal != ordinal) return Failure(ProjectError::InvalidArgument, "nativeExecutionOrdinal");
    const auto observed = native::NativeExecutionFromOwnedStop(state);
    const auto write = native::NativeImageWriteFromOwnedStop(state);
    if ((!observed && !write) || !state.group || state.group->sampleId != owner.sampleId ||
        state.group->sessionId != owner.sessionId || state.group->epoch != owner.epoch ||
        (write ? write->event.backendInstanceId : observed->event.backendInstanceId) != owner.backendInstanceId)
        return Failure(ProjectError::InvalidArgument, "nativeExecutionActiveOwner");
    auto document = WithNativeSamplingScope(
        write ? NativeImageWriteEvidenceDocument(*info, owner, *write, image) :
            NativeExecutionObservationDocument(*info, owner, *observed, image),
        project.FrozenSamplingEnvironment());
    if (windowHook) {
        if (!observed || write) return Failure(ProjectError::InvalidArgument, "nativeWindowHookActiveEntry");
        auto fields = *document.asObject();
        fields.emplace_back("windowHook", Object({{"revision", V::makeUInt(1)},
            {"sourcePid", V::makeUInt(windowHook->sourcePid)}, {"sourceCreationFileTime", Number(windowHook->sourceCreation)},
            {"sourceTid", V::makeUInt(windowHook->sourceTid)}, {"sourceThreadCreationFileTime", Number(windowHook->sourceThreadCreation)},
            {"sourceSession", Number(windowHook->sourceSession)}, {"operationId", Number(windowHook->operationId)},
            {"requestedUtc", Number(windowHook->requestedUtc)}, {"hookId", V::makeUInt(windowHook->hookId)},
            {"loadEventSerial", Number(windowHook->loadEventSerial)}}));
        document = Object(std::move(fields));
    }
    if (!ValidDocument(document, info->projectId, owner.sampleId)) {
        out.rejectedMetadata = std::move(document); // 原输入已生成；不得后来查询目标补失败字段。
        return Failure(ProjectError::InvalidArgument, "nativeExecutionMetadata");
    }
    out.rejectedMetadata.reset();
    const auto text = Evidence::WriteJson(document);
    std::optional<archive::RawEvidenceReceipt> rejectedAppend;
    const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
        const archive::RawEvidenceInput row{text, {}};
        if (appendAttempted) *appendAttempted = true;
        const auto written = writer.Append(std::span(&row, 1));
        if (written.result.status != archive::SegmentWriteStatus::Ok) rejectedAppend = written;
        return written.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
            Failure(ProjectError::IoError, "nativeExecutionWrite", written.result.error.win32Error);
    };
    if (!resume) {
        const ProjectRawEvidenceWrite request{info->projectId, owner.sampleId, ordinal, previousSequence,
            append, ProjectEvidenceLane::NativeExecution, continuation, &out.predecessorChecks};
        if (const auto written = project.WriteRawEvidenceSegment(request, out.raw); !written) {
            // Finish may succeed after an input refusal; retain the actual first
            // Append diagnostic without replacing Finish's written/flushed boundary.
            if (rejectedAppend) {
                out.raw.result = rejectedAppend->result;
                out.raw.inputIssue = rejectedAppend->inputIssue;
                out.raw.rejectedInput = rejectedAppend->rejectedInput;
            }
            return written;
        }
    }
    if (!out.raw.flushed) return Failure(ProjectError::IoError, "nativeExecutionFlush");
    ArchivedNativeExecution checked;
    ProjectRawContinuation pinned;
    if (const auto read = ReadNativeExecutionImpl(project, owner.sampleId, ordinal, previousSequence, checked,
        continuation ? &pinned : nullptr, continuation, text, NativeReadPurpose::VerifyValidatedWrite); !read) return read;
    if (checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "nativeExecutionWrittenBytes");
    out.sha256 = std::move(checked.sha256);
    out.verified = true;
    if (continuation) *continuation = std::move(pinned);
    return {};
}

ProjectResult WriteNativeImageLoadJournal(ProjectDocument& project, std::uint64_t ordinal,
    std::optional<std::uint64_t> previousSequence,
    const std::shared_ptr<const native::NativeImageLoadEvidence>& source,
    ProjectNativeExecutionReceipt& out, bool resume, bool* appendAttempted)
{
    if (!resume) { out = {}; out.ordinal = ordinal; }
    const auto* info = project.Info();
    if (!info) return Failure(ProjectError::NotOpen, "project");
    if (!source || !ordinal || out.ordinal != ordinal || !source->Closed())
        return Failure(ProjectError::InvalidArgument, "nativeImageLoadRetiredSource");
    const auto& sample = source->Identity().owner.sampleId;
    const auto document = WithNativeSamplingScope(
        NativeImageLoadJournalDocument(info->projectId, source), project.FrozenSamplingEnvironment());
    if (!ValidDocument(document, info->projectId, sample))
        return Failure(ProjectError::InvalidArgument, "nativeImageLoadMetadata");
    const auto text = Evidence::WriteJson(document);
    if (!resume) {
        const auto append = [&](archive::RawEvidenceArchive& writer) -> ProjectResult {
            const archive::RawEvidenceInput row{text, {}};
            if (appendAttempted) *appendAttempted = true; // 回调前所有失败均未触及本段；此后异常保未知尾段。
            const auto written = writer.Append(std::span(&row, 1));
            return written.result.status == archive::SegmentWriteStatus::Ok ? ProjectResult{} :
                Failure(ProjectError::IoError, "nativeImageLoadWrite", written.result.error.win32Error);
        };
        const ProjectRawEvidenceWrite request{info->projectId, sample, ordinal, previousSequence,
            append, ProjectEvidenceLane::NativeExecution};
        if (const auto written = project.WriteRawEvidenceSegment(request, out.raw); !written) return written;
    }
    if (!out.raw.flushed) return Failure(ProjectError::RecoveryRequired, "nativeImageLoadFlushUnconfirmed");
    ArchivedNativeExecution checked;
    if (const auto read = ReadNativeExecutionImpl(project, sample, ordinal, previousSequence, checked,
        nullptr, nullptr, text, NativeReadPurpose::VerifyValidatedWrite); !read) return read;
    if (checked.end.byteOffset != out.raw.flushed->byteOffset ||
        checked.end.blockOrdinal != out.raw.flushed->blockOrdinal || checked.end.lastSequence != out.raw.flushed->lastSequence)
        return Failure(ProjectError::Corrupt, "nativeImageLoadWrittenBytes");
    out.sha256 = std::move(checked.sha256);
    out.verified = true;
    return {};
}

} // namespace Ksword::BehaviorAnalysis
