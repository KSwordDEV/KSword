#include "NativeImageEntryFailureDocument.h"
#include "ProjectStorage.h"
#include "../Detection/NativeImageEntryByteComparison.h"
#include "ProjectNativeException.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

template<class T> V Optional(const std::optional<T>& value)
{
    return value ? Number(*value) : V{};
}
bool Flag(const V& value, std::string_view key, bool& out)
{
    const auto* field = value.find(key);
    return field && field->tryGetBool(out);
}
bool Unsigned(const V& value, std::string_view key, std::uint32_t& out)
{
    const auto* field = value.find(key);
    std::uint64_t raw = 0;
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(raw) || raw > MAXDWORD) return false;
    out = static_cast<std::uint32_t>(raw);
    return true;
}
template<class T> bool Optional(const V& value, std::string_view key, std::optional<T>& out)
{
    if (IsNull(value, key)) { out.reset(); return true; }
    std::uint64_t raw = 0;
    if (!GetNumber(value, key, raw) || raw > (std::numeric_limits<T>::max)()) return false;
    out = static_cast<T>(raw);
    return true;
}

// 失败来源保原事件的全部有效参数和上下文原值；不调用异常规则分析或虚构采集来源。
V Exception(const n::NativePendingEvent& event)
{
    Evidence::JsonArray parameters;
    for (std::uint32_t i = 0; i < (std::min)(event.exceptionParameterCount.value_or(0), std::uint32_t{15}); ++i)
        parameters.push_back(Number(event.exceptionInformation[i]));
    V capture;
    if (event.exceptionCapture) {
        const auto& c = *event.exceptionCapture;
        Evidence::JsonArray gpr;
        for (const auto value : c.gpr) gpr.push_back(Number(value));
        capture = Object({{"revision", Number(c.revision)}, {"targetMachine", Number(c.targetMachine)},
            {"contextMachine", Number(c.contextMachine)}, {"pointerBytes", Number(c.pointerBytes)},
            {"gpr", V::makeArray(std::move(gpr))}, {"ip", Number(c.ip)}, {"flags", Number(c.flags)},
            {"cs", Number(c.cs)}, {"fs", Number(c.fs)}, {"modeProof", Number(c.modeProof)},
            {"teb", Optional(c.teb)}, {"modeError", Number(c.modeError)}});
    }
    Evidence::JsonObject document{{"eventCode", V::makeUInt(event.eventCode)}, {"code", Optional(event.exceptionCode)},
        {"flags", Optional(event.exceptionFlags)},
        {"firstChance", event.exceptionFirstChance ? V::makeBool(*event.exceptionFirstChance) : V{}},
        {"address", Optional(event.exceptionAddress)}, {"parameterCount", Optional(event.exceptionParameterCount)},
        {"parameters", V::makeArray(std::move(parameters))}, {"threadCreationFileTime", Optional(event.exceptionThreadCreationTime)},
        {"instructionPointer", Optional(event.exceptionThreadInstructionPointer)}, {"stackPointer", Optional(event.exceptionThreadStackPointer)},
        {"contextError", Number(event.exceptionContextError)}, {"stackBase", Optional(event.exceptionStackBase)},
        {"stackLimit", Optional(event.exceptionStackLimit)}, {"stackAllocationBase", Optional(event.exceptionStackAllocationBase)},
        {"stackBoundsError", Number(event.exceptionStackBoundsError)}, {"stackBoundsAttempted", V::makeBool(event.exceptionStackBoundsAttempted)},
        {"ledgerOwned", V::makeBool(event.ledgerOwned)}, {"continuationIndeterminate", V::makeBool(event.continuationIndeterminate)},
        {"capture", std::move(capture)}};
    if (event.exceptionDebugContext) document.emplace_back("debugContext", NativeExceptionDebugContextDocument(event.exceptionDebugContext));
    return V::makeObject(std::move(document));
}

bool ReadException(const V& value, n::NativePendingEvent& event)
{
    const auto* debug = value.find("debugContext");
    const auto fields = [&](std::initializer_list<std::string_view> keys) {
        const auto* object = value.asObject();
        return object && object->size() == keys.size() + (debug ? 1 : 0) &&
            std::all_of(keys.begin(), keys.end(), [&](auto key) { return value.find(key) != nullptr; });
    };
    if (!fields({"eventCode", "code", "flags", "firstChance", "address", "parameterCount", "parameters",
        "threadCreationFileTime", "instructionPointer", "stackPointer", "contextError", "stackBase", "stackLimit",
        "stackAllocationBase", "stackBoundsError", "stackBoundsAttempted", "ledgerOwned", "continuationIndeterminate", "capture"}) ||
        !Unsigned(value, "eventCode", event.eventCode) || event.eventCode != EXCEPTION_DEBUG_EVENT ||
        !Optional(value, "code", event.exceptionCode) || !Optional(value, "flags", event.exceptionFlags) ||
        !Optional(value, "address", event.exceptionAddress) || !Optional(value, "parameterCount", event.exceptionParameterCount) ||
        !Optional(value, "threadCreationFileTime", event.exceptionThreadCreationTime) ||
        !Optional(value, "instructionPointer", event.exceptionThreadInstructionPointer) ||
        !Optional(value, "stackPointer", event.exceptionThreadStackPointer) ||
        !Optional(value, "stackBase", event.exceptionStackBase) || !Optional(value, "stackLimit", event.exceptionStackLimit) ||
        !Optional(value, "stackAllocationBase", event.exceptionStackAllocationBase) ||
        !Flag(value, "stackBoundsAttempted", event.exceptionStackBoundsAttempted) ||
        !Flag(value, "ledgerOwned", event.ledgerOwned) || !Flag(value, "continuationIndeterminate", event.continuationIndeterminate)) return false;
    const auto dword = [&](const V& object, std::string_view key, std::uint32_t& out) {
        std::uint64_t raw = 0;
        if (!GetNumber(object, key, raw) || raw > MAXDWORD) return false;
        out = static_cast<std::uint32_t>(raw);
        return true;
    };
    if (!dword(value, "contextError", event.exceptionContextError) ||
        !dword(value, "stackBoundsError", event.exceptionStackBoundsError)) return false;
    if (debug) {
        n::NativeExceptionDebugContext context;
        if (!ReadNativeExceptionDebugContextDocument(*debug, context) || event.exceptionContextError ||
            !event.exceptionThreadCreationTime || !*event.exceptionThreadCreationTime ||
            !event.exceptionThreadInstructionPointer || !event.exceptionThreadStackPointer) return false;
        event.exceptionDebugContext = context;
    }
    if (!IsNull(value, "firstChance")) {
        bool first = false;
        if (!Flag(value, "firstChance", first)) return false;
        event.exceptionFirstChance = first;
    }
    const auto* parameters = value.find("parameters")->asArray();
    if (!parameters || parameters->size() != (std::min)(event.exceptionParameterCount.value_or(0), std::uint32_t{15})) return false;
    for (std::size_t i = 0; i < parameters->size(); ++i)
        if (!GetNumber(Object({{"v", (*parameters)[i]}}), "v", event.exceptionInformation[i])) return false;
    const auto& captured = *value.find("capture");
    if (!captured.isNull()) {
        n::NativeExceptionCapture c;
        std::uint32_t revision = 0;
        if (!Fields(captured, {"revision", "targetMachine", "contextMachine", "pointerBytes", "gpr", "ip", "flags", "cs", "fs", "modeProof", "teb", "modeError"}) ||
            !dword(captured, "revision", revision) || revision != 1 ||
            !dword(captured, "targetMachine", c.targetMachine) || !dword(captured, "contextMachine", c.contextMachine) ||
            !dword(captured, "pointerBytes", c.pointerBytes) || !GetNumber(captured, "ip", c.ip) ||
            !dword(captured, "flags", c.flags) || !dword(captured, "cs", c.cs) || !dword(captured, "fs", c.fs) ||
            !dword(captured, "modeProof", c.modeProof) || !Optional(captured, "teb", c.teb) || !dword(captured, "modeError", c.modeError)) return false;
        c.revision = revision;
        const auto* gpr = captured.find("gpr")->asArray();
        if (!gpr || gpr->size() != c.gpr.size()) return false;
        for (std::size_t i = 0; i < gpr->size(); ++i)
            if (!GetNumber(Object({{"v", (*gpr)[i]}}), "v", c.gpr[i])) return false;
        event.exceptionCapture = c;
    }
    if (debug && event.exceptionCapture) {
        const auto& context = *event.exceptionDebugContext;
        const auto& capture = *event.exceptionCapture;
        if (capture.contextMachine != IMAGE_FILE_MACHINE_I386 || capture.flags != context.flags || capture.modeError ||
            context.dr0 > UINT32_MAX || context.dr1 > UINT32_MAX || context.dr2 > UINT32_MAX ||
            context.dr3 > UINT32_MAX || context.dr6 > UINT32_MAX || context.dr7 > UINT32_MAX) return false;
    }
    return true; // 原上下文失败/缺字段值保持原值，不把它转成有效执行观察。
}
} // namespace

V NativeImageEntryFailureDocument(std::string_view projectId, const n::NativeExceptionRecord& record,
    const std::optional<Evidence::CapturedProcessImage>& image)
{
    if (record.key.kind != n::NativeExceptionRecordKind::ImageEntryVerificationFailure || !record.snapshot ||
        !record.imageEntryFailure || record.continueDisposition || record.continueError || record.continued) return V{};
    const auto& snapshot = *record.snapshot;
    const auto& event = snapshot.exception;
    const auto& failure = *record.imageEntryFailure;
    const auto& read = failure.read;
    if (record.key.event != event.event || snapshot.owner != read.owner || event.event != read.event ||
        event.pid != read.pid || event.tid != read.thread.tid || snapshot.processCreationTime != read.processCreationTime ||
        snapshot.processInstanceId != read.thread.identity.processInstanceId) return V{};
    const auto document = Object({{"kind", Text("native-image-entry-verification-failure-v1")},
        {"projectId", Text(projectId)}, {"sampleId", Text(snapshot.owner.sampleId)},
        {"sessionId", Text(snapshot.owner.sessionId)}, {"epoch", Text(snapshot.owner.epoch)},
        {"source", Text("native-debug-owner")}, {"historical", V::makeBool(true)},
        {"observation", Text("image-entry-verification-failed")}, {"recordSequence", Number(record.key.sequence)},
        {"event", Object({{"backendInstanceId", Text(event.event.backendInstanceId)}, {"serial", Number(event.event.serial)}})},
        {"target", Object({{"pid", V::makeUInt(event.pid)}, {"creationFileTime", Number(snapshot.processCreationTime)},
            {"processInstanceId", Text(snapshot.processInstanceId)}, {"processImage", Evidence::CapturedProcessImageDocument(image)}})},
        {"thread", Object({{"tid", V::makeUInt(read.thread.tid)}, {"creationFileTime", Number(read.thread.creationTime)},
            {"threadId", Text(read.thread.identity.threadId)}, {"processInstanceId", Text(read.thread.identity.processInstanceId)}})},
        {"exception", Exception(event)}, {"imageEntryRead", Detection::NativeImageEntryReadDocument(read)},
        // 修订0是普通初始image的原已知值，序列化与转换修订使用相同无损格式。
        {"validation", Object({{"bindingRequestId", Text(failure.bindingRequestId)}, {"bindingRevision", Number(failure.bindingRevision)},
            {"stage", Text(failure.validationStage)}, {"error", V::makeUInt(failure.validationError)}})}});
    return ValidateNativeImageEntryFailureDocument(document, projectId, snapshot.owner.sampleId) ? document : V{};
}

bool ValidateNativeImageEntryFailureDocument(const V& document, std::string_view projectId, std::string_view sampleId)
{
    if (!IsUuid(projectId) || !IsUuid(sampleId) ||
        !NativeSamplingScopeFields(document, {"kind", "projectId", "sampleId", "sessionId", "epoch", "source", "historical",
            "observation", "recordSequence", "event", "target", "thread", "exception", "imageEntryRead", "validation"}) ||
        !IsString(document, "kind", "native-image-entry-verification-failure-v1") ||
        !IsString(document, "projectId", projectId) || !IsString(document, "sampleId", sampleId) ||
        !IsString(document, "source", "native-debug-owner") || !IsString(document, "observation", "image-entry-verification-failed")) return false;
    n::NativeImageEntryRead read;
    if (!Detection::ReadNativeImageEntryReadDocument(*document.find("imageEntryRead"), read) || !read.attempted) return false;
    const auto& target = *document.find("target");
    const auto& thread = *document.find("thread");
    const auto& key = *document.find("event");
    const auto& validation = *document.find("validation");
    std::string session, epoch, backend, process, threadId, text;
    std::uint64_t sequence = 0, serial = 0, creation = 0, threadCreation = 0, revision = 0;
    std::uint32_t pid = 0, tid = 0, error = 0;
    bool historical = false;
    if (!Flag(document, "historical", historical) || !historical || !GetUuid(document, "sessionId", session) ||
        !GetUuid(document, "epoch", epoch) || !GetNumber(document, "recordSequence", sequence) || !sequence ||
        !Fields(key, {"backendInstanceId", "serial"}) || !GetUuid(key, "backendInstanceId", backend) ||
        !GetNumber(key, "serial", serial) || !serial ||
        !Fields(target, {"pid", "creationFileTime", "processInstanceId", "processImage"}) ||
        !Unsigned(target, "pid", pid) || !pid || !GetNumber(target, "creationFileTime", creation) || !creation ||
        !GetUuid(target, "processInstanceId", process) ||
        !Fields(thread, {"tid", "creationFileTime", "threadId", "processInstanceId"}) ||
        !Unsigned(thread, "tid", tid) || !tid || !GetNumber(thread, "creationFileTime", threadCreation) || threadCreation < creation ||
        !GetUuid(thread, "threadId", threadId) || !IsString(thread, "processInstanceId", process) ||
        read.owner.sampleId != sampleId || read.owner.sessionId != session || read.owner.epoch != epoch ||
        read.owner.backendInstanceId != backend || read.event.backendInstanceId != backend || read.event.serial != serial ||
        read.pid != pid || read.processCreationTime != creation || read.thread.tid != tid || read.thread.creationTime != threadCreation ||
        read.thread.identity.processInstanceId != process || read.thread.identity.threadId != threadId ||
        !Fields(validation, {"bindingRequestId", "bindingRevision", "stage", "error"}) ||
        !GetString(validation, "bindingRequestId", text) || text.empty() || !IsText(text, text.size()) ||
        !GetNumber(validation, "bindingRevision", revision) ||
        !GetString(validation, "stage", text) || text.empty() || !IsText(text, text.size()) ||
        !Unsigned(validation, "error", error) || !error) return false;
    const auto& image = *target.find("processImage");
    if (!image.isNull() && (!Fields(image, {"pid", "creationFileTime", "imagePath"}) ||
        !Evidence::ReadCapturedProcessImage(image, pid, creation))) return false;
    n::NativePendingEvent event;
    if (!ReadException(*document.find("exception"), event) ||
        (event.exceptionThreadCreationTime && *event.exceptionThreadCreationTime != threadCreation)) return false;
    return true; // 无enter/completion/association/continuation字段，额外字段由精确键集合拒绝。
}
} // namespace Ksword::BehaviorAnalysis
