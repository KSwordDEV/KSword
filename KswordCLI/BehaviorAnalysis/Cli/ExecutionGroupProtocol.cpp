#include "ExecutionGroupProtocol.h"
#include "../Project/NativeImageWriteContinuityDocument.h"
#include "../Project/ProjectStorage.h"
#include "../Project/ProjectNativeExecution.h"
#include "../Control/NativeImageWriteInstruction.h"
#include "../Project/NativeImageWriteProtectionDocument.h"
#include "../Project/NativeImageStoreDocument.h"
#include "../Project/ProjectNativeException.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <charconv>
#include <climits>
#include <limits>
#include <stdexcept>

namespace ks::cli::behavior_analysis::execution_group {
namespace {
using V = JsonValue;
namespace n = control;
V Text(std::string_view s) { return V::makeString(std::string(s)); }
V Count(std::uint64_t v) { return Text(std::to_string(v)); }
bool Shape(const V& v, std::size_t count) { return v.asObject() && v.asObject()->size() == count; }
bool String(const V* v, std::string& out, std::size_t limit = 4096)
{
    return v && v->tryGetString(out) && !out.empty() && out.size() <= limit && out.find('\0') == std::string::npos;
}
bool Number(const V* v, std::uint64_t& out, bool zero = false)
{
    std::string text;
    if (!String(v, text, 20)) return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), out);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
        (zero || out) && text == std::to_string(out);
}
bool UInt(const V* v, std::uint32_t& out, std::uint32_t maximum = UINT32_MAX)
{
    std::uint64_t value = 0;
    if (!v || v->type() != Ksword::Evidence::JsonType::UInt || !v->tryGetU64(value) || value > maximum) return false;
    out = static_cast<std::uint32_t>(value);
    return true;
}
// 输入显式memoryType字段，仅接纳三种真实系统类型；旧票据缺字段时由调用方保留0。
bool MemoryType(const V* value, std::uint32_t& out)
{
    std::uint32_t type = 0; // 未通过UInt与枚举校验，不向绑定写入推测类型。
    if (!UInt(value, type) || (type != MEM_PRIVATE && type != MEM_MAPPED && type != MEM_IMAGE))
    {
        return false;
    }
    out = type;
    return true;
}
bool Boolean(const V* v, bool& out) { return v && v->tryGetBool(out); }
template<class E> bool Enum(const V* v, E& out, std::uint32_t maximum)
{
    std::uint32_t value = 0;
    if (!UInt(v, value, maximum)) return false;
    out = static_cast<E>(value);
    return true;
}
V Thread(const n::ThreadIdentity& t)
{
    return V::makeObject({{"threadId", Text(t.threadId)}, {"processInstanceId", Text(t.processInstanceId)}});
}
bool ThreadValue(const V* v, n::ThreadIdentity& t)
{
    return v && Shape(*v, 2) && String(v->find("threadId"), t.threadId) && String(v->find("processInstanceId"), t.processInstanceId);
}
V Owner(const n::OwnerIdentity& o)
{
    return V::makeObject({{"sampleId", Text(o.sampleId)}, {"sessionId", Text(o.sessionId)},
        {"epoch", Text(o.epoch)}, {"backendInstanceId", Text(o.backendInstanceId)}});
}
bool OwnerValue(const V* v, n::OwnerIdentity& o)
{
    return v && Shape(*v, 4) && String(v->find("sampleId"), o.sampleId) && String(v->find("sessionId"), o.sessionId) &&
        String(v->find("epoch"), o.epoch) && String(v->find("backendInstanceId"), o.backendInstanceId);
}
V Event(const n::NativeEventKey& e)
{
    return V::makeObject({{"backendInstanceId", Text(e.backendInstanceId)}, {"serial", Count(e.serial)}});
}
bool EventValue(const V* v, n::NativeEventKey& e)
{
    return v && Shape(*v, 2) && String(v->find("backendInstanceId"), e.backendInstanceId) && Number(v->find("serial"), e.serial);
}
V StepRequest(const n::NativeStepRequest& s)
{
    const auto& r = s.release;
    if (r.exceptionDisposition != n::ExceptionDisposition::Default)
        throw std::invalid_argument("Step token requires the default exception disposition");
    return V::makeObject({{"owner", Owner(r.owner)}, {"groupId", Text(r.groupId)}, {"stopId", Text(r.stopId)},
        {"event", Event(r.event)}, {"requestId", Text(r.requestId)}, {"stateRevision", Count(r.expectedStateRevision)},
        {"thread", Thread(s.thread)}, {"tid", V::makeUInt(s.tid)}, {"threadCreationFileTime", Count(s.threadCreationTime)},
        {"mode", V::makeUInt(static_cast<unsigned>(s.mode))}});
}
bool StepValue(const V* v, n::NativeStepRequest& s)
{
    auto& r = s.release;
    r.exceptionDisposition = n::ExceptionDisposition::Default; // 旧十字段step票据只表达default，不继承调用者旧值。
    return v && Shape(*v, 10) && OwnerValue(v->find("owner"), r.owner) && String(v->find("groupId"), r.groupId) &&
        String(v->find("stopId"), r.stopId) && EventValue(v->find("event"), r.event) &&
        String(v->find("requestId"), r.requestId) && Number(v->find("stateRevision"), r.expectedStateRevision) &&
        ThreadValue(v->find("thread"), s.thread) && UInt(v->find("tid"), s.tid) && s.tid &&
        Number(v->find("threadCreationFileTime"), s.threadCreationTime) && Enum(v->find("mode"), s.mode, 2);
}
template<class T, class Reader> bool Optional(const V* v, std::optional<T>& out, Reader reader)
{
    if (!v) return false;
    if (v->isNull()) { out.reset(); return true; }
    T value{};
    if (!reader(v, value)) return false;
    out = std::move(value);
    return true;
}
V PendingEvent(const n::NativePendingEvent& p)
{
    JsonArray information;
    if (p.exceptionParameterCount)
        for (std::size_t i = 0; i < p.exceptionInformation.size() && i < *p.exceptionParameterCount; ++i)
            information.push_back(Count(p.exceptionInformation[i]));
    JsonObject document{{"event", Event(p.event)}, {"pid", V::makeUInt(p.pid)}, {"tid", V::makeUInt(p.tid)},
        {"eventCode", V::makeUInt(p.eventCode)}, {"exceptionCode", p.exceptionCode ? V::makeUInt(*p.exceptionCode) : V::makeNull()},
        {"exceptionFirstChance", p.exceptionFirstChance ? V::makeBool(*p.exceptionFirstChance) : V::makeNull()},
        {"ledgerOwned", V::makeBool(p.ledgerOwned)}, {"continuationIndeterminate", V::makeBool(p.continuationIndeterminate)},
        {"exceptionAddress", p.exceptionAddress ? Count(*p.exceptionAddress) : V::makeNull()},
        {"exceptionParameterCount", p.exceptionParameterCount ? V::makeUInt(*p.exceptionParameterCount) : V::makeNull()},
        {"exceptionInformation", V::makeArray(std::move(information))},
        {"exceptionThreadCreationFileTime", p.exceptionThreadCreationTime ? Count(*p.exceptionThreadCreationTime) : V::makeNull()},
        {"exceptionThreadInstructionPointer", p.exceptionThreadInstructionPointer ? Count(*p.exceptionThreadInstructionPointer) : V::makeNull()},
        {"exceptionContextError", V::makeUInt(p.exceptionContextError)},
        {"exceptionFlags", p.exceptionFlags ? V::makeUInt(*p.exceptionFlags) : V::makeNull()},
        {"exceptionThreadStackPointer", p.exceptionThreadStackPointer ? Count(*p.exceptionThreadStackPointer) : V::makeNull()},
        {"exceptionStackBase", p.exceptionStackBase ? Count(*p.exceptionStackBase) : V::makeNull()},
        {"exceptionStackLimit", p.exceptionStackLimit ? Count(*p.exceptionStackLimit) : V::makeNull()},
        {"exceptionStackAllocationBase", p.exceptionStackAllocationBase ? Count(*p.exceptionStackAllocationBase) : V::makeNull()},
        {"exceptionStackBoundsAttempted", V::makeBool(p.exceptionStackBoundsAttempted)},
        {"exceptionStackBoundsError", V::makeUInt(p.exceptionStackBoundsError)}};
    if (p.exceptionDebugContext) document.emplace_back("exceptionDebugContext",
        Ksword::BehaviorAnalysis::NativeExceptionDebugContextDocument(p.exceptionDebugContext));
    return V::makeObject(std::move(document));
}
bool PendingEventValue(const V* v, n::NativePendingEvent& p)
{
    if (!v || !(Shape(*v, 14) || Shape(*v, 21) || Shape(*v, 22)) || !EventValue(v->find("event"), p.event) || !UInt(v->find("pid"), p.pid) ||
        !UInt(v->find("tid"), p.tid) || !UInt(v->find("eventCode"), p.eventCode) ||
        !Boolean(v->find("ledgerOwned"), p.ledgerOwned) ||
        !Boolean(v->find("continuationIndeterminate"), p.continuationIndeterminate) ||
        !Optional(v->find("exceptionCode"), p.exceptionCode, [](const V* x, std::uint32_t& out) { return UInt(x, out); }) ||
        !Optional(v->find("exceptionFirstChance"), p.exceptionFirstChance, [](const V* x, bool& out) { return Boolean(x, out); }) ||
        !Optional(v->find("exceptionAddress"), p.exceptionAddress, [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
        !Optional(v->find("exceptionParameterCount"), p.exceptionParameterCount, [](const V* x, std::uint32_t& out) { return UInt(x, out); }) ||
        !Optional(v->find("exceptionThreadCreationFileTime"), p.exceptionThreadCreationTime,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
        !Optional(v->find("exceptionThreadInstructionPointer"), p.exceptionThreadInstructionPointer,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
        !UInt(v->find("exceptionContextError"), p.exceptionContextError)) return false;
    if ((Shape(*v, 21) || Shape(*v, 22)) &&
        (!Optional(v->find("exceptionFlags"), p.exceptionFlags, [](const V* x, std::uint32_t& out) { return UInt(x, out); }) ||
         !Optional(v->find("exceptionThreadStackPointer"), p.exceptionThreadStackPointer,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
         !Optional(v->find("exceptionStackBase"), p.exceptionStackBase,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
         !Optional(v->find("exceptionStackLimit"), p.exceptionStackLimit,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
         !Optional(v->find("exceptionStackAllocationBase"), p.exceptionStackAllocationBase,
            [](const V* x, std::uint64_t& out) { return Number(x, out, true); }) ||
         !Boolean(v->find("exceptionStackBoundsAttempted"), p.exceptionStackBoundsAttempted) ||
         !UInt(v->find("exceptionStackBoundsError"), p.exceptionStackBoundsError))) return false;
    if (Shape(*v, 22)) {
        const auto* debug = v->find("exceptionDebugContext");
        n::NativeExceptionDebugContext context;
        if (!debug || !Ksword::BehaviorAnalysis::ReadNativeExceptionDebugContextDocument(*debug, context) ||
            p.eventCode != EXCEPTION_DEBUG_EVENT || p.exceptionContextError || !p.exceptionThreadCreationTime ||
            !*p.exceptionThreadCreationTime || !p.exceptionThreadInstructionPointer || !p.exceptionThreadStackPointer) return false;
        p.exceptionDebugContext = context;
    }
    const auto* information = v->find("exceptionInformation");
    if (!information || !information->asArray()) return false;
    const auto count = p.exceptionParameterCount ?
        (std::min)(static_cast<std::size_t>(*p.exceptionParameterCount), p.exceptionInformation.size()) : 0;
    if (information->asArray()->size() != count) return false;
    p.exceptionInformation.fill(0);
    for (std::size_t i = 0; i < count; ++i)
        if (!Number(&(*information->asArray())[i], p.exceptionInformation[i], true)) return false;
    return true;
}
Ksword::Evidence::JsonLimits Limits(std::size_t bytes)
{
    Ksword::Evidence::JsonLimits limits;
    limits.maxTotalBytes = bytes;
    limits.maxStringBytes = 32768;
    limits.maxDepth = 16;
    limits.maxTotalNodes = 32768;
    limits.maxContainerItems = 4096;
    return limits;
}
} // namespace

std::wstring Wide(std::string_view text)
{
    if (text.empty()) return {};
    if (text.size() > INT_MAX) throw std::invalid_argument("UTF-8 text too large");
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!size) throw std::invalid_argument("Invalid UTF-8");
    std::wstring out(size, L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), size) != size)
        throw std::invalid_argument("Invalid UTF-8");
    return out;
}
std::string Utf8(std::wstring_view text)
{
    if (text.empty()) return {};
    if (text.size() > INT_MAX) throw std::invalid_argument("Unicode text too large");
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!size) throw std::invalid_argument("Invalid Unicode");
    std::string out(size, '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr) != size)
        throw std::invalid_argument("Invalid Unicode");
    return out;
}

std::vector<n::ExecutionGroupSite> ReadSites(const std::wstring& path)
{
    // 单句柄固定读入，不读管道/设备，不允许配置在读入期间被写入或替换。
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::invalid_argument("Could not open --sites file");
    std::string text;
    try {
        LARGE_INTEGER size{};
        if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 128 * 1024)
            throw std::invalid_argument("--sites must be a disk file of 1..131072 bytes");
        text.resize(static_cast<std::size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &read, nullptr) || read != text.size())
            throw std::invalid_argument("Could not read complete --sites file");
    } catch (...) { CloseHandle(file); throw; }
    CloseHandle(file);
    if (text.starts_with("\xef\xbb\xbf")) throw std::invalid_argument("--sites UTF-8 BOM is forbidden");
    (void)Wide(text); // 严格核对整个文件 UTF-8，不只核对选中的字符串字段。
    const auto parsed = Ksword::Evidence::ParseJson(text, Limits(128 * 1024));
    std::uint32_t version = 0;
    const auto* listValue = parsed.value.find("sites");
    const auto* list = listValue ? listValue->asArray() : nullptr;
    if (!parsed.ok() || !Shape(parsed.value, 2) || !UInt(parsed.value.find("schemaVersion"), version) || version != 1 ||
        !list || list->empty())
        throw std::invalid_argument("--sites requires {schemaVersion:1,sites:[one or more explicit site objects]}");
    std::vector<n::ExecutionGroupSite> result;
    for (const auto& value : *list) {
        n::ExecutionGroupSite site;
        const auto* object = value.asObject();
        const auto* expression = value.find("condition");
        const auto* holdExceptions = value.find("holdBreakpointExceptions");
        if (holdExceptions && !Boolean(holdExceptions, site.holdBreakpointExceptions))
            throw std::invalid_argument("holdBreakpointExceptions requires a boolean for this explicit process session");
        if (!object || !UInt(value.find("pid"), site.pid) || !site.pid ||
            !Number(value.find("creationFileTime"), site.creationFileTime))
            throw std::invalid_argument("Each site requires numeric pid and canonical decimal-string creationFileTime");
        if (const auto* observation = value.find("observationOnly"))
        {
            // 正式纯观察站点只接受强进程身份；不让条件/地址/冷态字段夹带执行能力。
            if (object->size() != 3 + (holdExceptions ? 1 : 0) || !Boolean(observation, site.observationOnly) || !site.observationOnly)
                throw std::invalid_argument("Observation site requires pid, creationFileTime, observationOnly:true and optional holdBreakpointExceptions");
            result.push_back(std::move(site));
            continue;
        }
        const auto* address = value.find("address");
        const auto* rva = value.find("rva");
        const auto* name = value.find("exactExport");
        const auto* imageHash = value.find("imageSha256"); // 可选输入约束独立于模块定位和条件。
        const auto* definition = value.find("definitionId"); // 只标识冻结RVA定义；实际配置由本轮sample提供。
        const auto* imageWrites = value.find("imageWritePages"); // 显式区分同一地址表单的映像写前与私有NX用途。
        const std::size_t expected = 4 + (expression ? 1 : 0) + (imageHash ? 1 : 0) + (definition ? 1 : 0) + (imageWrites ? 1 : 0) + (holdExceptions ? 1 : 0);
        if (object->size() != expected) throw std::invalid_argument("Site has unknown or missing fields");
        if (imageWrites && !Boolean(imageWrites, site.imageWritePages))
        {
            throw std::invalid_argument("imageWritePages requires a boolean on an address/rangeBytes site");
        }
        if (address) {
            if (rva || name || imageHash || definition || value.find("module") || !Number(address, site.address) || !Number(value.find("rangeBytes"), site.rangeBytes, true))
                throw std::invalid_argument("Private site requires decimal-string address and rangeBytes only");
            // 映像页写与私有范围复用原owner；先核对整页参数，映像及保护身份仍由原附加准入读取。
            if (site.imageWritePages && (!site.rangeBytes || site.address % 4096 || site.rangeBytes % 4096 ||
                site.address > UINT64_MAX - site.rangeBytes))
            {
                throw std::invalid_argument("Image write site requires a nonempty 4-KiB-aligned address/rangeBytes span");
            }
        } else {
            if (imageWrites)
            {
                throw std::invalid_argument("imageWritePages is only accepted on an address/rangeBytes site");
            }
            std::string module;
            std::uint32_t offset = 0;
            if (!String(value.find("module"), module, 32768) || (rva != nullptr) == (name != nullptr) ||
                (rva && (!UInt(rva, offset) || !offset)) || (name && !String(name, site.exactExport)))
                throw std::invalid_argument("Image site requires absolute module and exactly one numeric rva or exactExport");
            site.modulePath = Wide(module);
            if (rva) site.rva = offset;
            if (definition && (!rva || !String(definition, site.definitionId, 36) ||
                !Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(site.definitionId)))
            {
                throw std::invalid_argument("definitionId requires a canonical UUID and module+rva site");
            }
            if (imageHash)
            {
                std::string hash; // 请求中的规范小写SHA256，不读取本地同名路径补值。
                if (!String(imageHash, hash, 64) || hash.size() != 64 ||
                    hash.find_first_not_of("0123456789abcdef") != std::string::npos)
                {
                    throw std::invalid_argument("imageSha256 requires 64 lowercase hexadecimal characters for an image site");
                }
                site.imageSha256 = std::move(hash);
            }
        }
        if (expression) {
            std::string source;
            if (!String(expression, source, Ksword::BehaviorAnalysis::Rules::MaxPredicateExpressionBytes))
                throw std::invalid_argument("condition must be a nonempty expression of at most 8192 UTF-8 bytes");
            site.conditionSource = Wide(source);
            auto prepared = n::PrepareDataWatchCondition(site.conditionSource);
            if (prepared.diagnostic) throw std::invalid_argument(std::string("condition: ") + prepared.diagnostic +
                (prepared.location ? " at UTF-8 byte " + std::to_string(prepared.location->offset) : ""));
            site.condition = std::move(prepared.predicate);
        }
        result.push_back(std::move(site));
    }
    return result;
}

JsonValue StopToken(const n::NativeControlResult& state)
{
    JsonArray threads;
    for (const auto& t : state.frozenThreads) threads.push_back(V::makeObject({{"identity", Thread(t.identity)},
        {"tid", V::makeUInt(t.tid)}, {"creationFileTime", Count(t.creationTime)}}));
    V group = V::makeNull(), responsibility = V::makeNull(), pending = V::makeNull();
    if (state.group) {
        const auto& g = *state.group;
        JsonArray members, incidental;
        for (const auto& m : g.members) members.push_back(V::makeObject({{"threadId", Text(m.threadId)},
            {"state", V::makeUInt(static_cast<unsigned>(m.state))}, {"stopId", m.stopId ? Text(*m.stopId) : V::makeNull()},
            {"evidence", V::makeUInt(static_cast<unsigned>(m.evidence))}}));
        for (const auto& id : g.incidentalThreadIds) incidental.push_back(Text(id));
        group = V::makeObject({{"sampleId", Text(g.sampleId)}, {"sessionId", Text(g.sessionId)}, {"epoch", Text(g.epoch)},
            {"groupId", Text(g.groupId)}, {"stateRevision", Count(g.stateRevision)}, {"membershipRevision", Count(g.membershipRevision)},
            {"membershipSha256", Text(g.membershipSha256)}, {"state", V::makeUInt(static_cast<unsigned>(g.state))},
            {"origin", g.origin ? V::makeObject({{"threadId", Text(g.origin->threadId)},
                {"phase", V::makeUInt(static_cast<unsigned>(g.origin->phase))}, {"hold", V::makeUInt(static_cast<unsigned>(g.origin->hold))}}) : V::makeNull()},
            {"members", V::makeArray(std::move(members))}, {"incidentalQuality", V::makeUInt(static_cast<unsigned>(g.incidentalQuality))},
            {"incidentalThreadIds", V::makeArray(std::move(incidental))}, {"historical", V::makeBool(g.historical)},
            {"nativeEventState", g.nativeEventState ? V::makeUInt(static_cast<unsigned>(*g.nativeEventState)) : V::makeNull()}});
    }
    if (state.responsibility) {
        const auto& r = *state.responsibility;
        responsibility = V::makeObject({{"groupId", Text(r.groupId)}, {"event", Event(r.event)},
            {"actualEventThread", Thread(r.actualEventThread)}, {"stopId", Text(r.stopId)},
            {"state", V::makeUInt(static_cast<unsigned>(r.state))}, {"lastRequestId", r.lastRequestId ? Text(*r.lastRequestId) : V::makeNull()}});
    }
    if (state.pending) {
        pending = PendingEvent(*state.pending);
    }
    V binding = V::makeNull();
    if (state.breakpoint) {
        JsonArray ranges;
        JsonArray entryBytes; // 精确映像转换的冻结入口字节，必须随控制票据往返以通过原绑定核对。
        for (const auto byte : state.breakpoint->imageEntryBytes)
        {
            entryBytes.push_back(V::makeUInt(byte));
        }
        for (const auto& range : state.breakpoint->executionRanges)
        {
            JsonObject fields{{"base", Count(range.base)}, {"bytes", Count(range.bytes)},
                {"allocationBase", Count(range.allocationBase)}};
            if (range.memoryType)
            {
                fields.emplace_back("memoryType", V::makeUInt(range.memoryType)); // 0只保留旧缺字段语义，不发布成已知类型。
            }
            if (range.mappingGeneration) fields.emplace_back("mappingGeneration", Count(range.mappingGeneration));
            if (range.imageEntry)
            {
                JsonArray bytes;
                for (const auto byte : range.imageEntryBytes) bytes.push_back(V::makeUInt(byte));
                fields.emplace_back("imageEntry", Count(range.imageEntry));
                fields.emplace_back("imageRevision", Count(range.imageRevision));
                fields.emplace_back("imageEntryBytes", V::makeArray(std::move(bytes)));
            }
            if (!range.siteRequestId.empty()) fields.emplace_back("scope", V::makeObject({
                {"requestId", Text(range.siteRequestId)}, {"tid", V::makeUInt(range.monitoredTid)},
                {"threadCreation", Count(range.monitoredThreadCreation)}, {"imageSha256", range.imageSha256.empty() ? V::makeNull() : Text(range.imageSha256)},
                {"loadEvent", Count(range.imageLoadEventSerial)}, {"createEvent", Count(range.threadEntryEventSerial)},
                {"threadEntry", V::makeBool(range.automaticThreadEntry)}, {"mappingGeneration", Count(range.mappingGeneration)}}));
            ranges.push_back(V::makeObject(std::move(fields)));
        }
        JsonObject fields{{"requestId", Text(state.breakpoint->requestId)}, {"state", V::makeUInt(static_cast<unsigned>(state.breakpoint->state))},
            {"address", Count(state.breakpoint->address)}, {"rangeBytes", Count(state.breakpoint->rangeBytes)},
            {"writeWatchBytes", V::makeUInt(state.breakpoint->writeWatchBytes)},
            {"pointerExportAddress", Count(state.breakpoint->pointerExportAddress)},
            {"explicitPrivateAddress", V::makeBool(state.breakpoint->explicitPrivateAddress)},
            {"executePointerExport", V::makeBool(state.breakpoint->executePointerExport)},
            {"imageSha256", state.breakpoint->imageSha256 ? Text(*state.breakpoint->imageSha256) : V::makeNull()},
            {"waitingForModule", V::makeBool(state.breakpoint->waitingForModule)}, // 原owner真实等待状态，不能从零地址推断。
            {"imageWritePages", V::makeBool(state.breakpoint->imageWritePages)},
            {"retainedImageWriteWatch", Ksword::BehaviorAnalysis::NativeImageWriteWatchDocument(state.breakpoint->retainedImageWriteWatch)},
            {"imageWrite", Ksword::BehaviorAnalysis::NativeImageWriteObservationDocument(state.breakpoint->imageWrite)},
            {"explicitImageAddress", V::makeBool(state.breakpoint->explicitImageAddress)},
            {"imageBindingRevision", Count(state.breakpoint->imageBindingRevision)},
            {"imageEntryBytes", V::makeArray(std::move(entryBytes))},
            {"executionRanges", V::makeArray(std::move(ranges))}};
        if (state.breakpoint->memoryType)
        {
            fields.emplace_back("memoryType", V::makeUInt(state.breakpoint->memoryType)); // 真实type独立于explicitPrivateAddress旧入口名。
        }
        if (state.breakpoint->independentImageEntry) fields.emplace_back("independentEntry", V::makeObject({
            {"tid", V::makeUInt(state.breakpoint->monitoredTid)}, {"threadCreation", Count(state.breakpoint->monitoredThreadCreation)}}));
        binding = V::makeObject(std::move(fields));
    }
    V pause = V::makeNull(); // 主动暂停回执保留原owner和pause/N，ManualPause继续仍须完整事件与停止组。
    V threadCreate = V::makeNull();
    if (state.debugThreadEntry) {
        const auto& source = *state.debugThreadEntry;
        V relationship = V::makeNull();
        if (source.establishedRelationship) {
            const auto& boundary = *source.establishedRelationship;
            relationship = V::makeObject({{"event", Event(boundary.event)},
                {"thread", V::makeObject({{"identity", Thread(boundary.thread.identity)}, {"tid", V::makeUInt(boundary.thread.tid)},
                    {"creationFileTime", Count(boundary.thread.creationTime)}})},
                {"completion", V::makeUInt(static_cast<unsigned>(boundary.completion))}});
        }
        threadCreate = V::makeObject({{"event", Event(source.event)},
            {"thread", V::makeObject({{"identity", Thread(source.thread.identity)}, {"tid", V::makeUInt(source.thread.tid)},
                {"creationFileTime", Count(source.thread.creationTime)}})},
            {"reportedStartAddress", Count(source.reportedStartAddress)}, {"establishedRelationship", std::move(relationship)}});
    }
    if (state.armedPause)
    {
        const auto& p = *state.armedPause; // 不是按旧stop补齐身份，全部取自原owner显示回执。
        pause = V::makeObject({{"owner", Owner(p.owner)}, {"requestId", Text(p.request.requestId)},
            {"pid", V::makeUInt(p.request.pid)}, {"creationFileTime", Count(p.request.processCreationTime)},
            {"authorized", V::makeBool(p.request.explicitlyAuthorized)},
            {"disposition", V::makeUInt(static_cast<unsigned>(p.request.disposition))},
            {"state", V::makeUInt(static_cast<unsigned>(p.state))},
            {"groupId", p.groupId ? Text(*p.groupId) : V::makeNull()},
            {"event", p.event ? Event(*p.event) : V::makeNull()}});
    }
    return V::makeObject({{"pid", V::makeUInt(state.pid)}, {"creationFileTime", Count(state.processCreationTime)},
        {"processInstanceId", Text(state.processInstanceId)}, {"status", V::makeUInt(static_cast<unsigned>(state.status))},
        {"group", std::move(group)}, {"responsibility", std::move(responsibility)}, {"pending", std::move(pending)},
        {"frozenThreads", V::makeArray(std::move(threads))}, {"stepRequest", state.step ? StepRequest(state.step->request) : V::makeNull()},
        {"stepState", state.step ? V::makeUInt(static_cast<unsigned>(state.step->state)) : V::makeNull()},
        {"attached", V::makeBool(state.attached)}, {"clean", V::makeBool(state.clean)},
        {"stopReason", V::makeUInt(static_cast<unsigned>(state.stopReason))}, {"armedPause", std::move(pause)}, {"breakpoint", std::move(binding)},
        {"debugThreadEntry", std::move(threadCreate)},
        {"hit", state.breakpointHit ? V::makeObject({{"address", Count(state.breakpointHit->address)},
            {"dataChange", state.breakpointHit->dataChange ? V::makeObject({
                {"watchedBytes", V::makeUInt(state.breakpointHit->dataChange->watchedBytes)},
                {"changedByteMask", V::makeUInt(state.breakpointHit->dataChange->changedByteMask)},
                {"enrolledAfterStop", Count(state.breakpointHit->dataChange->enrolledAfterStop)}}) : V::makeNull()}}) : V::makeNull()},
        {"stepObservedEvent", state.step && state.step->observedEvent ? Event(*state.step->observedEvent) : V::makeNull()},
        {"stepStopGroupId", state.step && state.step->stopGroupId ? Text(*state.step->stopGroupId) : V::makeNull()},
        {"lastUnhandledException", state.lastUnhandledException ? PendingEvent(*state.lastUnhandledException) : V::makeNull()}});
}

bool ParseStopToken(const V& token, n::NativeControlResult& state)
{
    state = {};
    const auto* threadCreate = token.find("debugThreadEntry"); // 旧票据仍为19字段；新typed停点必须自带完整来源。
    if (!Shape(token, threadCreate ? 20 : 19) || !UInt(token.find("pid"), state.pid) || !state.pid ||
        !Number(token.find("creationFileTime"), state.processCreationTime) || !String(token.find("processInstanceId"), state.processInstanceId) ||
        !Enum(token.find("status"), state.status, 9) || !Boolean(token.find("attached"), state.attached) ||
        !Boolean(token.find("clean"), state.clean) || !Enum(token.find("stopReason"), state.stopReason, 5)) return false;
    if (threadCreate && !Optional(threadCreate, state.debugThreadEntry, [](const V* value, n::NativeDebugThreadEntry& source) {
        const auto* thread = value->find("thread");
        const auto* relationship = value->find("establishedRelationship");
        if (relationship && !Optional(relationship, source.establishedRelationship, [](const V* boundary, n::NativeDebugRelationshipBoundary& result) {
            const auto* member = boundary->find("thread");
            return Shape(*boundary, 3) && EventValue(boundary->find("event"), result.event) && member && Shape(*member, 3) &&
                ThreadValue(member->find("identity"), result.thread.identity) && UInt(member->find("tid"), result.thread.tid) &&
                result.thread.tid && Number(member->find("creationFileTime"), result.thread.creationTime) &&
                Enum(boundary->find("completion"), result.completion, 3) && static_cast<unsigned>(result.completion) >= 1;
        })) return false;
        return Shape(*value, relationship ? 4 : 3) && EventValue(value->find("event"), source.event) && thread && Shape(*thread, 3) &&
            ThreadValue(thread->find("identity"), source.thread.identity) && UInt(thread->find("tid"), source.thread.tid) &&
            source.thread.tid && Number(thread->find("creationFileTime"), source.thread.creationTime) &&
            Number(value->find("reportedStartAddress"), source.reportedStartAddress, true);
    })) return false;
    if ((state.stopReason == n::NativeStopReason::DebugThreadCreate) != state.debugThreadEntry.has_value()) return false;
    if (!Optional(token.find("armedPause"), state.armedPause, [](const V* v, n::NativeArmedPauseReceipt& p)
    {
        // 精确校验原暂停请求及事件；拒绝缺字段、外来owner和越界枚举，不从当前现场补值。
        return Shape(*v, 9) && OwnerValue(v->find("owner"), p.owner) && String(v->find("requestId"), p.request.requestId) &&
            UInt(v->find("pid"), p.request.pid) && p.request.pid && Number(v->find("creationFileTime"), p.request.processCreationTime) &&
            Boolean(v->find("authorized"), p.request.explicitlyAuthorized) && Enum(v->find("disposition"), p.request.disposition, 1) &&
            Enum(v->find("state"), p.state, 6) && Optional(v->find("groupId"), p.groupId, [](const V* x, std::string& s) { return String(x, s); }) &&
            Optional(v->find("event"), p.event, EventValue);
    })) return false;
    if (!Optional(token.find("group"), state.group, [](const V* v, n::StopGroupSnapshot& g) {
        if (!Shape(*v, 14) || !String(v->find("sampleId"), g.sampleId) || !String(v->find("sessionId"), g.sessionId) ||
            !String(v->find("epoch"), g.epoch) || !String(v->find("groupId"), g.groupId) || !Number(v->find("stateRevision"), g.stateRevision) ||
            !Number(v->find("membershipRevision"), g.membershipRevision) || !String(v->find("membershipSha256"), g.membershipSha256) ||
            !Enum(v->find("state"), g.state, 9) || !Enum(v->find("incidentalQuality"), g.incidentalQuality, 2) ||
            !Boolean(v->find("historical"), g.historical)) return false;
        if (!Optional(v->find("origin"), g.origin, [](const V* x, n::OriginSnapshot& o) {
            return Shape(*x, 3) && String(x->find("threadId"), o.threadId) && Enum(x->find("phase"), o.phase, 3) && Enum(x->find("hold"), o.hold, 4);
        }) || !Optional(v->find("nativeEventState"), g.nativeEventState, [](const V* x, n::EventState& e) { return Enum(x, e, 5); })) return false;
        const auto* members = v->find("members");
        const auto* incidental = v->find("incidentalThreadIds");
        if (!members || !members->asArray() || !incidental || !incidental->asArray()) return false;
        for (const auto& x : *members->asArray()) {
            n::MemberSnapshot m{};
            if (!Shape(x, 4) || !String(x.find("threadId"), m.threadId) || !Enum(x.find("state"), m.state, 7) ||
                !Enum(x.find("evidence"), m.evidence, 4) || !Optional(x.find("stopId"), m.stopId,
                    [](const V* y, std::string& s) { return String(y, s); })) return false;
            g.members.push_back(std::move(m));
        }
        for (const auto& x : *incidental->asArray()) { std::string id; if (!String(&x, id)) return false; g.incidentalThreadIds.push_back(std::move(id)); }
        return true;
    })) return false;
    if (!Optional(token.find("responsibility"), state.responsibility, [](const V* v, n::EventResponsibility& r) {
        return Shape(*v, 6) && String(v->find("groupId"), r.groupId) && EventValue(v->find("event"), r.event) &&
            ThreadValue(v->find("actualEventThread"), r.actualEventThread) && String(v->find("stopId"), r.stopId) &&
            Enum(v->find("state"), r.state, 5) && Optional(v->find("lastRequestId"), r.lastRequestId,
                [](const V* x, std::string& s) { return String(x, s); });
    })) return false;
    if (!Optional(token.find("pending"), state.pending, PendingEventValue) ||
        !Optional(token.find("lastUnhandledException"), state.lastUnhandledException, PendingEventValue)) return false;
    const auto* threads = token.find("frozenThreads");
    if (!threads || !threads->asArray()) return false;
    for (const auto& x : *threads->asArray()) {
        n::NativeFrozenThread t;
        if (!Shape(x, 3) || !ThreadValue(x.find("identity"), t.identity) || !UInt(x.find("tid"), t.tid) ||
            !Number(x.find("creationFileTime"), t.creationTime)) return false;
        state.frozenThreads.push_back(std::move(t));
    }
    const auto* step = token.find("stepRequest");
    if (!step) return false;
    if (!step->isNull()) {
        n::NativeStepReceipt receipt;
        if (!StepValue(step, receipt.request) || !Enum(token.find("stepState"), receipt.state,
                static_cast<unsigned>(n::NativeStepState::IterationObserved)) ||
            !Optional(token.find("stepObservedEvent"), receipt.observedEvent, EventValue) ||
            !Optional(token.find("stepStopGroupId"), receipt.stopGroupId, [](const V* x, std::string& s) { return String(x, s); })) return false;
        state.step = std::move(receipt);
    } else if (!token.find("stepState") || !token.find("stepState")->isNull() ||
        !token.find("stepObservedEvent") || !token.find("stepObservedEvent")->isNull() ||
        !token.find("stepStopGroupId") || !token.find("stepStopGroupId")->isNull()) return false;
    if (!Optional(token.find("breakpoint"), state.breakpoint, [&state](const V* v, n::NativeBreakpointBinding& b) {
        // 新票据回传绑定用途和转换基线；旧票据仍可读，但缺值不会从当前会话补造。
        const auto* independent = v->find("independentEntry");
        const auto* hash = v->find("imageSha256"); // 可选的既有实测映像摘要字段。
        const auto* waiting = v->find("waitingForModule"); // 新增独立报告位，不授予控制资格。
        const auto* imageWrites = v->find("imageWritePages"); // 映像写前页与私有NX页不能互换控制票据。
        const auto* retainedWatch = v->find("retainedImageWriteWatch");
        const auto* imageWrite = v->find("imageWrite"); // 同事件写观察随票据往返，转换后仍保留原义。
        const auto* explicitImage = v->find("explicitImageAddress"); // 以下三项共同保存原精确映像转换基线。
        const auto* imageRevision = v->find("imageBindingRevision");
        const auto* entryBytes = v->find("imageEntryBytes");
        const auto* width = v->find("writeWatchBytes");
        const auto* pointer = v->find("pointerExportAddress");
        const auto* privateAddress = v->find("explicitPrivateAddress");
        const auto* executePointer = v->find("executePointerExport");
        const auto* memoryType = v->find("memoryType"); // 可缺以兼容旧票据；显式0、未知类型和非UInt均拒绝。
        const auto fields = std::size_t{5} + (hash ? 1 : 0) + (waiting ? 1 : 0) +
            (imageWrites ? 1 : 0) + (imageWrite ? 1 : 0) + (explicitImage ? 1 : 0) + (imageRevision ? 1 : 0) + (entryBytes ? 1 : 0) +
            (width ? 1 : 0) + (pointer ? 1 : 0) + (privateAddress ? 1 : 0) + (executePointer ? 1 : 0) + (memoryType ? 1 : 0) +
            (retainedWatch ? 1 : 0) + (independent ? 1 : 0);
        if (!Shape(*v, fields) || (waiting && !Boolean(waiting, b.waitingForModule)) ||
            (retainedWatch && !Ksword::BehaviorAnalysis::ReadNativeImageWriteWatchDocument(*retainedWatch, b.retainedImageWriteWatch)) ||
            (memoryType && !MemoryType(memoryType, b.memoryType)) ||
            (width && (!UInt(width, b.writeWatchBytes, 8) || (b.writeWatchBytes && b.writeWatchBytes != 1 &&
                b.writeWatchBytes != 2 && b.writeWatchBytes != 4 && b.writeWatchBytes != 8))) ||
            (pointer && !Number(pointer, b.pointerExportAddress, true)) ||
            (privateAddress && !Boolean(privateAddress, b.explicitPrivateAddress)) ||
            (executePointer && !Boolean(executePointer, b.executePointerExport)) ||
            (imageWrites && !Boolean(imageWrites, b.imageWritePages)) ||
            !String(v->find("requestId"), b.requestId) || !Enum(v->find("state"), b.state, 6) || !Number(v->find("address"), b.address, true) ||
            !Number(v->find("rangeBytes"), b.rangeBytes, true)) return false;
        if (independent) {
            if (!Shape(*independent, 2) || !UInt(independent->find("tid"), b.monitoredTid) || !b.monitoredTid ||
                !Number(independent->find("threadCreation"), b.monitoredThreadCreation)) return false;
            b.independentImageEntry = true;
        }
        if (imageWrite && !Optional(imageWrite, b.imageWrite, [&state](const V* value, n::NativeImageWriteObservation& write) {
            const auto* protection = value->find("protection");
            const auto* layout = value->find("layout");
            const auto* analysis = value->find("storeAnalysis");
            const auto* diagnostic = value->find("decodeEvidence");
            const auto* rangeContent = value->find("rangeContent");
            if ((bool(layout) != bool(analysis)) ||
                !Shape(*value, 12 + (protection ? 1 : 0) + (layout ? 2 : 0) + (diagnostic ? 1 : 0) + (rangeContent ? 1 : 0)) ||
                !Number(value->find("sequence"), write.sequence) ||
                !Number(value->find("instructionAddress"), write.instructionAddress) ||
                !Number(value->find("faultAddress"), write.faultAddress) || !UInt(value->find("tid"), write.tid) || !write.tid ||
                !Number(value->find("threadCreationFileTime"), write.threadCreation) ||
                !Boolean(value->find("advanceSupported"), write.advanceSupported) ||
                !Boolean(value->find("completed"), write.completed) || !UInt(value->find("decodeError"), write.decodeError)) return false;
            const auto* address = value->find("writeAddress");
            if (!address || (!address->isNull() && !Number(address, write.writeAddress))) return false;
            const auto bytes = [](const V* input, std::vector<std::uint8_t>& output) {
                if (!input) return false;
                if (input->isNull()) return true;
                if (!input->asArray() || !n::NativeImageWriteWidth(input->asArray()->size())) return false;
                for (const auto& item : *input->asArray()) {
                    std::uint32_t byte = 0;
                    if (!UInt(&item, byte, 255)) return false;
                    output.push_back(static_cast<std::uint8_t>(byte));
                }
                return true;
            };
            if (!bytes(value->find("before"), write.before) || !bytes(value->find("after"), write.after)) return false;
            const auto* width = value->find("writeBytes");
            if (!width) return false;
            if (!Ksword::BehaviorAnalysis::ReadNativeImageWriteDecodeEvidenceDocument(diagnostic, write)) return false;
            const auto extension = [&]() {
                if (!Ksword::BehaviorAnalysis::ReadNativeImageRangeContentDocument(rangeContent, write)) return false;
                if (!layout) return true; // 旧票据保持原义；新字段成对读取，不从活owner补值。
                if (!Ksword::BehaviorAnalysis::ReadNativeImageWriteLayoutDocument(*layout, write.layout)) return false;
                const auto allocation = write.layout ? write.layout->allocationBase :
                    (write.protection && write.protection->pageCount ? write.protection->pages[0].allocationBase : 0);
                const auto serial = state.pending ? state.pending->event.serial :
                    (write.layout ? write.layout->writeEventSerial :
                        (write.protection ? write.protection->writeEventSerial : 0));
                return Ksword::BehaviorAnalysis::ValidateNativeImageStoreExtension(*value, allocation, serial, state.pid);
            };
            if (!write.advanceSupported)
                return address->isNull() && width->isNull() && !write.completed && write.decodeError && write.before.empty() && write.after.empty() &&
                    (!protection || protection->isNull()) && extension();
            std::uint64_t count = 0;
            return Number(width, count) && count == write.before.size() && n::NativeImageWriteWidth(count) &&
                write.writeAddress && write.writeAddress <= UINT64_MAX - (count - 1) && !write.decodeError &&
                write.faultAddress >= write.writeAddress && write.faultAddress - write.writeAddress < count &&
                (write.completed ? write.after.size() == count : write.after.empty()) &&
                Ksword::BehaviorAnalysis::ReadNativeImageWriteProtectionDocument(protection, write.sequence, write.tid,
                    write.threadCreation, write.writeAddress, static_cast<std::uint32_t>(count), write.protection) &&
                (!write.protection || write.protection->pid == state.pid) && extension();
        })) return false;
        if (explicitImage || imageRevision || entryBytes)
        {
            if (!Boolean(explicitImage, b.explicitImageAddress) || !Number(imageRevision, b.imageBindingRevision, true) ||
                !entryBytes || !entryBytes->asArray() || entryBytes->asArray()->size() > 16)
            {
                return false;
            }
            for (const auto& value : *entryBytes->asArray())
            {
                std::uint32_t byte = 0; // 每个原字节保留UInt形状，不允许截断、负数或字符串替代。
                if (!UInt(&value, byte, 255)) return false;
                b.imageEntryBytes.push_back(static_cast<std::uint8_t>(byte));
            }
            if ((b.explicitImageAddress && !b.imageBindingRevision) ||
                b.explicitImageAddress != !b.imageEntryBytes.empty() ||
                (b.imageWritePages && b.explicitImageAddress && !b.retainedImageWriteWatch))
            {
                return false;
            }
        }
        if (hash && !hash->isNull())
        {
            std::string observed; // 票据携带实测值；不从当前owner补造历史显示字段。
            if (!String(hash, observed, 64) || observed.size() != 64 ||
                observed.find_first_not_of("0123456789abcdef") != std::string::npos)
            {
                return false;
            }
            b.imageSha256 = std::move(observed);
        }
        const auto* ranges = v->find("executionRanges");
        if (!ranges || !ranges->asArray()) return false;
        std::uint64_t rangeImageRevision = 0;
        for (const auto& x : *ranges->asArray()) {
            n::NativeExecutionRange r;
            const bool imageRange = x.find("imageEntry") || x.find("imageRevision") || x.find("imageEntryBytes");
            const auto* scope = x.find("scope");
            const auto* rangeMemoryType = x.find("memoryType"); // 每段独立保留真实类型，不能借主绑定类型填旧字段。
            const auto* generation = x.find("mappingGeneration");
            if (!Shape(x, (imageRange ? 6 : 3) + (rangeMemoryType ? 1 : 0) + (scope ? 1 : 0) + (generation ? 1 : 0)) ||
                (generation && !Number(generation, r.mappingGeneration)) ||
                (rangeMemoryType && !MemoryType(rangeMemoryType, r.memoryType)) ||
                !Number(x.find("base"), r.base) || !Number(x.find("bytes"), r.bytes) ||
                !Number(x.find("allocationBase"), r.allocationBase, true)) return false;
            if (imageRange)
            {
                const auto* entry = x.find("imageEntryBytes");
                if (b.imageWritePages || r.base % 4096 || r.bytes % 4096 || r.bytes > UINT64_MAX - r.base ||
                    !r.allocationBase || r.allocationBase > r.base || !Number(x.find("imageEntry"), r.imageEntry) ||
                    !Number(x.find("imageRevision"), r.imageRevision) || r.imageEntry < r.base ||
                    r.imageEntry - r.base >= r.bytes || !entry || !entry->asArray() ||
                    entry->asArray()->empty() || entry->asArray()->size() > 16 ||
                    r.imageEntry > UINT64_MAX - (entry->asArray()->size() - 1)) return false;
                for (const auto& value : *entry->asArray())
                {
                    std::uint32_t byte = 0;
                    if (!UInt(&value, byte, 255)) return false;
                    r.imageEntryBytes.push_back(static_cast<std::uint8_t>(byte));
                }
                if (r.imageRevision > rangeImageRevision) rangeImageRevision = r.imageRevision;
            }
            if (scope) {
                const auto* sha = scope->find("imageSha256");
                std::uint64_t scopeGeneration = 0;
                if (!imageRange || !Shape(*scope, 8) || !String(scope->find("requestId"), r.siteRequestId, 128) ||
                    !UInt(scope->find("tid"), r.monitoredTid) || !r.monitoredTid ||
                    !Number(scope->find("threadCreation"), r.monitoredThreadCreation) || !sha ||
                    (!sha->isNull() && (!String(sha, r.imageSha256, 64) || r.imageSha256.size() != 64 ||
                        r.imageSha256.find_first_not_of("0123456789abcdef") != std::string::npos)) ||
                    !Number(scope->find("loadEvent"), r.imageLoadEventSerial, true) ||
                    !Number(scope->find("createEvent"), r.threadEntryEventSerial, true) ||
                    !Boolean(scope->find("threadEntry"), r.automaticThreadEntry) ||
                    !Number(scope->find("mappingGeneration"), scopeGeneration) ||
                    (generation && r.mappingGeneration != scopeGeneration) ||
                    (r.automaticThreadEntry ? (!r.threadEntryEventSerial || r.imageLoadEventSerial || !r.imageSha256.empty()) :
                        (r.threadEntryEventSerial || !r.imageLoadEventSerial || r.imageSha256.empty()))) return false;
                r.mappingGeneration = scopeGeneration; // 旧scope票据本身已有原代次；新双处字段必须一致。
            }
            b.executionRanges.push_back(std::move(r));
        }
        // 追加映像入口保留原私有NX主绑定；其代次来自范围目录，不要求转换成单映像绑定。
        if (b.retainedImageWriteWatch && (!b.imageWritePages || !b.explicitImageAddress || b.rangeBytes || b.writeWatchBytes ||
            !b.imageBindingRevision || b.memoryType != MEM_IMAGE)) return false;
        if (b.independentImageEntry && (!b.explicitImageAddress || b.rangeBytes || b.imageWritePages || b.writeWatchBytes ||
            b.executionRanges.size() != 1 || b.executionRanges[0].siteRequestId != b.requestId ||
            b.executionRanges[0].monitoredTid != b.monitoredTid || b.executionRanges[0].monitoredThreadCreation != b.monitoredThreadCreation ||
            b.executionRanges[0].imageEntry != b.address)) return false;
        if (b.independentImageEntry) {
            b.mappingGeneration = b.executionRanges[0].mappingGeneration;
            b.mappingRange = {b.executionRanges[0].base, b.executionRanges[0].bytes};
            b.mappingScope = n::NativeMappingDecisionScope::OwnerLocal; // 原票据逐range冻结值，不查询当前owner补代。
        }
        if (rangeImageRevision > b.imageBindingRevision ||
            (!b.explicitImageAddress && b.imageBindingRevision != rangeImageRevision)) return false;
        return true;
    }) || !Optional(token.find("hit"), state.breakpointHit, [](const V* v, n::NativeBreakpointHit& h) {
        const auto* change = v->find("dataChange");
        if (!Shape(*v, change ? 2 : 1) || !Number(v->find("address"), h.address)) return false;
        return !change || Optional(change, h.dataChange, [](const V* x, n::NativeDataChange& data) {
            return Shape(*x, 3) && UInt(x->find("watchedBytes"), data.watchedBytes, 8) && data.watchedBytes &&
                (data.watchedBytes == 1 || data.watchedBytes == 2 || data.watchedBytes == 4 || data.watchedBytes == 8) &&
                UInt(x->find("changedByteMask"), data.changedByteMask, (1u << data.watchedBytes) - 1) &&
                Number(x->find("enrolledAfterStop"), data.enrolledAfterStop, true);
        });
    })) return false;
    return true;
}

// 新表只包装原owner与完整控制值；不按PID从当前集合补充任何控制字段。
JsonValue SessionToken(const n::ExecutionGroupMember& member)
{
    return V::makeObject({{"owner", Owner(member.owner)}, {"control", StopToken(member.control)}});
}

JsonValue SessionToken(const n::ExecutionGroupSessionEntry& entry)
{
    return V::makeObject({{"owner", Owner(entry.owner)}, {"control", StopToken(entry.control)}});
}

bool ParseSessionToken(const V& token, n::ExecutionGroupSessionEntry& entry)
{
    entry = {}; // 原owner四字段与control完整形状都必须存在，失败不留下半份票据。
    const auto* state = token.find("control");
    return Shape(token, 2) && OwnerValue(token.find("owner"), entry.owner) && state && ParseStopToken(*state, entry.control);
}

std::string TokenText(const V& token)
{
    const auto json = Ksword::Evidence::WriteJson(token);
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(json.size() * 2);
    for (const unsigned char c : json) { result.push_back(digits[c >> 4]); result.push_back(digits[c & 15]); }
    return result;
}
bool ParseTokenText(std::string_view text, V& token)
{
    if (text.empty() || text.size() > 2 * kInputBytes || text.size() % 2) return false;
    std::string json;
    json.reserve(text.size() / 2);
    const auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int high = digit(text[i]), low = digit(text[i + 1]);
        if (high < 0 || low < 0) return false;
        json.push_back(static_cast<char>((high << 4) | low));
    }
    try { (void)Wide(json); } catch (...) { return false; }
    const auto parsed = Ksword::Evidence::ParseJson(json, Limits(kInputBytes));
    if (!parsed.ok()) return false;
    token = parsed.value;
    return true;
}

} // namespace ks::cli::behavior_analysis::execution_group
