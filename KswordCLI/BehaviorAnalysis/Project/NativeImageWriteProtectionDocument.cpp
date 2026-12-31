#include "NativeImageWriteProtectionDocument.h"
#include "../Control/NativeImageWriteInstruction.h"
#include <algorithm>
#include <initializer_list>
#include <string_view>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using V = Evidence::JsonValue;

bool Shape(const V& value, std::initializer_list<std::string_view> keys)
{
    const auto* fields = value.asObject();
    if (!fields || fields->size() != keys.size()) return false;
    for (const auto key : keys) if (!value.find(key)) return false;
    return true;
}

bool Number(const V* value, std::uint64_t& out)
{
    if (!value || !value->tryGetU64(out)) return false;
    if (value->type() == Evidence::JsonType::UInt) return true; // Existing small-integer records.
    std::string text;
    return value->tryGetString(text) && text == std::to_string(out);
}

V Wide(std::uint64_t value) { return V::makeString(std::to_string(value)); }

template<class T> bool Dword(const V* value, T& out)
{
    std::uint64_t number = 0;
    if (!value || value->type() != Evidence::JsonType::UInt || !Number(value, number) || number > MAXDWORD) return false;
    out = static_cast<T>(number);
    return true;
}

bool Boolean(const V* value, bool& out) { return value && value->tryGetBool(out); }
V Optional(const std::optional<DWORD>& value) { return value ? V::makeUInt(*value) : V::makeNull(); }

bool Optional(const V* value, std::optional<DWORD>& out)
{
    if (!value) return false;
    out.reset();
    if (value->isNull()) return true;
    DWORD number = 0;
    if (!Dword(value, number)) return false;
    out = number;
    return true;
}

V ChangeDocument(const n::NativeImageWriteProtectionChange& change)
{
    return V::makeObject({{"attempted", V::makeBool(change.attempted)},
        {"requested", V::makeUInt(change.requested)}, {"expectedBefore", V::makeUInt(change.expectedBefore)},
        {"observedBefore", Optional(change.observedBefore)}, {"nativeAttempted", V::makeBool(change.nativeAttempted)},
        {"nativeSucceeded", V::makeBool(change.nativeSucceeded)}, {"returnedPrevious", Optional(change.returnedPrevious)},
        {"observedAfter", Optional(change.observedAfter)}, {"nativeError", V::makeUInt(change.nativeError)},
        {"queryError", V::makeUInt(change.queryError)}, {"error", V::makeUInt(change.error)},
        {"verified", V::makeBool(change.verified)}});
}

bool ReadChange(const V* value, n::NativeImageWriteProtectionChange& out, bool restoration = false)
{
    if (!value || !Shape(*value, {"attempted", "requested", "expectedBefore", "observedBefore",
        "nativeAttempted", "nativeSucceeded", "returnedPrevious", "observedAfter", "nativeError", "queryError", "error", "verified"}) ||
        !Boolean(value->find("attempted"), out.attempted) || !Dword(value->find("requested"), out.requested) ||
        !Dword(value->find("expectedBefore"), out.expectedBefore) || !Optional(value->find("observedBefore"), out.observedBefore) ||
        !Boolean(value->find("nativeAttempted"), out.nativeAttempted) || !Boolean(value->find("nativeSucceeded"), out.nativeSucceeded) ||
        !Optional(value->find("returnedPrevious"), out.returnedPrevious) || !Optional(value->find("observedAfter"), out.observedAfter) ||
        !Dword(value->find("nativeError"), out.nativeError) || !Dword(value->find("queryError"), out.queryError) ||
        !Dword(value->find("error"), out.error) || !Boolean(value->find("verified"), out.verified)) return false;
    if (!out.attempted) return !out.requested && !out.expectedBefore && !out.observedBefore && !out.nativeAttempted &&
        !out.nativeSucceeded && !out.returnedPrevious && !out.observedAfter && !out.nativeError && !out.queryError && !out.error && !out.verified;
    if (!out.requested || !out.expectedBefore || (out.nativeSucceeded && (!out.nativeAttempted || out.nativeError)) ||
        out.returnedPrevious.has_value() != out.nativeSucceeded || (!out.nativeAttempted && out.nativeError) ||
        (out.nativeAttempted && !out.nativeSucceeded && !out.nativeError)) return false;
    // 保留真实失败/部分回执；只有原verified为真时才要求成功回读与请求相容。
    if (!out.verified) return true;
    if (out.error || out.nativeError || out.queryError || !out.observedBefore || !out.observedAfter ||
        (!restoration && *out.observedBefore != out.expectedBefore &&
            !n::NativeImageCopyProtectionTransition(out.expectedBefore, *out.observedBefore)) ||
        !n::NativeImageProtectionRequestMatches(out.requested, *out.observedAfter)) return false;
    return out.nativeSucceeded ? *out.returnedPrevious == *out.observedBefore :
        (!out.nativeAttempted && *out.observedBefore == out.requested && *out.observedAfter == out.requested);
}

V ApplicationProtectionDocument(const std::optional<n::NativeImageWriteApplicationProtection>& fact)
{
    if (!fact) return V::makeNull();
    return V::makeObject({{"operationId", Wide(fact->operationId)}, {"eventSerial", Wide(fact->eventSerial)},
        {"requested", V::makeUInt(fact->requested)}, {"observed", V::makeUInt(fact->observed)}});
}

bool ReadApplicationProtection(const V* document, std::optional<n::NativeImageWriteApplicationProtection>& out)
{
    out.reset();
    if (!document) return false;
    if (document->isNull()) return true;
    n::NativeImageWriteApplicationProtection fact;
    DWORD armed = 0;
    if (!Shape(*document, {"operationId", "eventSerial", "requested", "observed"}) ||
        !Number(document->find("operationId"), fact.operationId) || !fact.operationId ||
        !Number(document->find("eventSerial"), fact.eventSerial) || !fact.eventSerial ||
        !Dword(document->find("requested"), fact.requested) || !Dword(document->find("observed"), fact.observed) ||
        (!n::NativeImageWriteReadonlyProtection(fact.requested, armed) && fact.requested != PAGE_NOACCESS &&
            fact.requested != PAGE_READONLY && fact.requested != PAGE_EXECUTE && fact.requested != PAGE_EXECUTE_READ) ||
        !n::NativeImageProtectionRequestMatches(fact.requested, fact.observed)) return false;
    out = fact;
    return true;
}

const char* RestoreOutcome(const n::NativeImageWriteRestorePage& page)
{
    if (page.supersededBy) return "application-protection-superseded";
    if (page.processExited) return "process-exited";
    if (page.retired && page.applicationProtection && page.attempts.empty()) return "application-protection-observed";
    if (page.attempts.empty()) return "not-observed";
    const auto& attempt = page.attempts.back();
    if (attempt.wholePageFree && !page.responsibilityOutstanding) return "page-gone";
    if (attempt.conflict) return "conflict";
    if (n::NativeImageWriteRestoreExact(page)) return "exact-original";
    if (n::NativeImageWriteRestoreRequestMatched(page)) return "allowed-representation";
    return "not-restored";
}
} // namespace

Evidence::JsonValue NativeImageWriteProtectionDocument(const std::optional<n::NativeImageWriteProtectionObservation>& observation)
{
    if (!observation) return V::makeNull();
    const auto& fact = *observation;
    if (!fact.pageCount || fact.pageCount > fact.pages.size()) throw std::invalid_argument("image-write-protection-page-count");
    Evidence::JsonArray pages;
    for (std::size_t index = 0; index < fact.pageCount; ++index)
    {
        const auto& page = fact.pages[index];
        pages.push_back(V::makeObject({{"address", Wide(page.address)}, {"allocationBase", Wide(page.allocationBase)},
            {"mappingGeneration", Wide(page.mappingGeneration)}, {"memoryType", V::makeUInt(page.memoryType)},
            {"allocationProtection", V::makeUInt(page.allocationProtection)}, {"originalProtection", V::makeUInt(page.originalProtection)},
            {"armedProtection", V::makeUInt(page.armedProtection)}, {"open", ChangeDocument(page.open)}, {"rearm", ChangeDocument(page.rearm)}}));
    }
    return V::makeObject({{"kind", V::makeString("native-image-write-protection-v1")}, {"sequence", Wide(fact.sequence)},
        {"writeEventSerial", Wide(fact.writeEventSerial)}, {"pid", V::makeUInt(fact.pid)}, {"tid", V::makeUInt(fact.tid)},
        {"threadCreationFileTime", Wide(fact.threadCreation)}, {"writeAddress", Wide(fact.writeAddress)},
        {"writeBytes", V::makeUInt(fact.writeBytes)}, {"invalidated", V::makeBool(fact.invalidated)},
        {"pages", V::makeArray(std::move(pages))}});
}

bool ReadNativeImageWriteProtectionDocument(const V* document, std::uint64_t sequence, DWORD tid,
    std::uint64_t threadCreation, std::uint64_t address, std::uint32_t bytes,
    std::optional<n::NativeImageWriteProtectionObservation>& out)
{
    out.reset();
    if (!document || document->isNull()) return true; // 旧档缺失只表示没有此保护事实。
    n::NativeImageWriteProtectionObservation draft;
    std::string kind;
    if (!Shape(*document, {"kind", "sequence", "writeEventSerial", "pid", "tid", "threadCreationFileTime",
        "writeAddress", "writeBytes", "invalidated", "pages"}) || !document->find("kind")->tryGetString(kind) ||
        kind != "native-image-write-protection-v1" || !Number(document->find("sequence"), draft.sequence) ||
        !Number(document->find("writeEventSerial"), draft.writeEventSerial) || !draft.writeEventSerial ||
        !Dword(document->find("pid"), draft.pid) || !draft.pid || !Dword(document->find("tid"), draft.tid) ||
        !Number(document->find("threadCreationFileTime"), draft.threadCreation) ||
        !Number(document->find("writeAddress"), draft.writeAddress) || !Dword(document->find("writeBytes"), draft.writeBytes) ||
        !Boolean(document->find("invalidated"), draft.invalidated) || !sequence || !tid || !threadCreation || !address ||
        !n::NativeImageWriteWidth(bytes) || bytes - 1 > UINT64_MAX - address || draft.sequence != sequence || draft.tid != tid ||
        draft.threadCreation != threadCreation || draft.writeAddress != address || draft.writeBytes != bytes) return false;
    const auto first = address & ~std::uint64_t{4095};
    const auto last = (address + bytes - 1) & ~std::uint64_t{4095};
    const auto* pages = document->find("pages")->asArray();
    if (!pages || pages->size() != (first == last ? 1u : 2u)) return false;
    for (std::size_t index = 0; index < pages->size(); ++index)
    {
        const auto& item = (*pages)[index];
        auto& page = draft.pages[index];
        if (!Shape(item, {"address", "allocationBase", "mappingGeneration", "memoryType", "allocationProtection",
            "originalProtection", "armedProtection", "open", "rearm"}) || !Number(item.find("address"), page.address) ||
            page.address != (index ? last : first) || !Number(item.find("allocationBase"), page.allocationBase) ||
            !page.allocationBase || page.allocationBase > page.address || page.allocationBase % 4096 ||
            !Number(item.find("mappingGeneration"), page.mappingGeneration) || !Dword(item.find("memoryType"), page.memoryType) ||
            page.memoryType != MEM_IMAGE || !Dword(item.find("allocationProtection"), page.allocationProtection) ||
            !Dword(item.find("originalProtection"), page.originalProtection) || !Dword(item.find("armedProtection"), page.armedProtection) ||
            !ReadChange(item.find("open"), page.open) || !ReadChange(item.find("rearm"), page.rearm)) return false;
        if (!n::NativeImageWriteArmedProtection(page.originalProtection, page.armedProtection) ||
            (page.open.attempted && page.open.requested != page.originalProtection) ||
            (page.rearm.attempted && page.rearm.requested != page.armedProtection)) return false;
    }
    draft.pageCount = pages->size();
    out = std::move(draft);
    return true;
}

namespace {
V ProtectionCallDocument(const n::NativeImageWriteUnresolvedProtectionCall& call)
{
    return V::makeObject({{"base", Wide(call.base)}, {"bytes", Wide(call.bytes)}, {"operationId", Wide(call.operationId)},
        {"protection", V::makeUInt(call.protection)}, {"sourcePid", V::makeUInt(call.sourcePid)},
        {"sourceTid", V::makeUInt(call.sourceTid)}, {"sourceCreation", Wide(call.sourceCreation)},
        {"sourceThreadCreation", Wide(call.sourceThreadCreation)}, {"imageLoadSerial", Wide(call.imageLoadSerial)},
        {"mappingRevoked", V::makeBool(call.mappingRevoked)}});
}
bool ReadProtectionCall(const V& item, n::NativeImageWriteUnresolvedProtectionCall& call)
{
    return Shape(item, {"base", "bytes", "operationId", "protection", "sourcePid", "sourceTid", "sourceCreation",
        "sourceThreadCreation", "imageLoadSerial", "mappingRevoked"}) &&
        Number(item.find("base"), call.base) && call.base && !(call.base % 4096) &&
        Number(item.find("bytes"), call.bytes) && call.bytes && !(call.bytes % 4096) && call.bytes <= UINT64_MAX - call.base &&
        Number(item.find("operationId"), call.operationId) && call.operationId &&
        Dword(item.find("protection"), call.protection) && Dword(item.find("sourcePid"), call.sourcePid) && call.sourcePid &&
        Dword(item.find("sourceTid"), call.sourceTid) && call.sourceTid &&
        Number(item.find("sourceCreation"), call.sourceCreation) && call.sourceCreation &&
        Number(item.find("sourceThreadCreation"), call.sourceThreadCreation) && call.sourceThreadCreation &&
        Number(item.find("imageLoadSerial"), call.imageLoadSerial) && call.imageLoadSerial &&
        Boolean(item.find("mappingRevoked"), call.mappingRevoked);
}
}

V NativeImageWriteRestorationDocument(const std::optional<n::NativeImageWriteRestoration>& restoration)
{
    if (!restoration) return V::makeNull();
    const bool pending = !restoration->unresolvedProtectionCalls.empty();
    const bool empty = restoration->pages.empty();
    const bool transitions = empty || pending || std::any_of(restoration->pages.begin(), restoration->pages.end(), [](const auto& page) {
        return std::any_of(page.attempts.begin(), page.attempts.end(), [](const auto& attempt) { return attempt.blockedByProtectionCall.has_value(); });
    });
    const bool extended = transitions || std::any_of(restoration->pages.begin(), restoration->pages.end(), [](const auto& page) {
        return page.pageRecord || page.baselineRevision || page.retired || page.applicationProtection || page.supersededBy;
    });
    Evidence::JsonArray pages;
    bool complete = !restoration->receiptError && !pending;
    bool exact = complete && !empty, matched = exact;
    for (const auto& page : restoration->pages) {
        Evidence::JsonArray attempts;
        for (const auto& attempt : page.attempts) {
            Evidence::JsonObject fields{{"change", ChangeDocument(attempt.change)},
                {"beforeQueryError", V::makeUInt(attempt.beforeQueryError)},
                {"mappingQueryError", V::makeUInt(attempt.mappingQueryError)}, {"memoryState", Optional(attempt.memoryState)},
                {"wholePageFree", V::makeBool(attempt.wholePageFree)}, {"conflict", V::makeBool(attempt.conflict)},
                {"responsibilityOutstanding", V::makeBool(attempt.responsibilityOutstanding)}};
            if (transitions) fields.emplace_back("blockedByProtectionCall", attempt.blockedByProtectionCall ?
                ProtectionCallDocument(*attempt.blockedByProtectionCall) : V::makeNull());
            attempts.push_back(V::makeObject(std::move(fields)));
        }
        const bool pageExact = n::NativeImageWriteRestoreExact(page), pageMatched = n::NativeImageWriteRestoreRequestMatched(page);
        exact = exact && pageExact; matched = matched && pageMatched;
        complete = complete && !page.responsibilityOutstanding;
        auto row = V::makeObject({{"address", Wide(page.address)}, {"allocationBase", Wide(page.allocationBase)},
            {"mappingGeneration", Wide(page.mappingGeneration)}, {"memoryType", V::makeUInt(page.memoryType)},
            {"allocationProtection", V::makeUInt(page.allocationProtection)}, {"originalProtection", V::makeUInt(page.originalProtection)},
            {"armedProtection", V::makeUInt(page.armedProtection)}, {"attempts", V::makeArray(std::move(attempts))},
            {"responsibilityOutstanding", V::makeBool(page.responsibilityOutstanding)}, {"processExited", V::makeBool(page.processExited)},
            {"outcome", V::makeString(RestoreOutcome(page))}, {"exactOriginalProtectionRestored", V::makeBool(pageExact)},
            {"originalRequestMatched", V::makeBool(pageMatched)}});
        if (extended) {
            auto fields = *row.asObject();
            fields.emplace_back("pageRecord", Wide(page.pageRecord));
            fields.emplace_back("baselineRevision", Wide(page.baselineRevision));
            fields.emplace_back("retired", V::makeBool(page.retired));
            fields.emplace_back("applicationProtection", ApplicationProtectionDocument(page.applicationProtection));
            fields.emplace_back("supersededBy", ApplicationProtectionDocument(page.supersededBy));
            row = V::makeObject(std::move(fields));
        }
        pages.push_back(std::move(row));
    }
    Evidence::JsonObject fields{{"kind", V::makeString(empty ? "native-image-write-restoration-v4" : transitions ? "native-image-write-restoration-v3" :
        extended ? "native-image-write-restoration-v2" : "native-image-write-restoration-v1")},
        {"receiptError", V::makeUInt(restoration->receiptError)}, {"pageResponsibilitiesComplete", V::makeBool(complete)},
        {"exactOriginalProtectionRestored", V::makeBool(exact)}, {"originalRequestMatched", V::makeBool(matched)},
        {"pages", V::makeArray(std::move(pages))}};
    if (transitions) {
        Evidence::JsonArray calls;
        for (const auto& call : restoration->unresolvedProtectionCalls) calls.push_back(ProtectionCallDocument(call));
        fields.emplace_back("unresolvedProtectionCalls", V::makeArray(std::move(calls)));
    }
    return V::makeObject(std::move(fields));
}

bool ReadNativeImageWriteRestorationDocument(const V* document, std::optional<n::NativeImageWriteRestoration>& out)
{
    out.reset();
    if (!document || document->isNull()) return true;
    n::NativeImageWriteRestoration draft;
    std::string kind;
    const auto* kindValue = document->find("kind");
    if (!kindValue || !kindValue->tryGetString(kind)) return false;
    const bool emptyReceipt = kind == "native-image-write-restoration-v4";
    const bool pending = emptyReceipt || kind == "native-image-write-restoration-v3";
    const bool envelopeShape = pending ? Shape(*document, {"kind", "receiptError", "pageResponsibilitiesComplete", "exactOriginalProtectionRestored",
        "originalRequestMatched", "pages", "unresolvedProtectionCalls"}) : Shape(*document,
        {"kind", "receiptError", "pageResponsibilitiesComplete", "exactOriginalProtectionRestored", "originalRequestMatched", "pages"});
    if (!envelopeShape ||
        (kind != "native-image-write-restoration-v1" && kind != "native-image-write-restoration-v2" && !pending) ||
        !Dword(document->find("receiptError"), draft.receiptError)) return false;
    const bool extended = pending || kind == "native-image-write-restoration-v2";
    if (pending) {
        const auto* calls = document->find("unresolvedProtectionCalls")->asArray();
        if (!calls || (!calls->empty() && !draft.receiptError)) return false;
        for (const auto& item : *calls) {
            n::NativeImageWriteUnresolvedProtectionCall call;
            if (!ReadProtectionCall(item, call)) return false;
            for (const auto& priorCall : draft.unresolvedProtectionCalls)
                if (call.base < priorCall.base + priorCall.bytes && priorCall.base < call.base + call.bytes) return false;
            draft.unresolvedProtectionCalls.push_back(call);
        }
    }
    const auto* pages = document->find("pages")->asArray();
    if (!pages || (pages->empty() != emptyReceipt)) return false;
    std::uint64_t prior = 0;
    for (const auto& item : *pages) {
        n::NativeImageWriteRestorePage page;
        const bool shape = extended ? Shape(item, {"address", "allocationBase", "mappingGeneration", "memoryType", "allocationProtection",
            "originalProtection", "armedProtection", "attempts", "responsibilityOutstanding", "processExited", "outcome",
            "exactOriginalProtectionRestored", "originalRequestMatched", "pageRecord", "baselineRevision", "retired",
            "applicationProtection", "supersededBy"}) : Shape(item, {"address", "allocationBase", "mappingGeneration", "memoryType", "allocationProtection",
            "originalProtection", "armedProtection", "attempts", "responsibilityOutstanding", "processExited", "outcome",
            "exactOriginalProtectionRestored", "originalRequestMatched"});
        if (!shape || !Number(item.find("address"), page.address) ||
            !page.address || page.address % 4096 || (!extended && page.address <= prior) || !Number(item.find("allocationBase"), page.allocationBase) ||
            !page.allocationBase || page.allocationBase % 4096 || page.allocationBase > page.address ||
            !Number(item.find("mappingGeneration"), page.mappingGeneration) || !Dword(item.find("memoryType"), page.memoryType) ||
            page.memoryType != MEM_IMAGE || !Dword(item.find("allocationProtection"), page.allocationProtection) ||
            !Dword(item.find("originalProtection"), page.originalProtection) || !Dword(item.find("armedProtection"), page.armedProtection) ||
            !Boolean(item.find("responsibilityOutstanding"), page.responsibilityOutstanding) ||
            !Boolean(item.find("processExited"), page.processExited) || (page.processExited && page.responsibilityOutstanding)) return false;
        DWORD armed = 0;
        const bool writable = n::NativeImageWriteReadonlyProtection(page.originalProtection, armed);
        if (extended) {
            if (!Number(item.find("pageRecord"), page.pageRecord) || !page.pageRecord ||
                !Number(item.find("baselineRevision"), page.baselineRevision) || !page.baselineRevision ||
                !Boolean(item.find("retired"), page.retired) ||
                !ReadApplicationProtection(item.find("applicationProtection"), page.applicationProtection) ||
                !ReadApplicationProtection(item.find("supersededBy"), page.supersededBy) ||
                (page.applicationProtection && page.applicationProtection->requested != page.originalProtection) ||
                (page.supersededBy && (page.responsibilityOutstanding || page.processExited || page.retired))) return false;
            if (draft.pages.empty() && (page.pageRecord != 1 || page.baselineRevision != 1)) return false;
            if (!draft.pages.empty()) {
                const auto& previous = draft.pages.back();
                if (page.pageRecord == previous.pageRecord) {
                    if (previous.baselineRevision == UINT64_MAX || page.baselineRevision != previous.baselineRevision + 1 ||
                        !previous.supersededBy || previous.supersededBy != page.applicationProtection ||
                        page.address != previous.address || page.allocationBase != previous.allocationBase ||
                        page.mappingGeneration != previous.mappingGeneration || page.memoryType != previous.memoryType ||
                        page.allocationProtection != previous.allocationProtection) return false;
                } else {
                    if (previous.pageRecord == UINT64_MAX || page.pageRecord != previous.pageRecord + 1 ||
                        page.baselineRevision != 1 || previous.supersededBy) return false;
                    const auto priorPage = std::find_if(draft.pages.rbegin(), draft.pages.rend(), [&](const auto& value) {
                        return value.address == page.address;
                    });
                    if (priorPage != draft.pages.rend() && (!priorPage->retired || priorPage->responsibilityOutstanding)) return false;
                }
            }
        }
        if (writable ? !n::NativeImageWriteArmedProtection(page.originalProtection, page.armedProtection) :
            (!extended || !page.retired || !page.applicationProtection || page.responsibilityOutstanding ||
                page.processExited || page.originalProtection != page.armedProtection)) return false;
        prior = page.address;
        const auto* attempts = item.find("attempts")->asArray();
        if (!attempts || (!writable && !attempts->empty())) return false;
        for (const auto& entry : *attempts) {
            n::NativeImageWriteRestoreAttempt attempt;
            const bool attemptShape = pending ? Shape(entry, {"change", "beforeQueryError", "mappingQueryError", "memoryState", "wholePageFree", "conflict",
                "responsibilityOutstanding", "blockedByProtectionCall"}) : Shape(entry,
                {"change", "beforeQueryError", "mappingQueryError", "memoryState", "wholePageFree", "conflict", "responsibilityOutstanding"});
            if (!attemptShape || !ReadChange(entry.find("change"), attempt.change, true) ||
                !attempt.change.attempted || attempt.change.requested != page.originalProtection ||
                !Dword(entry.find("beforeQueryError"), attempt.beforeQueryError) ||
                !Dword(entry.find("mappingQueryError"), attempt.mappingQueryError) || !Optional(entry.find("memoryState"), attempt.memoryState) ||
                !Boolean(entry.find("wholePageFree"), attempt.wholePageFree) || !Boolean(entry.find("conflict"), attempt.conflict) ||
                !Boolean(entry.find("responsibilityOutstanding"), attempt.responsibilityOutstanding)) return false;
            if (pending && !entry.find("blockedByProtectionCall")->isNull()) {
                n::NativeImageWriteUnresolvedProtectionCall call;
                if (!ReadProtectionCall(*entry.find("blockedByProtectionCall"), call) || page.address < call.base ||
                    page.address - call.base >= call.bytes) return false;
                attempt.blockedByProtectionCall = call;
            }
            const auto& change = attempt.change;
            const bool pendingBlocked = attempt.blockedByProtectionCall && !change.nativeAttempted && !change.verified &&
                change.observedBefore && !attempt.conflict && change.error == ERROR_IO_INCOMPLETE &&
                attempt.responsibilityOutstanding;
            if (attempt.blockedByProtectionCall && !pendingBlocked) return false;
            if ((attempt.wholePageFree && (attempt.memoryState != DWORD{MEM_FREE} || attempt.mappingQueryError || change.nativeAttempted ||
                    change.verified || change.error || attempt.responsibilityOutstanding)) ||
                (attempt.mappingQueryError && attempt.memoryState) ||
                (attempt.beforeQueryError && change.nativeAttempted) ||
                (attempt.conflict && !attempt.responsibilityOutstanding && !attempt.wholePageFree) ||
                (change.verified && (attempt.beforeQueryError || attempt.mappingQueryError || attempt.conflict || attempt.responsibilityOutstanding)) ||
                (!change.verified && !attempt.wholePageFree && !change.error) ||
                (change.nativeAttempted && !change.observedBefore) ||
                (change.nativeAttempted && (attempt.mappingQueryError || attempt.memoryState)) ||
                (change.nativeAttempted && !change.queryError && !change.observedAfter) ||
                (change.nativeError && change.error != change.nativeError) ||
                (!change.nativeError && change.queryError && change.error != change.queryError) ||
                (!change.nativeAttempted && (change.queryError || (!change.verified && change.observedAfter))) ||
                (change.queryError && change.observedAfter) ||
                (attempt.beforeQueryError && change.observedBefore) ||
                ((attempt.mappingQueryError || attempt.memoryState) &&
                    (change.observedBefore || change.observedAfter || change.verified)) ||
                (attempt.beforeQueryError && attempt.beforeQueryError != ERROR_INVALID_ADDRESS &&
                    (attempt.mappingQueryError || attempt.memoryState)) ||
                (attempt.memoryState && !attempt.wholePageFree &&
                    (!attempt.conflict || change.error != ERROR_INVALID_ADDRESS)) ||
                (attempt.mappingQueryError && change.error != attempt.mappingQueryError) ||
                (attempt.beforeQueryError && !attempt.memoryState && !attempt.mappingQueryError &&
                    change.error != attempt.beforeQueryError) ||
                (change.nativeSucceeded && change.returnedPrevious != change.observedBefore && !attempt.conflict) ||
                (change.nativeAttempted && change.queryError == ERROR_INVALID_ADDRESS && !attempt.conflict) ||
                (change.nativeSucceeded && !change.queryError && !change.verified &&
                    (!attempt.conflict || change.error != ERROR_INVALID_DATA)) ||
                (!change.nativeAttempted && !change.verified && !attempt.beforeQueryError &&
                    !attempt.mappingQueryError && !attempt.memoryState &&
                    (!change.observedBefore || !attempt.conflict || change.error != ERROR_INVALID_DATA) && !pendingBlocked) ||
                (!attempt.responsibilityOutstanding && !attempt.wholePageFree && !change.verified)) return false;
            // 成功/页消失已结债后没有再次Restore；不能在末尾伪造重试覆盖早先完成。
            if (!page.attempts.empty() && !page.attempts.back().responsibilityOutstanding) return false;
            // 冲突页不会再次写旧保护；只有后续整页MEM_FREE或真实进程退出可结债。
            if (!page.attempts.empty() && page.attempts.back().conflict &&
                (!attempt.conflict || change.nativeAttempted)) return false;
            page.attempts.push_back(std::move(attempt));
        }
        if (!page.processExited && !page.supersededBy && !page.attempts.empty() &&
            page.responsibilityOutstanding != page.attempts.back().responsibilityOutstanding) return false;
        if (page.processExited && !page.attempts.empty() && !page.attempts.back().responsibilityOutstanding) return false;
        std::string outcome;
        bool exact = false, matched = false;
        if (!item.find("outcome")->tryGetString(outcome) || outcome != RestoreOutcome(page) ||
            !Boolean(item.find("exactOriginalProtectionRestored"), exact) || exact != n::NativeImageWriteRestoreExact(page) ||
            !Boolean(item.find("originalRequestMatched"), matched) || matched != n::NativeImageWriteRestoreRequestMatched(page)) return false;
        draft.pages.push_back(std::move(page));
    }
    if (extended && !draft.pages.empty() && draft.pages.back().supersededBy) return false;
    // 全部派生状态/匹配必须重算一致；旧字段缺失不能默认成exact=true。
    const auto expected = NativeImageWriteRestorationDocument(draft);
    for (const auto* key : {"pageResponsibilitiesComplete", "exactOriginalProtectionRestored", "originalRequestMatched"}) {
        bool actual = false, derived = false;
        if (!Boolean(document->find(key), actual) || !Boolean(expected.find(key), derived) || actual != derived) return false;
    }
    out = std::move(draft);
    return true;
}

} // namespace Ksword::BehaviorAnalysis
