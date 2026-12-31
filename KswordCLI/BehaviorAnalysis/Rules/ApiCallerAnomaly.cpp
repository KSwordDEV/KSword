#include "ApiCallerAnomaly.h"
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {
using V = Evidence::JsonValue;
V Number(std::uint64_t value) { return V::makeU64Text(value, Evidence::U64Format::Decimal); }
V Text(std::string_view value) { return V::makeString(std::string(value)); }
V Truth(const std::optional<bool>& value) { return value ? V::makeBool(*value) : V::makeNull(); }
}

std::optional<ApiCallerAnomaly> AnalyzeApiCallerAnomaly(const Evidence::ApiCallerSnapshotV1& original) noexcept
{
    namespace e = Evidence;
    constexpr auto identities = e::CallerProcessIdentity | e::CallerThreadIdentity;
    if (!e::ValidApiCallerSnapshot(original) || (original.flags & identities) != identities) return {};
    ApiCallerAnomaly out;
    out.original = original;
    // MEM_FREE/RESERVE不是可用代码映射；只保留Unknown，不从读取失败推出非映像攻击。
    if ((original.flags & e::CallerRegionRead) && original.memoryState == MEM_COMMIT)
        out.nonImageContinuation = original.memoryType != MEM_IMAGE;
    if ((original.flags & e::CallerBoundsRead) && original.stackLimit && original.stackBase > original.stackLimit)
        out.spOutsideDeclared = original.entrySp < original.stackLimit || original.entrySp >= original.stackBase;
    if (!out.nonImageContinuation && !out.spOutsideDeclared) return {};
    const unsigned positives = (out.nonImageContinuation && *out.nonImageContinuation ? 1u : 0u) +
        (out.spOutsideDeclared && *out.spOutsideDeclared ? 1u : 0u);
    if (positives) {
        out.candidate = true;
        out.tier = positives == 2 ? "multiple-condition-candidate" : "single-condition-candidate";
    } else if (out.nonImageContinuation && out.spOutsideDeclared) {
        out.candidate = false;
        out.tier = "no-candidate-from-collected-conditions"; // 不是攻击不存在或完整栈正常的证明。
    }
    return out;
}

Evidence::JsonValue ApiCallerAnomalyDocument(const ApiCallerAnomaly& a)
{
    const auto& s = a.original;
    Evidence::JsonArray missing;
    if (!a.nonImageContinuation) missing.push_back(Text("committed-continuation-mapping-unavailable"));
    if (!a.spOutsideDeclared) missing.push_back(Text("declared-tib-stack-range-unavailable"));
    if (!(s.flags & Evidence::CallerReturnRead)) missing.push_back(Text("original-return-slot-unreadable"));
    if (!(s.flags & Evidence::CallerModuleRead)) missing.push_back(Text("module-range-unavailable-or-not-image"));
    const bool moduleConsistent = (s.flags & Evidence::CallerModuleRead) && s.moduleBase == s.allocationBase &&
        Evidence::ApiCallerContains(s.moduleBase, s.moduleBytes, s.returnAddress);
    if ((s.flags & Evidence::CallerModuleRead) && !moduleConsistent)
        missing.push_back(Text("module-range-inconsistent-with-region-observation"));
    missing.push_back(Text("unique-x64-predecessor-boundary-not-collected"));
    missing.push_back(Text("full-entry-context-not-collected"));
    missing.push_back(Text("runtime-stack-registration-not-collected"));
    missing.push_back(Text("mapping-and-content-version-continuity-not-established"));
    Evidence::JsonArray alternatives;
    for (const auto reason : {"optimized-tail-call-or-thunk", "normal-hook-or-system-callback", "jit-or-private-code",
             "late-module-load-or-unload", "fiber-coroutine-or-custom-stack", "unreadable-or-missing-context"})
        alternatives.push_back(Text(reason));
    return V::makeObject({
        {"kind", Text("api-caller-anomaly-v1")}, {"analysisVersion", Text("ksword-api-caller-1")},
        {"phase", Text("api-pre-call")}, {"packetPhase", Text("return")},
        {"addressOrigin", Text("compiler-original-return-slot")}, {"candidate", Truth(a.candidate)},
        {"tier", Text(a.tier)}, {"conditions", V::makeObject({
            {"committedNonImageContinuation", Truth(a.nonImageContinuation)},
            {"spOutsideDeclaredTibRange", Truth(a.spOutsideDeclared)},
            {"nonCallPredecessor", V::makeNull()}})},
        {"original", V::makeObject({
            {"pointerBits", Number(s.pointerBits)}, {"flags", Number(s.flags)},
            {"pid", Number(s.pid)}, {"tid", Number(s.tid)},
            {"processCreation", Number(s.processCreation)}, {"threadCreation", Number(s.threadCreation)},
            {"captureStart", Number(s.captureStart)}, {"captureEnd", Number(s.captureEnd)},
            {"returnAddress", Number(s.returnAddress)}, {"entrySp", Number(s.entrySp)},
            {"stackLimit", Number(s.stackLimit)}, {"stackBase", Number(s.stackBase)},
            {"regionBase", Number(s.regionBase)}, {"regionBytes", Number(s.regionBytes)},
            {"allocationBase", Number(s.allocationBase)}, {"memoryState", Number(s.memoryState)},
            {"memoryType", Number(s.memoryType)}, {"protection", Number(s.protection)},
            {"moduleBase", Number(s.moduleBase)}, {"moduleBytes", Number(s.moduleBytes)},
            {"slotReadException", Number(s.slotReadException)}, {"boundsReadException", Number(s.boundsReadException)},
            {"regionQueryError", Number(s.regionQueryError)}, {"moduleQueryError", Number(s.moduleQueryError)},
            {"processIdentityError", Number(s.processIdentityError)}, {"threadIdentityError", Number(s.threadIdentityError)}})},
        {"missingEvidence", V::makeArray(std::move(missing))},
        {"legitimateAlternatives", V::makeArray(std::move(alternatives))},
        {"moduleRangeConsistentWithRegion", (s.flags & Evidence::CallerModuleRead)
            ? V::makeBool(moduleConsistent) : V::makeNull()},
        {"atomicSnapshot", V::makeBool(false)}, {"mappingContinuity", V::makeNull()},
        {"contentContinuity", V::makeNull()}, {"earlierOutOfBoundsWrite", V::makeNull()},
        {"completeRopChain", V::makeNull()}, {"sourceAuthenticated", V::makeNull()},
        {"attackConfirmed", V::makeNull()}, {"controlAuthority", V::makeBool(false)}});
}
} // namespace Ksword::BehaviorAnalysis::Rules
