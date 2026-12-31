#include "ProcessImageIntegrityScan.h"
#include "../Cli/ImageMappedReference.h"
#include "../Detection/ImageMemoryIntegrity.h"
#include "../Memory/SelectedMemorySnapshot.h"
#include "ProjectMemorySnapshot.h"
#include "FileArtifact.h"
#include "ProjectStorage.h"

#include <psapi.h>
#include <algorithm>
#include <climits>
#include <limits>
#include <map>
#include <new>
#include <stdexcept>
#include <set>
#include <chrono>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace s = ProjectStorage;
namespace d = Detection;
namespace m = ks::cli::behavior_analysis::memory;
using V = Evidence::JsonValue;
using s::Number;
using s::Text;
using SteadyClock = std::chrono::steady_clock;
struct PhaseCost {
    std::uint64_t calls = 0, elapsedUs = 0;
    void Add(SteadyClock::time_point begin) {
        ++calls;
        elapsedUs += static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(SteadyClock::now() - begin).count());
    }
    V Json() const { return s::Object({{"calls", Number(calls)}, {"elapsedUs", Number(elapsedUs)}}); }
};
struct ReferenceCost {
    std::uint64_t calls = 0;
    FileReferenceCaptureTiming sum;
    void Add(const FileReferenceCaptureTiming& value) {
        ++calls;
        sum.elapsedUs += value.elapsedUs;
        sum.sourceReadUs += value.sourceReadUs;
        sum.sourceHashUs += value.sourceHashUs;
        sum.compareUs += value.compareUs;
        sum.writeFlushUs += value.writeFlushUs;
        sum.strictReadbackUs += value.strictReadbackUs;
        sum.publishUs += value.publishUs;
        sum.cacheUs += value.cacheUs;
    }
    V Json() const {
        return s::Object({{"calls", Number(calls)}, {"elapsedUs", Number(sum.elapsedUs)},
            {"sourceReadUs", Number(sum.sourceReadUs)}, {"sourceHashUs", Number(sum.sourceHashUs)},
            {"compareUs", Number(sum.compareUs)}, {"writeFlushUs", Number(sum.writeFlushUs)},
            {"strictReadbackUs", Number(sum.strictReadbackUs)}, {"publishUs", Number(sum.publishUs)},
            {"cacheUs", Number(sum.cacheUs)}});
    }
};
struct ScanCosts {
    PhaseCost inventory, capture, memoryArchiveVerify, memoryPrepare, memoryWriteFlush, memoryStrictReadback;
    PhaseCost referenceResolve, referenceCapture, integrityAnalysis;
    PhaseCost pagePreparation;
    std::uint64_t overlapUs = 0;
    bool reportPreparation = false;
    bool reportReferenceArchive = false;
    ReferenceCost direct, linked;
    void Add(const ProjectMemorySnapshotTimings& value) {
        memoryPrepare.calls += value.prepareCalls; memoryPrepare.elapsedUs += value.prepareUs;
        memoryWriteFlush.calls += value.writeFlushCalls; memoryWriteFlush.elapsedUs += value.writeFlushUs;
        memoryStrictReadback.calls += value.readbackCalls; memoryStrictReadback.elapsedUs += value.readbackUs;
    }
    V Json() const {
        Evidence::JsonObject fields{{"kind", Text("image-scan-stage-timings-v1")}, {"clock", Text("steady-clock")},
            {"unit", Text("microseconds")}, {"scope", Text("scan-only;excludes-follow-comparison-and-publish;memory-substages-overlap-archive-verify")},
            {"stages", s::Object({{"inventory", inventory.Json()}, {"capture", capture.Json()},
                {"memoryArchiveVerify", memoryArchiveVerify.Json()}, {"memoryPrepare", memoryPrepare.Json()},
                {"memoryWriteFlush", memoryWriteFlush.Json()}, {"memoryStrictReadback", memoryStrictReadback.Json()},
                {"referenceResolve", referenceResolve.Json()}, {"referenceCapture", referenceCapture.Json()},
                {"integrityAnalysis", integrityAnalysis.Json()}})}};
        if (reportPreparation) fields.emplace_back("pagePreparation", s::Object({
            {"calls", Number(pagePreparation.calls)}, {"elapsedUs", Number(pagePreparation.elapsedUs)},
            {"overlapUs", Number(overlapUs)}}));
        if (reportReferenceArchive) fields.emplace_back("referenceArchive", s::Object({
            {"direct", direct.Json()}, {"linked", linked.Json()}}));
        return s::Object(std::move(fields));
    }
};

std::string Utf8(const std::wstring& value)
{
    if (value.empty()) return {};
    if (value.size() > INT_MAX) throw std::length_error("image-process-unicode-capacity");
    const auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!length) throw std::invalid_argument("Invalid Unicode argument");
    std::string result(length, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), length, nullptr, nullptr))
        throw std::invalid_argument("Invalid Unicode argument");
    return result;
}

V Issue(const ProjectResult& issue)
{
    return V::makeObject({{"error", Text(ProjectErrorName(issue.error))},
        {"detail", Text(issue.detail)}, {"win32Error", V::makeUInt(issue.nativeError)}});
}

V WinIssue(std::string stage, DWORD error)
{
    return V::makeObject({{"stage", Text(stage)}, {"win32Error", V::makeUInt(error)}});
}

V MappedRegion(const MEMORY_BASIC_INFORMATION& region, bool queried)
{
    if (!queried) return {};
    return V::makeObject({{"base", Number(reinterpret_cast<std::uintptr_t>(region.BaseAddress))},
        {"allocationBase", Number(reinterpret_cast<std::uintptr_t>(region.AllocationBase))},
        {"regionBytes", Number(region.RegionSize)}, {"state", V::makeUInt(region.State)},
        {"type", V::makeUInt(region.Type)}, {"protection", V::makeUInt(region.Protect)},
        {"allocationProtection", V::makeUInt(region.AllocationProtect)}});
}

DWORD VerifyTarget(HANDLE process, const m::ProcessInstance& target)
{
    if (GetProcessId(process) != target.pid) return ERROR_INVALID_PARAMETER;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return GetLastError();
    const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    if (creation != target.creationFileTime100ns) return ERROR_INVALID_STATE;
    const auto wait = WaitForSingleObject(process, 0);
    return wait == WAIT_TIMEOUT ? ERROR_SUCCESS : wait == WAIT_FAILED ? GetLastError() : ERROR_PROCESS_ABORTED;
}

struct Allocation {
    std::uint64_t base = 0, end = 0;
    bool image = false, executable = false;
};

// 从既有image-scan-live迁出的唯一枚举实现；不依赖目标可变PE头选择范围。
DWORD Inventory(HANDLE process, std::map<std::uint64_t, Allocation>& allocations,
    const std::atomic_bool& cancel, const ProcessImageScanYield& yield, HANDLE controlWakeEvent)
{
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    std::uint64_t maximum = reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress);
    USHORT targetMachine = IMAGE_FILE_MACHINE_UNKNOWN, nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(process, &targetMachine, &nativeMachine)) return GetLastError();
    if (targetMachine == IMAGE_FILE_MACHINE_I386 ||
        (targetMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_I386))
        maximum = (std::min)(maximum, static_cast<std::uint64_t>(UINT32_MAX));
    std::uint64_t at = 0;
    auto nextYield = GetTickCount64(); // 只在无写事务的枚举边界服务原采集，避免每个VAD都重复poll。
    while (at <= maximum) {
        if (cancel.load(std::memory_order_relaxed)) return ERROR_CANCELLED;
        if (yield && (GetTickCount64() >= nextYield ||
            (controlWakeEvent && WaitForSingleObject(controlWakeEvent, 0) == WAIT_OBJECT_0))) {
            if (!yield()) return ERROR_CANCELLED;
            nextYield = GetTickCount64() + 10;
        }
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<const void*>(at), &region, sizeof(region)) != sizeof(region))
            return GetLastError() ? GetLastError() : ERROR_BAD_LENGTH;
        const auto base = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(region.BaseAddress));
        const auto allocation = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(region.AllocationBase));
        if (!region.RegionSize || base > at || region.RegionSize > UINT64_MAX - base || base + region.RegionSize <= at)
            return ERROR_INVALID_DATA;
        const auto end = base + region.RegionSize;
        if (region.State != MEM_FREE && allocation) {
            auto& item = allocations[allocation];
            item.base = allocation;
            item.end = (std::max)(item.end, end);
            if (region.State == MEM_COMMIT) {
                item.image = item.image || region.Type == MEM_IMAGE;
                const auto access = region.Protect & 0xff;
                item.executable = item.executable || access == PAGE_EXECUTE || access == PAGE_EXECUTE_READ ||
                    access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY;
            }
        }
        if (end > maximum) break;
        at = end;
    }
    return ERROR_SUCCESS;
}

DWORD ModulePath(HANDLE process, std::uint64_t base, std::wstring& path)
{
    path.clear();
    std::vector<wchar_t> buffer(512);
    for (;;) {
        const auto size = static_cast<DWORD>(buffer.size());
        const auto length = GetModuleFileNameExW(process, reinterpret_cast<HMODULE>(base), buffer.data(), size);
        if (!length) return GetLastError() ? GetLastError() : ERROR_NOT_FOUND;
        if (length < size - 1) { path.assign(buffer.data(), length); return ERROR_SUCCESS; }
        if (buffer.size() > (std::numeric_limits<DWORD>::max)() / 2) return ERROR_ARITHMETIC_OVERFLOW;
        buffer.resize(buffer.size() * 2);
    }
}
} // namespace

ProjectResult PrepareProcessImageIntegrityCursor(const ProjectDocument& project,
    std::string_view sampleId, ProcessImageIntegrityCursor& cursor)
{
    cursor = {};
    cursor.blocked = true;
    if (!project.Info() || !s::IsUuid(sampleId))
        return s::Failure(ProjectError::InvalidArgument, "imageIntegrityCursor");
    while (cursor.ordinal != UINT64_MAX) {
        ArchivedMemorySnapshot previous;
        ProjectRawContinuation candidate;
        const auto read = ReadMemorySnapshot(project, sampleId, cursor.ordinal + 1, cursor.previousSequence, previous, &candidate);
        if (read.error == ProjectError::NotFound) { cursor.blocked = false; return {}; }
        if (!read) { cursor.previousVerified.reset(); return read; }
        ++cursor.ordinal;
        cursor.previousSequence = previous.boundary.lastSequence;
        cursor.previousVerified = std::move(candidate);
    }
    cursor.previousVerified.reset();
    return s::Failure(ProjectError::LimitExceeded, "imageIntegrityMemoryOrdinalOverflow");
}

ProjectResult ProcessImageCaptureResult::Write(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, ProcessImageIntegrityCursor& cursor, const m::SelectedMemorySnapshot& capture,
    ProjectMemorySnapshotReceipt& receipt, PageVerificationStats* pageVerification, bool compressMemoryBlocks)
{
    *this = {};
    const auto previous = cursor.previousSequence;
    PageVerificationStats measured;
    const auto status = WriteSelectedMemorySnapshot(project, sample, ordinal, previous, capture, receipt, archived_,
        nullptr, &cursor.previousVerified, &cursor.previousVerified, pageVerification != nullptr,
        pageVerification ? &measured : nullptr, compressMemoryBlocks);
    if (!status) { *this = {}; return status; }
    if (pageVerification) pageVerification->Add(measured);
    ordinal_ = ordinal;
    previousSequence_ = previous;
    pin_ = cursor.previousVerified; // Same strict file pin; never move it away from the writer cursor.
    return status;
}

ProcessImageIntegrityScan CaptureProcessImageIntegrity(ProjectDocument& project,
    std::string_view sampleId, HANDLE process, const m::ProcessInstance& target,
    ProcessImageIntegrityCursor& cursor, const std::atomic_bool& cancel,
    bool authorizedWholeProcess, std::uint64_t selectedBase, FileArtifactWriter* fileWriter,
    const ProcessImageScanYield& yield, ProcessImageScanSchedule* schedule, ProcessImageCaptureSink* captureSink)
try {
    if (!authorizedWholeProcess || !project.Info() || !s::IsUuid(sampleId) ||
        !target.pid || target.pid == UINT32_MAX || !target.creationFileTime100ns || cursor.blocked)
        return {WinIssue("image-process-scan-admission", ERROR_INVALID_STATE), 3};
    if (const auto error = VerifyTarget(process, target)) return {WinIssue("target-instance", error), 3};
    const bool crossRound = schedule && !schedule->initialAddressOrder;
    if (schedule && !crossRound && (!schedule->pending.empty() || !schedule->baseline.empty() || !schedule->baselinePredecessor.empty() || !schedule->recentCaptureWindows.empty() ||
        !schedule->observedWrites.empty() || !schedule->observedWriteAfter.empty() ||
        schedule->revisitAfter || schedule->discoveryAfter || schedule->discoveryFirst))
        return {WinIssue("image-initial-schedule-has-history", ERROR_INVALID_STATE), 3};
    const auto begin = s::UtcNow();
    const auto workBeginTick = GetTickCount64();
    ScanCosts costs;
    costs.reportPreparation = fileWriter && fileWriter->ReferenceReuseEnabled();
    costs.reportReferenceArchive = fileWriter && captureSink && captureSink->referenceTimings;
    const auto analysisOutput = captureSink && captureSink->archiveIndexOnly ?
        d::ImageIntegrityOutput::ArchiveIndex : d::ImageIntegrityOutput::Full;
    std::map<std::uint64_t, Allocation> allocations;
    const auto inventoryStart = SteadyClock::now();
    const auto inventoryError = Inventory(process, allocations, cancel, yield, captureSink ? captureSink->controlWakeEvent : nullptr);
    costs.inventory.Add(inventoryStart);
    const auto inventoryEnd = s::UtcNow();
    if (inventoryError) return {WinIssue("memory-inventory", inventoryError), inventoryError == ERROR_CANCELLED ? 6 : 3};
    std::erase_if(allocations, [selectedBase](const auto& pair) {
        return (!pair.second.image && !pair.second.executable) || (selectedBase && pair.first != selectedBase);
    });
    if (selectedBase && allocations.empty()) return {WinIssue("allocation-not-in-inventory", ERROR_NOT_FOUND), 3};
    if (const auto error = VerifyTarget(process, target)) return {WinIssue("target-after-inventory", error), 3};
    Evidence::JsonArray results;
    std::vector<std::uint64_t> inventory;
    for (const auto& [base, ignored] : allocations) inventory.push_back(base);
    // Freeze the inventory and ordinary lanes. Newly committed writes may enter
    // only the unsampled suffix at closed allocation-transaction boundaries.
    auto planned = schedule ? *schedule : ProcessImageScanSchedule{};
    std::map<std::uint64_t, V> writeReceipts;
    std::map<std::uint64_t, std::uint64_t> admittedAfter;
    std::set<std::uint64_t> visitedBases;
    planned.observedWrites.clear(); planned.observedWriteAfter.clear();
    const auto refreshWrites = [&](std::size_t after) {
        if (!crossRound) return false; // Round one keeps its original address order, without prior write hints.
        const auto* incoming = schedule->refreshObservedWrites ? schedule->refreshObservedWrites() : &schedule->observedWrites;
        if (!incoming) return false;
        bool changed = false;
        for (const auto& [base, observations] : *incoming) {
            if (visitedBases.contains(base)) continue; // A later write needs a later snapshot, never the already sampled bytes.
            const auto prior = writeReceipts.find(base);
            if (prior != writeReceipts.end() && Evidence::WriteJson(prior->second) == Evidence::WriteJson(observations)) continue;
            if (prior == writeReceipts.end()) admittedAfter.emplace(base, after);
            writeReceipts[base] = observations;
            if (allocations.contains(base) && allocations.at(base).image) {
                planned.observedWrites[base] = observations;
                planned.observedWriteAfter[base] = admittedAfter.at(base);
                changed = true;
            }
        }
        return changed;
    };
    refreshWrites(0);
    auto order = ProcessImageScanOrder(inventory, crossRound ? &planned : nullptr);
    const auto startRevisit = schedule ? schedule->revisitAfter : 0;
    const auto startDiscovery = schedule ? schedule->discoveryAfter : 0;
    auto nextRevisit = startRevisit, nextDiscovery = startDiscovery;
    const bool discoveryFirst = schedule && schedule->discoveryFirst;
    std::map<std::uint64_t, V> attempted;
    std::uint64_t revisitSelected = 0, revisitAttempted = 0, discoveryAttempted = 0;
    if (schedule) for (const auto base : inventory) revisitSelected += schedule->baseline.contains(base);
    bool complete = true, stopped = false, budgetDeferred = false;
    int failureCode = 0;
    std::uint64_t references = 0;
    for (std::size_t orderAt = 0; orderAt < order.size(); ++orderAt) {
        // No archive transaction or file capture is open here. Control may
        // append its own evidence, so the caller must refresh our shared cursor.
        if (yield && !yield()) { stopped = true; complete = false; failureCode = 6; break; }
        if (cancel.load(std::memory_order_relaxed)) { stopped = true; complete = false; break; }
        // The resident worker returns normally after bounded complete work.
        // Its lifetime/deadline gate above always wins over this resumable stop.
        // No page is truncated, no open transaction or cursor is abandoned.
        if (schedule && !visitedBases.empty() &&
            (visitedBases.size() >= ProcessImageScanSchedule::allocationsPerRound ||
             GetTickCount64() - workBeginTick >= ProcessImageScanSchedule::workMsPerRound)) {
            budgetDeferred = true; complete = false; break;
        }
        if (refreshWrites(orderAt)) {
            auto revised = ProcessImageScanOrder(inventory, &planned);
            if (!std::equal(order.begin(), order.begin() + orderAt, revised.begin()))
                throw std::length_error("image-write-schedule-prefix");
            order = std::move(revised);
        }
        const auto base = order[orderAt];
        const auto& allocation = allocations.at(base);
        if (const auto error = VerifyTarget(process, target)) {
            results.push_back(WinIssue("target-before-allocation", error)); complete = false; stopped = true; failureCode = 3; break;
        }
        if (cursor.ordinal == UINT64_MAX) {
            results.push_back(WinIssue("memory-ordinal", ERROR_ARITHMETIC_OVERFLOW));
            complete = false; stopped = true; failureCode = 3; break;
        }
        m::Plan plan;
        plan.sampleId = sampleId;
        if (const auto status = s::NewId(plan.trackingEpoch); !status) {
            results.push_back(Issue(status)); complete = false; stopped = true; failureCode = 3; break;
        }
        plan.target = target;
        plan.range = {base, allocation.end - base};
        plan.authorizedOwnedProcess = true;
        plan.rounds.reset();
        visitedBases.insert(base);
        const auto captureStart = SteadyClock::now();
        auto capture = m::CaptureSelectedMemory(process, plan, &cancel);
        costs.capture.Add(captureStart);
        Evidence::JsonObject item{{"allocationBase", Number(base)}, {"bytes", Number(plan.range.length)},
            {"inventoryImage", V::makeBool(allocation.image)}, {"inventoryExecutable", V::makeBool(allocation.executable)}};
        if (!capture.round || capture.round->pages.empty()) {
            item.emplace_back("captureIssue", WinIssue("selected-memory-capture", capture.status.issue.win32Error));
            item.emplace_back("captureStage", V::makeUInt(static_cast<std::uint32_t>(capture.status.issue.stage)));
            results.push_back(V::makeObject(std::move(item))); complete = false; stopped = true;
            failureCode = capture.status.state == m::State::Canceled ? 6 : 3; break;
        }
        const auto ordinal = cursor.ordinal + 1;
        ProjectMemorySnapshotReceipt receipt;
        ProcessImageCaptureResult capturedResult;
        const auto& archived = capturedResult.Snapshot();
        cursor.blocked = true; // 原写入或严格回读未完成时不能授予下一段。
        const auto archiveStart = SteadyClock::now();
        // Preserve the existing complete-allocation cancellation boundary: no
        // cancellation is inserted between writing and verifying this segment.
        const auto written = capturedResult.Write(project, sampleId, ordinal, cursor, capture, receipt,
            captureSink ? captureSink->pageVerification : nullptr, captureSink && captureSink->compressMemoryBlocks);
        costs.memoryArchiveVerify.Add(archiveStart); costs.Add(receipt.timings);
        item.emplace_back("memoryOrdinal", Number(ordinal));
        if (!written) {
            item.emplace_back("archiveIssue", Issue(written)); results.push_back(V::makeObject(std::move(item)));
            complete = false; stopped = true; failureCode = 3; break;
        }
        capture = {};
        cursor.ordinal = ordinal;
        cursor.previousSequence = archived.boundary.lastSequence;
        cursor.blocked = false;
        item.emplace_back("memorySha256", Text(archived.sha256));
        item.emplace_back("completeRange", V::makeBool(archived.completeRange));
        complete = complete && archived.completeRange;
        FileArtifact reference;
        std::vector<d::ImageMemoryReference> selectedReferences;
        std::wstring referencePath;
        bool captureSelected = false;
        if (allocation.image) {
            const auto resolveStart = SteadyClock::now();
            std::wstring modulePath;
            const auto moduleError = ModulePath(process, base, modulePath);
            if (moduleError) item.emplace_back("modulePathIssue", WinIssue("module-reference-path", moduleError));
            else item.emplace_back("moduleReportedPath", Text(Utf8(modulePath)));
            ks::cli::behavior_analysis::ImageMappedReference mapped;
            auto pathError = ks::cli::behavior_analysis::ResolveImageMappedReference(process, base, mapped, cancel);
            item.emplace_back("mappedNativePath", Text(Utf8(mapped.nativePath)));
            item.emplace_back("mappedNameQueryError", V::makeUInt(mapped.queryError));
            item.emplace_back("mappedNameBeforeError", V::makeUInt(mapped.beforeError));
            item.emplace_back("mappedNameError", V::makeUInt(mapped.nameError));
            item.emplace_back("mappedNameAfterError", V::makeUInt(mapped.afterError));
            item.emplace_back("mappedLocalPathError", V::makeUInt(mapped.localPathError));
            item.emplace_back("mappedNameBeforeQueried", V::makeBool(mapped.queriedBefore));
            item.emplace_back("mappedNameAfterQueried", V::makeBool(mapped.queriedAfter));
            item.emplace_back("mappedNameStableAtChecks", V::makeBool(mapped.mappingStableAtChecks));
            item.emplace_back("mappedNameBefore", MappedRegion(mapped.before, mapped.queriedBefore));
            item.emplace_back("mappedNameAfter", MappedRegion(mapped.after, mapped.queriedAfter));
            item.emplace_back("mappedReferenceBindingVerified", V::makeBool(false));
            if (!pathError) {
                referencePath = std::move(mapped.localPath);
                item.emplace_back("referencePathSource", Text("current-mapped-file-name"));
            } else if (pathError != ERROR_CANCELLED && mapped.mappingStableAtChecks && !moduleError) {
                referencePath = std::move(modulePath);
                item.emplace_back("referencePathSource", Text("current-module-list"));
                pathError = ERROR_SUCCESS;
            } else item.emplace_back("referencePathSource", V{});
            costs.referenceResolve.Add(resolveStart);
            if (pathError) {
                item.emplace_back("referenceIssue", WinIssue("current-reference-path", pathError)); complete = false;
            } else {
                captureSelected = true;
                item.emplace_back("selectedReferencePath", Text(Utf8(referencePath)));
            }
        }
        ProjectResult referenceStatus;
        const auto captureReference = [&] {
            FileReferenceCaptureTiming timing;
            referenceStatus = fileWriter ? fileWriter->CaptureReference(referencePath, reference,
                costs.reportReferenceArchive ? &timing : nullptr) :
                CaptureSelectedFileReference(project, sampleId, referencePath, reference, &cancel);
            if (costs.reportReferenceArchive && referenceStatus) (timing.linked ? costs.linked : costs.direct).Add(timing);
            if (referenceStatus && reference.complete) selectedReferences.push_back({base, &reference});
        };
        V analysis;
        ProjectResult analyzed;
        if (costs.reportPreparation && captureSelected && archived.pages.size() >= 32) {
            d::ImageAnalysisOverlap timing;
            const auto start = SteadyClock::now();
            analyzed = d::AnalyzeImageMemoryIntegrityDuring(archived, ordinal, selectedReferences, analysis,
                &cancel, captureReference, timing, analysisOutput);
            costs.integrityAnalysis.Add(start);
            // Count only time outside capture plus the measured intersection.
            costs.integrityAnalysis.elapsedUs -= timing.captureUs - timing.overlapUs;
            ++costs.referenceCapture.calls;
            costs.referenceCapture.elapsedUs += timing.captureUs;
            if (timing.parallel) {
                ++costs.pagePreparation.calls;
                costs.pagePreparation.elapsedUs += timing.prepareUs;
                costs.overlapUs += timing.overlapUs;
            }
        } else {
            if (captureSelected) {
                const auto start = SteadyClock::now();
                captureReference();
                costs.referenceCapture.Add(start);
            }
            const auto start = SteadyClock::now();
            analyzed = d::AnalyzeImageMemoryIntegrity(archived, ordinal, selectedReferences, analysis, &cancel, analysisOutput);
            costs.integrityAnalysis.Add(start);
        }
        if (captureSelected) {
            item.emplace_back("fileReference", FileArtifactJson(reference));
            if (!referenceStatus) {
                item.emplace_back("referenceIssue", Issue(referenceStatus)); complete = false; stopped = true;
                failureCode = cancel.load(std::memory_order_relaxed) ? 6 : 3;
            } else if (!reference.complete) {
                item.emplace_back("referenceIssue", Text("reference-not-complete")); complete = false;
            } else {
                item.emplace_back("fileOrdinal", Number(reference.ordinal));
                item.emplace_back("fileSha256", Text(reference.contentSha256));
                ++references;
            }
        }
        if (!analyzed) {
            item.emplace_back("analysisIssue", Issue(analyzed)); complete = false; stopped = true;
            failureCode = cancel.load(std::memory_order_relaxed) ? 6 : 3;
        } else {
            bool analyzedRange = false;
            std::uint64_t incompleteReferences = 0, incompleteHeaders = 0;
            const auto* rangeComplete = analysis.find("snapshotCompleteRange");
            if (!rangeComplete || !rangeComplete->tryGetBool(analyzedRange) ||
                !s::GetNumber(analysis, "incompleteReferences", incompleteReferences) ||
                !s::GetNumber(analysis, "incompleteImageHeaderChecks", incompleteHeaders)) {
                item.emplace_back("analysisIssue", Text("image-integrity-report-contract"));
                complete = false; stopped = true; failureCode = 3;
            } else complete = complete && analyzedRange && !incompleteReferences && !incompleteHeaders;
            item.emplace_back("analysis", std::move(analysis));
        }
        results.push_back(V::makeObject(std::move(item)));
        if (captureSink && captureSink->output) captureSink->output(captureSink->context, std::move(capturedResult));
        if (stopped) break;
    }
    const auto finalTarget = VerifyTarget(process, target);
    // Fold real attempts back into the full inventory, in the planned order.
    // Failure diagnostics without an allocation identity stay outside inventory rows.
    Evidence::JsonArray diagnostics;
    for (auto& row : results) {
        std::uint64_t base = 0;
        if (s::GetNumber(row, "allocationBase", base)) attempted.emplace(base, std::move(row));
        else diagnostics.push_back(std::move(row));
    }
    results.clear();
    for (const auto base : order) {
        const auto& allocation = allocations.at(base);
        const bool visitedAllocation = attempted.contains(base);
        const bool revisit = schedule && schedule->baseline.contains(base);
        Evidence::JsonObject row;
        if (visitedAllocation) row = *attempted.at(base).asObject();
        else row = {{"allocationBase", Number(base)}, {"bytes", Number(allocation.end - base)},
            {"inventoryImage", V::makeBool(allocation.image)},
            {"inventoryExecutable", V::makeBool(allocation.executable)}};
        row.emplace_back("scheduleOrder", Number(results.size()));
        row.emplace_back("scheduleClass", Text(revisit ? "baseline-revisit" : "discovery"));
        row.emplace_back("captureAttempted", V::makeBool(visitedAllocation));
        row.emplace_back("captureDeferred", V::makeBool(!visitedAllocation));
        row.emplace_back("deferredReason", visitedAllocation ? V{} : Text(budgetDeferred ?
            "round-allocation-budget" : "scan-stopped-before-allocation"));
        row.emplace_back("revisitOf", revisit ? schedule->baseline.at(base) : V{});
        row.emplace_back("supplementalRevisitOf", schedule && schedule->baselinePredecessor.contains(base) ?
            schedule->baselinePredecessor.at(base) : V{});
        row.emplace_back("recentCaptureWindow", schedule && schedule->recentCaptureWindows.contains(base) ? schedule->recentCaptureWindows.at(base) :
            V::makeObject({{"captures", V::makeArray({})}, {"truncated", V::makeBool(false)}}));
        const bool writePriorityAllocation = planned.observedWrites.contains(base);
        row.emplace_back("observedWritePriority", V::makeBool(writePriorityAllocation));
        results.push_back(V::makeObject(std::move(row)));
        if (visitedAllocation) {
            if (revisit) { ++revisitAttempted; if (!writePriorityAllocation) nextRevisit = base; }
            else { ++discoveryAttempted; if (crossRound && !writePriorityAllocation) nextDiscovery = base; }
        }
    }
    const bool canceled = cancel.load(std::memory_order_relaxed);
    if (finalTarget || canceled) complete = false;
    const bool visited = !stopped && attempted.size() == allocations.size();
    Evidence::JsonArray writePriority;
    for (const auto& [base, observations] : writeReceipts) {
        const bool currentImage = allocations.contains(base) && allocations.at(base).image;
        if (!currentImage) complete = false; // No post-write image capture for this original observed allocation.
        writePriority.push_back(V::makeObject({{"allocationBase", Number(base)}, {"observations", observations},
            {"currentInventoryImage", V::makeBool(currentImage)}, {"admittedAfterOrder", Number(admittedAfter.at(base))}}));
    }
    auto report = V::makeObject({{"kind", Text("live-image-memory-integrity-v1")},
        {"contentComparisonSource", Text("sampled-baseline-with-repeated-failures-v4")},
        {"phaseTimings", costs.Json()},
        {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sampleId)},
        {"pid", V::makeUInt(target.pid)}, {"processCreationFileTime", Number(target.creationFileTime100ns)},
        {"begin100ns", Number(begin)}, {"inventoryEnd100ns", Number(inventoryEnd)}, {"end100ns", Number(s::UtcNow())},
        {"inventoryComplete", V::makeBool(true)}, {"inventorySelection", Text(selectedBase ? "selected-allocation" : "image-and-executable-allocations")},
        {"selectedAllocations", Number(allocations.size())}, {"archivedReferences", Number(references)},
        {"observedWritePriority", V::makeArray(std::move(writePriority))},
        {"allocationSchedule", V::makeObject({{"kind", Text("baseline-revisit-interleave-v1")},
            {"mode", Text(crossRound ? "cross-round" : "initial-address-order")},
            {"discoveryFirst", V::makeBool(discoveryFirst)},
            {"revisitAfter", Number(startRevisit)}, {"discoveryAfter", Number(startDiscovery)},
            {"baselineSelected", Number(revisitSelected)}, {"discoverySelected", Number(order.size() - revisitSelected)},
            {"baselineAttempted", Number(revisitAttempted)}, {"discoveryAttempted", Number(discoveryAttempted)},
            {"deferredAllocations", Number(order.size() - attempted.size())},
            {"nextRevisitAfter", Number(nextRevisit)}, {"nextDiscoveryAfter", Number(nextDiscovery)},
            {"baselineIdentityVerified", V::makeBool(false)}})},
        {"allocationDiagnostics", V::makeArray(std::move(diagnostics))},
        {"allSelectedAllocationsVisited", V::makeBool(visited)}, {"completeCapturedCoverage", V::makeBool(complete && visited)},
        {"atomicProcessSnapshot", V::makeBool(false)}, {"continuousMonitoring", V::makeBool(false)},
        {"historicalLoadedFileBindingVerified", V::makeBool(false)},
        {"canceled", V::makeBool(canceled)}, {"finalTargetError", V::makeUInt(finalTarget)},
        {"allocations", V::makeArray(std::move(results))}});
    if (schedule) {
        Evidence::JsonArray pending;
        for (const auto base : schedule->pending) pending.push_back(Number(base));
        auto fields = *report.asObject();
        for (auto& [key, value] : fields) if (key == "allocationSchedule") {
            auto scheduling = *value.asObject();
            scheduling.emplace_back("pendingAllocations", V::makeArray(std::move(pending)));
            value = V::makeObject(std::move(scheduling));
        }
        fields.emplace_back("roundBudget", V::makeObject({
        {"kind", Text("complete-allocation-transactions-v1")},
        {"maximumAllocations", Number(ProcessImageScanSchedule::allocationsPerRound)},
        {"maximumWorkMs", Number(ProcessImageScanSchedule::workMsPerRound)},
        {"observedWorkMs", Number(GetTickCount64() - workBeginTick)},
        {"attemptedAllocations", Number(visitedBases.size())},
        {"exhausted", V::makeBool(budgetDeferred)},
        {"resumable", V::makeBool(budgetDeferred && !stopped && !canceled && !finalTarget && !failureCode)}}));
        report = V::makeObject(std::move(fields));
    }
    return {std::move(report), failureCode ? failureCode :
        finalTarget && finalTarget != ERROR_PROCESS_ABORTED ? 3 : complete && visited ? 0 : 6};
}
catch (const std::bad_alloc&) {
    cursor.blocked = true;
    cursor.previousVerified.reset();
    return {WinIssue("image-process-scan-resource", ERROR_NOT_ENOUGH_MEMORY), 3};
}
catch (const std::length_error&) {
    cursor.blocked = true;
    cursor.previousVerified.reset();
    return {WinIssue("image-process-scan-capacity", ERROR_NOT_ENOUGH_MEMORY), 3};
}

Evidence::JsonValue ProcessImageIntegrityArchiveIndex(const V& report)
{
    const auto* object = report.asObject();
    const auto* allocations = report.find("allocations");
    if (!object || !allocations || !allocations->asArray()) return report; // 原实际失败回执原样保留。
    auto fields = *object;
    Evidence::JsonArray index;
    for (const auto& allocation : *allocations->asArray()) {
        if (!allocation.asObject()) { index.push_back(allocation); continue; }
        Evidence::JsonObject row;
        for (const auto& [key, value] : *allocation.asObject()) {
            if (key != "analysis") { row.emplace_back(key, value); continue; }
            Evidence::JsonObject summary;
            for (const auto name : {"kind", "revision", "scope", "source", "selectedRange",
                    "allSelectedPagesVisited", "snapshotCompleteRange", "sampledBytes", "observedReadBytes",
                    "stableCommittedBytes", "stableImageBytes", "nonImageExecutableBytes", "findingCount",
                    "referenceCandidateBytes", "referencesCompared", "incompleteReferences",
                    "imageAllocationsWithoutReference", "incompleteImageHeaderChecks", "contentComparisonScope",
                    "reviewCandidateObserved", "result", "attribution", "atomicProcessSnapshot", "fullProcessCoverage"}) {
                if (const auto* field = value.find(name)) summary.emplace_back(name, *field);
            }
            row.emplace_back("analysisSummary", V::makeObject(std::move(summary)));
        }
        index.push_back(V::makeObject(std::move(row)));
    }
    for (auto& [key, value] : fields)
        if (key == "allocations") value = V::makeArray(std::move(index));
    fields.emplace_back("analysisProjection", Text("archive-coordinates-and-summary;full-analysis-replayable"));
    return V::makeObject(std::move(fields));
}

} // namespace Ksword::BehaviorAnalysis
