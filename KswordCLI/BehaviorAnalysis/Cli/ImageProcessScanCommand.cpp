#include "ImageProcessScanCommand.h"
#include "NativeStopMemoryJournal.h"
#include "../Project/ProcessImageIntegrityScan.h"
#include "../Project/ProcessImageFollowScan.h"
#include "../Project/MemorySnapshotReader.h"
#include "../Project/ProjectStorage.h"
#include "../../CommandRegistry.h"

#include <algorithm>
#include <climits>
#include <iostream>
#include <new>
#include <optional>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace p = Ksword::BehaviorAnalysis;
namespace s = p::ProjectStorage;
using V = Ksword::Evidence::JsonValue;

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

Json Document(const V& value)
{
    const auto bytes = Ksword::Evidence::WriteJson(value);
    if (bytes.size() > INT_MAX) throw std::length_error("image-process-report-capacity");
    const auto length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
        static_cast<int>(bytes.size()), nullptr, 0);
    if (!length) throw std::runtime_error("Invalid analysis UTF-8");
    std::wstring result(length, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
        static_cast<int>(bytes.size()), result.data(), length))
        throw std::runtime_error("Invalid analysis UTF-8");
    return {result, result};
}

V Issue(const p::ProjectResult& issue)
{
    return V::makeObject({{"error", s::Text(p::ProjectErrorName(issue.error))},
        {"detail", s::Text(issue.detail)}, {"win32Error", V::makeUInt(issue.nativeError)}});
}

V WinIssue(const char* stage, DWORD error)
{
    return V::makeObject({{"stage", s::Text(stage)}, {"win32Error", V::makeUInt(error)}});
}

p::ProjectResult NextMemory(const p::ProjectDocument& project, const std::wstring& path,
    std::string_view sample, p::ProcessImageIntegrityCursor& cursor)
{
    std::uint64_t count = 0;
    if (const auto status = InspectNativeJournalLane(path, sample, L"raw-memory", count); !status) return status;
    if (count == UINT64_MAX) return s::Failure(p::ProjectError::LimitExceeded, "memorySnapshotOrdinalOverflow");
    cursor = {};
    for (std::uint64_t index = 0; index < count; ++index) {
        p::ArchivedMemorySnapshot snapshot;
        if (const auto status = p::ReadMemorySnapshot(project, sample, index + 1, cursor.previousSequence, snapshot); !status)
            return status;
        cursor.ordinal = index + 1;
        cursor.previousSequence = snapshot.boundary.lastSequence;
    }
    return {};
}

Result RunImpl(const Args& args, std::string& createdSample)
{
    if (!args.has(L"--confirm")) throw std::invalid_argument("--confirm is required for an authorized owned process");
    if (args.get(L"--backend", L"r3") != L"r3") throw std::invalid_argument("image-scan-live supports the existing r3 reader");
    const auto pid = args.u32(L"--pid");
    const auto creation = args.integer(L"--creation-filetime");
    const auto selectedBase = args.has(L"--allocation-base") ? args.integer(L"--allocation-base") : 0;
    const auto duration = args.has(L"--duration-ms") ? args.integer(L"--duration-ms") : 0;
    std::optional<unsigned> passDelay;
    if (args.has(L"--pass-delay-ms")) {
        passDelay = args.u32(L"--pass-delay-ms");
        if (!duration || !p::ProcessImageObservationWindow::ValidPassDelay(*passDelay))
            throw std::invalid_argument("--pass-delay-ms requires --duration-ms and a value from 100 to 1000");
    }
    std::optional<unsigned> passPeriod;
    if (args.has(L"--pass-period-ms")) {
        passPeriod = args.u32(L"--pass-period-ms");
        if (passDelay)
            throw std::invalid_argument("--pass-period-ms and --pass-delay-ms are mutually exclusive");
        if (!duration || !p::ProcessImageObservationWindow::ValidPassDelay(*passPeriod))
            throw std::invalid_argument("--pass-period-ms requires --duration-ms and a value from 100 to 1000");
    }
    if (args.has(L"--drain-deferred") && !duration)
        throw std::invalid_argument("--drain-deferred requires --duration-ms");
    if (args.has(L"--reuse-reference-content") && !duration)
        throw std::invalid_argument("--reuse-reference-content requires --duration-ms");
    if (args.has(L"--reference-timings") && !duration)
        throw std::invalid_argument("--reference-timings requires --duration-ms");
    if (args.has(L"--parallel-page-verification") && !duration)
        throw std::invalid_argument("--parallel-page-verification requires --duration-ms");
    if (args.has(L"--compress-memory-blocks") && !duration)
        throw std::invalid_argument("--compress-memory-blocks requires --duration-ms");
    if (args.has(L"--duration-ms") && (!duration || selectedBase || args.has(L"--sample")))
        throw std::invalid_argument("--duration-ms requires a positive duration and a new whole-process sample; no --sample or --allocation-base");
    const auto started = GetTickCount64(); // One observation deadline including setup, never renewed per round.
    if (!pid || pid == UINT32_MAX || !creation || (args.has(L"--allocation-base") && !selectedBase))
        throw std::invalid_argument("Expected a strong process instance and an optional positive allocation base");
    const auto path = args.require(L"--project");
    const auto opened = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
    if (!opened) return {3, Document(WinIssue("OpenProcess", GetLastError())), {}};
    const s::Handle process(opened);
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessId(process.get()) != pid) return {3, Document(WinIssue("target-instance", ERROR_INVALID_PARAMETER)), {}};
    if (!GetProcessTimes(process.get(), &created, &exited, &kernel, &user))
        return {3, Document(WinIssue("target-instance", GetLastError())), {}};
    if (((static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime) != creation)
        return {3, Document(WinIssue("target-instance", ERROR_INVALID_STATE)), {}};
    const auto wait = WaitForSingleObject(process.get(), 0);
    if (wait != WAIT_TIMEOUT)
        return {3, Document(WinIssue("target-instance", wait == WAIT_FAILED ? GetLastError() : ERROR_PROCESS_ABORTED)), {}};
    const Cancellation cancellation;
    p::ProjectDocument project;
    if (const auto status = project.Open(path, p::ProjectAccess::ReadWrite); !status) return {3, Document(Issue(status)), {}};
    p::SampleInfo sample;
    if (duration) {
        if (const auto status = project.FreezeLocalSamplingEnvironment(); !status) return {3, Document(Issue(status)), {}};
        const auto* environment = project.FrozenSamplingEnvironment();
        if (!environment || environment->machineId.empty() || environment->bootId.empty())
            return {3, Document(WinIssue("sampling-environment-unavailable", ERROR_NOT_READY)), {}};
    }
    if (args.has(L"--sample")) {
        const auto sampleId = Utf8(args.require(L"--sample"));
        if (!s::IsUuid(sampleId)) throw std::invalid_argument("--sample must be a canonical sample UUID");
        p::SampleRecord stored;
        if (const auto status = project.ReadSample(sampleId, stored); !status) return {3, Document(Issue(status)), {}};
        sample = stored.info;
    } else if (const auto status = project.CreateSample(Utf8(args.get(L"--title", L"Live image memory integrity")),
            sample, project.Info()->revisionId, duration ? project.FrozenSamplingEnvironment() : nullptr); !status) return {3, Document(Issue(status)), {}};
    createdSample = sample.sampleId;
    p::ProcessImageIntegrityCursor cursor;
    if (const auto status = NextMemory(project, path, sample.sampleId, cursor); !status) return {3, Document(Issue(status)), {}};
    if (duration) {
        const auto& environment = *project.FrozenSamplingEnvironment();
        const memory::ProcessInstance target{environment.machineId, environment.bootId,
            std::to_string(pid) + ":" + std::to_string(creation), pid, creation};
        p::FileArtifactWriter files(project, sample.sampleId, cancellation.token.get());
        if (args.has(L"--reuse-reference-content")) files.EnableReferenceReuse();
        if (const auto status = files.BeginAppend(); !status) return {3, Document(Issue(status)), {}};
        std::uint64_t publishedOrdinal = 0;
        DWORD sourceError = ERROR_SUCCESS;
        p::ProcessImageObservationWindow window{started, duration};
        window.drainDeferred = args.has(L"--drain-deferred");
        window.referenceTimings = args.has(L"--reference-timings");
        window.parallelPageVerification = args.has(L"--parallel-page-verification");
        window.compressMemoryBlocks = args.has(L"--compress-memory-blocks");
        window.passDelayMs = passDelay;
        window.passPeriodMs = passPeriod;
        p::ProcessImageFollowScan follow(project, sample.sampleId, &window);
        const p::ProcessImageScanYield alive = [&] {
            if (sourceError || cancellation.token->load()) return false;
            const auto state = WaitForSingleObject(process.get(), 0);
            if (state == WAIT_FAILED) sourceError = GetLastError();
            return state == WAIT_TIMEOUT;
        };
        while (window.InTime(GetTickCount64()) && alive()) {
            bool dueWithoutPublication = false;
            if (follow.Due()) {
                follow.Capture(process.get(), target, cursor, files, *cancellation.token, alive, &window);
                const auto progress = follow.Describe();
                // One receipt per published pass, never target bytes or a second
                // reader. stdout retains the ordinary single terminal JSON result.
                std::uint64_t ordinal = 0;
                if (s::GetNumber(progress, "lastRoundOrdinal", ordinal) && ordinal > publishedOrdinal) {
                    // wmain configures stderr as _O_U8TEXT: narrow stdio would
                    // reinterpret the JSON as wchar_t data, then fast-fail on
                    // the narrow newline. Use the existing Unicode conversion.
                    std::wcerr << Document(V::makeObject({
                        {"kind", s::Text("image-scan-live-progress-v1")}, {"imageFollow", progress}})).text << L'\n' << std::flush;
                    if (!std::wcerr) {
                        follow.Fail(s::Failure(p::ProjectError::IoError, "imageFollowProgressOutput", ERROR_WRITE_FAULT));
                        break;
                    }
                    publishedOrdinal = ordinal;
                } else {
                    dueWithoutPublication = true;
                }
                const auto* stopped = progress.find("stopped");
                bool ended = false;
                if (stopped && stopped->tryGetBool(ended) && ended) break;
            }
            const auto now = GetTickCount64();
            if (!window.InTime(now)) break;
            // A slow progress flush can consume part or all of a period's
            // remaining wait. Recheck every admission gate at the loop head.
            // Keep the ordinary service poll if a due pass could not publish.
            const auto ceiling = (std::min)(std::uint64_t{25}, duration - (now - started));
            const auto delay = dueWithoutPublication ? ceiling : follow.PollDelayMs(now, ceiling);
            if (delay) Sleep(static_cast<DWORD>(delay));
        }
        const auto finalWait = WaitForSingleObject(process.get(), 0);
        if (finalWait == WAIT_FAILED) sourceError = GetLastError();
        if (sourceError) follow.Fail(s::Failure(p::ProjectError::IoError, "imageFollowSourceWait", sourceError));
        else follow.Stop(cancellation.token->load() ? "cancelled" :
            finalWait == WAIT_OBJECT_0 ? "target-exited" : "duration-ended");
        const auto finished = GetTickCount64();
        window.InTime(finished);
        const auto timing = V::makeObject({
            {"deadlineReached", V::makeBool(window.expired)}, {"elapsedMs", s::Number(finished - started)},
            {"lastAllowedSampleCheckMs", window.lastAllowedSampleCheckMs ? s::Number(*window.lastAllowedSampleCheckMs) : V{}},
            {"firstArchiveCheckAfterDeadlineMs", window.firstArchiveCheckAfterDeadlineMs ?
                s::Number(*window.firstArchiveCheckAfterDeadlineMs) : V{}},
            {"archiveChecksAfterDeadline", s::Number(window.archiveChecksAfterDeadline)}});
        Ksword::Evidence::JsonObject fields{{"kind", s::Text("live-process-image-follow-v1")},
            {"projectId", s::Text(project.Info()->projectId)}, {"sampleId", s::Text(sample.sampleId)},
            {"durationMs", s::Number(duration)}, {"observationWindow", timing}, {"imageFollow", follow.Describe()},
            {"fileArtifacts", files.Status()}};
        if (window.compressMemoryBlocks) {
            // Requested policy only. Individual blocks can still be stored verbatim.
            fields.emplace_back("memoryBlockCompression", V::makeObject({
                {"requested", V::makeBool(true)}, {"scope", s::Text("selected-memory-snapshot-segments")},
                {"codec", s::Text("xpress")}, {"storedFallback", s::Text("no-size-benefit")},
                {"legacyReadersSupportCompressedBlocks", V::makeBool(false)},
                {"recordOffsetOrigin", s::Text("decoded-segment-start")}}));
        }
        if (window.parallelPageVerification) {
            const auto verification = [](const p::PageVerificationStats& stats) {
                return V::makeObject({
                    {"parallelBlocks", s::Number(stats.parallelBlocks)}, {"parallelPages", s::Number(stats.parallelPages)},
                    {"overlapUs", s::Number(stats.overlapUs)}, {"serialPages", s::Number(stats.serialPages)}});
            };
            fields.emplace_back("pageVerification", verification(window.pageVerification));
            fields.emplace_back("publishPageVerification", verification(window.publishPageVerification));
        }
        return {follow.ExitCode(), Document(V::makeObject(std::move(fields))), {}};
    }
    std::string trackingEpoch;
    if (const auto status = s::NewId(trackingEpoch); !status) return {3, Document(Issue(status)), {}};
    // 保持独立命令原有调用期标签；普通附加传入原writer冻结的真实machine/boot。
    memory::ProcessInstance target{trackingEpoch, trackingEpoch, std::to_string(pid) + ":" + std::to_string(creation), pid, creation};
    const auto scan = p::CaptureProcessImageIntegrity(project, sample.sampleId, process.get(), target, cursor,
        *cancellation.token, true, selectedBase);
    return {scan.exitCode, Document(scan.report), {}};
}

Result Run(const Args& args)
{
    std::string sample;
    try { return RunImpl(args, sample); }
    catch (const std::bad_alloc&) {
        return {3, Json::object({{L"stage", Json::string(L"image-process-scan-resource")},
            {L"win32Error", Json::number(ERROR_NOT_ENOUGH_MEMORY)}, {L"project", Json::string(args.get(L"--project"))},
            {L"sampleId", Json::string(s::WideAscii(sample))}}), {}};
    }
    catch (const std::length_error&) {
        return {3, Json::object({{L"stage", Json::string(L"image-process-scan-capacity")},
            {L"win32Error", Json::number(ERROR_NOT_ENOUGH_MEMORY)}, {L"project", Json::string(args.get(L"--project"))},
            {L"sampleId", Json::string(s::WideAscii(sample))}}), {}};
    }
}
} // namespace

void RegisterImageProcessScanCommand()
{
    Command command;
    command.path = L"analyze memory image-scan-live";
    command.syntax = L"KswordCLI.exe analyze memory image-scan-live --project PATH [--sample UUID | --duration-ms N [--pass-delay-ms N | --pass-period-ms N] [--drain-deferred] [--reuse-reference-content] [--reference-timings] [--parallel-page-verification] [--compress-memory-blocks]] --pid PID --creation-filetime N --confirm [--allocation-base ADDR] [--title TEXT] [--json]";
    command.summary = L"Archive and analyze the selected process's image and executable allocations using the existing read-only memory and file readers.";
    command.options = L"Requires an authorized owned process, --pid, --creation-filetime, --project and --confirm. Optional --allocation-base selects exactly one image or executable allocation from the inventory. Optional --sample appends; otherwise creates a sample. R3 only.";
    command.notes = L"Captures complete allocation ranges without fixed allocation/page/file quotas; inaccessible pages, unavailable references and mapping changes remain explicit. Each memory segment is strictly read back before analysis. Module paths select current reference files and do not certify historical loader identity. No protection changes, target writes, injection, process suspension, driver loading or third-party collection. The inventory and page reads are non-atomic; newly created mappings after inventory are outside this pass. Exit 6 means incomplete or canceled coverage, not a clean scan. Content findings are independent of completeness and do not establish a writer, execution or malicious intent.";
    command.run = Run;
    command.notes += L" --reuse-reference-content allows new receipts to reference an earlier verified full file in this sample, after a fresh full read with identical path, identity, content and digest. Keeps up to eight source files of up to 4 MiB each. Archives using file-artifact-content-link-v1 require a reader that supports it.";
    command.notes += L" With this option, already verified memory pages may be prepared during reference capture. phaseTimings.pagePreparation reports parallel calls, elapsedUs and overlapUs. Subtract overlapUs once when combining integrityAnalysis and referenceCapture. Earlier readers may reject this additional timing data.";
    command.options += L" --reference-timings requires --duration-ms and records phaseTimings.referenceArchive in each round. It is off by default, independent of --reuse-reference-content. Older strict readers can reject these detailed timings.";
    command.options += L" --parallel-page-verification requires --duration-ms. One helper can verify successful page records within a single memory archive block during writer readback and strict source reads at publication. Each block finishes in order. This is off by default and leaves the archive format and time budget unchanged.";
    command.options += L" --compress-memory-blocks requires --duration-ms. It requests XPRESS compression for new memory snapshot blocks only. Blocks that do not shrink retain their original format. Round indexes and reference files stay uncompressed. Older readers cannot open segments containing compressed blocks.";
    command.notes += L" memoryBlockCompression describes the requested policy. Stored segment endpoints and SHA256 cover physical bytes. Record offsets refer to the decoded segment, and sampled lengths count original bytes.";
    command.options += L" --pass-delay-ms requires --duration-ms. Choose 100..1000 ms of normal waiting after each published pass (default 1000). Passes run serially. Shorter waits can increase CPU use and archive size. Actual sample intervals include work and scheduling delays, so short changes can still be missed.";
    command.notes += L" With --pass-delay-ms, imageFollow.normalDelayAfterPassMs gives the configured normal wait. latestDelayAfterPassMs measures elapsed milliseconds from the preceding publication to the latest admitted pass, including progress output and polling. It is null before the second admission. These fields are live diagnostics only.";
    command.options += L" --pass-period-ms requires --duration-ms and excludes --pass-delay-ms. Choose 100..1000 ms between actual pass starts. Wait at least 25 ms after publication, or 100 ms before a --drain-deferred resumption. Both the period and the rest must elapse. A late start anchors the next period. There are no overlapping passes or catch-up runs. More frequent passes may increase CPU use and archive size.";
    command.notes += L" With --pass-period-ms, imageFollow reports passPeriodMs and the latestPassStartedMs and latestPassPublishedMs offsets from observation start. latestPassPeriodMs measures start to start, latestPassOverrunMs is its excess over the requested period, and latestDelayAfterPassMs measures publication to next start. Missing times and first-pass intervals are null. These live clock readings cannot establish page sampling frequency or coverage.";
    command.notes += L" With --parallel-page-verification, pageVerification counts successful writer readbacks and publishPageVerification counts successful strict source reads during publication, excluding reused snapshots. latestPublishWork.pageVerification covers the latest publication. The summaries report parallelBlocks, parallelPages, serialPages and overlapUs. Overlap includes scheduling delays and does not measure time saved.";
    command.notes += L" With --reference-timings, phaseTimings.referenceArchive groups completed reference writes by direct content or verified link. Its elapsedUs and disjoint read, hash, compare, write/flush, strict readback, checkpoint publication and cache times are included in referenceCapture. Failed attempts remain in the parent total only.";
    command.notes += L" Reused references publish the part and final boundary together in file-artifact-link-checkpoint-v1. The writer may hold the verified sample description, catalog pages and configuration snapshot read-only until it closes. Other files and the original full bodies retain separate part checkpoints.";
    command.notes += L" Selects current mapped filenames through the existing query and current fixed-drive aliases independently of module-list availability. Keeps module-list paths as a fallback only if the mapping remains stable at the point checks; cancellation or a mapping change prevents that fallback. Original errors and query metadata remain visible. This selects a current file reference, not a historical loader or continuous mapping identity.";
    command.options += L" --duration-ms is a positive uint64 finite observation lifetime including setup; it creates one new whole-process sample and rejects --sample/--allocation-base. No Agent is used. The same verified process handle, observed machine/boot and writer survive all passes. Resident passes reuse the memory sampler's 100ms work interval and stop at the next closed allocation boundary, with at least one attempt and at most 32 complete allocation transactions. Deferred candidates have no current bytes. The next pass starts with the published pending suffix. With --duration-ms, --drain-deferred marks one resumable deferred pass at a time. It must wait at least 100ms after publication and still satisfy any --pass-period-ms setting. The following pass uses the normal scheduling rules. deferredPassesStarted counts actual admissions of resumptions. This may increase CPU use and archive size. Each pass keeps its own budget and result. New candidates join behind existing pending work; absent candidates leave after a complete inventory. Priority writes cannot displace that pending suffix. The budget is internal, not a CLI test override. Inventory and each allocation/reference/archive/comparison are synchronous: one operation can overrun the time budget or lifetime; no bytes/pages are truncated to meet it. The observation deadline stops new sampling and is never renewed. The current pass finishes comparing already archived bytes and writing its index, which can finish after the deadline. observationWindow reports elapsed time and any archive comparison checks after the deadline. Cancellation and source failure still interrupt comparisons. Per-pass published receipts are JSONL on stderr (image-scan-live-progress-v1); stdout is the ordinary final result. Use image-follow for strict byte comparisons. Exit 6 preserves incomplete per-pass coverage and failures; budget-deferred is never a clean scan or a new baseline.";
    addCommand(std::move(command));
}
} // namespace ks::cli::behavior_analysis
