#include "ImageMemoryIntegrityCommand.h"
#include "../Detection/ImageMemoryIntegrity.h"
#include "../Project/ProcessImageFollowScan.h"
#include "NativeStopMemoryJournal.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../../CommandRegistry.h"
#include <algorithm>
#include <climits>
#include <cstdio>
#include <io.h>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace ks::cli::behavior_analysis {
namespace {
namespace P = Ksword::BehaviorAnalysis;
namespace S = P::ProjectStorage;
namespace D = P::Detection;

// Nested CLI commands can capture wcout by swapping its stream buffer.
// Never write through that capture or through a different stdout descriptor.
const auto* const originalOutputBuffer = std::wcout.rdbuf();
HANDLE RedirectedOutput(std::wostream& stream)
{
    if (&stream != &std::wcout || stream.rdbuf() != originalOutputBuffer) return nullptr;
    const int fd = _fileno(stdout);
    if (fd < 0) return nullptr;
    const auto handle = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (!handle || handle == INVALID_HANDLE_VALUE || handle != GetStdHandle(STD_OUTPUT_HANDLE)) return nullptr;
    const auto type = GetFileType(handle);
    return type == FILE_TYPE_DISK || type == FILE_TYPE_PIPE ? handle : nullptr;
}

void WriteHistoryBytes(std::wostream& stream, HANDLE output, const std::vector<std::string>& parts)
{
    // _O_U8TEXT can split UTF-16 surrogate pairs inside its conversion
    // buffer. Only the compact body has no literal LF; the wide stream still
    // owns both the header and the trailing newline (including CRLF).
    if (!stream.flush() || std::fflush(stdout) != 0) throw std::runtime_error("Cannot flush image history header");
    for (const auto& part : parts) {
        for (std::size_t at = 0; at < part.size();) {
            const auto count = static_cast<DWORD>((std::min)(part.size() - at, std::size_t{65536}));
            DWORD written = 0;
            if (!WriteFile(output, part.data() + at, count, &written, nullptr) || !written)
                throw std::runtime_error("Cannot write image history JSON");
            at += written;
        }
    }
}

std::string Utf8(const std::wstring& text)
{
    if (text.size() > INT_MAX) throw std::invalid_argument("Argument too long");
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        nullptr, 0, nullptr, nullptr);
    if (!count) throw std::invalid_argument("Invalid Unicode argument");
    std::string result(static_cast<std::size_t>(count), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
            result.data(), count, nullptr, nullptr)) throw std::invalid_argument("Invalid Unicode argument");
    return result;
}
int JsonWideSize(std::string_view text)
{
    if (text.size() > INT_MAX) throw std::length_error("Image integrity JSON exceeds CLI text capacity");
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!count) throw std::runtime_error("Invalid image integrity JSON");
    return count;
}
int WidenJson(std::string_view text, std::wstring& wide)
{
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        wide.data(), static_cast<int>(wide.size()));
    if (!count) throw std::runtime_error("Invalid image integrity JSON");
    return count;
}
Json Document(const Ksword::Evidence::JsonValue& value)
{
    const auto text = Ksword::Evidence::WriteJson(value);
    const int count = JsonWideSize(text);
    std::wstring wide(static_cast<std::size_t>(count), L'\0');
    WidenJson(text, wide);
    return {wide, wide};
}
Result Failed(const P::ProjectResult& status)
{
    return {status.nativeError == ERROR_CANCELLED ? 6 : 3,
        Json::object({{L"error", Json::string(S::WideAscii(P::ProjectErrorName(status.error)))},
            {L"detail", Json::string(S::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}}), {}};
}

Result Run(const Args& args)
{
    const auto sample = Utf8(args.require(L"--sample"));
    if (!S::IsUuid(sample)) throw std::invalid_argument("--sample must be a canonical UUID");
    D::ImageMemoryIntegrityRequest request;
    request.memoryOrdinal = args.integer(L"--ordinal");
    if (!request.memoryOrdinal) throw std::invalid_argument("--ordinal must be positive");
    request.referenceRules = args.has(L"--reference-rules");
    if (request.referenceRules && (!args.has(L"--source-rules") || !args.has(L"--references")))
        throw std::invalid_argument("--reference-rules requires both --source-rules and --references");
    request.useFilePairIndex = args.has(L"--file-index");
    if (request.useFilePairIndex && (!request.referenceRules || args.require(L"--file-index") != L"pairs"))
        throw std::invalid_argument("--file-index requires --reference-rules and the value pairs");
    if (args.has(L"--source-index")) {
        if (!args.has(L"--source-rules") || args.require(L"--source-index") != L"pairs")
            throw std::invalid_argument("--source-index requires --source-rules and the value pairs");
        request.usePairIndex = true;
    }
    if (args.has(L"--source-occurrences")) {
        const auto limit = args.integer(L"--source-occurrences");
        if (!args.has(L"--source-rules") || limit < 2 || limit > P::Rules::SourceOccurrenceBudget::MaxPerString)
            throw std::invalid_argument("--source-occurrences requires --source-rules and a count from 2 to 256");
        request.occurrencesPerString = static_cast<std::size_t>(limit);
    }
    // Multiple files/modules can be supplied without adding a JSON trust input:
    // --references BASE:FILE_ORDINAL,BASE:FILE_ORDINAL. Parse each numeric token
    // through the existing Args numeric parser, including its overflow checks.
    if (args.has(L"--references")) {
        const auto list = args.require(L"--references");
        std::size_t begin = 0;
        for (;;) {
            const auto end = list.find(L',', begin);
            const auto item = list.substr(begin, end == std::wstring::npos ? end : end - begin);
            const auto colon = item.find(L':');
            if (colon == std::wstring::npos || !colon || colon + 1 == item.size() || item.find(L':', colon + 1) != std::wstring::npos)
                throw std::invalid_argument("--references expects BASE:FILE_ORDINAL pairs");
            Args pair;
            pair.values.emplace(L"--base", item.substr(0, colon));
            pair.values.emplace(L"--file", item.substr(colon + 1));
            const auto base = pair.integer(L"--base"), ordinal = pair.integer(L"--file");
            if (!base || !ordinal) throw std::invalid_argument("Reference base and ordinal must be positive");
            request.references.push_back({base, ordinal});
            if (end == std::wstring::npos) break;
            begin = end + 1;
        }
    }
    P::ProjectDocument project;
    if (const auto status = project.Open(args.require(L"--project")); !status) return Failed(status);
    const Cancellation cancel;
    std::shared_ptr<const P::Rules::SourceRuleDatabase> source;
    P::Rules::SourceRuleDatabase unavailable;
    if (args.has(L"--source-rules")) {
        const auto path = args.require(L"--source-rules");
        if (path.empty()) throw std::invalid_argument("--source-rules requires a file");
        P::Rules::ApiPresetLoadCache cache;
        const auto database = P::Rules::LoadApiPresetDatabase(cache, path);
        if (database->error.empty()) source = database->sourceRules;
        if (!source) unavailable.error = database->error.empty() ? "source-rules-not-loaded" : database->error;
        request.sourceRules = source ? source.get() : &unavailable;
    }
    Ksword::Evidence::JsonValue report;
    if (const auto status = D::ReadImageMemoryIntegrity(project, sample, request, report, cancel.token.get()); !status)
        return Failed(status);
    bool complete = false;
    const auto* field = report.find("snapshotCompleteRange");
    std::uint64_t incomplete = 0;
    std::uint64_t headerGaps = 0;
    if (!field || !field->tryGetBool(complete) || !S::GetNumber(report, "incompleteReferences", incomplete) ||
        !S::GetNumber(report, "incompleteImageHeaderChecks", headerGaps))
        throw std::runtime_error("Invalid image integrity result");
    // Exit denotes analysis completeness, not absence/presence of a candidate.
    if (request.sourceRules && !request.sourceRules->error.empty()) return {4, Document(report), {}};
    return {complete && !incomplete && !headerGaps ? 0 : 6, Document(report), {}};
}
} // namespace

void RegisterImageMemoryIntegrityCommand()
{
    Command follow;
    follow.path = L"analyze memory image-follow";
    follow.syntax = L"KswordCLI.exe analyze memory image-follow --project PATH --sample UUID [--round N] [--content-returns] [--content-transitions] [--reference-transitions] [--sampling-gaps] [--page-gaps ADDR [--page-write-returns]] [--json]";
    follow.summary = L"Strictly replay snapshots and content changes recorded after ordinary process attachment.";
    follow.options = L"Requires --project and --sample. Optional positive --round selects one pass and its preceding comparison. Default returns all recorded passes.";
    follow.options += L" --content-returns compares stable image bytes from the first sampled baseline, previous actual capture and current capture. It reports ranges that differed in the middle and match the baseline again.";
    follow.options += L" --content-transitions includes --content-returns and classifies each comparable byte as unchanged at baseline, newly different, returned, still different at the same value, or changed again. The last group has three distinct observed values.";
    follow.options += L" --reference-transitions reports current differences and changes between successive sampled endpoints against the same verified file identity and SHA256. It uses stable file-backed image bytes only, excluding relocation targets, IAT slots and zero fill. Deferred rounds and time between samples remain unobserved.";
    follow.options += L" --sampling-gaps reports QPC ticks between the end and start of successive complete reads of each allocation. Divide gapQpc by the matching qpcFrequency for seconds. Deferred rounds count as unobserved. Partial reads interrupt the sequence.";
    follow.options += L" --page-gaps ADDR selects the archived page range containing this positive decimal or 0x address. Only measured intervals have gapQpc, from previous.readEndQpc to current.readBeginQpc. Divide by current.qpcFrequency for seconds. unobservedRounds counts consecutive rounds without a qualified page read, including the current round when unavailable. Only explicit deferrals preserve an earlier endpoint. A missing or failed page interrupts the sequence. Other pages may be incomplete. No read between endpoints is implied.";
    follow.options += L" --page-write-returns requires --page-gaps. Lists verified write returns referenced by the current round when both call timestamps are strictly inside the measured gap and the post-return image prefix overlaps any part of the selected page range. Return times do not establish the instant of writing, content changes or restoration. Missing matches remain unknown.";
    follow.notes = L"Offline only. Replays the original raw-memory round indexes, snapshot bytes and raw-file references. Keeps strong process identity, sampling clocks, exact source coordinates, unreadable ranges and original integrity analysis. New/absent inventory entries and same-address mapping-change clues are separate from observed byte differences. Polling snapshots do not certify mapping continuity, writes, CPU fetch, transient reverted changes or malicious intent. No target/source-file reads or control. Exit 6 denotes partial evidence or cancellation; exit 0 denotes replay completion, never a clean process.";
    const auto runHistory = [](const Args& args, JsonDataWriter* writeData) -> Result {
        if (writeData) *writeData = {};
        const auto sample = Utf8(args.require(L"--sample"));
        if (!S::IsUuid(sample)) throw std::invalid_argument("--sample must be a canonical UUID");
        const auto round = args.has(L"--round") ? args.integer(L"--round") : 0;
        if (args.has(L"--round") && !round) throw std::invalid_argument("--round must be positive");
        const auto pageGapAddress = args.integer(L"--page-gaps");
        if (args.has(L"--page-gaps") && !pageGapAddress) throw std::invalid_argument("--page-gaps requires a positive address");
        const bool pageWriteReturns = args.has(L"--page-write-returns");
        if (pageWriteReturns && !pageGapAddress) throw std::invalid_argument("--page-write-returns requires --page-gaps");
        P::ProjectDocument project;
        if (const auto status = project.Open(args.require(L"--project")); !status) return Failed(status);
        const Cancellation cancel;
        std::uint64_t segmentCount = 0;
        if (const auto status = InspectNativeJournalLane(args.require(L"--project"), sample, L"raw-memory", segmentCount); !status) return Failed(status);
        if (writeData) {
            P::ProcessImageFollowHistoryJson data;
            if (const auto status = P::ReadProcessImageFollowHistoryJson(project, sample, round, segmentCount, data,
                    cancel.token.get(), args.has(L"--content-returns"), args.has(L"--content-transitions"),
                    args.has(L"--sampling-gaps"), args.has(L"--reference-transitions"), pageGapAddress, pageWriteReturns); !status) return Failed(status);
            // Preserve the single document's byte limit. Validate every UTF-8
            // fragment and allocate the conversion buffer before any output.
            std::size_t bytes = 0;
            int capacity = 0;
            for (const auto& part : data.parts) {
                if (cancel.token->load()) return Failed(S::Failure(P::ProjectError::IoError, "imageFollowCancelled", ERROR_CANCELLED));
                if (part.size() > INT_MAX - bytes) throw std::length_error("Image integrity JSON exceeds CLI text capacity");
                bytes += part.size();
                capacity = (std::max)(capacity, JsonWideSize(part));
            }
            std::wstring scratch(static_cast<std::size_t>(capacity), L'\0');
            if (cancel.token->load()) return Failed(S::Failure(P::ProjectError::IoError, "imageFollowCancelled", ERROR_CANCELLED));
            *writeData = [parts = std::move(data.parts), wide = std::move(scratch)]
                (std::wostream& stream) mutable {
                if (const auto output = RedirectedOutput(stream)) {
                    WriteHistoryBytes(stream, output, parts);
                    return;
                }
                for (const auto& part : parts) {
                    const auto count = WidenJson(part, wide);
                    stream.write(wide.data(), count);
                }
            };
            return {data.incomplete ? 6 : 0, {}, {}};
        }
        Ksword::Evidence::JsonValue report;
        if (const auto status = P::ReadProcessImageFollowHistory(project, sample, round, segmentCount, report,
                cancel.token.get(), args.has(L"--content-returns"), args.has(L"--content-transitions"),
                args.has(L"--sampling-gaps"), args.has(L"--reference-transitions"), pageGapAddress, pageWriteReturns); !status) return Failed(status);
        bool partial = false;
        if (const auto* field = report.find("incomplete")) (void)field->tryGetBool(partial);
        const auto* history = report.find("history");
        if (history && history->asArray()) for (const auto& item : *history->asArray()) {
            std::uint64_t code = 6;
            const auto* value = item.find("exitCode");
            if (!value || !value->tryGetU64(code) || code) partial = true;
        }
        std::uint64_t count = 0;
        if (!S::GetNumber(report, "recordedRounds", count) || count < 2) partial = true;
        return {partial ? 6 : 0, Document(report), {}};
    };
    follow.run = [runHistory](const Args& args) { return runHistory(args, nullptr); };
    follow.prepareJson = [runHistory](const Args& args, JsonDataWriter& writer) {
        if (!args.has(L"--json") && !RedirectedOutput(std::wcout)) {
            writer = {};
            return runHistory(args, nullptr);
        }
        return runHistory(args, &writer);
    };
    follow.notes += L" Each new round retains captureComparison with initial/complete/interrupted/unavailable state, classificationCounts and the actual interruption error. latestComparison in the final attachment receipt is the same strict round footer. replayComparison describes offline reconstruction separately: it does not upgrade an interrupted live comparison. Legacy archives retain captureComparison=null. Incomplete snapshots and interrupted comparisons keep exit 6 even when the offline reconstruction succeeds. New scans retain every selected inventory allocation, including captureDeferred rows with no snapshot coordinate. allocationSchedule records the actual baseline/discovery interleave, rotating lane cursors and attempts. revisitOf references earlier sampled bytes only, never loaded-image identity or mapping continuity. Strict history validates that schedule across rounds. A single full-allocation transaction can still exhaust the original deadline; no page-only substitute or extended capture window is implied.";
    follow.notes += L" New rounds declaring contentComparisonSource=sampled-baseline-after-unsampled-v2 compare a real revisit with its retained sampled baseline after a deferred pass or a strictly verified zero-byte failed capture. The failed capture's original coordinate and diagnostics are retained; no intervening content is claimed. Successful partial samples are not skipped. Original SHA, strong target, range and sampling clocks are checked. An observed mapping-layout change still prevents a same-layout content comparison. Legacy unmarked/v1 rounds retain their original comparison semantics. This does not establish a writer, mapping continuity, entry event, execution-time bytes or maliciousness.";
    follow.notes += L" Resident roundBudget declares the internal 100ms work interval, 32-transaction ceiling, actual attempts and exhaustion/resumability. Limits are checked only between complete allocations and do not truncate page/archive transactions. allocationSchedule.pendingAllocations is the preceding published deferred suffix; strict replay checks its provenance, serves surviving entries before newly prioritized/discovered candidates and drops absent entries after complete inventory. A deferred row has no current snapshot and cannot prove unchanged content. These rounds can originate from the finite, no-Agent image-scan-live --duration-ms mode on one original strong process and frozen sampling environment.";
    follow.notes += L" New optional phaseTimings retain actual steady-clock microseconds and bounded stage call counts for inventory, target capture, memory archive/verification, reference resolution/capture and integrity analysis. Memory prepare/writeFlush/strictReadback are overlapping substages of memoryArchiveVerify, not extra additive time. Scan timings exclude follow comparison and round-index publication; synchronous callee/service time is included. Values are diagnostic durations, not identity, evidence clocks or completeness claims. History preserves original optional values and never invents them for legacy records. The scanner now shares exact writer-record matching and strict decoding in one verified readback handle; original bytes, metadata, boundary, SHA, flush rules and complete-allocation cancellation boundaries remain checked.";
    follow.notes += L" New sampled-baseline-with-partial-supplement-v3 rounds keep the original B/C comparison intact and separately report failedPageSupplement. The original zero-byte supplement compares only B failed ranges with no positive return or unqualified prefix, using the prior A sample against stable C bytes, with ordered equal-frequency clocks and verified source/endpoint layout. One prior sampled coordinate survives deferred inventory passes. A before-only not-readable rejection stays before-only; its protection/query-region partition may differ without proving mapping continuity. middleStableComparison separately retains B/C stable-byte comparisons when the original whole-allocation mapping clue prevents the primary comparison. captureComparison.supplemental and replayComparison.supplemental expose the independent counts. Uncovered ranges, unavailable differences and all attribution remain explicit; primary comparisonComplete is never upgraded. Legacy unmarked/v1/v2 rounds retain their original footer and replay semantics.";
    follow.notes += L" For v3/v4 with a verified short read, failedPageSupplement.unreturnedSuffixComparison separately compares stable A/C bytes beyond the original B prefix. A returned count alone cannot establish that boundary. Only ordered reads with known layouts qualify. This derived detail does not affect the historical footer, zero-byte counters, or coverage. Live supplementalDifferencesObserved.unreturnedSuffixDifferenceObserved is present only after a committed suffix comparison.";
    follow.notes += L" V4 sampled-baseline-with-repeated-failures-v4 additionally reports repeatedFailureSupplement from a strict bounded recentCaptureWindow of at most three actual prior capture coordinates (two intermediate captures). The original repeated zero-byte comparison requires every intermediate range to have zero qualified/unqualified/positive-return bytes, known layout and ordered equal-frequency clocks; restoration, partial returns, missing snapshots or unknown observations cannot be skipped. Deferred inventory retains the window; attempted captures without a snapshot reset it. Window truncation and uncovered ranges remain explicit. repeatedSupplemental is separate from the original v3 supplemental and primary/stable comparisons. Old v3 archives retain their original semantics; new source windows grant no continuity, writer, execution or maliciousness claim.";
    follow.notes += L" When at least one intermediate page has a verified short-read prefix, repeatedFailureSupplement.unreturnedSuffixComparison separately compares only the common unreturned tail of both middle reads. A recovered page or a positive count without archived bytes breaks that interval. The original repeatedSupplemental counters exclude this detail. The live repeatedUnreturnedSuffixDifferenceObserved flag requires a committed comparison with nonzero coverage.";
    follow.notes += L" V4 prefixOnlyRecovery covers an intermediate snapshot with verified short reads but no stable page. Its single and repeated comparisons use the adjacent recorded captures. Only stable endpoint bytes are compared. The original footer counts are unchanged. prefixOnlyDifferenceObserved requires an actual committed byte comparison.";
    follow.notes += L" After three or more partial captures, sustainedGapComparison compares stable bytes from the last complete baseline with recovered intervals unreturned in every intervening capture. partialRecovery marks a partial current capture. Uncovered ranges remain explicit. Deferred inventories count separately. Missing source, incompatible clocks or mapping, and observed bytes break coverage. The live sustainedGapDifferenceObserved flag is set only for committed comparisons.";
    follow.notes += L" partialBaselineComparisons groups recovered bytes by their most recent stable partial capture after at least three intervening captures without those bytes. The first observation only establishes a source. Partial read prefixes are excluded. The live partialBaselineDifferenceObserved flag requires committed comparisons.";
    addCommand(std::move(follow));
    Command command;
    command.path = L"analyze memory image-scan";
    command.syntax = L"KswordCLI.exe analyze memory image-scan --project PATH --sample UUID --ordinal N [--references BASE:FILE_ORDINAL,...] [--source-rules PATH [--source-index pairs] [--source-occurrences N] [--reference-rules [--file-index pairs]]] [--json]";
    command.summary = L"Scan every page of one verified archived memory range for image/reference differences and executable mapping anomalies.";
    command.options = L"Requires --project, --sample and positive raw-memory --ordinal. Optional --references maps each allocation base to a raw-file ordinal in the same sample; duplicate bases are rejected. Bases accept the existing decimal or 0x numeric syntax.";
    command.notes = L"Offline only; reuses raw-memory and checkpoint-verified raw-file bytes. Scans full supplied page records, preserves failed/unvisited coverage and all byte deltas. Uses the same shared mapper for PE32/I386 HIGHLOW and PE32+/AMD64 relocations/DVRT exclusions. Checks each image address width, IAT slot width, page and header permissions. PE32 DVRT/CHPE is explicitly unsupported and excluded; unavailable normalization never becomes zero-filled evidence. IAT and writable section changes are retained separately. References are explicitly selected, not certified original module files. Without references, only structural/protection checks run. CLR/JIT/WOW64/legitimate runtime patches are not automatically filtered. No live target/file reads, collector or write control. Writer, mapping/content continuity, execution and maliciousness remain unknown. The range is non-atomic and does not certify whole-process coverage. Exit 6 means incomplete evidence/cancellation; exit 0 means analysis completed, not a clean process.";
    command.run = Run;
    command.options += L" --source-rules PATH evaluates the same full snapshot as memory read and compares the reported string hits of matching rules with stable reference differences. Exit 4 indicates a rule loading error.";
    command.options += L" --source-occurrences N (2 to 256) includes the first hit and continues matching each evaluated positive string in a true rule, including overlaps. It uses remaining per-rule work and at most 4096 additional hits and 16777216 additional work units across the snapshot.";
    command.options += L" --source-index pairs indexes adjacent bytes once on a complete stable selection up to 64 MiB. Each lookup costs one unit of existing rule work. An absent required pair excludes only that encoding. See sourceRuleIndex for build and lookup costs.";
    command.options += L" --reference-rules requires --references and --source-rules. Each distinct archived file ordinal is checked once with the same rules as analyze file rules. referenceRuleAnalysis keeps file results and counts for rules requiring a complete file separate from memory. --source-index and --source-occurrences apply to memory only.";
    command.options += L" --file-index pairs requires --reference-rules. It builds a separate adjacent-byte index for each complete verified file up to 64 MiB. See each file's sourceRuleIndex for costs.";
    command.notes += L" By default each evaluated string contributes at most its first reported occurrence. With --source-occurrences, check occurrenceChecks for truncation and budget limits. Only a fully compared occurrence can show no-difference-in-range. A later or unvisited occurrence may still overlap. Missing references, missing bytes and true rules without a concrete string hit cannot establish absence of overlap.";
    command.notes += L" Stable sampled header differences include field locations and complete available values from the selected reference layout; partial fields remain unavailable. Field interpretation preserves all differences and never exempts a candidate or certifies intent.";
    addCommand(std::move(command));
}
} // namespace ks::cli::behavior_analysis
