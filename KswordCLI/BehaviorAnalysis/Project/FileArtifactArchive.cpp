#include "FileArtifactInternal.h"
#include <array>

namespace Ksword::BehaviorAnalysis {
struct FileArtifactAccess {
    static const ProjectStorage::Directory* Root(const ProjectDocument& project) { return project.RootForRead(); }
    static auto PinWriterSample(ProjectDocument& project, std::string_view sample) { return project.PinWriterSample(sample); }
    static ProjectResult Scan(const ProjectDocument& project, const ProjectRawEvidenceRead& read,
        ks::cli::behavior_analysis::archive::RawEvidenceScanResult& out, std::string& hash,
        ProjectRawContinuation* pin, const ProjectRawContinuation* parent) {
        return project.ReadRawEvidenceSegmentImpl(read, out, &hash, pin, nullptr, parent);
    }
};
namespace FileArtifactDetail {
struct HistoryReader::State {
    // Checkpoint JSON is normally opened with delete sharing. Hold a second
    // non-replaceable handle *before* the normal strict read, including its
    // directory chain. The raw segment pin alone cannot protect the markers.
    struct MarkerPin {
        ProjectStorage::Directory directory;
        ProjectStorage::Handle file;
    };
    struct Entry {
        std::uint64_t lastRaw = 0, lastSequence = 0;
        bool embeddedPart = false;
        std::vector<MarkerPin> markers;
        std::vector<ProjectRawContinuation> segments;
    };
    struct Candidate {
        Entry entry;
        const ProjectRawContinuation* historyParent = nullptr;
        std::size_t remaining = 0, handles = 0;
        bool active = false;
        void Drop() { entry = {}; active = false; }
        void PinMarker(const ProjectStorage::Directory& root, std::string_view sample,
                       std::wstring_view directory, std::wstring_view name) {
            if (!active) return;
            MarkerPin pin;
            if (!ProjectStorage::OpenDirectory(root, {L"samples", ProjectStorage::WideAscii(sample), directory}, pin.directory) ||
                !ProjectStorage::OpenFile(pin.directory, name, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, pin.file)) {
                Drop();
                return;
            }
            const auto count = pin.directory.pins.size() + 1;
            if (count > remaining) { Drop(); return; }
            entry.markers.push_back(std::move(pin));
            handles += count;
            remaining -= count;
        }
        void PinSegment(ProjectRawContinuation pin) {
            if (!active) return;
            const auto count = pin.RetainedHandleCount();
            if (!count || count > remaining) { Drop(); return; }
            entry.segments.push_back(std::move(pin));
            handles += count;
            remaining -= count;
        }
    };
    static constexpr std::size_t handleBudget = 4096;
    std::vector<Entry> prefix;
    std::size_t handles = 0;
    std::uint64_t verified = 0;
};
struct ReferenceCache {
    static constexpr std::uint64_t maxBytes = 4u << 20;
    struct Entry {
        FileArtifact original;
        std::uint64_t previous = 0;
        HistoryReader::State::Candidate pins;
    };
    std::array<std::unique_ptr<Entry>, 8> entries;
    std::shared_ptr<const SampleRecord> registration;
    std::size_t next = 0;
    std::uint64_t count = 0, saved = 0;
};
namespace {
using namespace ProjectStorage;
namespace A = ks::cli::behavior_analysis::archive;
using V = Evidence::JsonValue;
constexpr auto kLast = (std::numeric_limits<std::uint64_t>::max)();
constexpr auto kLinkCheckpoint = "file-artifact-link-checkpoint-v1";

std::wstring Marker(std::uint64_t ordinal)
{
    const auto text = std::to_wstring(ordinal);
    return std::wstring(20 - text.size(), L'0') + text + L".json";
}

ProjectResult Checkpoint(const ProjectDocument& project, std::string_view sample,
    std::wstring_view directory, std::uint64_t ordinal, V& out,
    HistoryReader::State::Candidate* pins = nullptr)
{
    const auto* root = FileArtifactAccess::Root(project);
    if (!root) return Failure(ProjectError::NotOpen, "project");
    const auto name = Marker(ordinal);
    if (pins) pins->PinMarker(*root, sample, directory, name);
    return Read(*root, {L"samples", WideAscii(sample), directory}, name, {}, out);
}

ProjectResult Commit(ProjectDocument& project, std::string_view sample, std::wstring_view name,
    std::uint64_t ordinal, const V& value)
{
    const auto* root = FileArtifactAccess::Root(project);
    if (!root) return Failure(ProjectError::NotOpen, "project");
    // Publish keeps the same verified target directory pinned through rename.
    return Publish(*root, {L"samples", WideAscii(sample), name}, Marker(ordinal), value, false, nullptr, true);
}

// Only a direct, already published source can be linked, so the original
// part directory must exist. Reject any second publication for the same raw.
ProjectResult CheckNoPart(const Directory& parts, std::uint64_t raw)
{
    const auto path = parts.path + L"\\" + Marker(raw);
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
        return Failure(ProjectError::Corrupt, "fileArtifactConflictingPart");
    const auto error = GetLastError();
    if (error != ERROR_FILE_NOT_FOUND)
        return Failure(ProjectError::Corrupt, "fileArtifactPartLookup", error);
    return {};
}

ProjectResult OpenParts(const ProjectDocument& project, std::string_view sample, Directory& parts)
{
    const auto* root = FileArtifactAccess::Root(project);
    if (!root) return Failure(ProjectError::NotOpen, "project");
    const auto status = OpenDirectory(*root, {L"samples", WideAscii(sample), L"file-part-checkpoints"}, parts);
    return status.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "fileArtifactPartsMissing") : status;
}

bool End(const V& value, A::RawEvidenceBoundary& boundary, std::string& sha)
{
    return GetNumber(value, "endOffset", boundary.byteOffset) && boundary.byteOffset &&
        GetNumber(value, "blockOrdinal", boundary.blockOrdinal) && boundary.blockOrdinal &&
        GetNumber(value, "lastSequence", boundary.lastSequence) && boundary.lastSequence && GetHash(value, "sha256", sha);
}

bool Scope(const V& marker, const ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::uint64_t previous)
{
    std::uint64_t stored = 0;
    return IsString(marker, "projectId", project.Info()->projectId) && IsString(marker, "sampleId", sample) &&
        IsString(marker, "ordinal", std::to_string(ordinal)) && GetNumber(marker, "previousSequence", stored) && stored == previous;
}

Evidence::JsonObject EndMarkerFields(const ProjectDocument& project, std::string_view sample, std::string_view kind,
    std::uint64_t ordinal, std::uint64_t previous, const A::RawEvidenceBoundary& boundary, std::string_view sha)
{
    // Build the ordered checkpoint once, including space for the two raw
    // ordinals and the embedded part on a linked reference.
    Evidence::JsonObject fields;
    fields.reserve(12);
    fields.emplace_back("kind", Text(kind));
    fields.emplace_back("projectId", Text(project.Info()->projectId));
    fields.emplace_back("sampleId", Text(sample));
    fields.emplace_back("ordinal", Number(ordinal));
    fields.emplace_back("previousSequence", Number(previous));
    fields.emplace_back("endOffset", Number(boundary.byteOffset));
    fields.emplace_back("lastSequence", Number(boundary.lastSequence));
    fields.emplace_back("blockOrdinal", Number(boundary.blockOrdinal));
    fields.emplace_back("sha256", Text(sha));
    return fields;
}

struct ContentLink {
    std::uint64_t ordinal = 0, raw = 0, previous = 0;
    std::string archiveSha;
};

bool Eligible(const FileArtifact& file)
{
    return file.observation.selectedReference && file.complete && file.identity && !file.identity->objectOnly &&
        file.sampledBytes && file.sampledBytes <= ReferenceCache::maxBytes && file.identity->size == file.sampledBytes &&
        file.readBegin100ns && file.readEnd100ns >= file.readBegin100ns;
}

bool MatchesLink(const ContentLink& link, const FileArtifact& original, const FileArtifact& current)
{
    return Eligible(original) && Eligible(current) && original.ordinal == link.ordinal && original.ordinal < current.ordinal &&
        original.firstRawOrdinal == link.raw && original.lastRawOrdinal == link.raw && original.archiveSha256 == link.archiveSha &&
        original.observation.path == current.observation.path && original.identity == current.identity &&
        original.contentSha256 == current.contentSha256 && original.readEnd100ns <= current.readBegin100ns;
}

// 回调字节均为未提交候选。整体SHA/尾记/所有分段成功前不得对外发布；导出只写私有暂存文件。
struct Content {
    Sha256 sha;
    std::uint64_t offset = 0;
    bool terminal = false;
    bool directOnly = false;
    std::optional<ContentLink> link;
    FileArtifact artifact;
    std::string bytes;
    bool retain = false;
    FileArtifactByteVisitor visitor;
    Cancel cancel;
    ProjectResult error;

    bool Fail(ProjectResult status) { error = status; return false; }
    bool Bytes(std::string_view value)
    {
        if (const auto status = Cancelled(cancel); !status) return Fail(status);
        if (value.size() > kLast - offset || (directOnly && offset + value.size() > ReferenceCache::maxBytes))
            return Fail(Failure(ProjectError::Corrupt, "fileArtifactLengthOverflow"));
        if (const auto status = sha.Update(value); !status) return Fail(status);
        if (visitor) { if (const auto status = visitor(offset, value); !status) return Fail(status); }
        if (retain) bytes.append(value);
        offset += value.size();
        return true;
    }
    bool Feed(const A::DecodedRecord& record, std::uint64_t ordinal, bool finalPart)
    {
        if (const auto status = Cancelled(cancel); !status) return Fail(status);
        const auto* raw = std::get_if<A::RawRecordV1>(&record.body);
        if (!raw || terminal) return Fail(Failure(ProjectError::Corrupt, "fileArtifactRecordAfterTerminal"));
        // Only the current raw block owns this strict parse. Decode retains
        // its own metadata and Bytes still hashes the archived payload.
        if (!raw->checkedMetadata) return Fail(Failure(ProjectError::Corrupt, "fileArtifactRecordJson"));
        const auto& json = *raw->checkedMetadata;
        if (IsString(json, "kind", "file-artifact-content-link-v1")) {
            ContentLink source;
            const auto* metadata = json.find("artifact");
            if (directOnly || !finalPart || offset || !raw->inlineRawData.empty() ||
                !Fields(json, {"kind", "sourceOrdinal", "sourceRawOrdinal", "sourcePreviousSequence", "sourceArchiveSha256", "artifact"}) ||
                !GetNumber(json, "sourceOrdinal", source.ordinal) || !source.ordinal || source.ordinal >= ordinal ||
                !GetNumber(json, "sourceRawOrdinal", source.raw) || !source.raw ||
                !GetNumber(json, "sourcePreviousSequence", source.previous) ||
                !GetHash(json, "sourceArchiveSha256", source.archiveSha) || !metadata || !Decode(*metadata, artifact) ||
                artifact.ordinal != ordinal || !Eligible(artifact))
                return Fail(Failure(ProjectError::Corrupt, "fileArtifactContentLink"));
            link = std::move(source);
            terminal = true;
            return true;
        }
        if (IsString(json, "kind", "file-artifact-chunk-v2")) {
            std::uint64_t storedOrdinal = 0, storedOffset = 0;
            if (!Fields(json, {"kind", "ordinal", "offset"}) || !GetNumber(json, "ordinal", storedOrdinal) ||
                storedOrdinal != ordinal || !GetNumber(json, "offset", storedOffset) || storedOffset != offset ||
                raw->inlineRawData.empty() || raw->inlineRawData.size() > kChunkBytes)
                return Fail(Failure(ProjectError::Corrupt, "fileArtifactChunkOrder"));
            return Bytes(raw->inlineRawData);
        }
        if (!finalPart || !raw->inlineRawData.empty() || !Decode(json, artifact) || artifact.ordinal != ordinal ||
            (artifact.complete ? artifact.sampledBytes != offset : offset != 0))
            return Fail(Failure(ProjectError::Corrupt, "fileArtifactTerminal"));
        std::string hash;
        if (const auto status = sha.Finish(hash); !status) return Fail(status);
        if (artifact.complete && hash != artifact.contentSha256)
            return Fail(Failure(ProjectError::Corrupt, "fileArtifactContentSha256"));
        terminal = true;
        return true;
    }
};

ProjectResult Scan(const ProjectDocument& project, std::string_view sample, std::uint64_t rawOrdinal,
    std::uint64_t previous, const A::RawEvidenceBoundary& expected, std::string_view expectedSha,
    const A::SegmentBodyVisitor& visitor, ProjectRawContinuation* pin, const ProjectRawContinuation* parent)
{
    A::RawEvidenceScanResult scan;
    std::string actual;
    const ProjectRawEvidenceRead read{project.Info()->projectId, sample, rawOrdinal, std::nullopt, previous,
        visitor, std::nullopt, ProjectEvidenceLane::FileArtifacts, true};
    if (const auto status = FileArtifactAccess::Scan(project, read, scan, actual, pin, parent); !status)
        return status.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "fileArtifactPublishedRawMissing") : status;
    if (!scan.VerifiedBoundary(expected) || actual != expectedSha)
        return Failure(ProjectError::Corrupt, "fileArtifactRawReadback");
    return {};
}

ProjectResult ReadOne(const ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    std::uint64_t previous, std::uint64_t firstRaw, FileArtifact& out, std::uint64_t& nextRaw,
    bool retain, const FileArtifactByteVisitor& visitor, const Cancel& cancel,
    HistoryReader::State::Candidate* pins = nullptr, bool directOnly = false)
{
    if (const auto status = Cancelled(cancel); !status) return status;
    V marker;
    if (const auto status = Checkpoint(project, sample, L"file-checkpoints", ordinal, marker, pins); !status) return status;
    A::RawEvidenceBoundary expected;
    std::string expectedHash;
    if (!Scope(marker, project, sample, ordinal, previous) || !End(marker, expected, expectedHash))
        return Failure(ProjectError::Corrupt, "fileArtifactCheckpoint");
    Content content;
    content.directOnly = directOnly;
    content.retain = retain;
    content.visitor = visitor;
    content.cancel = cancel;
    if (const auto status = content.sha.Start(); !status) return status;
    if (IsString(marker, "kind", "file-artifact-checkpoint-v1")) {
        if (directOnly) return Failure(ProjectError::Corrupt, "fileArtifactLinkLegacySource");
        if (!Fields(marker, {"kind", "projectId", "sampleId", "ordinal", "previousSequence", "endOffset", "lastSequence", "blockOrdinal", "sha256"}) ||
            firstRaw != ordinal || previous == kLast || expected.lastSequence != previous + 1 || expected.blockOrdinal != 1)
            return Failure(ProjectError::Corrupt, "fileArtifactLegacyCheckpoint");
        std::size_t rows = 0;
        const auto consume = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
            for (const auto& record : records) {
                const auto* raw = std::get_if<A::RawRecordV1>(&record.body);
                if (!raw || ++rows != 1) return content.Fail(Failure(ProjectError::Corrupt, "fileArtifactLegacyRecord"));
                if (!raw->checkedMetadata || !Decode(*raw->checkedMetadata, content.artifact) || content.artifact.ordinal != ordinal ||
                    (content.artifact.complete ? raw->inlineRawData.size() != content.artifact.sampledBytes : !raw->inlineRawData.empty()))
                    return content.Fail(Failure(ProjectError::Corrupt, "fileArtifactLegacyMetadata"));
                if (!content.Bytes(raw->inlineRawData)) return false;
                std::string hash;
                if (const auto status = content.sha.Finish(hash); !status) return content.Fail(status);
                if (content.artifact.complete && hash != content.artifact.contentSha256)
                    return content.Fail(Failure(ProjectError::Corrupt, "fileArtifactLegacyHash"));
                content.terminal = true;
            }
            return true;
        };
        ProjectRawContinuation pin;
        const auto status = Scan(project, sample, firstRaw, previous, expected, expectedHash, consume,
            pins && pins->active ? &pin : nullptr, pins ? pins->historyParent : nullptr);
        if (!content.error) return content.error;
        if (!status) return status;
        if (pins) pins->PinSegment(std::move(pin));
        nextRaw = firstRaw == kLast ? 0 : firstRaw + 1;
    } else {
        std::uint64_t first = 0, last = 0;
        const bool embedded = IsString(marker, "kind", kLinkCheckpoint);
        const auto* nested = marker.find("part");
        const bool shape = embedded ?
            nested && !directOnly && Fields(marker, {"kind", "projectId", "sampleId", "ordinal", "previousSequence", "endOffset", "lastSequence", "blockOrdinal", "sha256", "firstRawOrdinal", "lastRawOrdinal", "part"}) :
            IsString(marker, "kind", "file-artifact-checkpoint-v2") &&
                Fields(marker, {"kind", "projectId", "sampleId", "ordinal", "previousSequence", "endOffset", "lastSequence", "blockOrdinal", "sha256", "firstRawOrdinal", "lastRawOrdinal"});
        if (!shape || !GetNumber(marker, "firstRawOrdinal", first) || !GetNumber(marker, "lastRawOrdinal", last) ||
            first != firstRaw || !first || last < first || ((directOnly || embedded) && first != last))
            return Failure(ProjectError::Corrupt, "fileArtifactPartRange");
        if (embedded) {
            Directory parts;
            if (const auto status = OpenParts(project, sample, parts); !status) return status;
            if (const auto status = CheckNoPart(parts, first); !status) return status;
            if (pins) pins->entry.embeddedPart = true;
        }
        auto sequence = previous;
        for (auto raw = first;; ++raw) {
            if (const auto status = Cancelled(cancel); !status) return status;
            V part;
            if (embedded) part = *nested;
            else {
                const auto status = Checkpoint(project, sample, L"file-part-checkpoints", raw, part, pins);
                if (!status) return status.error == ProjectError::NotFound ? Failure(ProjectError::Corrupt, "fileArtifactPartMissing") : status;
            }
            A::RawEvidenceBoundary boundary;
            std::string hash;
            if (!Fields(part, {"kind", "projectId", "sampleId", "ordinal", "previousSequence", "endOffset", "lastSequence", "blockOrdinal", "sha256", "artifactOrdinal"}) ||
                !IsString(part, "kind", "file-artifact-part-v2") || !Scope(part, project, sample, raw, sequence) ||
                !IsString(part, "artifactOrdinal", std::to_string(ordinal)) || !End(part, boundary, hash))
                return Failure(ProjectError::Corrupt, "fileArtifactPartCheckpoint");
            const auto consume = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
                for (const auto& record : records) if (!content.Feed(record, ordinal, raw == last)) return false;
                return true;
            };
            if (embedded && (boundary.byteOffset != expected.byteOffset || boundary.blockOrdinal != 1 ||
                    expected.blockOrdinal != 1 || previous == kLast || boundary.lastSequence != previous + 1 ||
                    boundary.lastSequence != expected.lastSequence || hash != expectedHash))
                return Failure(ProjectError::Corrupt, "fileArtifactEmbeddedBoundary");
            ProjectRawContinuation pin;
            const auto scanned = Scan(project, sample, raw, sequence, boundary, hash, consume,
                pins && pins->active ? &pin : nullptr, pins ? pins->historyParent : nullptr);
            if (!content.error) return content.error;
            if (!scanned) return scanned;
            if (pins) pins->PinSegment(std::move(pin));
            sequence = boundary.lastSequence;
            if (raw == last) {
                if (boundary.byteOffset != expected.byteOffset || boundary.blockOrdinal != expected.blockOrdinal ||
                    boundary.lastSequence != expected.lastSequence || hash != expectedHash)
                    return Failure(ProjectError::Corrupt, "fileArtifactFinalPart");
                break;
            }
        }
        if (embedded && !content.link) return Failure(ProjectError::Corrupt, "fileArtifactEmbeddedLinkMissing");
        nextRaw = last == kLast ? 0 : last + 1;
    }
    if (!content.terminal) return Failure(ProjectError::Corrupt, "fileArtifactTerminalMissing");
    if (content.link) {
        const auto& link = *content.link;
        if (link.raw >= firstRaw || link.previous >= previous || nextRaw != firstRaw + 1 ||
            previous == kLast || expected.lastSequence != previous + 1 || expected.blockOrdinal != 1)
            return Failure(ProjectError::Corrupt, "fileArtifactContentLinkRange");
        // Resolve exactly one direct body in this sample. Never consult the live file.
        FileArtifact original;
        std::uint64_t after = 0;
        const auto status = ReadOne(project, sample, link.ordinal, link.previous, link.raw, original, after,
            retain, visitor, cancel, nullptr, true);
        if (!status) return status.error == ProjectError::NotFound ?
            Failure(ProjectError::Corrupt, "fileArtifactContentMissing") : status;
        if (original.boundary.lastSequence > previous || !MatchesLink(link, original, content.artifact))
            return Failure(ProjectError::Corrupt, "fileArtifactContentMismatch");
        content.bytes = std::move(original.bytes);
    }
    if (const auto status = Cancelled(cancel); !status) return status;
    content.artifact.bytes = std::move(content.bytes);
    content.artifact.archiveSha256 = expectedHash;
    content.artifact.boundary = expected;
    content.artifact.firstRawOrdinal = firstRaw;
    content.artifact.lastRawOrdinal = nextRaw ? nextRaw - 1 : kLast;
    content.artifact.archiveDiagnostic = Object({{"published", V::makeBool(true)},
        {"firstRawOrdinal", Number(firstRaw)}, {"lastRawOrdinal", Number(nextRaw ? nextRaw - 1 : kLast)},
        {"completeArchive", V::makeBool(content.artifact.complete)}, {"bytesDelivered", V::makeBool(retain)}});
    out = std::move(content.artifact);
    return {};
}

void Remember(ReferenceCache& cache, const ProjectDocument& project, std::string_view sample,
    const FileArtifact& file, std::uint64_t previous, const ProjectRawContinuation& segment,
    const V& committed, const V& part) noexcept
try {
    if (!Eligible(file) || file.firstRawOrdinal != file.lastRawOrdinal || file.bytes.size() != file.sampledBytes) return;
    auto entry = std::make_unique<ReferenceCache::Entry>();
    auto& pins = entry->pins;
    pins.active = true;
    pins.remaining = 128;
    pins.PinSegment(segment);
    const auto* root = FileArtifactAccess::Root(project);
    if (!root || !pins.active) return;
    const auto pinAndRead = [&](std::wstring_view folder, std::uint64_t ordinal, V& value) {
        const auto name = Marker(ordinal);
        pins.PinMarker(*root, sample, folder, name);
        if (!pins.active) return false;
        const auto& pin = pins.entry.markers.back();
        return static_cast<bool>(ReadPinnedCheckpoint(pin.directory, name, pin.file, value));
    };
    V checked, checkedPart;
    if (!pinAndRead(L"file-checkpoints", file.ordinal, checked) ||
        !pinAndRead(L"file-part-checkpoints", file.firstRawOrdinal, checkedPart) ||
        !pins.active || pins.entry.markers.size() != 2 || pins.entry.segments.size() != 1 ||
        Evidence::WriteJson(checked) != Evidence::WriteJson(committed) ||
        Evidence::WriteJson(checkedPart) != Evidence::WriteJson(part)) return;
    entry->original = file;
    entry->previous = previous;
    for (auto& slot : cache.entries) {
        if (slot && slot->original.observation.path == file.observation.path) {
            slot = std::move(entry);
            return;
        }
    }
    cache.entries[cache.next] = std::move(entry);
    cache.next = (cache.next + 1) % cache.entries.size();
} catch (...) {
    // Optional retention cannot invalidate a successful commit.
}

const ReferenceCache::Entry* FindReference(const ReferenceCache& cache, const ProjectDocument& project,
    std::string_view sample, const FileArtifact& file)
{
    for (const auto& slot : cache.entries) {
        if (!slot) continue;
        const auto& original = slot->original;
        if (original.observation.path != file.observation.path || original.identity != file.identity ||
            original.readEnd100ns > file.readBegin100ns || original.ordinal >= file.ordinal ||
            original.lastRawOrdinal >= file.firstRawOrdinal) continue;
        bool matches = false;
        if (project.CheckRawContinuation(slot->pins.entry.segments.back(), sample, original.lastRawOrdinal,
                ProjectEvidenceLane::FileArtifacts, original.boundary.lastSequence, matches) && matches)
            return slot.get();
    }
    return nullptr;
}

ProjectResult NextForAppend(const ProjectDocument& project, std::string_view sample, std::uint64_t& ordinal,
    std::uint64_t& raw, std::uint64_t& sequence, const Cancel& cancel,
    std::uint64_t* sampledBytes = nullptr, std::uint64_t* completeCount = nullptr)
{
    SampleRecord sampleRecord;
    if (const auto status = project.ReadSample(sample, sampleRecord); !status) return status;
    ordinal = 1; raw = 1; sequence = 0;
    if (sampledBytes) *sampledBytes = 0;
    if (completeCount) *completeCount = 0;
    for (;;) {
        if (!raw) return Failure(ProjectError::LimitExceeded, "fileArtifactRawOrdinalExhausted");
        FileArtifact prior;
        const auto status = ReadOne(project, sample, ordinal, sequence, raw, prior, raw, false, {}, cancel);
        if (status.error == ProjectError::NotFound) {
            A::RawEvidenceScanResult scan;
            const ProjectRawEvidenceRead request{project.Info()->projectId, sample, raw, std::nullopt, sequence,
                {}, std::nullopt, ProjectEvidenceLane::FileArtifacts};
            const auto exists = project.ReadRawEvidenceSegment(request, scan);
            V part;
            const auto partExists = Checkpoint(project, sample, L"file-part-checkpoints", raw, part);
            if (exists.error != ProjectError::NotFound || partExists.error != ProjectError::NotFound)
                return Failure(ProjectError::RecoveryRequired, "fileArtifactUnpublishedTail");
            return {};
        }
        if (!status) return status;
        sequence = prior.boundary.lastSequence;
        if (sampledBytes) {
            if (prior.sampledBytes > kLast - *sampledBytes)
                return Failure(ProjectError::LimitExceeded, "fileArtifactAccountingOverflow");
            *sampledBytes += prior.sampledBytes;
        }
        if (completeCount && prior.complete) ++*completeCount;
        if (ordinal == kLast) return Failure(ProjectError::LimitExceeded, "fileArtifactOrdinalExhausted");
        ++ordinal;
    }
}
} // namespace

V ReferenceCacheStatus(const ReferenceCache& cache)
{
    std::uint64_t retained = 0, bytes = 0;
    for (const auto& entry : cache.entries) {
        if (!entry) continue;
        ++retained;
        bytes += entry->original.bytes.size();
    }
    return Object({{"reusedCount", Number(cache.count)}, {"savedContentBytes", Number(cache.saved)},
        {"sampleRegistrationPinned", V::makeBool(cache.registration != nullptr)},
        {"retainedEntries", Number(retained)}, {"retainedBytes", Number(bytes)}});
}

ProjectResult PrepareArtifactAppend(const ProjectDocument& project, std::string_view sample,
    std::uint64_t& ordinal, std::uint64_t& raw, std::uint64_t& sequence,
    std::uint64_t& sampledBytes, std::uint64_t& completeCount, const Cancel& cancel)
{
    return NextForAppend(project, sample, ordinal, raw, sequence, cancel, &sampledBytes, &completeCount);
}

ProjectResult StoreCaptured(ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    std::uint64_t previous, std::uint64_t& nextRaw, FileArtifact& artifact, HANDLE source, const Cancel& cancel, bool deliverBytes,
    ProjectRawContinuation* previousPart, ProjectRawPredecessorChecks* checks, ReferenceCache* cache,
    FileReferenceCaptureTiming* timing)
{
    if (!nextRaw || !ordinal || previous == kLast) return Failure(ProjectError::LimitExceeded, "fileArtifactSequenceExhausted");
    if (const auto status = Cancelled(cancel); !status) return status;
    const auto first = nextRaw;
    artifact.firstRawOrdinal = first;
    const bool live = source != INVALID_HANDLE_VALUE;
    if ((live || artifact.complete) && !artifact.identity)
        return Failure(ProjectError::InvalidArgument, "fileArtifactCaptureIdentity");
    const auto length = live ? artifact.identity->size : (artifact.complete ? static_cast<std::uint64_t>(artifact.bytes.size()) : 0);
    if (!live && artifact.complete && (artifact.sampledBytes != length || artifact.identity->size != length))
        return Failure(ProjectError::InvalidArgument, "fileArtifactOwnedLength");
    artifact.ordinal = ordinal;
    artifact.archiveDiagnostic = Object({{"published", V::makeBool(false)}, {"firstRawOrdinal", Number(first)}});
    using Cost = FileReferenceCaptureTiming;
    Sha256 sourceHash;
    {
        ReferenceInterval measure(timing, &Cost::sourceHashUs);
        if (const auto status = sourceHash.Start(); !status) return status;
    }
    Content readback;
    readback.retain = deliverBytes; // Same strict read, not a later whole-history readback.
    readback.cancel = cancel;
    {
        ReferenceInterval measure(timing, &Cost::strictReadbackUs);
        if (const auto status = readback.sha.Start(); !status) return status;
    }
    const auto readChunk = [&](char* destination, DWORD count, DWORD& read) -> ProjectResult {
        ReferenceInterval measure(timing, &Cost::sourceReadUs);
        if (!ReadFile(source, destination, count, &read, nullptr)) return WinFailure("fileArtifactRead", GetLastError());
        if (!read) return WinFailure("fileArtifactShortRead", ERROR_HANDLE_EOF);
        artifact.sampledBytes += read;
        return {};
    };
    const ReferenceCache::Entry* anchor = nullptr;
    if (cache && live && deliverBytes && artifact.observation.selectedReference && length && length <= ReferenceCache::maxBytes) {
        ReferenceInterval measure(timing, &Cost::cacheUs);
        anchor = FindReference(*cache, project, sample, artifact);
    }
    std::string staged;
    if (anchor) {
        staged.resize(static_cast<std::size_t>(length));
        const std::string_view original = anchor->original.bytes;
        if (original.size() != staged.size()) anchor = nullptr;
        for (std::size_t pos = 0; pos < staged.size();) {
            if (const auto status = Cancelled(cancel); !status) return status;
            DWORD read = 0;
            const auto count = static_cast<DWORD>((std::min)(kChunkBytes, staged.size() - pos));
            if (const auto status = readChunk(staged.data() + pos, count, read); !status) return status;
            // Compare the exact returned span while it is hot. A mismatch
            // still reads the remainder and writes the whole new source.
            if (anchor) {
                ReferenceInterval measure(timing, &Cost::compareUs);
                if (original.substr(pos, read) != std::string_view(staged.data() + pos, read)) anchor = nullptr;
            }
            pos += read;
        }
    }
    const auto bufferSize = static_cast<std::size_t>((std::min)(length, static_cast<std::uint64_t>(kChunkBytes)));
    std::string buffer(live && staged.empty() ? bufferSize : 0, '\0');
    std::uint64_t offset = 0, sequence = previous, rawOrdinal = nextRaw;
    ProjectRawContinuation pinned;
    // Consume only this writer's previous verified segment. A new writer has no
    // pin, so ProjectDocument checks the entire predecessor before appending.
    if (previousPart) pinned = std::move(*previousPart);
    bool done = false;
    while (!done) {
        bool finalPart = false;
        const auto append = [&](A::RawEvidenceArchive& writer) -> ProjectResult {
            const auto write = [&](std::string_view metadata, std::string_view bytes) -> ProjectResult {
                if (const auto status = Cancelled(cancel); !status) return status;
                const A::RawEvidenceInput input{metadata, bytes};
                const auto receipt = writer.Append(std::span(&input, 1));
                return receipt.result.status == A::SegmentWriteStatus::Ok ? ProjectResult{} :
                    Failure(ProjectError::IoError, "fileArtifactAppend", receipt.result.error.win32Error);
            };
            for (std::uint64_t chunk = 0; chunk < kChunksPerPart && offset < length; ++chunk) {
                if (const auto status = Cancelled(cancel); !status) return status;
                const auto count = static_cast<DWORD>((std::min)(length - offset, static_cast<std::uint64_t>(kChunkBytes)));
                std::string_view bytes;
                if (!staged.empty()) {
                    bytes = std::string_view(staged).substr(static_cast<std::size_t>(offset), count);
                } else if (live) {
                    DWORD read = 0;
                    if (const auto status = readChunk(buffer.data(), count, read); !status) return status;
                    bytes = std::string_view(buffer.data(), read);
                } else bytes = std::string_view(artifact.bytes).substr(static_cast<std::size_t>(offset), count);
                {
                    ReferenceInterval measure(timing, &Cost::sourceHashUs);
                    if (const auto status = sourceHash.Update(bytes); !status) return status;
                }
                if (!anchor) {
                    const auto json = Evidence::WriteJson(Object({{"kind", Text("file-artifact-chunk-v2")},
                        {"ordinal", Number(ordinal)}, {"offset", Number(offset)}}));
                    if (const auto status = write(json, bytes); !status) return status;
                }
                offset += bytes.size();
            }
            if (offset == length) {
                if (live) {
                    ReferenceInterval measure(timing, &Cost::sourceReadUs);
                    if (const auto status = FinishCapture(source, artifact, cancel); !status) return status;
                }
                std::string hash;
                {
                    ReferenceInterval measure(timing, &Cost::sourceHashUs);
                    if (const auto status = sourceHash.Finish(hash); !status) return status;
                }
                if (artifact.complete) {
                    if (!live && !artifact.contentSha256.empty() && artifact.contentSha256 != hash)
                        return Failure(ProjectError::Corrupt, "fileArtifactOwnedHash");
                    artifact.contentSha256 = std::move(hash);
                }
                auto metadata = Metadata(artifact);
                FileArtifact check;
                if (!Decode(metadata, check)) return Failure(ProjectError::InvalidArgument, "fileArtifactMetadata");
                if (anchor) {
                    const auto& original = anchor->original;
                    if (!Eligible(artifact) || original.contentSha256 != artifact.contentSha256)
                        return Failure(ProjectError::Corrupt, "fileArtifactReferenceDigest");
                    metadata = Object({{"kind", Text("file-artifact-content-link-v1")},
                        {"sourceOrdinal", Number(original.ordinal)}, {"sourceRawOrdinal", Number(original.firstRawOrdinal)},
                        {"sourcePreviousSequence", Number(anchor->previous)}, {"sourceArchiveSha256", Text(original.archiveSha256)},
                        {"artifact", metadata}});
                }
                const auto json = Evidence::WriteJson(metadata);
                if (const auto status = write(json, {}); !status) return status;
                finalPart = true;
            }
            return {};
        };
        A::RawEvidenceReceipt receipt;
        ProjectRawEvidenceWrite write{project.Info()->projectId, sample, rawOrdinal, sequence, append, ProjectEvidenceLane::FileArtifacts};
        write.previousVerified = &pinned;
        ProjectRawPredecessorChecks partChecks;
        if (checks) write.predecessorChecks = &partChecks;
        artifact.archiveDiagnostic = Object({{"published", V::makeBool(false)}, {"firstRawOrdinal", Number(first)},
            {"rawOrdinal", Number(rawOrdinal)}, {"writeAttempted", V::makeBool(true)},
            {"writtenEndOffset", V::makeNull()}, {"flushedEndOffset", V::makeNull()}, {"strictVerified", V::makeBool(false)}});
        // Only read/hash operations inside this particular append overlap
        // the writer. The staged read on a cache hit happened before it.
        const auto nestedBefore = timing ? timing->sourceReadUs + timing->sourceHashUs : 0;
        ProjectResult produced;
        {
            ReferenceInterval measure(timing, &Cost::writeFlushUs);
            produced = project.WriteRawEvidenceSegment(write, receipt);
        }
        if (timing) timing->writeFlushUs -= timing->sourceReadUs + timing->sourceHashUs - nestedBefore;
        if (checks) {
            checks->pinAccepted += partChecks.pinAccepted;
            checks->fullReadCalls += partChecks.fullReadCalls;
        }
        if (receipt.written) artifact.lastRawOrdinal = rawOrdinal;
        if (receipt.flushed) artifact.boundary = *receipt.flushed;
        artifact.archiveDiagnostic = Object({{"published", V::makeBool(false)}, {"firstRawOrdinal", Number(first)},
            {"rawOrdinal", Number(rawOrdinal)}, {"sampledBytes", Number(artifact.sampledBytes)},
            {"writtenEndOffset", receipt.written ? Number(receipt.written->byteOffset) : V::makeNull()},
            {"flushedEndOffset", receipt.flushed ? Number(receipt.flushed->byteOffset) : V::makeNull()},
            {"strictVerified", V::makeBool(false)}});
        if (!produced) return produced;
        if (!receipt.flushed) return Failure(ProjectError::IoError, "fileArtifactFlush");
        pinned.reset();
        const auto consume = [&](const auto&, const auto&, const std::vector<A::DecodedRecord>& records) {
            for (const auto& record : records) if (!readback.Feed(record, ordinal, finalPart)) return false;
            return true;
        };
        A::RawEvidenceScanResult scan;
        std::string hash;
        const ProjectRawEvidenceRead read{project.Info()->projectId, sample, rawOrdinal, std::nullopt, sequence,
            consume, std::nullopt, ProjectEvidenceLane::FileArtifacts, true};
        {
            ReferenceInterval measure(timing, &Cost::strictReadbackUs);
            // No more source reads after this part. Reuse only capacity.
            // Content::Bytes appends and hashes the actual archived data.
            if (live && deliverBytes && !anchor && first == rawOrdinal && finalPart &&
                length <= ReferenceCache::maxBytes) {
                auto& spare = staged.empty() ? buffer : staged;
                spare.clear();
                readback.bytes.swap(spare);
                readback.bytes.reserve(static_cast<std::size_t>(length));
            }
            const auto scanned = project.ReadRawEvidenceSegment(read, scan, &hash, &pinned);
            if (!readback.error) return readback.error;
            if (!scanned) return scanned;
            if (!scan.VerifiedBoundary(*receipt.flushed) || !IsHash(hash)) return Failure(ProjectError::Corrupt, "fileArtifactWriteReadback");
            if (readback.link.has_value() != (anchor != nullptr)) return Failure(ProjectError::Corrupt, "fileArtifactLinkReadback");
            if (anchor) {
                if (!finalPart || rawOrdinal != first || receipt.flushed->lastSequence != previous + 1 ||
                    receipt.flushed->blockOrdinal != 1 || readback.link->previous != anchor->previous ||
                    !MatchesLink(*readback.link, anchor->original, readback.artifact))
                    return Failure(ProjectError::Corrupt, "fileArtifactReferenceReadback");
                readback.bytes = std::move(staged);
            }
        }
        artifact.archiveSha256 = hash;
        artifact.archiveDiagnostic = Object({{"published", V::makeBool(false)}, {"firstRawOrdinal", Number(first)},
            {"rawOrdinal", Number(rawOrdinal)}, {"strictVerified", V::makeBool(true)}, {"sha256", Text(hash)}});
        auto part = EndMarkerFields(project, sample, "file-artifact-part-v2", rawOrdinal, sequence, *receipt.flushed, hash);
        part.emplace_back("artifactOrdinal", Number(ordinal));
        const auto marker = Object(std::move(part));
        if (const auto status = Cancelled(cancel); !status) return status;
        if (!anchor) {
            ReferenceInterval measure(timing, &Cost::publishUs);
            if (const auto status = Commit(project, sample, L"file-part-checkpoints", rawOrdinal, marker); !status) return status;
        }
        sequence = receipt.flushed->lastSequence;
        if (finalPart) {
            {
                ReferenceInterval measure(timing, &Cost::strictReadbackUs);
                if (!readback.terminal || Evidence::WriteJson(Metadata(readback.artifact)) != Evidence::WriteJson(Metadata(artifact)))
                    return Failure(ProjectError::Corrupt, "fileArtifactTerminalReadback");
            }
            auto checkpoint = EndMarkerFields(project, sample, anchor ? kLinkCheckpoint : "file-artifact-checkpoint-v2",
                ordinal, previous, *receipt.flushed, hash);
            checkpoint.emplace_back("firstRawOrdinal", Number(first));
            checkpoint.emplace_back("lastRawOrdinal", Number(rawOrdinal));
            if (anchor) checkpoint.emplace_back("part", marker);
            const auto committed = Object(std::move(checkpoint));
            auto diagnostic = Object({{"published", V::makeBool(true)}, {"firstRawOrdinal", Number(first)},
                {"lastRawOrdinal", Number(rawOrdinal)}, {"completeArchive", V::makeBool(artifact.complete)},
                {"bytesDelivered", V::makeBool(false)}, {"contentSha256", Text(artifact.contentSha256)}});
            if (const auto status = Cancelled(cancel); !status) return status;
            if (anchor) {
                ReferenceInterval measure(timing, &Cost::publishUs);
                // Remember pins the original's part directory and final marker.
                // Publish still validates the entire destination and flushes,
                // verifies and renames its staged file without replacement.
                const auto* root = FileArtifactAccess::Root(project);
                if (!root) return Failure(ProjectError::NotOpen, "project");
                if (const auto status = CheckNoPart(anchor->pins.entry.markers.back().directory, rawOrdinal); !status)
                    return status;
                if (const auto status = Publish(*root, {L"samples", WideAscii(sample), L"file-checkpoints"},
                        Marker(ordinal), committed, false); !status) return status;
            } else {
                ReferenceInterval measure(timing, &Cost::publishUs);
                if (const auto status = Commit(project, sample, L"file-checkpoints", ordinal, committed); !status) return status;
            }
            // 最终提交点之后不再做可失败的重读；所有内容/strict/SHA已在发布前核完。
            artifact.boundary = *receipt.flushed;
            artifact.lastRawOrdinal = rawOrdinal;
            artifact.archiveSha256 = std::move(hash);
            artifact.archiveDiagnostic = std::move(diagnostic);
            if (deliverBytes) artifact.bytes = std::move(readback.bytes);
            if (timing) timing->linked = anchor != nullptr;
            if (anchor) {
                ++cache->count;
                cache->saved += artifact.sampledBytes;
            } else if (cache) {
                ReferenceInterval measure(timing, &Cost::cacheUs);
                Remember(*cache, project, sample, artifact, previous, pinned, committed, marker);
            }
            nextRaw = rawOrdinal == kLast ? 0 : rawOrdinal + 1;
            if (previousPart) *previousPart = std::move(pinned);
            done = true;
        } else {
            if (rawOrdinal == kLast) return Failure(ProjectError::LimitExceeded, "fileArtifactRawOrdinalExhausted");
            ++rawOrdinal;
        }
    }
    return {};
}

// 原合成/导入调用仍可传拥有型完整字节；生产现场使用StoreCaptured的固定句柄。
ProjectResult Store(ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    std::uint64_t previous, FileArtifact& artifact)
{
    std::uint64_t raw = 1;
    if (ordinal > 1) {
        std::vector<FileArtifact> prior;
        if (const auto status = ReadThrough(project, sample, ordinal - 1, false, prior, {}, {}, false); !status) return status;
        if (prior.size() != 1 || prior.front().boundary.lastSequence != previous)
            return Failure(ProjectError::Corrupt, "fileArtifactPreviousSequence");
        if (prior.front().lastRawOrdinal == kLast) return Failure(ProjectError::LimitExceeded, "fileArtifactRawOrdinalExhausted");
        raw = prior.front().lastRawOrdinal + 1;
    }
    return StoreCaptured(project, sample, ordinal, previous, raw, artifact, INVALID_HANDLE_VALUE, {});
}

static ProjectResult ReadThroughImpl(const ProjectDocument& project, std::string_view sample, std::uint64_t maxOrdinal,
    bool collect, std::vector<FileArtifact>& artifacts, const FileArtifactByteVisitor& visitor, const Cancel& cancel,
    bool retainBytes, HistoryReader::State* history)
{
    artifacts.clear();
    SampleRecord record;
    if (const auto status = project.ReadSample(sample, record); !status) return status;
    if (!maxOrdinal) return Failure(ProjectError::InvalidArgument, "fileArtifactOrdinal");
    std::uint64_t previous = 0, raw = 1, firstOrdinal = 1;
    if (history && !history->prefix.empty()) {
        const auto& last = history->prefix.back();
        bool matches = false;
        if (const auto status = project.CheckRawContinuation(last.segments.back(), sample, last.lastRaw,
                ProjectEvidenceLane::FileArtifacts, last.lastSequence, matches); !status) return status;
        if (!matches) {
            history->prefix.clear();
            history->handles = 0;
        } else {
            // Keep the requested file in the scan even on reverse or repeated reads.
            const auto skip = (std::min)(maxOrdinal - 1, static_cast<std::uint64_t>(history->prefix.size()));
            if (skip) {
                // Pins protect existing files, not the absence of a sidecar.
                // Recheck only the latter for skipped links under one pinned directory.
                Directory parts;
                for (std::size_t i = 0; i < skip; ++i) {
                    const auto& entry = history->prefix[i];
                    if (!entry.embeddedPart) continue;
                    if (const auto status = Cancelled(cancel); !status) return status;
                    if (parts.path.empty()) {
                        if (const auto status = OpenParts(project, sample, parts); !status) return status;
                    }
                    if (const auto status = CheckNoPart(parts, entry.lastRaw); !status) return status;
                }
                const auto& boundary = history->prefix[static_cast<std::size_t>(skip - 1)];
                firstOrdinal = skip + 1;
                previous = boundary.lastSequence;
                raw = boundary.lastRaw == kLast ? 0 : boundary.lastRaw + 1;
            }
        }
    }
    for (std::uint64_t ordinal = firstOrdinal;; ++ordinal) {
        if (const auto status = Cancelled(cancel); !status) return status;
        if (!raw) return Failure(ProjectError::LimitExceeded, "fileArtifactRawOrdinalExhausted");
        FileArtifact artifact;
        const bool target = !collect && ordinal == maxOrdinal;
        HistoryReader::State::Candidate candidate;
        if (history && history->prefix.size() == ordinal - 1 && history->handles < HistoryReader::State::handleBudget) {
            candidate.active = true;
            candidate.remaining = HistoryReader::State::handleBudget - history->handles;
            // The prefix stays intact until ReadOne returns. The first entry
            // owns its entire directory chain and is charged in full.
            if (!history->prefix.empty()) candidate.historyParent = &history->prefix.front().segments.front();
        }
        const auto status = ReadOne(project, sample, ordinal, previous, raw, artifact, raw,
            target && retainBytes, target ? visitor : FileArtifactByteVisitor{}, cancel,
            candidate.active ? &candidate : nullptr);
        if (status.error == ProjectError::NotFound) {
            A::RawEvidenceScanResult scan;
            const ProjectRawEvidenceRead read{project.Info()->projectId, sample, raw, std::nullopt, previous,
                {}, std::nullopt, ProjectEvidenceLane::FileArtifacts};
            const auto exists = project.ReadRawEvidenceSegment(read, scan);
            V part;
            const auto partExists = Checkpoint(project, sample, L"file-part-checkpoints", raw, part);
            if (exists.error != ProjectError::NotFound || partExists.error != ProjectError::NotFound)
                return Failure(ProjectError::RecoveryRequired, "fileArtifactUnpublishedTail");
            return collect ? ProjectResult{} : status;
        }
        if (!status) return status;
        previous = artifact.boundary.lastSequence;
        if (history) {
            ++history->verified;
            if (candidate.active && !candidate.entry.segments.empty()) {
                candidate.entry.lastSequence = previous;
                candidate.entry.lastRaw = artifact.lastRawOrdinal;
                history->prefix.push_back(std::move(candidate.entry));
                history->handles += candidate.handles;
            }
        }
        if (collect || target) artifacts.push_back(std::move(artifact));
        if (ordinal == maxOrdinal) return {};
        if (ordinal == kLast) return Failure(ProjectError::LimitExceeded, "fileArtifactOrdinalExhausted");
    }
}
ProjectResult ReadThrough(const ProjectDocument& project, std::string_view sample, std::uint64_t maxOrdinal,
    bool collect, std::vector<FileArtifact>& artifacts, const FileArtifactByteVisitor& visitor, const Cancel& cancel, bool retainBytes)
{
    return ReadThroughImpl(project, sample, maxOrdinal, collect, artifacts, visitor, cancel, retainBytes, nullptr);
}

HistoryReader::HistoryReader(const ProjectDocument& project, std::string_view sample)
    : project_(project), sample_(sample), state_(std::make_unique<State>()) {}
HistoryReader::~HistoryReader() = default;
std::uint64_t HistoryReader::VerifiedArtifacts() const noexcept { return state_->verified; }
std::size_t HistoryReader::RetainedHandles() const noexcept { return state_->handles; }

ProjectResult HistoryReader::Read(std::uint64_t ordinal, FileArtifact& out, const std::atomic_bool* cancel)
{
    return Read(ordinal, out, Cancel([cancel] { return cancel && cancel->load(std::memory_order_relaxed); }));
}

ProjectResult HistoryReader::Read(std::uint64_t ordinal, FileArtifact& out, const std::function<bool()>& cancelled)
try {
    std::vector<FileArtifact> artifacts;
    if (const auto status = ReadThroughImpl(project_, sample_, ordinal, false, artifacts, {}, cancelled, true,
            state_.get()); !status) return status;
    if (artifacts.size() != 1) return Failure(ProjectError::NotFound, "fileArtifact");
    out = std::move(artifacts.front());
    return {};
} catch (const std::bad_alloc&) {
    return Failure(ProjectError::IoError, "fileHistoryAllocation", ERROR_NOT_ENOUGH_MEMORY);
} catch (...) {
    return Failure(ProjectError::IoError, "fileHistoryReadException");
}
} // namespace FileArtifactDetail

void FileArtifactWriter::EnableReferenceReuse()
{
    if (!referenceCache_) {
        referenceCache_ = std::make_shared<FileArtifactDetail::ReferenceCache>();
        referenceCache_->registration = FileArtifactAccess::PinWriterSample(project_, sampleId_);
    }
}

ProjectResult CaptureSelectedFileReference(ProjectDocument& project, std::string_view sample,
    const std::wstring& path, FileArtifact& out, const std::atomic_bool* cancellation)
{
    using namespace ProjectStorage;
    FileArtifact candidate;
    const auto fail = [&](ProjectResult status) {
        // 返回失败不授权使用半截/缺失bytes；归档中已提交事实由独立diagnostic保留。
        candidate.complete = false;
        candidate.bytes.clear();
        candidate.contentSha256.clear();
        if (candidate.state == "sampled" || candidate.state == "reading") candidate.state = "failed";
        if (candidate.readBegin100ns && !candidate.readEnd100ns) candidate.readEnd100ns = UtcNow();
        out = std::move(candidate);
        return status;
    };
    try {
        if (!project.Info()) return fail(Failure(ProjectError::NotOpen, "project"));
        if (project.Info()->access != ProjectAccess::ReadWrite) return fail(Failure(ProjectError::ReadOnly, "project"));
        if (!IsUuid(sample)) return fail(Failure(ProjectError::InvalidArgument, "sampleId"));
        const FileArtifactDetail::Cancel cancel = [cancellation] { return cancellation && cancellation->load(); };
        if (const auto status = FileArtifactDetail::Cancelled(cancel); !status) return fail(status);
        if (path.empty() || path.size() > 32768 || path.find(L'\0') != std::wstring::npos)
            return fail(Failure(ProjectError::InvalidArgument, "fileReferencePath"));
        const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr);
        if (count <= 0) return fail(WinFailure("fileReferencePathUtf8", GetLastError()));
        FileArtifactObservation observation;
        observation.selectedReference = true;
        observation.source.stream.clear();
        observation.operation = "selected-file-reference";
        observation.path.resize(static_cast<std::size_t>(count));
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
                observation.path.data(), count, nullptr, nullptr)) return fail(WinFailure("fileReferencePathUtf8", GetLastError()));
        std::uint64_t ordinal = 0, raw = 0, sequence = 0;
        if (const auto status = FileArtifactDetail::NextForAppend(project, sample, ordinal, raw, sequence, cancel); !status) return fail(status);
        Handle source;
        if (const auto status = FileArtifactDetail::OpenCapture(observation, candidate, source, cancel); !status) return fail(status);
        candidate.ordinal = ordinal;
        candidate.archiveDiagnostic = Object({{"published", Evidence::JsonValue::makeBool(false)}, {"firstRawOrdinal", Number(raw)}});
        if (!source) return fail(Failure(ProjectError::IoError, "fileReferenceUnavailable",
            candidate.win32Error ? candidate.win32Error : ERROR_NOT_SUPPORTED));
        if (const auto status = FileArtifactDetail::StoreCaptured(project, sample, ordinal, sequence, raw, candidate, source.get(), cancel); !status)
            return fail(status);
        // 原对象保持固定直至归档strict和最终拥有型交付完成；此处只从归档回读，不补读源路径。
        std::vector<FileArtifact> checked;
        if (const auto status = FileArtifactDetail::ReadThrough(project, sample, ordinal, false, checked, {}, cancel, true); !status) return fail(status);
        if (checked.size() != 1 || !checked.front().complete || !checked.front().observation.selectedReference ||
            checked.front().contentSha256 != candidate.contentSha256 || checked.front().identity != candidate.identity ||
            checked.front().bytes.size() != candidate.sampledBytes)
            return fail(Failure(ProjectError::Corrupt, "fileReferenceDelivery"));
        if (const auto status = FileArtifactDetail::Cancelled(cancel); !status) return fail(status);
        out = std::move(checked.front());
        return {};
    } catch (const std::bad_alloc&) { return fail(Failure(ProjectError::IoError, "fileReferenceAllocation", ERROR_NOT_ENOUGH_MEMORY)); }
      catch (const std::length_error&) { return fail(Failure(ProjectError::IoError, "fileReferenceAddressSpace", ERROR_NOT_ENOUGH_MEMORY)); }
      catch (...) { return fail(Failure(ProjectError::IoError, "fileReferenceException")); }
}

ProjectResult VisitFileArtifact(const ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    FileArtifact& out, const FileArtifactByteVisitor& visitor, const std::function<bool()>& cancel)
{
    try {
        std::vector<FileArtifact> artifacts;
        const auto status = FileArtifactDetail::ReadThrough(project, sample, ordinal, false, artifacts, visitor, cancel, false);
        if (!status) return status;
        if (artifacts.size() != 1) return ProjectStorage::Failure(ProjectError::NotFound, "fileArtifact");
        out = std::move(artifacts.front());
        return {};
    } catch (const std::bad_alloc&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadAllocation", ERROR_NOT_ENOUGH_MEMORY); }
      catch (const std::length_error&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadAddressSpace", ERROR_NOT_ENOUGH_MEMORY); }
      catch (...) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadException"); }
}

ProjectResult ReadFileArtifact(const ProjectDocument& project, std::string_view sample, std::uint64_t ordinal, FileArtifact& out)
{
    try {
        std::vector<FileArtifact> artifacts;
        const auto status = FileArtifactDetail::ReadThrough(project, sample, ordinal, false, artifacts);
        if (!status) return status;
        if (artifacts.size() != 1) return ProjectStorage::Failure(ProjectError::NotFound, "fileArtifact");
        out = std::move(artifacts.front());
        return {};
    } catch (const std::bad_alloc&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadAllocation", ERROR_NOT_ENOUGH_MEMORY); }
      catch (const std::length_error&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadAddressSpace", ERROR_NOT_ENOUGH_MEMORY); }
      catch (...) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactReadException"); }
}

ProjectResult ListFileArtifacts(const ProjectDocument& project, std::string_view sample, std::vector<FileArtifact>& out)
{
    try { return FileArtifactDetail::ReadThrough(project, sample, (std::numeric_limits<std::uint64_t>::max)(), true, out); }
    catch (const std::bad_alloc&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactListAllocation", ERROR_NOT_ENOUGH_MEMORY); }
    catch (const std::length_error&) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactListAddressSpace", ERROR_NOT_ENOUGH_MEMORY); }
    catch (...) { return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactListException"); }
}
} // namespace Ksword::BehaviorAnalysis
