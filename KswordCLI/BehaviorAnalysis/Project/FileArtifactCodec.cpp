#include "FileArtifactInternal.h"

namespace Ksword::BehaviorAnalysis::FileArtifactDetail {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;

V Optional(const std::optional<std::uint64_t>& value) { return value ? Number(*value) : V::makeNull(); }
V Identity(const std::optional<FileArtifactIdentity>& identity)
{
    if (!identity) return V::makeNull();
    if (identity->objectOnly) return Object({{"volumeSerial", Number(identity->volumeSerial)}, {"fileId", Text(identity->fileId)},
        {"size", V::makeNull()}, {"creation100ns", V::makeNull()}, {"lastWrite100ns", V::makeNull()}, {"change100ns", V::makeNull()}});
    return Object({{"volumeSerial", Number(identity->volumeSerial)}, {"fileId", Text(identity->fileId)},
        {"size", Number(identity->size)}, {"creation100ns", Number(identity->creation100ns)},
        {"lastWrite100ns", Number(identity->lastWrite100ns)}, {"change100ns", Number(identity->change100ns)}});
}
bool Hex(std::string_view value, std::size_t count)
{
    return value.size() == count && std::all_of(value.begin(), value.end(), [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}
bool DecodeIdentity(const V* value, std::optional<FileArtifactIdentity>& out)
{
    if (!value) return false;
    if (value->isNull()) { out.reset(); return true; }
    FileArtifactIdentity identity;
    if (!Fields(*value, {"volumeSerial", "fileId", "size", "creation100ns", "lastWrite100ns", "change100ns"}) ||
        !GetNumber(*value, "volumeSerial", identity.volumeSerial) || !GetString(*value, "fileId", identity.fileId) || !Hex(identity.fileId, 32)) return false;
    identity.objectOnly = IsNull(*value, "size") && IsNull(*value, "creation100ns") && IsNull(*value, "lastWrite100ns") && IsNull(*value, "change100ns");
    if (!identity.objectOnly && (!GetNumber(*value, "size", identity.size) || !GetNumber(*value, "creation100ns", identity.creation100ns) ||
        !GetNumber(*value, "lastWrite100ns", identity.lastWrite100ns) || !GetNumber(*value, "change100ns", identity.change100ns))) return false;
    out = std::move(identity);
    return true;
}
bool DecodeOptional(const V& value, std::string_view key, std::optional<std::uint64_t>& out)
{
    if (IsNull(value, key)) { out.reset(); return true; }
    std::uint64_t number = 0;
    if (!GetNumber(value, key, number)) return false;
    out = number;
    return true;
}
bool Boolean(const V& value, std::string_view key, bool& out)
{
    const auto* field = value.find(key);
    return field && field->tryGetBool(out);
}
} // namespace

V Metadata(const FileArtifact& artifact)
{
    const auto& source = artifact.observation.source;
    const auto selected = artifact.observation.selectedReference;
    const auto origin = selected ? V::makeNull() : Object({{"stream", Text(source.stream)}, {"segmentOrdinal", Number(source.segmentOrdinal)},
        {"recordSequence", Number(source.recordSequence)}, {"recordOffset", Number(source.recordOffset)},
        {"segmentSha256", Text(source.segmentSha256)}, {"sourceSequence", Number(source.sourceSequence)},
        {"timestamp100ns", Number(source.timestamp100ns)}, {"pid", Number(source.pid)},
        {"processCreation100ns", Number(source.processCreation100ns)}, {"tid", Number(source.tid)},
        {"threadCreation100ns", Optional(source.threadCreation100ns)}, {"sessionIdentity", Number(source.sessionIdentity)}});
    return Object({{"kind", Text(selected ? "file-reference-v2" : "file-artifact-v1")}, {"ordinal", Number(artifact.ordinal)},
        {"source", origin}, {"operation", Text(artifact.observation.operation)}, {"path", Text(artifact.observation.path)},
        {"completedBytes", Optional(artifact.observation.completedBytes)}, {"eventIdentity", Identity(artifact.observation.eventIdentity)},
        {"fileName", Text(artifact.fileName)}, {"state", Text(artifact.state)}, {"win32Error", Number(artifact.win32Error)},
        {"readBegin100ns", Number(artifact.readBegin100ns)}, {"readEnd100ns", Number(artifact.readEnd100ns)},
        {"identity", Identity(artifact.identity)}, {"sampledBytes", Number(artifact.sampledBytes)},
        {"complete", V::makeBool(artifact.complete)}, {"eventIdentityVerified", V::makeBool(artifact.eventIdentityVerified)},
        {"contentSha256", Text(artifact.contentSha256)},
        {"contentMeaning", Text(selected ? "user-selected-reference-snapshot" : "writer-time-file-snapshot")}});
}

bool Decode(const V& value, FileArtifact& artifact)
{
    if (!Fields(value, {"kind", "ordinal", "source", "operation", "path", "completedBytes", "eventIdentity", "fileName", "state", "win32Error",
        "readBegin100ns", "readEnd100ns", "identity", "sampledBytes", "complete", "eventIdentityVerified", "contentSha256", "contentMeaning"}) ||
        !GetNumber(value, "ordinal", artifact.ordinal) || !artifact.ordinal) return false;
    const auto* source = value.find("source");
    auto& target = artifact.observation.source;
    std::uint64_t pid = 0, tid = 0, error = 0;
    artifact.observation.selectedReference = IsString(value, "kind", "file-reference-v2");
    if (artifact.observation.selectedReference) {
        if (!IsString(value, "contentMeaning", "user-selected-reference-snapshot") || !source || !source->isNull() ||
            !IsString(value, "operation", "selected-file-reference") || !IsNull(value, "completedBytes") || !IsNull(value, "eventIdentity")) return false;
        target = {};
        target.stream.clear(); // C++结构也不伪造raw流定位；JSON以source:null表达所有坐标未采。
    } else {
        if (!IsString(value, "kind", "file-artifact-v1") || !IsString(value, "contentMeaning", "writer-time-file-snapshot") || !source ||
            !Fields(*source, {"stream", "segmentOrdinal", "recordSequence", "recordOffset", "segmentSha256", "sourceSequence", "timestamp100ns",
                "pid", "processCreation100ns", "tid", "threadCreation100ns", "sessionIdentity"}) ||
            !GetString(*source, "stream", target.stream) || (target.stream != "raw" && target.stream != "raw-etw") ||
            !GetNumber(*source, "segmentOrdinal", target.segmentOrdinal) || !target.segmentOrdinal ||
            !GetNumber(*source, "recordSequence", target.recordSequence) || !target.recordSequence ||
            !GetNumber(*source, "recordOffset", target.recordOffset) || !target.recordOffset || !GetHash(*source, "segmentSha256", target.segmentSha256) ||
            !GetNumber(*source, "sourceSequence", target.sourceSequence) || !GetNumber(*source, "timestamp100ns", target.timestamp100ns) ||
            !GetNumber(*source, "pid", pid) || !pid || pid >= UINT32_MAX ||
            !GetNumber(*source, "processCreation100ns", target.processCreation100ns) || !target.processCreation100ns ||
            !GetNumber(*source, "tid", tid) || tid > UINT32_MAX || !DecodeOptional(*source, "threadCreation100ns", target.threadCreation100ns) ||
            !GetNumber(*source, "sessionIdentity", target.sessionIdentity)) return false;
        target.pid = static_cast<std::uint32_t>(pid);
        target.tid = static_cast<std::uint32_t>(tid);
    }
    if (!GetString(value, "operation", artifact.observation.operation) ||
        (artifact.observation.selectedReference ? artifact.observation.operation != "selected-file-reference" :
            (artifact.observation.operation != "write-file" && artifact.observation.operation != "copy-file" &&
                artifact.observation.operation != "rename-file" && artifact.observation.operation != "etw-file-complete")) ||
        !GetString(value, "path", artifact.observation.path) || (!artifact.observation.path.empty() && !IsText(artifact.observation.path, 32768)) ||
        !DecodeOptional(value, "completedBytes", artifact.observation.completedBytes) ||
        !DecodeIdentity(value.find("eventIdentity"), artifact.observation.eventIdentity) ||
        !GetString(value, "fileName", artifact.fileName) || (!artifact.fileName.empty() && !IsText(artifact.fileName, 32768)) ||
        !GetString(value, "state", artifact.state) || !IsText(artifact.state, 64) || !GetNumber(value, "win32Error", error) || error > UINT32_MAX ||
        !GetNumber(value, "readBegin100ns", artifact.readBegin100ns) || !GetNumber(value, "readEnd100ns", artifact.readEnd100ns) ||
        artifact.readEnd100ns < artifact.readBegin100ns || !DecodeIdentity(value.find("identity"), artifact.identity) ||
        !GetNumber(value, "sampledBytes", artifact.sampledBytes) || !Boolean(value, "complete", artifact.complete) ||
        !Boolean(value, "eventIdentityVerified", artifact.eventIdentityVerified) || !GetString(value, "contentSha256", artifact.contentSha256)) return false;
    artifact.win32Error = static_cast<std::uint32_t>(error);
    if (artifact.observation.selectedReference && (artifact.eventIdentityVerified || artifact.observation.path.empty())) return false;
    if (artifact.eventIdentityVerified && (!artifact.identity || !artifact.observation.eventIdentity ||
        !artifact.observation.eventIdentity->MatchesSnapshot(*artifact.identity))) return false;
    if (artifact.identity && artifact.identity->objectOnly) return false;
    return artifact.complete ? artifact.state == "sampled" && artifact.identity && artifact.identity->size == artifact.sampledBytes &&
        !artifact.win32Error && IsHash(artifact.contentSha256) && !artifact.observation.path.empty() : artifact.contentSha256.empty();
}

ProjectResult Digest(std::string_view bytes, std::string& hash)
{
    hash.clear();
    Sha256 digest;
    if (const auto status = digest.Start(); !status) return status;
    if (const auto status = digest.Update(bytes); !status) return status;
    return digest.Finish(hash);
}
} // namespace Ksword::BehaviorAnalysis::FileArtifactDetail

namespace Ksword::BehaviorAnalysis {
Evidence::JsonValue FileArtifactJson(const FileArtifact& artifact)
{
    using namespace ProjectStorage;
    return Object({{"artifact", FileArtifactDetail::Metadata(artifact)}, {"stream", Text("raw-file")},
        {"archiveSha256", Text(artifact.archiveSha256)}, {"endOffset", Number(artifact.boundary.byteOffset)},
        {"lastSequence", Number(artifact.boundary.lastSequence)}, {"archiveDiagnostic", artifact.archiveDiagnostic},
        {"firstRawOrdinal", Number(artifact.firstRawOrdinal)}, {"lastRawOrdinal", Number(artifact.lastRawOrdinal)},
        {"archiveShaMeaning", Text("last-raw-segment-sha256")}});
}
} // namespace Ksword::BehaviorAnalysis
