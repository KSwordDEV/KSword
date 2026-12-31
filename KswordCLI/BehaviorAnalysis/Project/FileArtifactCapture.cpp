#include "FileArtifactInternal.h"

namespace Ksword::BehaviorAnalysis::FileArtifactDetail {
namespace {
using namespace ProjectStorage;

// 保留现有通用文件来源范围；不按PE格式过滤，不从离线路径补读。
std::wstring LocalPath(std::string_view path)
{
    if (path.empty() || path.size() > 32768 || path.find('\0') != std::string_view::npos) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), nullptr, 0);
    if (count <= 0) return {};
    std::wstring wide(static_cast<std::size_t>(count), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()), wide.data(), count)) return {};
    if (wide.starts_with(L"\\\\?\\") && wide.size() >= 7 && wide[5] == L':') wide.erase(0, 4);
    const bool drive = wide.size() >= 3 && ((wide[0] >= L'A' && wide[0] <= L'Z') ||
        (wide[0] >= L'a' && wide[0] <= L'z')) && wide[1] == L':' && (wide[2] == L'\\' || wide[2] == L'/');
    if (!drive || wide.find(L':', 2) != std::wstring::npos) return {};
    const wchar_t root[]{wide[0], L':', L'\\', L'\0'};
    if (GetDriveTypeW(root) != DRIVE_FIXED) return {};
    return wide;
}

bool Identity(HANDLE file, FileArtifactIdentity& out)
{
    FILE_ID_INFO id{};
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
    if (!GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) ||
        !GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard)) ||
        !GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic))) return false;
    if (standard.Directory || standard.EndOfFile.QuadPart < 0 ||
        (basic.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return false;
    }
    out.volumeSerial = id.VolumeSerialNumber;
    constexpr char digits[] = "0123456789abcdef";
    for (const auto byte : id.FileId.Identifier) { out.fileId.push_back(digits[byte >> 4]); out.fileId.push_back(digits[byte & 15]); }
    out.size = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
    out.creation100ns = static_cast<std::uint64_t>(basic.CreationTime.QuadPart);
    out.lastWrite100ns = static_cast<std::uint64_t>(basic.LastWriteTime.QuadPart);
    out.change100ns = static_cast<std::uint64_t>(basic.ChangeTime.QuadPart);
    return true;
}
} // namespace

ProjectResult OpenCapture(const FileArtifactObservation& observation, FileArtifact& artifact,
    ProjectStorage::Handle& file, const Cancel& cancel)
{
    if (const auto status = Cancelled(cancel); !status) return status;
    artifact = {};
    file.reset();
    artifact.observation = observation;
    artifact.readBegin100ns = UtcNow();
    const auto separator = observation.path.find_last_of("\\/");
    artifact.fileName = observation.path.substr(separator == std::string::npos ? 0 : separator + 1);
    const auto incomplete = [&](const char* state, DWORD error = 0) {
        artifact.state = state;
        artifact.win32Error = error;
        artifact.readEnd100ns = UtcNow();
        return ProjectResult{};
    };
    artifact.state = observation.path.empty() ? "path-unavailable" : "path-unsupported";
    const auto path = LocalPath(observation.path);
    if (path.empty()) return incomplete(artifact.state.c_str());
    if (!observation.selectedReference && !observation.source.timestamp100ns) return incomplete("source-time-unavailable");
    Handle candidate(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!candidate) return incomplete("unreadable", GetLastError());
    FileArtifactIdentity before;
    if (GetFileType(candidate.get()) != FILE_TYPE_DISK || !Identity(candidate.get(), before))
        return incomplete("identity-unavailable", GetLastError());
    artifact.identity = before;
    if (!observation.selectedReference && ((observation.eventIdentity && !observation.eventIdentity->MatchesSnapshot(before)) ||
        before.creation100ns > observation.source.timestamp100ns || before.lastWrite100ns > observation.source.timestamp100ns ||
        before.change100ns > observation.source.timestamp100ns)) return incomplete("changed");
    artifact.eventIdentityVerified = observation.eventIdentity.has_value();
    artifact.state = "reading";
    file = std::move(candidate);
    return {};
}

ProjectResult FinishCapture(HANDLE file, FileArtifact& artifact, const Cancel& cancel)
{
    if (const auto status = Cancelled(cancel); !status) return status;
    FileArtifactIdentity after;
    if (!Identity(file, after)) return WinFailure("fileArtifactFinalIdentity", GetLastError());
    if (!artifact.identity || *artifact.identity != after || artifact.sampledBytes != after.size)
        return Failure(ProjectError::StaleRevision, "fileArtifactSourceChanged");
    // 完整长度之外不得有额外字节；同一固定对象核EOF而不重新打开路径。
    char extra = 0;
    DWORD count = 0;
    if (!ReadFile(file, &extra, 1, &count, nullptr)) return WinFailure("fileArtifactSourceEof", GetLastError());
    if (count) return Failure(ProjectError::StaleRevision, "fileArtifactSourceGrew");
    artifact.readEnd100ns = UtcNow();
    artifact.state = "sampled";
    artifact.complete = true;
    return {};
}
} // namespace Ksword::BehaviorAnalysis::FileArtifactDetail
