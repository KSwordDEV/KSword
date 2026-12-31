#include "FileArtifactInternal.h"
#include <filesystem>

namespace Ksword::BehaviorAnalysis {

// 候选只写固定临时句柄；所有分段/全内容SHA/末态成功后才改名发布。
ProjectResult ExportFileArtifact(const ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, const std::wstring& destination, std::string_view password, std::string& exportedSha256) try
{
    using namespace ProjectStorage;
    exportedSha256.clear();
    if (!password.empty() && password != "ksword") return Failure(ProjectError::InvalidArgument, "fileArtifactXorPassword");
    const std::filesystem::path path(destination);
    if (!path.is_absolute() || path.filename().empty() || path.filename() == L"." || path.filename() == L"..")
        return Failure(ProjectError::InvalidArgument, "fileArtifactExportPath");
    if (path.filename().wstring().find_first_of(L":\\/") != std::wstring::npos)
        return Failure(ProjectError::InvalidArgument, "fileArtifactExportName");
    Directory parent;
    if (const auto status = OpenRoot(path.parent_path().wstring(), false, true, parent); !status) return status;
    std::string id;
    if (const auto status = NewId(id); !status) return status;
    const auto temporary = L".file-artifact-" + WideAscii(id) + L".tmp";
    Handle file;
    if (const auto status = OpenFile(parent, temporary, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_NEW, file); !status) return status;
    bool published = false;
    struct Cleanup {
        Handle& file;
        bool& published;
        ~Cleanup() {
            if (!published) {
                FILE_DISPOSITION_INFO disposition{TRUE};
                SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            }
        }
    } cleanup{file, published};
    FileArtifactDetail::Sha256 hash;
    if (const auto status = hash.Start(); !status) return status;
    std::string xorBuffer;
    std::uint64_t writtenBytes = 0;
    const auto consume = [&](std::uint64_t offset, std::string_view bytes) -> ProjectResult {
        if (offset != writtenBytes) return Failure(ProjectError::Corrupt, "fileArtifactExportOrder");
        // Legacy inline记录可能大于一个块；输出端同样按1MiB处理，不按DWORD截断。
        while (!bytes.empty()) {
            const auto count = (std::min)(bytes.size(), FileArtifactDetail::kChunkBytes);
            auto block = bytes.substr(0, count);
            if (!password.empty()) {
                xorBuffer.assign(block);
                for (std::size_t index = 0; index < count; ++index)
                    xorBuffer[index] = static_cast<char>(static_cast<unsigned char>(xorBuffer[index]) ^
                        static_cast<unsigned char>(password[(writtenBytes + index) % password.size()]));
                block = xorBuffer;
            }
            DWORD written = 0;
            if (!WriteFile(file.get(), block.data(), static_cast<DWORD>(count), &written, nullptr))
                return WinFailure("fileArtifactExportWrite", GetLastError());
            if (written != count) return WinFailure("fileArtifactExportShortWrite", ERROR_WRITE_FAULT);
            if (const auto status = hash.Update(block); !status) return status;
            writtenBytes += count;
            bytes.remove_prefix(count);
        }
        return {};
    };
    FileArtifact artifact;
    if (const auto status = VisitFileArtifact(project, sample, ordinal, artifact, consume); !status) return status;
    if (!artifact.complete || artifact.sampledBytes != writtenBytes)
        return Failure(ProjectError::RecoveryRequired, "fileArtifactIncomplete");
    std::string expectedHash;
    if (const auto status = hash.Finish(expectedHash); !status) return status;
    if (!FlushFileBuffers(file.get())) return WinFailure("fileArtifactExportFlush", GetLastError());
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) return WinFailure("fileArtifactExportSize", GetLastError());
    if (size.QuadPart < 0 || static_cast<std::uint64_t>(size.QuadPart) != writtenBytes)
        return Failure(ProjectError::Corrupt, "fileArtifactExportSize");
    std::string actual;
    if (!writtenBytes) {
        if (const auto status = FileArtifactDetail::Digest({}, actual); !status) return status;
    } else if (const auto status = HashArchivePrefix(file.get(), writtenBytes, actual); !status) return status;
    if (actual != expectedHash) return Failure(ProjectError::Corrupt, "fileArtifactExportReadback");
    const auto finalPath = (std::filesystem::path(parent.path) / path.filename()).wstring();
    if (const auto status = RenamePinnedFile(file, finalPath, false); !status)
        return WinFailure("fileArtifactExportPublish", status.nativeError);
    published = true;
    file = Handle{};
    Handle output;
    if (const auto status = OpenFile(parent, path.filename().wstring(), GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, output); !status)
        return status.nativeError ? WinFailure("fileArtifactExportPublishedOpen", status.nativeError) : status;
    if (!GetFileSizeEx(output.get(), &size)) return WinFailure("fileArtifactExportPublishedSize", GetLastError());
    if (size.QuadPart < 0 || static_cast<std::uint64_t>(size.QuadPart) != writtenBytes)
        return Failure(ProjectError::Corrupt, "fileArtifactExportPublishedSize");
    std::string finalHash;
    if (!writtenBytes) {
        if (const auto status = FileArtifactDetail::Digest({}, finalHash); !status) return status;
    } else if (const auto status = HashArchivePrefix(output.get(), writtenBytes, finalHash); !status) return status;
    if (finalHash != expectedHash) return Failure(ProjectError::Corrupt, "fileArtifactExportPublishedReadback");
    exportedSha256 = std::move(finalHash);
    return {};
} catch (const std::bad_alloc&) {
    return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactExportAllocation", ERROR_NOT_ENOUGH_MEMORY);
} catch (const std::length_error&) {
    return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactExportAddressSpace", ERROR_NOT_ENOUGH_MEMORY);
} catch (...) {
    return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactExportException");
}
} // namespace Ksword::BehaviorAnalysis
