#include "ProjectRawEvidence.h"

#include "ProjectStorage.h"
#include "../Archive/SegmentInspection.h"

#include <cstring>
#include <future>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
using ProjectStorage::Failure;

// Both chains are still open without delete sharing. If any component cannot
// be identified, keep the ordinary independent pins for this segment.
bool SameDirectoryChain(const std::vector<ProjectStorage::Handle>& held,
    const std::vector<ProjectStorage::Handle>& current)
{
    if (held.empty() || held.size() != current.size()) return false;
    for (std::size_t i = 0; i < held.size(); ++i) {
        FILE_ID_INFO a{}, b{};
        if (!GetFileInformationByHandleEx(held[i].get(), FileIdInfo, &a, sizeof(a)) ||
            !GetFileInformationByHandleEx(current[i].get(), FileIdInfo, &b, sizeof(b)) ||
            a.VolumeSerialNumber != b.VolumeSerialNumber ||
            std::memcmp(&a.FileId, &b.FileId, sizeof(a.FileId))) return false;
    }
    return true;
}

// 从已登记采样生成安全路径组件和段头身份。外来路径字符串不能进入归档位置。
ProjectResult ResolveRawEvidence(const ProjectDocument& project, std::string_view projectId,
    std::string_view sampleId, std::uint64_t ordinal, ProjectEvidenceLane lane, Archive::SegmentIdentity& identity,
    Archive::SegmentLogicalName& name, const SampleRecord* verifiedSample = nullptr)
{
    const auto* info = project.Info();
    if (!info) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (projectId != info->projectId) {
        return Failure(ProjectError::InvalidArgument, "archiveProjectIdMismatch");
    }

    if (verifiedSample && verifiedSample->info.sampleId != sampleId)
        return Failure(ProjectError::InvalidArgument, "archiveSampleIdMismatch");
    SampleRecord sample;
    if (!verifiedSample) { // 普通公开读写仍通过已提交目录核验采样描述。
        if (const auto status = project.ReadSample(sampleId, sample); !status) return status;
        verifiedSample = &sample;
    }
    identity = {Archive::StreamKind::Raw, ordinal, ProjectStorage::UuidBytes(info->projectId),
        ProjectStorage::UuidBytes(verifiedSample->info.sampleId)};
    auto resolvedName = Archive::NameInspectionSegment(identity);
    if (!resolvedName) {
        return Failure(ProjectError::InvalidArgument, "archiveOrdinal");
    }
    name = std::move(*resolvedName);
    if (lane == ProjectEvidenceLane::MixedEtw) name.streamDirectory = L"raw-etw";
    if (lane == ProjectEvidenceLane::MemorySnapshots) name.streamDirectory = L"raw-memory";
    if (lane == ProjectEvidenceLane::NativeExecution) name.streamDirectory = L"raw-native";
    if (lane == ProjectEvidenceLane::NetworkTraffic) name.streamDirectory = L"raw-network"; // 网络包使用独立原始坐标。
    if (lane == ProjectEvidenceLane::FileArtifacts) name.streamDirectory = L"raw-file"; // 文件快照不占API/内存流段号。
    if (lane == ProjectEvidenceLane::ApiCoverage) name.streamDirectory = L"raw-api-coverage"; // 保存真实Begin/Item/End原包。
    if (lane == ProjectEvidenceLane::CallbackProcessCreate) name.streamDirectory = L"raw-process-create"; // 同次原创建回调独立事实，不改旧ETW正文。
    if (lane == ProjectEvidenceLane::CallbackThreadNotify) name.streamDirectory = L"raw-thread-notify"; // 复用正式writer保存同环线程事实，不是采集旁路。
    if (lane == ProjectEvidenceLane::CallbackObjectHandle) name.streamDirectory = L"raw-object-handle"; // 同环PostOperation原事实独立归档，不生成迁移结论。
    return {};
}

} // namespace

struct ProjectRawContinuation::State {
    struct NativeDirectories {
        ProjectStorage::Directory directory;
        std::vector<ProjectStorage::Handle> rootPins;
    };
    // 串行原生writer只共用目录，不保留前段State/文件，避免形成不断增长的文件句柄链。
    std::shared_ptr<const NativeDirectories> nativeDirectories;
    // History readers charge directory handles to an independent pin and
    // keep that owner charged until its last borrower goes away. No chains.
    std::shared_ptr<const State> historyParent;
    ProjectStorage::Directory directory; // 固定采样/流目录，不能在证明存活期间替换父路径。
    std::vector<ProjectStorage::Handle> rootPins; // 跨ProjectDocument关闭仍保护根及祖先，证明不能套到替换目录。
    ProjectStorage::Handle file; // 来自strict+SHA同次读回，FILE_SHARE_READ禁止写入/删除。
    std::wstring rootPath;
    std::string projectId, sampleId;
    std::uint64_t ordinal = 0, lastSequence = 0;
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
};

bool ProjectRawContinuation::SharesDirectoriesWith(const ProjectRawContinuation& owner) const noexcept {
    return state_ && owner.state_ && state_->historyParent == owner.state_;
}
std::size_t ProjectRawContinuation::RetainedHandleCount() const noexcept {
    return state_ ? state_->rootPins.size() + state_->directory.pins.size() + (state_->file ? 1U : 0U) +
        (state_->nativeDirectories ? state_->nativeDirectories->rootPins.size() +
            state_->nativeDirectories->directory.pins.size() : 0U) : 0;
}
std::size_t ProjectRawContinuation::RetainedBytes() const noexcept {
    return state_ ? sizeof(State) + (state_->rootPath.capacity() + state_->directory.path.capacity() + 2) * sizeof(wchar_t) +
        state_->projectId.capacity() + state_->sampleId.capacity() + 2 +
        (state_->rootPins.capacity() + state_->directory.pins.capacity()) * sizeof(ProjectStorage::Handle) +
        (state_->nativeDirectories ? sizeof(State::NativeDirectories) +
            (state_->nativeDirectories->directory.path.capacity() + 1) * sizeof(wchar_t) +
            (state_->nativeDirectories->rootPins.capacity() + state_->nativeDirectories->directory.pins.capacity()) *
                sizeof(ProjectStorage::Handle) : 0U) : 0;
}
ProjectResult ProjectDocument::CheckRawContinuation(const ProjectRawContinuation& proof, std::string_view sample,
    std::uint64_t ordinal, ProjectEvidenceLane lane, std::uint64_t lastSequence, bool& matches) const {
    matches = false;
    const auto* root = RootForRead();
    if (!root) return Failure(ProjectError::NotOpen, "project");
    Archive::SegmentIdentity identity; Archive::SegmentLogicalName name;
    if (const auto status = ResolveRawEvidence(*this, Info()->projectId, sample, ordinal, lane, identity, name); !status) return status;
    const auto* pinned = proof.state_.get();
    matches = pinned && pinned->file && pinned->rootPath == root->path && pinned->projectId == Info()->projectId &&
        pinned->sampleId == sample && pinned->lane == lane && pinned->ordinal == ordinal && pinned->lastSequence == lastSequence;
    return {};
}

ProjectResult ProjectDocument::WriteRawEvidenceSegment(const ProjectRawEvidenceWrite& request,
                                                       Archive::RawEvidenceReceipt& out)
{
    out = {};
    if (request.predecessorChecks) *request.predecessorChecks = {};
    const auto* root = RootForRead();
    if (!root) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (Info()->access != ProjectAccess::ReadWrite) {
        return Failure(ProjectError::ReadOnly, "project");
    }
    if (!request.append || (request.ordinal == 1 && request.previousSequence.value_or(0) != 0) ||
        (request.ordinal > 1 && request.previousSequence.value_or(0) == 0)) {
        return Failure(ProjectError::InvalidArgument, "archiveWriter");
    }
    if (request.compressMemoryBlocks && request.lane != ProjectEvidenceLane::MemorySnapshots)
        return Failure(ProjectError::InvalidArgument, "archiveMemoryCompressionLane");

    Archive::SegmentIdentity identity;
    Archive::SegmentLogicalName name;
    if (const auto status = ResolveRawEvidence(*this, request.projectId, request.sampleId, request.ordinal,
            request.lane, identity, name); !status) {
        return status;
    }

    // 核对前段的完整前缀与末序号。无法确认边界时必须保留中断，不能追加新段掩盖短尾。
    const auto* pinned = request.previousVerified ? request.previousVerified->state_.get() : nullptr;
    const bool previousVerified = pinned && pinned->rootPath == root->path &&
        pinned->projectId == request.projectId && pinned->sampleId == request.sampleId &&
        pinned->lane == request.lane && pinned->ordinal == request.ordinal - 1 &&
        pinned->lastSequence == request.previousSequence.value_or(0);
    if (request.ordinal > 1 && previousVerified && request.predecessorChecks)
        ++request.predecessorChecks->pinAccepted;
    if (request.ordinal > 1 && !previousVerified) {
        const ProjectRawEvidenceRead previous{request.projectId, request.sampleId, request.ordinal - 1,
            std::nullopt, std::nullopt, {}, std::nullopt, request.lane};
        Archive::RawEvidenceScanResult checked;
        if (request.predecessorChecks) ++request.predecessorChecks->fullReadCalls;
        if (const auto status = ReadRawEvidenceSegment(previous, checked); !status) {
            return status;
        }
        if (!checked.checked || !checked.VerifiedBoundary(*checked.checked) ||
            checked.checked->lastSequence != *request.previousSequence) {
            return Failure(ProjectError::RecoveryRequired, "archivePreviousSegment");
        }
    }

    // 持有全部父目录的句柄。新目录只能由已持项目写锁的本线程建立。
    const auto sample = ProjectStorage::WideAscii(request.sampleId);
    ProjectStorage::Directory rawDirectory;
    const auto components = {std::wstring_view(L"samples"), std::wstring_view(sample), name.streamDirectory};
    const auto* directory = previousVerified && pinned->file && request.lane == ProjectEvidenceLane::NativeExecution &&
        pinned->nativeDirectories ? &pinned->nativeDirectories->directory : nullptr;
    if (!directory) {
        auto opened = ProjectStorage::OpenDirectory(*root, components, rawDirectory);
        if (opened.error == ProjectError::NotFound)
            opened = ProjectStorage::OpenDirectory(*root, components, rawDirectory, true);
        if (!opened) return opened;
        directory = &rawDirectory;
    }

    // 只用 CREATE_NEW 写新段。采样登记继续保留原有文档语义，刷盘端点仅由回执承载。
    const auto path = std::filesystem::path(directory->path) / name.fileName;
    Archive::RawEvidenceArchive writer(path, {identity, ProjectStorage::UtcNow()}, request.previousSequence,
        request.compressMemoryBlocks);
    const auto produce = request.append(writer);
    out = writer.Finish();
    if (!produce) {
        return produce;
    }
    if (out.result.status == Archive::SegmentWriteStatus::IoError) {
        return ProjectStorage::WinFailure("archiveRawWriter", out.result.error.win32Error);
    }
    return {};
}

ProjectResult ProjectDocument::ReadRawEvidenceSegment(const ProjectRawEvidenceRead& request,
                                                         Archive::RawEvidenceScanResult& out,
                                                         std::string* prefixHash,
                                                         ProjectRawContinuation* continuation) const
{
    return ReadRawEvidenceSegmentImpl(request, out, prefixHash, continuation, nullptr);
}

ProjectResult ProjectDocument::ReadRawEvidenceSegmentImpl(const ProjectRawEvidenceRead& request,
    Archive::RawEvidenceScanResult& out, std::string* prefixHash,
    ProjectRawContinuation* continuation, const SampleRecord* verifiedSample,
    const ProjectRawContinuation* historyParent) const
{
    out = {};
    // 输入与输出可为同一游标；先保留借用目录的所有权，再清空尚未核验的新输出。
    const auto directoryOwner = request.nativeDirectoryOwner ? request.nativeDirectoryOwner->state_ : nullptr;
    if (continuation) continuation->reset();
    if (prefixHash) prefixHash->clear();
    const auto* root = RootForRead();
    if (!root) {
        return Failure(ProjectError::NotOpen, "project");
    }
    if (request.endOffset && *request.endOffset > Archive::kMaxSegmentBytes) {
        return Failure(ProjectError::LimitExceeded, "archiveEndOffset");
    }

    Archive::SegmentIdentity identity;
    Archive::SegmentLogicalName name;
    if (const auto status = ResolveRawEvidence(*this, request.projectId, request.sampleId, request.ordinal,
            request.lane, identity, name, verifiedSample); !status) {
        return status;
    }

    // 与已登记采样的检查入口一样，通过同一个已验证的文件句柄完成整个扫描。
    ProjectStorage::Directory rawDirectory;
    const bool reuseNativeDirectory = directoryOwner && directoryOwner->file && directoryOwner->nativeDirectories &&
        request.lane == ProjectEvidenceLane::NativeExecution && directoryOwner->lane == request.lane &&
        directoryOwner->rootPath == root->path && directoryOwner->projectId == request.projectId &&
        directoryOwner->sampleId == request.sampleId &&
        (directoryOwner->ordinal == request.ordinal || (request.ordinal > 1 && directoryOwner->ordinal == request.ordinal - 1));
    const auto* directory = reuseNativeDirectory ? &directoryOwner->nativeDirectories->directory : nullptr;
    if (!directory) {
        if (const auto status = ProjectStorage::OpenDirectory(*root,
                {L"samples", ProjectStorage::WideAscii(request.sampleId), name.streamDirectory}, rawDirectory); !status)
            return status;
        directory = &rawDirectory;
    }
    ProjectStorage::Handle file;
    // 校验散列时从同一禁止写入及删除的句柄扫描与散列前缀。
    const DWORD share = request.endOffset && !prefixHash ? FILE_SHARE_READ | FILE_SHARE_WRITE : FILE_SHARE_READ;
    if (const auto status = ProjectStorage::OpenFile(*directory, name.fileName, GENERIC_READ,
            share, OPEN_EXISTING, file); !status) {
        return status;
    }
    if (request.maxFileBytes) {
        LARGE_INTEGER fileSize{}; // 从实际持有的段句柄读取字节长度。
        if (!GetFileSizeEx(file.get(), &fileSize)) {
            return ProjectStorage::WinFailure("archiveFileSize", GetLastError());
        }
        if (request.endOffset.value_or(static_cast<std::uint64_t>(fileSize.QuadPart)) > *request.maxFileBytes) {
            return Failure(ProjectError::LimitExceeded, "archiveFileSize");
        }
    }
    // Only a closed memory or file segment can use the bounded snapshot.
    // The worker owns immutable bytes only. The handle, writer, all callbacks
    // and publication stay on this thread. No partial digest can escape.
    const bool fullDigest = prefixHash && !request.endOffset &&
        (request.lane == ProjectEvidenceLane::MemorySnapshots || request.lane == ProjectEvidenceLane::FileArtifacts);
    std::future<std::pair<ProjectResult, std::string>> digest;
    std::size_t snapshotSize = 0;
    const Archive::SegmentSnapshotVisitor snapshot = [&](std::shared_ptr<const std::uint8_t[]> buffer, std::size_t size) {
        snapshotSize = size;
        auto work = [buffer = std::move(buffer), size] {
            std::pair<ProjectResult, std::string> result;
            result.first = ProjectStorage::HashArchiveBytes(
                std::string_view(reinterpret_cast<const char*>(buffer.get()), size), result.second);
            return result;
        };
        try {
            digest = std::async(std::launch::async, std::move(work));
        } catch (const std::system_error&) {
            // No worker was started. The original pinned handle remains available.
        } catch (const std::bad_alloc&) {
            // Fall back to the conventional hash after the same strict scan.
        }
    };
    out = Archive::ScanOpenRawEvidence(file.get(), identity, request.endOffset,
        request.previousSequence, request.visitor, request.retainRawMetadata, fullDigest ? &snapshot : nullptr);
    if (prefixHash && out.checked && out.VerifiedBoundary(*out.checked)) {
        if (digest.valid()) {
            auto [status, hash] = digest.get();
            if (!status) return status;
            if (!out.segment.framing.fileSizeKnown || out.segment.framing.fileBytes != snapshotSize ||
                out.checked->byteOffset != snapshotSize || !ProjectStorage::IsHash(hash))
                return Failure(ProjectError::Corrupt, "archiveSnapshotBoundary");
            *prefixHash = std::move(hash);
        } else if (const auto result = ProjectStorage::HashArchivePrefix(file.get(), out.checked->byteOffset, *prefixHash); !result)
            return result;
        // 仅完整文件可作为前段证明；前缀读取不能替跳过未核验的后缀。句柄从未释放/重开。
        if (continuation && out.segment.framing.fileSizeKnown &&
            out.checked->byteOffset == out.segment.framing.fileBytes)
        {
            auto pinned = std::make_shared<ProjectRawContinuation::State>();
            const auto* parent = historyParent ? historyParent->state_.get() : nullptr;
            if (request.lane == ProjectEvidenceLane::NativeExecution) {
                if (reuseNativeDirectory) pinned->nativeDirectories = directoryOwner->nativeDirectories;
                else {
                    auto directories = std::make_shared<ProjectRawContinuation::State::NativeDirectories>();
                    for (const auto& rootPin : root->pins) {
                        HANDLE duplicate = INVALID_HANDLE_VALUE;
                        if (!DuplicateHandle(GetCurrentProcess(), rootPin.get(), GetCurrentProcess(), &duplicate,
                                0, FALSE, DUPLICATE_SAME_ACCESS))
                            return ProjectStorage::WinFailure("archiveContinuationPin", GetLastError());
                        directories->rootPins.emplace_back(duplicate);
                    }
                    directories->directory = std::move(rawDirectory);
                    pinned->nativeDirectories = std::move(directories);
                }
            } else if (parent && !parent->historyParent && parent->file &&
                (request.lane == ProjectEvidenceLane::FileArtifacts || request.lane == ProjectEvidenceLane::MemorySnapshots) &&
                parent->lane == request.lane &&
                parent->projectId == request.projectId && parent->sampleId == request.sampleId &&
                parent->rootPath == root->path && parent->directory.path == rawDirectory.path &&
                SameDirectoryChain(parent->rootPins, root->pins) &&
                SameDirectoryChain(parent->directory.pins, rawDirectory.pins)) {
                pinned->historyParent = historyParent->state_;
            } else {
                for (const auto& rootPin : root->pins)
                {
                    HANDLE duplicate = INVALID_HANDLE_VALUE;
                    if (!DuplicateHandle(GetCurrentProcess(), rootPin.get(), GetCurrentProcess(), &duplicate,
                            0, FALSE, DUPLICATE_SAME_ACCESS))
                        return ProjectStorage::WinFailure("archiveContinuationPin", GetLastError());
                    ProjectStorage::Handle retained(duplicate);
                    pinned->rootPins.push_back(std::move(retained));
                }
                pinned->directory = std::move(rawDirectory);
            }
            pinned->rootPath = root->path;
            pinned->projectId = request.projectId;
            pinned->sampleId = request.sampleId;
            pinned->ordinal = request.ordinal;
            pinned->lastSequence = out.checked->lastSequence;
            pinned->lane = request.lane;
            pinned->file = std::move(file);
            continuation->state_ = std::move(pinned);
        }
    }
    return {};
}

} // namespace Ksword::BehaviorAnalysis
