#pragma once
#include "FileArtifact.h"
#include "ProjectStorage.h"
#include <bcrypt.h>
#include <algorithm>
#include <chrono>
#include <limits>
#include <new>
#include <stdexcept>

namespace Ksword::BehaviorAnalysis::FileArtifactDetail {

class ReferenceInterval {
    using Clock = std::chrono::steady_clock;
    std::uint64_t* total_;
    Clock::time_point begin_;
public:
    ReferenceInterval(FileReferenceCaptureTiming* timing, std::uint64_t FileReferenceCaptureTiming::*field)
        : total_(timing ? &(timing->*field) : nullptr), begin_(timing ? Clock::now() : Clock::time_point{}) {}
    ~ReferenceInterval() {
        if (total_) *total_ += static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - begin_).count());
    }
};

// One immutable history request. Only a fully pinned, verified contiguous
// prefix is reusable. A requested artifact's bytes are always decoded afresh.
class HistoryReader final {
public:
    struct State;
    HistoryReader(const ProjectDocument& project, std::string_view sample);
    ~HistoryReader();
    ProjectResult Read(std::uint64_t ordinal, FileArtifact& out, const std::atomic_bool* cancel = nullptr);
    // 同上，取消条件由回调给出；读取与核验过程中反复询问。
    ProjectResult Read(std::uint64_t ordinal, FileArtifact& out, const std::function<bool()>& cancelled);
    std::uint64_t VerifiedArtifacts() const noexcept;
    std::size_t RetainedHandles() const noexcept;
private:
    const ProjectDocument& project_;
    const std::string sample_;
    std::unique_ptr<State> state_;
};

Evidence::JsonValue Metadata(const FileArtifact& artifact);
bool Decode(const Evidence::JsonValue& value, FileArtifact& artifact);
ProjectResult Digest(std::string_view bytes, std::string& hash);

// 块大小是内存/封装粒度，不是文件或采样容量；文件跨任意多个原raw段。
inline constexpr std::size_t kChunkBytes = 1u << 20;
inline constexpr std::uint64_t kChunksPerPart = 64;
using Cancel = std::function<bool()>;
inline ProjectResult Cancelled(const Cancel& cancel)
{
    return cancel && cancel() ? ProjectStorage::Failure(ProjectError::IoError,
        "fileArtifactCancelled", ERROR_CANCELLED) : ProjectResult{};
}

// BCrypt每次只接ULONG长度；分块Update避免大于4GiB时长度窄化。
class Sha256 final {
public:
    Sha256() = default;
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    ~Sha256() { if (hash_) BCryptDestroyHash(hash_); if (provider_) BCryptCloseAlgorithmProvider(provider_, 0); }
    ProjectResult Start()
    {
        if (BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
            BCryptCreateHash(provider_, &hash_, nullptr, 0, nullptr, 0, 0) < 0)
            return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactHashProvider");
        return {};
    }
    ProjectResult Update(std::string_view bytes)
    {
        while (!bytes.empty()) {
            const auto count = (std::min)(bytes.size(), kChunkBytes);
            if (BCryptHashData(hash_, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())),
                    static_cast<ULONG>(count), 0) < 0)
                return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactHash");
            bytes.remove_prefix(count);
        }
        return {};
    }
    ProjectResult Finish(std::string& out)
    {
        unsigned char digest[32]{};
        if (BCryptFinishHash(hash_, digest, sizeof(digest), 0) < 0)
            return ProjectStorage::Failure(ProjectError::IoError, "fileArtifactHashFinish");
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (const auto byte : digest) { result.push_back(digits[byte >> 4]); result.push_back(digits[byte & 15]); }
        out = std::move(result);
        return {};
    }
private:
    BCRYPT_ALG_HANDLE provider_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
};

// 固定原本地对象，ShareRead禁止写/删；无句柄表示原有明确不完整状态。
ProjectResult OpenCapture(const FileArtifactObservation& observation, FileArtifact& artifact,
    ProjectStorage::Handle& file, const Cancel& cancel);
ProjectResult FinishCapture(HANDLE file, FileArtifact& artifact, const Cancel& cancel);

// Store保留原拥有型调用兼容；StoreCaptured在原worker内从固定句柄逐块写。
ProjectResult PrepareArtifactAppend(const ProjectDocument& project, std::string_view sample,
    std::uint64_t& ordinal, std::uint64_t& raw, std::uint64_t& sequence,
    std::uint64_t& sampledBytes, std::uint64_t& completeCount, const Cancel& cancel);
ProjectResult Store(ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    std::uint64_t previousSequence, FileArtifact& artifact);
ProjectResult StoreCaptured(ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    std::uint64_t previousSequence, std::uint64_t& nextRawOrdinal, FileArtifact& artifact,
    HANDLE source, const Cancel& cancel, bool deliverBytes = false,
    ProjectRawContinuation* previousPart = nullptr, ProjectRawPredecessorChecks* checks = nullptr,
    ReferenceCache* cache = nullptr, FileReferenceCaptureTiming* timing = nullptr);
Evidence::JsonValue ReferenceCacheStatus(const ReferenceCache& cache);
ProjectResult ReadThrough(const ProjectDocument& project, std::string_view sample,
    std::uint64_t maxOrdinal, bool collect, std::vector<FileArtifact>& artifacts,
    const FileArtifactByteVisitor& visitor = {}, const Cancel& cancel = {}, bool retainBytes = true);

} // namespace Ksword::BehaviorAnalysis::FileArtifactDetail
