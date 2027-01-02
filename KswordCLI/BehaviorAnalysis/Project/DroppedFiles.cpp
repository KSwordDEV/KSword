#include "DroppedFiles.h"

#include "FileArtifactInternal.h"

#include <algorithm>
#include <map>
#include <tuple>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {

// PlainPath：去掉长路径前缀。写入记录的路径来自文件句柄，带这个前缀；改名记录来自调用参数，不带。
std::string PlainPath(const std::string& path)
{
    constexpr std::string_view local = "\\\\?\\", share = "\\\\?\\UNC\\"; // 本地与网络路径的前缀。
    if (path.starts_with(share))
    {
        return "\\\\" + path.substr(share.size());
    }
    return path.starts_with(local) ? path.substr(local.size()) : path;
}

// FileKey：进程 PID、进程创建时间与小写路径。PID 会被系统重新分配，只比较 PID 会把两个进程写的文件并成一项。
using FileKey = std::tuple<std::uint32_t, std::uint64_t, std::string>;

// Key：同一进程写的同一路径归为一项；路径未知的记录各自单列。
FileKey Key(const FileArtifact& artifact)
{
    auto path = PlainPath(artifact.observation.path); // 比较用的小写路径。
    std::transform(path.begin(), path.end(), path.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    const auto& source = artifact.observation.source; // 写入文件的进程。
    return {source.pid, source.processCreation100ns, path.empty() ? '#' + std::to_string(artifact.ordinal) : path};
}

// TimeOf：写入时间；API 来源是事件时间，其它来源用读取内容的时间。
std::uint64_t TimeOf(const FileArtifact& artifact)
{
    const auto& source = artifact.observation.source; // 来源。
    return source.stream == "raw" && source.timestamp100ns ? source.timestamp100ns : artifact.readBegin100ns;
}

// Analyze：从归档读出内容并分析；内容不随结果返回。
// 传入 isCanceled：读取与核验过程中反复询问，取消时按读取失败返回。
// 传出：归档读取失败时的错误；内容不完整或过大属于正常情况，只写进 file.skipped。
ProjectResult Analyze(FileArtifactDetail::HistoryReader& history, DroppedFile& file, const std::function<bool()>& isCanceled)
{
    if (!file.artifact.complete)
    {
        file.skipped = "incomplete";
        return {};
    }
    if (file.artifact.sampledBytes > kStaticFileLimit)
    {
        file.skipped = "too-large";
        return {};
    }
    FileArtifact content; // 重新核验后读出的完整内容。
    const auto status = history.Read(file.artifact.ordinal, content, isCanceled); // 读取结果。
    if (!status || !content.complete)
    {
        file.skipped = "read-failed";
        return status ? ProjectStorage::Failure(ProjectError::Corrupt, "droppedFileContent") : status;
    }
    file.facts = AnalyzeStaticFile(std::vector<std::uint8_t>(content.bytes.begin(), content.bytes.end()));
    return {};
}

} // namespace

DroppedFileList CollectDroppedFiles(const ProjectDocument& project, std::string_view sampleId,
    const std::vector<FileArtifact>* artifacts, const std::function<bool()>& isCanceled)
{
    DroppedFileList out;             // 输出。
    std::vector<FileArtifact> owned; // 调用方没有提供清单时在这里读取。
    if (!artifacts)
    {
        out.status = ListFileArtifacts(project, sampleId, owned);
        artifacts = &owned;
    }
    // 1) 合并同一文件的多份内容：优先最后一份完整的，没有完整的就用最后一份。
    std::map<FileKey, std::size_t> index; // 归并键 → 下标。
    for (const auto& artifact : *artifacts)
    {
        if (artifact.observation.selectedReference)
        {
            continue; // 用户手动选择的参考文件不是目标写出来的。
        }
        const auto [found, inserted] = index.try_emplace(Key(artifact), out.files.size());
        if (inserted)
        {
            DroppedFile file; // 新的一项。
            file.artifact = artifact;
            file.path = PlainPath(artifact.observation.path);
            file.first = TimeOf(artifact);
            out.files.push_back(std::move(file));
            continue;
        }
        auto& file = out.files[found->second]; // 已有的一项。
        ++file.versions;
        file.first = (std::min)(file.first, TimeOf(artifact));
        if (artifact.complete || !file.artifact.complete)
        {
            file.artifact = artifact;
        }
    }
    std::stable_sort(out.files.begin(), out.files.end(), [](const DroppedFile& left, const DroppedFile& right) { return left.first < right.first; });
    // 2) 逐个读出内容分析；同一个读取器只核验一次前面的段。
    FileArtifactDetail::HistoryReader history(project, sampleId); // 归档读取器。
    const std::function<bool()> canceled = [&isCanceled] { return isCanceled && isCanceled(); }; // 是否要求取消。
    for (auto& file : out.files)
    {
        out.canceled = canceled();
        if (out.canceled)
        {
            return out;
        }
        const auto status = Analyze(history, file, canceled); // 一个文件读不出来时继续处理其余文件，保留首个错误。
        out.canceled = canceled(); // 大文件读取期间也可能取消，最后一个文件同样要算。
        if (out.canceled)
        {
            file.skipped = status ? file.skipped : std::string(); // 被取消打断的文件不算读取失败。
            return out;
        }
        if (out.status && !status)
        {
            out.status = status;
        }
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis
