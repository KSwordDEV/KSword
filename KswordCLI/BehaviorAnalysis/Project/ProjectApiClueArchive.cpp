#include "ProjectApiClueArchive.h"

#include <algorithm>

namespace Ksword::BehaviorAnalysis {
namespace {

namespace Archive = ks::cli::behavior_analysis::archive;
using V = Evidence::JsonValue;

constexpr std::size_t kBatchRows = 128; // 每个 Stored 块保留的线索上限。

} // namespace

ProjectResult WriteApiClueArchiveStream(ProjectDocument& document, const SampleInfo& sample,
    const ApiClueArchiveSource& rows, std::uint64_t sourceRows, Evidence::ApiMonitorArchiveSource source,
    Archive::RawEvidenceReceipt& receipt, bool mixedEtw)
{
    const auto* project = document.Info();
    if (!project || !rows) return {ProjectError::NotOpen, 0, "writeClueArchive"};
    const auto append = [&](Archive::RawEvidenceArchive& writer) -> ProjectResult {
        std::vector<Evidence::ArchivedApiMonitorClue> pending;
        std::uint64_t count = 0;
        const auto flush = [&]() -> ProjectResult {
            if (pending.empty()) return {};
            std::vector<std::string> metadata; metadata.reserve(pending.size());
            std::vector<Archive::RawEvidenceInput> inputs; inputs.reserve(pending.size());
            for (const auto& row : pending) {
                Evidence::JsonObject fields{{"kind", V::makeString(std::string(Evidence::kApiMonitorClueRecord))},
                    {"sourceSequence", V::makeString(std::to_string(row.sourceSequence))}};
                if (row.readerCreation) fields.emplace_back("readerCreation100ns", V::makeString(std::to_string(row.readerCreation)));
                metadata.push_back(Evidence::WriteJson(V::makeObject(std::move(fields))));
                inputs.push_back({metadata.back(), {reinterpret_cast<const char*>(&row.packet), sizeof(row.packet)}});
            }
            const auto written = writer.Append(inputs);
            if (written.result.status != Archive::SegmentWriteStatus::Ok) return {ProjectError::IoError, written.result.error.win32Error, "writeClueBlock"};
            pending.clear(); return {};
        };
        const auto result = rows([&](const auto& row) -> ProjectResult {
            if (count == UINT64_MAX) return {ProjectError::LimitExceeded, 0, "writeClueSequenceOverflow"};
            ++count; pending.push_back(row); return pending.size() == kBatchRows ? flush() : ProjectResult{};
        });
        if (!result) return result;
        // flushResult：写出最后一批未满 kBatchRows 的线索块的结果。
        if (const auto flushResult = flush(); !flushResult) return flushResult;
        Evidence::JsonObject fields{{"kind", V::makeString(std::string(Evidence::kApiMonitorClueEnd))},
            {"archiveSource", V::makeString(std::string(Evidence::ApiMonitorArchiveSourceName(source)))},
            {"sourceRows", V::makeString(std::to_string(sourceRows))}, {"clueRows", V::makeString(std::to_string(count))}};
        if (mixedEtw) fields.emplace_back("mixedEtw", V::makeBool(true));
        const auto metadata = Evidence::WriteJson(V::makeObject(std::move(fields)));
        const Archive::RawEvidenceInput end{metadata, {}};
        const auto written = writer.Append(std::span(&end, 1));
        return written.result.status == Archive::SegmentWriteStatus::Ok ? ProjectResult{} : ProjectResult{ProjectError::IoError, written.result.error.win32Error, "writeClueEnd"};
    };
    return document.WriteRawEvidenceSegment({project->projectId, sample.sampleId, 1, {}, append}, receipt);
}
ProjectResult WriteApiClueArchive(ProjectDocument& document, const SampleInfo& sample,
    std::span<const Evidence::ArchivedApiMonitorClue> rows, std::uint64_t sourceRows,
    Evidence::ApiMonitorArchiveSource source, Archive::RawEvidenceReceipt& receipt, bool mixedEtw)
{
    return WriteApiClueArchiveStream(document, sample, [&](const auto& accept) -> ProjectResult {
        for (const auto& row : rows) { const auto status = accept(row); if (!status) return status; } return {};
    }, sourceRows, source, receipt, mixedEtw);
}

} // namespace Ksword::BehaviorAnalysis
