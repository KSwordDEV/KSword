#pragma once

#include "../Archive/RawEvidenceArchive.h"
#include "ProjectDocument.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <functional>

namespace Ksword::BehaviorAnalysis {

// 每个检查点提交同序号 raw 和 records 的已刷前缀。
struct EtwCheckpointPrefix {
    ks::cli::behavior_analysis::archive::RawEvidenceBoundary end;
    std::string sha256;
};

struct ProjectEtwCheckpoint {
    EtwCheckpointPrefix raw;
    EtwCheckpointPrefix records;
    std::uint64_t planRawSequence = 0; // 本段第一条原始记录的流内序号。
    bool finalSegment = true; // 旧单段记录视为终段，连续段以实际尾记录为准。
    std::uint64_t rawFileBytes = 0; // 同次实际扫描所得完整文件长度，不以已校验前缀长度代替。
    Evidence::JsonValue planDocument; // 同次完整计划，兼容单记录与跨块文档。
    Evidence::JsonValue terminalDocument; // 同次完整来源终态，不从末个分片推测。
    std::vector<std::uint64_t> observationRawSequences; // 实际观察记录序号，不由计划/尾序号差推定。
};

// 只读扫描的可选投影入口；回调收到的引用仅在本次调用期间有效。
// 每条通过语义检查后可暂存草稿，但必须整段ReadEtwCheckpoint成功才能发布；失败/取消全部丢弃。
struct ProjectEtwReadOptions {
    std::function<bool(const ks::cli::behavior_analysis::archive::SegmentIdentity&,
        const ks::cli::behavior_analysis::archive::BlockInfo&,
        const ks::cli::behavior_analysis::archive::DecodedRecord&,
        const Evidence::JsonValue&)> visitor; // 原观察/旧单记录文档及原块；文档分片只走完整回调，不伪造记录。
    std::function<bool()> cancelled; // 调用方原取消状态，不取得控制权或创建新任务。
    std::function<bool(const Evidence::JsonValue&)> onPlan; // 完整计划通过来源语义核验后、首观察前调用。
    std::function<bool(const Evidence::JsonValue&)> onTerminal; // 完整终态通过语义核验后调用。
};

// 新来源代次沿已核验段号/原始序号追加，来源累计数仍从本次启动独立计数。
struct ProjectEtwAppend {
    ProjectEvidenceLane lane = ProjectEvidenceLane::Primary;
    std::uint64_t ordinal = 0;
    ProjectEtwCheckpoint previous;
};

} // namespace Ksword::BehaviorAnalysis
