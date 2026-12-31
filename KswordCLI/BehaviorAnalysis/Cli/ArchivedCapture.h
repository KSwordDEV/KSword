#pragma once

#include "Protocol.h"
#include "../Project/ProjectDocument.h"
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ks::cli::behavior_analysis {

// 时间筛选使用原始时间单位；QPC不转换为墙钟，sample-time读取各lane连续有界多段。
struct ArchivedCaptureTimeQuery {
    std::string order = "source"; // source坐标顺序，time段内分组，sample-time跨段同钟窗口。
    std::string domain = "all"; // all保留全部时间域，范围筛选须指定filetime-100ns或qpc。
    std::string clockId; // QPC筛选的归档时钟身份，不能从当前系统补造。
    std::string sourceEpoch; // QPC筛选的原来源代次，范围不跨采集代次比较原始刻度。
    std::optional<std::uint64_t> from; // 原始时间单位的闭区间下限。
    std::optional<std::uint64_t> to; // 原始时间单位的闭区间上限。
    std::string window; // sample-time续页绑定本次读取的段摘要、筛选与规则库；首窗留空。
};

// 独立来源窗口只影响统一事件页；缺省沿用旧ORDINAL，零显式冻结已读完的来源。
struct ArchivedCaptureOrdinals {
    std::optional<std::uint64_t> api; // API原始段号，不借ETW或网络段号定位。
    std::optional<std::uint64_t> etw; // 主ETW或混采ETW均使用自身已发布段号。
    std::optional<std::uint64_t> network; // 网络归档独立递增，零不读取该来源。
};

// 从已打开项目的采样校验指定 ETW 或 API 跟随段，返回只读采集摘要及核验状态。
JsonValue ReadArchivedCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
                               const Ksword::BehaviorAnalysis::SampleRecord& sample, std::uint64_t ordinal = 1,
                               std::uint64_t eventsAfter = 0, std::uint64_t eventsLimit = 50,
                               std::string_view sourceFilter = "all", std::optional<std::uint32_t> pidFilter = {},
                               std::string_view nameFilter = {}, std::size_t resultBudget = kResultBytes,
                               const ArchivedCaptureTimeQuery& timeQuery = {},
                               const ArchivedCaptureOrdinals& sourceOrdinals = {});

// 为正式API回放与项目历史共用同一个网络附属流窗口；没有已发布网络段时返回null。
JsonValue ReadArchivedNetworkCapture(const Ksword::BehaviorAnalysis::ProjectDocument& project,
    std::string_view sampleId);

} // namespace ks::cli::behavior_analysis
