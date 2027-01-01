#include "BehaviorReportIoc.h"

#include <QHash>

#include <algorithm>
#include <array>
#include <iterator>
#include <tuple>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportIoc.cpp
// 作用：逐行聚合 IOC、行为汇总、时间线候选、进程事件数与命令行。
// 暂存：stage 只提取事实放进本段暂存；commit 才并入结果；discard 丢弃本段暂存。
// 上限：每类 IOC 超过上限后不再登记新值；时间线候选超过上限的 4 倍时按时间压缩，最终输出不超过上限。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;

    // kPidLimit：单项 IOC 保留的 PID 个数上限。
    constexpr std::size_t kPidLimit = 32;
    // kOperationLimit：单项 IOC 保留的操作键个数上限。
    constexpr qsizetype kOperationLimit = 12;
    // kDetailLimit：单项 IOC 保留的附加信息个数上限。
    constexpr qsizetype kDetailLimit = 16;
    // kCommandLineLimit：命令行对照表的条目上限。
    constexpr std::size_t kCommandLineLimit = 8192;

    // IsWallClock：事件时间是否为 FILETIME（可换算墙上时间）。
    bool IsWallClock(const ReportClock& clock)
    {
        return clock.key == QLatin1String("filetime");
    }

    // TimelineSortKey：时间线排序键：FILETIME 在前按时间，其次有 QPC 身份的按身份与刻度，最后时间未知的按收集顺序。
    std::tuple<int, QString, quint64, quint64> TimelineSortKey(const ReportTimelineItem& item)
    {
        const auto& clock = item.event.clock; // 事件时间。
        if (IsWallClock(clock))
        {
            return {0, QString(), clock.value, item.order};
        }
        if (!clock.key.isEmpty())
        {
            return {1, clock.key, clock.value, item.order};
        }
        return {2, QString(), 0, item.order};
    }

    // TimelineLess：按 TimelineSortKey 比较两条时间线。
    bool TimelineLess(const ReportTimelineItem& left, const ReportTimelineItem& right)
    {
        return TimelineSortKey(left) < TimelineSortKey(right);
    }

    // StripNtPrefix：去掉 \??\ 与 \\?\ 前缀，只用于去重键。
    QString StripNtPrefix(const QString& path)
    {
        if (path.startsWith(QLatin1String("\\??\\")) || path.startsWith(QLatin1String("\\\\?\\")))
        {
            return path.mid(4);
        }
        return path;
    }

    // IocKey：去重键。Windows 路径、注册表、域名、服务名不区分大小写；URL 保留大小写。
    QString IocKey(ReportIocKind kind, const QString& value)
    {
        const auto limited = value.left(kReportIocValueLimit); // 与保存的原文同长。
        switch (kind)
        {
        case ReportIocKind::Url:
        case ReportIocKind::RequestPath:
            return limited;
        case ReportIocKind::File:
        case ReportIocKind::Process:
        case ReportIocKind::Module:
            return StripNtPrefix(limited).toLower();
        default:
            return limited.toLower();
        }
    }

    // CategoryOrder：行为汇总的类别顺序。
    int CategoryOrder(const QString& category)
    {
        static const std::array<const char*, 10> order{"file", "registry", "network", "process", "service",
            "memory", "thread", "other", "monitor-file", "etw-context"}; // 固定顺序。
        for (std::size_t index = 0; index < order.size(); ++index)
        {
            if (category == QLatin1String(order[index]))
            {
                return static_cast<int>(index);
            }
        }
        return static_cast<int>(order.size());
    }

    // IocAggregate：一类 IOC 的聚合状态。
    struct IocAggregate
    {
        QHash<QString, ReportIocEntry> entries; // 去重键 → 条目。
        quint64 dropped = 0;                    // 达到上限后没有收录的出现次数。
    };

    // TimelineCandidate：时间线候选及其去重键（压缩后据此重建索引）。
    struct TimelineCandidate
    {
        ReportTimelineItem item; // 候选条目。
        QString key;             // 去重键，命中条目为空。
    };

    // CandidateLess：按条目时间比较两个候选。
    bool CandidateLess(const TimelineCandidate& left, const TimelineCandidate& right)
    {
        return TimelineLess(left.item, right.item);
    }
}

// Impl：暂存与聚合状态，全部在读取工作线程内访问。
struct ReportIocCollector::Impl
{
    quint32 maxPerKind = 0;   // 每类 IOC 上限。
    quint32 maxTimeline = 1;  // 时间线最终上限。
    std::vector<std::pair<Lane, ReportRowFacts>> pending; // 本段暂存。
    std::array<IocAggregate, kReportIocKindCount> iocs;   // 各类 IOC。
    std::map<std::pair<QString, QString>, quint64> summary; // (类别, 原操作键) → 次数。
    std::vector<TimelineCandidate> timeline;               // 时间线候选。
    QHash<QString, std::size_t> timelineByKey;             // 去重键 → 下标。
    std::map<std::tuple<int, quint64, quint64>, std::size_t> timelineByAnchor; // 代表记录坐标 → 下标。
    quint64 timelineOrder = 0;   // 收集顺序计数。
    quint64 timelineDropped = 0; // 压缩时移出的候选数。
    std::map<SegmentProcessInstance, quint64> processEvents; // 进程实例 → 事件数。
    std::map<SegmentProcessInstance, QString> commandLines;  // 新进程实例 → 命令行。
    std::map<Lane, quint64> laneRows; // 各通道已提交记录数。
    quint64 rows = 0;       // 已提交记录数。
    quint64 discarded = 0;  // 丢弃的暂存记录数。
    quint64 undecoded = 0;  // 无法解码的 ETW 记录数。
    quint64 contextRows = 0;   // 只有报头或端口表推测的记录。
    quint64 monitorFileRows = 0; // 监控路径的查询，单列且保留原 IOC。
    quint64 flows = 0;      // 网络流记录数。
    quint64 firstUtc = 0;   // 最早 FILETIME。
    quint64 lastUtc = 0;    // 最晚 FILETIME。

    // anchorKey：记录坐标转 map 键。
    static std::tuple<int, quint64, quint64> anchorKey(const SegmentRowAnchor& anchor)
    {
        return {static_cast<int>(anchor.lane), anchor.segment, anchor.sequence};
    }

    // mergeIoc：并入一项 IOC；filetime 为 0 表示时间未知。
    void mergeIoc(const ReportIocObservation& observation, quint64 filetime)
    {
        auto& aggregate = iocs[static_cast<std::size_t>(observation.kind)]; // 所属种类。
        const auto key = IocKey(observation.kind, observation.value); // 去重键。
        auto found = aggregate.entries.find(key);
        if (found == aggregate.entries.end())
        {
            if (static_cast<quint64>(aggregate.entries.size()) >= maxPerKind)
            {
                ++aggregate.dropped;
                return;
            }
            ReportIocEntry entry; // 新条目。
            entry.value = observation.value.left(kReportIocValueLimit);
            entry.valueTruncated = observation.value.size() > kReportIocValueLimit;
            found = aggregate.entries.insert(key, entry);
        }
        auto& entry = found.value(); // 当前条目。
        ++entry.count;
        if (filetime != 0 && (entry.firstUtc == 0 || filetime < entry.firstUtc))
        {
            entry.firstUtc = filetime;
        }
        if (observation.pid != 0)
        {
            auto& pids = observation.weakPid ? entry.weakPids : entry.pids; // 强或推测归属。
            if (pids.contains(observation.pid) || pids.size() < kPidLimit)
            {
                pids.insert(observation.pid);
            }
            else
            {
                entry.pidsTruncated = true;
            }
        }
        if (!observation.operation.isEmpty() && !entry.operations.contains(observation.operation)
            && entry.operations.size() < kOperationLimit)
        {
            entry.operations.append(observation.operation);
        }
        if (!observation.detail.isEmpty() && !entry.details.contains(observation.detail)
            && entry.details.size() < kDetailLimit)
        {
            entry.details.append(observation.detail);
        }
    }

    // compactTimeline：候选过多时按时间保留最早的 2 倍上限，其余计入移出数并重建索引。
    void compactTimeline()
    {
        const std::size_t keep = static_cast<std::size_t>(maxTimeline) * 2; // 保留条数。
        if (timeline.size() <= keep)
        {
            return;
        }
        std::stable_sort(timeline.begin(), timeline.end(), CandidateLess);
        timelineDropped += static_cast<quint64>(timeline.size() - keep);
        timeline.resize(keep);
        timelineByKey.clear();
        timelineByAnchor.clear();
        for (std::size_t index = 0; index < timeline.size(); ++index)
        {
            timelineByAnchor[anchorKey(timeline[index].item.event.anchor)] = index;
            if (!timeline[index].key.isEmpty())
            {
                timelineByKey.insert(timeline[index].key, index);
            }
        }
    }

    // addTimeline：按去重键并入时间线候选；重复时只累加次数。
    void addTimeline(const ReportEventRef& event, const QString& key)
    {
        if (!key.isEmpty())
        {
            const auto existing = timelineByKey.constFind(key); // 同一进程、同一事件、同一对象。
            if (existing != timelineByKey.constEnd())
            {
                ++timeline[existing.value()].item.repeats;
                return;
            }
        }
        TimelineCandidate candidate; // 新候选。
        candidate.item.event = event;
        candidate.item.order = ++timelineOrder;
        candidate.key = key;
        timeline.push_back(std::move(candidate));
        const std::size_t index = timeline.size() - 1; // 新下标。
        if (!key.isEmpty())
        {
            timelineByKey.insert(key, index);
        }
        timelineByAnchor[anchorKey(event.anchor)] = index;
        const std::size_t threshold = (std::max)(static_cast<std::size_t>(maxTimeline) * 4, std::size_t(4096)); // 压缩阈值。
        if (timeline.size() > threshold)
        {
            compactTimeline();
        }
    }

    // merge：并入一条已核验记录的全部事实。
    void merge(Lane lane, const ReportRowFacts& facts)
    {
        // 1) 计数与时间范围。
        ++rows;
        ++laneRows[lane];
        if (facts.etwUndecoded)
        {
            ++undecoded;
        }
        if (facts.networkFlow)
        {
            ++flows;
        }
        const quint64 wall = IsWallClock(facts.event.clock) ? facts.event.clock.value : 0; // FILETIME，未知为 0。
        if (wall != 0)
        {
            firstUtc = firstUtc == 0 ? wall : (std::min)(firstUtc, wall);
            lastUtc = (std::max)(lastUtc, wall);
        }
        // 2) 进程事件数、行为汇总、IOC。
        if (facts.event.attribution == QLatin1String("monitor-path"))
        {
            ++monitorFileRows;
        }
        else if (facts.event.attribution == QLatin1String("etw-header")
            || facts.event.attribution == QLatin1String("network-inferred"))
        {
            ++contextRows;
        }
        else if (facts.event.pid != 0)
        {
            ++processEvents[{facts.event.pid, facts.event.creation}];
        }
        if (!facts.summaryCategory.isEmpty())
        {
            ++summary[{facts.summaryCategory, facts.summaryOperation}];
        }
        for (const auto& observation : facts.iocs)
        {
            mergeIoc(observation, wall);
        }
        // 3) 新进程命令行：先到先得，条目有上限。
        if (facts.commandPid != 0 && !facts.commandLine.isEmpty())
        {
            if (commandLines.size() < kCommandLineLimit)
            {
                commandLines.try_emplace(SegmentProcessInstance{facts.commandPid, facts.commandCreation}, facts.commandLine);
            }
        }
        // 4) 时间线候选。
        if (facts.timelineCandidate)
        {
            addTimeline(facts.event, facts.timelineKey);
        }
    }
};

// 构造：上限为 0 时按 1 处理，避免除零或全部丢弃。
ReportIocCollector::ReportIocCollector(quint32 maxPerKind, quint32 maxTimeline)
    : m_impl(std::make_unique<Impl>())
{
    m_impl->maxPerKind = (std::max)(maxPerKind, quint32(1));
    m_impl->maxTimeline = (std::max)(maxTimeline, quint32(1));
}

ReportIocCollector::~ReportIocCollector() = default;

// 观察者的三个回调都转到本对象；lambda 只捕获 this。
OfflineRowVisitor ReportIocCollector::visitor()
{
    OfflineRowVisitor visitor; // 返回值。
    visitor.stage = [this](const SegmentRow& row) { stage(row); };
    visitor.commit = [this]() { commit(); };
    visitor.discard = [this]() { discard(); };
    return visitor;
}

// 暂存：立即提取事实（行只在回调期间有效），不保留原行。
void ReportIocCollector::stage(const SegmentRow& row)
{
    m_impl->pending.emplace_back(row.evidenceLane, ExtractReportRowFacts(row));
}

// 提交：本段暂存逐条并入结果。
void ReportIocCollector::commit()
{
    for (const auto& [lane, facts] : m_impl->pending)
    {
        m_impl->merge(lane, facts);
    }
    m_impl->pending.clear();
}

// 丢弃：本段暂存作废，只记录条数供覆盖范围说明。
void ReportIocCollector::discard()
{
    m_impl->discarded += static_cast<quint64>(m_impl->pending.size());
    m_impl->pending.clear();
}

// 丢弃全部已提交内容（读取没有完整结束时调用方决定）；上限保留。
void ReportIocCollector::resetCommitted()
{
    const auto maxPerKind = m_impl->maxPerKind; // 原上限。
    const auto maxTimeline = m_impl->maxTimeline; // 原上限。
    const auto discarded = m_impl->discarded + m_impl->rows + static_cast<quint64>(m_impl->pending.size()); // 作废条数。
    m_impl = std::make_unique<Impl>();
    m_impl->maxPerKind = maxPerKind;
    m_impl->maxTimeline = maxTimeline;
    m_impl->discarded = discarded;
}

// 直接并入一条记录（快照行）。
void ReportIocCollector::addCommittedRow(const SegmentRow& row)
{
    m_impl->merge(row.evidenceLane, ExtractReportRowFacts(row));
}

// 直接追加一项 IOC。
void ReportIocCollector::addIoc(ReportIocKind kind, const QString& value, const QString& operation, quint32 pid,
    bool weakPid, quint64 filetime, const QString& detail)
{
    const auto trimmed = value.trimmed(); // 去掉首尾空白的原文。
    if (trimmed.isEmpty())
    {
        return;
    }
    ReportIocObservation observation; // 观察。
    observation.kind = kind;
    observation.value = trimmed;
    observation.operation = operation;
    observation.detail = detail;
    observation.pid = pid;
    observation.weakPid = weakPid;
    m_impl->mergeIoc(observation, filetime);
}

// 命中记录进入时间线：同坐标已有条目时补规则标记，否则新建一条命中条目。
void ReportIocCollector::markTimelineHit(const ReportEventRef& event, const QString& ruleId, int severity)
{
    auto& impl = *m_impl; // 聚合状态。
    const auto key = Impl::anchorKey(event.anchor); // 坐标键。
    auto found = impl.timelineByAnchor.find(key);
    std::size_t index = 0; // 条目下标。
    if (found == impl.timelineByAnchor.end())
    {
        TimelineCandidate candidate; // 新命中条目，不参与去重。
        candidate.item.event = event;
        candidate.item.order = ++impl.timelineOrder;
        impl.timeline.push_back(std::move(candidate));
        index = impl.timeline.size() - 1;
        impl.timelineByAnchor[key] = index;
    }
    else
    {
        index = found->second;
    }
    auto& item = impl.timeline[index].item; // 要标记的条目。
    item.ruleHit = true;
    item.severity = (std::max)(item.severity, severity);
    if (!ruleId.isEmpty() && !item.ruleIds.contains(ruleId))
    {
        item.ruleIds.append(ruleId);
    }
}

quint64 ReportIocCollector::committedRows() const
{
    return m_impl->rows;
}

const std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64>& ReportIocCollector::committedLaneRows() const
{
    return m_impl->laneRows;
}

quint64 ReportIocCollector::discardedRows() const
{
    return m_impl->discarded;
}

quint64 ReportIocCollector::undecodedEtwRows() const
{
    return m_impl->undecoded;
}

quint64 ReportIocCollector::networkFlows() const
{
    return m_impl->flows;
}

quint64 ReportIocCollector::firstEventUtc() const
{
    return m_impl->firstUtc;
}

quint64 ReportIocCollector::lastEventUtc() const
{
    return m_impl->lastUtc;
}

// 创建时间冲突的命令行不能借给同 PID 的另一代进程。仅 PID 唯一时允许补入未记时间的命令行。
QString ReportIocCollector::commandLineFor(quint32 pid, quint64 creation, bool uniquePid) const
{
    if (pid == 0 || (!creation && !uniquePid)) return {};
    const auto exact = m_impl->commandLines.find({pid, creation}); // 精确匹配。
    if (exact != m_impl->commandLines.end()) return exact->second;
    if (!uniquePid) return {};
    const auto unknown = m_impl->commandLines.find({pid, 0}); // 已知代次冲突时不作回退。
    return unknown == m_impl->commandLines.end() ? QString() : unknown->second;
}

// 进程事件数：精确实例，外加（可选）同 PID、创建时间未知的记录。
quint64 ReportIocCollector::eventsFor(quint32 pid, quint64 creation, bool allowUnknown) const
{
    quint64 total = 0; // 合计。
    const auto exact = m_impl->processEvents.find({pid, creation}); // 精确实例。
    if (exact != m_impl->processEvents.end())
    {
        total += exact->second;
    }
    if (allowUnknown && creation != 0)
    {
        const auto unknown = m_impl->processEvents.find({pid, 0}); // 创建时间未知的同 PID 记录。
        if (unknown != m_impl->processEvents.end())
        {
            total += unknown->second;
        }
    }
    return total;
}

// 输出：IOC 按首次时间排序；汇总按类别与次数排序；时间线先保留命中，再补最早的关键行为。
void ReportIocCollector::finish(ReportData& data)
{
    auto& impl = *m_impl; // 聚合状态。
    data.coverage.contextRows = impl.contextRows;
    data.coverage.monitorFileRows = impl.monitorFileRows;
    // 1) IOC：按首次时间（未知在后）、再按原文排序。
    for (std::size_t kind = 0; kind < kReportIocKindCount; ++kind)
    {
        auto& target = data.iocs[kind]; // 输出。
        target.entries.clear();
        target.entries.reserve(static_cast<std::size_t>(impl.iocs[kind].entries.size()));
        for (auto entry = impl.iocs[kind].entries.begin(); entry != impl.iocs[kind].entries.end(); ++entry)
        {
            target.entries.push_back(std::move(entry.value()));
        }
        std::sort(target.entries.begin(), target.entries.end(), [](const ReportIocEntry& left, const ReportIocEntry& right)
        {
            const auto leftKey = std::make_tuple(left.firstUtc == 0, left.firstUtc); // 左排序键。
            const auto rightKey = std::make_tuple(right.firstUtc == 0, right.firstUtc); // 右排序键。
            if (leftKey != rightKey)
            {
                return leftKey < rightKey;
            }
            return left.value.compare(right.value, Qt::CaseInsensitive) < 0;
        });
        target.dropped = impl.iocs[kind].dropped;
    }
    data.iocLimit = impl.maxPerKind;

    // 2) 行为汇总：(类别, 操作类) 合并原操作键。
    std::map<std::pair<QString, QString>, ReportSummaryRow> grouped; // (类别, 操作类) → 汇总行。
    for (const auto& [key, count] : impl.summary)
    {
        const auto operationClass = ReportOperationClass(key.second); // 操作类。
        auto& row = grouped[{key.first, operationClass}];
        row.category = key.first;
        row.operationClass = operationClass;
        row.count += count;
        row.operations[key.second] += count;
    }
    data.summary.clear();
    for (auto& [key, row] : grouped)
    {
        Q_UNUSED(key);
        data.summary.push_back(std::move(row));
    }
    std::sort(data.summary.begin(), data.summary.end(), [](const ReportSummaryRow& left, const ReportSummaryRow& right)
    {
        const int leftOrder = CategoryOrder(left.category); // 左类别顺序。
        const int rightOrder = CategoryOrder(right.category); // 右类别顺序。
        if (leftOrder != rightOrder)
        {
            return leftOrder < rightOrder;
        }
        if (left.count != right.count)
        {
            return left.count > right.count;
        }
        return left.operationClass < right.operationClass;
    });
    data.networkFlows = impl.flows;

    // 3) 时间线：超过上限时命中条目优先（其中取最早的），其余名额给最早的关键行为，最后统一按时间排序。
    const std::size_t limit = impl.maxTimeline; // 上限。
    data.timelineCandidates = static_cast<quint64>(impl.timeline.size()) + impl.timelineDropped;
    data.timelineLimit = impl.maxTimeline;
    std::vector<ReportTimelineItem> hits; // 命中条目。
    std::vector<ReportTimelineItem> others; // 其余关键行为。
    for (auto& candidate : impl.timeline)
    {
        (candidate.item.ruleHit ? hits : others).push_back(std::move(candidate.item));
    }
    std::stable_sort(hits.begin(), hits.end(), TimelineLess);
    std::stable_sort(others.begin(), others.end(), TimelineLess);
    if (hits.size() > limit)
    {
        hits.resize(limit);
    }
    const std::size_t room = limit - hits.size(); // 留给其余关键行为的名额。
    if (others.size() > room)
    {
        others.resize(room);
    }
    data.timeline = std::move(hits);
    data.timeline.insert(data.timeline.end(), std::make_move_iterator(others.begin()), std::make_move_iterator(others.end()));
    std::stable_sort(data.timeline.begin(), data.timeline.end(), TimelineLess);
    impl.timeline.clear();
    impl.timelineByKey.clear();
    impl.timelineByAnchor.clear();
}
}
