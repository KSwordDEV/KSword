#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "../Internationalization/LanguageManager.h"

#include <QPushButton>
#include <QCheckBox>
#include <algorithm>
#include <map>

namespace ks::behavior_analysis
{
// 表、图和详情共用同一原包查找；只返回已发布快照或当前选择缓存，不读取文件或查询现场。
const SegmentRow* OfflineSegmentOverview::retainedRecord(SegmentRowAnchor anchor) const
{
    if (!m_snapshot)
    {
        return nullptr;
    }
    const auto found = std::find_if(m_snapshot->rows.cbegin(), m_snapshot->rows.cend(),
        [anchor](const SegmentRow& row) { return RowAnchor(row) == anchor; }); // 原窗口不受显示筛选影响。
    if (found != m_snapshot->rows.cend())
    {
        return &*found;
    }
    // 图只传物理坐标；候选各自保留了原包正文，先从同一快照取回，不重新解释API字段。
    const auto match = [anchor](const SegmentRow& row) { return RowAnchor(row) == anchor; }; // 精确来源比较。
    // 输入候选集合和请求原行访问器，输出匹配坐标的只读原行；找不到时返回空指针。
    const auto findPair = [&match](const auto& pairs, auto request) -> const SegmentRow* {
        for (const auto& pair : pairs) // 各候选窗口已有固定限额，不扫描项目文件。
        {
            if (match(pair.write))
            {
                return &pair.write;
            }
            if (match(request(pair)))
            {
                return &request(pair);
            }
        }
        return nullptr;
    };
    const auto* retained = findPair(m_snapshot->transferCandidates,
        [](const auto& pair) -> const SegmentRow& { return pair.threadCreate; }); // 创建候选双方原包。
    if (!retained)
    {
        retained = findPair(m_snapshot->apcTransferCandidates,
            [](const auto& pair) -> const SegmentRow& { return pair.queue; });
    }
    if (!retained)
    {
        retained = findPair(m_snapshot->contextTransferCandidates,
            [](const auto& pair) -> const SegmentRow& { return pair.context; });
    }
    for (const auto& candidate : m_snapshot->nativeExecution.candidates)
    {
        if (!retained && match(candidate.request))
        {
            retained = &candidate.request;
        }
        if (!retained && candidate.write && match(*candidate.write))
        {
            retained = &*candidate.write;
        }
    }
    // 仅范围/入口请求也会出现在图中；正文来自已有有界请求窗口，不要求先形成执行候选。
    for (const auto& request : m_snapshot->sectionMapRequests)
    {
        if (!retained && match(request.row))
        {
            retained = &request.row;
        }
    }
    if (retained)
    {
        return retained;
    }
    // 当前选择自持原行，候选窗口淘汰后仍允许浏览同一采样的依据正文。
    return m_selectedRowSnapshot && match(*m_selectedRowSnapshot) ? &*m_selectedRowSnapshot : nullptr;
}

// 图元或依据叶显式激活时调用；输入原始坐标与可选已核验原行，不查询或控制现场对象。
void OfflineSegmentOverview::locateArchiveRecord(SegmentRowAnchor anchor, const SegmentRow* retained)
{
    if (!m_snapshot || m_reading)
    {
        return;
    }
    const bool inWindow = std::any_of(m_snapshot->rows.cbegin(), m_snapshot->rows.cend(),
        [anchor](const SegmentRow& row) { return RowAnchor(row) == anchor; }); // 窗口外缓存不代替归档重读。
    pauseLiveView(); // 只冻结视图，采集和持续归档不受影响。
    if (inWindow)
    {
        m_revealedRecord = anchor; // 显式定位可以绕过显示筛选，但不更改筛选本身。
        applyFilters();
        selectRecord(anchor, true);
        return;
    }
    if (!retained)
    {
        retained = retainedRecord(anchor); // 图与关系树复用详情的同一保留行来源。
    }
    if (retained && RowAnchor(*retained) == anchor)
    {
        m_selectedRowSnapshot = *retained; // 候选持有的原行先供详情使用，读失败不能丢失原依据。
        selectRecord(anchor, true);
    }

    // 独立段只有在全文件通过核验后才有窗口资格；实时预览与未发布旧档仍不能伪造历史。
    if (m_snapshot->live || !m_snapshot->rowWindowAvailable ||
        !anchor.segment || !anchor.sequence || anchor.sequence == UINT64_MAX)
    {
        return;
    }
    auto window = m_snapshot->rowWindow; // 其它来源保持原边界，不从目标时间或段号推算关联窗口。
    window.before[anchor.lane] = anchor.sequence + 1;
    window.semanticBefore[anchor.lane] = anchor.sequence + 1; // 原包与摘要同时定位到真实Stored边界。
    auto history = m_windowHistory; // 成功发布才提交返回路径，取消和失败不推进。
    history.append(m_snapshot->rowWindow);
    const auto sample = m_activeArchiveSample; // 项目用冻结目录，独立段用已发布文件路径，不借上次失败请求。
    openSegment(m_snapshot->path, sample, nullptr, false, window, std::move(history), false, anchor);
}

// 计算各来源原始行的排他上界。全部使用未筛选快照，不将时钟组或表格位置作为游标。
std::optional<SegmentRowWindow> OfflineSegmentOverview::earlierArchiveWindow() const
{
    if (!m_snapshot || m_snapshot->live || !m_snapshot->rowWindowAvailable)
    {
        return std::nullopt;
    }
    auto window = m_snapshot->rowWindow; // 本轮请求延续已冻结的各路边界。
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;
    std::map<Lane, quint64> retained; // 原始行与独立摘要分别统计，不能从合并后的最早行共用游标。
    std::map<Lane, quint64> firstRaw;
    for (const auto& row : m_snapshot->rows)
    {
        if (row.semanticOnly)
        {
            continue; // 热窗口外的摘要依据不属于原始页，不能推进或扩大原始页边界。
        }
        if (!m_snapshot->windowRowCounts.contains(row.evidenceLane))
        {
            return std::nullopt; // 未经完整核验的来源没有真实计数，不能开放不完整翻页。
        }
        ++retained[row.evidenceLane];
        auto [position, inserted] = firstRaw.emplace(row.evidenceLane, row.sequence); // 同路原序号最小值。
        if (!inserted)
        {
            position->second = (std::min)(position->second, row.sequence);
        }
    }

    bool earlier = false; // 至少一路有被配额裁掉的已核验行才允许翻页。
    for (const auto& [lane, eligible] : m_snapshot->windowRowCounts)
    {
        const bool selected = lane == Lane::NetworkTraffic ? m_networkSource->isChecked()
            : lane == Lane::MixedEtw ? m_etwSource->isChecked()
            : (m_snapshot->hasArchivedApi || m_snapshot->apiArchiveSource)
                ? m_apiSource->isChecked() : m_etwSource->isChecked(); // 来源全关闭时只翻摘要，不翻原始空页。
        const bool more = selected && retained[lane] && eligible > retained[lane];
        earlier = earlier || more;
        window.before[lane] = more ? firstRaw[lane] : 0; // 已耗尽或未选择的来源冻结为空。
    }
    std::map<Lane, quint64> semanticRetained; // 每路最多1024条摘要，普通洪流不影响其分页。
    std::map<Lane, quint64> firstSemantic;
    for (const auto& row : m_snapshot->behaviorHistory.rows)
    {
        ++semanticRetained[row.evidenceLane];
        auto [position, inserted] = firstSemantic.emplace(row.evidenceLane, row.sequence);
        if (!inserted)
        {
            position->second = (std::min)(position->second, row.sequence);
        }
    }
    for (const auto& [lane, eligible] : m_snapshot->behaviorHistory.eligibleRows)
    {
        const bool more = semanticRetained[lane] && eligible > semanticRetained[lane];
        earlier = earlier || more;
        window.semanticBefore[lane] = more ? firstSemantic[lane] : 0; // 摘要穷尽后不能又带回最近命中。
    }
    // 未出现的来源也冻结为空；历史翻页期间新发布的来源不能突然插入最近记录。
    window.before.try_emplace(Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary, 0);
    window.before.try_emplace(Ksword::BehaviorAnalysis::ProjectEvidenceLane::MixedEtw, 0);
    window.before.try_emplace(Ksword::BehaviorAnalysis::ProjectEvidenceLane::NetworkTraffic, 0);
    window.semanticBefore.try_emplace(Lane::Primary, 0);
    window.semanticBefore.try_emplace(Lane::MixedEtw, 0);
    window.semanticBefore.try_emplace(Lane::NetworkTraffic, 0);
    return earlier ? std::optional<SegmentRowWindow>(std::move(window)) : std::nullopt;
}

// 点击较早或较近窗口时冻结本次导航栈；只有后台读取成功发布后才提交栈变化。
void OfflineSegmentOverview::browseArchiveWindow(bool earlier)
{
    // 完整信息流已读入全部记录，翻页入口灰显；这里同样拒绝，防止从其它入口触发。
    if (m_reading || !m_snapshot || m_snapshot->live || !m_snapshot->rowWindowAvailable || m_fullEventStream)
    {
        return;
    }
    auto history = m_windowHistory; // 候选栈不影响失败时仍显示的旧窗口。
    SegmentRowWindow window; // 读取请求的各来源独立上界。
    if (earlier)
    {
        const auto previous = earlierArchiveWindow(); // 从已发布原包计算，而不是从筛选后的表计算。
        if (!previous)
        {
            return;
        }
        window = *previous;
        history.append(m_snapshot->rowWindow);
    }
    else
    {
        if (history.isEmpty())
        {
            return;
        }
        window = history.takeLast();
    }

    const auto sample = m_activeArchiveSample; // 项目身份可空，独立段仍沿当前已发布路径翻窗。
    pauseLiveView();
    openSegment(m_snapshot->path, sample, nullptr, false, window, std::move(history));
}

// 最近窗口始终属于当前所看采样；返回活动owner使用独立的原“恢复实时”入口。
void OfflineSegmentOverview::showLatestArchiveWindow()
{
    if (m_reading || !m_snapshot || m_snapshot->live || !m_snapshot->rowWindowAvailable)
    {
        return;
    }
    const auto sample = m_activeArchiveSample; // 点击时冻结可选项目身份，独立段保留原文件及筛选草稿。
    openSegment(m_snapshot->path, sample, nullptr, false, {}, QList<SegmentRowWindow>{}, true);
}

// 说明只取当前快照；失败读取时不会把新请求的边界贴到仍在显示的旧行上。
QString OfflineSegmentOverview::archiveWindowDescription() const
{
    using ks::i18n::sourceText;
    if (!m_snapshot || m_snapshot->live || !m_snapshot->rowWindowAvailable)
    {
        return {};
    }
    if (m_snapshot->rowWindow.latest())
    {
        return u' ' + sourceText(QStringLiteral("显示的是这次采样最新的记录。"));
    }
    QStringList boundaries; // 每个来源分别展示排他上界，不称为全局时间页码。
    for (const auto& [lane, sequence] : m_snapshot->rowWindow.before)
    {
        boundaries.append(QStringLiteral("%1 < %2").arg(RawLaneName(lane)).arg(sequence));
    }
    for (const auto& [lane, sequence] : m_snapshot->rowWindow.semanticBefore)
    {
        boundaries.append(QStringLiteral("%1/semantic < %2").arg(RawLaneName(lane)).arg(sequence)); // 摘要边界与raw独立说明。
    }
    return u' ' + sourceText(QStringLiteral("显示的是较早的记录（%1）。"))
        .arg(boundaries.join(QStringLiteral(" / ")));
}

// 同步工具带名称、悬停释义和可用性；不执行读取，也不修改采集器或过滤条件。
// 可用时悬停写“做什么”，不可用时写原因。
void OfflineSegmentOverview::updateArchiveWindowControls()
{
    using ks::i18n::sourceText;
    if (!m_earlierWindow)
    {
        return;
    }
    const bool archived = m_snapshot && !m_snapshot->live &&
        m_snapshot->rowWindowAvailable; // 项目检查点或独立文件均须经过完整核验才具备窗口资格。
    const bool available = archived && !m_reading; // 唯一异步读槽忙时不叠加翻页请求。
    const auto unavailable = m_reading ? sourceText(QStringLiteral("正在读取，完成后可翻页。"))
        : sourceText(QStringLiteral("打开一次已保存的采样后可翻页。")); // 三个按钮共用的不可用原因。
    if (m_fullEventStream)
    {
        // 完整信息流：整份采样都已读入，向前、向后翻页没有意义，灰显并写原因。
        const auto allShown = sourceText(QStringLiteral("完整信息流已开启，已读取全部记录，不需要翻页；关闭开关后恢复翻页。"));
        m_earlierWindow->setAccessibleName(sourceText(QStringLiteral("查看更早记录")));
        m_earlierWindow->setToolTip(allShown);
        m_earlierWindow->setEnabled(false);
        m_laterWindow->setAccessibleName(sourceText(QStringLiteral("返回较近记录")));
        m_laterWindow->setToolTip(allShown);
        m_laterWindow->setEnabled(false);
        // 从关系图或依据定位到某条记录时，读取只到那条记录为止；这时仍可回到最新记录。
        const bool bounded = available && !m_snapshot->rowWindow.latest(); // 当前列表是否截止在某条记录。
        m_latestWindow->setAccessibleName(sourceText(QStringLiteral("查看最新记录")));
        m_latestWindow->setToolTip(bounded ? sourceText(QStringLiteral("跳到这次采样最新的记录；不会切换到其它采样。"))
            : available ? allShown : unavailable);
        m_latestWindow->setEnabled(bounded);
        return;
    }
    const bool canEarlier = available && earlierArchiveWindow().has_value(); // 还有更早记录。
    m_earlierWindow->setAccessibleName(sourceText(QStringLiteral("查看更早记录")));
    m_earlierWindow->setToolTip(canEarlier ? sourceText(QStringLiteral("向前翻看更早的记录；监控继续进行。"))
        : available ? sourceText(QStringLiteral("已经是最早的记录。")) : unavailable);
    m_earlierWindow->setEnabled(canEarlier);
    const bool canLater = available && !m_windowHistory.isEmpty(); // 有可返回的较近记录。
    m_laterWindow->setAccessibleName(sourceText(QStringLiteral("返回较近记录")));
    m_laterWindow->setToolTip(canLater ? sourceText(QStringLiteral("回到上一次查看的较近记录。"))
        : available ? sourceText(QStringLiteral("没有更近的记录可返回。")) : unavailable);
    m_laterWindow->setEnabled(canLater);
    m_latestWindow->setAccessibleName(sourceText(QStringLiteral("查看最新记录")));
    m_latestWindow->setToolTip(available ? sourceText(QStringLiteral("跳到这次采样最新的记录；不会切换到其它采样。")) : unavailable);
    m_latestWindow->setEnabled(available);
}
}
