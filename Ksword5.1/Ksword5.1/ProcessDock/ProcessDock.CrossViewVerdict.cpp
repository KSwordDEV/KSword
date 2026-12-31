#include "ProcessDockVerdictPages.h"

// ============================================================
// ProcessDock.CrossViewVerdict.cpp
// 作用：进程›Process Cross-View 页接入统一列表骨架——
//      带计数的判定筛选标签（全部 / 需关注 / 异常 / 无法检查）、判定列与高危 / 可疑整行淡底色、
//      被标出记录的“原因 / 建议”说明条、浮在当前矩阵底部的采集摘要覆盖层，以及首页带筛选跳转。
// 判定规则（只读已采集的驱动结果，不新增查询；与 ARK 风险中心、首页深度体检同一条链）：
// - 驱动没有报告任何异常位 → 正常（可信级，不着色）；
// - 有可比较异常位（ComparableAnomalies：缺失类异常只有两侧来源都真实查询成功才成立）
//   → ArkCrossViewRiskScore / ArkCrossViewNoticeFlags → ClassifyArkRiskVerdict：高危 / 可疑 / 提示 / 低风险；
// - 有原始异常位但一个都不可比较（采集不完整、来源能力缺失、降噪标记或只查到一路来源）
//   → 无法检查（本页如实标出：这类行在风险中心不出行，但页面上不能显示成可信）。
// 阈值只在 shared/evidence/ArkRiskScore.h，本页不写分数线。
// 默认筛选“异常”：与旧“仅异常”勾选框默认勾选时的行集合完全相同。
// 摘要行只描述当前显示的那张矩阵（进程或线程），浮在那张矩阵底部，是本页唯一的采集状态显示。
// 处置动作只走原右键菜单（复制当前行 / 转到进程详细信息），说明条不放按钮。
// ============================================================

#include "ProcessDetectionMethods.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/VerdictAdapters.h"
#include "../UI/VerdictPresentation.h"
#include "../UI/VerdictTableSupport.h"

#include <QHeaderView>
#include <QLineEdit>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstdint>
#include <memory>
#include <utility>

namespace
{
    // 判定筛选 id：首页跳转与筛选标签共用。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterAnomaly = QStringLiteral("anomaly");
    const QString kFilterUnverifiable = QStringLiteral("unverifiable");

    // 两张矩阵 ID 列（逻辑列 0）上的数据角色：与交叉视图页建表时写入的角色一致。
    constexpr int kCrossViewIdColumn = 0;             // kCrossViewIdColumn：ID 列逻辑列号。
    constexpr int kCacheIndexRole = Qt::UserRole + 1; // kCacheIndexRole：该行对应的缓存下标。
    constexpr int kDiagnosticRole = Qt::UserRole + 2; // kDiagnosticRole：诊断行的完整说明（非空即诊断行）。

    // unverifiableToolTipSource：“无法检查”标签与判定单元格共用的悬停说明源串。
    const QString kUnverifiableToolTipSource = QStringLiteral("部分来源没有完整读取，异常无法比对");

    // “异常”筛选标签的源串与语境词条键：源串“异常”的通用英文是 Exception（表头沿用），
    // 筛选标签按语境词条翻译成 Anomalies。
    const QString kAnomalyTitleSource = QStringLiteral("异常");                               // kAnomalyTitleSource：标签中文源串。
    const QString kAnomalyTitleContextKey = QStringLiteral("process.cross_view.filter.anomaly"); // kAnomalyTitleContextKey：标签语境词条键。

    // anomalyFilterTitle 作用：按语境词条返回“异常”筛选标签的当前语言标题。
    // 说明：键名直接写在 contextText 调用里，语言包审计据此核对两份语言包都登记了该词条；
    //      与 kAnomalyTitleContextKey 必须是同一个键（后者交给筛选标签，切换语言时按它重新翻译）。
    // 返回：当前语言标题；中文界面返回源串。
    QString anomalyFilterTitle()
    {
        return ks::i18n::contextText(QStringLiteral("process.cross_view.filter.anomaly"), kAnomalyTitleSource);
    }

    // metadataOnlyCopy 作用：复制一份不含行数据的查询结果，作为 ComparableAnomalies 的检测范围。
    // 调用方式：后台分级时调用；ComparableAnomalies 只读结果的 IO 状态、计数与能力位，不读 entries，
    //          这样不必为判定再复制最多上万条行数据。
    // 入参 result：完整查询结果；返回：entries 为空、其余元信息相同的副本。
    template <class Result>
    Result metadataOnlyCopy(const Result& result)
    {
        Result metadata; // metadata：返回的副本，只复制元信息，entries 保持为空。
        metadata.io = result.io;
        metadata.unsupported = result.unsupported;
        metadata.version = result.version;
        metadata.status = result.status;
        metadata.totalCount = result.totalCount;
        metadata.returnedCount = result.returnedCount;
        metadata.dynDataCapabilityMask = result.dynDataCapabilityMask;
        metadata.missingCapabilityMask = result.missingCapabilityMask;
        metadata.lastStatus = result.lastStatus;
        metadata.fieldOffsets = result.fieldOffsets;
        return metadata;
    }

    // classifyRow 作用：按风险中心同一条链给一条交叉视图记录判定。
    // 入参 scope：只声明本次真正查询过的三路内核来源的检测范围；row：进程或线程交叉视图行。
    // 返回：判定结果；可比较异常位一并返回，供说明条引用。
    template <class Entry>
    ksword::detection::CrossViewRowVerdict classifyRow(const ksword::detection::ScanResult& scope, const Entry& row)
    {
        ksword::detection::CrossViewRowVerdict verdict; // verdict：返回的判定，默认“正常”。
        // 驱动没有报告任何异常位：正常。
        if (row.anomalyFlags == 0U)
        {
            return verdict;
        }

        // comparableFlags：去掉采集缺口后仍然成立的异常位。
        const std::uint32_t comparableFlags = ksword::detection::ComparableAnomalies(scope, row);
        verdict.comparableFlags = comparableFlags;
        if (comparableFlags == 0U)
        {
            // 有原始异常位但一个都不可比较：无法检查（不能把采集缺口当成可信）。
            verdict.kind = ksword::detection::CrossViewVerdictKind::Unverifiable;
            return verdict;
        }

        // 评分与提示位：与风险中心 appendProcessCrossView / appendThreadCrossView 完全相同的输入。
        const double score = Ksword::Evidence::ArkCrossViewRiskScore(comparableFlags, row.confidence);
        const std::uint32_t noticeFlags = Ksword::Evidence::ArkCrossViewNoticeFlags(comparableFlags);
        verdict.kind = ksword::detection::CrossViewVerdictKind::Scored;
        verdict.arkVerdict = Ksword::Evidence::ClassifyArkRiskVerdict(score, false, noticeFlags);
        return verdict;
    }

    // accumulateTally 作用：把一条判定累加进矩阵计数。
    // 入参 tally：累加目标；verdict：该行判定。无返回值。
    void accumulateTally(ksword::detection::CrossViewVerdictTally& tally, const ksword::detection::CrossViewRowVerdict& verdict)
    {
        ++tally.total;
        if (verdict.kind == ksword::detection::CrossViewVerdictKind::Normal)
        {
            return;
        }

        // 驱动报告了原始异常位：计入“异常”；“需关注”走统一规则（可疑或高危）。
        ++tally.anomaly;
        if (ks::ui::IsAttentionVerdict(ksword::detection::CrossViewVerdictLevel(verdict)))
        {
            ++tally.attention;
        }
        if (verdict.kind == ksword::detection::CrossViewVerdictKind::Unverifiable)
        {
            ++tally.unverifiable;
            return;
        }

        // 有可比较异常位：按风险判定分项计数，供页底摘要的分项文字使用。
        switch (verdict.arkVerdict)
        {
        case Ksword::Evidence::ArkRiskVerdict::Danger:
            ++tally.danger;
            break;
        case Ksword::Evidence::ArkRiskVerdict::Suspicious:
            ++tally.suspicious;
            break;
        case Ksword::Evidence::ArkRiskVerdict::Notice:
            ++tally.notice;
            break;
        case Ksword::Evidence::ArkRiskVerdict::LowRisk:
            ++tally.lowRisk;
            break;
        case Ksword::Evidence::ArkRiskVerdict::Unavailable:
            break;
        }
    }

    // classifyRows 作用：给一张矩阵的全部行逐一判定并计数，判定向量与 entries 按下标对应。
    // 入参 scope：检测范围；entries：矩阵行；verdicts/tally：输出的判定向量与计数。
    template <class Entry>
    void classifyRows(
        const ksword::detection::ScanResult& scope,
        const std::vector<Entry>& entries,
        std::vector<ksword::detection::CrossViewRowVerdict>& verdicts,
        ksword::detection::CrossViewVerdictTally& tally)
    {
        verdicts.reserve(entries.size());
        for (const Entry& row : entries)
        {
            // verdict：该行判定，先计数再按顺序追加，保持与缓存同下标。
            const ksword::detection::CrossViewRowVerdict verdict = classifyRow(scope, row);
            accumulateTally(tally, verdict);
            verdicts.push_back(verdict);
        }
    }

    // CrossViewResultFacts 作用：页底摘要需要的一份查询结果元信息（进程与线程结果字段同名，统一取出）。
    struct CrossViewResultFacts
    {
        bool ioOk = false;                     // ioOk：驱动调用是否成功并返回了可解析的结果。
        bool deviceOpenFailed = false;         // deviceOpenFailed：是否连驱动设备都打不开（通常是驱动没加载）。
        bool unsupported = false;              // unsupported：驱动是否不支持该查询（未集成或驱动过旧）。
        QString ioMessage;                     // ioMessage：驱动调用失败时的原始消息。
        std::uint32_t status = 0U;             // status：驱动报告的查询状态（KSWORD_ARK_CROSSVIEW_STATUS_*）。
        std::uint32_t returnedCount = 0U;      // returnedCount：驱动实际返回的行数。
        std::uint32_t totalCount = 0U;         // totalCount：驱动报告的总行数。
        std::uint64_t missingCapabilityMask = 0U; // missingCapabilityMask：缺少偏移的来源能力位。
    };

    // resultFacts 作用：从进程或线程交叉视图结果里取出页底摘要需要的元信息。
    // 入参 result：最近一次查询结果（只读元信息，不读行）；返回：元信息副本。
    template <class Result>
    CrossViewResultFacts resultFacts(const Result& result)
    {
        CrossViewResultFacts facts; // facts：返回的元信息副本。
        facts.ioOk = result.io.ok;
        facts.deviceOpenFailed = result.io.deviceOpenFailed;
        facts.unsupported = result.unsupported;
        facts.ioMessage = QString::fromStdString(result.io.message);
        facts.status = result.status;
        facts.returnedCount = result.returnedCount;
        facts.totalCount = result.totalCount;
        facts.missingCapabilityMask = result.missingCapabilityMask;
        return facts;
    }

    // anomalyDisplayText 作用：异常位 → 当前语言的短标签（逐个标签翻译后再用“ | ”连接）。
    // 入参 flags：异常位集合；返回：翻译后的标签文字。只在界面线程调用。
    QString anomalyDisplayText(const std::uint32_t flags)
    {
        const QStringList sourceLabels = ksword::detection::cross_view_text::anomalyText(flags)
            .split(QStringLiteral(" | "), Qt::SkipEmptyParts);
        QStringList translatedLabels; // translatedLabels：逐个翻译后的标签。
        translatedLabels.reserve(sourceLabels.size());
        for (const QString& label : sourceLabels)
        {
            translatedLabels << ks::i18n::sourceText(label);
        }
        return translatedLabels.join(QStringLiteral(" | "));
    }

    // isDiagnosticRow 作用：判断某行是否为“没有证据 / 筛选后没有行”时写入的诊断行。
    // 入参 table/row：矩阵与行号；返回：ID 列带诊断说明时为 true。
    bool isDiagnosticRow(const QTableWidget* table, const int row)
    {
        const QTableWidgetItem* idItem = table != nullptr ? table->item(row, kCrossViewIdColumn) : nullptr;
        return idItem != nullptr && !idItem->data(kDiagnosticRole).toString().isEmpty();
    }

    // shownRowCount 作用：统计矩阵里实际显示的记录行数（不含诊断行）。
    // 入参 table：矩阵；返回：记录行数；表格为空指针时返回 0。
    int shownRowCount(const QTableWidget* table)
    {
        int shown = 0; // shown：已统计的记录行数。
        const int rowCount = table != nullptr ? table->rowCount() : 0;
        for (int row = 0; row < rowCount; ++row)
        {
            if (!isDiagnosticRow(table, row))
            {
                ++shown;
            }
        }
        return shown;
    }
}

namespace ksword::detection
{
    CrossViewVerdictSnapshot ClassifyCrossViewSnapshot(
        const ark::ProcessCrossViewResult& processResult,
        const ark::ThreadCrossViewResult& threadResult,
        const qint64 elapsedMs)
    {
        CrossViewVerdictSnapshot snapshot; // snapshot：返回的两张矩阵判定快照。
        snapshot.elapsedMs = elapsedMs;

        // 进程矩阵的可比较范围：只声明本次真正查询过的三路进程内核来源（与风险中心相同）。
        ScanResult processScope;
        processScope.selected = ProcessKernelMethods;
        processScope.processCrossView = metadataOnlyCopy(processResult);
        classifyRows(processScope, processResult.entries, snapshot.processVerdicts, snapshot.processTally);

        // 线程矩阵的可比较范围：三路线程内核来源。
        ScanResult threadScope;
        threadScope.selected = ThreadKernelMethods;
        threadScope.threadCrossView = metadataOnlyCopy(threadResult);
        classifyRows(threadScope, threadResult.entries, snapshot.threadVerdicts, snapshot.threadTally);
        return snapshot;
    }

    ks::ui::VerdictLevel CrossViewVerdictLevel(const CrossViewRowVerdict& verdict)
    {
        // 输入：判定结果；处理：按判定来源映射；返回：界面统一判定等级。
        switch (verdict.kind)
        {
        case CrossViewVerdictKind::Normal:
            return ks::ui::VerdictLevel::Trusted;
        case CrossViewVerdictKind::Unverifiable:
            return ks::ui::VerdictLevel::Unverifiable;
        case CrossViewVerdictKind::Scored:
            break;
        }
        return ks::ui::VerdictLevelFromArkRiskVerdict(verdict.arkVerdict);
    }

    QString CrossViewVerdictSourceText(const CrossViewRowVerdict& verdict)
    {
        // 输入：判定结果；处理：正常与无法检查用本页文字，有评分的沿用风险中心判定列文字；返回：中文源串。
        switch (verdict.kind)
        {
        case CrossViewVerdictKind::Normal:
            return QStringLiteral("正常");
        case CrossViewVerdictKind::Unverifiable:
            return QStringLiteral("无法检查");
        case CrossViewVerdictKind::Scored:
            break;
        }
        return ks::ui::ArkRiskVerdictSourceText(verdict.arkVerdict);
    }

    bool CrossViewVerdictMatchesFilter(const CrossViewRowVerdict& verdict, const QString& filterId)
    {
        // 输入：判定结果与筛选 id；返回：是否属于该筛选（全部与未知 id 不藏行）。
        if (filterId == kFilterAttention)
        {
            // 需关注与首页、风险中心同一规则：可疑或高危。
            return ks::ui::IsAttentionVerdict(CrossViewVerdictLevel(verdict));
        }
        if (filterId == kFilterAnomaly)
        {
            // 异常：驱动报告了任意原始异常位（旧“仅异常”的行集合）。
            return verdict.kind != CrossViewVerdictKind::Normal;
        }
        if (filterId == kFilterUnverifiable)
        {
            return verdict.kind == CrossViewVerdictKind::Unverifiable;
        }
        return true;
    }

    namespace cross_view_text
    {
        QString anomalyText(const std::uint32_t flags)
        {
            // 输入：KSWORD_ARK_CROSSVIEW_ANOMALY_* 位集合。
            // 处理：转换为短标签，便于 ProcessDock/MonitorDock 使用一致语义；PID 字段不一致单独列出，避免只有这一位时异常列为空。
            // 返回：异常文本；无异常返回“正常”。
            if (flags == 0U)
            {
                return QStringLiteral("正常");
            }

            // AnomalyLabel：一个异常位与它的短标签。
            struct AnomalyLabel
            {
                std::uint32_t bit; // bit：KSWORD_ARK_CROSSVIEW_ANOMALY_* 位。
                QString label;     // label：短标签中文源串。
            };
            // labels：异常位对照表，顺序即显示顺序（与原交叉视图页一致，末尾补上 PID 字段不一致）。
            const AnomalyLabel labels[] = {
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_CID_ONLY), QStringLiteral("仅单源")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_ACTIVE_ONLY), QStringLiteral("Active-only")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_ACTIVE_LIST), QStringLiteral("缺活跃源")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_CID_TABLE), QStringLiteral("缺辅助源")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_ORPHAN), QStringLiteral("孤儿线程")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_NOT_IN_PROCESS_LIST), QStringLiteral("线程进程缺失")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_START_ADDRESS_OUTSIDE_MODULE), QStringLiteral("入口出模块")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT), QStringLiteral("悬空对象")},
                {static_cast<std::uint32_t>(KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH), QStringLiteral("PID 字段不一致")}
            };

            // parts：命中的标签，按对照表顺序收集。
            QStringList parts;
            for (const AnomalyLabel& entry : labels)
            {
                if ((flags & entry.bit) != 0U)
                {
                    parts << entry.label;
                }
            }
            return parts.join(QStringLiteral(" | "));
        }

        QString sourceYesNo(const std::uint32_t sourceMask, const std::uint32_t bit)
        {
            // 输入：来源矩阵 sourceMask 和目标 bit。
            // 处理：映射为勾选文本。
            // 返回：是/否。
            return (sourceMask & bit) ? QStringLiteral("是") : QStringLiteral("-");
        }

        QString friendlyDriverDetail(const QString& rawDetail)
        {
            // 输入 rawDetail：R0 返回的原始 detail 字段；
            // 处理：把常见协议/IO 字符串转换成人类可读说明；
            // 返回：表格末列可直接展示的短说明。
            const QString trimmedText = rawDetail.trimmed();
            if (trimmedText.isEmpty())
            {
                return QStringLiteral("驱动未返回额外说明");
            }
            if (trimmedText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
            {
                return QStringLiteral("驱动调用失败或协议版本不匹配");
            }
            if (trimmedText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
                trimmedText.contains(QStringLiteral("not supported"), Qt::CaseInsensitive))
            {
                return QStringLiteral("当前驱动不支持该 cross-view 查询");
            }
            if (trimmedText.contains(QStringLiteral("capability"), Qt::CaseInsensitive) ||
                trimmedText.contains(QStringLiteral("DynData"), Qt::CaseInsensitive))
            {
                return QStringLiteral("动态偏移能力未完全满足，请查看详情区的 capability/DynData 信息");
            }
            return trimmedText.left(180);
        }
    }
}

QWidget* ProcessDock::VerdictPages::createCrossViewFilterBar(ProcessDock& dock)
{
    // 判定状态在这里生成：筛选标签是本页第一个接入骨架的控件，后续建表与投影都读这一份。
    const auto state = std::make_shared<ksword::detection::CrossViewVerdictState>();
    dock.m_crossViewVerdict = state;

    // 筛选标签：两张矩阵共用；计数随当前显示的矩阵切换。
    auto* filterBar = new ks::ui::ResultFilterBar(dock.m_crossViewPage);
    filterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("评分 50 及以上的可疑与高危记录"))},
        {kFilterAnomaly, anomalyFilterTitle(),
            ks::i18n::sourceText(QStringLiteral("驱动报告了异常的记录")), kAnomalyTitleSource, kAnomalyTitleContextKey},
        {kFilterUnverifiable, ks::i18n::sourceText(QStringLiteral("无法检查")),
            ks::i18n::sourceText(kUnverifiableToolTipSource)}
    });
    // 默认“异常”：与旧“仅异常”默认勾选时显示的行完全相同；在连接信号之前切换，不触发重建。
    filterBar->setCurrentFilter(kFilterAnomaly);
    state->filterBar = filterBar;

    // 筛选变化：两张矩阵都按新筛选重新投影（隐藏的那张只标记待重建），再刷新计数、摘要与说明条。
    const QPointer<ProcessDock> guard(&dock); // guard：Dock 的弱指针，Dock 销毁后回调直接返回。
    QObject::connect(filterBar, &ks::ui::ResultFilterBar::currentFilterChanged, &dock, [guard]() {
        if (guard == nullptr)
        {
            return;
        }
        guard->invalidateCrossViewTables();
        refreshCrossView(*guard);
    });
    return filterBar;
}

void ProcessDock::VerdictPages::initializeCrossViewTables(
    ProcessDock& dock,
    QTabWidget* const innerTabs,
    const int verdictColumn,
    const int processColumn)
{
    const auto& state = dock.m_crossViewVerdict;
    if (!state || dock.m_crossViewPageLayout == nullptr)
    {
        return;
    }
    state->innerTabs = innerTabs;
    state->verdictColumn = verdictColumn;

    // 两张矩阵：判定列用统一着色文字委托，显示位置紧跟“进程”列；主题切换后由共享监听重新着色。
    const QPointer<ProcessDock> guard(&dock); // guard：Dock 的弱指针，Dock 销毁后回调直接返回。
    for (QTableWidget* const table : {dock.m_processCrossViewTable, dock.m_threadCrossViewTable})
    {
        if (table == nullptr)
        {
            continue;
        }
        table->setItemDelegateForColumn(verdictColumn, new ks::ui::VerdictBadgeDelegate(table));
        QHeaderView* const header = table->horizontalHeader(); // header：矩阵水平表头，用于调整判定列显示位置。
        header->moveSection(header->visualIndex(verdictColumn), header->visualIndex(processColumn) + 1);
        ks::ui::InstallVerdictRowTintRefresh(table, verdictColumn);
        // 当前行变化：按新的当前行刷新说明条（正常与低风险的记录会把说明条隐藏）。
        QObject::connect(table, &QTableWidget::currentCellChanged, &dock, [guard](int, int, int, int) {
            if (guard != nullptr)
            {
                refreshCrossViewGuidance(*guard);
            }
        });
    }

    // 说明条放在结果区（工具行 + 矩阵 + 详情）下方；默认隐藏，只在选中被标出的记录时出现。
    auto* const guidanceStrip = new ks::ui::VerdictGuidanceStrip(dock.m_crossViewPage);
    dock.m_crossViewPageLayout->addWidget(guidanceStrip, 0);
    state->guidanceStrip = guidanceStrip;

    // moveSummaryOverlay：把摘要覆盖层挂到当前显示的矩阵视口底部（宿主未变时覆盖层不做事）。
    // 调用方式：moveSummaryOverlay(dock)；首次接入与切换内层页签时调用。
    const auto moveSummaryOverlay = [](ProcessDock& targetDock) {
        const auto& targetState = targetDock.m_crossViewVerdict;
        if (!targetState || targetState->summaryLine == nullptr)
        {
            return;
        }
        QTableWidget* const host = crossViewThreadTableActive(targetDock)
            ? targetDock.m_threadCrossViewTable
            : targetDock.m_processCrossViewTable; // host：当前显示的矩阵。
        ks::ui::SetCollectionSummaryOverlayHost(targetState->summaryLine.data(), host);
    };

    // 摘要行不进页面布局：浮在当前显示的矩阵底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要；切换内层页签时随之移到另一张矩阵。两张矩阵都不存在时退回页底一行。
    QTableWidget* const firstHost = dock.m_processCrossViewTable != nullptr
        ? dock.m_processCrossViewTable
        : dock.m_threadCrossViewTable; // firstHost：摘要行最初的父控件，随后按当前页签改挂。
    auto* const summaryLine = new ks::ui::CollectionSummaryLine(
        firstHost != nullptr ? static_cast<QWidget*>(firstHost) : dock.m_crossViewPage);
    state->summaryLine = summaryLine;
    if (firstHost != nullptr)
    {
        moveSummaryOverlay(dock);
    }
    else
    {
        dock.m_crossViewPageLayout->addWidget(summaryLine, 0);
    }

    // 切换内层页签：摘要覆盖层移到新显示的矩阵，计数、摘要与说明条改为描述它。
    if (innerTabs != nullptr)
    {
        QObject::connect(innerTabs, &QTabWidget::currentChanged, &dock, [guard, moveSummaryOverlay](int) {
            if (guard != nullptr)
            {
                moveSummaryOverlay(*guard);
                refreshCrossView(*guard);
            }
        });
    }

    // 语言切换：判定单元格与诊断行是运行时生成的文字，重新投影两张矩阵；摘要与说明条按新语言重写。
    new ksword::detection::VerdictLanguageRelay(dock.m_crossViewPage, [guard]() {
        if (guard == nullptr)
        {
            return;
        }
        guard->invalidateCrossViewTables();
        refreshCrossView(*guard);
    });
    refreshCrossView(dock);
}

void ProcessDock::VerdictPages::acceptCrossViewVerdicts(
    ProcessDock& dock,
    ksword::detection::CrossViewVerdictSnapshot verdicts)
{
    // 与新缓存在同一个界面线程步骤里替换：投影分片读到的判定与缓存始终是同一次刷新。
    const auto& state = dock.m_crossViewVerdict;
    if (!state)
    {
        return;
    }
    state->verdicts = std::move(verdicts);
    state->sampledAt = QDateTime::currentDateTime();
    state->hasSnapshot = true;
}

QString ProcessDock::VerdictPages::crossViewFilterId(const ProcessDock& dock)
{
    // 判定状态或筛选标签尚未创建：按“全部”处理，不藏任何行。
    const auto& state = dock.m_crossViewVerdict;
    if (!state || state->filterBar == nullptr)
    {
        return kFilterAll;
    }
    return state->filterBar->currentFilter();
}

bool ProcessDock::VerdictPages::crossViewRowAccepted(
    const ProcessDock& dock,
    const bool threadTable,
    const std::size_t cacheIndex,
    const QString& filterId)
{
    // “全部”与空筛选：不读判定，全部接受。
    if (filterId.isEmpty() || filterId == kFilterAll)
    {
        return true;
    }
    const auto& state = dock.m_crossViewVerdict;
    if (!state)
    {
        return true;
    }

    // verdicts：与缓存同下标的判定；越界说明判定缺失，按“不藏行”处理，避免丢记录。
    const auto& verdicts = threadTable ? state->verdicts.threadVerdicts : state->verdicts.processVerdicts;
    if (cacheIndex >= verdicts.size())
    {
        return true;
    }
    return ksword::detection::CrossViewVerdictMatchesFilter(verdicts[cacheIndex], filterId);
}

void ProcessDock::VerdictPages::applyCrossViewVerdictCell(
    ProcessDock& dock,
    const bool threadTable,
    const std::size_t cacheIndex,
    const int tableRow)
{
    const auto& state = dock.m_crossViewVerdict;
    if (!state || state->verdictColumn < 0)
    {
        return;
    }
    QTableWidget* const table = threadTable ? dock.m_threadCrossViewTable : dock.m_processCrossViewTable;
    const auto& verdicts = threadTable ? state->verdicts.threadVerdicts : state->verdicts.processVerdicts;
    if (table == nullptr || cacheIndex >= verdicts.size())
    {
        return;
    }

    // level/text/toolTip：该行判定等级、当前语言的判定文字与悬停说明（只有“无法检查”给出说明）。
    const ksword::detection::CrossViewRowVerdict& verdict = verdicts[cacheIndex];
    const ks::ui::VerdictLevel level = ksword::detection::CrossViewVerdictLevel(verdict);
    const QString text = ks::i18n::sourceText(ksword::detection::CrossViewVerdictSourceText(verdict));
    const QString toolTip = verdict.kind == ksword::detection::CrossViewVerdictKind::Unverifiable
        ? ks::i18n::sourceText(kUnverifiableToolTipSource)
        : QString();
    // 投影任务已暂停排序与表格信号；判定单元格按严重度排序，高危 / 可疑整行着淡底色。
    ks::ui::ApplyVerdictCell(table, tableRow, state->verdictColumn, level, text, toolTip);
    ks::ui::ApplyVerdictRowTint(table, tableRow, level);
}

void ProcessDock::VerdictPages::refreshCrossView(ProcessDock& dock)
{
    // 计数与摘要先刷新，说明条再按当前行刷新；两者都只描述当前显示的矩阵。
    refreshCrossViewSummary(dock);
    refreshCrossViewGuidance(dock);
}

bool ProcessDock::VerdictPages::applyCrossViewNavigation(ProcessDock& dock, const QString& filterId)
{
    const auto& state = dock.m_crossViewVerdict;
    if (!state || state->filterBar == nullptr)
    {
        return false;
    }
    // knownFilter：只接受筛选标签登记过的四个 id；不认识的 id 不清搜索也不改筛选。
    const bool knownFilter =
        filterId == kFilterAll ||
        filterId == kFilterAttention ||
        filterId == kFilterAnomaly ||
        filterId == kFilterUnverifiable;
    if (!knownFilter)
    {
        return false;
    }
    // 先清空文字搜索：搜索会藏掉计数里的行。搜索框自身的合并计时器随后重建一次；
    // 筛选真的变化时 invalidateCrossViewTables 会先停掉计时器，只重建一次。
    if (dock.m_crossViewSearchEdit != nullptr && !dock.m_crossViewSearchEdit->text().isEmpty())
    {
        dock.m_crossViewSearchEdit->clear();
    }
    return state->filterBar->setCurrentFilter(filterId);
}

bool ProcessDock::VerdictPages::crossViewThreadTableActive(const ProcessDock& dock)
{
    // 当前页签页面就是线程矩阵本身（矩阵直接作为页签页面加入）。
    const auto& state = dock.m_crossViewVerdict;
    return state && state->innerTabs != nullptr && dock.m_threadCrossViewTable != nullptr
        && state->innerTabs->currentWidget() == dock.m_threadCrossViewTable;
}

void ProcessDock::VerdictPages::refreshCrossViewSummary(ProcessDock& dock)
{
    const auto& state = dock.m_crossViewVerdict;
    if (!state || state->filterBar == nullptr || state->summaryLine == nullptr)
    {
        return;
    }
    // threadTable/tally：当前显示的矩阵与它的判定计数（整份缓存，不受文字搜索影响）。
    const bool threadTable = crossViewThreadTableActive(dock);
    const ksword::detection::CrossViewVerdictTally& tally =
        threadTable ? state->verdicts.threadTally : state->verdicts.processTally;
    if (state->hasSnapshot)
    {
        state->filterBar->setCounts({
            {kFilterAll, tally.total},
            {kFilterAttention, tally.attention},
            {kFilterAnomaly, tally.anomaly},
            {kFilterUnverifiable, tally.unverifiable}
        });
    }
    else
    {
        state->filterBar->setCounts({});
    }

    // 查询进行中：只提示采集中（上一次的计数仍留在标签上，直到新结果写入）。
    if (dock.m_crossViewRefreshInProgress)
    {
        state->summaryLine->setCollecting();
        return;
    }
    if (!state->hasSnapshot)
    {
        state->summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
        return;
    }

    // facts：当前矩阵最近一次查询的元信息；驱动没打开时提示加载驱动，其余失败写原因。
    const CrossViewResultFacts facts = threadTable
        ? resultFacts(dock.m_lastThreadCrossViewResult)
        : resultFacts(dock.m_lastProcessCrossViewResult);
    if (!facts.ioOk)
    {
        if (facts.deviceOpenFailed)
        {
            // 驱动设备打不开（通常是没加载驱动）：本页不弹框，只在摘要行提示加载驱动后再刷新。
            state->summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("需要驱动：加载 KswordARK 驱动后点刷新。")));
            return;
        }
        // 失败原因：驱动不支持时沿用旧状态栏的“未集成/驱动过旧”，其余转换成可读说明。
        const QString unsupportedSource = threadTable
            ? QStringLiteral("线程未集成/驱动过旧")
            : QStringLiteral("进程未集成/驱动过旧");
        const QString reason = facts.unsupported
            ? ks::i18n::sourceText(unsupportedSource)
            : ks::i18n::sourceText(ksword::detection::cross_view_text::friendlyDriverDetail(facts.ioMessage));
        state->summaryLine->setFailed(reason);
        return;
    }

    // summary：完成或不完整的摘要；分项顺序为高危、可疑、提示、无法检查。
    ks::ui::CollectionSummary summary;
    summary.total = tally.total;
    summary.attention = tally.attention;
    if (tally.danger > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(tally.danger);
    }
    if (tally.suspicious > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(tally.suspicious);
    }
    if (tally.notice > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(tally.notice);
    }
    if (tally.unverifiable > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(tally.unverifiable);
    }

    // shown：投影完成后才统计显示行数（不含诊断行）；投影未完成或矩阵尚未显示过时不写这一段。
    QTableWidget* const table = threadTable ? dock.m_threadCrossViewTable : dock.m_processCrossViewTable;
    const bool projectionDirty = threadTable ? dock.m_threadCrossViewProjectionDirty : dock.m_processCrossViewProjectionDirty;
    summary.shown = projectionDirty ? -1 : shownRowCount(table);
    summary.sampledAt = state->sampledAt;
    summary.elapsedMs = state->verdicts.elapsedMs;

    // partialReasons：本次结果不完整的原因——驱动少返回了行、驱动报告不完整、部分来源缺少偏移。
    QStringList partialReasons;
    if (facts.returnedCount != facts.totalCount)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("驱动只返回 %1/%2 条"))
            .arg(facts.returnedCount)
            .arg(facts.totalCount);
    }
    else if (facts.status != KSWORD_ARK_CROSSVIEW_STATUS_OK)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("驱动报告结果不完整"));
    }
    if (facts.missingCapabilityMask != 0U)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("部分来源缺少偏移"));
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    state->summaryLine->setSummary(summary);
}

void ProcessDock::VerdictPages::refreshCrossViewGuidance(ProcessDock& dock)
{
    const auto& state = dock.m_crossViewVerdict;
    if (!state || state->guidanceStrip == nullptr)
    {
        return;
    }
    // threadTable/table：当前显示的矩阵；投影未完成时表格里的缓存下标属于旧快照，不读取。
    const bool threadTable = crossViewThreadTableActive(dock);
    QTableWidget* const table = threadTable ? dock.m_threadCrossViewTable : dock.m_processCrossViewTable;
    const bool projectionDirty = threadTable ? dock.m_threadCrossViewProjectionDirty : dock.m_processCrossViewProjectionDirty;

    // guidanceLevel/why/advice：当前行的说明；正常、低风险与诊断行不显示，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    const int rowIndex = table != nullptr ? table->currentRow() : -1; // rowIndex：当前矩阵的当前行号（没有表格时为 -1）。
    if (!projectionDirty && rowIndex >= 0 && !table->selectedItems().isEmpty() && !isDiagnosticRow(table, rowIndex))
    {
        // cacheIndex：该行对应的缓存下标；判定向量与缓存同下标。
        const QTableWidgetItem* const idItem = table->item(rowIndex, kCrossViewIdColumn); // idItem：当前行 ID 列单元格（携带缓存下标）。
        bool cacheIndexOk = false; // cacheIndexOk：缓存下标是否成功读出。
        const qulonglong cacheIndex = idItem != nullptr ? idItem->data(kCacheIndexRole).toULongLong(&cacheIndexOk) : 0ULL;
        const auto& verdicts = threadTable ? state->verdicts.threadVerdicts : state->verdicts.processVerdicts; // verdicts：当前矩阵与缓存同下标的判定。
        const std::size_t cacheCount = threadTable ? dock.m_threadCrossViewCache.size() : dock.m_processCrossViewCache.size(); // cacheCount：当前矩阵缓存行数。
        if (cacheIndexOk && cacheIndex < verdicts.size() && cacheIndex < cacheCount)
        {
            const std::size_t index = static_cast<std::size_t>(cacheIndex); // index：已校验范围的缓存下标。
            const ksword::detection::CrossViewRowVerdict& verdict = verdicts[index]; // verdict：当前行的判定。
            // rawFlags/sourceMask：驱动给出的原始异常位与来源位（说明条引用的已采集证据）。
            const std::uint32_t rawFlags = threadTable
                ? dock.m_threadCrossViewCache[index].anomalyFlags
                : dock.m_processCrossViewCache[index].anomalyFlags;
            const std::uint32_t sourceMask = threadTable
                ? dock.m_threadCrossViewCache[index].sourceMask
                : dock.m_processCrossViewCache[index].sourceMask;
            // flagged：被标出的记录——无法检查，或判定为提示 / 可疑 / 高危（与风险中心说明条同一范围）。
            const bool flagged = verdict.kind == ksword::detection::CrossViewVerdictKind::Unverifiable
                || (verdict.kind == ksword::detection::CrossViewVerdictKind::Scored
                    && Ksword::Evidence::ArkRiskVerdictIsFlagged(verdict.arkVerdict));
            if (flagged)
            {
                guidanceLevel = ksword::detection::CrossViewVerdictLevel(verdict);
                // 异常位：无法检查的行没有可比较位，引用原始位；其余引用参与评分的可比较位。
                const std::uint32_t shownFlags = verdict.kind == ksword::detection::CrossViewVerdictKind::Unverifiable
                    ? rawFlags
                    : verdict.comparableFlags;
                // 来源：公开枚举与活动链表（线程为线程链表）各自是否看到这条记录。
                const std::uint32_t listBit = threadTable
                    ? KSWORD_ARK_CROSSVIEW_SOURCE_THREAD_LIST
                    : KSWORD_ARK_CROSSVIEW_SOURCE_ACTIVE_LIST;
                const QString listName = threadTable ? QStringLiteral("ThreadList") : QStringLiteral("ActiveList"); // listName：链表来源在说明里显示的名称。
                // sourceLine：“PublicWalk=是，ActiveList=-”形式的来源说明，与表格“说明”列同一写法。
                const QString sourceLine = ks::i18n::sourceText(QStringLiteral("PublicWalk=%1，%2=%3")).arg(
                    ks::i18n::sourceText(ksword::detection::cross_view_text::sourceYesNo(
                        sourceMask, KSWORD_ARK_CROSSVIEW_SOURCE_PUBLIC_WALK)),
                    listName,
                    ks::i18n::sourceText(ksword::detection::cross_view_text::sourceYesNo(sourceMask, listBit)));
                why = ks::i18n::sourceText(QStringLiteral("异常：%1")).arg(anomalyDisplayText(shownFlags))
                    + QLatin1Char('\n')
                    + ks::i18n::sourceText(QStringLiteral("来源：%1")).arg(sourceLine);

                // 建议：可疑 / 高危沿用风险中心交叉视图建议（两张矩阵右键都有“转到进程详细信息”）；
                // 提示沿用风险中心提示建议；无法检查指向刷新与右键“复制当前行”。
                if (ks::ui::IsAttentionVerdict(guidanceLevel))
                {
                    advice = ks::i18n::sourceText(QStringLiteral(
                        "右键转到进程详细信息，核对映像路径与签名；隐藏的进程或线程常见于 Rootkit，确认来源后再处置。"));
                }
                else if (guidanceLevel == ks::ui::VerdictLevel::Notice)
                {
                    advice = ks::i18n::sourceText(QStringLiteral(
                        "单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
                }
                else
                {
                    advice = ks::i18n::sourceText(QStringLiteral(
                        "部分来源没有完整读取，这条异常无法比对。点刷新重试，或右键复制当前行留存。"));
                }
            }
        }
    }
    // 传入当前矩阵：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    state->guidanceStrip->setGuidance(guidanceLevel, why, advice, table);
}
