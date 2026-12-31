#include "ProcessDockVerdictPages.h"

// ============================================================
// ProcessDock.DeepDetectionVerdict.cpp
// 作用：进程›深度隐藏进程检测的“进程列表”结果页接入统一列表骨架——
//      带计数的判定筛选标签（全部 / 需关注 / 差异）、判定列、被标出进程的“原因 / 建议”说明条、
//      浮在进程列表底部的采集摘要覆盖层，以及首页“隐藏进程（快速）”带筛选跳转。
// 判定规则（只读本次检测已采集的观测，不新增查询）：
// - 隐藏：至少一种进程视图看不到（检测结果写“疑似隐藏”或只在内核枚举中出现）→ 可疑；
//   这个 PID 的内核不一致记录按风险中心评分达到高危时提升为高危；
// - 视图差异：记录不一致但没有视图看不到它（如历史 / 外部来源快照缺失、内核记录不一致）
//   → 有内核不一致记录时按风险中心评分取高危或可疑，其余为提示（页面如实标出，不计入需关注）；
// - 无法检查：只在内核枚举中出现、且常规进程枚举一条都没返回（没有比对基准）；
// - 其余行不写判定：深度检测只找差异，不证明进程可信，不写“可信 / 正常”。
// 内核评分只调用 shared/evidence/ArkRiskScore 的同一套函数，本页不写分数线。
// 进程表的整行底色已经承担新增 / 退出 / 隐藏与热度，判定只画着色文字，不加整行判定底色。
// 处置动作只走表格右键菜单（复制选中行等），说明条不放按钮。
// ============================================================

#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/VerdictAdapters.h"
#include "../UI/VerdictPresentation.h"

#include <QEvent>
#include <QItemSelectionModel>
#include <QObject>
#include <QPointer>
#include <QStringList>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <utility>

namespace
{
    // 判定筛选 id：首页跳转与筛选标签共用；differences（“差异”标签：隐藏或记录不一致）等于旧“只看视图差异”勾选框的行集合。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterDifferences = QStringLiteral("differences");

    // KernelMismatchVerdict 作用：一个 PID 的内核不一致记录合成后的风险判定。
    struct KernelMismatchVerdict
    {
        bool present = false; // present：这一行合并了内核交叉检查的不一致记录。
        Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ArkRiskVerdict::LowRisk; // verdict：合成判定。
    };

    // kernelMismatchLabel 作用：检测结果列里“内核记录不一致”标签的当前语言文字。
    // 说明：只在 stampDeepDetectionRows 中使用——mergeDetectionRows 在同一次界面回调里用同一语言写入检测结果，
    //      这里据此判断该行是否合并了内核不一致记录；说明条改读写入判定时记下的行键，切换语言后不再按文字比对。
    QString kernelMismatchLabel()
    {
        return ks::i18n::sourceText(QStringLiteral("内核记录不一致"));
    }

    // rowHasKernelMismatch 作用：检测结果列（“ · ”分隔的标签）里是否有“内核记录不一致”。
    // 入参 detectionResult：行的检测结果文字；label：kernelMismatchLabel() 的返回值。
    bool rowHasKernelMismatch(const QString& detectionResult, const QString& label)
    {
        return detectionResult.split(QStringLiteral(" · "), Qt::SkipEmptyParts).contains(label);
    }

    // kernelMismatchVerdict 作用：按风险中心同一套评分合成一个 PID 的内核不一致判定。
    // - 观测键与 summarizeProcesses 记录内核不一致时用的键相同（本机、实时、创建时间未知、无映像键）；
    // - 每条内核记录单独评分，取最高分，提示位合并：等价于逐条判定后取最严重的一条（风险中心逐条出行）；
    // 入参 sample：本次检测观测；pid：行的 PID。返回：没有内核不一致记录时 present 为 false。
    KernelMismatchVerdict kernelMismatchVerdict(const ksword::detection::ProcessObservations& sample, const quint32 pid)
    {
        KernelMismatchVerdict result; // result：返回的合成判定，默认“没有内核不一致记录”。
        // key：内核不一致记录所在的观测键；found：该键在本次观测中的位置（找不到时为 cend）。
        const ksword::detection::ObservationKey key{QString(), pid, 0ULL, ksword::detection::ObservationOrigin::Live, QString()};
        const auto found = sample.rows.constFind(key);
        if (found == sample.rows.cend() || found.value().kernelMismatches.isEmpty())
        {
            return result;
        }

        // maxScore/noticeFlags：逐条评分的最高分与合并后的提示位。
        double maxScore = 0.0;
        std::uint32_t noticeFlags = 0U;
        for (const QPair<quint32, quint32>& mismatch : found.value().kernelMismatches)
        {
            maxScore = std::max(maxScore, Ksword::Evidence::ArkCrossViewRiskScore(mismatch.first, mismatch.second));
            noticeFlags |= Ksword::Evidence::ArkCrossViewNoticeFlags(mismatch.first);
        }
        result.present = true;
        result.verdict = Ksword::Evidence::ClassifyArkRiskVerdict(maxScore, false, noticeFlags);
        return result;
    }

    // kFooterGap：说明条出现时页底区与上方结果区之间的间距（与其它列表页说明条前的布局间距一致）。
    constexpr int kFooterGap = 6;

    // FooterGapFollower：让页底区的上边距跟随说明条显隐（说明条显示时留 kFooterGap，隐藏时为 0）。
    // - 页底区自身的显隐由检测面板按结果页控制，这里只管上边距，两者互不干扰；
    // - 监听说明条的 ShowToParent / HideToParent：说明条自己 show/hide（选中行变化、用户关闭说明条、设置里重新开启）
    //   都会收到，页底区随结果页隐藏时也能收到，不依赖页面在哪条路径上刷新说明条；
    // - 挂在说明条下（随说明条释放），不使用 Q_OBJECT。
    // 调用方式：new FooterGapFollower(footerLayout, guidanceStrip)；构造时按说明条当前状态设置一次。
    class FooterGapFollower final : public QObject
    {
    public:
        // 构造函数作用：记下页底区布局并监听说明条。入参 layout：页底区布局；strip：说明条（同时作父对象）。
        FooterGapFollower(QVBoxLayout* layout, QWidget* strip)
            : QObject(strip)
            , m_layout(layout)
        {
            strip->installEventFilter(this);
            applyGap(!strip->isHidden());
        }

        // eventFilter 作用：说明条显示 / 隐藏时改页底区上边距；不拦截任何事件（始终返回 false）。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event->type() == QEvent::ShowToParent)
            {
                applyGap(true);
            }
            else if (event->type() == QEvent::HideToParent)
            {
                applyGap(false);
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        // applyGap 作用：按说明条是否显示设置页底区上边距；布局已释放时不处理。入参 stripShown：说明条是否显示。
        void applyGap(const bool stripShown)
        {
            if (!m_layout.isNull())
            {
                m_layout->setContentsMargins(0, stripShown ? kFooterGap : 0, 0, 0);
            }
        }

        QPointer<QVBoxLayout> m_layout; // m_layout：页底区布局（页底区释放后自动置空）。
    };
}

ksword::detection::ProcessDetectionPane* ProcessDock::VerdictPages::createDeepDetectionPane(
    ProcessDock& dock,
    QTableView* const table,
    ProcessTableModel* const model,
    QSortFilterProxyModel* const proxy,
    QCheckBox* const tree,
    const std::function<void()>& render,
    const QList<int>& snapshotColumns,
    ksword::detection::EnumerateProcesses enumerate)
{
    // 判定状态：面板只创建一次，状态随之生成；控件指针随面板销毁自动置空。
    const auto state = std::make_shared<ksword::detection::DeepDetectionVerdictState>();
    dock.m_deepDetectionVerdict = state;
    state->table = table;
    state->model = model;
    state->proxy = proxy;

    // 筛选标签：放进进程列表工具行（原“只看视图差异”的位置），默认“全部”保持旧默认视图（含树形显示）。
    // “差异”标签 = 隐藏 + 视图差异两类行；不叫“视图差异”，避免与判定列、摘要分项里只含后一类的“视图差异”同名不同义。
    // differencesTitleSource：“差异”标签的中文源串，显式交给筛选标签，切换语言时不靠译文反查。
    const QString differencesTitleSource = QStringLiteral("差异");
    auto* const filterBar = new ks::ui::ResultFilterBar(dock.m_deepDetectionShell);
    filterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("隐藏的进程与内核判定为可疑或高危的差异"))},
        {kFilterDifferences, ks::i18n::sourceText(differencesTitleSource),
            ks::i18n::sourceText(QStringLiteral("隐藏或记录不一致的进程")), differencesTitleSource, QString()}
    });
    state->filterBar = filterBar;

    // 页底区：只放说明条（默认隐藏，只在选中被标出的进程时出现），放在结果区下方。
    // 上边距跟随说明条：说明条显示时与结果区隔开 6px（面板根布局间距为 0），隐藏时为 0，不在结果区下方留空白带。
    auto* const footer = new QWidget(dock.m_deepDetectionShell);
    auto* const footerLayout = new QVBoxLayout(footer);
    footerLayout->setContentsMargins(0, 0, 0, 0);
    footerLayout->setSpacing(6);
    auto* const guidanceStrip = new ks::ui::VerdictGuidanceStrip(footer);
    footerLayout->addWidget(guidanceStrip, 0);
    new FooterGapFollower(footerLayout, guidanceStrip);
    state->footer = footer;
    state->guidanceStrip = guidanceStrip;

    // 摘要行不进页底区：浮在进程列表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要；切到其它结果页时随进程列表一起隐藏。没有进程列表时退回页底区。
    auto* const summaryLine = new ks::ui::CollectionSummaryLine(
        table != nullptr ? static_cast<QWidget*>(table) : footer);
    summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("等待检测")));
    if (table != nullptr)
    {
        ks::ui::AttachCollectionSummaryOverlay(summaryLine, table);
    }
    else
    {
        footerLayout->addWidget(summaryLine, 0);
    }
    state->summaryLine = summaryLine;

    // 检测面板：筛选标签与页底区只在“进程列表”结果页显示（面板切页时负责显隐）。
    auto* const pane = new ksword::detection::ProcessDetectionPane(
        table, tree, filterBar, footer, render, snapshotColumns, std::move(enumerate), dock.m_deepDetectionShell);

    // 筛选变化：按同一份检测快照重新显示（不重新扫描）；列表更新后摘要与说明条随之刷新。
    QObject::connect(filterBar, &ks::ui::ResultFilterBar::currentFilterChanged, table, [render]() {
        render();
    });

    // 以下回调都按弱引用取页面状态：Dock 析构时状态先于子控件释放，迟到的回调直接返回。
    const std::weak_ptr<ksword::detection::DeepDetectionVerdictState> weakState = state;

    // 运行阶段：开始 / 完成 / 取消 / 出错各通知一次，摘要行据此写采集中、结论或失败原因。
    pane->setRunStateChanged([weakState](const ksword::detection::DetectionRunSummary& runSummary) {
        const auto lockedState = weakState.lock(); // lockedState：页面状态的强引用（页面已销毁时为空）。
        if (!lockedState)
        {
            return;
        }
        lockedState->runSummary = runSummary;
        lockedState->hasRun = true;
        refreshDeepDetectionSummary(*lockedState);
        refreshDeepDetectionGuidance(*lockedState);
    });

    // 列表变化（检测结果写入、筛选、搜索、树形折叠）：合并刷新显示行数与说明条。
    // 代理同时转发源模型变化与文字搜索造成的增删，连接代理即可覆盖两种来源。
    if (proxy != nullptr)
    {
        // scheduleRefresh：代理信号共用的回调，取到页面状态后排一次合并刷新。
        const auto scheduleRefresh = [weakState]() {
            if (const auto lockedState = weakState.lock())
            {
                scheduleDeepDetectionRefresh(lockedState);
            }
        };
        QObject::connect(proxy, &QAbstractItemModel::modelReset, footer, scheduleRefresh);
        QObject::connect(proxy, &QAbstractItemModel::rowsInserted, footer, scheduleRefresh);
        QObject::connect(proxy, &QAbstractItemModel::rowsRemoved, footer, scheduleRefresh);
        QObject::connect(proxy, &QAbstractItemModel::layoutChanged, footer, scheduleRefresh);
    }

    // 当前行变化：按新的当前行刷新说明条（没有判定的进程会把说明条隐藏）。
    if (table != nullptr && table->selectionModel() != nullptr)
    {
        QObject::connect(table->selectionModel(), &QItemSelectionModel::currentChanged, footer, [weakState]() {
            if (const auto lockedState = weakState.lock())
            {
                refreshDeepDetectionGuidance(*lockedState);
            }
        });
    }

    // 语言切换：摘要与说明条是运行时拼接的文字，按新语言重写（判定列文字在绘制时按当前语言取值）。
    new ksword::detection::VerdictLanguageRelay(footer, [weakState]() {
        const auto lockedState = weakState.lock(); // lockedState：页面状态的强引用（页面已销毁时为空）。
        if (!lockedState)
        {
            return;
        }
        refreshDeepDetectionSummary(*lockedState);
        refreshDeepDetectionGuidance(*lockedState);
    });
    return pane;
}

void ProcessDock::VerdictPages::stampDeepDetectionRows(
    ProcessDock& dock,
    std::vector<ProcessTableRow>& rows,
    const ksword::detection::ProcessObservations& sample)
{
    // mismatchLabel：检测结果列里“内核记录不一致”标签（与 mergeDetectionRows 写入时同一语言）。
    const QString mismatchLabel = kernelMismatchLabel();
    ksword::detection::DeepDetectionVerdictTally tally; // tally：本次快照的判定计数。
    QSet<QString> kernelMismatchRows;                   // kernelMismatchRows：本次快照里合并了内核不一致记录的行键（说明条据此选建议）。
    for (ProcessTableRow& row : rows)
    {
        // 先清成“没有判定”；只有进程行与独立检测行参与判定与计数。
        row.verdictKind = ProcessVerdictKind::None;
        row.verdictLevel = ks::ui::VerdictLevel::NotChecked;
        if (row.rowKind != ProcessTableRowKind::Process && row.rowKind != ProcessTableRowKind::DetectionOnly)
        {
            continue;
        }
        ++tally.total;
        if (row.suspectedHidden || row.detectionDifference)
        {
            ++tally.differences;
        }

        // kernel：这一行合并的内核不一致记录按风险中心评分合成的判定（没有合并时 present 为 false）。
        const KernelMismatchVerdict kernel = rowHasKernelMismatch(row.detectionResult, mismatchLabel)
            ? kernelMismatchVerdict(sample, row.record.pid)
            : KernelMismatchVerdict{};
        if (kernel.present)
        {
            // 记下行键：说明条在之后（可能已切换语言）只查这个集合，不再比对检测结果列的翻译文字。
            kernelMismatchRows.insert(deepDetectionRowKey(row));
        }
        // kernelDanger/kernelSuspicious：内核评分是否达到高危 / 可疑。
        const bool kernelDanger = kernel.present && kernel.verdict == Ksword::Evidence::ArkRiskVerdict::Danger;
        const bool kernelSuspicious = kernel.present && kernel.verdict == Ksword::Evidence::ArkRiskVerdict::Suspicious;
        if (row.suspectedHidden)
        {
            // 隐藏：可疑；内核评分达到高危时提升为高危（提示与低风险不会把隐藏降级）。
            row.verdictKind = ProcessVerdictKind::Hidden;
            row.verdictLevel = kernelDanger ? ks::ui::VerdictLevel::Danger : ks::ui::VerdictLevel::Suspicious;
            ++tally.hidden;
        }
        else if (row.detectionDifference)
        {
            // 视图差异：内核评分为高危 / 可疑时照用；其余（提示、低风险或没有内核记录）至少标为提示，
            // 页面如实标出这条差异，但不计入需关注。
            row.verdictKind = ProcessVerdictKind::ViewDifference;
            row.verdictLevel = kernelDanger
                ? ks::ui::VerdictLevel::Danger
                : (kernelSuspicious ? ks::ui::VerdictLevel::Suspicious : ks::ui::VerdictLevel::Notice);
            ++tally.viewDifference;
        }
        else if (row.isKernelOnly)
        {
            // 只在内核枚举中出现、却没有判成隐藏：常规进程枚举一条都没返回，没有比对基准。
            row.verdictKind = ProcessVerdictKind::Unverifiable;
            row.verdictLevel = ks::ui::VerdictLevel::Unverifiable;
            ++tally.unverifiable;
        }
        if (ks::ui::IsAttentionVerdict(row.verdictLevel))
        {
            ++tally.attention;
        }
    }

    // 计数写到筛选标签：按整份快照统计，不受文字搜索与当前筛选影响。
    const auto& state = dock.m_deepDetectionVerdict;
    if (!state)
    {
        return;
    }
    state->tally = tally;
    state->kernelMismatchRows = std::move(kernelMismatchRows);
    if (state->filterBar != nullptr)
    {
        state->filterBar->setCounts({
            {kFilterAll, tally.total},
            {kFilterAttention, tally.attention},
            {kFilterDifferences, tally.differences}
        });
    }
    // 列表行未变化时代理不会发信号，这里也排一次摘要刷新（合并后只执行一次）。
    scheduleDeepDetectionRefresh(state);
}

bool ProcessDock::VerdictPages::deepDetectionFilterActive(const ProcessDock& dock)
{
    // 判定状态或筛选标签尚未创建：按“全部”处理。
    const auto& state = dock.m_deepDetectionVerdict;
    if (!state || state->filterBar == nullptr)
    {
        return false;
    }
    const QString filterId = state->filterBar->currentFilter(); // filterId：当前选中的判定筛选 id。
    return !filterId.isEmpty() && filterId != kFilterAll;
}

auto ProcessDock::VerdictPages::filterDeepDetectionRows(const ProcessDock& dock, const std::vector<ProcessTableRow>& rows)
    -> std::vector<ProcessTableRow>
{
    // filterId：当前判定筛选；状态缺失时按“全部”返回整份快照。
    const auto& state = dock.m_deepDetectionVerdict;
    const QString filterId = state && state->filterBar != nullptr ? state->filterBar->currentFilter() : kFilterAll;
    std::vector<ProcessTableRow> filtered; // filtered：属于当前筛选的行副本。
    filtered.reserve(rows.size());
    for (const ProcessTableRow& row : rows)
    {
        // matches：需关注走统一规则（可疑或高危）；“差异”（隐藏或记录不一致）与旧“只看视图差异”同一条件。
        bool matches = true;
        if (filterId == kFilterAttention)
        {
            matches = ks::ui::IsAttentionVerdict(row.verdictLevel);
        }
        else if (filterId == kFilterDifferences)
        {
            matches = row.suspectedHidden || row.detectionDifference;
        }
        if (matches)
        {
            filtered.push_back(row);
        }
    }
    return filtered;
}

bool ProcessDock::VerdictPages::applyDeepDetectionNavigation(ProcessDock& dock, const QString& filterId)
{
    // knownFilter：只接受筛选标签登记过的三个 id；页面容器缺失或 id 不认识时不做任何改动。
    const bool knownFilter = filterId == kFilterAll || filterId == kFilterAttention || filterId == kFilterDifferences;
    if (!knownFilter || dock.m_deepDetectionShell == nullptr)
    {
        return false;
    }
    // 跳转时页签切换已创建检测面板；这里再确认一次（重复调用不会重建）。
    dock.ensureDetectionPane();
    const auto& state = dock.m_deepDetectionVerdict;
    if (!dock.m_detectionPane || !state || state->filterBar == nullptr)
    {
        return false;
    }

    // 切到进程列表结果页、清空文字搜索，再切换判定筛选：落地标签的计数与表格行数一致。
    dock.m_detectionPane->showProcessList();
    dock.m_detectionPane->clearProcessSearch();
    const bool applied = state->filterBar->setCurrentFilter(filterId);
    // 首页“隐藏进程（快速）”：没有检测在运行时启动相同的快速视图比对；已有检测在运行时不打断。
    if (filterId == kFilterAttention)
    {
        (void)dock.m_detectionPane->runQuickViewComparison();
    }
    return applied;
}

void ProcessDock::VerdictPages::refreshDeepDetectionSummary(ksword::detection::DeepDetectionVerdictState& state)
{
    ks::ui::CollectionSummaryLine* const summaryLine = state.summaryLine.data(); // summaryLine：页底摘要行（页面销毁后为空）。
    if (summaryLine == nullptr)
    {
        return;
    }
    // 还没开始过检测：保留等待提示。
    if (!state.hasRun)
    {
        summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("等待检测")));
        return;
    }

    // run：最近一次运行阶段；运行中与出错只写状态，结论等检测完成后再写。
    const ksword::detection::DetectionRunSummary& run = state.runSummary;
    if (run.state == ksword::detection::DetectionRunState::Running)
    {
        summaryLine->setCollecting();
        return;
    }
    if (run.state == ksword::detection::DetectionRunState::Failed)
    {
        summaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("检测中断，请重试。")));
        return;
    }
    if (run.state == ksword::detection::DetectionRunState::Cancelled && !run.previewShown)
    {
        summaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("检测已取消")));
        return;
    }
    if (run.state == ksword::detection::DetectionRunState::Finished)
    {
        // 没有任何方法返回结果，或快速比对的基准（进程快照）不完整：没有比对结论，如实写失败。
        if (!run.usable)
        {
            summaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("检测方法都没有返回结果")));
            return;
        }
        if (run.quick && !run.quickComparable)
        {
            summaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("进程快照不完整，无法比对")));
            return;
        }
    }

    // summary：完成（或取消前已有部分结果）时的摘要；分项顺序为隐藏、视图差异、无法检查。
    const ksword::detection::DeepDetectionVerdictTally& tally = state.tally;
    ks::ui::CollectionSummary summary;
    summary.total = tally.total;
    summary.attention = tally.attention;
    if (tally.hidden > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏 %1")).arg(tally.hidden);
    }
    if (tally.viewDifference > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("视图差异 %1")).arg(tally.viewDifference);
    }
    if (tally.unverifiable > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(tally.unverifiable);
    }
    // shown：代理里实际显示的行（筛选、搜索与树形折叠之后）。
    summary.shown = state.proxy != nullptr ? state.proxy->rowCount() : -1;

    // partialReasons：结果不完整的原因——取消、快速比对有视图没读全、深度扫描有方法没有完整运行。
    QStringList partialReasons;
    if (run.state == ksword::detection::DetectionRunState::Cancelled)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("扫描被取消，结果不完整。"));
    }
    else
    {
        summary.sampledAt = run.startedUtc.isValid() ? run.startedUtc.toLocalTime() : QDateTime();
        summary.elapsedMs = run.elapsedMs;
        if (run.quick && run.quickIncompleteViews > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 种视图读取不完整")).arg(run.quickIncompleteViews);
        }
        // incompleteMethods：没有完整运行的方法数（部分完成、不可用、失败与取消）。
        const int incompleteMethods = run.partial + run.unavailable + run.failed + run.cancelled;
        if (!run.quick && incompleteMethods > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 种方法没有完整运行")).arg(incompleteMethods);
        }
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    summaryLine->setSummary(summary);
}

void ProcessDock::VerdictPages::refreshDeepDetectionGuidance(ksword::detection::DeepDetectionVerdictState& state)
{
    ks::ui::VerdictGuidanceStrip* const guidanceStrip = state.guidanceStrip.data(); // guidanceStrip：说明条（页面销毁后为空）。
    if (guidanceStrip == nullptr)
    {
        return;
    }
    // row：进程列表当前行（经代理换算到源模型）；源模型就是 createProcessTable 创建的 ProcessTableModel。
    const ProcessTableRow* row = nullptr;
    auto* const model = static_cast<ProcessTableModel*>(state.model.data()); // model：进程列表源模型（页面销毁后为空）。
    QTableView* const table = state.table.data();                           // table：进程列表视图（页面销毁后为空）。
    if (table != nullptr && state.proxy != nullptr && model != nullptr && table->selectionModel() != nullptr)
    {
        const QModelIndex current = table->selectionModel()->currentIndex(); // current：代理模型上的当前行索引。
        if (current.isValid())
        {
            row = model->rowAt(state.proxy->mapToSource(current).row());
        }
    }

    // guidanceLevel/why/advice：当前行的说明；没有判定的行不显示，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    if (row != nullptr && row->verdictKind != ProcessVerdictKind::None)
    {
        guidanceLevel = row->verdictLevel;
        // resultHeader/methodsHeader：“检测结果”“发现方式”两列的当前语言表头，说明里引用这两列已采集的内容。
        const QString resultHeader = model->headerData(
            static_cast<int>(TableColumn::DetectionResult), Qt::Horizontal, Qt::DisplayRole).toString();
        const QString methodsHeader = model->headerData(
            static_cast<int>(TableColumn::DetectionMethods), Qt::Horizontal, Qt::DisplayRole).toString();
        const QString methods = row->detectionMethods.trimmed(); // methods：“发现方式”列去掉首尾空白后的原文。
        // resultLine/methodsLine：引用检测结果与检测方式两列的原文；内容为空时不写这一行。
        const QString resultLine = row->detectionResult.isEmpty()
            ? QString()
            : ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(resultHeader, row->detectionResult);
        const QString methodsLine = methods.isEmpty()
            ? QString()
            : ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(methodsHeader, methods);

        if (row->verdictKind == ProcessVerdictKind::Hidden)
        {
            // 隐藏：只在内核枚举中出现的写明这一点，其余写能看到它的方式；第二行引用检测结果。
            QStringList lines; // lines：说明条“原因”的各行。
            if (row->isKernelOnly)
            {
                lines << ks::i18n::sourceText(QStringLiteral("常规进程枚举看不到这个进程，只在内核枚举中出现。"));
            }
            else if (methods.isEmpty())
            {
                lines << ks::i18n::sourceText(QStringLiteral("部分进程视图看不到这个进程。"));
            }
            else
            {
                lines << ks::i18n::sourceText(QStringLiteral("部分进程视图看不到这个进程，能看到它的方式：%1")).arg(methods);
            }
            if (!resultLine.isEmpty())
            {
                lines << resultLine;
            }
            why = lines.join(QLatin1Char('\n'));
            advice = ks::i18n::sourceText(QStringLiteral(
                "可能是刚退出或受保护的进程，也可能被刻意隐藏。右键复制选中行留存，再勾选 R0 方法重新扫描复核。"));
        }
        else if (row->verdictKind == ProcessVerdictKind::ViewDifference)
        {
            // 视图差异：引用检测结果与发现方式；有内核不一致记录时指向交叉视图页查看来源。
            QStringList lines; // lines：说明条“原因”的各行。
            if (!resultLine.isEmpty())
            {
                lines << resultLine;
            }
            if (!methodsLine.isEmpty())
            {
                lines << methodsLine;
            }
            why = lines.join(QLatin1Char('\n'));
            // 是否合并了内核不一致记录：读写入判定时记下的行键（检测结果列文字是检测时的语言，切换语言后不能再比对）。
            advice = state.kernelMismatchRows.contains(deepDetectionRowKey(*row))
                ? ks::i18n::sourceText(QStringLiteral("到 Process Cross-View 页刷新，查看这个 PID 的来源与异常。"))
                : ks::i18n::sourceText(QStringLiteral("单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
        }
        else if (row->verdictKind == ProcessVerdictKind::Unverifiable)
        {
            why = ks::i18n::sourceText(QStringLiteral("常规进程枚举没有返回结果，无法比对"));
            advice = ks::i18n::sourceText(QStringLiteral("以管理员身份运行后重新扫描。"));
        }
    }
    // 传入进程列表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    guidanceStrip->setGuidance(guidanceLevel, why, advice, table);
}

void ProcessDock::VerdictPages::scheduleDeepDetectionRefresh(
    const std::shared_ptr<ksword::detection::DeepDetectionVerdictState>& state)
{
    // 列表一次更新会连续发出删除、插入、布局等多个信号：只在第一次排队，下一轮事件循环刷新一次。
    if (!state || state->refreshQueued || state->footer == nullptr)
    {
        return;
    }
    state->refreshQueued = true;
    // weakState：排队期间页面被销毁时状态随之释放，回调拿不到状态就直接返回。
    const std::weak_ptr<ksword::detection::DeepDetectionVerdictState> weakState = state;
    QTimer::singleShot(0, state->footer.data(), [weakState]() {
        const auto lockedState = weakState.lock(); // lockedState：页面状态的强引用（页面已销毁时为空）。
        if (!lockedState)
        {
            return;
        }
        lockedState->refreshQueued = false;
        refreshDeepDetectionSummary(*lockedState);
        refreshDeepDetectionGuidance(*lockedState);
    });
}

QString ProcessDock::VerdictPages::deepDetectionRowKey(const ProcessTableRow& row)
{
    // 独立检测行没有 PID+创建时间键，用 mergeDetectionRows 生成的展开状态键；进程行用 PID+创建时间键。
    // 两类键加不同前缀：同一份快照里任意两行的键都不相同，切换语言也不会变化。
    if (row.rowKind == ProcessTableRowKind::DetectionOnly)
    {
        return QStringLiteral("d:") + row.expansionKey;
    }
    return QStringLiteral("p:") + QString::fromStdString(row.identityKey);
}
