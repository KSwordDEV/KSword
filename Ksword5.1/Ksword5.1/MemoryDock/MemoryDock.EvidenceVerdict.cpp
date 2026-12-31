#include "MemoryDock.Internal.h"
#include "MemoryDock.EvidenceVerdict.h"

// ============================================================
// MemoryDock.EvidenceVerdict.cpp
// 作用：内存›内核可执行页、内核内存证据、进程内存证据接入统一列表骨架——判定列、带计数筛选标签、
//      被标出行的“原因 / 建议”说明条与浮在结果表底部的采集摘要覆盖层，以及首页/目录跳转时的筛选。
// 结构参照 DriverDock.ModuleVerdict.cpp：
// - 筛选在结果表的后台投影里叠加（CoreProjectionData::verdictFilter → extraMatches），不隐藏行；
// - 计数在扫描线程按整份结果算好（MemoryEvidenceVerdict.cpp），与文字搜索无关；
// - 整行淡底色与判定文字颜色在绘制时由结果表模型按当前主题取色，换主题不需要重新着色；
// - 说明条只在选中被标出的行时出现，建议只写本页右键菜单里真实存在的项，不放按钮；
// - 摘要行是三页唯一的采集状态显示（工具栏不再另放状态文字）。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QPointer>

using namespace ksword::memory_dock;

namespace
{
    // kPartialSeparator：摘要行多条“不完整”原因之间的分隔符。
    const QString kPartialSeparator = QStringLiteral(" · ");

    // filterDefinitions 作用：按页生成筛选标签（已翻译）；顺序与 EvidenceFilterIds 一致。
    // 入参 page：哪一页。返回：交给 ResultFilterBar::setFilters 的定义列表。
    QVector<ks::ui::ResultFilterDefinition> filterDefinitions(const EvidencePage page)
    {
        // definitions：“全部”“风险项”“需关注”三项三页共有，提示按页说明各自的范围。
        QVector<ks::ui::ResultFilterDefinition> definitions;
        definitions.push_back({
            QLatin1String(ks::ui::kVerdictFilterAll),
            ks::i18n::sourceText(QStringLiteral("全部")),
            QString() });
        switch (page)
        {
        case EvidencePage::KernelExecutable:
            definitions.push_back({
                QLatin1String(kEvidenceFilterRiskItems),
                ks::i18n::sourceText(QStringLiteral("风险项")),
                ks::i18n::sourceText(QStringLiteral("驱动标出任一风险标志的可执行页")) });
            definitions.push_back({
                QLatin1String(ks::ui::kVerdictFilterAttention),
                ks::i18n::sourceText(QStringLiteral("需关注")),
                ks::i18n::sourceText(QStringLiteral("代码页可写、可写可执行等可疑与高危页")) });
            definitions.push_back({
                QLatin1String(kEvidenceFilterWritableExec),
                ks::i18n::sourceText(QStringLiteral("可写可执行")),
                ks::i18n::sourceText(QStringLiteral("页表或节属性同时可写可执行的页")) });
            definitions.push_back({
                QLatin1String(kEvidenceFilterCodePage),
                ks::i18n::sourceText(QStringLiteral("代码页改动")),
                ks::i18n::sourceText(QStringLiteral("代码节页被改成可写或不可执行")) });
            break;
        case EvidencePage::KernelEvidence:
            definitions.push_back({
                QLatin1String(kEvidenceFilterRiskItems),
                ks::i18n::sourceText(QStringLiteral("风险项")),
                ks::i18n::sourceText(QStringLiteral("驱动标出任一风险的证据行")) });
            definitions.push_back({
                QLatin1String(ks::ui::kVerdictFilterAttention),
                ks::i18n::sourceText(QStringLiteral("需关注")),
                ks::i18n::sourceText(QStringLiteral("评分 50 及以上的可疑与高危记录")) });
            definitions.push_back({
                QLatin1String(kEvidenceFilterRwx),
                ks::i18n::sourceText(QStringLiteral("RWX")),
                ks::i18n::sourceText(QStringLiteral("页表同时可写可执行的内核内存")) });
            definitions.push_back({
                QLatin1String(kEvidenceFilterNonModuleExec),
                ks::i18n::sourceText(QStringLiteral("非模块执行")),
                ks::i18n::sourceText(QStringLiteral("不属于已加载模块的可执行内存")) });
            break;
        case EvidencePage::ProcessEvidence:
        default:
            definitions.push_back({
                QLatin1String(kEvidenceFilterRiskItems),
                ks::i18n::sourceText(QStringLiteral("风险项")),
                ks::i18n::sourceText(QStringLiteral("风险列标出任一项的页")) });
            definitions.push_back({
                QLatin1String(ks::ui::kVerdictFilterAttention),
                ks::i18n::sourceText(QStringLiteral("需关注")),
                ks::i18n::sourceText(QStringLiteral("已提交的私有可写可执行页")) });
            definitions.push_back({
                QLatin1String(kEvidenceFilterPrivateExec),
                ks::i18n::sourceText(QStringLiteral("私有可执行")),
                ks::i18n::sourceText(QStringLiteral("已提交的私有可执行页，含可写可执行页")) });
            definitions.push_back({
                QLatin1String(ks::ui::kVerdictFilterUnverifiable),
                ks::i18n::sourceText(QStringLiteral("无法检查")),
                ks::i18n::sourceText(QStringLiteral("工作集查询失败，页状态没有读到")) });
            break;
        }
        return definitions;
    }

    // appendUnique 作用：向不完整原因列表追加一条，已有同样的原因时跳过。
    // 入参 reasons：原因列表；reason：已翻译的原因。
    void appendUnique(QStringList& reasons, const QString& reason)
    {
        if (!reason.isEmpty() && !reasons.contains(reason))
        {
            reasons << reason;
        }
    }

    // partialReasonsOf 作用：按页把不完整事实拼成已翻译的原因列表（按“驱动截断 → 预算 → 来源失败 → 其它”的顺序）。
    // 入参 partial：本次结果的不完整事实；page：哪一页。返回：空列表表示结果完整。
    QStringList partialReasonsOf(const EvidencePartialFacts& partial, const EvidencePage page)
    {
        QStringList reasons;
        // reportedTotal：驱动报告的总条数，取总数与返回数中较大者，避免驱动只填一个字段时写出“找到 0 条”。
        const qulonglong reportedTotal = static_cast<qulonglong>(
            partial.driverTotal > partial.driverReturned ? partial.driverTotal : partial.driverReturned);
        // truncatedByCount：驱动返回的比找到的少，或实际解析出的比驱动返回的少。
        const bool truncatedByCount = partial.driverReturned < partial.driverTotal
            || partial.entryCount < partial.driverReturned;
        if (page == EvidencePage::KernelExecutable)
        {
            // CONSERVATIVE 是设计上只扫模块映像的正常范围；PARTIAL_CONSERVATIVE 与带结果的失败状态才算不完整。
            const bool failedStatus = partial.driverStatus == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_QUERY_FAILED
                || partial.driverStatus == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_INVALID_RANGE
                || partial.driverStatus == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_IRQL_REJECTED;
            if (partial.driverStatus == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_PARTIAL_CONSERVATIVE
                || (failedStatus && partial.entryCount > 0U))
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("驱动报告扫描不完整")));
            }
            if (truncatedByCount)
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("驱动共找到 %1 段，只返回 %2 段"))
                    .arg(reportedTotal)
                    .arg(static_cast<qulonglong>(partial.entryCount)));
            }
            return reasons;
        }

        if (page == EvidencePage::KernelEvidence)
        {
            if (truncatedByCount)
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("驱动共找到 %1 条，只返回 %2 条"))
                    .arg(reportedTotal)
                    .arg(static_cast<qulonglong>(partial.entryCount)));
            }
            else if ((partial.responseFlags & KSWORD_ARK_MEMORY_EVIDENCE_RESPONSE_FLAG_TRUNCATED) != 0U)
            {
                // 驱动标了截断但没给出可比较的数量：只写结论。
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("驱动报告扫描不完整")));
            }
            if ((partial.responseFlags & KSWORD_ARK_MEMORY_EVIDENCE_RESPONSE_FLAG_BUDGET_EXHAUSTED) != 0U)
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("扫描预算已用完")));
            }
            if ((partial.responseFlags & KSWORD_ARK_MEMORY_EVIDENCE_RESPONSE_FLAG_BIGPOOL_TRUNCATED) != 0U)
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("BigPool 列表被截断")));
            }
            if ((partial.sourceFlags & KSWORD_ARK_MEMORY_EVIDENCE_SOURCE_BIGPOOL_QUERIED) != 0U
                && partial.bigPoolQueryStatus < 0)
            {
                // statusHex：NTSTATUS 的 8 位十六进制写法，单独格式化，避免把译文一起转成大写。
                const QString statusHex = QStringLiteral("%1")
                    .arg(static_cast<qulonglong>(static_cast<std::uint32_t>(partial.bigPoolQueryStatus)), 8, 16, QLatin1Char('0'))
                    .toUpper();
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("BigPool 查询失败（0x%1）")).arg(statusHex));
            }
            if ((partial.responseFlags & KSWORD_ARK_MEMORY_EVIDENCE_RESPONSE_FLAG_RANGE_REQUIRED) != 0U)
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("非模块执行范围需要有效的起始/结束 VA。")));
            }
            // 驱动汇总状态为不完整或带结果的失败，而上面没有更具体的原因时，写通用结论。
            const bool failedStatus = partial.driverStatus == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_QUERY_FAILED
                || partial.driverStatus == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_INVALID_REQUEST
                || partial.driverStatus == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_IRQL_REJECTED;
            if (reasons.isEmpty()
                && (partial.driverStatus == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_PARTIAL
                    || (failedStatus && partial.entryCount > 0U)))
            {
                appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("驱动报告扫描不完整")));
            }
            return reasons;
        }

        // 进程内存证据：行数上限、VirtualQueryEx 中途失败、工作集查询失败。
        if (partial.rowCapReached)
        {
            // capAddressHex：第一个没有采样的地址，用户可把它填进起始地址继续采样。
            const QString capAddressHex = QStringLiteral("%1")
                .arg(static_cast<qulonglong>(partial.rowCapAddress), 16, 16, QLatin1Char('0'))
                .toUpper();
            appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("已达最大行数 %1，从 0x%2 起的地址没有采样"))
                .arg(partial.maxRows)
                .arg(capAddressHex));
        }
        if (partial.walkStoppedEarly)
        {
            // addressHex：失败地址的 16 位十六进制写法，单独格式化。
            const QString addressHex = QStringLiteral("%1")
                .arg(static_cast<qulonglong>(partial.walkStopAddress), 16, 16, QLatin1Char('0'))
                .toUpper();
            appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("VirtualQueryEx 在 0x%1 处失败（Win32=%2）"))
                .arg(addressHex)
                .arg(partial.walkStopError));
        }
        if (partial.workingSetFailures > 0)
        {
            appendUnique(reasons, ks::i18n::sourceText(QStringLiteral("%1 页的工作集状态没有读到"))
                .arg(partial.workingSetFailures));
        }
        return reasons;
    }

    // isGuidanceLevel 作用：哪些判定需要说明条——高危、可疑、提示与无法检查；正常与待检查不显示。
    bool isGuidanceLevel(const ks::ui::VerdictLevel level)
    {
        return level == ks::ui::VerdictLevel::Danger
            || level == ks::ui::VerdictLevel::Suspicious
            || level == ks::ui::VerdictLevel::Notice
            || level == ks::ui::VerdictLevel::Unverifiable;
    }

    // noticeAdvice 作用：提示级记录的通用建议（与 ARK 风险中心相同的一句）。
    QString noticeAdvice()
    {
        return ks::i18n::sourceText(QStringLiteral(
            "单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。"));
    }

    // nonModuleExecAdvice 作用：不属于任何已加载模块的可执行内存的建议；内核内存证据页与内核可执行页的
    // 非模块页共用。两页右键菜单都有“在内存工作台打开”（工作台可用时）与“HVM 监视这一页的下一次访问”。
    // 入参 workbench：右键菜单是否有“在内存工作台打开”。返回：已翻译的建议。
    QString nonModuleExecAdvice(const bool workbench)
    {
        if (workbench)
        {
            return ks::i18n::sourceText(QStringLiteral(
                "右键在内存工作台打开查看这段内存，再核对它是否属于安全软件或反作弊驱动；来历不明的可执行内存值得进一步检查。"));
        }
        return ks::i18n::sourceText(QStringLiteral(
            "核对这段内存是否属于安全软件或反作弊驱动；要找出谁在执行或改写它，右键用“HVM 监视这一页的下一次访问”。"));
    }

    // kernelExecutableAdvice 作用：内核可执行页的建议；只写本页右键菜单里真实存在的项。
    // 入参 level：判定等级；riskFlags：驱动标出的风险位（区分有无所属模块）；
    //      workbench：右键菜单是否有“在内存工作台打开”。返回：已翻译的建议。
    QString kernelExecutableAdvice(const ks::ui::VerdictLevel level, const std::uint32_t riskFlags, const bool workbench)
    {
        if (level == ks::ui::VerdictLevel::Danger)
        {
            if (workbench)
            {
                return ks::i18n::sourceText(QStringLiteral(
                    "代码节页应为只读可执行。右键用“HVM 监视这一页的下一次访问”找出写入者，或在内存工作台打开查看内容。"));
            }
            return ks::i18n::sourceText(QStringLiteral(
                "代码节页应为只读可执行。右键用“HVM 监视这一页的下一次访问”找出写入者。"));
        }
        if (level == ks::ui::VerdictLevel::Suspicious)
        {
            // 非模块执行页没有所属模块，不能让用户去核对模块签名；改用来历不明内存的建议。
            if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_UNKNOWN_EXECUTABLE) != 0U)
            {
                return nonModuleExecAdvice(workbench);
            }
            return ks::i18n::sourceText(QStringLiteral(
                "加壳、反作弊和部分旧驱动会这样做。先核对所属模块的签名；怀疑整页被换走时，右键用“HVM 监视这一页的页表项”。"));
        }
        if (level == ks::ui::VerdictLevel::Unverifiable)
        {
            return ks::i18n::sourceText(QStringLiteral("请刷新重试"));
        }
        return noticeAdvice();
    }

    // kernelEvidenceAdvice 作用：内核内存证据的建议；风险中心的建议提到本页没有的反汇编项，这里不沿用。
    // 入参 level：判定等级；workbench：右键菜单是否有“在内存工作台打开”。返回：已翻译的建议。
    QString kernelEvidenceAdvice(const ks::ui::VerdictLevel level, const bool workbench)
    {
        if (ks::ui::IsAttentionVerdict(level))
        {
            return nonModuleExecAdvice(workbench);
        }
        return noticeAdvice();
    }

    // processEvidenceAdvice 作用：进程内存证据的建议；本页右键菜单只有复制与“在内存工作台打开”。
    QString processEvidenceAdvice(const ks::ui::VerdictLevel level, const bool workbench)
    {
        if (level == ks::ui::VerdictLevel::Suspicious)
        {
            if (workbench)
            {
                return ks::i18n::sourceText(QStringLiteral(
                    "浏览器、.NET、Java 等 JIT 进程常申请这类内存。进程没有 JIT 时，右键在内存工作台打开查看内容。"));
            }
            return ks::i18n::sourceText(QStringLiteral(
                "浏览器、.NET、Java 等 JIT 进程常申请这类内存。进程没有 JIT 时值得进一步检查。"));
        }
        if (level == ks::ui::VerdictLevel::Unverifiable)
        {
            return ks::i18n::sourceText(QStringLiteral("以管理员身份运行后点刷新重试。"));
        }
        return noticeAdvice();
    }
}

void EvidenceVerdictPanel::initialize(
    MemoryDock& dock,
    const EvidencePage page,
    QWidget* const pageWidget,
    MemoryTableView* const table,
    const int verdictColumn,
    QBoxLayout* const filterLayout,
    const int filterInsertIndex,
    QBoxLayout* const bottomLayout)
{
    if (pageWidget == nullptr || table == nullptr || filterLayout == nullptr || bottomLayout == nullptr)
    {
        return;
    }
    EvidenceVerdictState& state = stateOf(dock, page);

    // 判定列：逻辑列在最后（保存的列号不变），显示时移到地址列右侧，统一着色文字绘制。
    table->setItemDelegateForColumn(verdictColumn, new ks::ui::VerdictBadgeDelegate(table));
    QHeaderView* const header = table->horizontalHeader();
    if (header != nullptr && verdictColumn >= 0 && verdictColumn < header->count())
    {
        header->moveSection(header->visualIndex(verdictColumn), 1);
    }

    // 筛选标签：默认“风险项”，与旧“仅风险项”默认勾选同一批行；在连接信号前选中，不触发多余投影。
    state.filterBar = new ks::ui::ResultFilterBar(pageWidget);
    state.filterBar->setFilters(filterDefinitions(page));
    state.filterBar->setCurrentFilter(EvidenceDefaultFilterId());
    filterLayout->insertWidget(filterInsertIndex, state.filterBar);

    // 说明条放在结果表下方；默认隐藏，只在选中被标出的行时出现。
    state.guidanceStrip = new ks::ui::VerdictGuidanceStrip(pageWidget);
    bottomLayout->addWidget(state.guidanceStrip, 0);

    // 摘要行不进页面布局：浮在结果表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要；先写入当前摘要再接入，覆盖层首次布局即按文字定宽。
    state.summaryLine = new ks::ui::CollectionSummaryLine(table);
    refreshSummary(dock, page);
    ks::ui::AttachCollectionSummaryOverlay(state.summaryLine, table);

    // guard：信号回调里确认 MemoryDock 仍然存活；回调都挂在 MemoryDock 上，随它一起断开。
    const QPointer<MemoryDock> guard(&dock);
    QObject::connect(state.filterBar, &ks::ui::ResultFilterBar::currentFilterChanged, &dock, [guard, page](const QString&) {
        // 筛选变化走结果表的后台投影；投影发布后统一刷新摘要行显示数与说明条。
        if (guard == nullptr)
        {
            return;
        }
        guard->requestCoreProjection(kindForPage(page), true);
    });
    if (table->selectionModel() != nullptr)
    {
        QObject::connect(table->selectionModel(), &QItemSelectionModel::currentChanged, &dock,
            [guard, page](const QModelIndex&, const QModelIndex&) {
                // 当前行变化：按新的当前行刷新说明条（正常行会把说明条隐藏）。
                if (guard != nullptr)
                {
                    refreshGuidance(*guard, page);
                }
            });
    }
}

QString EvidenceVerdictPanel::currentFilterId(const MemoryDock& dock, const EvidencePage page)
{
    const EvidenceVerdictState& state = dock.m_evidenceVerdict[static_cast<std::size_t>(page)];
    return state.filterBar != nullptr ? state.filterBar->currentFilter() : EvidenceDefaultFilterId();
}

void EvidenceVerdictPanel::beginCollecting(MemoryDock& dock, const EvidencePage page)
{
    // 新的一次采集开始：上次的失败原因与投影失败都不再适用。
    EvidenceVerdictState& state = stateOf(dock, page);
    state.failureTemplate.clear();
    state.failureArguments.clear();
    state.projectionFailed = false;
    refreshSummary(dock, page);
}

void EvidenceVerdictPanel::commitFailure(
    MemoryDock& dock,
    const EvidencePage page,
    const QString& failureTemplate,
    const QStringList& failureArguments,
    const bool keepResult)
{
    EvidenceVerdictState& state = stateOf(dock, page);
    state.failureTemplate = failureTemplate;
    state.failureArguments = failureArguments;
    state.projectionFailed = false;
    if (!keepResult)
    {
        // 结果已清空：计数、采集时间与不完整事实一起清零，筛选标签不再显示旧数字。
        state.hasResult = false;
        state.tally = MakeEvidenceVerdictTally(page);
        state.partial = EvidencePartialFacts{};
        state.sampledAt = QDateTime();
        state.elapsedMs = -1;
    }
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

void EvidenceVerdictPanel::commitResult(
    MemoryDock& dock,
    const EvidencePage page,
    const EvidenceVerdictTally& tally,
    const qint64 elapsedMs,
    const EvidencePartialFacts& partial)
{
    // 成功结果：保存原始事实，摘要文字在刷新时按当前语言拼出。
    EvidenceVerdictState& state = stateOf(dock, page);
    state.tally = tally;
    state.partial = partial;
    state.sampledAt = QDateTime::currentDateTime();
    state.elapsedMs = elapsedMs;
    state.hasResult = true;
    state.failureTemplate.clear();
    state.failureArguments.clear();
    state.projectionFailed = false;
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

void EvidenceVerdictPanel::refreshSummary(MemoryDock& dock, const EvidencePage page)
{
    EvidenceVerdictState& state = stateOf(dock, page);
    // 计数按整份结果统计（扫描线程算好），不受文字搜索影响；没有结果时标签不显示数字。
    if (state.filterBar != nullptr)
    {
        state.filterBar->setCounts(state.hasResult ? state.tally.filterCounts : QHash<QString, int>());
    }
    if (state.summaryLine == nullptr)
    {
        return;
    }

    // 优先级：采集中 → 失败 → 投影失败 → 尚无结果 → 完成/不完整。
    if (refreshInProgress(dock, page))
    {
        state.summaryLine->setToolTip(QString());
        state.summaryLine->setCollecting();
        return;
    }
    if (!state.failureTemplate.isEmpty())
    {
        // reason：失败原因按当前语言重新翻译，参数逐个翻译后依次填入。
        QString reason = ks::i18n::sourceText(state.failureTemplate);
        for (const QString& argument : state.failureArguments)
        {
            reason = reason.arg(ks::i18n::sourceText(argument));
        }
        state.summaryLine->setToolTip(QString());
        state.summaryLine->setFailed(reason);
        return;
    }
    if (state.projectionFailed)
    {
        state.summaryLine->setToolTip(QString());
        state.summaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("结果表更新失败，请点刷新重试")));
        return;
    }
    if (!state.hasResult)
    {
        state.summaryLine->setToolTip(QString());
        state.summaryLine->setIdleText(idleText(dock, page));
        return;
    }

    // summary：完成或不完整的摘要；分项只写非 0 的等级。
    ks::ui::CollectionSummary summary;
    summary.total = state.tally.total;
    summary.attention = state.tally.attention;
    if (state.tally.danger > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(state.tally.danger);
    }
    if (state.tally.suspicious > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(state.tally.suspicious);
    }
    if (state.tally.notice > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(state.tally.notice);
    }
    if (state.tally.unverifiable > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(state.tally.unverifiable);
    }
    summary.shown = visibleRowCount(dock, page);
    summary.sampledAt = state.sampledAt;
    summary.elapsedMs = state.elapsedMs;

    // partialReasons：本次结果不完整的全部原因。
    const QStringList partialReasons = partialReasonsOf(state.partial, page);
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(kPartialSeparator);
    state.summaryLine->setSummary(summary);
    state.summaryLine->setToolTip(summaryToolTip(state, page, summary.shown));
}

void EvidenceVerdictPanel::refreshGuidance(MemoryDock& dock, const EvidencePage page)
{
    EvidenceVerdictState& state = stateOf(dock, page);
    if (state.guidanceStrip == nullptr)
    {
        return;
    }
    // level/why/advice：当前行的判定与页内说明；不需要说明时传空原因，说明条整条隐藏。
    ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    if (!guidanceFor(dock, page, level, why, advice))
    {
        level = ks::ui::VerdictLevel::NotChecked;
        why.clear();
        advice.clear();
    }
    // 传入结果表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    state.guidanceStrip->setGuidance(level, why, advice, tableOf(dock, page));
}

void EvidenceVerdictPanel::onProjectionPublished(MemoryDock& dock, const MemoryDock::CoreKind kind)
{
    EvidencePage page = EvidencePage::KernelExecutable;
    if (!pageForKind(kind, page))
    {
        return;
    }
    // 投影成功：结果表已经是当前结果，刷新“显示 N 项”与说明条。
    stateOf(dock, page).projectionFailed = false;
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

void EvidenceVerdictPanel::onProjectionFailed(MemoryDock& dock, const MemoryDock::CoreKind kind)
{
    EvidencePage page = EvidencePage::KernelExecutable;
    if (!pageForKind(kind, page))
    {
        return;
    }
    stateOf(dock, page).projectionFailed = true;
    refreshSummary(dock, page);
}

void EvidenceVerdictPanel::reset(MemoryDock& dock, const EvidencePage page)
{
    // 清空到“尚未采集”：计数归零、失败与不完整事实清除，摘要行回到空闲提示，说明条隐藏。
    EvidenceVerdictState& state = stateOf(dock, page);
    state.tally = MakeEvidenceVerdictTally(page);
    state.partial = EvidencePartialFacts{};
    state.sampledAt = QDateTime();
    state.elapsedMs = -1;
    state.hasResult = false;
    state.failureTemplate.clear();
    state.failureArguments.clear();
    state.projectionFailed = false;
    refreshSummary(dock, page);
    refreshGuidance(dock, page);
}

bool EvidenceVerdictPanel::applyNavigationFilter(MemoryDock& dock, const QString& pageId, const QString& filterId)
{
    // 按页面 id 找到三页之一；其它页只完成跳转。
    EvidencePage page = EvidencePage::KernelExecutable;
    bool found = false;
    for (std::size_t index = 0; index < kEvidencePageCount; ++index)
    {
        const EvidencePage candidate = static_cast<EvidencePage>(index);
        if (EvidencePageId(candidate) == pageId)
        {
            page = candidate;
            found = true;
            break;
        }
    }
    EvidenceVerdictState& state = stateOf(dock, page);
    // 页面尚未创建（如内嵌进程详情不创建这些页）或筛选 id 不属于本页：不改任何状态。
    if (!found || state.filterBar == nullptr || !EvidenceFilterIds(page).contains(filterId))
    {
        return false;
    }

    // textEdit：该页的文字过滤框；首页带筛选跳转先清空旧搜索词，避免它把首页计入的行藏起来。
    QLineEdit* textEdit = nullptr;
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        textEdit = dock.m_kernelExecutableModuleFilterEdit;
        break;
    case EvidencePage::KernelEvidence:
        textEdit = dock.m_kernelMemoryEvidenceFilterEdit;
        break;
    case EvidencePage::ProcessEvidence:
    default:
        textEdit = dock.m_processMemoryEvidenceFilterEdit;
        break;
    }
    // clear 会触发 textChanged，按空搜索词重新排队投影；判定筛选在同一次投影里叠加。
    if (textEdit != nullptr && !textEdit->text().isEmpty())
    {
        textEdit->clear();
    }
    const bool applied = state.filterBar->setCurrentFilter(filterId);
    refreshSummary(dock, page);
    return applied;
}

EvidenceVerdictState& EvidenceVerdictPanel::stateOf(MemoryDock& dock, const EvidencePage page)
{
    return dock.m_evidenceVerdict[static_cast<std::size_t>(page)];
}

MemoryDock::CoreKind EvidenceVerdictPanel::kindForPage(const EvidencePage page)
{
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        return MemoryDock::CoreKind::KernelExecutable;
    case EvidencePage::KernelEvidence:
        return MemoryDock::CoreKind::KernelEvidence;
    case EvidencePage::ProcessEvidence:
    default:
        return MemoryDock::CoreKind::ProcessEvidence;
    }
}

bool EvidenceVerdictPanel::pageForKind(const MemoryDock::CoreKind kind, EvidencePage& pageOut)
{
    switch (kind)
    {
    case MemoryDock::CoreKind::KernelExecutable:
        pageOut = EvidencePage::KernelExecutable;
        return true;
    case MemoryDock::CoreKind::KernelEvidence:
        pageOut = EvidencePage::KernelEvidence;
        return true;
    case MemoryDock::CoreKind::ProcessEvidence:
        pageOut = EvidencePage::ProcessEvidence;
        return true;
    default:
        return false;
    }
}

MemoryTableView* EvidenceVerdictPanel::tableOf(const MemoryDock& dock, const EvidencePage page)
{
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        return dock.m_kernelExecutableTable;
    case EvidencePage::KernelEvidence:
        return dock.m_kernelMemoryEvidenceTable;
    case EvidencePage::ProcessEvidence:
    default:
        return dock.m_processMemoryEvidenceTable;
    }
}

bool EvidenceVerdictPanel::refreshInProgress(const MemoryDock& dock, const EvidencePage page)
{
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        return dock.m_kernelExecutableRefreshInProgress.load();
    case EvidencePage::KernelEvidence:
        return dock.m_kernelMemoryEvidenceRefreshInProgress.load();
    case EvidencePage::ProcessEvidence:
    default:
        return dock.m_processMemoryEvidenceRefreshInProgress.load();
    }
}

int EvidenceVerdictPanel::visibleRowCount(const MemoryDock& dock, const EvidencePage page)
{
    // 结果表还在显示上一份投影（刚提交新结果或刚换筛选）时不写“显示 N 项”，投影发布后再刷新。
    if (tableOf(dock, page) == nullptr || !dock.coreProjectionIsCurrent(kindForPage(page)))
    {
        return -1;
    }
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        return static_cast<int>(dock.m_kernelExecutableVisibleCount);
    case EvidencePage::KernelEvidence:
        return static_cast<int>(dock.m_kernelMemoryEvidenceVisibleCount);
    case EvidencePage::ProcessEvidence:
    default:
        return static_cast<int>(dock.m_processMemoryEvidenceVisibleCount);
    }
}

QString EvidenceVerdictPanel::idleText(const MemoryDock& dock, const EvidencePage page)
{
    // 进程页依赖附加进程：未附加时先提示附加，而不是提示刷新。
    if (page == EvidencePage::ProcessEvidence
        && (dock.m_attachedPid == 0U || dock.m_attachedProcessHandle == nullptr))
    {
        return ks::i18n::sourceText(QStringLiteral("请先附加进程。"));
    }
    return ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。"));
}

QString EvidenceVerdictPanel::summaryToolTip(const EvidenceVerdictState& state, const EvidencePage page, const int shown)
{
    // shownText：当前显示行数；投影尚未发布时写短横线。
    const QString shownText = shown >= 0 ? QString::number(shown) : QStringLiteral("-");
    switch (page)
    {
    case EvidencePage::KernelExecutable:
        // 沿用旧状态标签的写法：驱动报告的总数、当前显示数与模块数。
        return ks::i18n::sourceText(QStringLiteral("状态：总计 %1，显示 %2，模块 %3"))
            .arg(static_cast<qulonglong>(state.partial.driverTotal))
            .arg(shownText)
            .arg(state.partial.moduleCount);
    case EvidencePage::KernelEvidence:
        return ks::i18n::sourceText(QStringLiteral("状态：总计 %1，返回 %2，显示 %3，模块 %4，BigPool seen %5"))
            .arg(static_cast<qulonglong>(state.partial.driverTotal))
            .arg(static_cast<qulonglong>(state.partial.driverReturned))
            .arg(shownText)
            .arg(state.partial.moduleCount)
            .arg(state.partial.bigPoolRowsSeen);
    case EvidencePage::ProcessEvidence:
    default:
        // 只采集映像区域是采集范围，不算不完整，放在悬停说明里。
        return state.partial.imageOnly ? ks::i18n::sourceText(QStringLiteral("仅映像区域")) : QString();
    }
}

bool EvidenceVerdictPanel::guidanceFor(
    MemoryDock& dock,
    const EvidencePage page,
    ks::ui::VerdictLevel& levelOut,
    QString& whyOut,
    QString& adviceOut)
{
    MemoryTableView* const table = tableOf(dock, page);
    if (table == nullptr || table->model() == nullptr || table->selectionModel() == nullptr)
    {
        return false;
    }
    // 只认用户选中的当前行，且结果表必须是当前结果的投影（缓存刚换时不引用旧行）。
    const QModelIndex current = table->currentIndex();
    if (!current.isValid() || !table->selectionModel()->hasSelection()
        || !dock.coreProjectionIsCurrent(kindForPage(page)))
    {
        return false;
    }
    // anchor：当前行第 0 列，带缓存下标、地址与诊断行标记。
    const QModelIndex anchor = table->model()->index(current.row(), 0);
    if (!anchor.isValid() || !anchor.data(Qt::UserRole + 2).toString().isEmpty())
    {
        return false;
    }
    bool sourceOk = false;
    bool addressOk = false;
    const qulonglong sourceIndex = anchor.data(ks::memory_detail::CoreSourceIndexRole).toULongLong(&sourceOk);
    const qulonglong address = anchor.data(Qt::UserRole).toULongLong(&addressOk);
    if (!sourceOk || !addressOk)
    {
        return false;
    }
    // workbench：右键菜单是否提供“在内存工作台打开”（工作台不可用时菜单里没有这一项）。
    const bool workbench = dock.canOpenInWorkbench();

    if (page == EvidencePage::KernelExecutable)
    {
        const auto& cache = *dock.m_kernelExecutableCache;
        if (sourceIndex >= cache.size() || cache[static_cast<std::size_t>(sourceIndex)].virtualAddress != address)
        {
            return false;
        }
        const ksword::ark::KernelExecutableMemoryPageEntry& entry = cache[static_cast<std::size_t>(sourceIndex)];
        levelOut = KernelExecutableVerdictLevel(ClassifyKernelExecutablePage(entry.riskFlags));
        if (!isGuidanceLevel(levelOut))
        {
            return false;
        }
        whyOut = KernelExecutableGuidanceReason(entry);
        adviceOut = kernelExecutableAdvice(levelOut, entry.riskFlags, workbench);
        return true;
    }
    if (page == EvidencePage::KernelEvidence)
    {
        const auto& cache = *dock.m_kernelMemoryEvidenceCache;
        if (sourceIndex >= cache.size() || cache[static_cast<std::size_t>(sourceIndex)].virtualAddress != address)
        {
            return false;
        }
        const ksword::ark::KernelMemoryEvidenceEntry& entry = cache[static_cast<std::size_t>(sourceIndex)];
        const KernelEvidenceVerdict verdict = ClassifyKernelEvidence(entry.riskFlags, entry.confidence);
        levelOut = KernelEvidenceVerdictLevel(verdict);
        if (!isGuidanceLevel(levelOut))
        {
            return false;
        }
        whyOut = KernelEvidenceGuidanceReason(entry, verdict);
        adviceOut = kernelEvidenceAdvice(levelOut, workbench);
        return true;
    }

    const auto& cache = *dock.m_processMemoryEvidenceCache;
    if (sourceIndex >= cache.size() || cache[static_cast<std::size_t>(sourceIndex)].virtualAddress != address)
    {
        return false;
    }
    const MemoryDock::ProcessMemoryEvidenceEntry& entry = cache[static_cast<std::size_t>(sourceIndex)];
    // facts：判定字段；风险项标记不参与判定等级，这里不需要填写。
    ProcessEvidenceFacts facts;
    facts.protect = entry.protect;
    facts.state = entry.state;
    facts.type = entry.type;
    facts.workingSetOk = entry.workingSetOk;
    facts.bad = entry.bad;
    const ProcessEvidenceVerdictKind kind = ClassifyProcessEvidencePage(facts);
    levelOut = ProcessEvidenceVerdictLevel(kind);
    if (!isGuidanceLevel(levelOut))
    {
        return false;
    }
    whyOut = ProcessEvidenceGuidanceReason(entry, kind);
    adviceOut = processEvidenceAdvice(levelOut, workbench);
    return true;
}

bool MemoryDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 首页/目录带筛选跳转：导航已先构建懒页面（activateNavigationDescriptor → ensureLazyPage），这里只切换筛选。
    return EvidenceVerdictPanel::applyNavigationFilter(*this, pageId, filterId);
}
