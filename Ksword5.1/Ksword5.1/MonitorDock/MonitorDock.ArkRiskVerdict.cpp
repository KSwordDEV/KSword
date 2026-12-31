#include "MonitorDock.h"

// ============================================================
// MonitorDock.ArkRiskVerdict.cpp
// 作用：监控›ARK 风险中心接入统一列表骨架——
//      1) 判定筛选标签（全部 / 需关注 / 五个来源分组，带计数），默认“需关注”（判定为可疑或高危的记录）；
//         驱动 / CPU 完整性与回调行的判定来自共享判定表，判定表下限可把低于 50 分的行抬到可疑或高危；
//      2) 被标出行（提示 / 可疑 / 高危）的“原因 / 建议”说明条，其余行隐藏；
//      3) 浮在风险表底部的采集摘要覆盖层（本页唯一的状态文字），区分采集中、等首页结果、需要驱动、失败与不完整；
//      4) 表头右键逐列显示 / 隐藏（判定列始终显示）；
//      5) 进入页面与带筛选跳转时接手共享快照，首页一行点进来不会再扫描第二次。
// 约定：判定、分组、筛选与计数规则全部来自 shared/evidence/ArkRiskScore 与 ArkRiskVerdictRules（判定在采集线程定稿）；
//      本文件只做界面组合，不另写一套判定；说明条不放按钮，处置动作只走右键菜单与双击。
// ============================================================

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QAbstractItemModel>
#include <QAction>
#include <QByteArray>
#include <QChar>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLineEdit>
#include <QMenu>
#include <QPoint>
#include <QPointer>
#include <QStringList>
#include <QTableView>
#include <QVBoxLayout>
#include <QVariant>
#include <QVector>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// evidence：共享分析层的短别名；判定、分组与筛选规则都从这里取。
namespace evidence = Ksword::Evidence;

namespace
{
    // kArkRiskGroupsInOrder：来源分组在筛选标签与摘要原因里的显示顺序（Other 只出现在摘要原因里）。
    constexpr std::array<evidence::ArkRiskSourceGroup, 6> kArkRiskGroupsInOrder{
        evidence::ArkRiskSourceGroup::CrossView,
        evidence::ArkRiskSourceGroup::Hooks,
        evidence::ArkRiskSourceGroup::Callbacks,
        evidence::ArkRiskSourceGroup::DriverIntegrity,
        evidence::ArkRiskSourceGroup::Memory,
        evidence::ArkRiskSourceGroup::Other
    };

    // arkRiskFilterIdText：
    // - 作用：把共享层的筛选 id（ASCII）换成筛选标签使用的 QString；
    // - 入参 id：筛选 id；返回：同内容的 QString。
    QString arkRiskFilterIdText(const std::string_view id)
    {
        return QString::fromLatin1(id.data(), static_cast<qsizetype>(id.size()));
    }

    // arkRiskGroupFilterIdText：返回来源分组的筛选 id（Other 为空串）。
    QString arkRiskGroupFilterIdText(const evidence::ArkRiskSourceGroup group)
    {
        return QString::fromLatin1(evidence::ArkRiskSourceGroupFilterId(group));
    }

    // arkRiskGroupTitleSource：
    // - 作用：来源分组的中文源串，筛选标签与摘要原因共用；Other 只有写入审计一个来源；
    // - 入参 group：来源分组；返回：未翻译的分组名。
    QString arkRiskGroupTitleSource(const evidence::ArkRiskSourceGroup group)
    {
        switch (group)
        {
        case evidence::ArkRiskSourceGroup::CrossView:
            return QStringLiteral("隐藏进程/线程");
        case evidence::ArkRiskSourceGroup::Hooks:
            return QStringLiteral("内核钩子");
        case evidence::ArkRiskSourceGroup::Callbacks:
            return QStringLiteral("内核回调");
        case evidence::ArkRiskSourceGroup::DriverIntegrity:
            return QStringLiteral("驱动完整性");
        case evidence::ArkRiskSourceGroup::Memory:
            return QStringLiteral("可疑内核内存");
        case evidence::ArkRiskSourceGroup::Other:
            break;
        }
        return QStringLiteral("写入审计");
    }

    // arkRiskGroupAdviceSource：
    // - 作用：高危 / 可疑行的处理建议（每个分组一句），说明条“建议”行使用；
    // - 入参 group：来源分组；返回：未翻译的建议源串。
    QString arkRiskGroupAdviceSource(const evidence::ArkRiskSourceGroup group)
    {
        switch (group)
        {
        case evidence::ArkRiskSourceGroup::CrossView:
            return QStringLiteral("右键转到进程详细信息，核对映像路径与签名；隐藏的进程或线程常见于 Rootkit，确认来源后再处置。");
        case evidence::ArkRiskSourceGroup::Hooks:
            return QStringLiteral("核对跳转目标所属模块是否为安全软件或虚拟化驱动；不认识的目标可右键反汇编查看，不要直接还原系统函数。");
        case evidence::ArkRiskSourceGroup::Callbacks:
            return QStringLiteral("核对回调所属模块与签名；安全软件常注册这类回调，模块缺失或没有签名时值得进一步检查。");
        case evidence::ArkRiskSourceGroup::DriverIntegrity:
            return QStringLiteral("右键在驱动页定位所属模块并核对签名；派遣函数或中断表被改写可能来自安全软件，也可能来自 Rootkit。");
        case evidence::ArkRiskSourceGroup::Memory:
            return QStringLiteral("右键反汇编查看这段可执行内存，再核对它是否属于安全软件或反作弊驱动；来历不明的可执行内存值得进一步检查。");
        case evidence::ArkRiskSourceGroup::Other:
            break;
        }
        return QStringLiteral("这是 KSword 的写入审计记录；核对目标地址与操作是否由你本人发起。");
    }

    // arkRiskNoticeAdviceSource：“提示”行共用的一句建议（提示位不加分，暂不计入需关注）。
    QString arkRiskNoticeAdviceSource()
    {
        return QStringLiteral("单独出现时多为正常现象，可结合同一对象的其它记录判断；暂不计入需关注。");
    }

    // isKnownArkRiskFilterId：
    // - 作用：判断筛选 id 是否是风险中心认识的 7 个之一（全部、需关注与五个分组 id）；
    // - 入参 filterId：带筛选跳转传入的 id；返回：认识为 true。
    bool isKnownArkRiskFilterId(const QString& filterId)
    {
        // filterLatin1：id 的 ASCII 字节，生命周期覆盖下面的 string_view。
        const QByteArray filterLatin1 = filterId.toLatin1();
        const std::string_view filterView(filterLatin1.constData(), static_cast<std::size_t>(filterLatin1.size()));
        if (filterView == evidence::kArkRiskFilterAll || filterView == evidence::kArkRiskFilterAttention)
        {
            return true;
        }
        // parsedGroup：解析出的分组，只用来确认 id 是分组 id。
        evidence::ArkRiskSourceGroup parsedGroup = evidence::ArkRiskSourceGroup::Other;
        return evidence::ArkRiskSourceGroupFromFilterId(filterView, parsedGroup);
    }
}

ks::ui::VerdictLevel MonitorDock::arkRiskVerdictLevel(const Ksword::Evidence::ArkRiskVerdict verdict)
{
    // 输入：风险判定。处理：映射成界面判定等级（纯函数，工作线程可调用）。返回：判定等级。
    switch (verdict)
    {
    case evidence::ArkRiskVerdict::Danger:
        return ks::ui::VerdictLevel::Danger;
    case evidence::ArkRiskVerdict::Suspicious:
        return ks::ui::VerdictLevel::Suspicious;
    case evidence::ArkRiskVerdict::Notice:
        return ks::ui::VerdictLevel::Notice;
    case evidence::ArkRiskVerdict::LowRisk:
        return ks::ui::VerdictLevel::Trusted;
    case evidence::ArkRiskVerdict::Unavailable:
        break;
    }
    // 状态行（来源查询失败或驱动不支持）与超出范围的值都按“无法检查”。
    return ks::ui::VerdictLevel::Unverifiable;
}

void MonitorDock::initializeArkRiskVerdictUi(QHBoxLayout* filterRow, QVBoxLayout* pageLayout)
{
    // 输入：工具栏第二行与风险中心页根布局（由 initializeArkRiskCenterTab 传入，表格已创建）。
    // 处理：创建判定筛选标签、说明条与采集摘要行，连接筛选信号并安装表头列菜单。
    // 返回：无；控件由 Qt 父子树释放。
    if (filterRow == nullptr || pageLayout == nullptr || m_arkRiskCenterPage == nullptr)
    {
        return;
    }

    // ---- 判定筛选标签：全部 / 需关注 / 五个来源分组 ----
    // allFilterId / attentionFilterId：“全部”与“需关注”两个固定筛选 id。
    const QString allFilterId = arkRiskFilterIdText(evidence::kArkRiskFilterAll);
    const QString attentionFilterId = arkRiskFilterIdText(evidence::kArkRiskFilterAttention);
    // filters：按显示顺序登记的 7 个筛选标签定义。
    QVector<ks::ui::ResultFilterDefinition> filters;
    filters.append(ks::ui::ResultFilterDefinition{
        allFilterId, ks::i18n::sourceText(QStringLiteral("全部")), QString() });
    filters.append(ks::ui::ResultFilterDefinition{
        attentionFilterId,
        ks::i18n::sourceText(QStringLiteral("需关注")),
        ks::i18n::sourceText(QStringLiteral("判定为可疑或高危的记录")) });
    for (const evidence::ArkRiskSourceGroup group : kArkRiskGroupsInOrder)
    {
        // Other（写入审计）没有筛选 id，只在“全部”与“需关注”里出现。
        const QString groupFilterId = arkRiskGroupFilterIdText(group);
        if (groupFilterId.isEmpty())
        {
            continue;
        }
        filters.append(ks::ui::ResultFilterDefinition{
            groupFilterId, ks::i18n::sourceText(arkRiskGroupTitleSource(group)), QString() });
    }
    m_arkRiskVerdictFilterBar = new ks::ui::ResultFilterBar(m_arkRiskCenterPage);
    m_arkRiskVerdictFilterBar->setFilters(filters);
    // 老用户默认：只看高风险（原“仅高风险”），现在叫“需关注”（可疑与高危）；先选中再连信号，避免启动时多投影一次。
    m_arkRiskVerdictFilterBar->setCurrentFilter(attentionFilterId);
    filterRow->addWidget(m_arkRiskVerdictFilterBar);
    filterRow->addStretch(1);
    ks::ui::NormalizeToolbarRow(filterRow);

    // ---- 说明条：放在结果区下方，默认隐藏 ----
    m_arkRiskGuidanceStrip = new ks::ui::VerdictGuidanceStrip(m_arkRiskCenterPage);
    pageLayout->addWidget(m_arkRiskGuidanceStrip, 0);

    // ---- 采集摘要行：浮在风险表视口底部（覆盖层，不进页面布局），指针靠近时淡出，
    //      摘要起点处出现 ⓘ 图标，悬停查看、单击复制完整摘要；表格尚未创建时退回页底一行 ----
    QWidget* const summaryParent = m_arkRiskTable != nullptr
        ? static_cast<QWidget*>(m_arkRiskTable)
        : m_arkRiskCenterPage; // summaryParent：摘要行的父控件，正常情况下就是风险表。
    m_arkRiskSummaryLine = new ks::ui::CollectionSummaryLine(summaryParent);
    m_arkRiskSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
    if (m_arkRiskTable != nullptr)
    {
        ks::ui::AttachCollectionSummaryOverlay(m_arkRiskSummaryLine, m_arkRiskTable);
    }
    else
    {
        pageLayout->addWidget(m_arkRiskSummaryLine, 0);
    }

    // 筛选变化：沿用原有的延迟投影重建表格；计数在投影完成时一起刷新，这里先更新摘要的显示行数。
    connect(m_arkRiskVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        rebuildArkRiskCenterTable();
        refreshArkRiskSummary();
    });

    installArkRiskHeaderMenu();
}

void MonitorDock::installArkRiskHeaderMenu()
{
    // 输入：无，读取风险表表头。
    // 处理：表头右键弹出可勾选的列清单，逐列显示 / 隐藏；判定列（逻辑列 0）始终显示，不进清单。
    // 返回：无。菜单显式设置不透明背景与各状态文字色。
    if (m_arkRiskTable == nullptr)
    {
        return;
    }
    QHeaderView* header = m_arkRiskTable->horizontalHeader();
    header->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(header, &QHeaderView::customContextMenuRequested, this, [this, header](const QPoint& localPosition) {
        if (m_arkRiskTable == nullptr || m_arkRiskTable->model() == nullptr)
        {
            return;
        }
        // headerGuard：菜单的嵌套事件循环期间表头可能随页面销毁，返回后先确认它还在。
        const QPointer<QHeaderView> headerGuard(header);
        const QAbstractItemModel* model = m_arkRiskTable->model();
        const int columnCount = model->columnCount();

        QMenu menu(header);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        for (int column = 1; column < columnCount; ++column)
        {
            // columnAction：一列一个勾选项，文字取模型表头（已按当前语言翻译）。
            QAction* columnAction = menu.addAction(model->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString());
            columnAction->setCheckable(true);
            columnAction->setChecked(!header->isSectionHidden(column));
            columnAction->setData(column);
        }

        const QAction* chosenAction = menu.exec(header->viewport()->mapToGlobal(localPosition));
        if (chosenAction == nullptr || headerGuard.isNull())
        {
            return;
        }
        // chosenColumn：被点的列号；只接受判定列之后的有效列。
        bool columnOk = false;
        const int chosenColumn = chosenAction->data().toInt(&columnOk);
        if (!columnOk || chosenColumn <= 0 || chosenColumn >= columnCount)
        {
            return;
        }
        headerGuard->setSectionHidden(chosenColumn, !chosenAction->isChecked());
    });
}

bool MonitorDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 输入：页 id 与筛选 id（首页深度行带分组 id，风险中心行带 all）。
    // 处理：只认风险中心页与 7 个筛选 id；先接手共享快照（不会在已有快照或采集进行中时再扫描），
    //       再清空搜索词（旧搜索词不能把首页计入的记录藏起来），最后切换筛选。
    // 返回：识别并应用了筛选为 true；其它页或未知 id 为 false（只跳转不筛选）。
    if (pageId != QStringLiteral("ark-risk") || m_arkRiskVerdictFilterBar == nullptr || !isKnownArkRiskFilterId(filterId))
    {
        return false;
    }
    // ark-risk 已经是当前页时不会触发切页信号，这里补一次进入处理。
    enterArkRiskCenterPage();
    if (m_arkRiskFilterEdit != nullptr && !m_arkRiskFilterEdit->text().isEmpty())
    {
        m_arkRiskFilterEdit->clear();
    }
    return m_arkRiskVerdictFilterBar->setCurrentFilter(filterId);
}

void MonitorDock::enterArkRiskCenterPage()
{
    // 输入：无；切到风险中心页、首次显示或带筛选跳转时调用（可重复调用）。
    // 处理：接手更新的共享快照、更新等待状态；首次进入时只有完全没有数据（或只有首页无驱动时
    //       发布的空快照且驱动现已加载）、没有任何采集在进行时才自动刷新一次
    //       （老版本首次进入即扫描的行为只在这种情况下保留）。
    // 返回：无。
    adoptLatestArkRiskSnapshotIfNewer();
    updateArkRiskWaitingState();
    if (!m_arkRiskCenterInitialDiscoveryDone)
    {
        m_arkRiskCenterInitialDiscoveryDone = true;
        // storeState：快照仓当前的最新快照与进行中采集数；有采集在进行就等它发布。
        // 上面的接手与这里的读取之间可能刚好有一轮发布完成：此时 latest 已非空，
        // 不再扫描，等监听者投递过来的通知接手这份快照。
        const ArkRiskStoreState storeState = arkRiskStoreState();
        // nothingCollected：从未有过快照（老版本首次进入即扫描的情形）。
        const bool nothingCollected = m_arkRiskAdoptedSequence == 0U && storeState.latest == nullptr;
        // onlyDriverMissingSnapshot：最新快照只是首页在驱动未加载时发布的空快照，里面没有任何数据。
        const bool onlyDriverMissingSnapshot = storeState.latest != nullptr && storeState.latest->driverUnavailable;
        // collectionIdle：本页与首页都没有采集在进行，可以由本页发起一次。
        const bool collectionIdle = !m_arkRiskWaitingForCollection
            && !m_arkRiskRefreshInProgress
            && storeState.inProgressCount == 0;
        // 只有空快照时，先静默探测驱动：用户已加载驱动就自动扫描一次；
        // 仍未加载则保持“需要驱动”摘要，不经普通打开触发全局“需要启用 R0”提示。
        if (collectionIdle
            && (nothingCollected
                || (onlyDriverMissingSnapshot && ksword::ark::DriverClient{}.openSilently().isValid())))
        {
            refreshArkRiskCenterAsync();
        }
    }
    refreshArkRiskSummary();
}

bool MonitorDock::adoptLatestArkRiskSnapshotIfNewer()
{
    // 输入：无。处理：快照仓里的最新快照发布序号更大时换上，条目根用别名指针指向快照内的条目，
    //       再交给投影重建表格（表格不可见时等显示后再投影）。
    // 返回：确实换上了新快照为 true；没有新快照时什么都不做（可重复调用）。
    const ArkRiskStoreState storeState = arkRiskStoreState();
    if (storeState.latest == nullptr || storeState.latest->publishSequence <= m_arkRiskAdoptedSequence)
    {
        return false;
    }
    m_arkRiskAdoptedSnapshot = storeState.latest;
    m_arkRiskAdoptedSequence = storeState.latest->publishSequence;
    // 别名指针：与快照共享所有权，旧根的最后一次释放仍由退役线程完成。
    m_arkRiskCenterEntries = std::shared_ptr<const std::vector<ArkRiskCenterEntry>>(
        storeState.latest, &storeState.latest->collection.entries);
    m_arkRiskEntriesVersion = m_arkRiskAdoptedSequence;
    rebuildArkRiskCenterTable();
    return true;
}

void MonitorDock::updateArkRiskWaitingState()
{
    // 输入：无。处理：首页深度体检在采集、本页没有自己刷新时，标记为“等首页结果”；每次通知都重新计算。
    // 返回：无。等待期间不自动扫描，摘要行显示“首页深度体检进行中”。
    const ArkRiskStoreState storeState = arkRiskStoreState();
    m_arkRiskWaitingForCollection = storeState.homeInProgress && !m_arkRiskRefreshInProgress;
}

void MonitorDock::onArkRiskSnapshotPublished()
{
    // 输入：无；快照仓的开始 / 发布 / 撤销通知投递到界面线程后调用。
    // 处理：重新计算等待状态，接手更新的快照，刷新摘要行。
    // 返回：无。
    updateArkRiskWaitingState();
    adoptLatestArkRiskSnapshotIfNewer();
    refreshArkRiskSummary();
}

void MonitorDock::cancelArkRiskRefresh()
{
    // 输入：无；进度行取消按钮点击时调用。
    // 处理：置位本次刷新的取消标记；正在进行的那一路照常返回，之后不再开始新的来源。
    // 返回：无。取消的结果同样发布，没查到的分组沿用上一份快照。
    if (m_arkRiskCancelFlag)
    {
        m_arkRiskCancelFlag->store(true);
    }
}

void MonitorDock::refreshArkRiskSummary()
{
    // 输入：无，读取刷新状态、等待状态、已接手快照与最近一次投影的计数。
    // 处理：按“本页刷新中 → 等首页结果 → 没有数据 → 需要驱动 → 全部失败 → 摘要”的顺序选第一个成立的状态。
    // 返回：无。悬停提示是各来源的状态原文。
    if (m_arkRiskSummaryLine == nullptr)
    {
        return;
    }
    const std::shared_ptr<const ArkRiskSnapshot> snapshot = m_arkRiskAdoptedSnapshot;

    // 悬停提示：每路来源一行状态原文；内容不变时不重写。
    const QString statusToolTip = snapshot != nullptr
        ? snapshot->collection.statusLines.join(QChar('\n'))
        : QString();
    if (m_arkRiskSummaryLine->toolTip() != statusToolTip)
    {
        m_arkRiskSummaryLine->setToolTip(statusToolTip);
    }

    // 1) 本页自己在刷新；2) 在等首页深度体检那一轮；3) 还没有任何快照。
    if (m_arkRiskRefreshInProgress)
    {
        m_arkRiskSummaryLine->setCollecting();
        return;
    }
    if (m_arkRiskWaitingForCollection)
    {
        m_arkRiskSummaryLine->setCollecting(ks::i18n::sourceText(QStringLiteral("首页深度体检进行中")));
        return;
    }
    if (snapshot == nullptr)
    {
        m_arkRiskSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示风险判定。")));
        return;
    }

    // 来源计数：成功、失败（含不支持）、驱动设备打不开。
    int okSources = 0;
    int failedSources = 0;
    int deviceMissingSources = 0;
    for (const ArkRiskSourceStatus& status : snapshot->collection.sources)
    {
        if (status.ok)
        {
            ++okSources;
            continue;
        }
        ++failedSources;
        if (status.deviceMissing)
        {
            ++deviceMissingSources;
        }
    }

    // 4) 需要驱动：首页探测到驱动不可用，或一路都没成功且有来源打不开驱动设备（与失败分开显示）。
    if (snapshot->driverUnavailable || (okSources == 0 && deviceMissingSources > 0))
    {
        m_arkRiskSummaryLine->setIdleText(
            ks::i18n::sourceText(QStringLiteral("需要驱动：加载 KswordARK 驱动后点“刷新风险”。")));
        return;
    }
    // 5) 一路都没成功（其它原因）。
    if (okSources == 0 && failedSources > 0)
    {
        m_arkRiskSummaryLine->setFailed(
            ks::i18n::sourceText(QStringLiteral("%1 个来源查询失败")).arg(failedSources));
        return;
    }

    // 6) 摘要：总数与需关注取筛选标签计数，分项取判定计数，显示行数取当前投影。
    ks::ui::CollectionSummary summary;
    summary.total = m_arkRiskFilterCounts.value(arkRiskFilterIdText(evidence::kArkRiskFilterAll), 0);
    summary.attention = m_arkRiskFilterCounts.value(arkRiskFilterIdText(evidence::kArkRiskFilterAttention), 0);
    if (m_arkRiskTally.danger > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(m_arkRiskTally.danger);
    }
    if (m_arkRiskTally.suspicious > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(m_arkRiskTally.suspicious);
    }
    if (m_arkRiskTally.notice > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(m_arkRiskTally.notice);
    }
    if (m_arkRiskTally.unverifiable > 0)
    {
        // 非状态行的“无法检查”（例如回调来源在本机定位失败）单列，让总数与分项能对上。
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(m_arkRiskTally.unverifiable);
    }
    summary.shown = m_arkRiskVisibleRowCount;
    summary.sampledAt = snapshot->sampledAtUtc;

    // 不完整原因：按分组逐个说明，每组只写最主要的一条（沿用 → 已取消 → 查询失败 → 驱动不支持 → 不完整）。
    QStringList partialReasons;   // partialReasons：各分组的不完整原因（已翻译），用“ · ”拼接。
    bool anySourceIssue = false;  // anySourceIssue：是否有任一来源沿用、失败、不支持或不完整。
    for (const evidence::ArkRiskSourceGroup group : kArkRiskGroupsInOrder)
    {
        int recordedSources = 0;      // recordedSources：本组已记录的来源数。
        int failedGroupSources = 0;   // failedGroupSources：本组查询失败的来源数（不含不支持）。
        int unsupportedSources = 0;   // unsupportedSources：本组驱动不支持的来源数。
        int partialSources = 0;       // partialSources：本组成功但覆盖不完整的来源数。
        bool retainedGroup = false;   // retainedGroup：本组结果沿用自上一份快照。
        QDateTime retainedAtUtc;      // retainedAtUtc：沿用结果的原采集时间。
        for (const ArkRiskSourceStatus& status : snapshot->collection.sources)
        {
            if (status.sourceGroup != group)
            {
                continue;
            }
            ++recordedSources;
            if (status.retained)
            {
                retainedGroup = true;
                if (!retainedAtUtc.isValid())
                {
                    retainedAtUtc = status.sampledAtUtc;
                }
            }
            if (!status.ok)
            {
                if (status.unsupported)
                {
                    ++unsupportedSources;
                }
                else
                {
                    ++failedGroupSources;
                }
            }
            else if (status.partial)
            {
                ++partialSources;
            }
        }

        // groupTitle：本组的界面名（已翻译），写进原因文字。
        const QString groupTitle = ks::i18n::sourceText(arkRiskGroupTitleSource(group));
        if (retainedGroup)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 沿用 %2 的结果"))
                .arg(groupTitle, retainedAtUtc.toLocalTime().toString(QStringLiteral("HH:mm:ss")));
        }
        else if (snapshot->collection.canceled
            && recordedSources < evidence::ArkRiskSourceGroupExpectedSources(group))
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 已取消")).arg(groupTitle);
        }
        else if (failedGroupSources > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 查询失败")).arg(groupTitle);
        }
        else if (unsupportedSources > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 驱动不支持")).arg(groupTitle);
        }
        else if (partialSources > 0)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("%1 不完整")).arg(groupTitle);
        }
        anySourceIssue = anySourceIssue || retainedGroup || failedGroupSources > 0
            || unsupportedSources > 0 || partialSources > 0;
    }
    summary.partial = snapshot->collection.canceled || anySourceIssue;
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    m_arkRiskSummaryLine->setSummary(summary);
}

void MonitorDock::refreshArkRiskGuidance() const
{
    // 输入：无，读取结果表当前行。
    // 处理：当前行被标出（提示 / 可疑 / 高危）时，“原因”写标题与采集到的详情，
    //       “建议”按分组给一句（提示行共用一句）；其余行或没有当前行时隐藏说明条。
    // 返回：无。传入表格视图，说明条高度变化时当前行会被滚回可见区。
    if (m_arkRiskGuidanceStrip == nullptr)
    {
        return;
    }
    const ArkRiskCenterEntry* entry = currentArkRiskEntry();
    if (entry == nullptr || !evidence::ArkRiskVerdictIsFlagged(entry->verdict))
    {
        m_arkRiskGuidanceStrip->setGuidance(ks::ui::VerdictLevel::NotChecked, QString(), QString(), m_arkRiskTable);
        return;
    }
    // why：引用后端已采集的证据（标题里的风险位摘要 + 详情里的模块、地址与置信度）。
    const QString why = ks::i18n::sourceText(entry->title) + QChar('\n') + entry->detail;
    // advice：提示行共用一句；可疑与高危按分组给出处理建议。
    const QString advice = entry->verdict == evidence::ArkRiskVerdict::Notice
        ? ks::i18n::sourceText(arkRiskNoticeAdviceSource())
        : ks::i18n::sourceText(arkRiskGroupAdviceSource(entry->sourceGroup));
    m_arkRiskGuidanceStrip->setGuidance(arkRiskVerdictLevel(entry->verdict), why, advice, m_arkRiskTable);
}
