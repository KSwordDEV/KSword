#include "../Framework.h"
#include "BehaviorAnalysisWorkspace.h"
#include "BehaviorAnalysisWorkspaceNavigation.h"
#include "BehaviorAnalysisProjectProblem.h"
#include "BehaviorReportEntry.h"
#include "ExecutionGroupPage.h"
#include "NetworkTrafficPane.h"
#include "OfflineSegmentOverview.h"
#include "ProcessGroupPage.h"
#include "SampleCatalogModel.h"
#include "../Internationalization/LanguageManager.h"
#include "../MonitorDock/MonitorNavigationSchema.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/StructuredFieldView.h"
#include "../theme.h"

#include "ToolbarCapabilities.h"

#include <QAction>
#include <QComboBox>
#include <QItemSelectionModel>
#include <QMenu>
#include <QPushButton>
#include <QSet>
#include <QTableView>
#include <QVariant>
#include <optional>

// ============================================================
// BehaviorAnalysisWorkspace.Pages.cpp
// 作用：行为分析工作台中与“子页接入、采样右键菜单、采样详情文档、列表读取摘要”相关的实现。
// 主文件 BehaviorAnalysisWorkspace.cpp 负责项目读取、采样读取和状态刷新；本文件只组合已有页面与共享组件。
// ============================================================

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // SetPageProperty 作用：值有变化时才写动态属性，避免向子页重复发送属性变化事件。
    // 入参 page：子页根控件；name：属性名；value：新值。
    void SetPageProperty(QWidget* page, const char* name, const QString& value)
    {
        if (page != nullptr && page->property(name).toString() != value)
        {
            page->setProperty(name, value);
        }
    }

    // SegmentEndStatus 作用：把一次采样读取的结束原因翻成列表里的短词和悬停说明。
    // 入参 analysis：读取结果；hint：传出完整说明；返回：状态短词。
    QString SegmentEndStatus(const ArchivedSampleAnalysis& analysis, QString& hint, bool& problem)
    {
        problem = false;
        switch (analysis.end)
        {
        case SegmentEnd::Complete:
            hint = sourceText(QStringLiteral("记录已完整保存。"));
            return sourceText(QStringLiteral("完整"));
        case SegmentEnd::IncompleteSample:
            hint = sourceText(QStringLiteral("采样还没有结束保存，可能仍在监控中。"));
            return sourceText(QStringLiteral("未收尾"));
        case SegmentEnd::PreviewLimit:
            hint = sourceText(QStringLiteral("记录较多，这里只统计了前 32 段；查看记录可读取全部。"));
            return sourceText(QStringLiteral("记录较多"));
        case SegmentEnd::Unavailable:
            hint = sourceText(QStringLiteral("这项采样没有可读取的记录。"));
            return sourceText(QStringLiteral("无记录"));
        default:
            problem = true;
            hint = sourceText(QStringLiteral("记录读取或校验失败，文件可能被改动。"));
            return sourceText(QStringLiteral("已损坏"));
        }
    }
}

// 创建进程集合、执行组、网络流量三页并按导航顺序接入；页面内部结构由各自模块负责。
void BehaviorAnalysisWorkspace::createCollectionPages()
{
    // 进程集合：与监控与事件页共享“暂停/继续/恢复”工具条端口，动作仍由集合页执行。
    auto toolbarPort = std::make_shared<ProcessGroupToolbarPort>(); // 集合页与监控页之间的纯值端口。
    m_overview->setProcessGroupToolbar(toolbarPort);
    m_processGroupPage = CreateProcessGroupPage(m_tabs, toolbarPort);
    if (m_processGroupPage)
    {
        m_processGroupPage->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_process_group_page"));
        ks::monitor::AddMonitorNavigationTab(m_tabs, m_processGroupPage,
            QString::fromLatin1(ks::monitor::BehaviorAnalysisProcessGroupId));
    }
    // 执行组：多进程同时下断点并统一控制。
    m_executionGroupPage = new ExecutionGroupPage(m_tabs);
    m_executionGroupPage->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_execution_group_page"));
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_executionGroupPage,
        QString::fromLatin1(ks::monitor::BehaviorAnalysisExecutionGroupId));
    // 网络流量：抓取或回放分析目标的网络报文。
    m_networkTrafficPage = new NetworkTrafficPane(m_tabs);
    m_networkTrafficPage->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_network_traffic_page"));
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_networkTrafficPage,
        QString::fromLatin1(ks::monitor::BehaviorAnalysisNetworkTrafficId));
    publishProjectContext();
}

// 把当前项目写到三页根控件的共享属性上；未打开项目时写空字符串，页面据此显示“请先打开项目”。
// 网络流量页另有明确入口 SetProject：每次项目打开或刷新都调用，页面后台重读采样列表；未打开项目时不清空用户在页内选的项目。
void BehaviorAnalysisWorkspace::publishProjectContext()
{
    for (QWidget* page : {m_processGroupPage.data(), m_executionGroupPage.data(), m_networkTrafficPage.data()})
    {
        SetPageProperty(page, kBehaviorProjectManifestProperty, m_project.manifestPath);
        SetPageProperty(page, kBehaviorProjectIdProperty, m_project.id);
        SetPageProperty(page, kBehaviorProjectRevisionProperty, m_project.revisionId);
        SetPageProperty(page, kBehaviorProjectTitleProperty, m_project.title);
    }
    if (m_networkTrafficPage && !m_project.manifestPath.isEmpty())
    {
        // m_networkTrafficPage 只在 createCollectionPages 里由 new NetworkTrafficPane 赋值，类型确定。
        static_cast<NetworkTrafficPane*>(m_networkTrafficPage.data())->SetProject(m_project.manifestPath);
    }
}

// 切到“行为规则”页并让规则管理选中指定规则；同时把工作台所在窗口提到前面（调用方可能是浮动的关系图窗口）。
bool BehaviorAnalysisWorkspace::showBehaviorRule(const QString& ruleId)
{
    if (m_rulesPage == nullptr)
    {
        return false;
    }
    const bool found = ShowBehaviorRuleInManager(m_rulesPage, ruleId); // 规则页内部切到“管理行为规则”页签。
    m_tabs->setCurrentWidget(m_rulesPage);
    if (QWidget* host = window())
    {
        host->raise();
        host->activateWindow();
    }
    return found;
}

// 沿父控件链找到所属工作台；找到后切到“行为规则”页，找不到返回 false。
bool RequestShowBehaviorRule(QWidget* origin, const QString& ruleId)
{
    for (QWidget* widget = origin; widget != nullptr; widget = widget->parentWidget())
    {
        if (auto* workspace = dynamic_cast<BehaviorAnalysisWorkspace*>(widget))
        {
            workspace->showBehaviorRule(ruleId);
            return true;
        }
    }
    return false;
}

// 采样列表右键：右键位置的行成为当前行，菜单项与采样操作行的按钮同源，禁用项写明原因。
void BehaviorAnalysisWorkspace::showSampleContextMenu(const QPoint& position)
{
    const QModelIndex index = m_samples->indexAt(position); // 右键所在的单元格，空白处不弹菜单。
    if (!index.isValid())
    {
        return;
    }
    if (index.row() != m_samples->currentIndex().row())
    {
        // 切换当前行会开始读取这一行；读取完成前相关菜单项保持禁用并写明原因。
        m_samples->selectionModel()->setCurrentIndex(index,
            QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }
    QMenu menu(this); // 一次性菜单，关闭即销毁。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    menu.setToolTipsVisible(true);
    // addButtonAction：把采样操作行的一个按钮映射成菜单项，可用性与悬停说明直接取自按钮。
    const auto addButtonAction = [&menu](QPushButton* button, const QString& text)
    {
        QAction* action = menu.addAction(button->icon(), text); // 菜单项与按钮共用图标。
        action->setEnabled(button->isEnabled());
        action->setToolTip(button->toolTip());
        QObject::connect(action, &QAction::triggered, button, [button]()
        {
            if (button->isEnabled())
            {
                button->click(); // 点击时再次检查，避免菜单打开期间状态已变化。
            }
        });
    };
    addButtonAction(m_sampleArchive, sourceText(QStringLiteral("查看记录")));
    addButtonAction(m_sampleReplay, sourceText(QStringLiteral("用规则分析")));
    addButtonAction(m_sampleMemory, sourceText(QStringLiteral("内存载荷")));
    addButtonAction(m_sampleReport, sourceText(QStringLiteral("导出报告")));
    menu.addSeparator();
    addButtonAction(m_sampleNotes, sourceText(QStringLiteral("编辑备注")));
    addButtonAction(m_sampleDetailsAction, sourceText(QStringLiteral("采样详情")));
    if (m_sampleRetry->isVisible())
    {
        addButtonAction(m_sampleRetry, sourceText(QStringLiteral("重新读取采样")));
    }
    menu.exec(m_samples->viewport()->mapToGlobal(position));
}

// 将同一份采样分析投影为可操作的记录目录，校验未通过时保留已有选项并禁用定位。
void BehaviorAnalysisWorkspace::updateSampleClues()
{
    QList<SampleSensitiveClue> clues; // 选择器只列每类调用的最近坐标，全部记录仍从记录表访问。
    QSet<QString> seen; // 按类别和API去重，不将普通重复调用误呈现为大量独立风险。
    if (m_sampleAnalysis)
    {
        for (auto it = m_sampleAnalysis->recentClues.crbegin(); it != m_sampleAnalysis->recentClues.crend(); ++it)
        {
            const auto key = QString::number(static_cast<int>(it->family)) + u':' + it->api; // 同类API只保留最近调用坐标。
            if (!seen.contains(key))
            {
                seen.insert(key);
                clues.prepend(*it); // 保留最近一次原始坐标及其归档先后关系。
            }
        }
    }
    const auto automatic = sourceText(QStringLiteral("从最近一次调用查看")); // 首项：打开记录并定位到最近一次调用。
    const auto available = !clues.isEmpty() && sampleArchiveEligibility().enabled() && !m_sampleAnalysisIssue; // 诊断状态与定位资格分开。
    if (clues != m_displayedClues || m_sampleClue->itemText(0) != automatic)
    {
        const int previousIndex = m_sampleClue->currentIndex() - 1; // 首项没有固定的归档坐标。
        const auto previous = previousIndex >= 0 && previousIndex < m_displayedClues.size()
            ? std::optional<SampleSensitiveClue>(m_displayedClues.at(previousIndex)) : std::nullopt;
        m_displayedClues = clues;
        m_sampleClue->clear();
        m_sampleClue->addItem(automatic);
        // 选项写“类别 · API · 记录号”，便于在记录表里对照。
        for (const auto& clue : m_displayedClues)
        {
            m_sampleClue->addItem(ArchivedClueLabel(clue));
        }
        const auto restored = previous ? m_displayedClues.indexOf(*previous) : -1; // 只恢复原始坐标完全一致的选项。
        m_sampleClue->setCurrentIndex(static_cast<int>(restored + 1));
    }
    m_sampleClue->setVisible(!clues.isEmpty());
    m_sampleClue->setEnabled(available);
    m_sampleClue->setAccessibleName(sourceText(QStringLiteral("从哪条调用开始查看")));
    m_sampleClue->setToolTip(available
        ? sourceText(QStringLiteral("选一种 API 的最近一次调用，查看记录时直接定位到它。"))
        : sourceText(QStringLiteral("重新读取采样后才能定位到具体调用。")));
}

// 把本次采样读取的结果写到列表的记录数和状态两列；取消读取时保留上次结果。
void BehaviorAnalysisWorkspace::publishSampleReadSummary()
{
    if (m_selected.id.isEmpty() || m_sampleProblem.status == ReadStatus::Canceled)
    {
        return;
    }
    SampleReadSummary summary; // 写入模型的显示文字。
    if (m_sampleProblem.status != ReadStatus::Ready)
    {
        summary.records = QStringLiteral("—");
        summary.status = sourceText(QStringLiteral("读取失败"));
        summary.statusHint = DescribeProjectProblem(m_sampleProblem, ProjectProblemScope::Sample);
        summary.problem = true;
    }
    else if (m_sampleAnalysis)
    {
        const auto& analysis = *m_sampleAnalysis; // 最近一次确认的读取结果。
        summary.status = SegmentEndStatus(analysis, summary.statusHint, summary.problem);
        if (!analysis.verified)
        {
            summary.records = QStringLiteral("—");
        }
        else if (analysis.mixed)
        {
            summary.records = sourceText(QStringLiteral("API %1 · ETW %2"))
                .arg(analysis.archiveRows).arg(analysis.mixed->etwVerifiedRows);
        }
        else
        {
            summary.records = QString::number(analysis.archiveRows);
        }
        if (analysis.end == SegmentEnd::PreviewLimit && analysis.verified)
        {
            summary.records = QStringLiteral("≥ ") + summary.records; // 只统计了前若干段，实际更多。
        }
    }
    else
    {
        return; // 配置读取成功但还没有记录分析结果时不覆盖原值。
    }
    m_catalog->setReadSummary(m_selected.id, summary);
}

// 详情按需生成一份规范文档，搜索、复制和导出均由共享详情窗口承载。
// 内部 ID、散列和 FILETIME 原值收进默认折叠的“技术信息”分区。
ks::ui::FieldDocument BehaviorAnalysisWorkspace::sampleDocument() const
{
    ks::ui::FieldDocument document;
    document.title = QStringLiteral("采样详情");
    if (m_selected.id.isEmpty())
    {
        document.note(QStringLiteral("在列表中选择一项采样，这里会显示它的名称、配置和记录概况。"));
        return document;
    }

    // 采样概况：名称、本地时间和备注；读失败也保留，便于核对选中的是哪一项。
    document.section(QStringLiteral("采样"))
        .field(QStringLiteral("名称"), m_selected.title)
        .field(QStringLiteral("创建时间"), DisplaySampleTime(m_selected.createdUtc));
    document.field(QStringLiteral("备注"), m_noteEdit && m_noteEdit->target.sample.id == m_selected.id
        ? m_noteEdit->draft : m_selected.notes);
    if (m_noteEdit && m_noteEdit->target.sample.id == m_selected.id)
    {
        document.note(QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"));
    }
    if (m_readingSample)
    {
        document.note(QStringLiteral("正在读取采样…"));
    }
    else if (m_sampleProblem.status != ReadStatus::Ready)
    {
        document.note(DescribeProjectProblem(m_sampleProblem, ProjectProblemScope::Sample));
    }

    // 记录概况紧跟采样身份，配置和记录读取失败各有自己的说明。
    if (m_sampleAnalysis)
    {
        if (m_readingSample || m_sampleProblem.status != ReadStatus::Ready || m_sampleAnalysisIssue)
        {
            document.note(QStringLiteral("下方是上次成功读取的结果。"));
        }
        AppendArchivedSampleAnalysis(document, *m_sampleAnalysis);
        if (m_sampleAnalysisIssue)
        {
            document.section(QStringLiteral("本次读取状态"));
            AppendArchivedSampleAnalysisStatus(document, *m_sampleAnalysisIssue);
        }
    }

    // 配置：跨读取保留的配置标明是上次读取的结果。
    if (m_hasVerifiedSample)
    {
        const auto title = m_readingSample || m_sampleProblem.status != ReadStatus::Ready
            ? QStringLiteral("上次读取的配置") : QStringLiteral("配置");
        document.section(title)
            .field(QStringLiteral("项目标题"), m_sampleDetails.configurationTitle)
            .field(QStringLiteral("说明"), m_sampleDetails.configurationNotes);
        if (m_sampleDetails.breakpointCount)
        {
            document.field(QStringLiteral("断点数"), QString::number(*m_sampleDetails.breakpointCount));
        }
    }

    // 技术信息：默认折叠，复制和导出仍包含全部原值。
    document.section(QStringLiteral("技术信息"))
        .field(QStringLiteral("采样 ID"), m_selected.id)
        .field(QStringLiteral("创建时间（FILETIME）"), QString::number(m_selected.createdUtc))
        .field(QStringLiteral("项目修订 ID"), m_selected.revisionId)
        .field(QStringLiteral("配置快照 ID"), m_selected.snapshotId)
        .field(QStringLiteral("描述散列（SHA-256）"), m_selected.descriptionHash);
    if (m_hasVerifiedSample)
    {
        document.field(QStringLiteral("配置散列"), m_sampleDetails.configurationHash);
    }
    document.nodes.last().initiallyExpanded = false;
    return document;
}

// 采样操作行的“导出报告”：点击时冻结已核验的采样；导出进行中、项目读取中或采样没读成时灰显并写明原因。
// 进度显示在采样读取进度行下方的专用进度行里，与采样读取互不打断。
QPushButton* BehaviorAnalysisWorkspace::createSampleReportAction(QWidget* parent)
{
    m_sampleReport = report::CreateReportExportButton(parent, [this]()
    {
        if (m_readingProject)
        {
            return report::ReportTargetForSample(std::nullopt, QString(), sourceText(QStringLiteral("请等待项目读取完成。")));
        }
        // 与“查看记录”同一资格；不可用时沿用它已写好的原因（读取中、读取失败或未选择）。
        const bool eligible = sampleArchiveEligibility().enabled() && m_verifiedSample.has_value(); // 所选采样已核验。
        return report::ReportTargetForSample(eligible ? m_verifiedSample : std::nullopt, m_project.title,
            m_sampleArchive ? m_sampleArchive->toolTip() : QString());
    }, [this]()
    {
        // 按钮创建时采样读取进度行还没建，点击时再取锚点，专用进度行插在它下面。
        return report::ReportStripAfter(m_catalogPanel, m_sampleProgress)();
    });
    m_sampleReport->setObjectName(QStringLiteral("behavior_analysis_sample_report"));
    return m_sampleReport;
}

// 采样读取状态变化后由 updateSampleReplayAction 调用。
void BehaviorAnalysisWorkspace::refreshSampleReportAction()
{
    report::RefreshReportExportButton(m_sampleReport);
}
}
