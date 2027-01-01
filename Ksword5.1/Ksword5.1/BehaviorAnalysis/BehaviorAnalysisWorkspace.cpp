#include "BehaviorAnalysisWorkspace.h"
#include "ArchivedMemoryPayloadDialog.h"
#include "BehaviorAnalysisBreakpointPage.h"
#include "BehaviorAnalysisBreakpointWorkspace.h"
#include "BehaviorAnalysisNewProjectDialog.h"
#include "BehaviorAnalysisProjectProblem.h"
#include "DataWriteWatchPage.h"
#include "ToolbarCapabilities.h"
#include "OfflineSegmentOverview.h"
#include "SampleCatalogModel.h"
#include "../Internationalization/LanguageManager.h"
#include "../MonitorDock/MonitorDock.h"
#include "../MonitorDock/MonitorNavigationSchema.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeBinding.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QSplitter>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSet>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <iterator>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // 工作台各页自行管理滚动；此导航只分配宿主空间，不要求外层滚动整个工作台。
    class BehaviorAnalysisPageTabs final : public QTabWidget
    {
    public:
        // 输入导航宿主parent，创建原生页签；页对象、索引、键盘与主题入口保持QTabWidget语义。
        explicit BehaviorAnalysisPageTabs(QWidget* parent)
            : QTabWidget(parent)
        {
        }

        // 无输入，返回false：Ignored只屏蔽sizeHint，仍须显式停止按宽求高向外传播。
        bool hasHeightForWidth() const override
        {
            return false;
        }

        // 输入外层试算的宽度（此边界不使用）；返回-1，表示高度由宿主可用空间分配。
        // QStackedLayout会绕过hasHeightForWidth直接询问隐藏页，因此此入口也须隔离。
        int heightForWidth(int /* availableWidth */) const override
        {
            return -1;
        }
    };

    // 创建纯文本状态标签，避免将项目标题或路径解释成富文本。
    QLabel* StatusLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        return label;
    }

    // 采样读取失败的说明；与项目读取共用同一套“发生了什么 + 怎么办”。
    QString DescribeSampleProblem(const ReadProblem& problem)
    {
        return DescribeProjectProblem(problem, ProjectProblemScope::Sample);
    }
}

// 构建页根、项目工具带及七个真实子页，首次打开保持空闲。
BehaviorAnalysisWorkspace::BehaviorAnalysisWorkspace(QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this); // 共享页框内的纵向工作区。
    layout->setSpacing(6);
    ks::ui::StyleWorkspaceContentFrame(this);
    m_projectRead = new ks::ui::AsyncOperation(this);
    m_sampleRead = new ks::ui::AsyncOperation(this);
    m_noteSave = new ks::ui::AsyncOperation(this); // 备注保存独立于目录与详情的只读任务。

    // 七个子页共用正式导航。各页保留自己的选择和草稿。
    m_tabs = new BehaviorAnalysisPageTabs(this);
    m_tabs->setObjectName(QStringLiteral("behavior_analysis_tabs"));
    // 各页已有正文滚动或结果视口；页栈只分配当前可用空间，不把长正文尺寸传给外层ADS滚动壳。
    // 与文件详情和二级导航沿用相同尺寸策略，保留各编辑器最小尺寸及共享固定动作栏。
    m_tabs->setMinimumSize(0, 0);
    m_tabs->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
    if (auto* pageStack = m_tabs->findChild<QStackedWidget*>(
        QStringLiteral("qt_tabwidget_stackedwidget"), Qt::FindDirectChildrenOnly))
    {
        // pageStack仅指向本Tab的原生直接页栈，不触及页内专业编辑器或结果Tab。
        pageStack->setMinimumSize(0, 0);
        pageStack->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
    }
    m_overview = new OfflineSegmentOverview(m_tabs);
    m_overview->setObjectName(QStringLiteral("behavior_analysis_overview"));
    auto* projectPage = createProjectBrowser(); // 项目页：项目级动作、采样操作行和采样列表。
    projectPage->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_project_page"));
    ks::monitor::AddMonitorNavigationTab(m_tabs, projectPage, QString::fromLatin1(ks::monitor::BehaviorAnalysisSamplesId));
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_overview, QString::fromLatin1(ks::monitor::BehaviorAnalysisOverviewId));
    // 用户定义和实时写入/执行控制共用一个参数骨架。
    auto* breakpointWorkspace = new BehaviorAnalysisBreakpointWorkspace(m_tabs); // 唯一的断点编辑入口及原生owner宿主。
    m_breakpoints = breakpointWorkspace->definitions(); // 项目保存和草稿仍由原编辑器负责。
    ks::monitor::AddMonitorNavigationTab(m_tabs, breakpointWorkspace,
        QString::fromLatin1(ks::monitor::BehaviorAnalysisBreakpointsId));
    m_overview->setNativeWatchToolbar(breakpointWorkspace->nativeToolbar());
    m_overview->openBreakpointPage = [this, breakpointWorkspace]()
    {
        m_tabs->setCurrentWidget(breakpointWorkspace);
    };
    // 仅在原断点工作台成功接收草稿后导航；不启动执行，失败时保留总览与原编辑草稿。
    m_overview->prepareExecutionDraft = [this, breakpointWorkspace](
        const Ksword::Evidence::NativeExecutionSiteDraft& draft)
    {
        if (!breakpointWorkspace->prepareExecutionSite(draft))
        {
            return false;
        }
        m_tabs->setCurrentWidget(breakpointWorkspace);
        return true;
    };
    // 进程集合、执行组、网络流量排在断点之后、行为规则之前。
    createCollectionPages();
    m_rulesPage = CreateBehaviorRulesPage(m_tabs, m_replaySamplePresets, [this](bool busy)
    {
        m_rulesBusy = busy;
        updateSampleReplayAction();
    });
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_rulesPage, QString::fromLatin1(ks::monitor::BehaviorAnalysisRulesId));
    // 规则页入口：“规则命中”从当前项目选采样，双击命中打开同一采样的记录。
    BehaviorRulesPageLinks ruleLinks; // 规则页使用的工作台入口。
    ruleLinks.listSamples = [this]() {
        QList<SampleRequest> samples; // 当前项目的全部采样，按目录顺序。
        for (const auto& sample : m_project.samples)
        {
            samples.append(SampleRequest{m_project.manifestPath, m_project.id, sample});
        }
        return samples;
    };
    ruleLinks.openSample = [this](const SampleRequest& sample, const SampleSensitiveClue* clue) {
        if (!m_overview->openSampleArchive(sample, clue))
        {
            return false;
        }
        m_tabs->setCurrentWidget(m_overview);
        return true;
    };
    SetBehaviorRulesPageLinks(m_rulesPage, std::move(ruleLinks));
    // 监控与事件页空态的三个入口：新建项目、打开项目、查看采样。
    m_overview->requestCreateProject = [this]() { chooseNewProject(); };
    m_overview->requestOpenProject = [this]() { chooseProject(); };
    m_overview->requestShowSamples = [this, projectPage]() {
        m_tabs->setCurrentWidget(projectPage);
        m_samples->setFocus(Qt::OtherFocusReason);
    };
    m_overview->activateOverview = [this]() {
        // 浮窗请求受理后切回监控与事件页，保留其它页的草稿与选择。
        m_tabs->setCurrentWidget(m_overview);
    };
    ks::ui::StyleChildPageTabs(m_tabs);
    layout->addWidget(m_tabs, 1);
    // 项目与监控页沿用各自的紧凑状态区；完整采集状态留在开始面板和会话详情。
    const auto refreshProject = [this](const QString& manifest, const QString& projectId) {
        requestProjectRefresh(manifest, projectId); // 登记事件在备注或读取在途时同样保留。
    };
    m_overview->liveSampleRegistered = refreshProject;
    m_breakpoints->projectDefinitionsSaved = refreshProject;

    // 起始入口只属于项目页；已有项目时保留紧凑切换入口，监控仍须显式开始。
    connect(m_create, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::chooseNewProject);
    connect(m_createAnother, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::chooseNewProject);
    connect(m_switchProject, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::chooseProject);
    connect(m_newScan, &QPushButton::clicked, this, [this]() {
        if (m_newScan->isEnabled())
        {
            m_tabs->setCurrentWidget(m_overview);
            m_overview->focusScanTarget();
        }
    });
    connect(m_open, &QPushButton::clicked, this, [this]() {
        chooseProject();
    });
    connect(m_retry, &QPushButton::clicked, this, [this]() {
        openProject(m_requestedPath, m_requestedCreate); // 上次是新建就重试新建，是打开就重试打开。
    });
    // 页内进度：项目已读条数与采样读取步骤，回调只在 UI 线程更新进度行。
    m_projectRead->setProgressCallback([this](const ks::ui::AsyncProgress& progress) {
        m_progress->setProgress(progress);
    });
    m_sampleRead->setProgressCallback([this](const ks::ui::AsyncProgress& progress) {
        m_sampleProgress->setProgress(progress);
    });
    m_sampleProgress->setCancelHandler([this]() {
        cancelSampleRead();
    });
    updateStatus();
    updateSampleClues();
}

// 先阻断回投，再让 QWidget 销毁控件，后台不借用本页任何对象。
BehaviorAnalysisWorkspace::~BehaviorAnalysisWorkspace()
{
    m_projectRead->close();
    m_sampleRead->close();
    m_noteSave->close();
}

// 统一处理语言变化，保持已选采样及当前项目快照。
void BehaviorAnalysisWorkspace::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_catalog)
    {
        m_catalog->retranslate();
        updateStatus();
        updateSampleClues();
    }
}

// 项目页：无项目时只显示打开/新建入口；打开后顶部是项目级动作，下方是采样操作行与列表。
QWidget* BehaviorAnalysisWorkspace::createProjectBrowser()
{
    auto* page = new QWidget(m_tabs); // 项目页实际导航目标。
    auto* layout = new QVBoxLayout(page); // 起始区收起后，目录占据剩余空间。
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(6);
    m_projectStart = new QWidget(page);
    m_projectStart->setObjectName(QStringLiteral("behavior_analysis_project_start"));
    ks::ui::StylePrimaryToolbar(m_projectStart);
    auto* startActions = new ks::ui::FlowLayout(m_projectStart, 8, 8, 6); // 两个明确入口在窄窗自然换行。
    m_open = new QPushButton(m_projectStart);
    m_open->setObjectName(QStringLiteral("behavior_analysis_open_project"));
    ks::ui::SetThemeButtonIcon(m_open, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    m_create = new QPushButton(m_projectStart);
    m_create->setObjectName(QStringLiteral("behavior_analysis_create_project"));
    ks::ui::SetThemeButtonIcon(m_create, QIcon(QStringLiteral(":/Icon/codeeditor_new.svg")));
    ks::ui::ApplyFlatButtonTheme(m_create, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    startActions->addWidget(m_create);
    startActions->addWidget(m_open);
    ks::ui::NormalizeToolbarLayout(startActions);
    layout->addWidget(m_projectStart);

    // 状态行：加载、失败或空目录；“重新读取”只在失败或取消后出现。
    auto* feedback = new QWidget(page);
    auto* feedbackLayout = new QHBoxLayout(feedback);
    feedbackLayout->setContentsMargins(0, 0, 0, 0);
    feedbackLayout->setSpacing(8);
    m_status = StatusLabel(feedback); // 加载、保存失败或成功空目录保留原位恢复提示。
    feedbackLayout->addWidget(m_status, 1);
    m_retry = new QPushButton(feedback); // 失败后重做上一次的新建或打开。
    ks::ui::SetThemeButtonIcon(m_retry, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    feedbackLayout->addWidget(m_retry);
    ks::ui::NormalizeToolbarRow(feedbackLayout);
    layout->addWidget(feedback);
    m_progress = new ks::ui::InlineProgressStrip(page); // 读取项目时显示已读条数，可取消。
    layout->addWidget(m_progress);

    m_catalogPanel = new QWidget(page); // 已打开项目的全部目录内容，起始空态不显示空表冒充结果。
    auto* catalogLayout = new QVBoxLayout(m_catalogPanel);
    catalogLayout->setContentsMargins(0, 0, 0, 0);
    catalogLayout->setSpacing(6);
    layout->addWidget(m_catalogPanel, 1);

    // 项目页头：项目标题 + 打开/新建（图标）+ 开始监控（主动作），只作用于整个项目。
    auto* header = new QWidget(m_catalogPanel);
    auto* headerLayout = new QHBoxLayout(header);
    headerLayout->setContentsMargins(8, 8, 8, 8); // 工具带底面内留白与原项目工具带一致。
    headerLayout->setSpacing(8);
    ks::ui::StylePrimaryToolbar(header);
    m_source = StatusLabel(header); // 项目标题；完整清单路径放在悬停提示。
    headerLayout->addWidget(m_source, 1);
    m_switchProject = new QPushButton(header);
    m_createAnother = new QPushButton(header);
    for (auto* button : {m_switchProject, m_createAnother})
    {
        KswordTheme::ApplyStandardIconButtonMetrics(button);
        headerLayout->addWidget(button);
    }
    m_switchProject->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_open_project"));
    m_createAnother->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_create_project"));
    ks::ui::SetThemeButtonIcon(m_switchProject, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    ks::ui::SetThemeButtonIcon(m_createAnother, QIcon(QStringLiteral(":/Icon/codeeditor_new.svg")));
    m_newScan = new QPushButton(header);
    m_newScan->setObjectName(QStringLiteral("behavior_analysis_new_scan"));
    ks::ui::ApplyFlatButtonTheme(m_newScan, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    ks::ui::SetThemeButtonIcon(m_newScan, QIcon(QStringLiteral(":/Icon/process_start.svg")));
    headerLayout->addWidget(m_newScan);
    ks::ui::NormalizeToolbarRow(headerLayout);
    catalogLayout->addWidget(header);

    // 采样操作行：只作用于列表里选中的一项采样；同样的动作也在右键菜单里。
    auto* toolbar = new QWidget(m_catalogPanel);
    auto* tools = new ks::ui::FlowLayout(toolbar, 0, 8, 6); // 按可用宽度换行。
    m_sampleArchive = new QPushButton(toolbar);
    m_sampleArchive->setObjectName(QStringLiteral("behavior_analysis_sample_archive"));
    ks::ui::SetThemeButtonIcon(m_sampleArchive, QIcon(QStringLiteral(":/Icon/process_list.svg")));
    tools->addWidget(m_sampleArchive);
    m_sampleClue = new QComboBox(toolbar);
    m_sampleClue->setObjectName(QStringLiteral("behavior_analysis_sample_clue"));
    m_sampleClue->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_sampleClue->setMinimumContentsLength(23);
    m_sampleClue->hide();
    tools->addWidget(m_sampleClue);
    m_sampleReplay = new QPushButton(toolbar); // 随现有采样动作一起适配窄窗。
    m_sampleReplay->setObjectName(QStringLiteral("behavior_analysis_sample_rule_replay"));
    ks::ui::SetThemeButtonIcon(m_sampleReplay, QIcon(QStringLiteral(":/Icon/codeeditor_find.svg")));
    tools->addWidget(m_sampleReplay);
    m_sampleMemory = new QPushButton(toolbar); // 独立参数工具沿用采样读取资格，不跟随活PID。
    m_sampleMemory->setObjectName(QStringLiteral("behavior_analysis_sample_memory_payload"));
    ks::ui::SetThemeButtonIcon(m_sampleMemory, QIcon(QStringLiteral(":/Icon/behavior_analysis_memory_dump.svg")));
    tools->addWidget(m_sampleMemory);
    connect(m_sampleMemory, &QPushButton::clicked, this, [this] {
        if (!m_readingProject && sampleArchiveEligibility().enabled() && m_verifiedSample)
        {
            const SampleRequest selected = *m_verifiedSample; // 点击时冻结已核验的目录行，窗口只打开同sample。
            ShowArchivedMemoryPayloadDialog(this, selected);
        }
    });
    tools->addWidget(createSampleReportAction(toolbar)); // 导出报告：按钮与后台导出见 BehaviorAnalysisWorkspace.Pages.cpp。
    m_sampleNotes = new QPushButton(toolbar); // 项目目录中的明确备注入口，沿用现有编辑图标。
    m_sampleNotes->setObjectName(QStringLiteral("behavior_analysis_sample_notes"));
    ks::ui::SetThemeButtonIcon(m_sampleNotes, QIcon(QStringLiteral(":/Icon/rxpf_write.svg")));
    tools->addWidget(m_sampleNotes);
    connect(m_sampleNotes, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::beginSampleNotesEdit);
    m_sampleDetailsAction = new QPushButton(toolbar); // 显式详情与查看记录分别提供入口。
    m_sampleDetailsAction->setObjectName(QStringLiteral("behavior_analysis_sample_details"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_sampleDetailsAction);
    ks::ui::SetThemeButtonIcon(m_sampleDetailsAction, QIcon(QStringLiteral(":/Icon/process_details.svg")));
    tools->addWidget(m_sampleDetailsAction);
    connect(m_sampleDetailsAction, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::showSampleDetails);
    m_sampleRetry = new QPushButton(toolbar); // 只在采样读取失败后出现。
    ks::ui::SetThemeButtonIcon(m_sampleRetry, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    tools->addWidget(m_sampleRetry);
    m_noteRetry = new QPushButton(toolbar); // 单一失败草稿的重试和放弃固定在采样操作行。
    m_noteDiscard = new QPushButton(toolbar);
    tools->addWidget(m_noteRetry);
    tools->addWidget(m_noteDiscard);
    connect(m_noteRetry, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::saveSampleNotes);
    connect(m_noteDiscard, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::discardSampleNotes);
    ks::ui::NormalizeToolbarLayout(tools);
    catalogLayout->addWidget(toolbar);
    m_sampleProgress = new ks::ui::InlineProgressStrip(m_catalogPanel); // 读取所选采样的步骤与取消。
    catalogLayout->addWidget(m_sampleProgress);

    // 列表：序号、时间、名称、记录数、状态、备注；UUID、散列及配置进入同一共享字段详情。
    auto* sampleSplit = new QSplitter(m_catalogPanel); // 表格与字段详情交共享位置设置管理。
    m_samples = new ks::ui::TableActionTableView(sampleSplit);
    m_samples->setObjectName(QStringLiteral("behavior_analysis_samples"));
    m_catalog = new SampleCatalogModel(m_samples);
    m_samples->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_samples->setSelectionMode(QAbstractItemView::SingleSelection);
    m_samples->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed);
    m_samples->setAlternatingRowColors(true);
    m_samples->verticalHeader()->hide();
    m_catalogHost = ks::ui::ResultTableHost::ensure(m_samples);
    ks::ui::ResultTableCapabilities capabilities;
    capabilities.headerClickSorting = false;
    capabilities.actionBar = ks::ui::TableActionBarMode::None; // 采样操作行与右键菜单已承载动作，不增加重复操作条。
    m_catalogHost->bindModel(m_catalog, {
        {SampleCatalogModel::kOrdinalColumn, QStringLiteral("ordinal")},
        {SampleCatalogModel::kTimeColumn, QStringLiteral("createdUtc")}, // 沿用原列身份，保留用户已调整的列宽。
        {SampleCatalogModel::kTitleColumn, QStringLiteral("title")},
        {SampleCatalogModel::kRecordsColumn, QStringLiteral("records")},
        {SampleCatalogModel::kStatusColumn, QStringLiteral("status")},
        {SampleCatalogModel::kNotesColumn, QStringLiteral("notes")}}, capabilities);
    auto* header2 = m_samples->horizontalHeader(); // 前五列按内容，备注列占剩余宽度。
    for (int column = 0; column < SampleCatalogModel::kNotesColumn; ++column)
    {
        header2->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    }
    header2->setSectionResizeMode(SampleCatalogModel::kNotesColumn, QHeaderView::Stretch);
    m_samples->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_samples, &QWidget::customContextMenuRequested, this, &BehaviorAnalysisWorkspace::showSampleContextMenu);
    m_sampleFields = new ks::ui::StructuredFieldView(sampleSplit);
    sampleSplit->addWidget(m_samples);
    sampleSplit->addWidget(m_sampleFields);
    catalogLayout->addWidget(sampleSplit, 1);
    m_sampleDetailHost = ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_samples, m_sampleFields, page, sampleSplit, m_samples, m_sampleFields);
    // 自适应详情：条件满足时采样详情显示在主窗口右侧面板（标题“详情 · 行为分析项目”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_sampleFields,
        QStringLiteral("monitor.behavior.samples"),
        QStringLiteral("行为分析项目"));
    m_catalog->saveNotes = [this](const SampleSummary& sample, const QString& notes) {
        return editSampleNotes(sample, notes);
    };
    installSampleNotesDelegate(); // 模型绑定完成后跟踪原行内编辑器，登记刷新不吞尚未提交的文本。
    connect(m_samples->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
        [this](const QModelIndex&, const QModelIndex&) {
            readSelectedSample();
        });
    connect(m_samples, &QTableView::activated, this, [this](const QModelIndex& current) {
        if (current.isValid() && current.column() != SampleCatalogModel::kNotesColumn)
        {
            if (m_readingSample)
            {
                m_openArchiveAfterRead = true; // 首次双击不能因异步核验尚未完成而静默失效。
            }
            else
            {
                m_sampleArchive->click(); // 双击与键盘激活打开同一采样记录，备注列仍进入编辑。
            }
        }
    });
    connect(m_sampleRetry, &QPushButton::clicked, this, [this]() {
        if (!m_readingSample)
        {
            readSelectedSample();
        }
    });
    connect(m_samples->selectionModel(), &QItemSelectionModel::currentChanged, this,
        [this](const QModelIndex& current, const QModelIndex&) {
            if (current.column() == SampleCatalogModel::kNotesColumn)
            {
                m_showDetailsAfterRead = false; // 用户转到备注编辑时，不让排队的详情窗口抢走输入焦点。
                m_openArchiveAfterRead = false; // 同一行转入备注编辑也撤销迟到记录导航。
            }
        });
    connect(m_sampleArchive, &QPushButton::clicked, this, [this]() {
        // 显式请求以此刻选中的项目与采样为准。活动操作的真实状态在监控与事件页可查看。
        if (sampleArchiveEligibility().enabled())
        {
            const SampleRequest selected{m_project.manifestPath, m_project.id, m_selected}; // 此刻的冻结采样。
            const int choice = m_sampleClue->currentIndex(); // 首项定位最新线索，后续项使用明确的原始坐标。
            const SampleSensitiveClue* clue = nullptr; // 无已核验证据时仅打开采样。
            if (!m_sampleAnalysisIssue && !m_displayedClues.isEmpty())
            {
                clue = choice > 0 && choice <= m_displayedClues.size()
                    ? &m_displayedClues.at(choice - 1) : &m_displayedClues.constLast();
            }
            if (m_overview->openSampleArchive(selected, clue))
            {
                m_tabs->setCurrentWidget(m_overview);
            }
        }
    });
    connect(m_sampleReplay, &QPushButton::clicked, this, [this]() {
        // 与查看记录复用选区校验；规则页重新打开同一冻结采样验证实际归档。
        if (!m_readingProject && !m_rulesBusy && sampleArchiveEligibility().enabled())
        {
            const SampleRequest selected = *m_verifiedSample; // 点击时冻结此前通过校验的目录行。
            if (m_replaySamplePresets(selected))
            {
                m_tabs->setCurrentWidget(m_rulesPage);
            }
        }
    });
    return page;
}

// 显示新建对话框（选择父文件夹 + 输入名称）；同名文件夹在对话框里直接提示，确认后后台创建。
void BehaviorAnalysisWorkspace::chooseNewProject()
{
    if (m_readingProject || m_noteEdit || m_noteEditor)
    {
        return;
    }
    const QString base = m_project.manifestPath.isEmpty() ? QDir::homePath() :
        QFileInfo(QFileInfo(m_project.manifestPath).absolutePath()).absolutePath(); // 当前项目的上一级目录。
    const QString manifest = ChooseNewBehaviorProject(this, base); // 取消时为空。
    if (!manifest.isEmpty())
    {
        openProject(manifest, true);
    }
}

// 打开原生只读文件选择器；取消选择不会替换当前项目。
void BehaviorAnalysisWorkspace::chooseProject()
{
    if (m_readingProject || m_noteEdit || m_noteEditor)
    {
        return; // 行内文本和未保存备注保持原项目身份，结束编辑并处理草稿后才能切换项目。
    }
    const QString path = QFileDialog::getOpenFileName(this,
        sourceText(QStringLiteral("打开行为分析项目")), m_requestedPath,
        sourceText(QStringLiteral("行为分析项目 (project.ksaproj)")), nullptr, QFileDialog::ReadOnly);
    if (!path.isEmpty())
    {
        openProject(path);
    }
}

// 选择已存在的清单，或先原子提交新清单再读取。同一任务返回结果和失败位置。
void BehaviorAnalysisWorkspace::openProject(const QString& path, bool create)
{
    if (path.isEmpty() || m_noteEdit || m_noteEditor)
    {
        return;
    }
    m_projectRefreshPending = false; // 本次读取消费此前登记；读取期间到达的新登记仍独立排队。
    m_requestedPath = path;
    m_requestedCreate = create; // 失败后的“重新读取”沿用同一动作。
    m_readingProject = true;
    m_creatingProject = create;
    m_projectCanceled = false;
    m_projectProblem = {};
    // 页内进度：新建写入阶段不可取消，只在读取阶段提供取消按钮。
    m_progress->setCancelHandler(create ? std::function<void()>() : std::function<void()>([this]() { cancelProjectRead(); }));
    m_progress->start(create ? sourceText(QStringLiteral("正在创建项目…")) : sourceText(QStringLiteral("正在读取项目…")));
    updateStatus();
    const auto accepted = m_projectRead->submit<QString, ProjectSnapshot>(path, // 零表示未受理任务。
        [create](const QString& selected, const ks::ui::AsyncOperationToken& token) {
            const auto canceled = [&token]() { return token.isCanceled(); }; // 项目工作拥有唯一代次。
            const auto progress = [&token](qint64 done, qint64 total) {
                token.reportProgress(done, total, QStringLiteral("正在读取采样目录")); // 阶段文字在 UI 线程翻译。
            };
            return create ? CreateProjectCatalog(selected, canceled, progress)
                : ReadProjectCatalog(selected, canceled, progress);
        },
        [this](const ProjectSnapshot& snapshot, quint64 generation) {
            const auto commit = ks::ui::ResultTableHost::submitGroup(this, QStringLiteral("behavior_analysis_catalog"),
                {m_catalogHost}, [this, snapshot, generation]() {
                    if (m_projectRead->isCurrent(generation))
                    {
                        applyProject(snapshot);
                    }
                    m_projectRead->completeDeferred(generation);
                });
            // 拒绝提交时保留已显示的目录，并结束本次读取的可见状态。
            if (commit == ks::ui::UiCommitSubmission::Rejected)
            {
                m_readingProject = false;
                m_creatingProject = false;
                m_progress->finish();
                m_projectProblem = {ReadStatus::Unavailable, QStringLiteral("project.ksaproj")};
                updateStatus();
                refreshProjectWhenIdle();
            }
            return commit != ks::ui::UiCommitSubmission::Deferred;
        },
        [this](std::exception_ptr) {
            m_readingProject = false;
            m_creatingProject = false;
            m_progress->finish();
            m_projectProblem = {ReadStatus::Unavailable, m_requestedPath};
            updateStatus();
            refreshProjectWhenIdle();
        });
    if (!accepted)
    {
        m_readingProject = false;
        m_creatingProject = false;
        m_progress->finish();
        m_projectProblem = {ReadStatus::Unavailable, path};
        updateStatus();
        refreshProjectWhenIdle();
    }
}

// 用户取消读取：保留已显示的项目，新建写入阶段不受理取消。
void BehaviorAnalysisWorkspace::cancelProjectRead()
{
    if (m_creatingProject || !m_readingProject)
    {
        return;
    }
    m_projectRead->cancel();
    m_readingProject = false;
    m_projectCanceled = true;
    m_progress->finish();
    updateStatus();
}

// 输入登记回执的清单和项目ID；只为仍在查看的同一项目合并一次刷新，不切换用户导航。
void BehaviorAnalysisWorkspace::requestProjectRefresh(const QString& manifest, const QString& projectId)
{
    if (m_projectCanceled || m_project.id != projectId || m_project.manifestPath != manifest || m_requestedPath != manifest)
    {
        return;
    }
    m_projectRefreshPending = true;
    refreshProjectWhenIdle();
}

// 无输入；排队到当前异步回执提交之后再读取，避免重入同一个AsyncOperation。
void BehaviorAnalysisWorkspace::refreshProjectWhenIdle()
{
    if (!m_projectRefreshPending || m_readingProject || m_noteEdit || m_noteEditor || m_projectCanceled)
    {
        return;
    }
    QMetaObject::invokeMethod(this, [this]() {
        // 排队期间用户可能开始编辑或切换项目；仍按当前项目身份决定是否消费请求。
        if (m_projectRefreshPending && !m_readingProject && !m_noteEdit && !m_noteEditor && !m_projectCanceled &&
            m_requestedPath == m_project.manifestPath)
        {
            m_projectRefreshPending = false;
            openProject(m_project.manifestPath);
        }
    }, Qt::QueuedConnection);
}

// 仅在读取成功后替换目录。同项目刷新使用稳定 UUID 恢复选择。
void BehaviorAnalysisWorkspace::applyProject(const ProjectSnapshot& snapshot)
{
    m_readingProject = false;
    m_creatingProject = false;
    m_progress->finish();
    m_projectProblem = snapshot.problem;
    if (snapshot.created)
    {
        m_requestedCreate = false; // 文件夹已建成：之后的重试改为打开，避免“文件夹已存在”。
    }
    if (snapshot.problem.status != ReadStatus::Ready)
    {
        updateStatus();
        refreshProjectWhenIdle();
        return;
    }
    // 同一项目以项目与清单路径共同识别；目录重建后只读一次所选采样。
    const bool sameProject = snapshot.id == m_project.id && snapshot.manifestPath == m_project.manifestPath;
    const auto oldId = sameProject ? m_selected.id : QString(); // 尝试恢复的目录 UUID。
    if (!sameProject)
    {
        m_selected = {};
        m_hasVerifiedSample = false;
        m_verifiedSample.reset();
        m_sampleDetails = {};
        m_sampleAnalysis.reset();
        m_sampleAnalysisIssue.reset();
    }
    m_project = snapshot;
    m_breakpoints->setProjectContext(m_project);
    publishProjectContext(); // 进程集合、执行组、网络流量页读取同一项目作为默认值。
    {
        // 目录提交只恢复选择，不把程序恢复选区当成一次用户点击弹出详情。
        const QSignalBlocker selectionBlock(m_samples->selectionModel());
        m_catalog->replaceRows(snapshot.samples);
        for (qsizetype row = 0; !oldId.isEmpty() && row < snapshot.samples.size(); ++row)
        {
            if (snapshot.samples.at(row).id == oldId)
            {
                m_samples->selectionModel()->setCurrentIndex(m_catalog->index(static_cast<int>(row), 0),
                    QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
                break;
            }
        }
    }
    readSelectedSample(); // 同一项目刷新也重新核验原选中采样，保持结果身份明确。
    updateStatus();
    refreshProjectWhenIdle();
}

// 任何新选择使已排队旧详情失效；后台只使用冻结的项目及采样身份。
void BehaviorAnalysisWorkspace::readSelectedSample()
{
    m_sampleRead->cancel();
    m_sampleProgress->finish();
    m_showDetailsAfterRead = false; // 新选区不继承上一行尚未兑现的详情打开请求。
    m_openArchiveAfterRead = false; // 不将上一采样的双击请求转移到新选区。
    const auto* row = m_catalog->sampleAt(m_samples->currentIndex().row()); // 新请求绑定的目录行。
    // 同项目、同采样及同描述散列才可沿用旧配置；不同结果不进入当前文档。
    if (!row || row->id != m_selected.id || row->descriptionHash != m_selected.descriptionHash)
    {
        m_sampleDetails = {};
        m_hasVerifiedSample = false;
        m_verifiedSample.reset();
        m_sampleAnalysis.reset();
        m_sampleAnalysisIssue.reset();
    }
    m_selected = row ? *row : SampleSummary{};
    m_sampleProblem = {};
    m_readingSample = row != nullptr;
    updateStatus();
    updateSampleClues();
    if (!row)
    {
        return;
    }

    struct SelectedSampleResult
    {
        SampleDetails details; // 选中目录行的描述与冻结配置。
        std::optional<ArchivedSampleAnalysis> analysis; // 通过身份核验后读取的归档预览。
    };
    const SampleRequest request{m_project.manifestPath, m_project.id, m_selected}; // 同一请求绑定两种只读结果。
    m_sampleProgress->start(sourceText(QStringLiteral("正在读取采样…")), 2);
    m_sampleRead->submit<SampleRequest, SelectedSampleResult>(request,
        [](const SampleRequest& selected, const ks::ui::AsyncOperationToken& token) {
            const auto canceled = [&token]() { return token.isCanceled(); }; // 两步共用代次和取消门禁。
            SelectedSampleResult result; // 先核验目录行，再接触其归档。
            token.reportProgress(0, 2, QStringLiteral("正在核对采样文件"), 0, 2);
            result.details = ReadSampleDetails(selected, canceled);
            if (result.details.problem.status == ReadStatus::Ready && !canceled())
            {
                token.reportProgress(1, 2, QStringLiteral("正在读取采样记录"), 1, 2);
                result.analysis = ReadArchivedSampleAnalysis(selected, canceled);
            }
            return result;
        },
        [this, request](const SelectedSampleResult& result, quint64) {
            m_readingSample = false;
            m_sampleProgress->finish();
            m_sampleProblem = result.details.problem;
            // 本次失败单独显示，最后验证成功的同一采样配置仍可查看。
            if (result.details.problem.status == ReadStatus::Ready)
            {
                m_sampleDetails = result.details;
                m_hasVerifiedSample = true;
                m_verifiedSample = request;
            }
            // 读取质量下降时保留同一样本的旧分类和其真实水位，另记本次状态。
            if (result.analysis)
            {
                const auto& analysis = *result.analysis; // 本次后台回执。
                const bool keepPrior = m_sampleAnalysis && m_sampleAnalysis->verified &&
                    (!analysis.verified || analysis.lastSegment < m_sampleAnalysis->lastSegment ||
                        (m_sampleAnalysis->end == SegmentEnd::Complete && analysis.end != SegmentEnd::Complete));
                if (keepPrior)
                {
                    m_sampleAnalysisIssue = analysis;
                }
                else
                {
                    m_sampleAnalysis = analysis;
                    m_sampleAnalysisIssue.reset();
                }
            }
            publishSampleReadSummary(); // 列表的记录数和状态两列跟随本次读取结果。
            updateStatus();
            updateSampleClues();
            if (std::exchange(m_showDetailsAfterRead, false))
            {
                showSampleDetails(); // 回执仍由原异步代次核对，不弹出已切换采样的旧结果。
            }
            if (std::exchange(m_openArchiveAfterRead, false) && sampleArchiveEligibility().enabled())
            {
                m_sampleArchive->click(); // 只消费同一代已核验结果，不绕过正式归档资格。
            }
            return true;
        },
        [this](std::exception_ptr) {
            m_readingSample = false;
            m_sampleProgress->finish();
            m_openArchiveAfterRead = false; // 读失败由原位诊断及重试恢复，不保留迟到导航请求。
            m_sampleProblem = {ReadStatus::Unavailable, QStringLiteral("sample.json")};
            publishSampleReadSummary();
            updateStatus();
            updateSampleClues();
            if (std::exchange(m_showDetailsAfterRead, false))
            {
                showSampleDetails(); // 失败详情同样保留选中身份、错误与重试所需上下文。
            }
        });
}

// 用户取消采样读取：保留上次已确认的详情，状态显示“已取消读取”并提供重新读取。
void BehaviorAnalysisWorkspace::cancelSampleRead()
{
    if (!m_readingSample)
    {
        return;
    }
    m_sampleRead->cancel();
    m_readingSample = false;
    m_showDetailsAfterRead = false;
    m_openArchiveAfterRead = false;
    m_sampleProblem = {ReadStatus::Canceled, QStringLiteral("sample.json")};
    m_sampleProgress->finish();
    updateStatus();
    updateSampleClues();
}

void BehaviorAnalysisWorkspace::showSampleDetails()
{
    if (m_selected.id.isEmpty())
    {
        return;
    }
    if (m_readingSample)
    {
        m_showDetailsAfterRead = true; // 不创建加载占位窗口，等当前冻结请求的真实回执。
        return;
    }
    // 只发布规范文档；表格点击与全局位置设置决定右侧、下方、行内或浮动显示。
    m_sampleFields->setDocument(sampleDocument());
    m_sampleDetailHost->showDetailsForIndex(m_samples->currentIndex());
}

// 将当前选区与实际读回的请求比较。返回值同时供按钮状态和点击守卫使用。
ToolbarActionEligibility BehaviorAnalysisWorkspace::sampleArchiveEligibility() const
{
    ToolbarArchiveState state; // 只读投影，不构造新的采样或归档对象。
    state.manifestPath = m_project.manifestPath;
    state.selection = {{m_project.id, m_selected.id}, m_selected.descriptionHash};
    state.readingSample = m_readingSample;
    state.sampleReadFailed = m_sampleProblem.status != ReadStatus::Ready;
    if (m_verifiedSample && m_verifiedSample->manifestPath == state.manifestPath)
    {
        const auto& verified = *m_verifiedSample; // 由异步回执确认的请求身份。
        state.verifiedSample = ToolbarArchiveSample{{verified.projectId, verified.sample.id}, verified.sample.descriptionHash};
    }
    return EvaluateToolbarArchiveLocation(state);
}

// 工具带沿用采样读取资格，启用提示说明这次动作的真实输入和输出。
void BehaviorAnalysisWorkspace::updateSampleReplayAction()
{
    const auto archive = sampleArchiveEligibility(); // 同一轮目录读取确认的采样资格。
    const bool enabled = archive.enabled() && !m_readingProject && !m_rulesBusy; // 实际提交门禁。
    m_sampleDetailsAction->setAccessibleName(sourceText(QStringLiteral("采样详情")));
    m_sampleDetailsAction->setToolTip(sourceText(QStringLiteral("在详情区显示所选采样的名称、配置和技术信息。")));
    m_sampleDetailsAction->setEnabled(!m_selected.id.isEmpty()); // 读失败时仍可核对身份和失败诊断。
    m_sampleReplay->setText(sourceText(QStringLiteral("用规则分析")));
    m_sampleReplay->setEnabled(enabled);
    m_sampleReplay->setToolTip(enabled
        ? sourceText(QStringLiteral("用当前规则重新检查所选采样，结果显示在行为规则页。"))
        : m_rulesBusy ? sourceText(QStringLiteral("请等待当前规则分析完成。"))
        : m_readingProject ? sourceText(QStringLiteral("请等待项目读取完成。"))
        : archive.reason == ToolbarDisabledReason::SampleReadInProgress ? sourceText(QStringLiteral("正在读取采样…"))
        : archive.reason == ToolbarDisabledReason::SampleReadFailed ? DescribeSampleProblem(m_sampleProblem)
        : sourceText(QStringLiteral("请先在列表中选择一项采样。")));
    refreshSampleReportAction();
}

// 并列更新操作进度、真实发布身份和采样的可用性。
void BehaviorAnalysisWorkspace::updateStatus()
{
    using ks::ui::StatusRole;
    const bool hasProject = !m_project.id.isEmpty();
    const bool canChangeProject = !m_readingProject && !m_noteEdit && !m_noteEditor; // 行内编辑及未保存备注结束后再切换项目。
    m_projectStart->setVisible(!hasProject);
    m_catalogPanel->setVisible(hasProject);
    // 项目级动作：新建、打开、开始监控。
    m_create->setText(sourceText(QStringLiteral("新建项目")));
    m_create->setToolTip(sourceText(QStringLiteral("选择保存位置并命名，之后的监控都保存在这个项目里。")));
    m_create->setEnabled(canChangeProject);
    m_open->setText(sourceText(QStringLiteral("打开项目")));
    m_open->setToolTip(sourceText(QStringLiteral("选择已有项目里的 project.ksaproj，只读载入。")));
    m_open->setEnabled(canChangeProject);
    const QString editingHint = sourceText(QStringLiteral("请先保存或放弃正在编辑的备注。")); // 编辑中不能切换项目的原因。
    m_switchProject->setAccessibleName(sourceText(QStringLiteral("打开项目")));
    m_switchProject->setToolTip(canChangeProject || m_readingProject
        ? sourceText(QStringLiteral("打开其它项目；当前项目已保存的采样不受影响。")) : editingHint);
    m_switchProject->setEnabled(canChangeProject);
    m_createAnother->setAccessibleName(sourceText(QStringLiteral("新建项目")));
    m_createAnother->setToolTip(canChangeProject || m_readingProject ? m_create->toolTip() : editingHint);
    m_createAnother->setEnabled(canChangeProject);
    m_newScan->setText(sourceText(QStringLiteral("开始监控")));
    m_newScan->setEnabled(hasProject && !m_readingProject);
    m_newScan->setToolTip(hasProject
        ? sourceText(QStringLiteral("转到监控与事件页选择目标，新采样保存到当前项目。"))
        : sourceText(QStringLiteral("请先新建或打开项目。")));
    // “重新读取”只在失败或取消后出现，并沿用上一次的新建或打开。
    const bool readFailed = !m_readingProject && !m_requestedPath.isEmpty()
        && (m_projectCanceled || m_projectProblem.status != ReadStatus::Ready);
    m_retry->setText(m_requestedCreate ? sourceText(QStringLiteral("重试新建")) : sourceText(QStringLiteral("重新读取")));
    m_retry->setToolTip(m_requestedCreate
        ? sourceText(QStringLiteral("再次在 %1 新建项目。")).arg(QDir::toNativeSeparators(QFileInfo(m_requestedPath).absolutePath()))
        : sourceText(QStringLiteral("重新读取 %1。")).arg(QDir::toNativeSeparators(m_requestedPath)));
    m_retry->setEnabled(canChangeProject);
    m_retry->setVisible(readFailed);
    m_noteRetry->setText(sourceText(QStringLiteral("重试保存备注")));
    m_noteRetry->setToolTip(sourceText(QStringLiteral("把保留的备注草稿保存到原采样。")));
    m_noteDiscard->setText(sourceText(QStringLiteral("放弃备注修改")));
    m_noteDiscard->setToolTip(sourceText(QStringLiteral("放弃没有保存的备注，重新读取项目里已保存的内容。")));
    m_noteRetry->setVisible(m_noteEdit.has_value() && !m_savingNote);
    m_noteDiscard->setVisible(m_noteEdit.has_value() && !m_savingNote);
    // 采样级动作：读取失败时才显示“重新读取采样”。
    m_sampleRetry->setText(sourceText(QStringLiteral("重新读取采样")));
    m_sampleRetry->setToolTip(sourceText(QStringLiteral("重新读取所选采样的记录和配置。")));
    m_sampleRetry->setVisible(!m_selected.id.isEmpty() && !m_readingSample && m_sampleProblem.status != ReadStatus::Ready);
    m_sampleRetry->setEnabled(!m_selected.id.isEmpty());
    const QModelIndex note = m_catalog->index(m_samples->currentIndex().row(), SampleCatalogModel::kNotesColumn); // 编辑资格与实际入口共用模型判断。
    m_sampleNotes->setText(sourceText(QStringLiteral("编辑备注")));
    m_sampleNotes->setEnabled(!m_readingProject && !m_savingNote && note.isValid()
        && (m_catalog->flags(note) & Qt::ItemIsEditable));
    m_sampleNotes->setToolTip(m_sampleNotes->isEnabled()
        ? sourceText(QStringLiteral("编辑所选采样的备注；Enter 保存，Esc 取消。"))
        : m_noteEdit ? sourceText(QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"))
        : sourceText(QStringLiteral("请先在列表中选择一项采样。")));
    m_sampleArchive->setText(sourceText(QStringLiteral("查看记录")));
    const auto archive = sampleArchiveEligibility(); // 由同一冻结身份和读取回执决定是否可打开。
    m_sampleArchive->setEnabled(archive.enabled());
    const QString archiveHint = archive.reason == ToolbarDisabledReason::SampleReadInProgress
        ? sourceText(QStringLiteral("正在读取采样…"))
        : archive.reason == ToolbarDisabledReason::SampleReadFailed ? DescribeSampleProblem(m_sampleProblem)
        : sourceText(QStringLiteral("请先在列表中选择一项采样。")); // 禁用提示使用真实回执或当前依赖。
    m_sampleArchive->setToolTip(archive.enabled()
        ? sourceText(QStringLiteral("在监控与事件页查看所选采样的全部记录。")) : archiveHint);
    m_sampleMemory->setText(sourceText(QStringLiteral("内存载荷")));
    m_sampleMemory->setEnabled(archive.enabled() && !m_readingProject);
    m_sampleMemory->setToolTip(m_sampleMemory->isEnabled()
        ? sourceText(QStringLiteral("查看所选采样保存的进程内存片段，可导出原始字节。"))
        : archiveHint);
    updateSampleReplayAction();
    m_source->setVisible(hasProject);
    m_source->setText(hasProject ? sourceText(QStringLiteral("项目：%1")).arg(m_project.title) : QString());
    m_source->setToolTip(QDir::toNativeSeparators(m_project.manifestPath)); // 长路径不挤占列表高度，用户仍可悬停核对真实来源。

    // 加载、取消、加载失败、有效空目录与成功目录使用独立提示。
    StatusRole role = StatusRole::Idle;
    QString message;
    const auto scope = m_requestedCreate ? ProjectProblemScope::CreateProject : ProjectProblemScope::OpenProject;
    if (m_noteEdit)
    {
        const auto row = std::find_if(m_project.samples.cbegin(), m_project.samples.cend(), [this](const auto& sample) {
            return sample.id == m_noteEdit->target.sample.id;
        }); // 失败提示标出原采样序号，不以后来切换的列表选区代表保存对象。
        const auto ordinal = row == m_project.samples.cend() ? 0 : std::distance(m_project.samples.cbegin(), row) + 1;
        message = (m_savingNote ? sourceText(QStringLiteral("正在保存第 %1 项采样的备注…"))
            : sourceText(QStringLiteral("第 %1 项采样的备注尚未保存。%2")))
            .arg(ordinal);
        if (!m_savingNote)
        {
            message = message.arg(m_noteProblem);
        }
        role = m_savingNote ? StatusRole::Info : StatusRole::Error;
    }
    else if (m_readingProject)
    {
        message = (m_creatingProject ? sourceText(QStringLiteral("正在创建项目：%1"))
            : sourceText(QStringLiteral("正在读取项目：%1"))).arg(QDir::toNativeSeparators(m_requestedPath));
        role = StatusRole::Info;
    }
    else if (m_projectCanceled)
    {
        message = sourceText(QStringLiteral("已取消读取，当前显示的仍是之前的项目。"));
    }
    else if (m_projectProblem.status != ReadStatus::Ready)
    {
        message = (m_requestedCreate ? sourceText(QStringLiteral("新建项目失败：%1"))
            : sourceText(QStringLiteral("打开项目失败：%1"))).arg(DescribeProjectProblem(m_projectProblem, scope));
        role = StatusRole::Error;
    }
    else if (!hasProject)
    {
        message = sourceText(QStringLiteral("新建一个项目开始监控，或打开已有项目查看历次采样。"));
    }
    else if (m_project.samples.isEmpty())
    {
        message = sourceText(QStringLiteral("项目里还没有采样。点“开始监控”记录第一次。"));
        role = StatusRole::Success;
    }
    else
    {
        message = sourceText(QStringLiteral("共 %1 项采样。选中一项查看详情，双击查看记录。"))
            .arg(static_cast<qlonglong>(m_project.samples.size()));
        role = StatusRole::Success;
    }
    m_status->setText(message);
    ks::ui::ApplyStatusRole(m_status, role);

    // 采样创建描述与归档回执分别呈现。
    QString eventState = sourceText(QStringLiteral("在项目页选择一项采样后点“查看记录”。"));
    if (m_readingSample)
    {
        eventState = sourceText(QStringLiteral("正在读取采样…"));
    }
    else if (m_sampleProblem.status != ReadStatus::Ready)
    {
        eventState = DescribeSampleProblem(m_sampleProblem);
    }
    m_overview->setProjectContext(m_project, m_selected.id, eventState);
    m_sampleFields->setDocument(sampleDocument()); // 选择、读回、备注及语言变化统一发布同一字段源。
}
}

// 由监控的真实导航激活一次；共享首帧准备延后至子控件全部挂载。
void MonitorDock::ensureBehaviorAnalysisTabInitialized()
{
    if (!m_behaviorAnalysisPage || m_behaviorAnalysisWidget)
    {
        return;
    }
    const ks::ui::ScopedWidgetThemePreparation preparation(m_behaviorAnalysisPage);
    auto* layout = new QVBoxLayout(m_behaviorAnalysisPage);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    m_behaviorAnalysisWidget = new ks::behavior_analysis::BehaviorAnalysisWorkspace(m_behaviorAnalysisPage);
    layout->addWidget(m_behaviorAnalysisWidget);
}
