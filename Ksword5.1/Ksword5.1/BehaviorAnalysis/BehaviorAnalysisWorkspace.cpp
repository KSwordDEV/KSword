#include "BehaviorAnalysisWorkspace.h"
#include "ArchivedMemoryPayloadDialog.h"
#include "BehaviorAnalysisBreakpointPage.h"
#include "BehaviorAnalysisBreakpointWorkspace.h"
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

    // 把后台的文件级问题映射到当前语言，可用同一入口重试。
    QString DescribeProblem(const ReadProblem& problem)
    {
        switch (problem.status)
        {
        case ReadStatus::Unavailable:
            return sourceText(QStringLiteral("无法读取文件：%1")).arg(problem.relativeFile);
        case ReadStatus::Invalid:
            return sourceText(QStringLiteral("文件内容或校验值无效：%1")).arg(problem.relativeFile);
        case ReadStatus::Unsupported:
            return sourceText(QStringLiteral("不支持此文件版本或类型：%1")).arg(problem.relativeFile);
        default:
            return {};
        }
    }
}

// 构建页根、项目工具带及真实子页，首次打开保持空闲。
BehaviorAnalysisWorkspace::BehaviorAnalysisWorkspace(QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this); // 共享页框内的纵向工作区。
    layout->setSpacing(6);
    ks::ui::StyleWorkspaceContentFrame(this);
    m_projectRead = new ks::ui::AsyncOperation(this);
    m_sampleRead = new ks::ui::AsyncOperation(this);
    m_noteSave = new ks::ui::AsyncOperation(this); // 备注保存独立于目录与详情的只读任务。

    // 总览与编辑器共用正式导航。各页保留自己的选择和草稿。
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
    ks::monitor::AddMonitorNavigationTab(m_tabs, createProjectBrowser(), QString::fromLatin1(ks::monitor::BehaviorAnalysisSamplesId));
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_overview, QString::fromLatin1(ks::monitor::BehaviorAnalysisOverviewId));
    // 用户定义和实时写入/执行控制共用一个参数骨架，不再创建独立集合页或网络页。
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
    // 行为规则排在断点编辑之后，网络和ETW继续由现有同采样来源进入统一事件列表。
    m_rulesPage = CreateBehaviorRulesPage(m_tabs, m_replaySamplePresets, [this](bool busy)
    {
        m_rulesBusy = busy;
        updateSampleReplayAction();
    });
    ks::monitor::AddMonitorNavigationTab(m_tabs, m_rulesPage, QString::fromLatin1(ks::monitor::BehaviorAnalysisRulesId));
    m_overview->activateOverview = [this]() {
        // 浮窗请求受理后切回共用结果页，保留其它页的草稿与选择。
        m_tabs->setCurrentWidget(m_overview);
    };
    ks::ui::StyleChildPageTabs(m_tabs);
    layout->addWidget(m_tabs, 1);
    // 项目与总览沿用各自的紧凑状态区；完整采集状态留在原启动/追加面板及回执详情。
    // 工作台不再镜像同一长篇summary，切换其它页签也不额外挤占结果和草稿空间。
    const auto refreshProject = [this](const QString& manifest, const QString& projectId) {
        requestProjectRefresh(manifest, projectId); // 登记事件在备注或读取在途时同样保留。
    };
    m_overview->liveSampleRegistered = refreshProject;
    m_breakpoints->projectDefinitionsSaved = refreshProject;

    // 起始入口只属于项目页；已有项目时保留紧凑切换入口，扫描仍须显式启动。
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
        openProject(m_requestedPath);
    });
    connect(m_cancel, &QPushButton::clicked, this, [this]() {
        if (m_creatingProject)
        {
            return;
        }
        m_projectRead->cancel();
        m_readingProject = false;
        m_projectCanceled = true;
        updateStatus();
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

// 项目入口与目录各有独立显隐边界，详情位置由共享详情布局负责。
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
    startActions->addWidget(m_open);
    startActions->addWidget(m_create);
    ks::ui::NormalizeToolbarLayout(startActions);
    layout->addWidget(m_projectStart);
    auto* feedback = new QWidget(page); // 无项目时也能取消读取或重试失败请求。
    auto* feedbackLayout = new QHBoxLayout(feedback);
    feedbackLayout->setContentsMargins(0, 0, 0, 0);
    feedbackLayout->setSpacing(8);
    m_status = StatusLabel(feedback); // 加载、保存失败或成功空目录保留原位恢复提示。
    feedbackLayout->addWidget(m_status, 1);
    m_retry = new QPushButton(feedback);
    m_cancel = new QPushButton(feedback);
    for (auto* button : {m_retry, m_cancel})
    {
        KswordTheme::ApplyStandardIconButtonMetrics(button);
        feedbackLayout->addWidget(button);
    }
    ks::ui::SetThemeButtonIcon(m_retry, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    ks::ui::SetThemeButtonIcon(m_cancel, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
    ks::ui::NormalizeToolbarRow(feedbackLayout);
    layout->addWidget(feedback);

    m_catalogPanel = new QWidget(page); // 已打开项目的全部目录内容，起始空态不显示空表冒充结果。
    auto* catalogLayout = new QVBoxLayout(m_catalogPanel);
    catalogLayout->setContentsMargins(0, 0, 0, 0);
    catalogLayout->setSpacing(6);
    layout->addWidget(m_catalogPanel, 1);
    m_source = StatusLabel(m_catalogPanel); // 常驻摘要只保留项目标题，完整身份留在提示与详情。
    catalogLayout->addWidget(m_source);

    // 宽窗并排显示采样操作，窄窗使用与项目工具带相同的换行布局。
    auto* toolbar = new QWidget(m_catalogPanel); // 项目切换、当前采样与备注失败的恢复入口。
    auto* tools = new ks::ui::FlowLayout(toolbar, 8, 8, 6); // 按可用宽度换行。
    ks::ui::StylePrimaryToolbar(toolbar);
    m_switchProject = new QPushButton(toolbar);
    m_createAnother = new QPushButton(toolbar);
    for (auto* button : {m_switchProject, m_createAnother})
    {
        KswordTheme::ApplyStandardIconButtonMetrics(button);
        tools->addWidget(button);
    }
    ks::ui::SetThemeButtonIcon(m_switchProject, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    ks::ui::SetThemeButtonIcon(m_createAnother, QIcon(QStringLiteral(":/Icon/codeeditor_new.svg")));
    m_newScan = new QPushButton(toolbar);
    m_newScan->setObjectName(QStringLiteral("behavior_analysis_new_scan"));
    ks::ui::ApplyFlatButtonTheme(m_newScan, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    ks::ui::SetThemeButtonIcon(m_newScan, QIcon(QStringLiteral(":/Icon/process_resume.svg")));
    tools->addWidget(m_newScan);
    m_sampleRetry = new QPushButton(toolbar);
    ks::ui::SetThemeButtonIcon(m_sampleRetry, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    tools->addWidget(m_sampleRetry);
    m_sampleDetailsAction = new QPushButton(toolbar); // 显式详情与查看记录分别提供入口。
    m_sampleDetailsAction->setObjectName(QStringLiteral("behavior_analysis_sample_details"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_sampleDetailsAction);
    ks::ui::SetThemeButtonIcon(m_sampleDetailsAction, QIcon(QStringLiteral(":/Icon/process_details.svg")));
    tools->addWidget(m_sampleDetailsAction);
    connect(m_sampleDetailsAction, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::showSampleDetails);
    m_sampleClue = new QComboBox(toolbar);
    m_sampleClue->setObjectName(QStringLiteral("behavior_analysis_sample_clue"));
    m_sampleClue->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_sampleClue->setMinimumContentsLength(23);
    m_sampleClue->hide();
    tools->addWidget(m_sampleClue);
    m_sampleArchive = new QPushButton(toolbar);
    m_sampleArchive->setObjectName(QStringLiteral("behavior_analysis_sample_archive"));
    ks::ui::SetThemeButtonIcon(m_sampleArchive, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    tools->addWidget(m_sampleArchive);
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
    m_sampleReplay = new QPushButton(toolbar); // 随现有采样动作一起适配窄窗。
    m_sampleReplay->setObjectName(QStringLiteral("behavior_analysis_sample_rule_replay"));
    tools->addWidget(m_sampleReplay);
    m_sampleNotes = new QPushButton(toolbar); // 项目目录中的明确备注入口，沿用现有编辑图标。
    m_sampleNotes->setObjectName(QStringLiteral("behavior_analysis_sample_notes"));
    ks::ui::SetThemeButtonIcon(m_sampleNotes, QIcon(QStringLiteral(":/Icon/rxpf_write.svg")));
    tools->addWidget(m_sampleNotes);
    connect(m_sampleNotes, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::beginSampleNotesEdit);
    m_noteRetry = new QPushButton(toolbar); // 单一失败草稿的重试和放弃固定在目录工具带。
    m_noteDiscard = new QPushButton(toolbar);
    tools->addWidget(m_noteRetry);
    tools->addWidget(m_noteDiscard);
    connect(m_noteRetry, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::saveSampleNotes);
    connect(m_noteDiscard, &QPushButton::clicked, this, &BehaviorAnalysisWorkspace::discardSampleNotes);
    ks::ui::NormalizeToolbarLayout(tools);
    catalogLayout->addWidget(toolbar);

    // 列表仅有序号、时间和备注；UUID、散列及配置进入同一共享字段详情。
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
    capabilities.actionBar = ks::ui::TableActionBarMode::None; // 同一工具带已承载采样动作，不增加重复操作条。
    m_catalogHost->bindModel(m_catalog, {{0, QStringLiteral("ordinal")},
        {1, QStringLiteral("createdUtc")}, {2, QStringLiteral("notes")}}, capabilities);
    m_samples->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_samples->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_samples->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_sampleFields = new ks::ui::StructuredFieldView(sampleSplit);
    sampleSplit->addWidget(m_samples);
    sampleSplit->addWidget(m_sampleFields);
    catalogLayout->addWidget(sampleSplit, 1);
    m_sampleDetailHost = ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_samples, m_sampleFields, page, sampleSplit, m_samples, m_sampleFields);
    m_catalog->saveNotes = [this](const SampleSummary& sample, const QString& notes) {
        return editSampleNotes(sample, notes);
    };
    installSampleNotesDelegate(); // 模型绑定完成后跟踪原行内编辑器，登记刷新不吞尚未提交的文本。
    connect(m_samples->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
        [this](const QModelIndex&, const QModelIndex&) {
            readSelectedSample();
        });
    connect(m_samples, &QTableView::activated, this, [this](const QModelIndex& current) {
        if (current.isValid() && current.column() != 2)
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
            if (current.column() == 2)
            {
                m_showDetailsAfterRead = false; // 用户转到备注编辑时，不让排队的详情窗口抢走输入焦点。
                m_openArchiveAfterRead = false; // 同一行转入备注编辑也撤销迟到记录导航。
            }
        });
    connect(m_sampleArchive, &QPushButton::clicked, this, [this]() {
        // 显式请求以此刻选中的项目与采样为准。活动操作的真实状态在总览可查看。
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
        // 与查看归档复用选区校验；规则页重新打开同一冻结采样验证实际归档。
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

// 用文件选择器输入新项目的目录名称。实际创建由共享项目文档完成。
void BehaviorAnalysisWorkspace::chooseNewProject()
{
    if (m_readingProject || m_noteEdit || m_noteEditor)
    {
        return;
    }
    const QString base = m_project.manifestPath.isEmpty() ? QDir::homePath() :
        QFileInfo(QFileInfo(m_project.manifestPath).absolutePath()).absolutePath(); // 当前项目的上一级目录。
    const QString directory = QFileDialog::getSaveFileName(this,
        sourceText(QStringLiteral("输入新项目的文件夹名称")), base, {}, nullptr,
        QFileDialog::DontConfirmOverwrite); // 共享创建器拒绝已存在的目标目录。
    if (!directory.isEmpty())
    {
        openProject(QDir(directory).absoluteFilePath(QStringLiteral("project.ksaproj")), true);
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
    m_readingProject = true;
    m_creatingProject = create;
    m_projectCanceled = false;
    m_projectProblem = {};
    updateStatus();
    const auto accepted = m_projectRead->submit<QString, ProjectSnapshot>(path, // 零表示未受理任务。
        [create](const QString& selected, const ks::ui::AsyncOperationToken& token) {
            const auto canceled = [&token]() { return token.isCanceled(); }; // 项目工作拥有唯一代次。
            return create ? CreateProjectCatalog(selected, canceled) : ReadProjectCatalog(selected, canceled);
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
                m_projectProblem = {ReadStatus::Unavailable, QStringLiteral("project.ksaproj")};
                updateStatus();
                refreshProjectWhenIdle();
            }
            return commit != ks::ui::UiCommitSubmission::Deferred;
        },
        [this](std::exception_ptr) {
            m_readingProject = false;
            m_creatingProject = false;
            m_projectProblem = {ReadStatus::Unavailable, m_requestedPath};
            updateStatus();
            refreshProjectWhenIdle();
        });
    if (!accepted)
    {
        m_readingProject = false;
        m_creatingProject = false;
        m_projectProblem = {ReadStatus::Unavailable, path};
        updateStatus();
        refreshProjectWhenIdle();
    }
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
    m_projectProblem = snapshot.problem;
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
    m_sampleRead->submit<SampleRequest, SelectedSampleResult>(request,
        [](const SampleRequest& selected, const ks::ui::AsyncOperationToken& token) {
            const auto canceled = [&token]() { return token.isCanceled(); }; // 两步共用代次和取消门禁。
            SelectedSampleResult result; // 先核验目录行，再接触其归档。
            result.details = ReadSampleDetails(selected, canceled);
            if (result.details.problem.status == ReadStatus::Ready && !canceled())
            {
                result.analysis = ReadArchivedSampleAnalysis(selected, canceled);
            }
            return result;
        },
        [this, request](const SelectedSampleResult& result, quint64) {
            m_readingSample = false;
            m_sampleProblem = result.details.problem;
            // 本次失败单独显示，最后验证成功的同一采样配置仍可查看。
            if (result.details.problem.status == ReadStatus::Ready)
            {
                m_sampleDetails = result.details;
                m_hasVerifiedSample = true;
                m_verifiedSample = request;
            }
            // 回读质量下降时保留同一样本的旧分类和其真实水位，另记本次状态。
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
            m_openArchiveAfterRead = false; // 读失败由原位诊断及重试恢复，不保留迟到导航请求。
            m_sampleProblem = {ReadStatus::Unavailable, QStringLiteral("sample.json")};
            updateStatus();
            updateSampleClues();
            if (std::exchange(m_showDetailsAfterRead, false))
            {
                showSampleDetails(); // 失败详情同样保留选中身份、错误与重试所需上下文。
            }
        });
}

// 详情按需生成一份规范文档，搜索、复制和导出均由共享详情窗口承载。
ks::ui::FieldDocument BehaviorAnalysisWorkspace::sampleDocument() const
{
    ks::ui::FieldDocument document;
    document.title = QStringLiteral("采样详情");
    if (m_selected.id.isEmpty())
    {
        document.note(QStringLiteral("从目录选择采样以查看分析结果和冻结配置。"));
    }
    else
    {
        // 目录身份与读回的样本内容分开，读失败仍可核对用户选择了哪一项。
        document.section(QStringLiteral("采样身份"))
            .field(QStringLiteral("采样名称"), m_selected.title)
            .field(QStringLiteral("采样 ID"), m_selected.id)
            .field(QStringLiteral("创建时间 (UTC)"), DisplaySampleTime(m_selected.createdUtc))
            .field(QStringLiteral("FILETIME (100 ns)"), QString::number(m_selected.createdUtc))
            .field(QStringLiteral("项目修订 ID"), m_selected.revisionId)
            .field(QStringLiteral("配置快照 ID"), m_selected.snapshotId);
        document.field(QStringLiteral("备注"), m_noteEdit && m_noteEdit->target.sample.id == m_selected.id
            ? m_noteEdit->draft : m_selected.notes);
        if (m_noteEdit && m_noteEdit->target.sample.id == m_selected.id)
        {
            document.note(QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"));
        }
        if (m_readingSample)
        {
            document.note(QStringLiteral("正在读取采样详情…"));
        }
        else if (m_sampleProblem.status != ReadStatus::Ready)
        {
            document.note(DescribeProblem(m_sampleProblem));
        }

        // 分析结果紧跟采样身份，配置和分析失败各有自己的回执。
        if (m_sampleAnalysis)
        {
            if (m_readingSample || m_sampleProblem.status != ReadStatus::Ready || m_sampleAnalysisIssue)
            {
                document.note(QStringLiteral("下方保留上次核验的采样分析。"));
            }
            AppendArchivedSampleAnalysis(document, *m_sampleAnalysis);
            if (m_sampleAnalysisIssue)
            {
                document.section(QStringLiteral("本次分析读取状态"));
                AppendArchivedSampleAnalysisStatus(document, *m_sampleAnalysisIssue);
            }
        }

        // 跨读取保留的配置明确标成上次验证结果，避免被当成这一次读回。
        if (m_hasVerifiedSample)
        {
            const auto title = m_readingSample || m_sampleProblem.status != ReadStatus::Ready
                ? QStringLiteral("上次验证的冻结配置") : QStringLiteral("冻结配置");
            document.section(title)
                .field(QStringLiteral("创建时采集状态"), QStringLiteral("未采集"), true)
                .field(QStringLiteral("项目标题"), m_sampleDetails.configurationTitle)
                .field(QStringLiteral("说明"), m_sampleDetails.configurationNotes)
                .field(QStringLiteral("配置语义散列"), m_sampleDetails.configurationHash);
            if (m_sampleDetails.breakpointCount)
            {
                document.field(QStringLiteral("冻结断点定义数"), QString::number(*m_sampleDetails.breakpointCount));
            }
        }
    }
    return document;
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

// 将同一份采样分析投影为可操作的记录目录，校验未通过时保留已有选项并禁用定位。
void BehaviorAnalysisWorkspace::updateSampleClues()
{
    QList<SampleSensitiveClue> clues; // 选择器只列每类调用的最近坐标，全部记录仍从归档表访问。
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
    const auto automatic = sourceText(QStringLiteral("查看记录：最近调用")); // 表明这是导航，不是对象或风险清单。
    const auto available = !clues.isEmpty() && sampleArchiveEligibility().enabled() && !m_sampleAnalysisIssue; // 诊断状态与定位资格分开。
    if (clues != m_displayedClues || m_sampleClue->itemText(0) != automatic)
    {
        const int previousIndex = m_sampleClue->currentIndex() - 1; // 首项没有固定的归档坐标。
        const auto previous = previousIndex >= 0 && previousIndex < m_displayedClues.size()
            ? std::optional<SampleSensitiveClue>(m_displayedClues.at(previousIndex)) : std::nullopt;
        m_displayedClues = clues;
        m_sampleClue->clear();
        m_sampleClue->addItem(automatic);
        // 沿用详情中的归档顺序，显示类别和记录坐标便于对照。
        for (const auto& clue : m_displayedClues)
        {
            m_sampleClue->addItem(ArchivedClueLabel(clue));
        }
        const auto restored = previous ? m_displayedClues.indexOf(*previous) : -1; // 只恢复原始坐标完全一致的选项。
        m_sampleClue->setCurrentIndex(static_cast<int>(restored + 1));
    }
    m_sampleClue->setVisible(!clues.isEmpty());
    m_sampleClue->setEnabled(available);
    m_sampleClue->setAccessibleName(sourceText(QStringLiteral("采样记录定位")));
    m_sampleClue->setToolTip(available
        ? sourceText(QStringLiteral("选择一种 API 的最近调用以定位记录；全部调用仍可在采样记录中查看。"))
        : sourceText(QStringLiteral("重新读取采样以核验证据位置。")));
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
    m_sampleDetailsAction->setToolTip(sourceText(QStringLiteral("采样详情")));
    m_sampleDetailsAction->setEnabled(!m_selected.id.isEmpty()); // 读失败时仍可核对身份和失败诊断。
    m_sampleReplay->setText(sourceText(QStringLiteral("回放采样规则")));
    m_sampleReplay->setEnabled(enabled);
    m_sampleReplay->setToolTip(enabled
        ? sourceText(QStringLiteral("用规则库回放选中采样的已核验 API 观测，并在行为规则中查看报告。"))
        : m_rulesBusy ? sourceText(QStringLiteral("请等待当前规则操作完成。"))
        : m_readingProject ? sourceText(QStringLiteral("请等待项目读取完成。"))
        : archive.reason == ToolbarDisabledReason::SampleReadInProgress ? sourceText(QStringLiteral("正在读取采样详情…"))
        : archive.reason == ToolbarDisabledReason::SampleReadFailed ? DescribeProblem(m_sampleProblem)
        : sourceText(QStringLiteral("请先选择并读取一项采样。")));
}

// 并列更新操作进度、真实发布身份和采样的可用性。
void BehaviorAnalysisWorkspace::updateStatus()
{
    using ks::ui::StatusRole;
    const bool hasProject = !m_project.id.isEmpty();
    const bool canChangeProject = !m_readingProject && !m_noteEdit && !m_noteEditor; // 行内编辑及未保存备注结束后再切换项目。
    m_projectStart->setVisible(!hasProject);
    m_catalogPanel->setVisible(hasProject);
    m_create->setText(sourceText(QStringLiteral("创建新项目")));
    m_create->setToolTip(sourceText(QStringLiteral("在新文件夹中创建行为分析项目。")));
    m_create->setEnabled(canChangeProject);
    m_open->setText(sourceText(QStringLiteral("打开现有项目")));
    m_open->setToolTip(sourceText(QStringLiteral("选择项目清单，以只读方式载入。")));
    m_open->setEnabled(canChangeProject);
    m_switchProject->setAccessibleName(sourceText(QStringLiteral("打开现有项目")));
    m_switchProject->setToolTip(sourceText(QStringLiteral("打开其它项目，保留当前项目的已保存采样。")));
    m_switchProject->setEnabled(canChangeProject);
    m_createAnother->setAccessibleName(sourceText(QStringLiteral("创建新项目")));
    m_createAnother->setToolTip(m_create->toolTip());
    m_createAnother->setEnabled(canChangeProject);
    m_newScan->setText(sourceText(QStringLiteral("新一轮扫描")));
    m_newScan->setEnabled(hasProject && !m_readingProject);
    m_newScan->setToolTip(hasProject
        ? sourceText(QStringLiteral("设置本轮目标，将新采样保存在当前项目中。"))
        : sourceText(QStringLiteral("请先新建或打开行为分析项目。")));
    m_retry->setAccessibleName(sourceText(QStringLiteral("重新读取")));
    m_retry->setToolTip(m_requestedPath.isEmpty()
        ? sourceText(QStringLiteral("请先选择项目清单。"))
        : sourceText(QStringLiteral("重新读取所选项目：%1")).arg(m_requestedPath));
    m_cancel->setAccessibleName(sourceText(QStringLiteral("取消读取")));
    m_cancel->setToolTip(sourceText(QStringLiteral("取消本次读取并保留已显示的项目。")));
    m_cancel->setVisible(m_readingProject && !m_creatingProject);
    m_retry->setEnabled(!m_requestedPath.isEmpty() && canChangeProject);
    m_retry->setVisible(hasProject || (!m_requestedPath.isEmpty() && !m_readingProject));
    m_noteRetry->setText(sourceText(QStringLiteral("重试保存备注")));
    m_noteRetry->setToolTip(sourceText(QStringLiteral("将保留的备注草稿保存到原项目的原采样。")));
    m_noteDiscard->setText(sourceText(QStringLiteral("放弃备注修改")));
    m_noteDiscard->setToolTip(sourceText(QStringLiteral("放弃尚未保存的备注，重新读取项目中的正式备注。")));
    m_noteRetry->setVisible(m_noteEdit.has_value() && !m_savingNote);
    m_noteDiscard->setVisible(m_noteEdit.has_value() && !m_savingNote);
    m_sampleRetry->setText(sourceText(QStringLiteral("重新读取采样")));
    m_sampleRetry->setToolTip(sourceText(QStringLiteral("重读选中采样的分析结果与冻结配置。")));
    // 在途读保持按钮可获焦；再次触发时由 Click 处理器忽略。
    m_sampleRetry->setEnabled(!m_selected.id.isEmpty());
    const QModelIndex note = m_catalog->index(m_samples->currentIndex().row(), 2); // 编辑资格与实际入口共用模型判断。
    m_sampleNotes->setText(sourceText(QStringLiteral("编辑采样备注")));
    m_sampleNotes->setEnabled(!m_readingProject && !m_savingNote && note.isValid()
        && (m_catalog->flags(note) & Qt::ItemIsEditable));
    m_sampleNotes->setToolTip(m_sampleNotes->isEnabled()
        ? sourceText(QStringLiteral("编辑选中采样的备注；Enter 保存，Esc 取消。"))
        : m_noteEdit ? sourceText(QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"))
        : sourceText(QStringLiteral("请先选择并读取一项采样。")));
    m_sampleArchive->setText(sourceText(QStringLiteral("查看采样记录")));
    const auto archive = sampleArchiveEligibility(); // 由同一冻结身份和读取回执决定是否可打开。
    m_sampleArchive->setEnabled(archive.enabled());
    const QString archiveHint = archive.reason == ToolbarDisabledReason::SampleReadInProgress
        ? sourceText(QStringLiteral("正在读取采样详情…"))
        : archive.reason == ToolbarDisabledReason::SampleReadFailed ? DescribeProblem(m_sampleProblem)
        : sourceText(QStringLiteral("请先选择并读取一项采样。")); // 禁用提示使用真实回执或当前依赖。
    m_sampleArchive->setToolTip(archive.enabled() ? sourceText(QStringLiteral("在总览中查看当前项目所选采样的记录。"))
        : archiveHint);
    m_sampleMemory->setText(sourceText(QStringLiteral("历史内存载荷")));
    m_sampleMemory->setEnabled(archive.enabled() && !m_readingProject);
    m_sampleMemory->setToolTip(m_sampleMemory->isEnabled()
        ? sourceText(QStringLiteral("读取选中采样的 raw-memory 历史载荷，并导出完整范围的原字节。"))
        : archiveHint);
    updateSampleReplayAction();
    m_source->setVisible(hasProject);
    m_source->setText(hasProject ? m_project.title : QString());
    m_source->setToolTip(m_project.manifestPath); // 长路径不挤占列表高度，用户仍可悬停核对真实来源。

    // 加载、取消、加载失败、有效空目录与成功目录使用独立提示。
    StatusRole role = StatusRole::Idle;
    QString message;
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
            : sourceText(QStringLiteral("正在读取项目：%1"))).arg(m_requestedPath);
        role = StatusRole::Info;
    }
    else if (m_projectCanceled)
    {
        message = sourceText(QStringLiteral("已取消读取。"));
    }
    else if (m_projectProblem.status != ReadStatus::Ready)
    {
        message = sourceText(QStringLiteral("未能打开 %1。%2"))
            .arg(m_requestedPath, DescribeProblem(m_projectProblem));
        role = StatusRole::Error;
    }
    else if (!hasProject)
    {
        message = sourceText(QStringLiteral("新建项目开始扫描，或打开现有项目查看历次采样。"));
    }
    else if (m_project.samples.isEmpty())
    {
        message = sourceText(QStringLiteral("项目目录已读取，尚无采样。"));
        role = StatusRole::Success;
    }
    else
    {
        message = sourceText(QStringLiteral("已读取 %1 项采样。"))
            .arg(static_cast<qlonglong>(m_project.samples.size()));
        role = StatusRole::Success;
    }
    m_status->setText(message);
    ks::ui::ApplyStatusRole(m_status, role);

    // 采样创建描述与归档回执分别呈现。
    QString eventState = sourceText(QStringLiteral("打开归档段以查看离线记录。"));
    if (m_readingSample)
    {
        eventState = sourceText(QStringLiteral("正在读取采样详情…"));
    }
    else if (m_sampleProblem.status != ReadStatus::Ready)
    {
        eventState = DescribeProblem(m_sampleProblem);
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
