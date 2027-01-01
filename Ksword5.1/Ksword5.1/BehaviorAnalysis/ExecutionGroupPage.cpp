#include "../Framework.h"
#include "ExecutionGroupPage.h"
#include "ExecutionGroupFields.h"
#include "ExecutionGroupSiteEditor.h"
#include "GroupControlPresentation.h"
#include "NativeSessionApiPane.h"
#include "ProcessGroupMemoryPane.h"
#include "PrivateExecutionRangePane.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/SecondaryPageLayout.h"
#include "../theme.h"

#include <QCheckBox>
#include <QEvent>
#include <QGroupBox>
#include <QFormLayout>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTimer>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    namespace
    {
        // Action：创建带动态翻译的按钮；悬停说明由 RenderHints 按可用状态写入。
        QPushButton* Action(QWidget* parent, const char* id, const QString& title)
        {
            auto* button = new QPushButton(parent); // 尺寸、底色和交互状态由共享标准主题拥有。
            button->setObjectName(QString::fromLatin1(id));
            ks::i18n::LanguageManager::instance().bindText(button, {}, title);
            return button;
        }

        // IconAction：创建图标按钮（单步、刷新等含义简单的动作），无障碍名称与提示由 RenderHints 写入。
        QPushButton* IconAction(QWidget* parent, const char* id, const QString& iconPath)
        {
            auto* button = new QPushButton(parent);
            button->setObjectName(QString::fromLatin1(id));
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            ks::ui::SetThemeButtonIcon(button, QIcon(iconPath));
            return button;
        }
    }

    // 导航入口：监控 → 行为分析 → 执行组；参数执行页（ParameterWorkspace）+ 成员管理表 + 字段详情。
    ExecutionGroupPage::ExecutionGroupPage(QWidget* parent) : QWidget(parent)
    {
        auto& language = ks::i18n::LanguageManager::instance(); // 所有固定文案按共享语言机制热更新。
        setObjectName(QStringLiteral("behavior_analysis_execution_group"));
        auto* root = new QVBoxLayout(this); // 页根留白交给外层工作台，避免父子重复内缩。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(this, 380);
        root->addWidget(workspace);

        // 顶部一句话说明用途、步骤与前提。
        auto* hint = new QLabel(workspace);
        hint->setWordWrap(true);
        language.bindText(hint, {}, QStringLiteral("给多个进程各设一个执行断点，统一开始、暂停、继续和单步。先填写断点位置加入列表，再点“开始监控”；保存命中现场需要项目文件夹。"));
        ks::ui::StyleParameterSecondaryText(hint);
        workspace->parameters()->addWidget(hint);

        // “断点位置”分区：表单 + 列表编辑动作。
        auto* section = new QGroupBox(workspace);
        language.bindText(section, {}, QStringLiteral("断点位置"));
        auto* sectionLayout = new QVBoxLayout(section);
        m_editor = new ExecutionGroupSiteEditor(section);
        sectionLayout->addWidget(m_editor);
        auto* draft = new QWidget(section); // 列表编辑动作可自然换行，不影响已开始的集合。
        auto* draftFlow = new ks::ui::FlowLayout(draft, 0, 8, 8);
        m_add = Action(draft, "execution_group_add", QStringLiteral("加入列表"));
        m_replace = Action(draft, "execution_group_replace", QStringLiteral("替换选中"));
        m_load = Action(draft, "execution_group_load", QStringLiteral("载入选中"));
        m_remove = Action(draft, "execution_group_remove", QStringLiteral("移除所选"));
        for (auto* button : {m_add, m_replace, m_load, m_remove})
        {
            draftFlow->addWidget(button);
        }
        ks::ui::NormalizeToolbarLayout(draftFlow);
        sectionLayout->addWidget(draft);
        ks::ui::StyleParameterSection(section);
        workspace->parameters()->addWidget(section);

        // “保存位置”分区：项目文件夹与打开方式；开始后不可改。
        m_projectSection = new QGroupBox(workspace);
        language.bindText(m_projectSection, {}, QStringLiteral("保存位置"));
        auto* projectForm = new QFormLayout(m_projectSection); // 自然高度、窄栏折行。
        ks::ui::StyleSecondaryForm(projectForm, 100);
        auto* directoryRow = new QWidget(m_projectSection); // 目录输入和选择按钮同一行。
        auto* directoryLayout = new QHBoxLayout(directoryRow);
        directoryLayout->setContentsMargins(0, 0, 0, 0);
        directoryLayout->setSpacing(8);
        m_projectDirectory = new QLineEdit(directoryRow);
        m_projectDirectory->setObjectName(QStringLiteral("execution_group_project_directory"));
        m_projectDirectory->setMaxLength(32767);
        language.bindPlaceholder(m_projectDirectory, {}, QStringLiteral("留空则不保存"));
        auto* browse = IconAction(directoryRow, "execution_group_project_browse", QStringLiteral(":/Icon/process_open_folder.svg"));
        language.bindToolTip(browse, {}, QStringLiteral("选择项目文件夹"));
        browse->setAccessibleName(ks::i18n::sourceText(QStringLiteral("选择项目文件夹")));
        directoryLayout->addWidget(m_projectDirectory, 1);
        directoryLayout->addWidget(browse);
        auto* directoryLabel = new QLabel(m_projectSection); // 标签绑定实际输入，支持键盘定位。
        directoryLabel->setBuddy(m_projectDirectory);
        language.bindText(directoryLabel, {}, QStringLiteral("项目文件夹"));
        projectForm->addRow(directoryLabel, directoryRow);
        m_openProject = new QCheckBox(m_projectSection);
        language.bindText(m_openProject, {}, QStringLiteral("打开已有项目并新建采样"));
        language.bindToolTip(m_openProject, {}, QStringLiteral("不勾选时在该位置新建项目；勾选时打开已有项目，本次结果存为新采样。"));
        projectForm->addRow(m_openProject);
        ks::ui::StyleParameterSection(m_projectSection);
        workspace->parameters()->addWidget(m_projectSection);
        // syncDefinitions：只有“打开已有项目”时才读取该项目已保存的断点定义；新建项目没有定义可选。
        const auto syncDefinitions = [this]
        {
            m_editor->SetProjectDirectory(m_openProject->isChecked() ? m_projectDirectory->text() : QString());
        };
        connect(browse, &QPushButton::clicked, this, [this, syncDefinitions]
        {
            const auto directory = QFileDialog::getExistingDirectory(this,
                ks::i18n::sourceText(QStringLiteral("选择项目文件夹")), m_projectDirectory->text()); // 系统选择器只修改输入。
            if (!directory.isEmpty())
            {
                m_projectDirectory->setText(directory);
                syncDefinitions();
            }
        });
        connect(m_projectDirectory, &QLineEdit::editingFinished, this, syncDefinitions); // 输入完成后读取，不逐字读取。
        connect(m_openProject, &QCheckBox::toggled, this, syncDefinitions);

        // 授权勾选：开始与追加成员前都要勾选，授权在提交请求时冻结，不随之后的界面变化重配。
        m_authorized = new QCheckBox(workspace);
        language.bindText(m_authorized, {}, QStringLiteral("我明确授权控制列表及本次追加的进程实例"));
        workspace->parameters()->addWidget(m_authorized);

        // 运行选项：开始时固定。
        m_holdPeersOnHit = new QCheckBox(workspace);
        language.bindText(m_holdPeersOnHit, {}, QStringLiteral("命中后暂停其他成员"));
        language.bindToolTip(m_holdPeersOnHit, {}, QStringLiteral("开始时固定。某个成员命中断点停下后，自动请求暂停其他成员；条件为假或手动暂停不触发。"));
        workspace->parameters()->addWidget(m_holdPeersOnHit);
        m_autoSaveExecution = new QCheckBox(workspace);
        language.bindText(m_autoSaveExecution, {}, QStringLiteral("自动保存新的断点命中"));
        language.bindToolTip(m_autoSaveExecution, {}, QStringLiteral("开始时固定，需要项目文件夹。每次命中后保存现场；保存失败一次后停止自动保存，不会自动继续目标。"));
        workspace->parameters()->addWidget(m_autoSaveExecution);

        // 已开始后才显示：追加范围、API 采集与内存读取（共享窗格）。
        m_rangeTarget = new QLabel(workspace);
        m_rangeTarget->setTextFormat(Qt::PlainText);
        m_rangeTarget->setWordWrap(true);
        workspace->parameters()->addWidget(m_rangeTarget);
        m_rangePane = new PrivateExecutionRangePane(workspace);
        workspace->parameters()->addWidget(m_rangePane);
        m_apiPane = new NativeSessionApiPane(workspace);
        workspace->parameters()->addWidget(m_apiPane);
        m_memoryPane = new ProcessGroupMemoryPane(workspace, true, true); // 项目只由本集合开始时持有。
        workspace->parameters()->addWidget(m_memoryPane);
        m_memoryPane->MoveExecutionActions(workspace->actions()); // 读取/保存内存动作固定可见。
        m_memoryPane->execute = [this](bool save) { Memory(save); };
        m_rangePane->addRange = [this](std::uint64_t address, std::uint64_t bytes)
        {
            AddRange(address, bytes); // 点击时再冻结显示的停下记录，后台不读控件或行号。
        };

        // 固定动作区：开始监控（主动作）、追加到集合、返回编辑。
        m_start = Action(workspace, "execution_group_start", QStringLiteral("开始监控"));
        m_append = Action(workspace, "execution_group_append", QStringLiteral("追加到集合"));
        m_newDraft = Action(workspace, "execution_group_new", QStringLiteral("返回编辑"));
        workspace->actions()->addWidget(m_start);
        workspace->actions()->addWidget(m_append);
        workspace->actions()->addWidget(m_newDraft);
        ks::ui::ApplyFlatButtonTheme(m_start, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);

        // 结果区工具行：批量动作写明范围；单步类为图标按钮。
        auto* controls = new QWidget(workspace);
        auto* flow = new ks::ui::FlowLayout(controls, 0, 8, 8);
        m_pauseAll = Action(controls, "execution_group_pause_all", QStringLiteral("暂停集合"));
        m_pauseSelected = Action(controls, "execution_group_pause_selected", QStringLiteral("暂停所选成员"));
        m_continueAll = Action(controls, "execution_group_continue_all", QStringLiteral("继续集合"));
        m_continueSelected = Action(controls, "execution_group_continue_selected", QStringLiteral("继续所选成员"));
        m_into = IconAction(controls, "execution_group_into", QStringLiteral(":/Icon/behavior_analysis_step_into.svg"));
        m_over = IconAction(controls, "execution_group_over", QStringLiteral(":/Icon/behavior_analysis_step_over.svg"));
        m_out = IconAction(controls, "execution_group_out", QStringLiteral(":/Icon/behavior_analysis_step_out.svg"));
        m_cancel = IconAction(controls, "execution_group_cancel", QStringLiteral(":/Icon/behavior_analysis_cancel_step.svg"));
        m_save = Action(controls, "execution_group_save", QStringLiteral("保存证据"));
        m_captureApi = Action(controls, "execution_group_api", QStringLiteral("采集 API"));
        m_stopApi = Action(controls, "execution_group_api_stop", QStringLiteral("停止采集 API"));
        m_query = IconAction(controls, "execution_group_query", QStringLiteral(":/Icon/process_refresh.svg"));
        m_close = Action(controls, "execution_group_close", QStringLiteral("停止集合控制"));
        ks::ui::ApplyFlatButtonTheme(m_close, ks::ui::FlatButtonTone::Danger);
        connect(m_stopApi, &QPushButton::clicked, this, [this] { if (m_session) m_session->StopApi(); });
        for (auto* button : {m_pauseAll, m_pauseSelected, m_continueAll, m_continueSelected, m_into, m_over, m_out, m_cancel,
            m_save, m_captureApi, m_stopApi, m_query, m_close})
        {
            flow->addWidget(button);
        }
        ks::ui::NormalizeToolbarLayout(flow);
        workspace->results()->addWidget(controls);

        // 状态行：结论在前，问题逐行列出。
        m_status = new QLabel(workspace);
        m_status->setObjectName(QStringLiteral("execution_group_status"));
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        workspace->results()->addWidget(m_status);

        // 成员表与字段详情上下分栏。
        auto* splitter = new QSplitter(Qt::Vertical, workspace);
        m_members = new ks::ui::TableActionTableView(splitter);
        m_members->setObjectName(QStringLiteral("execution_group_members"));
        m_model = new ExecutionGroupMemberModel(m_members);
        m_members->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_members->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_members->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_members->setContextMenuPolicy(Qt::CustomContextMenu);
        m_members->verticalHeader()->hide();
        ks::ui::ResultTableCapabilities capabilities; // 管理表：上方已有业务动作，操作条 None。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_members)->bindModel(m_model, {{0, QStringLiteral("process")},
            {1, QStringLiteral("site")}, {2, QStringLiteral("state")}, {3, QStringLiteral("result")}}, capabilities);
        ks::ui::ApplyTablePresentation(m_members);
        m_members->setColumnWidth(0, 190);
        m_members->setColumnWidth(1, 220);
        m_members->setColumnWidth(2, 150);
        m_members->setColumnWidth(3, 280);
        m_fields = new ks::ui::StructuredFieldView(splitter); // 字段型内容使用共享字段视图。
        m_fields->setObjectName(QStringLiteral("execution_group_fields"));
        m_fields->setValueModelProjection();
        m_fields->setHiddenProjectionDeferred();
        splitter->addWidget(m_members);
        splitter->addWidget(m_fields);
        splitter->setStretchFactor(0, 3);
        splitter->setStretchFactor(1, 2);
        workspace->results()->addWidget(splitter, 1);
        workspace->finish();

        // 信号连接：所有动作只在点击时冻结目标。
        connect(m_add, &QPushButton::clicked, this, [this] { AddSite(false); });
        connect(m_replace, &QPushButton::clicked, this, [this] { AddSite(true); });
        connect(m_load, &QPushButton::clicked, this, [this] { LoadSite(); });
        connect(m_remove, &QPushButton::clicked, this, [this] { RemoveSites(); });
        connect(m_start, &QPushButton::clicked, this, [this] { Start(); });
        connect(m_append, &QPushButton::clicked, this, [this] { AppendMember(); });
        connect(m_newDraft, &QPushButton::clicked, this, [this]
        {
            if (!m_session || !m_shown.retired)
            {
                return;
            }
            m_session.reset(); // 后台确认收尾后才发布 retired，旧会话的责任不迁移。
            m_shown = {};
            m_model->Apply({}); // 保留原列表供修改，不自动重新附加。
            m_authorized->setChecked(false); // 新一轮需要重新勾选授权。
            m_inputError.clear();
            Render();
            Detail();
        });
        connect(m_pauseAll, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Pause, true); });
        connect(m_pauseSelected, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Pause); });
        connect(m_continueAll, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Continue, true); });
        connect(m_continueSelected, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Continue); });
        connect(m_into, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Step, false, execution_group_native::NativeStepMode::Into); });
        connect(m_over, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Step, false, execution_group_native::NativeStepMode::OverCall); });
        connect(m_out, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Step, false, execution_group_native::NativeStepMode::Out); });
        connect(m_cancel, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::CancelStep); });
        connect(m_save, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::SaveExecution); });
        connect(m_captureApi, &QPushButton::clicked, this, [this] { CaptureApi(); });
        connect(m_query, &QPushButton::clicked, this, [this] { Submit(ExecutionGroupCommand::Query); });
        connect(m_close, &QPushButton::clicked, this, [this] { CloseGroup(); });
        connect(m_authorized, &QCheckBox::toggled, this, [this] { Render(); }); // 授权变化只更新按钮资格。
        connect(m_autoSaveExecution, &QCheckBox::toggled, this, [this] { Render(); });
        connect(m_projectDirectory, &QLineEdit::textChanged, this, [this] { Render(); });
        connect(m_members->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { Render(); Detail(); });
        connect(m_members, &QTableView::customContextMenuRequested, this, [this](const QPoint& position)
        {
            ShowMemberMenu(position);
        });

        // 定时器只展示已公布值，隐藏页不停止后台条件处理。
        m_poll = new QTimer(this);
        m_poll->setInterval(200);
        connect(m_poll, &QTimer::timeout, this, [this] { Poll(); });
        ks::ui::BackgroundTaskRegistry::External external; // 真实会话按稳定 ID 登记，禁止同页第二个会话。
        external.running = [this] { return m_session && !m_session->Read().retired; };
        m_registered = ks::ui::BackgroundTaskRegistry::instance().addExternal(
            QStringLiteral("monitor.behavior_analysis.execution_group"), ks::i18n::sourceText(QStringLiteral("执行组")),
            ks::i18n::sourceText(QStringLiteral("监控")), this, std::move(external),
            ks::i18n::sourceText(QStringLiteral("在“执行组”页继续或停止集合控制；条件判断与收尾进行中不能停止。")));
        Render();
        Detail();
    }

    ExecutionGroupPage::~ExecutionGroupPage()
    {
        m_poll->stop(); // 停止页面刷新，后台不依赖 QObject 和 Qt 事件循环。
        if (m_session)
        {
            m_session->Close(); // 析构只请求关闭，退出租约保留收尾责任。
        }
    }

    void ExecutionGroupPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event); // 不在语言事件中重建列表或改变停下记录。
        if (event->type() == QEvent::LanguageChange && m_model)
        {
            m_model->Relocalize();
            Render();
            Detail();
        }
    }
}
