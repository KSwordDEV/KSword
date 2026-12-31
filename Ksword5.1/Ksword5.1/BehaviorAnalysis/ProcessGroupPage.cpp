#include "../Framework.h"
#include "ProcessGroupPage.h"
#include "ProcessGroupSession.h"
#include "ProcessGroupMemoryPane.h"
#include "ProcessGroupPresentation.h"
#include "GroupControlPresentation.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h" // 刷新图标尺寸由主题统一提供，不能依赖其它UI头的间接包含。

#include <QAbstractTableModel>
#include <QComboBox>
#include <QEvent>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTimer>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    namespace native = process_group_native;
    using ks::i18n::sourceText;

    class ProcessGroupPage final : public QWidget
    {
    public:
        explicit ProcessGroupPage(QWidget* parent, std::shared_ptr<ProcessGroupToolbarPort> toolbar);
        ~ProcessGroupPage() override;

    private:
        void AddTarget(); // 从进程选择器取 PID + 启动时间加入待核验列表，不附加或暂停。
        void Configure(); // 弹确认框，确认后固定目录并异步核验整个集合。
        void Control(ProcessGroupCommand command, bool selected); // 弹确认框后按点击时的成员与停下记录提交操作。
        void CloseGroup(); // 弹确认框后请求关闭集合。
        void Poll(); // 只复制后台已发布的值，不在 UI 线程查询进程。
        void Render(); // 状态、按钮资格与悬停原因统一来自最后一次结果。
        void Detail(); // 所选成员与操作记录写入同一字段文档。
        void ShowMemberMenu(const QPoint& position); // 成员表右键菜单。
        void changeEvent(QEvent* event) override; // 语言改变时保留待核验列表、选择和操作记录。
        std::vector<native::ProcessGroupTarget> Selected(bool selected) const; // 按行身份收集操作范围。
        QStringList DescribeTargets(const std::vector<native::ProcessGroupTarget>& targets) const; // 确认框目标清单。

        ProcessGroupMemberModel* m_model = nullptr; // 五列只读成员模型。
        ks::ui::TableActionTableView* m_members = nullptr; // 成员表，按行多选。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 成员、集合与操作记录的唯一详情文档。
        QLabel* m_hint = nullptr; // 页面用途说明。
        QLabel* m_status = nullptr; // 结论在前的状态行，问题逐行列出。
        ks::ui::ProcessSelector* m_selector = nullptr; // 选择要加入集合的进程（PID + 启动时间自动带出）。
        QPushButton* m_add = nullptr; // 加入集合。
        QPushButton* m_remove = nullptr; // 只移除尚未核验的选中成员。
        QPushButton* m_configure = nullptr; // 核验集合（确认后授权控制），不暂停。
        QPushButton* m_newDraft = nullptr; // 集合关闭并收尾后开始新集合。
        QPushButton* m_pauseAll = nullptr; // 暂停全部成员。
        QPushButton* m_pauseSelected = nullptr; // 暂停选中成员。
        QPushButton* m_continueAll = nullptr; // 继续全部已停下的成员。
        QPushButton* m_continueSelected = nullptr; // 继续选中的已停下成员。
        QPushButton* m_query = nullptr; // 刷新成员状态。
        QPushButton* m_recover = nullptr; // 对所选继续记录重试继续。
        QPushButton* m_close = nullptr; // 关闭集合：恢复运行并解除调试。
        QComboBox* m_history = nullptr; // 操作记录选择，切换不产生控制动作。
        QTimer* m_poll = nullptr; // 展示后台已有结果，不创建原生操作。
        ProcessGroupMemoryPane* m_memory = nullptr; // 内存读取范围与保存动作（共享窗格）。
        std::unique_ptr<ProcessGroupSession> m_session; // 本页独立会话，收尾完成前不替换。
        ProcessGroupSessionSnapshot m_shown; // 界面最后实际显示的完整结果。
        QString m_inputError; // 输入或提交失败的提示，与后台结果分开。
        std::string m_sessionId; // 本轮监控会话身份。
        std::uint64_t m_nextRequest = 0; // 同一集合内严格递增的操作编号。
        bool m_registered = false; // 后台任务中心登记结果；冲突时不允许核验。
        std::shared_ptr<ProcessGroupToolbarPort> m_toolbar; // 总览工具条只转交本页已有动作。
    };

    // Action：创建带动态翻译的文字按钮；悬停说明由 Render 按可用状态写入。
    QPushButton* Action(QWidget* parent, const char* id, const QString& text)
    {
        auto* button = new QPushButton(sourceText(text), parent); // 默认几何和状态由标准主题拥有。
        button->setObjectName(QString::fromLatin1(id));
        ks::i18n::LanguageManager::instance().bindText(button, {}, text);
        return button;
    }

    ProcessGroupPage::ProcessGroupPage(QWidget* parent, std::shared_ptr<ProcessGroupToolbarPort> toolbar)
        : QWidget(parent), m_toolbar(std::move(toolbar))
    {
        // 导航入口：监控 → 行为分析 → 进程集合；参数执行页（ParameterWorkspace）+ 成员管理表 + 字段详情。
        setObjectName(QStringLiteral("behavior_analysis_process_group"));
        auto* root = new QVBoxLayout(this); // 外层工作台负责页根留白。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(this, 340); // 参数滚动，结果占主要空间。
        root->addWidget(workspace);

        // 顶部一句话说明用途和步骤。
        m_hint = new QLabel(workspace);
        m_hint->setWordWrap(true);
        ks::i18n::LanguageManager::instance().bindText(m_hint, {},
            QStringLiteral("把几个进程放进一个集合，一起暂停、继续，并在停下时读取内存。先选进程加入集合，再点“核验集合”。"));
        ks::ui::StyleParameterSecondaryText(m_hint);
        workspace->parameters()->addWidget(m_hint);

        // “集合成员”分区：进程选择器 + 加入/移除。
        auto* target = new QGroupBox(sourceText(QStringLiteral("集合成员")), workspace);
        ks::i18n::LanguageManager::instance().bindText(target, {}, QStringLiteral("集合成员"));
        auto* targetLayout = new QVBoxLayout(target); // 自然高度，选择器占满一行，动作按钮在下方换行。
        m_selector = new ks::ui::ProcessSelector(target);
        m_selector->setObjectName(QStringLiteral("behavior_analysis_group_process"));
        ks::i18n::LanguageManager::instance().bindToolTip(m_selector->comboBox(), {},
            QStringLiteral("从列表选择进程，或直接输入 PID；启动时间自动带出，防止 PID 被复用后选错进程。"));
        targetLayout->addWidget(m_selector);
        auto* draft = new QWidget(target); // 加入和移除只修改尚未核验的列表。
        auto* draftFlow = new ks::ui::FlowLayout(draft, 0, 8, 8);
        m_add = Action(draft, "behavior_analysis_group_add", QStringLiteral("加入集合"));
        m_remove = Action(draft, "behavior_analysis_group_remove", QStringLiteral("移除所选"));
        draftFlow->addWidget(m_add);
        draftFlow->addWidget(m_remove);
        ks::ui::NormalizeToolbarLayout(draftFlow);
        targetLayout->addWidget(draft);
        ks::ui::StyleParameterSection(target);
        workspace->parameters()->addWidget(target);

        // 内存读取范围窗格：读取参数与集合成员分开，执行动作移到固定动作区。
        m_memory = new ProcessGroupMemoryPane(workspace);
        workspace->parameters()->addWidget(m_memory);
        m_memory->execute = [this](bool save) {
            if (!m_session || m_shown.busy || m_shown.closing)
            {
                return;
            }
            ProcessGroupRequest request; // 精确冻结当前唯一成员或已显示的内存结果。
            if (save)
            {
                request.command = ProcessGroupCommand::SaveMemory;
                request.memoryToSave = m_shown.memory;
            }
            else
            {
                const auto selected = Selected(true); // 读取必须是唯一选中成员。
                if (selected.size() != 1 || !m_memory->Prepare(m_shown, selected.front(), request))
                {
                    return;
                }
            }
            m_inputError = m_session->Submit(std::move(request)) ? QString()
                : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
            Poll();
        };

        // 固定动作区：核验集合（主动作）与新建集合。
        m_configure = Action(workspace, "behavior_analysis_group_configure", QStringLiteral("核验集合"));
        workspace->actions()->addWidget(m_configure);
        m_newDraft = Action(workspace, "behavior_analysis_group_new", QStringLiteral("新建集合"));
        workspace->actions()->addWidget(m_newDraft);
        ks::ui::ApplyFlatButtonTheme(m_configure, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);

        // 结果区工具行：每个批量动作写明全部或选中范围。
        auto* controls = new QWidget(workspace);
        auto* flow = new ks::ui::FlowLayout(controls, 0, 8, 8);
        m_memory->MoveExecutionActions(flow); // 读取/保存内存动作固定在共享工具区，参数正文可独立滚动。
        m_pauseAll = Action(controls, "behavior_analysis_group_pause_all", QStringLiteral("暂停集合"));
        m_pauseSelected = Action(controls, "behavior_analysis_group_pause_selected", QStringLiteral("暂停所选成员"));
        m_continueAll = Action(controls, "behavior_analysis_group_continue_all", QStringLiteral("继续集合"));
        m_continueSelected = Action(controls, "behavior_analysis_group_continue_selected", QStringLiteral("继续所选成员"));
        m_query = Action(controls, "behavior_analysis_group_query", {});
        KswordTheme::ApplyStandardIconButtonMetrics(m_query);
        ks::ui::SetThemeButtonIcon(m_query, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_close = Action(controls, "behavior_analysis_group_close", QStringLiteral("停止集合控制"));
        ks::ui::ApplyFlatButtonTheme(m_close, ks::ui::FlatButtonTone::Danger);
        for (auto* button : {m_pauseAll, m_pauseSelected, m_continueAll, m_continueSelected, m_query, m_close})
        {
            flow->addWidget(button);
        }
        ks::ui::NormalizeToolbarLayout(flow);
        workspace->results()->addWidget(controls);

        // 状态行：结论在前，问题逐行列出。
        m_status = new QLabel(workspace);
        m_status->setObjectName(QStringLiteral("behavior_analysis_group_status"));
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        workspace->results()->addWidget(m_status);

        // 成员表与字段详情上下分栏；成员表占主要高度。
        auto* splitter = new QSplitter(Qt::Vertical, workspace);
        m_members = new ks::ui::TableActionTableView(splitter);
        m_members->setObjectName(QStringLiteral("behavior_analysis_group_members"));
        m_model = new ProcessGroupMemberModel(m_members);
        m_members->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_members->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_members->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_members->setContextMenuPolicy(Qt::CustomContextMenu);
        m_members->verticalHeader()->hide();
        ks::ui::ResultTableCapabilities capabilities; // 管理表：上方已有业务动作，不再叠加复制/快照操作条。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_members)->bindModel(m_model, {{0, QStringLiteral("process")},
            {1, QStringLiteral("started")}, {2, QStringLiteral("state")}, {3, QStringLiteral("detached")},
            {4, QStringLiteral("result")}}, capabilities);
        ks::ui::ApplyTablePresentation(m_members);
        m_fields = new ks::ui::StructuredFieldView(splitter);
        m_fields->setObjectName(QStringLiteral("behavior_analysis_group_fields"));
        m_fields->setValueModelProjection();
        m_fields->setHiddenProjectionDeferred();
        splitter->addWidget(m_members);
        splitter->addWidget(m_fields);
        splitter->setStretchFactor(0, 3);
        splitter->setStretchFactor(1, 2);
        workspace->results()->addWidget(splitter, 1);

        // 操作记录行：选择一次继续操作后可重试继续；切换记录无副作用。
        auto* tickets = new QWidget(workspace);
        auto* ticketFlow = new ks::ui::FlowLayout(tickets, 0, 8, 8);
        auto* historyLabel = new QLabel(tickets); // 记录下拉框的标签。
        ks::i18n::LanguageManager::instance().bindText(historyLabel, {}, QStringLiteral("操作记录"));
        m_history = new QComboBox(tickets);
        m_history->setObjectName(QStringLiteral("behavior_analysis_group_history"));
        m_history->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_history->setMinimumContentsLength(18);
        m_history->setAccessibleName(sourceText(QStringLiteral("操作记录")));
        historyLabel->setBuddy(m_history);
        m_recover = Action(tickets, "behavior_analysis_group_recover", QStringLiteral("重试继续"));
        ticketFlow->addWidget(historyLabel);
        ticketFlow->addWidget(m_history);
        ticketFlow->addWidget(m_recover);
        ks::ui::NormalizeToolbarLayout(ticketFlow);
        workspace->results()->addWidget(tickets);
        workspace->finish();

        // 信号连接：所有动作只在点击时冻结目标。
        connect(m_add, &QPushButton::clicked, this, [this] { AddTarget(); });
        if (auto* edit = m_selector->comboBox()->lineEdit())
        {
            connect(edit, &QLineEdit::returnPressed, this, [this] { if (m_add->isEnabled()) AddTarget(); });
        }
        connect(m_remove, &QPushButton::clicked, this, [this] {
            if (m_session)
            {
                return;
            }
            const auto selected = Selected(true); // 移除只作用于点击时选中的行。
            auto targets = m_model->targets;
            std::erase_if(targets, [&](const auto& item) {
                return std::find(selected.begin(), selected.end(), item) != selected.end();
            });
            m_model->Replace(std::move(targets));
            Render();
            Detail();
        });
        connect(m_configure, &QPushButton::clicked, this, [this] { Configure(); });
        connect(m_newDraft, &QPushButton::clicked, this, [this] {
            if (!m_newDraft->isEnabled())
            {
                return;
            }
            m_session.reset(); // 只有已关闭并收尾的旧会话才允许结束。
            m_shown = {};
            m_sessionId.clear();
            m_history->clear();
            m_model->Replace({});
            m_inputError.clear();
            Render();
            Detail();
        });
        connect(m_pauseAll, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Pause, false); });
        connect(m_pauseSelected, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Pause, true); });
        connect(m_continueAll, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Continue, false); });
        connect(m_continueSelected, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Continue, true); });
        connect(m_query, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Query, false); });
        connect(m_recover, &QPushButton::clicked, this, [this] { Control(ProcessGroupCommand::Recover, false); });
        connect(m_close, &QPushButton::clicked, this, [this] { CloseGroup(); });
        connect(m_history, &QComboBox::currentIndexChanged, this, [this] { Render(); Detail(); });
        connect(m_members->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { Render(); Detail(); });
        connect(m_members, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
            ShowMemberMenu(position);
        });

        // 定时器只展示后台已发布状态。
        m_poll = new QTimer(this);
        m_poll->setInterval(200);
        connect(m_poll, &QTimer::timeout, this, [this] { Poll(); });
        ks::ui::BackgroundTaskRegistry::External external; // 任务中心只读取已发布状态，不调用原生查询。
        external.running = [this] { return m_session && m_shown.result.state != native::ProcessGroupState::Closed; };
        m_registered = ks::ui::BackgroundTaskRegistry::instance().addExternal(
            QStringLiteral("monitor.behavior_analysis.process_group"), sourceText(QStringLiteral("进程集合")),
            sourceText(QStringLiteral("监控")), this, std::move(external),
            sourceText(QStringLiteral("在“进程集合”页继续或停止集合控制；收尾完成前不能停止。")));

        // 总览工具条：execute 直接调用本页的 Control/CloseGroup，高危确认框就在这条执行路径里；
        // 页面按钮走同一函数，两个入口都只弹一次确认，总览不再另行确认。
        if (m_toolbar)
        {
            m_toolbar->execute = [page = QPointer<ProcessGroupPage>(this)](ProcessGroupToolbarAction action)
            {
                if (!page)
                {
                    return;
                }
                const std::array buttons{page->m_pauseAll, page->m_continueAll, page->m_pauseSelected,
                    page->m_continueSelected, page->m_recover, page->m_close};
                const auto index = static_cast<std::size_t>(action); // 工具条动作序号与按钮数组顺序一致。
                if (index >= buttons.size() || !buttons[index]->isEnabled())
                {
                    return; // 资格与页面按钮一致：按钮不可用时工具条动作也不执行。
                }
                switch (action)
                {
                case ProcessGroupToolbarAction::PauseAll:
                    page->Control(ProcessGroupCommand::Pause, false);
                    break;
                case ProcessGroupToolbarAction::ContinueAll:
                    page->Control(ProcessGroupCommand::Continue, false);
                    break;
                case ProcessGroupToolbarAction::PauseSelected:
                    page->Control(ProcessGroupCommand::Pause, true);
                    break;
                case ProcessGroupToolbarAction::ContinueSelected:
                    page->Control(ProcessGroupCommand::Continue, true);
                    break;
                case ProcessGroupToolbarAction::Recover:
                    page->Control(ProcessGroupCommand::Recover, false);
                    break;
                case ProcessGroupToolbarAction::Close:
                    page->CloseGroup();
                    break;
                }
            };
        }
        Render();
        Detail();
    }

    ProcessGroupPage::~ProcessGroupPage()
    {
        if (m_toolbar)
        {
            m_toolbar->execute = {}; // 解除界面入口不代表集合已收尾，后台继续完成关闭。
            m_toolbar->state = {};
            if (m_toolbar->changed)
            {
                m_toolbar->changed();
            }
        }
        m_poll->stop();
        if (m_session)
        {
            m_session->Close(); // 后台线程继续保活，不在界面线程等待调试器收尾。
        }
    }

    std::vector<native::ProcessGroupTarget> ProcessGroupPage::Selected(bool selected) const
    {
        if (!selected)
        {
            return m_model->targets;
        }
        std::vector<native::ProcessGroupTarget> targets; // 完整多选，不用首行代表全部。
        for (const auto& index : m_members->selectionModel()->selectedRows())
        {
            targets.push_back(m_model->targets.at(index.row()));
        }
        return targets;
    }

    QStringList ProcessGroupPage::DescribeTargets(const std::vector<native::ProcessGroupTarget>& targets) const
    {
        QStringList lines; // 每行一个“进程名 (PID) · 启动于 …”。
        for (const auto& target : targets)
        {
            lines.append(ProcessIdentityText(m_model->NameOf(target), target.pid, target.creationFileTime));
        }
        return lines;
    }

    void ProcessGroupPage::AddTarget()
    {
        if (m_session)
        {
            return;
        }
        // 从选择器取 PID 与启动时间；任一缺失都给出原因，不加入半个身份。
        const auto pid = m_selector->resolvedSinglePid(); // 选中候选、纯数字或唯一同名进程。
        if (pid == 0)
        {
            m_inputError = sourceText(QStringLiteral("请先选择一个进程：从列表选择，或输入 PID。"));
            Render();
            return;
        }
        const auto creation = m_selector->resolvedSingleCreationTime(); // 同一进程实例的启动时间。
        if (creation == 0)
        {
            m_inputError = sourceText(QStringLiteral("读不到该进程的启动时间，进程可能已退出或没有权限。刷新列表后重选。"));
            Render();
            return;
        }
        const bool duplicate = std::any_of(m_model->targets.begin(), m_model->targets.end(), [&](const auto& item) {
            return item.pid == pid;
        });
        if (duplicate)
        {
            m_inputError = sourceText(QStringLiteral("这个进程已在集合中。"));
            Render();
            return;
        }

        // 记录进程名和映像路径：优先用选择器候选，否则核对启动时间后读取一次。
        const native::ProcessGroupTarget target{pid, creation}; // 待核验的成员身份。
        const ProcessGroupTargetKey key{pid, creation}; // 名称表键。
        QString name = m_selector->chosenCandidateCreationTime() == creation ? m_selector->chosenCandidateName() : QString();
        QString path = m_selector->chosenCandidateCreationTime() == creation ? m_selector->chosenCandidateImagePath() : QString();
        if (name.isEmpty())
        {
            name = LookupProcessName(pid, creation);
            if (!name.isEmpty() && path.isEmpty())
            {
                path = QString::fromStdString(ks::process::QueryProcessPathByPid(pid));
            }
        }
        m_model->names[key] = name;
        if (!path.isEmpty())
        {
            m_model->paths[key] = path;
        }
        auto targets = m_model->targets; // 加入不会改变已经核验的集合。
        targets.push_back(target);
        m_model->Replace(std::move(targets));
        m_inputError.clear();
        Render();
        Detail();
    }

    void ProcessGroupPage::Configure()
    {
        if (!m_configure->isEnabled())
        {
            return;
        }
        // 确认框代替原“我明确授权”勾选：写明目标、核验做什么、之后能做什么。
        const auto frozenTargets = m_model->targets; // 点击时冻结的目录，确认期间编辑不影响本次请求。
        GroupConfirmText confirm; // 确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("核验进程集合"));
        confirm.headline = sourceText(QStringLiteral("允许 KSword 控制这 %1 个进程？")).arg(frozenTargets.size());
        confirm.actionTitle = sourceText(QStringLiteral("核验并允许控制"));
        confirm.targets = DescribeTargets(frozenTargets);
        confirm.risk = sourceText(QStringLiteral("核验只确认进程身份，不会暂停。之后可以暂停、继续这些进程并读取内存；暂停会让目标界面无响应。"));
        const QPointer<ProcessGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || m_session || frozenTargets != m_model->targets)
        {
            return;
        }

        // 新会话身份：采样与后端标签都用新 UUID，不借用其它页面的身份。
        m_sessionId = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
        const auto sample = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(); // 无项目时的采样标签。
        const auto backend = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(); // 后端实例标签。
        m_session = std::make_unique<ProcessGroupSession>(native::OwnerIdentity{
            sample, m_sessionId, m_sessionId, backend});
        ProcessGroupRequest request; // 固定整张目录与本次确认，不读取之后的选择器内容。
        request.command = ProcessGroupCommand::Configure;
        request.targets = frozenTargets;
        request.authorized = true; // 用户已在确认框中允许控制。
        request.newProjectDirectory = m_memory->ProjectDirectory(); // 保存内存的新项目目录在核验时固定。
        m_nextRequest = 0;
        m_shown = {};
        m_history->clear();
        m_model->Apply({});
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("后台没有接受核验请求，请稍后重试。"));
        m_poll->start();
        Poll();
    }

    void ProcessGroupPage::Control(ProcessGroupCommand command, bool selected)
    {
        if (!m_session || m_shown.busy)
        {
            return;
        }
        ProcessGroupRequest request; // 本次操作按值冻结，不向后台传模型或控件指针。
        request.command = command;
        request.targets = Selected(selected); // 点击时冻结的成员身份（PID + 启动时间）。
        if (command == ProcessGroupCommand::Recover)
        {
            request.requestId = m_history->currentData().toString().toStdString(); // 重试使用原继续记录编号。
            if (request.requestId.empty())
            {
                return;
            }
        }
        else if ((command == ProcessGroupCommand::Pause || command == ProcessGroupCommand::Continue) && request.targets.empty())
        {
            return;
        }

        // 高危动作确认：暂停、继续、重试继续写明目标与后果；刷新不需要确认。
        if (command != ProcessGroupCommand::Query)
        {
            GroupConfirmText confirm; // 确认框文字。
            const auto count = static_cast<qulonglong>(request.targets.size()); // 目标数量。
            confirm.targets = DescribeTargets(request.targets);
            if (command == ProcessGroupCommand::Pause)
            {
                confirm.windowTitle = sourceText(QStringLiteral("暂停进程"));
                confirm.headline = sourceText(QStringLiteral("暂停 %1 个进程？")).arg(count);
                confirm.actionTitle = sourceText(QStringLiteral("暂停进程"));
                confirm.risk = sourceText(QStringLiteral("这些进程的全部线程会停下，界面无响应，网络连接可能超时，直到继续或停止集合控制。"));
            }
            else if (command == ProcessGroupCommand::Continue)
            {
                confirm.windowTitle = sourceText(QStringLiteral("继续运行"));
                confirm.headline = sourceText(QStringLiteral("继续 %1 个进程？")).arg(count);
                confirm.actionTitle = sourceText(QStringLiteral("继续运行"));
                confirm.risk = sourceText(QStringLiteral("进程从停下的位置接着运行，停下时的内存和寄存器现场会改变，不能撤销。"));
            }
            else
            {
                confirm.windowTitle = sourceText(QStringLiteral("重试继续"));
                confirm.headline = sourceText(QStringLiteral("重试所选的继续操作？"));
                confirm.actionTitle = sourceText(QStringLiteral("重试继续"));
                confirm.targets = QStringList{m_history->currentText()};
                confirm.risk = sourceText(QStringLiteral("对这次继续中恢复运行未确认的成员再次尝试恢复。"));
            }
            // 确认框是模态的，期间后台仍在刷新；确认后再按最新结果核对一次。
            const QPointer<ProcessGroupPage> guard(this); // 模态确认期间页面可能被关闭。
            const bool confirmed = ConfirmGroupAction(this, confirm);
            if (!guard || !confirmed)
            {
                return;
            }
            const bool closingBlocks = m_shown.closing && command != ProcessGroupCommand::Recover; // 关闭中仍允许重试继续。
            if (!m_session || m_shown.busy || m_shown.retired || closingBlocks)
            {
                return;
            }
        }

        // 继续：按确认后的最新结果复制停下记录；所选成员都已停下才提交。
        if (command == ProcessGroupCommand::Continue)
        {
            for (const auto& target : request.targets)
            {
                const auto found = std::find_if(m_shown.result.members.begin(), m_shown.result.members.end(),
                    [&](const auto& member) { return member.target == target; });
                if (found == m_shown.result.members.end() || !found->stop)
                {
                    m_inputError = sourceText(QStringLiteral("确认期间有成员不再处于停下状态，没有执行。刷新状态后重新操作。"));
                    Render();
                    return;
                }
                request.stops.push_back(*found->stop); // 完整复制停下记录，含后端、事件、组和修订。
            }
        }
        if (command == ProcessGroupCommand::Pause || command == ProcessGroupCommand::Continue)
        {
            request.requestId = "group/" + std::to_string(++m_nextRequest); // 确认后才占用新编号。
        }
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll();
    }

    void ProcessGroupPage::CloseGroup()
    {
        if (!m_session || !m_close->isEnabled())
        {
            return;
        }
        // 关闭集合会恢复运行并解除调试，确认框写明后果与不可撤销。
        GroupConfirmText confirm; // 确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("停止集合控制"));
        confirm.headline = sourceText(QStringLiteral("停止控制这个进程集合？"));
        confirm.actionTitle = sourceText(QStringLiteral("停止集合控制"));
        confirm.targets = DescribeTargets(m_model->targets);
        confirm.risk = sourceText(QStringLiteral("暂停中的进程会恢复运行并解除调试。停止后不能再操作这些进程，需要新建集合。"));
        const QPointer<ProcessGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || !m_session)
        {
            return;
        }
        m_session->Close();
        Poll();
    }

    void ProcessGroupPage::Poll()
    {
        if (!m_session)
        {
            return;
        }
        const auto snapshot = m_session->Read(); // 只做值复制；打开进程与查询都在后台。
        const bool changed = snapshot.revision != m_shown.revision;
        m_shown = snapshot;
        if (changed)
        {
            // 核验后取得的映像路径补进名称表，加入时未取得名称的成员也能显示进程名。
            for (const auto& identity : snapshot.identities)
            {
                if (!identity.imagePath.empty())
                {
                    m_model->paths[{identity.target.pid, identity.target.creationFileTime}] =
                        QString::fromStdWString(identity.imagePath);
                }
            }
            m_model->Apply(snapshot.result);

            // 操作记录：显示“#编号 操作 · 结果”，数据仍是原编号，保留用户当前选择。
            const auto oldTicket = m_history->currentData().toString();
            const QSignalBlocker block(m_history); // 目录更新不产生控制请求或详情闪烁。
            m_history->clear();
            for (const auto& operation : snapshot.history)
            {
                const auto id = QString::fromStdString(operation.requestId); // 原操作编号，如 group/3。
                const auto ordinal = id.section(QLatin1Char('/'), -1); // 编号数字部分。
                m_history->addItem(QStringLiteral("#%1 %2 · %3").arg(ordinal, ProcessGroupActionText(operation.action),
                    LedgerResultText(operation.ledgerResult)), id);
            }
            const int previous = m_history->findData(oldTicket);
            m_history->setCurrentIndex(previous >= 0 ? previous : m_history->count() - 1);
            Detail();
        }
        Render();
        if (snapshot.retired)
        {
            m_poll->stop();
        }
    }

    void ProcessGroupPage::Render()
    {
        const bool ended = m_session && m_shown.retired; // 集合已关闭并收尾。
        const bool editable = !m_session; // 核验后成员固定；关闭并新建后才可再编辑。
        const bool ready = m_session && !m_shown.busy && !m_shown.closing && !m_shown.result.members.empty();
        const auto selected = Selected(true); // 多选资格按全部行检查。
        const auto canContinue = [&](const auto& targets) {
            return !targets.empty() && std::all_of(targets.begin(), targets.end(), [&](const auto& target) {
                return std::any_of(m_shown.result.members.begin(), m_shown.result.members.end(), [&](const auto& member) {
                    return member.target == target && member.stop.has_value();
                });
            });
        };
        m_selector->setEnabled(editable);
        m_add->setEnabled(editable);
        m_remove->setEnabled(editable && !selected.empty());
        m_configure->setEnabled(m_registered && editable && !m_model->targets.empty());
        m_newDraft->setEnabled(ended);
        m_pauseAll->setEnabled(ready);
        m_pauseSelected->setEnabled(ready && !selected.empty());
        m_continueAll->setEnabled(ready && canContinue(m_model->targets));
        m_continueSelected->setEnabled(ready && canContinue(selected));
        m_query->setEnabled(m_session && !m_shown.busy && !ended);
        const auto ticket = m_history->currentData().toString().toStdString(); // 重试只接受原继续记录。
        // 被拒绝的记录没有成员结果，不能当作已执行的继续来重试。
        const bool continueTicket = std::any_of(m_shown.history.begin(), m_shown.history.end(), [&](const auto& operation) {
            return operation.requestId == ticket && operation.action == native::ProcessGroupAction::Continue &&
                ProcessGroupAppliedOperation(operation);
        });
        m_recover->setEnabled(m_session && !m_shown.busy && continueTicket && !ended);
        m_close->setEnabled(m_session && !ended);

        // 悬停说明：可用时写动作与后果，不可用时写原因和前提。
        const QString notConfigured = sourceText(QStringLiteral("先选择进程加入集合，再点“核验集合”。")); // 未核验。
        const QString busyReason = sourceText(QStringLiteral("上一个操作还在进行，请稍候。")); // 后台忙。
        const QString closingReason = sourceText(QStringLiteral("集合控制正在停止或已停止。")); // 关闭中。
        const QString lockedReason = sourceText(QStringLiteral("集合已核验，成员不能再改。停止集合控制后新建。")); // 已核验。
        const auto runReason = [&]() {
            return !m_session ? notConfigured : m_shown.busy ? busyReason
                : (m_shown.closing || ended) ? closingReason : QString();
        }; // 暂停/继续共用的前置原因。
        SetActionHint(m_add, sourceText(QStringLiteral("加入集合")),
            sourceText(QStringLiteral("把选择的进程加入待核验列表；此时不附加也不暂停。")), lockedReason);
        SetActionHint(m_remove, sourceText(QStringLiteral("移除所选")),
            sourceText(QStringLiteral("从待核验列表移除选中的进程。")),
            !editable ? lockedReason : sourceText(QStringLiteral("先在列表中选中要移除的进程。")));
        SetActionHint(m_configure, sourceText(QStringLiteral("核验集合")),
            sourceText(QStringLiteral("确认进程身份并允许控制这些进程；此操作不会暂停。")),
            !m_registered ? sourceText(QStringLiteral("另一个进程集合页正在运行，先关闭它。"))
            : !editable ? lockedReason : sourceText(QStringLiteral("先选择进程加入集合。")));
        SetActionHint(m_newDraft, sourceText(QStringLiteral("新建集合")),
            sourceText(QStringLiteral("清空当前集合和操作记录，开始编辑新集合。")),
            sourceText(QStringLiteral("停止集合控制并等收尾完成后才能新建。")));
        SetActionHint(m_pauseAll, sourceText(QStringLiteral("暂停集合")),
            sourceText(QStringLiteral("暂停集合中的全部进程，暂停前会确认。")), runReason());
        SetActionHint(m_pauseSelected, sourceText(QStringLiteral("暂停所选成员")),
            sourceText(QStringLiteral("只暂停表中选中的进程，暂停前会确认。")),
            !runReason().isEmpty() ? runReason() : sourceText(QStringLiteral("先在列表中选中成员。")));
        SetActionHint(m_continueAll, sourceText(QStringLiteral("继续集合")),
            sourceText(QStringLiteral("让全部已停下的进程接着运行，继续前会确认。")),
            !runReason().isEmpty() ? runReason() : sourceText(QStringLiteral("有成员没有停下，不能全部继续。")));
        SetActionHint(m_continueSelected, sourceText(QStringLiteral("继续所选成员")),
            sourceText(QStringLiteral("让选中的已停下进程接着运行，继续前会确认。")),
            !runReason().isEmpty() ? runReason() : selected.empty() ? sourceText(QStringLiteral("先在列表中选中成员。"))
            : sourceText(QStringLiteral("所选成员中有没停下的。")));
        SetActionHint(m_query, sourceText(QStringLiteral("刷新状态")),
            sourceText(QStringLiteral("重新读取每个成员的当前状态。")),
            !m_session ? notConfigured : ended ? closingReason : busyReason);
        SetActionHint(m_recover, sourceText(QStringLiteral("重试继续")),
            sourceText(QStringLiteral("对所选继续操作中恢复运行未确认的成员再试一次。")),
            !m_session ? notConfigured : m_shown.busy ? busyReason : ended ? closingReason
            : sourceText(QStringLiteral("先在“操作记录”中选择一次已执行的继续。")));
        SetActionHint(m_close, sourceText(QStringLiteral("停止集合控制")),
            sourceText(QStringLiteral("恢复暂停的进程并解除调试，停止前会确认。")),
            !m_session ? notConfigured : closingReason);

        // 总览工具条状态：只发布本页已有值，不调用查询或枚举进程。
        if (m_toolbar)
        {
            ProcessGroupToolbarState state; // 工具条的值快照。
            if (m_session)
            {
                state.projectDirectory = QString::fromStdWString(m_shown.projectDirectory); // 本集合实际使用的项目。
                state.projectId = QString::fromStdString(m_shown.projectId);
                state.sampleId = QString::fromStdString(m_shown.sampleId);
                state.target = DescribeTargets(m_model->targets).join(QLatin1Char('\n'));
            }
            state.selected = DescribeTargets(selected).join(QLatin1Char('\n'));
            const std::array buttons{m_pauseAll, m_continueAll, m_pauseSelected, m_continueSelected, m_recover, m_close};
            for (std::size_t index = 0; index < buttons.size(); ++index)
            {
                state.enabled[index] = buttons[index]->isEnabled();
            }
            if (state != m_toolbar->state)
            {
                m_toolbar->state = std::move(state);
                if (m_toolbar->changed)
                {
                    m_toolbar->changed();
                }
            }
        }

        // 内存窗格：只有唯一选中成员且全部线程已停下时才开放读取。
        const bool memoryHeld = selected.size() == 1 && std::any_of(m_shown.result.members.begin(),
            m_shown.result.members.end(), [&](const auto& member) {
                return member.target == selected.front() && member.stop && member.control && member.control->group &&
                    member.control->group->state == native::GroupState::HeldComplete;
            });
        m_memory->Update(m_shown, memoryHeld, m_session != nullptr);
        // 唯一选中成员已停下时，给内存窗格提供“命中页 / 栈顶”快捷填入。
        std::optional<std::uint64_t> quickHit; // 停下位置。
        std::optional<std::uint64_t> quickStack; // 栈顶。
        for (const auto& member : m_shown.result.members)
        {
            if (!memoryHeld || member.target != selected.front() || !member.control)
            {
                continue;
            }
            if (member.control->pending && member.control->pending->exceptionAddress)
            {
                quickHit = *member.control->pending->exceptionAddress;
            }
            else if (member.control->registers)
            {
                quickHit = member.control->registers->rip;
            }
            if (member.control->registers)
            {
                quickStack = member.control->registers->rsp;
            }
        }
        m_memory->SetQuickFill(quickHit, quickStack);

        // 状态行：第一行结论，后续每行一个问题（发生了什么 + 怎么办 + 原始码）。
        QString headline = m_session ? ProcessGroupStateText(m_shown.result.state) : sourceText(QStringLiteral("尚未核验集合"));
        if (m_shown.busy)
        {
            headline += sourceText(QStringLiteral(" · 正在执行操作…"));
        }
        const QString refreshed = FileTimeLocalText(m_shown.observedFileTime); // 最近刷新时间。
        if (!refreshed.isEmpty())
        {
            headline += sourceText(QStringLiteral(" · 刷新于 %1")).arg(refreshed);
        }
        if (m_shown.closing && !ended)
        {
            headline += sourceText(QStringLiteral(" · 正在收尾，暂停的进程恢复后才算完成"));
        }
        QStringList problems; // 逐条问题，去重后显示。
        const auto addProblem = [&problems](const QString& text) {
            if (!text.isEmpty() && !problems.contains(text))
            {
                problems.append(text);
            }
        };
        if (m_shown.failed)
        {
            addProblem(sourceText(QStringLiteral("后台处理出错，已保留上次结果。详情见“技术信息”。")));
        }
        addProblem(StageText(m_shown.result.stage, m_shown.result.win32Error));
        if (m_shown.lastCommandResult && m_shown.lastCommandResult->operation)
        {
            const auto& operation = *m_shown.lastCommandResult->operation; // 上次操作的首次结果。
            if (m_shown.lastCommandResult->ledgerResult == native::LedgerResult::Duplicate)
            {
                addProblem(sourceText(QStringLiteral("这是重复请求，结果沿用首次执行。")));
            }
            if (!ProcessGroupAppliedOperation(operation))
            {
                addProblem(sourceText(QStringLiteral("上次操作没有执行：%1。")).arg(LedgerResultText(operation.ledgerResult)) +
                    StageText(operation.stage, operation.win32Error));
            }
        }
        else if (m_shown.lastCommandResult)
        {
            addProblem(StageText(m_shown.lastCommandResult->stage, m_shown.lastCommandResult->win32Error));
        }
        if (!m_registered)
        {
            addProblem(sourceText(QStringLiteral("另一个进程集合页正在运行。先关闭它，再在这里核验。")));
        }
        addProblem(m_inputError);
        m_status->setText(problems.isEmpty() ? headline : headline + QLatin1Char('\n') + problems.join(QLatin1Char('\n')));
        const bool error = m_shown.failed || m_shown.result.win32Error != 0; // 后台失败或系统错误。
        ks::ui::ApplyStatusRole(m_status, error ? ks::ui::StatusRole::Error
            : problems.isEmpty() ? ks::ui::StatusRole::Info : ks::ui::StatusRole::Warning);
    }

    // 字段文档包含成员、集合与操作记录；文档由展示模块生成，复制/导出不从可见列反向拼装。
    void ProcessGroupPage::Detail()
    {
        const auto selectedTicket = m_history->currentData().toString().toStdString(); // 当前选中的记录编号。
        m_fields->setDocument(ProcessGroupDocument(m_shown, *m_model, Selected(true), m_session != nullptr,
            m_sessionId, selectedTicket));
    }

    void ProcessGroupPage::ShowMemberMenu(const QPoint& position)
    {
        // 冻结右键所在行；点在空白处时菜单项全部禁用并说明原因。
        const QModelIndex index = m_members->indexAt(position); // 右键命中的单元格。
        GroupMemberMenuTarget target; // 右键成员身份。
        if (index.isValid() && index.row() >= 0 && index.row() < static_cast<int>(m_model->targets.size()))
        {
            const auto& member = m_model->targets.at(index.row()); // 右键行的成员。
            target.pid = member.pid;
            target.creationFileTime = member.creationFileTime;
            target.processName = m_model->NameOf(member);
            target.imagePath = m_model->PathOf(member);
            // 已停下时提供停下位置，可在内存工作台查看。
            for (const auto& item : m_shown.result.members)
            {
                if (item.target == member && item.control && item.control->pending && item.control->pending->exceptionAddress)
                {
                    target.address = *item.control->pending->exceptionAddress;
                    target.addressLabel = sourceText(QStringLiteral("停下的位置"));
                }
            }
        }
        ShowGroupMemberMenu(this, m_members, position, target);
    }

    void ProcessGroupPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_model)
        {
            emit m_model->headerDataChanged(Qt::Horizontal, 0, 4);
            m_model->Apply(m_model->result); // 状态列文字随语言重译。
            Render();
            Detail();
        }
    }
}

    QWidget* CreateProcessGroupPage(QWidget* parent, std::shared_ptr<ProcessGroupToolbarPort> toolbar)
    {
        return new ProcessGroupPage(parent, std::move(toolbar)); // 页面不创建 CLI 或外部第三方窗口。
    }
}
