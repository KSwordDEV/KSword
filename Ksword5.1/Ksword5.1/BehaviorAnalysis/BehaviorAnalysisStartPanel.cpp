#include "../Framework.h"
#include "BehaviorAnalysisStartPanel.h"

#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"
#include "../Internationalization/LanguageManager.h"

#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QEvent>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QStackedWidget>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    namespace
    {
        using ks::i18n::sourceText;

        // 输入业务枚举，返回与各模式草稿对应的固定索引；不依赖显示文字。
        constexpr std::size_t KindIndex(const AnalysisStartKind kind)
        {
            return static_cast<std::size_t>(kind);
        }

        // StartModeText：一种监控方式的名称、释义和是否涉及注入或执行。
        struct StartModeText
        {
            QString name; // 单选按钮文字（中文源文）。
            QString hint; // 按钮下方的一句释义（中文源文）。
            bool risky = false; // 会注入监控组件或在目标中执行代码时为 true，释义用危险语气。
        };

        // 无输入；返回各监控方式的原文，构造和语言切换共用同一显示顺序。
        const std::array<StartModeText, kAnalysisStartKindCount>& StartModeTexts()
        {
            static const std::array<StartModeText, kAnalysisStartKindCount> texts{{ // 索引与 AnalysisStartKind 一致。
                {QStringLiteral("启动程序"), QStringLiteral("启动一个程序，从入口开始记录它的行为。"), false},
                {QStringLiteral("附加到进程"), QStringLiteral("向正在运行的进程注入监控组件后开始记录。"), true},
                {QStringLiteral("运行 PowerShell"), QStringLiteral("用 PowerShell 执行一段指令，并记录它的行为。"), false},
                {QStringLiteral("执行 Shellcode"), QStringLiteral("把输入的字节写进目标进程并新建线程执行，同时记录。"), true},
                {QStringLiteral("跟踪已有线程"), QStringLiteral("向线程所属进程注入监控组件，重点记录这个线程。"), true},
                {QStringLiteral("连接已加载组件"), QStringLiteral("连接已自行加载监控组件的进程，不会注入。"), false},
                {QStringLiteral("跟随 API 日志"), QStringLiteral("读取 APIMonitor 写出的日志文件，不连接目标进程。"), false},
                {QStringLiteral("仅 ETW（单个提供程序）"), QStringLiteral("只记录这一个提供程序的事件，不注入目标。"), false},
            }};
            return texts;
        }

        // NeedsProcess：该方式是否需要在“目标进程”里选一个正在运行的进程。
        bool NeedsProcess(AnalysisStartKind kind)
        {
            return kind == AnalysisStartKind::AttachProcess || kind == AnalysisStartKind::Shellcode
                || kind == AnalysisStartKind::ExistingThread || kind == AnalysisStartKind::CooperativeProcess
                || kind == AnalysisStartKind::JsonlFollow || kind == AnalysisStartKind::EtwProvider;
        }
    }

    // 导航：行为分析 › 监控与事件 › 开始监控；参数执行页复用同一工作区，回调只交付值。
    BehaviorAnalysisStartPanel::BehaviorAnalysisStartPanel(QWidget* parent)
        : QWidget(parent)
    {
        setObjectName(QStringLiteral("behavior_analysis_start_panel"));
        auto* root = new QVBoxLayout(this); // 总览页框负责统一页根留白。
        auto& language = ks::i18n::LanguageManager::instance(); // 当前GUI线程的文案绑定入口。
        root->setContentsMargins(0, 0, 0, 0);
        m_workspace = new ks::ui::ParameterWorkspace(this, 440); // 参数独立滚动，开始动作固定。
        m_workspace->useStackedLayout(); // 结果只有状态摘要与启动进度，不给空白结果面占据半屏。
        root->addWidget(m_workspace);
        m_status = new QLabel(this); // 状态摘要只占内容高度，结果区其余空间不作空白填充。
        m_status->setObjectName(QStringLiteral("behavior_analysis_start_status"));
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_status->hide();
        m_workspace->results()->addWidget(m_status);
        m_startupProgress = new ks::ui::InlineProgressStrip(this); // 启动的 9 个步骤，可取消。
        m_startupProgress->setShowDelay(0);
        m_workspace->results()->addWidget(m_startupProgress);
        // 没有状态和进度时整块隐藏结果面板，监控方式、目标和参数占满页面高度。
        m_workspace->setResultPanelVisible(false);
        m_threadOperation = new ks::ui::AsyncOperation(this);

        // 表单顶部的项目提示：没有打开项目时写明先到“项目”页新建或打开，右侧是跳转按钮；有项目时整块隐藏。
        // 放在参数滚动区上方的固定区，不随参数滚走；跳转按钮 m_openProject 在下方动作区代码中创建后加入这一行。
        auto* noticeLayout = m_workspace->parameterHeader(); // 共享参数工作区的固定页头布局。
        m_projectNotice = noticeLayout->parentWidget();
        auto* noticeRow = new QWidget(m_projectNotice); // 提示文字与跳转按钮同一行，窄窗时文字换行。
        auto* noticeRowLayout = new QHBoxLayout(noticeRow);
        noticeRowLayout->setContentsMargins(0, 0, 0, 0);
        m_projectNoticeText = new QLabel(noticeRow);
        m_projectNoticeText->setObjectName(QStringLiteral("behavior_analysis_start_project_notice"));
        m_projectNoticeText->setWordWrap(true);
        m_projectNoticeText->setTextFormat(Qt::PlainText);
        ks::ui::StyleParameterSecondaryText(m_projectNoticeText, ks::ui::ParameterTextTone::Warning);
        noticeRowLayout->addWidget(m_projectNoticeText, 1);
        noticeLayout->addWidget(noticeRow);
        m_projectNotice->hide();

        // “监控方式”分区：单选按钮表达互斥起点，每项下方一句释义写明风险。
        m_modeSection = new QGroupBox(this);
        m_modeSection->setProperty("ks_tour_target", QStringLiteral("behavior_analysis_start_modes"));
        auto* modeLayout = new QVBoxLayout(m_modeSection); // 起点选项按自然高度排列。
        ks::ui::StyleParameterSection(m_modeSection);
        auto* modeGroup = new QButtonGroup(this); // 显式互斥，避免布局层级影响自动互斥。
        modeGroup->setExclusive(true);
        const auto& modeTexts = StartModeTexts(); // 显示顺序与公开枚举固定对应。
        for (std::size_t index = 0; index < modeTexts.size(); ++index)
        {
            auto* radio = new QRadioButton(sourceText(modeTexts[index].name), m_modeSection); // 首帧即有正文。
            radio->setObjectName(QStringLiteral("behavior_analysis_start_mode_%1").arg(index));
            m_modeButtons[index] = radio;
            modeGroup->addButton(radio, static_cast<int>(index));
            modeLayout->addWidget(radio);
            auto* hint = new QLabel(m_modeSection); // 释义缩进在按钮下方，窄窗自动换行。
            hint->setWordWrap(true);
            hint->setTextFormat(Qt::PlainText);
            hint->setContentsMargins(24, 0, 0, 4);
            ks::ui::StyleParameterSecondaryText(hint, modeTexts[index].risky
                ? ks::ui::ParameterTextTone::Danger : ks::ui::ParameterTextTone::Secondary);
            m_modeHints[index] = hint;
            modeLayout->addWidget(hint);
            m_drafts[index].kind = static_cast<AnalysisStartKind>(index);
            connect(radio, &QRadioButton::toggled, this, [this, index](const bool checked)
            {
                if (checked)
                {
                    saveCurrentDraft();
                    restoreDraft(static_cast<AnalysisStartKind>(index));
                    updateModePresentation();
                }
            });
        }
        m_workspace->parameters()->addWidget(m_modeSection);

        // “目标进程”分区：共享进程选择器带出 PID、启动时间、名称和路径；线程方式另有线程列表。
        m_processSection = new QGroupBox(this);
        auto* processLayout = new QVBoxLayout(m_processSection); // 选择器、线程行与提示自上而下。
        m_processSelector = new ks::ui::ProcessSelector(m_processSection);
        m_processSelector->setObjectName(QStringLiteral("behavior_analysis_start_process"));
        processLayout->addWidget(m_processSelector);
        auto* threadRow = new QWidget(m_processSection); // 线程下拉与刷新按钮同行。
        auto* threadLayout = new QHBoxLayout(threadRow);
        threadLayout->setContentsMargins(0, 0, 0, 0);
        m_threadSelector = new QComboBox(threadRow);
        m_threadSelector->setObjectName(QStringLiteral("behavior_analysis_start_thread_id"));
        m_threadSelector->setEditable(true); // 列表读不到时仍可直接输入 TID。
        m_threadSelector->setInsertPolicy(QComboBox::NoInsert);
        m_threadRefresh = new QPushButton(threadRow);
        ks::ui::SetThemeButtonIcon(m_threadRefresh, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_threadRefresh);
        threadLayout->addWidget(m_threadSelector, 1);
        threadLayout->addWidget(m_threadRefresh);
        ks::ui::NormalizeToolbarRow(threadLayout);
        processLayout->addWidget(threadRow);
        m_threadHint = new QLabel(m_processSection); // 线程列表读取结果或失败原因。
        m_threadHint->setWordWrap(true);
        m_threadHint->setTextFormat(Qt::PlainText);
        ks::ui::StyleParameterSecondaryText(m_threadHint);
        processLayout->addWidget(m_threadHint);
        ks::ui::StyleParameterSection(m_processSection);
        m_workspace->parameters()->addWidget(m_processSection);

        // 各模式专属参数：控件常驻，模式间编辑草稿互不覆盖。
        m_modePages = new QStackedWidget(this);
        auto* pe = new QWidget(m_modePages); // PE专属参数保留独立控件草稿。
        auto* peForm = new QFormLayout(pe); // 窄窗换行，字段不传播硬最小宽度。
        peForm->setContentsMargins(0, 0, 0, 0);
        peForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
        peForm->setFormAlignment(Qt::AlignTop);
        auto* peRow = new QWidget(pe); // 路径与原生选择器按钮同行。
        auto* peRowLayout = new QHBoxLayout(peRow); // 行内不重复累加页边距。
        peRowLayout->setContentsMargins(0, 0, 0, 0);
        m_executable = new QLineEdit(peRow);
        m_executable->setObjectName(QStringLiteral("behavior_analysis_start_executable"));
        m_browse = new QPushButton(peRow);
        ks::ui::SetThemeButtonIcon(m_browse, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_browse);
        peRowLayout->addWidget(m_executable, 1);
        peRowLayout->addWidget(m_browse);
        peForm->addRow(QStringLiteral("程序"), peRow);
        language.bindText(peForm->labelForField(peRow), {}, QStringLiteral("程序"));
        m_peWithArguments = new QCheckBox(pe);
        m_peWithArguments->setObjectName(QStringLiteral("behavior_analysis_start_with_arguments"));
        auto* arguments = new QWidget(pe); // 未启用参数时整行隐藏，仍保留输入草稿。
        auto* argumentsLayout = new QVBoxLayout(arguments); // 参数行内容布局。
        argumentsLayout->setContentsMargins(0, 0, 0, 0);
        m_arguments = new QLineEdit(arguments);
        m_arguments->setObjectName(QStringLiteral("behavior_analysis_start_arguments"));
        argumentsLayout->addWidget(m_arguments);
        peForm->addRow(m_peWithArguments);
        peForm->addRow(QStringLiteral("参数"), arguments);
        language.bindText(peForm->labelForField(arguments), {}, QStringLiteral("参数"));
        auto* peOptions = new QWidget(pe); // PE可选启动策略。
        auto* peOptionsLayout = new QVBoxLayout(peOptions); // 各可选项自然排列。
        peOptionsLayout->setContentsMargins(0, 0, 0, 0);
        m_peAdministrator = new QCheckBox(peOptions);
        m_peExplorerParent = new QCheckBox(peOptions);
        m_peHoldAtStart = new QCheckBox(peOptions);
        m_peAdministrator->setObjectName(QStringLiteral("behavior_analysis_start_administrator"));
        m_peExplorerParent->setObjectName(QStringLiteral("behavior_analysis_start_explorer_parent"));
        m_peHoldAtStart->setObjectName(QStringLiteral("behavior_analysis_start_hold"));
        peOptionsLayout->addWidget(m_peAdministrator);
        peOptionsLayout->addWidget(m_peExplorerParent);
        peOptionsLayout->addWidget(m_peHoldAtStart);
        peForm->addRow(peOptions);
        m_modePages->addWidget(pe);

        auto* attachPage = new QWidget(m_modePages); // 附加模式无附加参数，仅共用上方进程选择。
        new QVBoxLayout(attachPage);
        m_modePages->addWidget(attachPage);

        auto* powershellPage = new QWidget(m_modePages); // PowerShell独立命令草稿。
        auto* powershellLayout = new QVBoxLayout(powershellPage); // 可选项与编辑器共用参数滚动区。
        powershellLayout->setContentsMargins(0, 0, 0, 0);
        auto* powershellOptions = new QGroupBox(QStringLiteral("PowerShell 选项"), powershellPage); // 启动策略分区。
        auto* powershellOptionsLayout = new QVBoxLayout(powershellOptions); // 可选权限和启动停点与指令分开。
        ks::ui::StyleParameterSection(powershellOptions);
        language.bindText(powershellOptions, {}, QStringLiteral("PowerShell 选项"));
        m_psAdministrator = new QCheckBox(powershellOptions);
        m_psExplorerParent = new QCheckBox(powershellOptions);
        m_psHoldAtStart = new QCheckBox(powershellOptions);
        m_psAdministrator->setObjectName(QStringLiteral("behavior_analysis_start_ps_administrator"));
        m_psExplorerParent->setObjectName(QStringLiteral("behavior_analysis_start_ps_explorer_parent"));
        m_psHoldAtStart->setObjectName(QStringLiteral("behavior_analysis_start_ps_hold"));
        powershellOptionsLayout->addWidget(m_psAdministrator);
        powershellOptionsLayout->addWidget(m_psExplorerParent);
        powershellOptionsLayout->addWidget(m_psHoldAtStart);
        powershellLayout->addWidget(powershellOptions);
        auto* commandEditor = new CodeEditorWidget(powershellPage); // 共享编辑器保留查找、复制及撤销。
        powershellLayout->addWidget(commandEditor, 1);
        m_command = commandEditor;
        m_command->setObjectName(QStringLiteral("behavior_analysis_start_powershell"));
        m_command->setMinimumHeight(200); // 外层参数滚动，代码正文保留可编辑视口。
        m_modePages->addWidget(powershellPage);

        auto* shellcodePage = new QWidget(m_modePages); // shellcode字节原文与追踪范围草稿。
        auto* shellcodeLayout = new QVBoxLayout(shellcodePage); // 编辑器与可选范围同行为组。
        shellcodeLayout->setContentsMargins(0, 0, 0, 0);
        m_shellcode = new CodeEditorWidget(shellcodePage);
        m_shellcode->setMinimumHeight(200);
        shellcodeLayout->addWidget(m_shellcode, 1);
        m_shellcodeWholeProcess = new QCheckBox(shellcodePage);
        m_shellcodeWholeProcess->setObjectName(QStringLiteral("behavior_analysis_start_whole_process"));
        m_shellcode->setObjectName(QStringLiteral("behavior_analysis_start_shellcode"));
        shellcodeLayout->addWidget(m_shellcodeWholeProcess);
        m_modePages->addWidget(shellcodePage);

        auto* threadPage = new QWidget(m_modePages); // 线程在上方“目标进程”分区选择，此页不再重复输入。
        new QVBoxLayout(threadPage);
        m_modePages->addWidget(threadPage);

        auto* cooperativePage = new QWidget(m_modePages); // 连接模式只需上方选进程。
        new QVBoxLayout(cooperativePage);
        m_modePages->addWidget(cooperativePage);

        auto* jsonlPage = new QWidget(m_modePages); // 跟随模式：日志文件与会话 ID。
        auto* jsonlForm = new QFormLayout(jsonlPage);
        jsonlForm->setContentsMargins(0, 0, 0, 0);
        jsonlForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
        auto* jsonlRow = new QWidget(jsonlPage); // 路径与选择按钮同行。
        auto* jsonlRowLayout = new QHBoxLayout(jsonlRow);
        jsonlRowLayout->setContentsMargins(0, 0, 0, 0);
        m_jsonlPath = new QLineEdit(jsonlRow);
        m_jsonlPath->setObjectName(QStringLiteral("behavior_analysis_start_jsonl"));
        m_jsonlPath->setReadOnly(true);
        m_jsonlBrowse = new QPushButton(jsonlRow);
        ks::ui::SetThemeButtonIcon(m_jsonlBrowse, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_jsonlBrowse);
        jsonlRowLayout->addWidget(m_jsonlPath, 1);
        jsonlRowLayout->addWidget(m_jsonlBrowse);
        jsonlForm->addRow(QStringLiteral("日志文件"), jsonlRow);
        language.bindText(jsonlForm->labelForField(jsonlRow), {}, QStringLiteral("日志文件"));
        m_jsonlSession = new QLineEdit(jsonlPage);
        m_jsonlSession->setObjectName(QStringLiteral("behavior_analysis_start_jsonl_session"));
        m_jsonlSession->setMaxLength(20);
        jsonlForm->addRow(QStringLiteral("会话 ID"), m_jsonlSession);
        language.bindText(jsonlForm->labelForField(m_jsonlSession), {}, QStringLiteral("会话 ID"));
        m_modePages->addWidget(jsonlPage);
        m_modePages->addWidget(createEtwProviderPage(m_modePages)); // 仅 ETW：提供程序选择页（实现见 .Etw.cpp）。
        m_workspace->parameters()->addWidget(m_modePages);

        // 每模式可选字段只在其参数组中显示；标准主题负责复选框状态和底色。
        m_drafts[KindIndex(AnalysisStartKind::PortableExecutable)].withArguments = false;
        m_drafts[KindIndex(AnalysisStartKind::Shellcode)].monitorWholeProcess = false;
        peForm->setRowVisible(arguments, false);
        connect(m_peWithArguments, &QCheckBox::toggled, this, [peForm, arguments](const bool enabled)
        {
            peForm->setRowVisible(arguments, enabled); // 标签与输入作为同一参数行显示。
        });
        connect(m_browse, &QPushButton::clicked, this, [this]()
        {
            const QString path = QFileDialog::getOpenFileName(this, sourceText(QStringLiteral("选择要启动的程序")),
                m_executable->text(), sourceText(QStringLiteral("可执行文件 (*.exe);;所有文件 (*.*)"))); // 取消不改路径。
            if (!path.isEmpty())
            {
                m_executable->setText(path);
            }
        });
        connect(m_jsonlBrowse, &QPushButton::clicked, this, [this]()
        {
            const QString path = QFileDialog::getOpenFileName(this, sourceText(QStringLiteral("选择 API 日志文件")),
                m_jsonlPath->text(), sourceText(QStringLiteral("API 日志 (*.jsonl)")), nullptr, QFileDialog::ReadOnly);
            if (!path.isEmpty())
            {
                m_jsonlPath->setText(path);
                m_jsonlPath->setToolTip(path);
            }
        });

        // 固定动作栏：带文字的“开始监控”主按钮，旁边是状态行和恢复入口。
        m_start = new QPushButton(this);
        m_start->setObjectName(QStringLiteral("behavior_analysis_start_submit"));
        ks::ui::SetThemeButtonIcon(m_start, QIcon(QStringLiteral(":/Icon/process_start.svg")));
        ks::ui::ApplyFlatButtonTheme(m_start, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_reason = new QLabel(this); // 不可用原因或草稿缺项，直接写在按钮旁。
        m_reason->setObjectName(QStringLiteral("behavior_analysis_start_reason"));
        m_reason->setWordWrap(true);
        m_reason->setTextFormat(Qt::PlainText);
        m_openProject = new QPushButton(this);
        m_openProject->setObjectName(QStringLiteral("behavior_analysis_start_open_project"));
        ks::ui::SetThemeButtonIcon(m_openProject, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        m_recovery = new QPushButton(this);
        m_recovery->setObjectName(QStringLiteral("behavior_analysis_start_recovery"));
        ks::ui::SetThemeButtonIcon(m_recovery, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_workspace->actions()->addWidget(m_start);
        m_workspace->actions()->addWidget(m_reason, 1);
        m_workspace->actions()->addWidget(m_recovery);
        noticeRowLayout->addWidget(m_openProject); // 跳转按钮放在表单顶部的项目提示行，与提示文字同行。
        ks::ui::NormalizeToolbarRow(noticeRowLayout);
        connect(m_start, &QPushButton::clicked, this, [this]() { submit(); });
        connect(m_openProject, &QPushButton::clicked, this, [this]()
        {
            ks::ui::RequestFocusRegisteredPage(QStringLiteral("monitor"), QStringLiteral("monitor.behavior_analysis.samples"));
        });
        connect(m_recovery, &QPushButton::clicked, this, [this]()
        {
            if (m_recoveryAction == StartRecoveryAction::RetryCleanup && retryCleanupRequested)
            {
                retryCleanupRequested();
            }
            else if (m_recoveryAction == StartRecoveryAction::OpenBackgroundTasks)
            {
                openBackgroundTasks();
            }
        });
        m_startupProgress->setCancelHandler([this]()
        {
            if (cancelStartRequested)
            {
                cancelStartRequested();
            }
        });

        // 目标或线程变化：清掉上次点击的缺项提示；线程方式下重新读取线程列表。
        connect(m_processSelector->comboBox(), &QComboBox::currentTextChanged, this, [this](const QString&)
        {
            m_localProblem.clear();
            updateFooter();
            if (m_activeKind == AnalysisStartKind::ExistingThread)
            {
                refreshThreadCandidates();
            }
        });
        connect(m_threadRefresh, &QPushButton::clicked, this, [this]() { refreshThreadCandidates(); });
        connect(m_threadSelector, &QComboBox::currentTextChanged, this, [this](const QString&)
        {
            m_localProblem.clear();
            updateFooter();
        });
        m_modeButtons[0]->setChecked(true);
        restoreDraft(AnalysisStartKind::PortableExecutable);
        updateModePresentation();
        m_workspace->finish();
        retranslate();
    }

    BehaviorAnalysisStartPanel::~BehaviorAnalysisStartPanel()
    {
        m_threadOperation->close(); // 在QObject子控件析构前拒绝后台投递。
        if (m_etwProviderOperation)
        {
            m_etwProviderOperation->close(); // 提供程序枚举同样不再回投到已销毁的面板。
        }
    }

    // 从当前控件冻结最新值，不依赖上次切换时缓存。
    AnalysisStartDraft BehaviorAnalysisStartPanel::draft() const
    {
        AnalysisStartDraft value = m_drafts[KindIndex(m_activeKind)];
        value.kind = m_activeKind;
        if (m_activeKind == AnalysisStartKind::PortableExecutable)
        {
            value.executable = m_executable->text();
            value.arguments = m_arguments->text();
            value.withArguments = m_peWithArguments->isChecked();
            value.administrator = m_peAdministrator->isChecked();
            value.explorerParent = m_peExplorerParent->isChecked();
            value.holdAtStart = m_peHoldAtStart->isChecked();
        }
        else if (m_activeKind == AnalysisStartKind::PowerShell)
        {
            value.command = m_command->text();
            value.administrator = m_psAdministrator->isChecked();
            value.explorerParent = m_psExplorerParent->isChecked();
            value.holdAtStart = m_psHoldAtStart->isChecked();
        }
        else if (m_activeKind == AnalysisStartKind::Shellcode)
        {
            value.shellcode = m_shellcode->text();
            value.monitorWholeProcess = m_shellcodeWholeProcess->isChecked();
        }
        else if (m_activeKind == AnalysisStartKind::ExistingThread)
        {
            // 选中列表项时用项里的 TID；否则把输入文字按十进制解析，非法输入保留原文供修正。
            const int row = m_threadSelector->currentIndex(); // 当前选中的线程行。
            bool converted = false;
            if (row >= 0 && m_threadSelector->currentText() == m_threadSelector->itemText(row))
            {
                value.tid = m_threadSelector->itemData(row).toUInt(&converted);
            }
            else
            {
                value.tid = m_threadSelector->currentText().trimmed().toUInt(&converted, 10);
            }
            if (!converted)
            {
                value.tid = 0;
            }
        }
        else if (m_activeKind == AnalysisStartKind::JsonlFollow)
        {
            value.jsonlPath = m_jsonlPath->text();
            bool converted = false; // 会话 ID 按十进制解析。
            value.sessionId = m_jsonlSession->text().trimmed().toULongLong(&converted, 10);
            if (!converted)
            {
                value.sessionId = 0;
            }
        }
        else if (m_activeKind == AnalysisStartKind::EtwProvider)
        {
            captureEtwProvider(value);
        }
        if (NeedsProcess(m_activeKind))
        {
            captureSelectedProcess(value);
        }
        return value;
    }

    // 运行中“添加目标”只能用启动、附加、Shellcode、线程四类方式；其余单选按钮禁用并说明原因。
    void BehaviorAnalysisStartPanel::setAddingTarget(const bool adding)
    {
        m_addingTarget = adding;
        const QString addOnly = sourceText(QStringLiteral("监控进行中只能添加启动、附加、Shellcode 或线程目标。"));
        for (const auto kind : {AnalysisStartKind::CooperativeProcess, AnalysisStartKind::JsonlFollow, AnalysisStartKind::EtwProvider})
        {
            auto* radio = m_modeButtons[KindIndex(kind)]; // 运行中不能追加的方式。
            radio->setEnabled(!adding);
            radio->setToolTip(adding ? addOnly : QString());
        }
        m_start->setText(sourceText(adding ? QStringLiteral("添加目标") : QStringLiteral("开始监控")));
        updateFooter();
    }

    void BehaviorAnalysisStartPanel::addCaptureOptions(QWidget* options)
    {
        if (options != nullptr && m_workspace != nullptr)
        {
            m_captureOptions = options;
            m_workspace->parameters()->addWidget(options);
            options->show(); // 借用原控件，只改变宿主；原信号、数据和owner继续生效。
            m_workspace->finish();
            updateModePresentation();
        }
    }

    void BehaviorAnalysisStartPanel::setSubmissionEnabled(const bool enabled, QString reason)
    {
        m_submissionEnabled = enabled;
        m_submissionReason = std::move(reason);
        updateFooter();
    }

    void BehaviorAnalysisStartPanel::setStatusText(QString text)
    {
        if (m_status == nullptr || m_status->text() == text)
        {
            return;
        }
        m_status->setText(std::move(text));
        m_status->setVisible(!m_status->text().isEmpty());
        // 摘要按自然高度显示；没有摘要也没有进度时整块隐藏，不保留空白结果栏。
        m_workspace->setResultPanelVisible(!m_status->text().isEmpty() || m_startupProgress->isActive());
    }

    void BehaviorAnalysisStartPanel::setProjectAvailable(const bool available)
    {
        if (m_projectAvailable != available)
        {
            m_projectAvailable = available;
            updateFooter();
        }
    }

    void BehaviorAnalysisStartPanel::setRecoveryAction(const StartRecoveryAction action)
    {
        if (m_recoveryAction != action)
        {
            m_recoveryAction = action;
            updateFooter();
        }
    }

    // 启动进度：total 为 0 时结束进度行；否则显示“第 step/total 步：stage”。
    void BehaviorAnalysisStartPanel::setStartupProgress(int step, int total, const QString& stage, bool cancelable)
    {
        // 进度与状态共用结果区：结束进度后只剩摘要时按摘要决定是否显示。
        if (total <= 0)
        {
            if (m_startupProgress->isActive())
            {
                m_startupProgress->finish();
            }
            m_workspace->setResultPanelVisible(!m_status->text().isEmpty());
            return;
        }
        if (!m_startupProgress->isActive())
        {
            m_startupProgress->start(stage, total);
        }
        m_startupProgress->setCancelToolTip(cancelable ? sourceText(QStringLiteral("停止这次启动，已做的准备会被撤销。")) : QString());
        m_startupProgress->setStage(sourceText(QStringLiteral("第 %1/%2 步：%3")).arg(step).arg(total).arg(stage));
        m_startupProgress->setProgress(step, total);
        m_workspace->setResultPanelVisible(true); // 启动步骤进行中始终显示进度行。
    }

    void BehaviorAnalysisStartPanel::saveCurrentDraft()
    {
        m_drafts[KindIndex(m_activeKind)] = draft();
    }

    // 恢复指定模式的草稿：控件常驻保留文本与撤销历史，只恢复共享的进程选择。
    void BehaviorAnalysisStartPanel::restoreDraft(const AnalysisStartKind kind)
    {
        m_activeKind = kind;
        m_localProblem.clear();
        m_modePages->setCurrentIndex(pageIndex(kind));
        const auto& value = m_drafts[KindIndex(kind)]; // 此模式上次保存的目标。
        if (NeedsProcess(kind) && value.pid != 0)
        {
            m_processSelector->setPidText(value.pid);
        }
        if (kind == AnalysisStartKind::ExistingThread)
        {
            refreshThreadCandidates();
        }
        if (kind == AnalysisStartKind::EtwProvider && !m_etwProvidersRequested)
        {
            refreshEtwProviders(); // 首次切到“仅 ETW”时读取一次提供程序列表。
        }
    }

    void BehaviorAnalysisStartPanel::updateModePresentation()
    {
        const AnalysisStartKind kind = m_activeKind; // 可见性只读取当前模式，不反向载入草稿。
        m_modePages->setCurrentIndex(pageIndex(kind));
        for (int index = 0; index < m_modePages->count(); ++index)
        {
            auto* page = m_modePages->widget(index); // 隐藏模式不参与当前参数页的自然高度计算。
            page->setSizePolicy(QSizePolicy::Ignored,
                index == pageIndex(kind) ? QSizePolicy::Preferred : QSizePolicy::Ignored);
        }
        // 只有启动程序、PowerShell、Shellcode、跟随日志有专属参数页；其余只显示目标选择区。
        m_modePages->setVisible(kind == AnalysisStartKind::PortableExecutable || kind == AnalysisStartKind::PowerShell
            || kind == AnalysisStartKind::Shellcode || kind == AnalysisStartKind::JsonlFollow
            || kind == AnalysisStartKind::EtwProvider);
        m_processSection->setVisible(NeedsProcess(kind));
        const bool thread = kind == AnalysisStartKind::ExistingThread; // 线程行只在线程方式下出现。
        m_threadSelector->parentWidget()->setVisible(thread);
        m_threadHint->setVisible(thread && !m_threadHint->text().isEmpty());
        if (m_captureOptions != nullptr)
        {
            // 跟随日志只读取文件、“仅 ETW”只订阅一个提供程序，都不使用时限、网络、ETW 和自动跟踪选项。
            const bool follow = kind == AnalysisStartKind::JsonlFollow; // 是否为跟随日志方式。
            const bool etwOnly = kind == AnalysisStartKind::EtwProvider; // 是否为“仅 ETW”方式。
            m_captureOptions->setEnabled(!follow && !etwOnly);
            m_captureOptions->setToolTip(follow ? sourceText(QStringLiteral("跟随 API 日志时不使用这些选项。"))
                : etwOnly ? sourceText(QStringLiteral("“仅 ETW”方式不使用这些选项。")) : QString());
        }
        updateFooter();
    }

    AnalysisStartKind BehaviorAnalysisStartPanel::selectedKind() const
    {
        return m_activeKind;
    }

    int BehaviorAnalysisStartPanel::pageIndex(const AnalysisStartKind kind)
    {
        return static_cast<int>(KindIndex(kind)); // 堆叠页按枚举顺序加入。
    }

    // 无输入输出；刷新既有控件文案及悬停释义，不修改所选模式、草稿或执行状态。
    void BehaviorAnalysisStartPanel::retranslate()
    {
        const auto& modeTexts = StartModeTexts(); // 热切换沿同一原文源解析，避免用已翻译结果二次查词。
        m_modeSection->setTitle(sourceText(QStringLiteral("监控方式")));
        for (std::size_t index = 0; index < modeTexts.size(); ++index)
        {
            m_modeButtons[index]->setText(sourceText(modeTexts[index].name));
            m_modeHints[index]->setText(sourceText(modeTexts[index].hint));
        }
        m_processSection->setTitle(sourceText(QStringLiteral("目标进程")));
        m_processSelector->comboBox()->setToolTip(sourceText(QStringLiteral("输入进程名或 PID，再从下拉候选中选中目标进程。")));
        m_threadSelector->setToolTip(sourceText(QStringLiteral("从所选进程的线程中选择，也可以直接输入 TID。")));
        m_threadRefresh->setToolTip(sourceText(QStringLiteral("重新读取所选进程的线程列表")));
        m_threadRefresh->setAccessibleName(m_threadRefresh->toolTip());
        m_browse->setToolTip(sourceText(QStringLiteral("选择要启动的程序")));
        m_browse->setAccessibleName(m_browse->toolTip());
        m_jsonlBrowse->setToolTip(sourceText(QStringLiteral("选择 API 日志文件")));
        m_jsonlBrowse->setAccessibleName(m_jsonlBrowse->toolTip());
        m_jsonlSession->setPlaceholderText(sourceText(QStringLiteral("日志里记录的会话 ID（十进制）")));
        m_peWithArguments->setText(sourceText(QStringLiteral("附带命令行参数")));
        for (auto* option : {m_peAdministrator, m_psAdministrator})
        {
            option->setText(sourceText(QStringLiteral("以管理员身份运行")));
            option->setToolTip(sourceText(QStringLiteral("以管理员权限启动目标，会弹出系统授权提示。")));
        }
        for (auto* option : {m_peExplorerParent, m_psExplorerParent})
        {
            option->setText(sourceText(QStringLiteral("使用 Explorer 作为父进程")));
            option->setToolTip(sourceText(QStringLiteral("让 explorer.exe 成为父进程，与用户双击启动一致。")));
        }
        for (auto* option : {m_peHoldAtStart, m_psHoldAtStart})
        {
            option->setText(sourceText(QStringLiteral("启动后保持暂停")));
            option->setToolTip(sourceText(QStringLiteral("监控就绪后目标保持暂停，点“继续全部成员”后才运行。")));
        }
        m_shellcodeWholeProcess->setText(sourceText(QStringLiteral("记录整个进程（默认只记录新建的线程）")));
        m_shellcodeWholeProcess->setToolTip(m_shellcodeWholeProcess->text());
        m_command->setPlaceholderText(sourceText(QStringLiteral("输入 PowerShell 指令")));
        m_shellcode->setPlaceholderText(sourceText(QStringLiteral("输入十六进制字节，例如：48 89 5C 24 08")));
        m_etwProvider->setToolTip(sourceText(QStringLiteral("输入提供程序名称或 GUID 搜索，再从下拉中选一个。")));
        if (m_etwProvider->lineEdit())
        {
            m_etwProvider->lineEdit()->setPlaceholderText(sourceText(QStringLiteral("搜索提供程序名称或 GUID")));
        }
        m_etwProviderRefresh->setToolTip(sourceText(QStringLiteral("重新读取系统中的 ETW 提供程序")));
        m_etwProviderRefresh->setAccessibleName(m_etwProviderRefresh->toolTip());
        m_projectNoticeText->setText(sourceText(QStringLiteral("还没有打开项目。监控结果保存在项目里，请先到“项目”页新建或打开一个项目。")));
        m_openProject->setText(sourceText(QStringLiteral("转到项目页")));
        m_openProject->setAccessibleName(m_openProject->text());
        m_openProject->setToolTip(sourceText(QStringLiteral("转到项目页新建或打开项目，监控结果保存在项目里。")));
        setAddingTarget(m_addingTarget);
        updateModePresentation();
    }

    void BehaviorAnalysisStartPanel::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange)
        {
            retranslate();
        }
    }
}
