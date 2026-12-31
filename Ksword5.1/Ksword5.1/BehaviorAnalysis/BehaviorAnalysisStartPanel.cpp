#include "../Framework.h"
#include "BehaviorAnalysisStartPanel.h"

#include "../UI/CodeEditorWidget.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/process/process.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QStackedWidget>
#include <QRadioButton>
#include <QVBoxLayout>
#include <QSignalBlocker>
#include <QCompleter>
#include <QEvent>

namespace ks::behavior_analysis
{
    namespace
    {
        // 输入业务枚举，返回与五份模式草稿对应的固定索引；不依赖显示文字。
        constexpr std::size_t KindIndex(const AnalysisStartKind kind)
        {
            return static_cast<std::size_t>(kind);
        }

        // 无输入；返回五种互斥起点的原文，构造和语言切换共用同一显示顺序。
        const std::array<QString, 5>& StartModeNames()
        {
            static const std::array<QString, 5> names{ // 各索引与AnalysisStartKind及独立草稿固定对应。
                QStringLiteral("PE 启动"), QStringLiteral("附加进程"), QStringLiteral("PowerShell 指令"),
                QStringLiteral("Shellcode"), QStringLiteral("已有线程 TID")};
            return names;
        }

    }

    // 导航：行为分析→启动监控／添加目标；参数执行页复用同一工作区，回调只交付值。
    BehaviorAnalysisStartPanel::BehaviorAnalysisStartPanel(QWidget* parent)
        : QWidget(parent)
    {
        setObjectName(QStringLiteral("behavior_analysis_start_panel"));
        auto* root = new QVBoxLayout(this); // 总览页框负责统一页根留白。
        auto& language = ks::i18n::LanguageManager::instance(); // 当前GUI线程的文案绑定入口。
        root->setContentsMargins(0, 0, 0, 0);
        m_workspace = new ks::ui::ParameterWorkspace(this, 440); // 参数独立滚动，开始动作固定。
        m_workspace->useStackedLayout(); // 结果只有状态摘要，不给空白结果面占据半屏。
        root->addWidget(m_workspace);
        m_status = new QLabel(this); // 状态摘要只占内容高度，结果区其余空间不作空白填充。
        m_status->setObjectName(QStringLiteral("behavior_analysis_start_status"));
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        m_status->hide();
        m_workspace->results()->addWidget(m_status);
        m_workspace->results()->parentWidget()->hide();
        m_processOperation = new ks::ui::AsyncOperation(this);

        auto* modes = new QGroupBox(this); // 圆形单选表达五种起点互斥，方形复选表达可选项。
        auto* modeLayout = new QVBoxLayout(modes); // 起点选项按自然高度排列。
        const auto& modeNames = StartModeNames(); // 显示顺序与公开枚举固定对应。
        ks::ui::StyleParameterSection(modes);
        for (std::size_t index = 0; index < modeNames.size(); ++index)
        {
            auto* radio = new QRadioButton(modeNames[index], modes); // 首帧即有正文，不依赖空key绑定。
            radio->setObjectName(QStringLiteral("behavior_analysis_start_mode_%1").arg(index));
            m_modeButtons[index] = radio;
            radio->setToolTip(modeNames[index]); // 原生单选保持文字语义，悬停同时说明所选起点。
            modeLayout->addWidget(radio);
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
        m_workspace->parameters()->addWidget(modes);

        m_modePages = new QStackedWidget(this); // 页内控件常驻，模式间编辑草稿互不覆盖。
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
        m_browse->setToolTip(ks::i18n::sourceText(QStringLiteral("选择可执行文件"))); // 复用已有原文，初始显示当前语言的图标释义。
        peRowLayout->addWidget(m_executable, 1);
        peRowLayout->addWidget(m_browse);
        peForm->addRow(QStringLiteral("可执行文件"), peRow);
        language.bindText(peForm->labelForField(peRow), {}, QStringLiteral("可执行文件"));
        m_peWithArguments = new QCheckBox(QStringLiteral("使用命令行参数"), pe);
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
        m_peAdministrator = new QCheckBox(QStringLiteral("以管理员身份运行"), peOptions);
        m_peExplorerParent = new QCheckBox(QStringLiteral("使用 Explorer 作为父进程"), peOptions);
        m_peHoldAtStart = new QCheckBox(QStringLiteral("启动时保持挂起"), peOptions);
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
        m_psAdministrator = new QCheckBox(QStringLiteral("以管理员身份运行"), powershellOptions);
        m_psExplorerParent = new QCheckBox(QStringLiteral("使用 Explorer 作为父进程"), powershellOptions);
        m_psHoldAtStart = new QCheckBox(QStringLiteral("启动时保持挂起"), powershellOptions);
        m_psAdministrator->setObjectName(QStringLiteral("behavior_analysis_start_ps_administrator"));
        m_psExplorerParent->setObjectName(QStringLiteral("behavior_analysis_start_ps_explorer_parent"));
        m_psHoldAtStart->setObjectName(QStringLiteral("behavior_analysis_start_ps_hold"));
        powershellOptionsLayout->addWidget(m_psAdministrator);
        powershellOptionsLayout->addWidget(m_psExplorerParent);
        powershellOptionsLayout->addWidget(m_psHoldAtStart);
        powershellLayout->addWidget(powershellOptions);
        auto* commandEditor = new CodeEditorWidget(powershellPage); // 共享编辑器保留查找、复制及撤销。
        commandEditor->setPlaceholderText(QStringLiteral("输入 PowerShell 指令"));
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
        m_shellcode->setPlaceholderText(QStringLiteral("输入十六进制字节，例如：48 89 5C 24 08"));
        shellcodeLayout->addWidget(m_shellcode, 1);
        m_shellcodeWholeProcess = new QCheckBox(QStringLiteral("监控整个进程（默认仅监控新线程）"), shellcodePage);
        m_shellcodeWholeProcess->setObjectName(QStringLiteral("behavior_analysis_start_whole_process"));
        m_shellcode->setObjectName(QStringLiteral("behavior_analysis_start_shellcode"));
        shellcodeLayout->addWidget(m_shellcodeWholeProcess);
        m_modePages->addWidget(shellcodePage);

        auto* threadPage = new QWidget(m_modePages); // 只收集TID，不在UI线程查询所属进程。
        auto* threadForm = new QFormLayout(threadPage); // TID保留原输入草稿，所属实例由后端解析。
        threadForm->setContentsMargins(0, 0, 0, 0);
        threadForm->setRowWrapPolicy(QFormLayout::WrapAllRows);
        m_threadId = new QLineEdit(threadPage);
        m_threadId->setObjectName(QStringLiteral("behavior_analysis_start_thread_id"));
        m_threadId->setMaxLength(10);
        threadForm->addRow(QStringLiteral("线程 TID"), m_threadId);
        language.bindText(threadForm->labelForField(m_threadId), {}, QStringLiteral("线程 TID"));
        m_modePages->addWidget(threadPage);
        m_workspace->parameters()->addWidget(m_modePages);

        // 进程选择器只服务现有进程与 Shellcode 两种模式，候选快照异步刷新。
        m_processSection = new QGroupBox(QStringLiteral("目标进程"), this);
        auto* processSectionLayout = new QVBoxLayout(m_processSection); // 候选输入与显式刷新入口。
        m_processSelector = new QComboBox(m_processSection);
        m_processSelector->setObjectName(QStringLiteral("behavior_analysis_start_process"));
        m_processSelector->setEditable(true);
        m_processSelector->setInsertPolicy(QComboBox::NoInsert);
        m_processSelector->setMinimumContentsLength(8);
        m_processSelector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        auto* processCompleter = new QCompleter(m_processSelector->model(), m_processSelector); // 按名称或PID包含匹配。
        processCompleter->setCompletionMode(QCompleter::PopupCompletion);
        processCompleter->setFilterMode(Qt::MatchContains);
        processCompleter->setCaseSensitivity(Qt::CaseInsensitive);
        m_processSelector->setCompleter(processCompleter);
        processSectionLayout->addWidget(m_processSelector);
        auto* refresh = new QPushButton(m_processSection); // 显式重读当前进程候选，忙时仅保留一个任务。
        refresh->setObjectName(QStringLiteral("behavior_analysis_start_process_refresh"));
        ks::ui::SetThemeButtonIcon(refresh, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(refresh);
        refresh->setToolTip(ks::i18n::sourceText(QStringLiteral("刷新进程列表"))); // 真实图标按钮首帧即具有可读释义。
        processSectionLayout->addWidget(refresh, 0, Qt::AlignLeft);
        connect(refresh, &QPushButton::clicked, this, [this]()
        {
            if (!m_processOperation->isInFlight())
            {
                refreshProcessCandidates();
            }
        });
        language.bindText(m_processSection, {}, QStringLiteral("目标进程"));
        m_workspace->parameters()->insertWidget(1, m_processSection);
        ks::ui::StyleParameterSection(m_processSection);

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
            const QString path = QFileDialog::getOpenFileName(this, ks::i18n::sourceText(QStringLiteral("选择可执行文件")),
                m_executable->text(), ks::i18n::sourceText(QStringLiteral("可执行文件 (*.exe);;所有文件 (*.*)"))); // 取消不改路径。
            if (!path.isEmpty())
            {
                m_executable->setText(path);
            }
        });

        m_start = new QPushButton(this);
        m_start->setObjectName(QStringLiteral("behavior_analysis_start_submit"));
        ks::ui::SetThemeButtonIcon(m_start, QIcon(QStringLiteral(":/Icon/process_start.svg")));
        m_start->setToolTip(QStringLiteral("开始监控"));
        KswordTheme::ApplyStandardIconButtonMetrics(m_start);
        ks::ui::ApplyFlatButtonTheme(m_start, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_workspace->actions()->addWidget(m_start);
        m_workspace->actions()->addStretch();
        connect(m_start, &QPushButton::clicked, this, [this]()
        {
            saveCurrentDraft();
            const auto kind = selectedKind(); // 点击时已载入的唯一模式。
            AnalysisStartDraft value = m_drafts[KindIndex(kind)]; // 宿主回调接收冻结值，不借用可变控件。
            if (startRequested)
            {
                startRequested(value);
            }
        });

        connect(m_processSelector, qOverload<int>(&QComboBox::activated), this, [this](const int)
        {
            saveCurrentDraft();
        });
        // 复选项定点绑定双语；热切换不改变任何已选值和编辑草稿。
        language.bindText(m_peWithArguments, {}, QStringLiteral("使用命令行参数"));
        for (auto* option : {m_peAdministrator, m_psAdministrator})
        {
            language.bindText(option, {}, QStringLiteral("以管理员身份运行"));
            language.bindToolTip(option, {}, QStringLiteral("以管理员身份运行"));
        }
        for (auto* option : {m_peExplorerParent, m_psExplorerParent})
        {
            language.bindText(option, {}, QStringLiteral("使用 Explorer 作为父进程"));
            language.bindToolTip(option, {}, QStringLiteral("使用 Explorer 作为父进程"));
        }
        for (auto* option : {m_peHoldAtStart, m_psHoldAtStart})
        {
            language.bindText(option, {}, QStringLiteral("启动时保持挂起"));
            language.bindToolTip(option, {}, QStringLiteral("启动时保持挂起"));
        }
        language.bindText(m_shellcodeWholeProcess, {}, QStringLiteral("监控整个进程（默认仅监控新线程）"));
        language.bindToolTip(m_shellcodeWholeProcess, {}, QStringLiteral("监控整个进程（默认仅监控新线程）"));
        m_modeButtons[0]->setChecked(true);
        restoreDraft(AnalysisStartKind::PortableExecutable);
        updateModePresentation();
        m_workspace->finish();
        retranslate();
        refreshProcessCandidates();
    }

    BehaviorAnalysisStartPanel::~BehaviorAnalysisStartPanel()
    {
        m_processOperation->close(); // 在QObject子控件析构前拒绝后台投递。
    }

    AnalysisStartDraft BehaviorAnalysisStartPanel::draft() const
    {
        AnalysisStartDraft value = m_drafts[KindIndex(m_activeKind)]; // 从当前控件冻结最新值，不依赖上次切换时缓存。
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
            captureSelectedProcess(value);
        }
        else if (m_activeKind == AnalysisStartKind::AttachProcess)
        {
            captureSelectedProcess(value);
        }
        else if (m_activeKind == AnalysisStartKind::ExistingThread)
        {
            bool converted = false; // TID按十进制解析，非法草稿保留控件原文供用户修正。
            value.tid = m_threadId->text().trimmed().toUInt(&converted, 10);
            if (!converted)
            {
                value.tid = 0;
            }
        }
        return value;
    }

    void BehaviorAnalysisStartPanel::setAddingTarget(const bool adding)
    {
        m_addingTarget = adding;
        const QString action = ks::i18n::sourceText(adding ? QStringLiteral("添加目标") : QStringLiteral("开始监控")); // 图标动作的可访问名称和释义。
        m_start->setAccessibleName(action);
        m_start->setToolTip(m_submissionReason.isEmpty() ? action : m_submissionReason);
    }

    void BehaviorAnalysisStartPanel::addCaptureOptions(QWidget* options)
    {
        if (options != nullptr && m_workspace != nullptr)
        {
            m_workspace->parameters()->addWidget(options);
            options->show(); // 借用原控件，只改变宿主；原信号、数据和owner继续生效。
            m_workspace->finish();
        }
    }

    void BehaviorAnalysisStartPanel::setSubmissionEnabled(const bool enabled, QString reason)
    {
        if (m_start == nullptr)
        {
            return;
        }
        m_start->setEnabled(enabled);
        m_submissionReason = std::move(reason);
        m_start->setToolTip(m_submissionReason.isEmpty() ? m_start->accessibleName() : m_submissionReason);
    }

    void BehaviorAnalysisStartPanel::setStatusText(QString text)
    {
        if (m_status == nullptr)
        {
            return;
        }
        m_status->setText(std::move(text));
        m_status->setVisible(!m_status->text().isEmpty());
        auto* result = m_workspace->results()->parentWidget(); // 摘要按自然高度显示，不保留空白结果栏。
        result->setMaximumHeight(result->sizeHint().height());
        result->setVisible(!m_status->text().isEmpty());
    }

    void BehaviorAnalysisStartPanel::saveCurrentDraft()
    {
        m_drafts[KindIndex(m_activeKind)] = draft();
        m_processFilters[KindIndex(m_activeKind)] = m_processSelector->currentText();
    }

    void BehaviorAnalysisStartPanel::restoreDraft(const AnalysisStartKind kind)
    {
        m_activeKind = kind;
        m_modePages->setCurrentIndex(pageIndex(kind));
        const auto& value = m_drafts[KindIndex(kind)]; // 此模式上次保存的目标强身份。
        // 各模式控件常驻，保留原文本、光标、撤销历史和非法未提交草稿；只恢复共享的进程选择器。
        if (kind == AnalysisStartKind::AttachProcess || kind == AnalysisStartKind::Shellcode)
        {
            const QSignalBlocker blocker(m_processSelector); // 恢复身份不触发业务选择回调。
            m_processSelector->setCurrentIndex(-1);
            m_processSelector->setEditText(m_processFilters[KindIndex(kind)]);
            for (int row = 0; row < m_processSelector->count(); ++row)
            {
                const bool samePid = m_processSelector->itemData(row).toUInt() == value.pid; // PID和代次须同时一致。
                const bool sameCreation = m_processSelector->itemData(row, Qt::UserRole + 3).toULongLong()
                    == value.processCreation;
                if (value.pid != 0 && value.processCreation != 0 && samePid && sameCreation)
                {
                    m_processSelector->setCurrentIndex(row);
                    break;
                }
            }
        }
    }

    void BehaviorAnalysisStartPanel::refreshProcessCandidates()
    {
        using Records = std::vector<ks::process::ProcessRecord>; // 复用既有进程记录，不另造同步枚举器。
        m_processOperation->submit<int, Records>(0,
            [](const int&, const ks::ui::AsyncOperationToken&)
            {
                return ks::process::EnumerateProcesses(ks::process::ProcessEnumStrategy::Auto);
            },
            [this](const Records& records, std::uint64_t)
            {
                applyProcessCandidates(records);
                return true;
            },
            [this](std::exception_ptr)
            {
                m_processSelector->setToolTip(ks::i18n::sourceText(QStringLiteral("读取进程列表失败，请刷新重试。")));
            });
    }

    void BehaviorAnalysisStartPanel::applyProcessCandidates(std::vector<ks::process::ProcessRecord> records)
    {
        if (m_processSelector == nullptr)
        {
            return;
        }
        saveCurrentDraft(); // 异步返回前用户仍可编辑，先保存此刻选择和过滤文字。
        const QSignalBlocker blocker(m_processSelector); // 模型替换期间不产生隐式目标选择。
        m_processSelector->clear();
        for (const auto& record : records)
        {
            const QString name = QString::fromStdString(record.processName); // 已采进程名。
            const QString text = QStringLiteral("%1  (PID %2)").arg(name).arg(record.pid); // 候选显示值。
            m_processSelector->addItem(text, QVariant::fromValue(record.pid));
            const int row = m_processSelector->count() - 1; // 当前候选的模型行。
            m_processSelector->setItemData(row, name, Qt::UserRole + 1);
            m_processSelector->setItemData(row, QVariant::fromValue<qulonglong>(record.creationTime100ns), Qt::UserRole + 3);
        }
        m_processSelector->setCurrentIndex(-1);
        restoreDraft(m_activeKind);
    }

    void BehaviorAnalysisStartPanel::captureSelectedProcess(AnalysisStartDraft& target) const
    {
        const int row = m_processSelector->currentIndex(); // 仅匹配候选显示文字时读取其强身份。
        if (row < 0 || m_processSelector->currentText() != m_processSelector->itemText(row))
        {
            target.pid = 0;
            target.processCreation = 0;
            return;
        }
        target.pid = m_processSelector->itemData(row).toUInt();
        target.processCreation = m_processSelector->itemData(row, Qt::UserRole + 3).toULongLong();
        if (target.processCreation == 0)
        {
            target.pid = 0; // 不把缺失创建身份的候选提升为可执行目标。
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
        m_modePages->setVisible(kind != AnalysisStartKind::AttachProcess); // 附加模式只显示目标选择区，不保留空白页高度。
        m_processSection->setVisible(kind == AnalysisStartKind::AttachProcess
            || kind == AnalysisStartKind::Shellcode);
    }

    AnalysisStartKind BehaviorAnalysisStartPanel::selectedKind() const
    {
        return m_activeKind;
    }

    int BehaviorAnalysisStartPanel::pageIndex(const AnalysisStartKind kind)
    {
        switch (kind)
        {
        case AnalysisStartKind::PortableExecutable: return 0;
        case AnalysisStartKind::AttachProcess: return 1;
        case AnalysisStartKind::PowerShell: return 2;
        case AnalysisStartKind::Shellcode: return 3;
        case AnalysisStartKind::ExistingThread: return 4;
        }
        return 0;
    }

    // 无输入输出；刷新既有控件文案及悬停释义，不修改所选模式、草稿或执行状态。
    void BehaviorAnalysisStartPanel::retranslate()
    {
        const auto& modeNames = StartModeNames(); // 热切换沿同一原文源解析，避免用已翻译结果二次查词。
        // index仅定位现有单选控件；刷新文字不会触发toggled或改写独立草稿。
        for (std::size_t index = 0; index < modeNames.size(); ++index)
        {
            const QString text = ks::i18n::sourceText(modeNames[index]); // 当前语言下此起点的可读名称。
            m_modeButtons[index]->setText(text);
            m_modeButtons[index]->setToolTip(text);
        }
        m_command->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("输入 PowerShell 指令")));
        m_shellcode->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("输入十六进制字节，例如：48 89 5C 24 08")));
        setAddingTarget(m_addingTarget);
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
