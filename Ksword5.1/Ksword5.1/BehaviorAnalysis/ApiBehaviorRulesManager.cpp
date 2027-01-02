#include "../Framework.h"
#include "ApiBehaviorRulesManager.h"
#include "ApiBehaviorRulesManagerView.h"
#include "BehaviorRuleText.h"
#include "RuleConditionEditor.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlowLayout.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ShortcutRegistry.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/UI_All.h"
#include "../theme.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QShortcut>
#include <QShortcutEvent>
#include <QSignalBlocker>
#include <QSplitter>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

// 本文件：规则管理页的界面搭建、文字、状态刷新、目录选择与详情组装。
// 保存、导入导出、定位等动作见 ApiBehaviorRulesManager.Actions.cpp。
namespace ks::behavior_analysis::rules_manager_detail
{
namespace
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    using ks::i18n::sourceText;

    // Label：纯文本、可换行、可选中的状态标签；长路径不撑宽窗口。
    QLabel* Label(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 父窗口拥有的标签。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        return label;
    }
}

    // 构造：建立界面与异步控制器，随后读取正式规则与来源规则；不影响正在进行的监控。
    ApiBehaviorRulesManager::ApiBehaviorRulesManager(QWidget* parent) : QWidget(parent)
    {
        setObjectName(QStringLiteral("ks_api_behavior_rules_manager"));
        ks::ui::StyleWorkspacePage(this, 0);
        m_profile = QDir(QCoreApplication::applicationDirPath()).filePath(QString::fromWCharArray(rules::ApiPresetProfilePath));
        m_defaultPath = QFileInfo(m_profile).absoluteDir().filePath(QStringLiteral("behavior_analysis_api_rules.default.json"));
        m_origin = m_profile;
        auto* root = new QVBoxLayout(this); // 页签框架负责外边距。
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(8);

        // 1) 页首用途说明与规则文件身份。
        m_intro = Label(this);
        m_intro->setObjectName(QStringLiteral("ks_behavior_rules_intro"));
        ks::ui::StyleParameterSecondaryText(m_intro);
        root->addWidget(m_intro);
        m_identity = Label(this);
        root->addWidget(m_identity);

        // 2) 范围与搜索同排。
        auto* filter = new QHBoxLayout(); // 工具行。
        m_scope = new QComboBox(this);
        m_scope->setObjectName(QStringLiteral("ks_behavior_rules_scope"));
        m_scope->addItems({QString(), QString()});
        m_filter = new QLineEdit(this);
        m_filter->setObjectName(QStringLiteral("ks_behavior_rules_search"));
        m_filter->setClearButtonEnabled(true);
        ks::ui::StyleSearchField(m_filter);
        filter->addWidget(m_scope);
        filter->addWidget(m_filter, 1);
        ks::ui::NormalizeToolbarRow(filter);
        root->addLayout(filter);
        // 来源开关：当前范围里出现的每个来源一个勾选框，窄窗自动换行；没有来源时整行隐藏。
        m_sourceBar = new QWidget(this);
        m_sourceBar->setObjectName(QStringLiteral("ks_behavior_rules_sources"));
        auto* sourceLayout = new ks::ui::FlowLayout(m_sourceBar, 0, 8, 6); // 来源开关排布。
        m_sourceLabel = new QLabel(m_sourceBar);
        ks::ui::StyleParameterSecondaryText(m_sourceLabel);
        sourceLayout->addWidget(m_sourceLabel);
        m_sourceBar->hide();
        root->addWidget(m_sourceBar);
        m_catalogIdentity = Label(this);
        root->addWidget(m_catalogIdentity);

        // 3) 目录表与详情是 splitter 的两个直接面板，交给共享详情布局。
        auto* splitter = new QSplitter(this); // 目录与详情分隔器。
        m_table = new ks::ui::TableActionTableView(splitter);
        m_table->setObjectName(QStringLiteral("ks_behavior_rules_table"));
        m_model = new rules_catalog::CatalogModel(m_table);
        m_table->setModel(m_model);
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setSelectionMode(QAbstractItemView::SingleSelection);
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->verticalHeader()->hide();
        m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_table->horizontalHeader()->setStretchLastSection(true);
        m_table->setColumnWidth(0, 56);
        m_table->setColumnWidth(1, 320);
        m_table->setColumnWidth(2, 120);
        m_table->setColumnWidth(3, 200);
        // 启用列勾选：模型只转交，由本页改写草稿里的停用列表。
        m_model->toggled = [this](int entry, bool enabled) { toggleRule(entry, enabled); };
        m_fields = new ks::ui::StructuredFieldView(splitter);
        splitter->addWidget(m_table);
        splitter->addWidget(m_fields);
        root->addWidget(splitter, 1);
        auto* tableHost = ks::ui::ResultTableHost::ensure(m_table); // 静态目录：不显示操作条，允许表头排序。
        ks::ui::ResultTableCapabilities capabilities; // 复制、搜索和列选择沿用共享能力。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = true;
        tableHost->bindModel(m_table->model(), {{0, QStringLiteral("enabled")}, {1, QStringLiteral("name")},
            {2, QStringLiteral("group")}, {3, QStringLiteral("source")}, {4, QStringLiteral("editable")}}, capabilities);
        m_details = ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_fields, this, splitter, m_table, m_fields);
        // 自适应详情：条件满足时规则详情显示在主窗口右侧面板（标题“详情 · 管理行为规则”），否则仍在下方折叠；
        // 下方的条件编辑区在分隔器之外，始终留在页面里。
        ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
            m_fields,
            QStringLiteral("monitor.behavior.rules"),
            QStringLiteral("管理行为规则"));

        // 4) 条件区：标题行带只读查看入口，编辑器自然高度。
        auto* conditionHeader = new QHBoxLayout(); // 条件标题与查看按钮。
        m_conditionIdentity = Label(this);
        m_viewOriginal = new QPushButton(this);
        m_openUrl = new QPushButton(this);
        conditionHeader->addWidget(m_conditionIdentity, 1);
        conditionHeader->addWidget(m_viewOriginal);
        conditionHeader->addWidget(m_openUrl);
        ks::ui::NormalizeToolbarRow(conditionHeader);
        root->addLayout(conditionHeader);
        m_condition = new RuleConditionEditor(this);
        m_condition->setObjectName(QStringLiteral("ks_behavior_rules_condition"));
        m_condition->setVariableContext(rules::RuleVariableContext::ApiObservation);
        root->addWidget(m_condition);

        // 5) 固定底栏：主动作在前，低频动作随后，文件动作用图标。
        auto* footer = new QWidget(this); // 不随正文滚动的动作区。
        auto* footerLayout = new QVBoxLayout(footer);
        footerLayout->setContentsMargins(0, 0, 0, 0);
        auto* actions = new ks::ui::FlowLayout(nullptr, 0, 8, 6); // 窄窗换行。
        footerLayout->addLayout(actions);
        m_save = new QPushButton(footer);
        m_save->setObjectName(QStringLiteral("ks_behavior_rules_save"));
        m_discard = new QPushButton(footer);
        m_full = new QPushButton(footer);
        m_restoreDefault = new QPushButton(footer);
        m_reload = new QPushButton(footer);
        m_import = new QPushButton(footer);
        m_export = new QPushButton(footer);
        for (auto* button : {m_reload, m_import, m_export})
        {
            KswordTheme::ApplyStandardIconButtonMetrics(button);
        }
        ks::ui::SetThemeButtonIcon(m_reload, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        ks::ui::SetThemeButtonIcon(m_import, QIcon(QStringLiteral(":/Icon/codeeditor_open.svg")));
        ks::ui::SetThemeButtonIcon(m_export, QIcon(QStringLiteral(":/Icon/codeeditor_save_as.svg")));
        for (auto* button : {m_save, m_discard, m_full, m_restoreDefault, m_reload, m_import, m_export})
        {
            actions->addWidget(button);
        }
        ks::ui::NormalizeToolbarLayout(actions);
        ks::ui::ApplyFlatButtonTheme(m_save, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_status = Label(footer);
        footerLayout->addWidget(m_status);
        ks::ui::StyleSecondaryFooter(footer);
        root->addWidget(footer);

        // 6) JSON 编辑窗口（高级）：编辑器 + 检查/保存动作；文件动作仍归本页。
        m_jsonWindow = new QDialog(this);
        ks::ui::StyleSecondaryManagerWindow(m_jsonWindow);
        ks::ui::applyResponsiveWindowGeometry(m_jsonWindow, this, QSize(1000, 760), QSize(640, 480));
        auto* jsonLayout = new QVBoxLayout(m_jsonWindow); // 外围统一 6px 留白。
        jsonLayout->setContentsMargins(6, 6, 6, 6);
        m_jsonIdentity = Label(m_jsonWindow);
        jsonLayout->addWidget(m_jsonIdentity);
        m_json = new CodeEditorWidget(m_jsonWindow);
        m_json->setMaximumEditableTextBytes(rules_catalog::ProfileBytes);
        m_json->setProperty("ksword_detail_keep_layout", true);
        m_json->setMinimumSize(0, 0);
        jsonLayout->addWidget(m_json, 1);
        auto* jsonActions = new QHBoxLayout(); // JSON 窗口动作行。
        m_jsonValidate = new QPushButton(m_jsonWindow);
        m_jsonSave = new QPushButton(m_jsonWindow);
        ks::ui::ApplyFlatButtonTheme(m_jsonSave, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_jsonStatus = Label(m_jsonWindow);
        jsonActions->addWidget(m_jsonStatus, 1);
        jsonActions->addWidget(m_jsonValidate);
        jsonActions->addWidget(m_jsonSave);
        ks::ui::NormalizeToolbarRow(jsonActions);
        jsonLayout->addLayout(jsonActions);
        // 接管编辑器的打开/保存/另存为/新建：保存走确认流程，新建恢复“新建空白草稿”的原义。
        for (auto* button : m_json->findChildren<QToolButton*>())
        {
            const auto icon = button->property("ksword_editor_icon_path").toString(); // 共享编辑器的按钮身份。
            if (icon == QStringLiteral(":/Icon/codeeditor_open.svg") || icon == QStringLiteral(":/Icon/codeeditor_save.svg") ||
                icon == QStringLiteral(":/Icon/codeeditor_save_as.svg") || icon == QStringLiteral(":/Icon/codeeditor_new.svg"))
            {
                disconnect(button, &QToolButton::clicked, m_json, nullptr);
                connect(button, &QToolButton::clicked, this, [this, icon]()
                {
                    if (icon == QStringLiteral(":/Icon/codeeditor_open.svg"))
                    {
                        chooseImport();
                    }
                    else if (icon == QStringLiteral(":/Icon/codeeditor_save_as.svg"))
                    {
                        chooseExport(false);
                    }
                    else if (icon == QStringLiteral(":/Icon/codeeditor_save.svg"))
                    {
                        saveRules();
                    }
                    else
                    {
                        newDraft();
                    }
                });
            }
        }
        // 监听编辑器已有快捷键，保留用户自定义绑定。
        for (auto* shortcut : m_json->findChildren<QShortcut*>(QString(), Qt::FindDirectChildrenOnly))
        {
            shortcut->installEventFilter(this);
        }

        // 7) 信号连接与首次读取。
        m_worker = new ks::ui::AsyncOperation(this);
        m_worker->setStateChangedCallback([this]() { state(); });
        connect(m_scope, &QComboBox::currentIndexChanged, this, [this]() { rows(); });
        connect(m_filter, &QLineEdit::textChanged, this, [this]() { rows(); });
        connect(m_table->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() { select(); });
        connect(m_condition, &RuleConditionEditor::textChanged, this, [this](const QString& value)
        {
            if (!m_loading && !m_selected.isEmpty())
            {
                // 与原条件相同时撤销草稿记录，避免“有修改”误报。
                m_conditions.insert(m_selected, value);
                for (const auto& row : m_catalog.configured)
                {
                    if (row.id == m_selected && row.predicate == value)
                    {
                        m_conditions.remove(m_selected);
                    }
                }
            }
            state();
        });
        connect(m_json, &CodeEditorWidget::contentChanged, this, [this]() { state(); });
        connect(m_save, &QPushButton::clicked, this, [this]() { saveRules(); });
        connect(m_jsonSave, &QPushButton::clicked, this, [this]() { saveRules(); });
        connect(m_jsonValidate, &QPushButton::clicked, this, [this]() { submit(Action::Validate); });
        connect(m_discard, &QPushButton::clicked, this, [this]() { discardChanges(); });
        connect(m_full, &QPushButton::clicked, this, [this]() { showJson(); });
        connect(m_restoreDefault, &QPushButton::clicked, this, [this]() { restoreDefault(); });
        connect(m_reload, &QPushButton::clicked, this, [this]() { submit(Action::Reload); });
        connect(m_import, &QPushButton::clicked, this, [this]() { chooseImport(); });
        connect(m_export, &QPushButton::clicked, this, [this]() { chooseExport(false); });
        connect(m_viewOriginal, &QPushButton::clicked, this, [this]() { showOriginal(); });
        connect(m_openUrl, &QPushButton::clicked, this, [this]() { openOriginalUrl(); });
        labels();
        submit(Action::Reload);
    }

    // 语言切换：重绘文字与当前详情，不重读文件，不重建编辑器。
    void ApiBehaviorRulesManager::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_worker)
        {
            labels();
        }
    }

    // JSON 窗口快捷键：打开 → 导入；保存 → 带确认的保存流程，不再直接写正式规则。
    bool ApiBehaviorRulesManager::eventFilter(QObject* watched, QEvent* event)
    {
        if (event->type() == QEvent::Shortcut && qobject_cast<QShortcut*>(watched))
        {
            const auto* shortcut = static_cast<QShortcutEvent*>(event); // Qt 已匹配焦点范围的快捷键事件。
            for (const auto& id : {QStringLiteral("editor.open"), QStringLiteral("editor.save")})
            {
                const auto binding = ks::ui::ShortcutRegistry::instance().binding(id); // 用户当前绑定。
                if (binding.isEmpty() || binding != shortcut->key())
                {
                    continue;
                }
                if (!shortcut->isAmbiguous())
                {
                    if (id == QStringLiteral("editor.open"))
                    {
                        chooseImport();
                    }
                    else
                    {
                        saveRules();
                    }
                }
                return true;
            }
        }
        return QWidget::eventFilter(watched, event);
    }

    // 全部静态文字；规则名称和原文不翻译。
    void ApiBehaviorRulesManager::labels()
    {
        setWindowTitle(sourceText(QStringLiteral("管理行为规则")));
        m_intro->setText(sourceText(QStringLiteral("规则在监控时自动运行。修改保存后对新开始的监控生效；在项目页选中采样后点“用规则分析”可回放。")));
        m_jsonWindow->setWindowTitle(sourceText(QStringLiteral("编辑行为规则 JSON")));
        m_scope->setItemText(0, sourceText(QStringLiteral("当前规则")));
        m_scope->setItemText(1, sourceText(QStringLiteral("来源规则（Sigma/YARA）")));
        m_scope->setToolTip(sourceText(QStringLiteral("来源规则是监控时一并加载的第三方规则，条件只能查看，可以停用")));
        m_filter->setPlaceholderText(sourceText(QStringLiteral("搜索规则名称、分类、来源或作者")));
        m_model->headings = {sourceText(QStringLiteral("启用")), sourceText(QStringLiteral("名称")), sourceText(QStringLiteral("分类")),
            sourceText(QStringLiteral("来源")), sourceText(QStringLiteral("可否编辑"))};
        // 启用列四种状态的释义，顺序同 RuleSelectionState。
        m_model->stateTips = {
            sourceText(QStringLiteral("分类规则决定每条调用归到哪一类，始终运行，不能停用")),
            sourceText(QStringLiteral("勾选表示这条规则会运行；取消勾选即停用，保存规则后生效")),
            sourceText(QStringLiteral("已停用，不会运行；勾选后重新启用，保存规则后生效")),
            sourceText(QStringLiteral("整个来源“%1”已停用；在列表上方的来源开关里启用"))};
        emit m_model->headerDataChanged(Qt::Horizontal, 0, 4);
        m_sourceLabel->setText(sourceText(QStringLiteral("按来源启用：")));
        m_save->setText(sourceText(QStringLiteral("保存规则")));
        m_discard->setText(sourceText(QStringLiteral("放弃修改")));
        m_full->setText(sourceText(QStringLiteral("编辑 JSON（高级）")));
        m_restoreDefault->setText(sourceText(QStringLiteral("恢复默认规则")));
        m_reload->setAccessibleName(sourceText(QStringLiteral("重新读取规则文件")));
        m_import->setAccessibleName(sourceText(QStringLiteral("导入规则文件")));
        m_export->setAccessibleName(sourceText(QStringLiteral("导出规则")));
        m_viewOriginal->setText(sourceText(QStringLiteral("查看原文")));
        m_viewOriginal->setToolTip(sourceText(QStringLiteral("在只读窗口里查看这条规则的完整原文")));
        m_openUrl->setText(sourceText(QStringLiteral("查看原规则")));
        m_openUrl->setToolTip(sourceText(QStringLiteral("用浏览器打开原作者发布的规则页面")));
        m_jsonValidate->setText(sourceText(QStringLiteral("检查规则")));
        m_jsonValidate->setToolTip(sourceText(QStringLiteral("检查 JSON 能否正常加载，不保存")));
        m_jsonSave->setText(m_save->text());
        m_condition->setPlaceholderText(sourceText(QStringLiteral("选中一条可编辑规则后在这里修改条件")));
        // 编辑器接管的四个文件按钮使用本页含义的提示。
        for (auto* button : m_json->findChildren<QToolButton*>())
        {
            const auto icon = button->property("ksword_editor_icon_path").toString(); // 按钮身份。
            if (icon == QStringLiteral(":/Icon/codeeditor_open.svg"))
            {
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.open"), button, QStringLiteral("导入规则文件"));
            }
            else if (icon == QStringLiteral(":/Icon/codeeditor_save.svg"))
            {
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.save"), button, QStringLiteral("保存规则"));
            }
            else if (icon == QStringLiteral(":/Icon/codeeditor_save_as.svg"))
            {
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.save_as"), button, QStringLiteral("导出规则"));
            }
            else if (icon == QStringLiteral(":/Icon/codeeditor_new.svg"))
            {
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.new"), button, QStringLiteral("新建空白草稿"));
            }
        }
        renderStatus();
        sourceBar();
        select();
    }

    // 析构：先关闭异步投递，避免回执落到已销毁的控件上。
    ApiBehaviorRulesManager::~ApiBehaviorRulesManager()
    {
        m_worker->close();
    }

    // 返回 JSON 编辑器的完整草稿，保存、校验和比较都以它为准。
    QString ApiBehaviorRulesManager::text() const
    {
        return m_json->text();
    }

    // 条件草稿按规则 ID 保留，切换选择不丢失。
    bool ApiBehaviorRulesManager::conditionsDirty() const
    {
        for (const auto& row : m_catalog.configured)
        {
            if (m_conditions.contains(row.id) && m_conditions.value(row.id) != row.predicate)
            {
                return true;
            }
        }
        return false;
    }

    // 当前范围的目录：0 为规则文件中的规则，1 为来源规则。
    const QVector<RuleRow>& ApiBehaviorRulesManager::scopeRows() const
    {
        return m_scope->currentIndex() == 0 ? m_catalog.configured : m_catalog.sources;
    }

    // 当前选中行；索引失效时返回空。
    const RuleRow* ApiBehaviorRulesManager::currentRow() const
    {
        const auto current = m_table->currentIndex(); // 表格当前项。
        const auto& source = scopeRows(); // 当前范围目录。
        const int index = current.isValid() ? current.data(Qt::UserRole).toInt() : -1; // 原目录下标。
        return index >= 0 && index < source.size() ? &source[index] : nullptr;
    }

    // 按钮可用性、禁用原因和身份文字都从真实状态计算。
    void ApiBehaviorRulesManager::state()
    {
        const bool busy = m_worker->isBusy(); // 文件事务进行中。
        const bool pending = conditionsDirty(); // 条件区有未写回的修改。
        const auto draft = text(); // 当前 JSON 草稿。
        const bool current = m_catalog.valid && draft == m_snapshot; // 目录是否仍对应当前草稿。
        const bool dirty = pending || draft != m_savedText; // 是否有未保存修改。
        const bool sourceScope = m_scope->currentIndex() == 1; // 当前是否查看来源规则。

        // 1) 身份行：规则文件、保存状态与草稿来源。
        QString identity = sourceText(QStringLiteral("规则文件：%1 · %2")).arg(QFileInfo(m_profile).fileName(),
            !m_baselineKnown ? sourceText(QStringLiteral("尚未读取")) : dirty ? sourceText(QStringLiteral("有未保存的修改"))
                : sourceText(QStringLiteral("已保存"))); // 身份行文字。
        if (m_origin.isEmpty())
        {
            identity += QLatin1Char('\n') + sourceText(QStringLiteral("草稿：新建空白草稿"));
        }
        else if (QFileInfo(m_origin).absoluteFilePath().compare(QFileInfo(m_profile).absoluteFilePath(), Qt::CaseInsensitive) != 0)
        {
            identity += QLatin1Char('\n') + sourceText(QStringLiteral("草稿来自：%1")).arg(m_origin);
        }
        m_identity->setText(identity);
        m_identity->setToolTip(m_profile);
        m_jsonIdentity->setText(identity);

        // 2) 目录说明：数量、停用条数、只读说明或加载失败原因。
        QString catalog; // 目录说明文字。
        qsizetype disabled = 0; // 当前范围里已停用的规则数（按草稿里的停用列表）。
        for (const auto& scopeRow : scopeRows())
        {
            const auto selection = rules_catalog::SelectionState(scopeRow, m_model->disabledRules, m_model->disabledSources); // 运行状态。
            disabled += selection == rules_catalog::RuleSelectionState::DisabledByRule ||
                selection == rules_catalog::RuleSelectionState::DisabledBySource ? 1 : 0;
        }
        if (!sourceScope)
        {
            if (!m_catalog.valid && busy)
            {
                catalog = sourceText(QStringLiteral("正在读取规则文件…"));
            }
            else if (!m_catalog.valid)
            {
                catalog = sourceText(QStringLiteral("规则文件还没有通过检查。修正后点“检查规则”或“保存规则”。"));
            }
            else
            {
                const auto editable = std::count_if(m_catalog.configured.cbegin(), m_catalog.configured.cend(),
                    [](const RuleRow& row) { return row.editable; }); // 可编辑规则数。
                catalog = sourceText(QStringLiteral("共 %1 条规则，其中 %2 条可编辑。"))
                    .arg(m_catalog.configured.size()).arg(static_cast<qlonglong>(editable));
                if (disabled > 0)
                {
                    catalog += QLatin1Char(' ') + sourceText(QStringLiteral("%1 条已停用，不会运行。")).arg(disabled);
                }
                if (!current)
                {
                    catalog += QLatin1Char('\n') + sourceText(QStringLiteral("JSON 已修改，列表显示的是上次检查通过的规则。"));
                }
                // 加载通过但需要提醒的诊断（例如分类规则重叠）逐条列在下面，规则照常运行。
                for (const auto& warning : m_catalog.warnings)
                {
                    catalog += QLatin1Char('\n') + RuleProfileErrorText(warning);
                }
            }
        }
        else if (!m_catalog.sourcesError.isEmpty())
        {
            catalog = RuleProfileErrorText(m_catalog.sourcesError);
        }
        else if (!m_catalog.sourcesLoaded)
        {
            catalog = sourceText(QStringLiteral("正在读取来源规则…"));
        }
        else
        {
            catalog = sourceText(QStringLiteral("共 %1 条来源规则，条件只能查看，可以停用。作者、许可和原文链接见详情。"))
                .arg(m_catalog.sources.size());
            if (disabled > 0)
            {
                catalog += QLatin1Char(' ') + sourceText(QStringLiteral("%1 条已停用，不会运行。")).arg(disabled);
            }
        }
        m_catalogIdentity->setText(catalog);

        // 3) 条件区：编辑中的规则名称，或只读原因。
        const auto* row = currentRow(); // 当前选中行。
        if (!row)
        {
            m_conditionIdentity->setText(sourceText(QStringLiteral("条件：未选择规则")));
        }
        else if (sourceScope)
        {
            m_conditionIdentity->setText(sourceText(QStringLiteral("条件（只读）：来源规则的条件只能查看，可打开原文或原规则页面。")));
        }
        else if (!row->editable)
        {
            m_conditionIdentity->setText(sourceText(QStringLiteral("条件（只读）：导入的原规则不能在这里修改，可点“查看原文”。")));
        }
        else
        {
            m_conditionIdentity->setText(sourceText(QStringLiteral("条件：%1")).arg(rules_catalog::DisplayName(*row)));
        }
        m_viewOriginal->setVisible(row && !row->editable);
        m_openUrl->setVisible(row && !row->url.isEmpty());

        // 4) 动作可用性与禁用原因。
        const auto busyTip = sourceText(QStringLiteral("正在处理规则文件，请稍候")); // 事务进行中的统一提示。
        m_save->setEnabled(!busy && m_baselineKnown && dirty);
        m_save->setToolTip(busy ? busyTip : !m_baselineKnown ? sourceText(QStringLiteral("规则文件还没有读取成功，先点重新读取"))
            : !dirty ? sourceText(QStringLiteral("没有需要保存的修改"))
            : sourceText(QStringLiteral("检查并保存规则，保存前会请你确认")));
        m_jsonSave->setEnabled(m_save->isEnabled());
        m_jsonSave->setToolTip(m_save->toolTip());
        m_jsonValidate->setEnabled(!busy);
        m_discard->setEnabled(!busy && dirty);
        m_discard->setToolTip(busy ? busyTip : !dirty ? sourceText(QStringLiteral("没有未保存的修改"))
            : sourceText(QStringLiteral("丢弃全部修改，重新读取已保存的规则")));
        m_full->setEnabled(!busy);
        m_full->setToolTip(busy ? busyTip : sourceText(QStringLiteral("直接编辑规则文件全文，适合批量修改")));
        m_restoreDefault->setEnabled(!busy && m_defaultExists);
        m_restoreDefault->setToolTip(busy ? busyTip : !m_defaultExists
            ? sourceText(QStringLiteral("还没有默认规则备份，第一次保存修改时会自动生成"))
            : sourceText(QStringLiteral("把第一次保存修改前的原始规则载入草稿")));
        for (auto* button : {m_reload, m_import, m_export})
        {
            button->setEnabled(!busy);
            button->setToolTip(busy ? busyTip : button->accessibleName());
        }
        m_scope->setEnabled(!busy);
        m_sourceBar->setEnabled(!busy);
        m_condition->setEnabled(!busy && current && !sourceScope && row && row->editable);
        m_json->setReadOnly(busy);
        if (busy)
        {
            m_status->setText(sourceText(QStringLiteral("正在处理规则文件…")));
            m_jsonStatus->setText(m_status->text());
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Info);
        }
        else
        {
            renderStatus();
        }
    }

    // 范围或搜索变化：重建目录并恢复原选择。
    void ApiBehaviorRulesManager::rows()
    {
        captureCondition();
        QSignalBlocker block(m_table->selectionModel()); // 重建期间不触发选择回调。
        m_details->prepareDataRebuild();
        const auto& source = scopeRows(); // 当前范围目录。
        m_model->publish(source, m_filter->text());
        sourceBar();
        int restore = -1; // 仍可见的原选中行。
        for (int index = 0; index < m_model->visible.size(); ++index)
        {
            if (source[m_model->visible[index]].key == m_selectedKey)
            {
                restore = index;
            }
        }
        if (restore >= 0)
        {
            m_table->selectRow(restore);
        }
        block.unblock();
        select();
    }

    // 选择变化：组装详情，载入条件草稿；只读规则清空并禁用条件编辑器。
    void ApiBehaviorRulesManager::select()
    {
        captureCondition();
        const auto* row = currentRow(); // 新选中行。
        m_loading = true;
        m_selected.clear();
        if (row)
        {
            m_selectedKey = row->key;
            m_fields->setDocument(ruleDocument(*row), true);
            if (m_scope->currentIndex() == 0 && row->editable)
            {
                m_selected = row->id;
                m_condition->setText(m_conditions.value(row->id, row->predicate));
            }
            else
            {
                m_condition->clear();
            }
        }
        else
        {
            m_fields->setDocument({});
            m_condition->clear();
        }
        m_loading = false;
        state();
    }

    // 记下条件编辑器此刻的完整文字；与原条件相同则视为未修改。
    void ApiBehaviorRulesManager::captureCondition()
    {
        if (m_loading || m_selected.isEmpty() || !m_condition->isEnabled())
        {
            return;
        }
        const auto current = m_condition->text(); // 此刻全文。
        m_conditions.insert(m_selected, current);
        for (const auto& row : m_catalog.configured)
        {
            if (row.id == m_selected && row.predicate == current)
            {
                m_conditions.remove(m_selected);
            }
        }
    }

    // 组装详情：名称/说明/分类/条件/来源在前，规则 ID 与摘要收进折叠的技术信息。
    ks::ui::FieldDocument ApiBehaviorRulesManager::ruleDocument(const RuleRow& row) const
    {
        const bool sourceScope = m_scope->currentIndex() == 1; // 是否为来源规则。
        ks::ui::FieldDocument document; // 详情唯一规范文档。
        document.title = rules_catalog::DisplayName(row);
        const auto summary = rules_catalog::DisplaySummary(row); // 当前语言说明。
        // 运行状态按草稿里的停用列表显示，与启用列一致。
        QString running; // 运行状态文字。
        switch (rules_catalog::SelectionState(row, m_model->disabledRules, m_model->disabledSources))
        {
        case rules_catalog::RuleSelectionState::Classification:
            running = sourceText(QStringLiteral("始终运行（分类规则）"));
            break;
        case rules_catalog::RuleSelectionState::Enabled:
            running = sourceText(QStringLiteral("会运行"));
            break;
        case rules_catalog::RuleSelectionState::DisabledByRule:
            running = sourceText(QStringLiteral("已停用"));
            break;
        case rules_catalog::RuleSelectionState::DisabledBySource:
            running = sourceText(QStringLiteral("已停用（整个来源“%1”停用）")).arg(rules_catalog::DisplaySourceName(row.sourceId));
            break;
        }
        document.section(QStringLiteral("规则"))
            .field(QStringLiteral("名称"), rules_catalog::DisplayName(row))
            .field(QStringLiteral("说明"), summary.isEmpty() ? sourceText(QStringLiteral("无")) : summary)
            .field(QStringLiteral("运行状态"), running)
            .field(QStringLiteral("分类"), BehaviorRuleGroupText(row.group));
        if (!row.evidence.isEmpty())
        {
            document.field(QStringLiteral("证据级别"), BehaviorEvidenceText(row.evidence));
        }
        document.field(QStringLiteral("可否编辑"), row.editable ? sourceText(QStringLiteral("可编辑"))
            : sourceScope ? sourceText(QStringLiteral("只读（来源规则）")) : sourceText(QStringLiteral("只读（导入的原规则）")));
        document.section(QStringLiteral("条件"))
            .field(row.editable ? QStringLiteral("条件") : QStringLiteral("原规则内容"), row.predicate);

        // 来源与署名：来源规则须显示原作者、许可和原文链接。
        document.section(QStringLiteral("来源"))
            .field(QStringLiteral("来源"), rules_catalog::DisplaySourceLong(row));
        if (!row.originalTitle.isEmpty() && row.originalTitle != rules_catalog::DisplayName(row))
        {
            document.field(QStringLiteral("原规则标题"), row.originalTitle);
        }
        if (!row.author.isEmpty())
        {
            document.field(QStringLiteral("作者"), row.author);
        }
        if (!row.license.isEmpty())
        {
            document.field(QStringLiteral("许可"), row.license);
        }
        if (!row.url.isEmpty())
        {
            document.field(QStringLiteral("原规则链接"), row.url);
        }

        // 技术信息默认折叠。
        document.section(QStringLiteral("技术信息"))
            .field(QStringLiteral("规则 ID"), row.id);
        if (!row.jsonPointer.isEmpty())
        {
            document.field(QStringLiteral("在规则文件中的位置"), row.jsonPointer);
        }
        if (sourceScope)
        {
            document.field(QStringLiteral("来源规则包 SHA-256"), m_catalog.sourcesSha256);
        }
        else
        {
            document.field(QStringLiteral("规则集版本"), m_catalog.presetSet)
                .field(QStringLiteral("表达式版本"), m_catalog.expressionProfile)
                .field(QStringLiteral("规则文件 SHA-256"), m_catalog.hash);
        }
        if (!row.technical.isEmpty())
        {
            document.field(QStringLiteral("来源元数据"), row.technical);
        }
        document.nodes.last().initiallyExpanded = false;
        return document;
    }
    // 记录最近一次结果并显示；空消息清除结果行。
    void ApiBehaviorRulesManager::status(const QString& message, const QString& argument, bool argumentIsCode,
        ks::ui::StatusRole role)
    {
        m_statusMessage = message;
        m_statusArgument = argument;
        m_statusArgumentIsCode = argumentIsCode;
        m_statusRole = role;
        renderStatus();
    }

    // 按当前语言绘制结果；诊断码现场翻译，语言切换后同步更新。
    void ApiBehaviorRulesManager::renderStatus()
    {
        QString rendered; // 结果文字。
        if (!m_statusMessage.isEmpty())
        {
            const auto argument = m_statusArgumentIsCode ? RuleProfileErrorText(m_statusArgument) : m_statusArgument; // 参数。
            rendered = argument.isEmpty() && !m_statusMessage.contains(QStringLiteral("%1"))
                ? sourceText(m_statusMessage) : sourceText(m_statusMessage).arg(argument);
        }
        m_status->setVisible(!rendered.isEmpty());
        m_status->setText(rendered);
        m_jsonStatus->setText(rendered);
        ks::ui::ApplyStatusRole(m_status, m_statusRole);
        ks::ui::ApplyStatusRole(m_jsonStatus, m_statusRole);
    }
}

namespace ks::behavior_analysis
{
// 页签工厂：复用正式规则加载器，不建立新的规则引擎。
QWidget* CreateApiBehaviorRulesManager(QWidget* parent)
{
    return new rules_manager_detail::ApiBehaviorRulesManager(parent);
}

// 按规则 ID 定位；manager 必须是本工厂创建的控件。
bool SelectApiBehaviorRule(QWidget* manager, const QString& ruleId)
{
    auto* page = dynamic_cast<rules_manager_detail::ApiBehaviorRulesManager*>(manager); // 只接受本页类型。
    return page && page->selectRule(ruleId);
}
}
