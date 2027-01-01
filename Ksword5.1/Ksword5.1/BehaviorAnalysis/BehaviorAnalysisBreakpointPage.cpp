#include "BehaviorAnalysisBreakpointPage.h"
#include "RuleConditionEditor.h"
#include "BehaviorInputFormat.h"
#include "DataWriteWatchActions.h"
#include "ProcessModulePickerDialog.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeStopCondition.h"

#include "OfflineProjectReader.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAbstractTableModel>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QGuiApplication>
#include <QMenu>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QStringList>
#include <QVBoxLayout>
#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using namespace Ksword::BehaviorAnalysis;

    constexpr qsizetype kModuleLength = 255; // 模块文件名允许的最大 UTF-8 字节数。
    constexpr qsizetype kSymbolLength = 512; // 精确符号允许的最大 UTF-8 字节数。

    // 定位方式只用于草稿描述，不使用本地进程、内核或调试器。
    enum class LocationKind { Rva, Symbol };

    struct SaveRequest
    {
        QString manifestPath; // 按下保存时实际显示的项目清单。
        std::string projectId; // 用于辨认同路径被替换的项目。
        std::string expectedRevisionId; // 草稿基于的已提交修订。
        std::vector<BreakpointDefinition> definitions; // 全量离线定义，含保留行的 ID 和修订。
    };

    struct SaveResult
    {
        ProjectResult result; // 共享存储层的写入回执。
        ProjectInfo info; // 成功后由存储层回读的身份、修订和规范定义。
    };

    // 后台线程持租约保存冻结的定义。读取同租约下最新配置，保留其标题与说明。
    SaveResult SaveDefinitions(const SaveRequest& request)
    {
        ProjectDocument document; // 析构释放读写租约，UI 回调无需持有该对象。
        if (const auto opened = document.Open(request.manifestPath.toStdWString(), ProjectAccess::ReadWrite); !opened)
        {
            return {opened, {}};
        }
        const auto* current = document.Info(); // 读写打开后，存储层已在持锁状态重新核验头。
        if (!current || current->projectId != request.projectId)
        {
            return {{ProjectError::StaleRevision, 0, "projectId"}, {}};
        }
        auto settings = current->settings; // 只替换断点完整集合，其它设置采用当前值。
        settings.breakpointDefinitions = request.definitions;
        if (const auto saved = document.Save(settings, request.expectedRevisionId); !saved)
        {
            return {saved, {}};
        }
        return {{}, *document.Info()};
    }

    // 按存储契约裁去首尾 ASCII 空格，保留合法的其它 Unicode 空白和内部空格。
    QStringView TrimDefinition(QStringView text)
    {
        while (!text.isEmpty() && text.front() == QLatin1Char(' '))
        {
            text = text.sliced(1);
        }
        while (!text.isEmpty() && text.back() == QLatin1Char(' '))
        {
            text.chop(1);
        }
        return text;
    }

    // 检查单行文本是否能无损写为规范 UTF-8，并受存储字节配额约束。
    bool IsDefinitionText(QStringView value, qsizetype maxBytes)
    {
        if (value.isEmpty() || !value.isValidUtf16() || value.toUtf8().size() > maxBytes)
        {
            return false;
        }
        for (const QChar ch : value) // 逐字符检查，不限制一般 Unicode 名称。
        {
            const auto category = ch.category(); // 判断不可见控制和行边界。
            if (category == QChar::Other_Control || category == QChar::Separator_Line
                || category == QChar::Separator_Paragraph)
            {
                return false;
            }
        }
        return true;
    }

    // 输入已去掉外围空白的模块名，返回是否为有效的 Windows 基础文件名语法。
    bool IsModuleName(QStringView module)
    {
        static const QRegularExpression invalid(QStringLiteral(R"([/\\:*?"<>|])")); // 文件名禁用字符。
        return IsDefinitionText(module, kModuleLength) && !module.endsWith(QLatin1Char('.'))
            && !invalid.matchView(module).hasMatch();
    }

    // 输入已去掉外围空白的 RVA，返回真实数值，非法或超过 32 位时返回空值。
    std::optional<std::uint32_t> ParseRva(QStringView input)
    {
        static const QRegularExpression syntax(QStringLiteral("\\A(?:0[xX])?([0-9a-fA-F]{1,8})\\z"));
        const auto match = syntax.matchView(input); // 捕获不含可选 0x 前缀的数值部分。
        if (!match.hasMatch())
        {
            return {};
        }
        return match.captured(1).toUInt(nullptr, 16); // 语法已限制为无符号 32 位。
    }

    // 按存储层的 ASCII 大小写规则比较模块标签，非 ASCII 字节按原值比较。
    bool SameModule(std::string_view left, std::string_view right)
    {
        const auto fold = [](char ch) { return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A')) : ch; };
        return std::equal(left.begin(), left.end(), right.begin(), right.end(),
            [&](char a, char b) { return fold(a) == fold(b); });
    }

    // 返回已有定义的表单定位类型和输入文字，RVA 使用人可读的十六进制。
    LocationKind DefinitionKind(const BreakpointDefinition& definition)
    {
        return std::holds_alternative<BreakpointRva>(definition.location) ? LocationKind::Rva : LocationKind::Symbol;
    }

    QString LocationText(const BreakpointDefinition& definition)
    {
        if (const auto* rva = std::get_if<BreakpointRva>(&definition.location))
        {
            return QStringLiteral("0x%1").arg(QString::number(rva->rva, 16).toUpper());
        }
        return QString::fromStdString(std::get<BreakpointSymbol>(definition.location).symbol);
    }

    // 精确身份来自已保存的资料；在表单和单元格提示里原样展示。
    QString IdentityText(const BreakpointDefinition& definition)
    {
        QStringList details; // 按需包含映像散列和 PDB 身份。
        if (definition.module.imageSha256)
        {
            details.append(sourceText(QStringLiteral("映像 SHA-256：%1"))
                .arg(QString::fromStdString(*definition.module.imageSha256)));
        }
        const auto* symbol = std::get_if<BreakpointSymbol>(&definition.location); // RVA 不含 PDB 标识。
        if (symbol && symbol->pdb)
        {
            details.append(sourceText(QStringLiteral("PDB：%1 · %2"))
                .arg(QString::fromStdString(symbol->pdb->guid), QString::number(symbol->pdb->age)));
        }
        if (definition.condition)
        {
            details.append(sourceText(QStringLiteral("断点条件：%1"))
                .arg(QString::fromStdString(definition.condition->source))); // 完整规则同源用于表格tooltip与编辑身份。
        }
        return details.join(QLatin1Char('\n'));
    }

    // 初始化状态标签；数据采用纯文本以保留符号中的尖括号等字符。
    QLabel* StatusLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 由承载本标签的工作区接管。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        return label;
    }

    // 创建共享主题的标准图标按钮，文案在语言刷新时设置。
    QPushButton* IconButton(QWidget* parent, const QString& resource,
        ks::ui::FlatButtonTone tone = ks::ui::FlatButtonTone::Neutral)
    {
        auto* button = new QPushButton(parent); // 所有者为相应动作区或列表工具带。
        KswordTheme::ApplyStandardIconButtonMetrics(button);
        ks::ui::ApplyFlatButtonTheme(button, tone, ks::ui::FlatButtonAppearance::Solid);
        ks::ui::SetThemeButtonIcon(button, QIcon(resource));
        return button;
    }
}

// 草稿模型保留完整文本。增删改单行，表单用持久索引识别编辑对象。
class BreakpointDraftModel final : public QAbstractTableModel
{
public:
    using QAbstractTableModel::QAbstractTableModel;

    // 接收 Qt 父索引，返回根层行数或零，模型没有子行。
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(m_rows.size());
    }

    // 接收 Qt 父索引，返回三个互补的草稿字段列或零。
    int columnCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : 3;
    }

    // 从指定行列返回显示、可访问或悬停文本，用于保留完整的模块名与符号。
    QVariant data(const QModelIndex& index, int role) const override
    {
        const auto* draft = draftAt(index.row()); // 当前单元格的草稿定义。
        if (!index.isValid() || !draft || (role != Qt::DisplayRole && role != Qt::ToolTipRole
            && role != Qt::AccessibleTextRole))
        {
            return {};
        }
        if (role == Qt::ToolTipRole && index.column() <= 1)
        {
            const auto identity = IdentityText(*draft); // 同名候选项可借精确身份区分。
            const auto value = index.column() == 0 ? QString::fromStdString(draft->module.name) : displayLocation(*draft);
            return identity.isEmpty() ? value : value + QLatin1Char('\n') + identity;
        }
        switch (index.column())
        {
        case 0:
            return QString::fromStdString(draft->module.name);
        case 1:
            return displayLocation(*draft);
        case 2:
        {
            // 保存状态：与项目中已保存的定义比较；停用的定义额外标注。
            const auto saved = saveState(*draft); // 已保存 / 已修改 / 未保存。
            return draft->enabled ? saved : sourceText(QStringLiteral("%1 · 已停用")).arg(saved);
        }
        default:
            return {};
        }
    }

    // 输入项目中已保存的定义，作为“已保存/已修改/未保存”的比较基准；只刷新状态列。
    void setBaseline(const std::vector<BreakpointDefinition>& baseline)
    {
        m_baseline = baseline;
        if (rowCount() > 0)
        {
            emit dataChanged(index(0, 2), index(rowCount() - 1, 2));
        }
    }

    // 返回一行草稿相对项目的保存状态文字。
    QString saveState(const BreakpointDefinition& draft) const
    {
        if (std::find(m_baseline.begin(), m_baseline.end(), draft) != m_baseline.end())
        {
            return sourceText(QStringLiteral("已保存"));
        }
        const bool known = !draft.breakpointDefinitionId.empty() && std::any_of(m_baseline.begin(), m_baseline.end(),
            [&](const BreakpointDefinition& saved) { return saved.breakpointDefinitionId == draft.breakpointDefinitionId; });
        return known ? sourceText(QStringLiteral("已修改，未保存")) : sourceText(QStringLiteral("未保存"));
    }

    // 返回指定水平栏的本地化标签。垂直表头和其它角色沿用 Qt 默认实现。
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation == Qt::Horizontal && role == Qt::DisplayRole)
        {
            switch (section)
            {
            case 0:
                return sourceText(QStringLiteral("模块文件名"));
            case 1:
                return sourceText(QStringLiteral("断点位置"));
            case 2:
                return sourceText(QStringLiteral("保存状态"));
            }
        }
        return QAbstractTableModel::headerData(section, orientation, role);
    }

    // 返回给定行的只读草稿或 nullptr，调用方在修改模型前消费返回值。
    const BreakpointDefinition* draftAt(int row) const
    {
        return row >= 0 && row < rowCount() ? &m_rows.at(row) : nullptr;
    }

    // 为列表和当前编辑对象生成同一定位文字，保持位置类型与数值一致。
    static QString displayLocation(const BreakpointDefinition& draft)
    {
        return DefinitionKind(draft) == LocationKind::Rva
            ? sourceText(QStringLiteral("偏移 %1")).arg(LocationText(draft))
            : sourceText(QStringLiteral("符号 %1")).arg(LocationText(draft));
    }

    // 忽略正编辑的行，检查是否存在同模块、同类型且同定位值的另一草稿。
    bool contains(const BreakpointDefinition& candidate, int excludedRow) const
    {
        for (int row = 0; row < rowCount(); ++row) // 单选表未接代理，源行可直接比较。
        {
            const auto& draft = m_rows.at(row); // 只读对比现有定义。
            if (row != excludedRow && draft.location == candidate.location
                && draft.module.imageSha256 == candidate.module.imageSha256
                && SameModule(draft.module.name, candidate.module.name))
            {
                return true;
            }
        }
        return false;
    }

    // 接收经校验的草稿以及已确认的编辑行，空行号 -1 表示新增；返回提交行索引。
    QModelIndex put(int row, const BreakpointDefinition& draft)
    {
        if (row >= 0)
        {
            m_rows[row] = draft;
            emit dataChanged(index(row, 0), index(row, 2));
            return index(row, 0);
        }
        row = rowCount();
        beginInsertRows({}, row, row);
        m_rows.push_back(draft);
        endInsertRows();
        return index(row, 0);
    }

    // 接收由页面确认的模型行号，删除该行并更新持久索引。
    void erase(int row)
    {
        beginRemoveRows({}, row, row);
        m_rows.erase(m_rows.begin() + row);
        endRemoveRows();
    }

    // 按项目读回或写回的权威定义更新整表，调用前先清除编辑对象。
    void replaceRows(const std::vector<BreakpointDefinition>& rows)
    {
        beginResetModel();
        m_rows = rows;
        endResetModel();
    }

    // 返回当前完整草稿，调用方保存时据此拷贝为异步值请求。
    const std::vector<BreakpointDefinition>& rows() const
    {
        return m_rows;
    }

    // 语言变化只刷新已投影的表头和单元格文字。
    void retranslate()
    {
        emit headerDataChanged(Qt::Horizontal, 0, 2);
        if (rowCount() > 0)
        {
            emit dataChanged(index(0, 0), index(rowCount() - 1, 2));
        }
    }

private:
    std::vector<BreakpointDefinition> m_rows; // 只包含用户已提交到列表的断点定义草稿。
    std::vector<BreakpointDefinition> m_baseline; // 项目中已保存的定义，用于计算保存状态列。
};

BehaviorAnalysisBreakpointPage::BehaviorAnalysisBreakpointPage(QWidget* parent)
    : BehaviorAnalysisBreakpointPage(parent, nullptr)
{
    // 独立入口与统一工作区使用同一编辑器和项目保存路径。
}

BehaviorAnalysisBreakpointPage::BehaviorAnalysisBreakpointPage(QWidget* parent, ks::ui::ParameterWorkspace* sharedWorkspace)
    : QWidget(parent), m_embedded(sharedWorkspace != nullptr)
{
    auto* root = new QVBoxLayout(this); // 工作台已有页框，子页只接共享参数工作区。
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(6);
    m_workspace = sharedWorkspace ? sharedWorkspace : new ks::ui::ParameterWorkspace(this, 370);
    m_results = m_embedded ? root : m_workspace->results();
    m_saveOperation = new ks::ui::AsyncOperation(this);
    if (!m_embedded)
    {
        root->addWidget(m_workspace);
    }
    createForm();
    createList();
    retranslate();
    if (!m_embedded)
    {
        m_workspace->finish();
    }
}

// 关闭共享回调门禁。后台已受理的项目写入仍按存储层的提交规则完成。
BehaviorAnalysisBreakpointPage::~BehaviorAnalysisBreakpointPage()
{
    m_saveOperation->close();
}

void BehaviorAnalysisBreakpointPage::createForm()
{
    m_form = new QGroupBox(m_workspace);
    auto* form = new QFormLayout(m_form); // 窄栏下标签换行，参数正文仅向下滚动。
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_module = new QLineEdit(m_form);
    m_kind = new QComboBox(m_form);
    m_location = new QLineEdit(m_form);
    m_condition = new RuleConditionEditor(m_form); // 普通输入与展开代码模式共用原文及现有参数表单。
    m_condition->setMaxLength(8192); // 真正上限仍按准备器的UTF-8字节数计算。
    m_enabled = new QCheckBox(m_form);
    m_enabled->setChecked(true);

    // 标签保留原生伙伴关联，支持键盘和辅助技术理解字段含义。
    m_moduleLabel = new QLabel(m_form);
    m_kindLabel = new QLabel(m_form);
    m_locationLabel = new QLabel(m_form);
    m_conditionLabel = new QLabel(m_form);
    m_conditionLabel->setBuddy(m_condition);
    m_moduleLabel->setBuddy(m_module);
    m_kindLabel->setBuddy(m_kind);
    m_locationLabel->setBuddy(m_location);
    m_editTarget = StatusLabel(m_form);
    form->addRow(m_editTarget);
    m_editIdentity = StatusLabel(m_form);
    form->addRow(m_editIdentity);
    // 模块名可手填，也可从运行中的进程里选；选择只填写文件名，不附加调试。
    auto* moduleRow = new QWidget(m_form);
    auto* moduleLayout = new QHBoxLayout(moduleRow);
    moduleLayout->setContentsMargins(0, 0, 0, 0);
    moduleLayout->setSpacing(8);
    m_pickModule = IconButton(moduleRow, QStringLiteral(":/Icon/process_list.svg"));
    moduleLayout->addWidget(m_module, 1);
    moduleLayout->addWidget(m_pickModule);
    form->addRow(m_moduleLabel, moduleRow);
    form->addRow(m_kindLabel, m_kind);
    form->addRow(m_locationLabel, m_location);
    // RVA 输入旁的解析回显，确认输入被理解成哪个十六进制偏移。
    m_locationEcho = StatusLabel(m_form);
    ks::ui::StyleParameterSecondaryText(m_locationEcho);
    form->addRow(m_locationEcho);
    connect(m_pickModule, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::pickModuleFromProcess);
    form->addRow(m_conditionLabel, m_condition);
    form->addRow(m_enabled);
    m_workspace->parameters()->addWidget(m_form);
    ks::ui::StyleParameterSection(m_form);

    // 提交和放弃输入固定在表单下面，随参数滚动仍可访问。
    m_commit = new QPushButton(m_workspace);
    ks::ui::ApplyFlatButtonTheme(m_commit, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    m_clear = IconButton(m_workspace, QStringLiteral(":/Icon/log_cancel_track.svg"));
    if (m_embedded)
    {
        // 定义提交是草稿编辑，紧邻定义字段；固定底栏只保留原生执行动作。
        auto* controls = new QWidget(m_form); // 自然高度的草稿操作行，窄栏允许换行。
        auto* actions = new ks::ui::FlowLayout(controls, 0, 8, 8);
        actions->addWidget(m_commit);
        actions->addWidget(m_clear);
        form->addRow(controls);
        ks::ui::NormalizeToolbarLayout(actions);
    }
    else
    {
        m_workspace->actions()->addWidget(m_commit);
        m_workspace->actions()->addWidget(m_clear);
        m_workspace->actions()->addStretch();
        ks::ui::NormalizeToolbarRow(m_workspace->actions());
    }
    connect(m_commit, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::commitForm);
    connect(m_clear, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::clearForm);

    // 普通文本不触发应用。Enter 单独提交当前表单，Tab 保留 Qt 原生遍历。
    connect(m_module, &QLineEdit::returnPressed, this, &BehaviorAnalysisBreakpointPage::commitForm);
    connect(m_location, &QLineEdit::returnPressed, this, &BehaviorAnalysisBreakpointPage::commitForm);
    connect(m_condition, &RuleConditionEditor::returnPressed, this, &BehaviorAnalysisBreakpointPage::commitForm);
    connect(m_module, &QLineEdit::textChanged, this, &BehaviorAnalysisBreakpointPage::formChanged);
    connect(m_location, &QLineEdit::textChanged, this, &BehaviorAnalysisBreakpointPage::formChanged);
    connect(m_condition, &RuleConditionEditor::textChanged, this, &BehaviorAnalysisBreakpointPage::formChanged);
    connect(m_kind, &QComboBox::currentIndexChanged, this, &BehaviorAnalysisBreakpointPage::formChanged);
    connect(m_enabled, &QCheckBox::toggled, this, &BehaviorAnalysisBreakpointPage::formChanged);
}

void BehaviorAnalysisBreakpointPage::createList()
{
    auto* toolbar = new QWidget(m_workspace); // 草稿列表管理动作，与表单提交分开。
    auto* tools = new QHBoxLayout(toolbar); // 列表操作与项目保存等高排列。
    ks::ui::StylePrimaryToolbar(toolbar);
    m_edit = IconButton(toolbar, QStringLiteral(":/Icon/rxpf_write.svg"));
    m_remove = IconButton(toolbar, QStringLiteral(":/Icon/log_clear.svg"), ks::ui::FlatButtonTone::Danger);
    m_prepareLive = IconButton(toolbar, QStringLiteral(":/Icon/process_start.svg"));
    tools->addWidget(m_edit);
    tools->addWidget(m_remove);
    tools->addWidget(m_prepareLive);
    tools->addStretch();
    m_openPending = IconButton(toolbar, QStringLiteral(":/Icon/process_refresh.svg"));
    m_openPending->setObjectName(QStringLiteral("behavior_analysis_breakpoint_load_pending"));
    m_save = IconButton(toolbar, QStringLiteral(":/Icon/disk_save.svg"), ks::ui::FlatButtonTone::Accent);
    // 没有打开项目时显示“打开项目”，跳到“项目”子页；有项目后隐藏。
    m_openProject = new QPushButton(toolbar);
    m_openProject->setObjectName(QStringLiteral("behavior_analysis_breakpoint_open_project"));
    tools->addWidget(m_openProject);
    tools->addWidget(m_openPending);
    tools->addWidget(m_save);
    ks::ui::NormalizeToolbarRow(tools);
    m_results->addWidget(toolbar);
    connect(m_openProject, &QPushButton::clicked, this, [] {
        ks::ui::RequestFocusRegisteredPage(QStringLiteral("monitor"), QStringLiteral("monitor.behavior_analysis.samples"));
    });

    // 明确区分本页实际能验证的状态和草稿列表中的启用意图。
    m_activation = StatusLabel(m_workspace);
    m_projectLabel = StatusLabel(m_workspace);
    m_projectStatus = StatusLabel(m_workspace);
    m_summary = StatusLabel(m_workspace);
    m_feedbackLabel = StatusLabel(m_workspace);
    m_results->addWidget(m_projectLabel);
    m_results->addWidget(m_projectStatus);
    m_results->addWidget(m_activation);
    m_activation->setVisible(!m_embedded); // 统一页的原生状态由下方唯一控制器展示。
    m_results->addWidget(m_summary);
    m_results->addWidget(m_feedbackLabel);

    // 草稿列表操作由本页工具带承载，关闭重复的快照表格操作条。
    m_table = new ks::ui::TableActionTableView(m_workspace);
    m_drafts = new BreakpointDraftModel(m_table);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->verticalHeader()->hide();
    ks::ui::ResultTableCapabilities capabilities; // 本表各共享能力的明确选择。
    capabilities.headerClickSorting = false;
    capabilities.actionBar = ks::ui::TableActionBarMode::None;
    ks::ui::ResultTableHost::ensure(m_table)->bindModel(m_drafts,
        {{0, QStringLiteral("module")}, {1, QStringLiteral("location")}, {2, QStringLiteral("draft_state")}},
        capabilities);
    m_results->addWidget(m_table, 1);

    // 移动列表选区只影响按钮资格。双击或编辑按钮才载入表单。
    connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged,
        this, &BehaviorAnalysisBreakpointPage::updateControls);
    connect(m_table, &QTableView::doubleClicked, this, &BehaviorAnalysisBreakpointPage::editSelection);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu); // 右键菜单提供编辑、删除、在进程中启用与复制。
    connect(m_table, &QTableView::customContextMenuRequested, this, &BehaviorAnalysisBreakpointPage::showTableMenu);
    connect(m_edit, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::editSelection);
    connect(m_remove, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::removeSelection);
    connect(m_prepareLive, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::prepareLiveSelection);
    connect(m_openPending, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::openPendingProject);
    connect(m_save, &QPushButton::clicked, this, &BehaviorAnalysisBreakpointPage::saveProject);
}

// 输入原控制页的草稿端口；刷新按钮资格，不启动查询、调试器或第二份常驻会话。
void BehaviorAnalysisBreakpointPage::setLivePreparation(LivePreparation prepare)
{
    m_livePreparation = std::move(prepare);
    updateControls();
}

// 输入当前列表单选：先选目标进程，在其已加载模块中按定义的模块名自动匹配，再带入实时调试区。
void BehaviorAnalysisBreakpointPage::prepareLiveSelection()
{
    const auto rows = m_table->selectionModel()->selectedRows(); // 不使用仍未提交的表单输入。
    const auto* selected = rows.size() == 1 ? m_drafts->draftAt(rows.front().row()) : nullptr;
    if (!selected || m_saving || !m_livePreparation || !selected->enabled ||
        selected->breakpointDefinitionId.empty() ||
        std::find(m_project.definitions.begin(), m_project.definitions.end(), *selected) == m_project.definitions.end())
    {
        return;
    }
    const auto definition = *selected; // 选择窗会进入事件循环，不能跨越它持有模型行指针。
    const auto project = m_project; // 冻结已保存定义的真正项目，不采用选择器返回后的新上下文。
    const auto* location = std::get_if<BreakpointRva>(&definition.location); // 调试符号不冒充PE导出。
    if (!location || !location->rva)
    {
        return;
    }
    const auto rva = location->rva; // 选择窗期间复制 RVA 值，不再引用 definition 内部。
    const QPointer<BehaviorAnalysisBreakpointPage> alive(this); // 选择窗期间工作台可被关闭。
    const auto picked = PickProcessModule(this, 0, 0, QString::fromStdString(definition.module.name));
    if (!alive || !picked)
    {
        return;
    }
    if (!m_project.matches(project) || m_project.revisionId != project.revisionId || m_saving ||
        std::find(m_project.definitions.begin(), m_project.definitions.end(), definition) == m_project.definitions.end())
    {
        return; // 选择模块期间项目或定义已变化，不能将旧位置标为新项目的定义。
    }
    // 模块文件名是定义的匹配条件；实际是否装载及 RVA 是否可执行由开始监控时的准入判断。
    if (QFileInfo(picked->modulePath).fileName().compare(QString::fromStdString(definition.module.name), Qt::CaseInsensitive) != 0)
    {
        ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning, sourceText(QStringLiteral("模块不匹配")),
            sourceText(QStringLiteral("所选模块 %1 与断点定义的模块 %2 不同。请选择同名模块，或先修改断点定义。"))
                .arg(picked->moduleName, QString::fromStdString(definition.module.name)));
        return;
    }
    if (m_livePreparation)
    {
        // 定义里的条件一并带入，实时调试区只保留这一个条件来源。
        const auto condition = definition.condition
            ? QString::fromStdString(definition.condition->source) : QString(); // 定义保存的条件原文。
        m_livePreparation(picked->modulePath, rva, QString::fromStdString(definition.breakpointDefinitionId),
            project.manifestPath, picked->pid, picked->creation, condition);
    }
}

// 选进程 → 列出模块 → 选模块（可再选导出函数）：填入模块文件名；选了导出函数时切到 RVA 方式并填入它的偏移。
void BehaviorAnalysisBreakpointPage::pickModuleFromProcess()
{
    if (m_saving || m_project.id.isEmpty())
    {
        return;
    }
    const QPointer<BehaviorAnalysisBreakpointPage> alive(this); // 选择窗期间页面可能关闭。
    const bool rvaMode = m_kind->currentData().toInt() == static_cast<int>(LocationKind::Rva); // 当前是否 RVA 方式。
    const auto picked = PickProcessModule(this, 0, 0, TrimDefinition(m_module->text()).toString(),
        ModuleExportUse::Rva, rvaMode ? TrimDefinition(m_location->text()).toString() : QString());
    if (!alive || !picked || picked->moduleName.isEmpty())
    {
        return;
    }
    m_module->setText(picked->moduleName);
    if (picked->exportEntry)
    {
        // 导出函数按模块内偏移保存；调试符号方式需要 PDB，这里不改写符号名。
        const int rvaIndex = m_kind->findData(static_cast<int>(LocationKind::Rva)); // RVA 选项索引。
        if (rvaIndex >= 0)
        {
            m_kind->setCurrentIndex(rvaIndex);
        }
        m_location->setText(QStringLiteral("0x%1").arg(QString::number(picked->exportEntry->rva, 16).toUpper()));
    }
    m_location->setFocus(Qt::OtherFocusReason);
}

// 右键菜单显式使用不透明主题样式；动作与工具栏按钮共用同一实现和可用条件。
void BehaviorAnalysisBreakpointPage::showTableMenu(const QPoint& position)
{
    const auto index = m_table->indexAt(position); // 右键所在行。
    if (index.isValid())
    {
        m_table->selectionModel()->setCurrentIndex(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    }
    const auto* draft = index.isValid() ? m_drafts->draftAt(index.row()) : nullptr; // 右键所在定义。
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    auto* edit = menu.addAction(sourceText(QStringLiteral("编辑")));
    edit->setEnabled(m_edit->isEnabled() && draft);
    auto* live = menu.addAction(sourceText(QStringLiteral("在进程中启用…")));
    live->setEnabled(m_prepareLive->isEnabled() && draft);
    auto* copy = menu.addAction(sourceText(QStringLiteral("复制模块名和位置")));
    copy->setEnabled(draft != nullptr);
    menu.addSeparator();
    auto* remove = menu.addAction(sourceText(QStringLiteral("删除")));
    remove->setEnabled(m_remove->isEnabled() && draft);
    const auto copyText = draft ? QStringLiteral("%1 %2").arg(QString::fromStdString(draft->module.name),
        BreakpointDraftModel::displayLocation(*draft)) : QString(); // 菜单打开前冻结复制内容。
    const auto* chosen = menu.exec(m_table->viewport()->mapToGlobal(position));
    if (chosen == edit)
    {
        editSelection();
    }
    else if (chosen == live)
    {
        prepareLiveSelection();
    }
    else if (chosen == copy)
    {
        QGuiApplication::clipboard()->setText(copyText);
    }
    else if (chosen == remove)
    {
        removeSelection();
    }
}

// 当前项目变化时通知工作台，实时调试区据此把内存快照默认保存到同一项目。
void BehaviorAnalysisBreakpointPage::notifyProjectChanged()
{
    if (m_notifiedManifest == m_project.manifestPath || !projectChanged)
    {
        return;
    }
    m_notifiedManifest = m_project.manifestPath;
    projectChanged(m_project.manifestPath, m_project.title);
}

void BehaviorAnalysisBreakpointPage::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_drafts)
    {
        retranslate();
    }
}

// 工作台只把核验成功的项目交给该页；读取失败时仍可查看原项目和草稿。
void BehaviorAnalysisBreakpointPage::setProjectContext(const ProjectSnapshot& snapshot)
{
    if (snapshot.problem.status != ReadStatus::Ready || snapshot.manifestPath.isEmpty()
        || snapshot.id.isEmpty() || snapshot.revisionId.isEmpty())
    {
        return;
    }
    acceptProject({snapshot.manifestPath, snapshot.id, snapshot.title, snapshot.revisionId,
        snapshot.generation, snapshot.breakpointDefinitions});
}

bool BehaviorAnalysisBreakpointPage::ProjectContext::matches(const ProjectContext& other) const
{
    return manifestPath == other.manifestPath && id == other.id;
}

bool BehaviorAnalysisBreakpointPage::hasDraftChanges() const
{
    return m_drafts->rows() != m_project.definitions;
}

// 获得已核验的目录回读。仅标题、说明或采样更新时，可以保留原定义草稿。
void BehaviorAnalysisBreakpointPage::acceptProject(ProjectContext project)
{
    const bool sameProject = m_project.matches(project); // 路径与真实项目 UUID 都须匹配。
    if (sameProject && project.generation < m_project.generation)
    {
        return;
    }
    if (!m_saving && sameProject && project.definitions == m_project.definitions)
    {
        m_project = std::move(project);
        notifyProjectChanged();
        m_pendingProject.reset();
        if (m_revisionStale)
        {
            m_revisionStale = false;
            m_saveError = ProjectError::None;
        }
        updateControls();
        return;
    }
    if (!m_saving && !hasDraftChanges() && !hasFormChanges())
    {
        loadProject(std::move(project));
        return;
    }
    // 换项目、定义冲突或写入途中仍保留列表与未提交表单，等待用户处理。
    m_pendingProject = std::move(project);
    updateControls();
}

// 已确认允许更换基准。以稳定 ID 恢复同项目的单选，写回新行则按定义内容认领。
void BehaviorAnalysisBreakpointPage::loadProject(ProjectContext project)
{
    std::optional<BreakpointDefinition> selected; // 模型重置前保留当前单选的值。
    const auto* old = m_drafts->draftAt(m_table->currentIndex().row()); // 同步取值，不能跨模型重置使用。
    if (old && m_project.matches(project))
    {
        selected = *old;
    }
    clearForm();
    m_project = std::move(project);
    m_pendingProject.reset();
    m_revisionStale = false;
    m_saveError = ProjectError::None;
    m_saved = false;
    m_drafts->replaceRows(m_project.definitions);
    m_drafts->setBaseline(m_project.definitions); // 保存状态列以刚载入的项目定义为基准。
    notifyProjectChanged();
    // 回读可能按稳定 ID 重排列表，因此不能恢复上一次的行号。
    for (int row = 0; selected && row < m_drafts->rowCount(); ++row)
    {
        const auto& next = *m_drafts->draftAt(row); // 新基准中的候选选择。
        const bool match = selected->breakpointDefinitionId.empty()
            ? selected->module == next.module && selected->location == next.location
            : selected->breakpointDefinitionId == next.breakpointDefinitionId;
        if (match)
        {
            m_table->selectionModel()->setCurrentIndex(m_drafts->index(row, 0),
                QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            break;
        }
    }
    updateControls();
}

// 有修改时需用户明确确认丢弃，确认期间若换了候选项目或修订则保留原草稿。
void BehaviorAnalysisBreakpointPage::openPendingProject()
{
    if (m_saving || !m_pendingProject)
    {
        return;
    }
    const auto pending = *m_pendingProject; // 冻结确认框关联的项目和修订。
    if (hasDraftChanges() || hasFormChanges())
    {
        const QPointer<BehaviorAnalysisBreakpointPage> guard(this); // 确认框期间页面可能关闭。
        // 主程序统一安装 ThemedMessageBox 事件过滤器，接管标准确认框的首帧样式。
        const auto answer = QMessageBox::question(this, sourceText(QStringLiteral("载入项目断点")),
            sourceText(QStringLiteral("放弃当前断点草稿和表单改动，载入已保存的定义？")),
            QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Cancel);
        if (!guard || answer != QMessageBox::Discard || m_saving || !m_pendingProject
            || !m_pendingProject->matches(pending) || m_pendingProject->revisionId != pending.revisionId)
        {
            return;
        }
    }
    loadProject(*m_pendingProject);
}

// 仅在明确按下保存时写入。冻结完整草稿，成功采用 ProjectDocument 的实际修订和定义。
void BehaviorAnalysisBreakpointPage::saveProject()
{
    if (m_saving || m_project.id.isEmpty() || m_revisionStale || !hasDraftChanges()
        || (m_pendingProject && m_project.matches(*m_pendingProject)))
    {
        return;
    }
    if (hasFormChanges())
    {
        reportError(Feedback::PendingEdit);
        return;
    }
    // 保存会删掉项目里已有的定义时先确认：列出将被删除的定义，说明保存后无法从页面恢复。
    QStringList removed; // 将从项目中删除的已保存定义。
    for (const auto& saved : m_project.definitions)
    {
        const bool kept = std::any_of(m_drafts->rows().begin(), m_drafts->rows().end(), [&](const BreakpointDefinition& row) {
            return !saved.breakpointDefinitionId.empty() && row.breakpointDefinitionId == saved.breakpointDefinitionId;
        });
        if (!kept)
        {
            removed.push_back(QStringLiteral("%1 %2").arg(QString::fromStdString(saved.module.name),
                BreakpointDraftModel::displayLocation(saved)));
        }
    }
    if (!removed.isEmpty())
    {
        const auto revision = m_project.revisionId; // 确认期间项目若被刷新则放弃本次保存。
        const QPointer<BehaviorAnalysisBreakpointPage> alive(this); // 确认框期间页面可能关闭。
        ks::ui::DestructiveConfirmRequest confirm; // 统一高危确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("保存断点"));
        confirm.headline = sourceText(QStringLiteral("保存后，项目“%1”中的 %2 条断点定义会被删除。"))
            .arg(m_project.title).arg(removed.size());
        confirm.actionTitle = sourceText(QStringLiteral("删除并保存"));
        confirm.targetDescription = removed.mid(0, 10).join(QLatin1Char('\n'));
        confirm.riskDescription = sourceText(QStringLiteral("删除的定义保存后无法在此页恢复；已有采样不受影响。"));
        if (removed.size() > 10)
        {
            confirm.detailedText = removed.join(QLatin1Char('\n'));
        }
        if (!ks::ui::confirmDestructiveAction(this, confirm) || !alive || m_saving ||
            m_project.revisionId != revision || !hasDraftChanges())
        {
            return;
        }
    }
    SaveRequest request{m_project.manifestPath, m_project.id.toStdString(),
        m_project.revisionId.toStdString(), m_drafts->rows()}; // 固定原项目，后续切换不改变目标。
    m_saving = true;
    m_saved = false;
    m_saveError = ProjectError::None;
    const auto ticket = m_saveOperation->submitTransaction<SaveRequest, SaveResult>(std::move(request), SaveDefinitions,
        [this](const SaveResult& saved, quint64) {
            m_saving = false;
            if (!saved.result)
            {
                reportSaveFailure(saved.result.error);
                return true;
            }
            // UI 此时仍绑定写入目标。写入中到达的另一项目保留为待载入项。
            const auto manifest = m_project.manifestPath; // 回执和工作台刷新使用同一清单身份。
            auto pending = std::move(m_pendingProject); // 不让模型重置吞掉先前的项目切换。
            const auto& info = saved.info; // 从持租约的文档返回的权威头。
            loadProject({manifest, QString::fromStdString(info.projectId), QString::fromStdString(info.settings.title),
                QString::fromStdString(info.revisionId), info.generation, info.settings.breakpointDefinitions.value_or(
                    std::vector<BreakpointDefinition>{})});
            m_pendingProject = std::move(pending);
            if (m_pendingProject && m_project.matches(*m_pendingProject))
            {
                auto latest = std::move(*m_pendingProject); // 可能早于保存提交，交给代次校验。
                m_pendingProject.reset();
                acceptProject(std::move(latest));
            }
            m_saved = true;
            updateControls();
            if (projectDefinitionsSaved)
            {
                projectDefinitionsSaved(manifest, QString::fromStdString(info.projectId));
            }
            return true;
        }, [this](std::exception_ptr) {
            m_saving = false;
            reportSaveFailure(ProjectError::IoError);
        });
    if (!ticket)
    {
        m_saving = false;
        reportSaveFailure(ProjectError::WriterBusy);
        return;
    }
    updateControls();
}

// 完成失败回执。写入期间若已回读同一未修改的定义，可以保留草稿并更新基准。
void BehaviorAnalysisBreakpointPage::reportSaveFailure(ProjectError error)
{
    m_saveError = error;
    m_revisionStale = error == ProjectError::StaleRevision;
    if (m_pendingProject && m_project.matches(*m_pendingProject)
        && m_pendingProject->definitions == m_project.definitions)
    {
        auto latest = std::move(*m_pendingProject); // 只有更晚读取才能解释刚发生的修订冲突。
        m_pendingProject.reset();
        if (!m_revisionStale || latest.generation > m_project.generation)
        {
            acceptProject(std::move(latest));
        }
    }
    updateControls();
}

void BehaviorAnalysisBreakpointPage::retranslate()
{
    const QSignalBlocker blocker(m_kind); // 切换语言时不改变录入值或草稿身份。
    if (m_kind->count() == 0)
    {
        m_kind->addItem(sourceText(QStringLiteral("模块内偏移（RVA）")), static_cast<int>(LocationKind::Rva));
        m_kind->addItem(sourceText(QStringLiteral("调试符号（暂不支持在进程中启用）")), static_cast<int>(LocationKind::Symbol));
    }
    else
    {
        m_kind->setItemText(0, sourceText(QStringLiteral("模块内偏移（RVA）")));
        m_kind->setItemText(1, sourceText(QStringLiteral("调试符号（暂不支持在进程中启用）")));
    }

    // 标签、按钮及定位选项保留原对象和选项索引，避免语言切换打断编辑。
    m_moduleLabel->setText(sourceText(QStringLiteral("模块文件名")));
    m_conditionLabel->setText(sourceText(QStringLiteral("停下条件（可选）")));
    m_condition->setPlaceholderText(sourceText(QStringLiteral("留空 = 每次命中都停")));
    m_condition->setToolTip(sourceText(QStringLiteral("条件为真才停下，为假或无法判断时自动继续。在进程中启用时会一并带入。")));
    m_condition->setSyntaxHelp(WatchConditionHelp(true));
    m_condition->setBasicExamples(WatchConditionExamples(true));
    m_module->setPlaceholderText(sourceText(QStringLiteral("例如 example.dll；也可点右侧按钮从进程中选择")));
    m_pickModule->setAccessibleName(sourceText(QStringLiteral("从进程中选择模块")));
    m_pickModule->setToolTip(sourceText(QStringLiteral("选择运行中的进程，从它已加载的模块里选一个；选了导出函数时一并填入它的偏移。")));
    m_kindLabel->setText(sourceText(QStringLiteral("定位方式")));
    m_enabled->setText(sourceText(QStringLiteral("启用此断点")));
    m_enabled->setToolTip(sourceText(QStringLiteral("停用的断点仍保存在项目中，但不能在进程中启用。")));
    m_edit->setAccessibleName(sourceText(QStringLiteral("编辑所选断点")));
    m_remove->setAccessibleName(sourceText(QStringLiteral("删除所选断点")));
    m_prepareLive->setAccessibleName(sourceText(QStringLiteral("在进程中启用")));
    m_clear->setAccessibleName(sourceText(QStringLiteral("清空表单")));
    m_save->setAccessibleName(sourceText(QStringLiteral("保存到项目")));
    m_openPending->setAccessibleName(sourceText(QStringLiteral("载入项目中的断点")));
    m_openPending->setToolTip(m_openPending->accessibleName());
    m_openProject->setText(sourceText(QStringLiteral("打开项目")));
    m_openProject->setToolTip(sourceText(QStringLiteral("转到“项目”页新建或打开项目；断点定义保存在项目里。")));
    m_activation->setText(sourceText(QStringLiteral("实时调试：未开始。")));
    ks::ui::ApplyStatusRole(m_activation, ks::ui::StatusRole::Idle);
    m_drafts->retranslate();
    updateControls();
}

void BehaviorAnalysisBreakpointPage::updateControls()
{
    using ks::ui::StatusRole;
    const auto* original = m_drafts->draftAt(m_editing.row()); // 所编定义提交前的原始位置。
    const bool editing = original != nullptr; // 没有编辑对象时，提交将新增定义。
    const bool symbol = m_kind->currentData().toInt() == static_cast<int>(LocationKind::Symbol); // 值输入模式。
    const auto selection = m_table->selectionModel()->selectedRows(); // 独立于编辑对象的单选。
    const bool selected = !selection.isEmpty(); // 当前列表动作是否有明确对象。
    const bool editable = !m_saving && !m_project.id.isEmpty(); // 必须先有可定位的项目，写入时冻结输入。
    m_form->setTitle(editing ? sourceText(QStringLiteral("编辑断点")) : sourceText(QStringLiteral("新建断点")));
    m_editTarget->setText(editing ? sourceText(QStringLiteral("正在编辑：%1 · %2"))
        .arg(QString::fromStdString(original->module.name), BreakpointDraftModel::displayLocation(*original)) : QString());
    m_editTarget->setVisible(editing);
    const auto identity = original ? IdentityText(*original) : QString(); // 显示所载入定义的精确定位附加资料。
    m_editIdentity->setText(identity);
    m_editIdentity->setVisible(!identity.isEmpty());
    m_locationLabel->setText(symbol ? sourceText(QStringLiteral("符号名")) : sourceText(QStringLiteral("模块内偏移（RVA）")));
    m_location->setPlaceholderText(symbol
        ? sourceText(QStringLiteral("输入符号名称")) : sourceText(QStringLiteral("十六进制，可带 0x，例如 1A2B")));
    const auto echo = symbol ? QString() : HexAddressEchoText(m_location->text()); // RVA 解析回显。
    m_locationEcho->setText(echo);
    m_locationEcho->setVisible(!echo.isEmpty());

    // 主动作说明如何提交定义；不可用时写原因。
    const auto lockedReason = m_saving ? sourceText(QStringLiteral("正在保存，请稍候。"))
        : sourceText(QStringLiteral("请先在“项目”页打开项目。")); // 表单整体不可用的原因。
    m_commit->setText(editing ? sourceText(QStringLiteral("更新列表")) : sourceText(QStringLiteral("加入列表")));
    m_form->setEnabled(editable);
    m_commit->setEnabled(editable);
    m_clear->setEnabled(editable && (editing || hasFormChanges()));
    m_edit->setEnabled(editable && selected);
    m_remove->setEnabled(editable && selected);
    m_commit->setToolTip(editable ? sourceText(QStringLiteral("检查填写内容并加入下方列表；保存到项目后才生效。")) : lockedReason);
    m_clear->setToolTip(m_clear->isEnabled() ? sourceText(QStringLiteral("清空表单；已加入列表的断点不受影响。"))
        : !editable ? lockedReason : sourceText(QStringLiteral("表单是空的。")));
    const auto* liveDefinition = selected ? m_drafts->draftAt(selection.front().row()) : nullptr;
    const auto* liveRva = liveDefinition ? std::get_if<BreakpointRva>(&liveDefinition->location) : nullptr;
    const bool liveSaved = liveDefinition && !liveDefinition->breakpointDefinitionId.empty() &&
        std::find(m_project.definitions.begin(), m_project.definitions.end(), *liveDefinition) != m_project.definitions.end();
    m_prepareLive->setEnabled(!m_saving && m_livePreparation && liveRva && liveRva->rva &&
        liveDefinition->enabled && liveSaved);
    m_prepareLive->setToolTip(m_prepareLive->isEnabled()
        ? sourceText(QStringLiteral("选择运行中的进程，自动找到同名模块并带入下方实时调试区；不会立即设置断点。"))
        : !liveDefinition ? sourceText(QStringLiteral("请先在列表中选择一条断点。"))
        : !liveRva ? sourceText(QStringLiteral("调试符号断点暂不支持在进程中启用。"))
        : !liveRva->rva ? sourceText(QStringLiteral("偏移为 0 的断点不能启用。"))
        : !liveDefinition->enabled ? sourceText(QStringLiteral("这条断点已停用，编辑后勾选“启用此断点”。"))
        : !liveSaved ? sourceText(QStringLiteral("请先保存到项目，再在进程中启用。"))
        : lockedReason);
    m_edit->setToolTip(selected ? m_edit->accessibleName() : !editable ? lockedReason
        : sourceText(QStringLiteral("请先在列表中选择一条断点。")));
    m_remove->setToolTip(selected ? sourceText(QStringLiteral("从列表删除；保存到项目后才会从项目中删除。")) : !editable ? lockedReason
        : sourceText(QStringLiteral("请先在列表中选择一条断点。")));
    m_pickModule->setEnabled(editable);

    // 空列表及行数独立于校验回执。失败时不隐藏现有有效草稿。
    const int count = m_drafts->rowCount(); // 草稿实际数量。
    m_summary->setVisible(!m_project.id.isEmpty());
    m_summary->setText(count == 0 ? sourceText(QStringLiteral("暂无断点。填写模块和位置后点“加入列表”。"))
        : sourceText(QStringLiteral("%1 条断点")).arg(count));
    QString message; // 根据当前语言生成最近动作的文字回执。
    StatusRole role = StatusRole::Error; // 校验类回执默认显示失败色。
    switch (m_feedback)
    {
    case Feedback::InvalidModule:
        message = sourceText(QStringLiteral("请输入模块文件名（不含目录），例如 example.dll。"));
        break;
    case Feedback::InvalidRva:
        message = sourceText(QStringLiteral("请输入 1–8 位十六进制偏移，可带 0x。"));
        break;
    case Feedback::InvalidSymbol:
        message = sourceText(QStringLiteral("请输入一行符号名称，最多 512 字节。"));
        break;
    case Feedback::Duplicate:
        message = sourceText(QStringLiteral("列表里已有相同模块和位置的断点。"));
        break;
    case Feedback::InvalidCondition:
        message = sourceText(QStringLiteral("条件写法有误：%1")).arg(m_conditionDiagnostic);
        break;
    case Feedback::Limit:
        message = sourceText(QStringLiteral("每个项目最多保存 %1 条断点。"))
            .arg(static_cast<int>(kProjectBreakpointLimit));
        break;
    case Feedback::PendingEdit:
        message = sourceText(QStringLiteral("请先把表单里的修改加入列表，或清空表单。"));
        role = StatusRole::Warning;
        break;
    // 以下三个结果来自模型修改成功，页首的原生状态仍保持独立。
    case Feedback::Added:
        message = sourceText(QStringLiteral("已加入列表，记得保存到项目。"));
        role = StatusRole::Success;
        break;
    case Feedback::Updated:
        message = sourceText(QStringLiteral("已更新列表中的断点，记得保存到项目。"));
        role = StatusRole::Success;
        break;
    case Feedback::Removed:
        message = sourceText(QStringLiteral("已从列表删除，保存到项目后生效。"));
        role = StatusRole::Success;
        break;
    case Feedback::None:
        break;
    }
    m_feedbackLabel->setText(message);
    m_feedbackLabel->setVisible(!message.isEmpty());
    ks::ui::ApplyStatusRole(m_feedbackLabel, role);
    updateProjectControls();
}

// 用户能在同一区域看到实际保存对象、未提交状态和失败恢复动作。
void BehaviorAnalysisBreakpointPage::updateProjectControls()
{
    using ks::ui::StatusRole;
    const bool ready = !m_project.id.isEmpty(); // 只有经核验的项目可写。
    const bool conflicted = m_pendingProject && m_project.matches(*m_pendingProject); // 同项目定义已变。
    const bool draftChanged = hasDraftChanges(); // 已加入列表但未保存的改动。
    const bool formChanged = hasFormChanges(); // 尚未提交到列表的表单值。
    m_projectLabel->setText(ready ? sourceText(QStringLiteral("项目：%1\n%2"))
        .arg(m_project.title, m_project.manifestPath)
        : sourceText(QStringLiteral("还没有打开项目。断点定义保存在项目里，请先打开项目。")));
    m_projectLabel->setToolTip(ready ? m_projectLabel->text() + QLatin1Char('\n') + m_project.revisionId : QString());
    m_openProject->setVisible(!ready);
    m_save->setEnabled(ready && !m_saving && draftChanged && !formChanged && !m_revisionStale && !conflicted);
    m_openPending->setVisible(m_pendingProject.has_value());
    m_openPending->setEnabled(!m_saving);

    QString status; // 当前项目存储状态文本，优先显示需要处理的条件。
    StatusRole role = StatusRole::Idle; // 用共享语义色显示运行与冲突。
    if (m_saving)
    {
        status = sourceText(QStringLiteral("正在保存到项目…"));
        role = StatusRole::Info;
    }
    else if (conflicted)
    {
        status = sourceText(QStringLiteral("项目中的断点已被更新。你的修改仍保留，确认后可载入新版本。"));
        role = StatusRole::Warning;
    }
    else if (m_revisionStale)
    {
        status = sourceText(QStringLiteral("项目已被其它操作修改。请在“项目”页重新读取，修改仍保留。"));
        role = StatusRole::Warning;
    }
    else if (m_saveError != ProjectError::None)
    {
        status = m_saveError == ProjectError::WriterBusy
            ? sourceText(QStringLiteral("项目正被其它操作写入，修改已保留，请稍后再试。"))
            : sourceText(QStringLiteral("保存失败：%1 修改已保留。")).arg(sourceText(ProjectErrorText(m_saveError)))
                + QStringLiteral("（%1）").arg(QString::fromLatin1(ProjectErrorName(m_saveError)));
        role = StatusRole::Error;
    }
    else if (formChanged)
    {
        status = sourceText(QStringLiteral("表单中有尚未加入列表的修改。"));
        role = StatusRole::Warning;
    }
    else if (draftChanged)
    {
        status = sourceText(QStringLiteral("列表有修改，尚未保存到项目。"));
        role = StatusRole::Warning;
    }
    else if (m_saved)
    {
        status = sourceText(QStringLiteral("已保存到项目。"));
        role = StatusRole::Success;
    }

    // 与工作台所选项目不一致时，说明当前仍保留旧项目，并为待载入项提供目标提示。
    if (m_pendingProject && !conflicted)
    {
        if (!status.isEmpty())
        {
            status += QLatin1Char('\n');
        }
        status += sourceText(QStringLiteral("待载入的项目：%1")).arg(m_pendingProject->title);
    }
    m_openPending->setToolTip(m_pendingProject
        ? sourceText(QStringLiteral("载入项目“%1”中的断点。")).arg(m_pendingProject->title) : m_openPending->accessibleName());
    m_projectStatus->setText(status);
    m_projectStatus->setVisible(!status.isEmpty());
    ks::ui::ApplyStatusRole(m_projectStatus, role);
    m_save->setToolTip(m_save->isEnabled() ? sourceText(QStringLiteral("保存到项目：%1")).arg(m_project.title)
        : !ready ? sourceText(QStringLiteral("请先在“项目”页打开项目。"))
        : !status.isEmpty() ? status : sourceText(QStringLiteral("没有需要保存的修改。")));
}

bool BehaviorAnalysisBreakpointPage::hasFormChanges() const
{
    const auto* draft = m_drafts->draftAt(m_editing.row()); // 仅在已载入某行时可用。
    const int kind = m_kind->currentData().toInt(); // 当前草稿的定位方式。
    if (!draft)
    {
        return !m_module->text().isEmpty() || !m_location->text().isEmpty() || !m_condition->text().isEmpty()
            || kind != static_cast<int>(LocationKind::Rva) || !m_enabled->isChecked();
    }
    return m_module->text() != QString::fromStdString(draft->module.name) || m_location->text() != LocationText(*draft)
        || m_condition->text() != (draft->condition ? QString::fromStdString(draft->condition->source) : QString())
        || kind != static_cast<int>(DefinitionKind(*draft)) || m_enabled->isChecked() != draft->enabled;
}

void BehaviorAnalysisBreakpointPage::formChanged()
{
    m_conditionDiagnostic.clear(); // 编辑只清除旧诊断，不改列表中已提交的规则。
    m_feedback = Feedback::None;
    updateControls();
}

void BehaviorAnalysisBreakpointPage::clearForm()
{
    // 四个控件共同构成一次草稿重置，阻止中间状态触发 UI 刷新。
    const QSignalBlocker moduleBlock(m_module);
    const QSignalBlocker locationBlock(m_location);
    const QSignalBlocker conditionBlock(m_condition);
    const QSignalBlocker kindBlock(m_kind);
    const QSignalBlocker enabledBlock(m_enabled);
    m_editing = QPersistentModelIndex();
    m_module->clear();
    m_location->clear();
    m_condition->clear();
    m_kind->setCurrentIndex(0);
    m_enabled->setChecked(true);
    formChanged();
}

void BehaviorAnalysisBreakpointPage::editSelection()
{
    if (m_saving)
    {
        return;
    }
    const auto selected = m_table->selectionModel()->selectedRows(); // 明确读取本次所选。
    if (selected.isEmpty() || selected.first() == QModelIndex(m_editing))
    {
        return;
    }
    if (hasFormChanges())
    {
        reportError(Feedback::PendingEdit);
        return;
    }

    // 装载所选行后记住该定义。切换选区不改变后续更新的对象。
    const QModelIndex index = selected.first(); // 取出所属模型的源行。
    const auto* draft = m_drafts->draftAt(index.row()); // 同步填入的草稿值。
    if (!draft)
    {
        return;
    }
    const QSignalBlocker moduleBlock(m_module);
    const QSignalBlocker locationBlock(m_location);
    const QSignalBlocker conditionBlock(m_condition);
    const QSignalBlocker kindBlock(m_kind);
    const QSignalBlocker enabledBlock(m_enabled);
    m_editing = index;
    m_module->setText(QString::fromStdString(draft->module.name));
    m_location->setText(LocationText(*draft));
    m_condition->setText(draft->condition ? QString::fromStdString(draft->condition->source) : QString());
    m_kind->setCurrentIndex(m_kind->findData(static_cast<int>(DefinitionKind(*draft))));
    m_enabled->setChecked(draft->enabled);
    formChanged();
    m_module->setFocus();
    m_workspace->revealParameter(m_module);
}

void BehaviorAnalysisBreakpointPage::removeSelection()
{
    if (m_saving)
    {
        return;
    }
    const auto selected = m_table->selectionModel()->selectedRows(); // 只移除明确所选的一条。
    if (selected.isEmpty())
    {
        return;
    }
    const QModelIndex index = selected.first(); // 此次删除使用按下按钮时的选区。
    if (index == QModelIndex(m_editing))
    {
        if (hasFormChanges())
        {
            reportError(Feedback::PendingEdit);
            return;
        }
        clearForm();
    }
    m_drafts->erase(index.row());
    m_saved = false;
    m_feedback = Feedback::Removed;
    updateControls();
}

void BehaviorAnalysisBreakpointPage::commitForm()
{
    if (m_saving || m_project.id.isEmpty())
    {
        return;
    }
    const auto moduleText = m_module->text(); // 保持字符串存活直到验证及转换完成。
    const auto module = TrimDefinition(moduleText); // 模块基础名保留合法的 Unicode。
    if (!IsModuleName(module))
    {
        reportError(Feedback::InvalidModule, m_module);
        return;
    }
    const auto kind = static_cast<LocationKind>(m_kind->currentData().toInt()); // 表单选择的定位方式。
    const auto locationText = m_location->text(); // 原始定位值，供下方只读视图引用。
    const auto location = TrimDefinition(locationText); // 按项目格式规范化首尾 ASCII 空格。
    const auto* original = m_drafts->draftAt(m_editing.row()); // 无需重建已经保存的定义身份。
    BreakpointDefinition draft = original ? *original : BreakpointDefinition{}; // 新项由存储层分配 ID。
    const auto moduleName = module.toUtf8().toStdString(); // 同存储层使用 UTF-8 标签。
    const bool sameModule = original && SameModule(original->module.name, moduleName);
    draft.module.name = moduleName;
    if (!sameModule)
    {
        draft.module.imageSha256.reset(); // 改用另一模块时，原映像标识不再适用。
    }
    // RVA 使用整数以识别等价输入，符号保留原大小写与同模块 PDB 资料。
    if (kind == LocationKind::Rva)
    {
        const auto rva = ParseRva(location); // 模块内 32 位偏移，零也合法。
        if (!rva)
        {
            reportError(Feedback::InvalidRva, m_location);
            return;
        }
        draft.location = BreakpointRva{*rva};
    }
    else
    {
        if (!IsDefinitionText(location, kSymbolLength))
        {
            reportError(Feedback::InvalidSymbol, m_location);
            return;
        }
        const auto* oldSymbol = sameModule ? std::get_if<BreakpointSymbol>(&original->location) : nullptr;
        draft.location = BreakpointSymbol{location.toUtf8().toStdString(), oldSymbol ? oldSymbol->pdb : std::nullopt};
    }

    // 明确提交到冻结的表单对象。排序或选区变化不能改写另一个草稿。
    const int editingRow = m_editing.row(); // -1 代表新增，其他值来自持续有效的模型索引。
    if (editingRow < 0 && m_drafts->rows().size() >= kProjectBreakpointLimit)
    {
        reportError(Feedback::Limit);
        return;
    }
    if (m_drafts->contains(draft, editingRow))
    {
        reportError(Feedback::Duplicate, m_location);
        return;
    }
    draft.enabled = m_enabled->isChecked();
    draft.condition.reset(); // 显式清空表示删除旧条件，不隐式继承。
    if (!m_condition->text().isEmpty())
    {
        const auto source = m_condition->text().toUtf8(); // 保存原UTF-8，不修剪或重写谓词。
        const auto prepared = ks::cli::behavior_analysis::control::PrepareNativeStopCondition(
            std::string_view(source.constData(), static_cast<std::size_t>(source.size())),
            Ksword::BehaviorAnalysis::Rules::Phase::Observation, "predicate-expr-v3");
        if (prepared.error != Ksword::BehaviorAnalysis::Rules::ExpressionError::None)
        {
            const auto diagnostic = Ksword::BehaviorAnalysis::Rules::ExpressionErrorId(prepared.error); // 静态ID来自原准备器。
            m_conditionDiagnostic = QString::fromLatin1(diagnostic.data(), static_cast<qsizetype>(diagnostic.size()));
            // 保存失败保留共享准备器的行、UTF-8字节列及绝对偏移，便于返回完整草稿定位。
            m_conditionDiagnostic += sourceText(QStringLiteral("（第 %1 行第 %2 个字节附近）"))
                .arg(prepared.location.line).arg(prepared.location.byteColumn);
            reportError(Feedback::InvalidCondition, m_condition);
            return;
        }
        draft.condition = Ksword::BehaviorAnalysis::BreakpointCondition{source.toStdString()};
    }
    m_saved = false;
    const QModelIndex submitted = m_drafts->put(editingRow, draft); // 成功后的实际列表行。
    clearForm();
    m_table->selectionModel()->setCurrentIndex(submitted, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    m_table->scrollTo(submitted);
    m_feedback = editingRow < 0 ? Feedback::Added : Feedback::Updated;
    updateControls();
}

void BehaviorAnalysisBreakpointPage::reportError(Feedback feedback, QWidget* field)
{
    m_feedback = feedback;
    updateControls();
    if (field)
    {
        field->setFocus();
        m_workspace->revealParameter(field);
    }
}
}
