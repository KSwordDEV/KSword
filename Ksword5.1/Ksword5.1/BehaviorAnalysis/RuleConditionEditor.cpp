#include "../Framework.h"
#include "RuleConditionEditor.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/RuleExpression.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/CodeEditorAssistance.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QSignalBlocker>
#include <QSet>
#include <QSplitter>
#include <QStringList>
#include <QVBoxLayout>
#include <QValidator>
#include <algorithm>

namespace ks::behavior_analysis
{
    namespace
    {
        using ks::i18n::sourceText;
        namespace rules = Ksword::BehaviorAnalysis::Rules;

        // 基本输入与展开输入使用同一个后端UTF-8预算；不以8192个中文字符代替8192字节。
        // setText载入不受Validator裁剪，旧超限原文会显示摘要并可展开修正。
        class ConditionTextValidator final : public QValidator
        {
        public:
            explicit ConditionTextValidator(QObject* parent) : QValidator(parent) {} // 由基本输入框拥有，无额外常驻对象。
            State validate(QString& text, int&) const override // 输入候选正文，返回整次编辑是否可接受。
            {
                return static_cast<std::size_t>(text.toUtf8().size()) <= rules::MaxPredicateExpressionBytes ? Acceptable : Invalid;
            }
        };

        // 目录字符串使用UTF-8，长度显式传入，定义视图不借用工作线程或目标内存。
        QString FromUtf8(std::string_view value)
        {
            return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
        }

        // FieldSourceText：
        // - 作用：按当前界面语言取变量的来源说明，并加上“来源：”前缀；
        // - 调用：补全定义与 F12 定义文档共用，保证两处文字一致；
        // - 入参 field：共享目录里的变量描述；english：当前界面是否为英文；
        // - 返回：带前缀的来源说明；目录缺中文时退回英文原文，两种都缺时返回空串。
        QString FieldSourceText(const rules::RuleVariableDescriptor& field, bool english)
        {
            const std::string_view source = english || field.sourceZh.empty() ? field.source : field.sourceZh; // 当前语言的原文。
            if (source.empty())
            {
                return {};
            }
            return sourceText(QStringLiteral("来源：%1")).arg(FromUtf8(source));
        }

        // 类型名称用于代码定义展示，不引入另一套求值类型或隐式转换。
        QString TypeName(rules::FieldType type)
        {
            switch (type) {
            case rules::FieldType::Bool:
                return QStringLiteral("bool");
            case rules::FieldType::Text:
                return QStringLiteral("string");
            case rules::FieldType::TextList:
                return QStringLiteral("string[]"); // 名称集合不是文本标量，仅供共享集合谓词消费。
            case rules::FieldType::U64:
                return QStringLiteral("ulong");
            }
            return QString();
        }

        // 展开定义区复用此说明；这里只描述有限语法，准备与匹配仍由共享规则层负责。
        QString RegexGuide()
        {
            // 下面三段只显示在可折叠的“条件写法”说明里，属于长文说明。
            // copy-lint: long-form
            return sourceText(QStringLiteral("有限正则：Regex.IsMatch(textField, \"pattern\")；Regex.AnyMatch($stack.Symbols, \"System\") 或 $stack.Modules。仅支持 $stack.Frames.Any(frame => Regex.IsMatch(frame.Symbol, \"System\")) 这一类帧 lambda；FunctionName 等同 Symbol，ModuleName 等同 Module，不支持任意 C#。")) +
                QLatin1Char('\n') + sourceText(QStringLiteral("模式最多 256 ASCII 字节；支持字面量、. ^ $ () | [] [^]、范围、* + ?、\\d \\w \\s 及元字符转义。回溯引用、lookaround、计数重复及非 ASCII 模式会在准备时明确报错；匹配计入原谓词预算。")) +
                QLatin1Char('\n') + sourceText(QStringLiteral("栈名称只取同停点已采快照。已知帧命中为 True；未命中且有缺名称、截断或展开失败时为 Unknown；只有完整且逐帧名称已知的未命中才为 False。"));
        }
    }

    RuleConditionEditor::RuleConditionEditor(QWidget* parent) : QWidget(parent)
    {
        m_root = new QVBoxLayout(this);
        m_root->setContentsMargins(0, 0, 0, 0);
        m_root->setSpacing(8);
        auto* row = new QHBoxLayout; // 基本模式保持自然高度，展开按钮不挤压参数正文。
        row->setContentsMargins(0, 0, 0, 0);
        m_basic = new QLineEdit(this);
        m_basic->setMaxLength(m_maxLength);
        m_basic->setValidator(new ConditionTextValidator(m_basic));
        m_toggle = new QPushButton(this);
        m_toggle->setCheckable(true);
        KswordTheme::ApplyCompactIconButtonMetrics(m_toggle);
        row->addWidget(m_basic, 1);
        row->addWidget(m_toggle);
        ks::ui::NormalizeToolbarRow(row);
        m_root->addLayout(row);

        // 示例与“条件写法”入口位于输入框下方，调用页未设置内容时整行隐藏，不影响其它页面。
        m_helpRow = new QWidget(this);
        auto* helpLayout = new QVBoxLayout(m_helpRow); // 上为示例按钮行，下为可折叠说明。
        helpLayout->setContentsMargins(0, 0, 0, 0);
        helpLayout->setSpacing(6);
        m_examples = new QWidget(m_helpRow);
        new ks::ui::FlowLayout(m_examples, 0, 8, 8);
        m_helpToggle = new QPushButton(m_examples); // 文字按钮：含义需要文字说明，不用纯图标。
        m_helpToggle->setCheckable(true);
        m_examples->layout()->addWidget(m_helpToggle);
        helpLayout->addWidget(m_examples);
        m_help = new QLabel(m_helpRow);
        m_help->setTextFormat(Qt::PlainText);
        m_help->setWordWrap(true);
        m_help->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_help->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        m_help->hide();
        ks::ui::StyleParameterSecondaryText(m_help);
        helpLayout->addWidget(m_help);
        m_root->addWidget(m_helpRow);
        connect(m_helpToggle, &QPushButton::toggled, this, [this](bool shown) {
            m_help->setVisible(shown);
            updateHelpRow();
        });
        updateHelpRow();
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        setMinimumWidth(0);

        // 普通编辑只改变草稿；多行时不把压平显示写回实际源文本。
        connect(m_basic, &QLineEdit::textChanged, this, [this](const QString& value) {
            if (!m_basic->isReadOnly()) {
                acceptText(value, false);
            }
        });
        connect(m_basic, &QLineEdit::returnPressed, this, [this]() {
            if (m_basic->isReadOnly()) {
                setExpanded(true);
            } else {
                emit returnPressed();
            }
        });
        connect(m_toggle, &QPushButton::toggled, this, &RuleConditionEditor::setExpanded);
        updateMode();
    }

    QString RuleConditionEditor::text() const
    {
        // 编辑器正文通知按事件循环合并；显式提交时必须立即取得当前文档，不能保存上一个通知值。
        return m_expanded && m_editor ? m_editor->text() : m_text;
    }

    void RuleConditionEditor::setText(const QString& value)
    {
        if (m_text == value && (!m_editor || m_editor->text() == value)) {
            return;
        }
        m_text = value;
        updateBasicView();
        if (m_editor) {
            const QSignalBlocker blocked(m_editor); // 外部载入只同步已有文档，不形成两次业务通知。
            m_editor->setRawText(m_text);
        }
        emit textChanged(m_text);
    }

    void RuleConditionEditor::clear()
    {
        setText({});
    }

    void RuleConditionEditor::setMaxLength(int length)
    {
        m_maxLength = std::max(1, length);
        const QSignalBlocker blocked(m_basic); // 改变上限不得把已加载的原文截短后反写草稿。
        m_basic->setMaxLength(m_maxLength);
        updateBasicView();
    }

    void RuleConditionEditor::setPlaceholderText(const QString& value)
    {
        m_placeholder = value;
        m_basic->setPlaceholderText(value);
        if (m_editor) {
            m_editor->setPlaceholderText(value);
        }
    }

    // 说明文字只保存一份；默认收起，用户点开后才占用参数区高度。
    void RuleConditionEditor::setSyntaxHelp(const QString& text)
    {
        m_helpText = text;
        m_help->setText(text);
        if (text.isEmpty())
        {
            m_helpToggle->setChecked(false);
        }
        updateHelpRow();
    }

    // 示例按钮按列表重建；“条件写法”入口始终排在最后。
    void RuleConditionEditor::setBasicExamples(const QList<QPair<QString, QString>>& examples)
    {
        auto* layout = m_examples->layout(); // 示例按钮所在的流式布局。
        for (int index = layout->count() - 1; index >= 0; --index)
        {
            auto* item = layout->itemAt(index); // 逐项检查，保留折叠入口按钮。
            if (item && item->widget() && item->widget() != m_helpToggle)
            {
                auto* widget = item->widget(); // 待移除的旧示例按钮。
                layout->removeWidget(widget);
                widget->deleteLater();
            }
        }
        layout->removeWidget(m_helpToggle);
        for (const auto& example : examples)
        {
            auto* button = new QPushButton(example.first, m_examples); // 示例标题需要文字区分。
            button->setToolTip(sourceText(QStringLiteral("插入示例：%1")).arg(example.second));
            const auto text = example.second; // 点击时插入的条件原文。
            connect(button, &QPushButton::clicked, this, [this, text] { insertExample(text); });
            layout->addWidget(button);
        }
        layout->addWidget(m_helpToggle);
        m_exampleCount = static_cast<int>(examples.size());
        ks::ui::NormalizeToolbarLayout(layout);
        updateHelpRow();
    }

    // 有示例或说明时才显示整行；折叠按钮文字随展开状态切换。
    void RuleConditionEditor::updateHelpRow()
    {
        m_helpToggle->setVisible(!m_helpText.isEmpty());
        m_helpToggle->setText(m_helpToggle->isChecked()
            ? sourceText(QStringLiteral("收起条件写法")) : sourceText(QStringLiteral("查看条件写法")));
        m_helpToggle->setToolTip(sourceText(QStringLiteral("显示或收起条件可用的字段、运算和示例。")));
        m_help->setVisible(m_helpToggle->isChecked() && !m_helpText.isEmpty());
        m_helpRow->setVisible(m_exampleCount > 0 || !m_helpText.isEmpty());
    }

    // 展开模式插到代码编辑器光标处；基本模式插到单行输入光标处，多行原文时先展开。
    void RuleConditionEditor::insertExample(const QString& text)
    {
        if (!isEnabled())
        {
            return;
        }
        if (!m_expanded && m_basic->isReadOnly())
        {
            setExpanded(true); // 多行原文只能在展开编辑器中修改。
        }
        if (m_expanded && m_editor)
        {
            m_editor->insertTextAtCursor(text);
            return;
        }
        m_basic->insert(text); // 替换选区并触发 textChanged，沿原路径更新草稿。
        m_basic->setFocus(Qt::OtherFocusReason);
    }

    void RuleConditionEditor::setVariableContext(rules::RuleVariableContext context)
    {
        if (m_context != context) {
            m_context = context;
            rebuildCatalog(); // 切换字段情境不改写已经输入的表达式，绑定错误仍由原准备器报告。
        }
    }

    void RuleConditionEditor::acceptText(const QString& value, bool fromExpanded)
    {
        if (m_text == value) {
            return;
        }
        m_text = value;
        if (fromExpanded) {
            updateBasicView();
        } else if (m_editor && m_editor->text() != value) {
            const QSignalBlocker blocked(m_editor);
            m_editor->setRawText(value);
        }
        emit textChanged(m_text);
    }

    void RuleConditionEditor::updateBasicView()
    {
        const QSignalBlocker blocked(m_basic); // 单行摘要更新不回写完整多行草稿。
        const bool multiline = m_text.contains(QLatin1Char('\n')) || m_text.contains(QLatin1Char('\r'));
        const bool summary = multiline || m_text.size() > m_maxLength
            || static_cast<std::size_t>(m_text.toUtf8().size()) > rules::MaxPredicateExpressionBytes; // 原文只读摘要，不能静默截短。
        m_basic->setReadOnly(summary);
        m_basic->setText(summary ? sourceText(QStringLiteral("完整条件已保留，请展开编辑")) : m_text);
        m_basic->setToolTip(summary ? m_text : toolTip());
    }

    void RuleConditionEditor::setExpanded(bool expanded)
    {
        if (m_expanded && m_editor && !expanded) {
            acceptText(m_editor->text(), true); // 先保留最后一次键入，再切回普通输入，不能等迟到的变更通知。
        }
        if (expanded && !m_editor) {
            createExpandedEditor(); // 不为只使用普通条件输入的页面创建代码文档或补全模型。
        }
        m_expanded = expanded;
        updateMode();
        (m_expanded ? static_cast<QWidget*>(m_editor) : static_cast<QWidget*>(m_basic))->setFocus(Qt::OtherFocusReason);
    }

    void RuleConditionEditor::createExpandedEditor()
    {
        m_expandedPane = new QWidget(this);
        auto* layout = new QVBoxLayout(m_expandedPane); // 参数页负责外层滚动，专业视口仅滚动自身内容。
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(8);
        m_variables = new QWidget(m_expandedPane);
        new ks::ui::FlowLayout(m_variables, 0, 8, 8);
        layout->addWidget(m_variables);
        m_splitter = new QSplitter(Qt::Horizontal, m_expandedPane);
        m_editor = new CodeEditorWidget(m_splitter);
        m_editor->setMaximumEditableTextBytes(static_cast<qsizetype>(rules::MaxPredicateExpressionBytes));
        m_editor->setCSharpEditingEnabled(true);
        m_editor->setPlaceholderText(m_placeholder);
        m_editor->setRawText(m_text);
        m_definition = new CodeEditorWidget(m_splitter);
        m_definition->setReadOnly(true);
        m_definition->setReadOnlyExportEnabled(true);
        m_definition->setWordWrapEnabled(true);
        for (auto* editor : {m_editor, m_definition}) {
            editor->setMinimumSize(0, 0);
            editor->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
        }
        m_splitter->setChildrenCollapsible(false);
        m_splitter->setStretchFactor(0, 3);
        m_splitter->setStretchFactor(1, 1);
        m_splitter->setSizes({600, 260}); // 初始比例固定，后续用户可调整，窗口变化不重置选择。
        m_splitter->setMinimumHeight(280);
        layout->addWidget(m_splitter, 1);
        m_root->addWidget(m_expandedPane);

        // 当前光标查目录即可，不因每次移动光标获取栈、加载PDB或重新准备规则。
        connect(m_editor, &CodeEditorWidget::contentChanged, this, [this](const QString& value) {
            acceptText(value, true);
        });
        connect(m_editor, &CodeEditorWidget::symbolContextChanged, this, &RuleConditionEditor::showDefinition);
        connect(m_editor, &CodeEditorWidget::definitionRequested, this, &RuleConditionEditor::showDefinition);
        rebuildCatalog();
    }

    void RuleConditionEditor::rebuildCatalog()
    {
        if (!m_editor) {
            return;
        }
        auto* layout = m_variables->layout(); // 原FlowLayout拥有变量按钮，情境变化时只替换该小型目录。
        while (auto* item = layout->takeAt(0)) {
            delete item->widget();
            delete item;
        }
        const auto fields = rules::RuleVariableCatalog(m_context); // 借用静态共享目录，不按断点生成新样本。
        const bool english = ks::i18n::LanguageManager::instance().currentLanguageId().startsWith(QLatin1String("en"));
        QList<CodeEditorSymbol> symbols; // 补全只持有简短元数据，不复制进程、栈或历史结果。
        QStringList roots; // 按目录顺序保留变量分组，不把按钮数量限制成示意图的四个。
        QSet<QString> availableRoots; // 至少有一项真实字段时才允许插入该对象。
        for (const auto& field : fields) {
            const auto name = FromUtf8(field.name); // 对用户公开的完整变量名称。
            const auto root = name.section(QLatin1Char('.'), 0, 0);
            if (!roots.contains(root)) {
                roots.push_back(root);
            }
            if (!field.available) {
                continue;
            }
            availableRoots.insert(root);
            const auto summary = FromUtf8(english ? field.descriptionEn : field.descriptionZh);
            const auto type = field.declaredType.empty() ? TypeName(field.type) : FromUtf8(field.declaredType); // 函数及集合保留目录类型，不强转为string。
            const auto definition = name + QStringLiteral(" : ") + type + QLatin1Char('\n') +
                summary + QLatin1Char('\n') + FromUtf8(field.canonicalField) + QLatin1Char('\n') + FieldSourceText(field, english);
            const auto callOnly = field.declaredType == "function" || field.declaredType == "StackFrame[]"; // 保留函数名补全与F12，明确它不是独立字段值。
            symbols.push_back({name, type, callOnly ? summary + QLatin1Char('\n') +
                sourceText(QStringLiteral("仅用于函数调用或有限帧 lambda；不是可独立求值的普通字段，请使用完整示例。")) : summary, definition});
        }
        for (const auto& root : roots) {
            if (availableRoots.contains(root)) {
                symbols.push_back({root, root.startsWith(QLatin1Char('$')) ? QStringLiteral("object") : QStringLiteral("namespace"),
                    (root.startsWith(QLatin1Char('$')) ? sourceText(QStringLiteral("在光标处插入变量：%1")) :
                        sourceText(QStringLiteral("插入调用前缀：%1；请补全参数或使用完整示例。"))).arg(root), {}});
            }
        }
        // root也来自当前目录：输入$process.时仍可定位对象定义，排队光标通知不再清掉刚选中的结构。
        m_editor->setAssistanceSymbols(symbols);
        for (const auto& root : roots) {
            auto* button = new QPushButton(root, m_variables); // 变量名本身不可由图标代替。
            button->setEnabled(availableRoots.contains(root));
            button->setToolTip(button->isEnabled()
                ? (root.startsWith(QLatin1Char('$')) ? sourceText(QStringLiteral("在光标处插入变量：%1")) :
                    sourceText(QStringLiteral("插入调用前缀：%1；请补全参数或使用完整示例。"))).arg(root)
                : sourceText(QStringLiteral("当前输入来源尚未提供此变量；定义中保留其可用范围。")));
            layout->addWidget(button);
            connect(button, &QPushButton::clicked, this, [this, root]() {
                m_editor->insertTextAtCursor(root + QLatin1Char('.'));
                showDefinition(root);
            });
        }
        // 示例不是第二份变量/函数目录；资格只读本情境的原描述符，尚不可用时保留禁用说明。
        const auto available = [fields](std::string_view name) {
            return std::any_of(fields.begin(), fields.end(), [name](const auto& field) {
                return field.name == name && field.available;
            });
        };
        const auto example = [this, layout](const QString& title, const QString& text, bool enabled) {
            auto* button = new QPushButton(title, m_variables); // 示例含义需文字区分，不用相同插入图标冒充四种语法。
            button->setEnabled(enabled);
            button->setToolTip((enabled ? text : sourceText(QStringLiteral("当前来源尚未提供此示例所需的函数或字段。"))) + QLatin1Char('\n') + RegexGuide());
            layout->addWidget(button);
            connect(button, &QPushButton::clicked, this, [this, text]() {
                m_editor->insertTextAtCursor(text); // 沿共享插入入口保留选区外正文、预算与一次undo，不执行表达式。
                showDefinition(QStringLiteral("Regex.IsMatch"));
            });
        };
        const auto textField = std::find_if(fields.begin(), fields.end(), [](const auto& field) {
            return field.available && field.type == rules::FieldType::Text && field.declaredType == "string" && !field.canonicalField.empty();
        }); // 标量示例使用当前目录真实文本字段；无文本来源时不构造占位变量。
        example(sourceText(QStringLiteral("文本正则示例")), textField == fields.end() ? QString() :
            QStringLiteral("Regex.IsMatch(%1, \"System\")").arg(FromUtf8(textField->name)),
            textField != fields.end() && available("Regex.IsMatch"));
        example(sourceText(QStringLiteral("栈函数名正则示例")), QStringLiteral("Regex.AnyMatch($stack.Symbols, \"System\")"),
            available("Regex.AnyMatch") && available("$stack.Symbols"));
        example(sourceText(QStringLiteral("栈模块名正则示例")), QStringLiteral("Regex.AnyMatch($stack.Modules, \"System\")"),
            available("Regex.AnyMatch") && available("$stack.Modules"));
        example(sourceText(QStringLiteral("帧 lambda 示例")), QStringLiteral("$stack.Frames.Any(frame => Regex.IsMatch(frame.Symbol, \"System\"))"),
            available("Regex.IsMatch") && available("$stack.Frames"));
        ks::ui::NormalizeToolbarLayout(layout);
        m_definitionSymbol.clear();
        showDefinition({});
    }

    void RuleConditionEditor::showDefinition(const QString& symbol)
    {
        if (!m_definition || (!symbol.isEmpty() && symbol == m_definitionSymbol)) {
            return;
        }
        m_definitionSymbol = symbol;
        const auto fields = rules::RuleVariableCatalog(m_context); // 同一目录服务补全、按钮及定义，不维护第二份字段表。
        const bool english = ks::i18n::LanguageManager::instance().currentLanguageId().startsWith(QLatin1String("en"));
        QString selectedRoot = symbol.section(QLatin1Char('.'), 0, 0); // 光标停在成员片段时显示整个对象结构。
        for (const auto& field : fields) {
            if (FromUtf8(field.canonicalField) == symbol) {
                selectedRoot = FromUtf8(field.name).section(QLatin1Char('.'), 0, 0);
                break;
            }
        }
        QStringList lines; // 仅为当前光标对象构造一份小文档，不保存每个符号的全目录副本。
        QString previousRoot;
        for (const auto& field : fields) {
            const auto name = FromUtf8(field.name);
            const auto root = name.section(QLatin1Char('.'), 0, 0);
            if (!symbol.isEmpty() && root != selectedRoot) {
                continue;
            }
            if (root != previousRoot) {
                if (!previousRoot.isEmpty()) {
                    lines << QStringLiteral("}") << QString();
                }
                lines << root + QStringLiteral(" {");
                previousRoot = root;
            }
            const auto description = FromUtf8(english ? field.descriptionEn : field.descriptionZh);
            lines << QStringLiteral("    // ") + description;
            if (field.declaredType == "function" || field.declaredType == "StackFrame[]") {
                lines << QStringLiteral("    // ") + sourceText(QStringLiteral("仅用于函数调用或有限帧 lambda；不是可独立求值的普通字段，请使用完整示例。"));
            }
            if (!field.available) {
                lines << QStringLiteral("    // ") + sourceText(QStringLiteral("当前来源未提供；缺失不是零值或空集合。"));
            }
            const auto type = field.declaredType.empty() ? TypeName(field.type) : FromUtf8(field.declaredType);
            lines << QStringLiteral("    ") + type + QLatin1Char(' ') +
                name.mid(root.size() + 1) + QLatin1Char(';');
            if (const auto source = FieldSourceText(field, english); !source.isEmpty()) {
                lines << QStringLiteral("    // ") + source; // 来源说明随界面语言切换。
            }
            if (!field.canonicalField.empty()) {
                lines << QStringLiteral("    // ") + FromUtf8(field.canonicalField);
            }
        }
        if (!previousRoot.isEmpty()) {
            lines << QStringLiteral("}");
        }
        if (lines.isEmpty()) {
            lines << sourceText(QStringLiteral("将光标移到变量或成员，或按 F12 查看定义。"));
        }
        if (symbol.isEmpty() || selectedRoot == QLatin1String("Regex") || selectedRoot == QLatin1String("System") || selectedRoot == QLatin1String("$stack")) {
            lines << QString() << RegexGuide(); // 函数提示与集合定义仍在原只读编辑器内，可搜索和完整复制。
        }
        const auto document = lines.join(QLatin1Char('\n')); // 同root内移动光标不反复替换相同只读文档。
        if (m_definition->text() != document) {
            m_definition->setRawText(document);
        }
    }

    void RuleConditionEditor::updateMode()
    {
        const QSignalBlocker blocked(m_toggle); // 模式同步不能递归调用切换入口。
        m_toggle->setChecked(m_expanded);
        ks::ui::SetThemeButtonIcon(m_toggle, QIcon(m_expanded
            ? QStringLiteral(":/Icon/detail_node_expanded.svg")
            : QStringLiteral(":/Icon/detail_node_collapsed.svg")));
        m_toggle->setToolTip(m_expanded ? sourceText(QStringLiteral("收起条件编辑器"))
            : sourceText(QStringLiteral("展开条件编辑器、变量补全与定义")));
        m_basic->setVisible(!m_expanded);
        if (m_expandedPane) {
            m_expandedPane->setVisible(m_expanded);
        }
        if (m_expanded) {
            setFocusProxy(m_editor);
            m_splitter->setOrientation(width() < 720 ? Qt::Vertical : Qt::Horizontal);
        } else {
            setFocusProxy(m_basic);
        }
        updateGeometry();
    }

    void RuleConditionEditor::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange) {
            updateBasicView();
            rebuildCatalog();
            updateMode();
            updateHelpRow(); // 折叠入口文字随语言更新；说明正文由调用页重新设置。
        } else if (event->type() == QEvent::ToolTipChange) {
            updateBasicView(); // 调用方更新字段说明时同步实际获得焦点的基本输入。
        }
    }

    void RuleConditionEditor::resizeEvent(QResizeEvent* event)
    {
        QWidget::resizeEvent(event);
        if (m_splitter) {
            m_splitter->setOrientation(width() < 720 ? Qt::Vertical : Qt::Horizontal);
        }
    }
}
