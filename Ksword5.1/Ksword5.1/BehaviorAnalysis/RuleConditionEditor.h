#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Rules/RuleVariableCatalog.h"
#include <QList>
#include <QPair>
#include <QWidget>

class CodeEditorWidget;
class QEvent;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QResizeEvent;
class QSplitter;
class QVBoxLayout;

namespace ks::behavior_analysis
{
    // 条件草稿的共享输入：基本模式为单行框，展开后惰性创建现有代码编辑器及变量定义视图。
    // 本控件不求值、不查询目标；调用方显式保存/执行时仍把原文交给同一后端准备器。
    class RuleConditionEditor final : public QWidget
    {
        Q_OBJECT

    public:
        explicit RuleConditionEditor(QWidget* parent = nullptr);
        QString text() const; // 返回完整原文；折叠展示不会丢失多行、注释或空白。
        void setText(const QString& text); // 载入草稿并同步已创建的视图，不触发执行。
        void clear(); // 清空当前输入，保留展开状态及编辑器对象。
        void setMaxLength(int length); // 约束普通单行编辑，完整UTF-8预算仍由原准备器校验。
        void setPlaceholderText(const QString& text); // 两种模式使用相同的业务提示。
        void setVariableContext(Ksword::BehaviorAnalysis::Rules::RuleVariableContext context);
        void setExpanded(bool expanded); // 显式切换编辑方式，保留唯一草稿及已有编辑器撤销历史。
        // setSyntaxHelp：设置可折叠的“条件写法”说明；默认收起，空串隐藏入口。调用页传入已翻译文本。
        void setSyntaxHelp(const QString& text);
        // setBasicExamples：设置基本模式下的示例按钮（标题, 插入的条件）；点击把条件插到光标处，不求值。
        // 传入空列表移除全部示例按钮；标题与条件均由调用页翻译好再传入。
        void setBasicExamples(const QList<QPair<QString, QString>>& examples);

    signals:
        void textChanged(const QString& text); // 原文改变才通知页面，不应用当前规则。
        void returnPressed(); // 仅基本模式Enter沿用原表单提交语义。

    protected:
        void changeEvent(QEvent* event) override; // 语言变化只刷新目录和按钮，不重建正文。
        void resizeEvent(QResizeEvent* event) override; // 窄栏将定义面板放在编辑器下方，保留内部滚动。

    private:
        void createExpandedEditor(); // 第一次展开时创建两份共享编辑器，之后重复使用。
        void acceptText(const QString& text, bool fromExpanded); // 同步实际编辑源，避免重入及重复通知。
        void updateBasicView(); // 多行原文只读摘要，禁止压平成单行破坏注释语义。
        void rebuildCatalog(); // 仅情境或语言变化重建静态变量目录，不按断点复制目录。
        void showDefinition(const QString& symbol); // 从同一目录显示光标对象结构，不查询进程。
        void updateMode(); // 更新切换图标、焦点代理及可见性。
        void updateHelpRow(); // 根据说明文字与示例数量刷新“条件写法”行的显隐与按钮文字。
        void insertExample(const QString& text); // 把示例条件插入当前编辑模式的光标处。

        Ksword::BehaviorAnalysis::Rules::RuleVariableContext m_context =
            Ksword::BehaviorAnalysis::Rules::RuleVariableContext::NativeStop; // 当前输入的真实字段来源。
        QString m_text; // 当前唯一完整草稿，QString按需共享，不为每个断点保存编辑器副本。
        QString m_placeholder; // 调用方提供的普通输入提示。
        QString m_definitionSymbol; // 当前定义对象，重复光标通知不重写只读文档。
        bool m_expanded = false; // 用户选择的模式，不是执行或调试状态。
        int m_maxLength = 8192; // 普通输入框原有字符限制。
        QVBoxLayout* m_root = nullptr; // 组合控件只负责内部零外边距，不重复参数页留白。
        QLineEdit* m_basic = nullptr; // 普通单行输入；多行原文时仅显示保留提示。
        QPushButton* m_toggle = nullptr; // 展开/收起动作，复用既有箭头图标。
        QWidget* m_expandedPane = nullptr; // 首次展开才分配的专业编辑区域。
        QWidget* m_variables = nullptr; // 根据真实目录生成的变量按钮行。
        QSplitter* m_splitter = nullptr; // 宽屏左右、窄栏上下的专业视口。
        CodeEditorWidget* m_editor = nullptr; // 唯一可编辑代码文档，不随断点列表增长。
        CodeEditorWidget* m_definition = nullptr; // 仅展示当前符号的结构定义和来源。
        QWidget* m_helpRow = nullptr; // 示例按钮与“条件写法”折叠入口所在的行，无内容时隐藏。
        QWidget* m_examples = nullptr; // 示例按钮的流式容器，按 setBasicExamples 重建。
        QPushButton* m_helpToggle = nullptr; // 展开/收起条件写法说明。
        QLabel* m_help = nullptr; // 条件写法说明正文，默认收起。
        QString m_helpText; // 调用页提供的说明原文（已翻译）。
        int m_exampleCount = 0; // 当前示例按钮数量，用于决定整行是否显示。
    };
}
