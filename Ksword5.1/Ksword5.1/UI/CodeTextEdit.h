#pragma once

// ============================================================
// CodeTextEdit.h
// 作用：
// - 提供 CodeEditorWidget 的核心文本控件；
// - 集成行号、词法语法色、当前行与括号匹配，并合并宿主查找高亮；
// - 所有格式更新都保留原文；文件编码与保存事务由宿主负责；
// - 对外暴露行跳转与外部高亮注入接口。
// ============================================================

#include <QList>
#include <QFont>
#include <QPlainTextEdit>
#include <QTextEdit>
#include "CodeEditorAssistance.h"
#include <QTextDocument>
#include <memory>
#include <functional>

class CodeTextEditApplicationFontHub;
class QPaintEvent;
class QKeyEvent;
class QContextMenuEvent;
class QResizeEvent;
class QShowEvent;
class QSyntaxHighlighter;
class QTimer;
class QWidget;
class QInputMethodEvent;
class QMimeData;

// CodeTextEdit：
// - 统一代码文本编辑器实现；
// - 供 CodeEditorWidget 组合复用。
class CodeTextEdit final : public QPlainTextEdit
{
public:
    enum class SyntaxLanguage { Auto, PlainText, Json, Xml, Cpp, Ini, Shell, CSharp }; // CSharp只用于词法展示，保留旧枚举索引。

    // 宿主给定拥有型符号目录后启用局部辅助；普通代码输入也可直接复用，不包含业务规则或求值器。
    void setAssistanceSymbols(const QList<CodeEditorSymbol>& symbols);
    void insertTextAtCursor(const QString& text); // 替换当前选区/在光标插入原文，保留一次undo。
    QString currentSymbol() const; // 光标命中的目录限定名或空值。

    // 可选输入预算：0不限；程序载入原文不裁剪，用户仍可缩短已超限草稿及撤销已有修改。
    // bytes是UTF-8字节数；普通编辑器默认不启用，不增加逐次正文扫描。
    void setMaximumEditableTextBytes(qsizetype bytes);
    qsizetype maximumEditableTextBytes() const { return m_maximumEditableTextBytes; }

    // Auto only inspects a bounded prefix. Logs can explicitly choose PlainText
    // so appending a line never scans the beginning of their retained document.
    void setSyntaxLanguage(SyntaxLanguage language);
    SyntaxLanguage syntaxLanguage() const { return m_syntaxLanguage; }
    SyntaxLanguage effectiveSyntaxLanguage() const;
    // Repaints formats without semantic text/modified notifications or undo edits.
    void refreshThemeColors();
    void setWhitespaceVisible(bool visible);
    bool whitespaceVisible() const { return m_whitespaceVisible; }
    void setLineNumbersVisible(bool visible);
    bool lineNumbersVisible() const { return m_lineNumbersVisible; }
    void setCompactMode(bool compact);
    bool compactMode() const { return m_compactMode; }
    static QFont editorFont();

    // 构造函数：
    // - parent：父控件，可为空。
    explicit CodeTextEdit(QWidget* parent = nullptr);

    // 析构函数：
    // - 释放内部括号着色器对象。
    ~CodeTextEdit() override;

    // 分段打开时保留原 QTextDocument 和附属高亮器，保留 Qt 自己管理的撤销与重做栈。
    // 空状态换入新文档，再交换一次恢复旧文档。只在编辑器所在的线程中使用。
    struct InactiveDocument
    {
        std::unique_ptr<QTextDocument> document;
        QSyntaxHighlighter* highlighter = nullptr; // 由上面的 QTextDocument 持有。
    };
    void exchangeLoadDocument(InactiveDocument& inactive);

    // lineNumberAreaWidth：
    // - 按当前行数动态计算行号区域宽度。
    int lineNumberAreaWidth() const;

    // paintLineNumberArea：
    // - 绘制行号区域内容。
    // 入参 event：行号区绘制事件。
    void paintLineNumberArea(QPaintEvent* event);

    // gotoLine：
    // - 跳转到指定 1 基行号并居中显示。
    // 入参 oneBasedLine：目标行号（从 1 开始）。
    // 返回：true=跳转成功；false=越界或无效。
    bool gotoLine(int oneBasedLine);

    // setExternalExtraSelections：
    // - 注入外层命中高亮（例如查找全部命中）；
    // - 会与当前行/括号高亮合并显示。
    // 入参 selections：额外高亮集合。
    void setExternalExtraSelections(const QList<QTextEdit::ExtraSelection>& selections);

protected:
    // changeEvent：排队重算语法色和选择区，不修改正文与编辑会话。
    void changeEvent(QEvent* event) override;

    // resizeEvent：
    // - 编辑区尺寸变化时同步行号区几何。
    void resizeEvent(QResizeEvent* event) override;
    // Apply deferred syntax colors before the first paint of a restored page.
    void showEvent(QShowEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override; // 有辅助目录时沿标准菜单增加定义入口。
    void insertFromMimeData(const QMimeData* source) override; // 粘贴与拖入先核对最终大小，拒绝时保留原文及选区。
    void inputMethodEvent(QInputMethodEvent* event) override; // 只校验已提交文本，输入法预编辑继续沿Qt实现。

private:
    friend class CodeTextEditApplicationFontHub;
    friend class CodeEditorWidget;
    friend class CodeEditorAssistance;

    CodeEditorAssistance& assistance(); // 惰性创建本编辑器辅助器，Widget在此接通知，不向外泄露内部控件。
    bool isAssistancePosition(int position) const; // 复用高亮词法元数据，注释/字符串及未覆盖尾部不提供代码补全。
    bool acceptsTextReplacement(const QTextCursor& cursor, const QString& text); // 校验指定选区替换，不修改文档。
    bool acceptsTextGrowth(qsizetype removedBytes, qsizetype addedBytes); // 全部替换/缩进共用一次最终字节预算。
    bool acceptsLoadedText(const QString& text); // 用户打开文件须满足完整上限，不借旧文档超限而放行大文件。
    void reportTextLimit(); // 合并到下一轮回调，拒绝输入不在原生编辑栈内操作宿主状态。
    static qsizetype editableTextBytes(const QString& text, qsizetype ceiling); // 无分配计算规范化UTF-8长度，超过ceiling提前返回。

    // scheduleRefreshExtraSelections：
    // - 节流触发高亮刷新。
    void scheduleRefreshExtraSelections();

    void updateGutterGeometry();
    void scheduleSyntaxRefresh();
    void refreshSyntaxLanguage();
    void indentSelection(bool backwards);
    int findBracketPair(int bracketPos, QChar bracketCh) const;
    bool isCodeBracket(int position) const;

    // refreshExtraSelections：
    // - 刷新当前行高亮、括号高亮与外部命中高亮。
    void refreshExtraSelections();
    void scheduleApplicationFontRefresh();

private:
    // m_lineNumberArea：行号区域控件。
    QWidget* m_lineNumberArea = nullptr;

    // m_syntaxHighlighter：词法着色与有界括号 token 元数据。
    QSyntaxHighlighter* m_syntaxHighlighter = nullptr;
    std::unique_ptr<CodeEditorAssistance> m_assistance; // 只在传入目录时建立，原有日志和只读报告不额外安装输入处理。
    qsizetype m_maximumEditableTextBytes = 0; // 仅显式短表达式输入使用，0保留通用编辑器原行为。
    std::function<void(qsizetype)> m_textLimitCallback; // 外壳负责显示现有状态栏提示，不创建弹窗。
    bool m_textLimitPending = false; // 同轮多个拒绝合并为一个提示，不积压事件。

    bool m_themeRefreshPending = false; // 合并多个palette通知，避免重复重高亮。
    QFont m_applicationFont; // 上一次已应用的全局字体，用于保留宿主字号倍率。
    QFont m_fontBeforeApplicationChange; // 排队期间允许宿主显式替换自己的字体。
    double m_fontSizeScale = 1.0;
    bool m_fontTrackingReady = false;
    bool m_applicationFontRefreshPending = false;
    bool m_updatingApplicationFont = false;
    bool m_syntaxRefreshPending = false;
    SyntaxLanguage m_syntaxLanguage = SyntaxLanguage::Auto;
    SyntaxLanguage m_effectiveSyntaxLanguage = SyntaxLanguage::PlainText;
    bool m_whitespaceVisible = false;
    bool m_lineNumbersVisible = true;
    bool m_compactMode = false;

    // m_extraSelectionTimer：高亮刷新节流计时器。
    QTimer* m_extraSelectionTimer = nullptr;

    // m_externalExtraSelections：外层注入的额外高亮集合。
    QList<QTextEdit::ExtraSelection> m_externalExtraSelections;

};

