#pragma once

#include <QMap>
#include <QObject>
#include <QString>
#include <QList>
#include <functional>

class CodeTextEdit;
class QCompleter;
class QContextMenuEvent;
class QKeyEvent;
class QStandardItemModel;
class QTextCursor;

// 宿主传入的拥有型符号目录；name为完整$root.member或canonical field，不借用外部字符串视图。
struct CodeEditorSymbol
{
    QString name; // 完整限定名称，也是补全插入的原文，不解析或执行其内容。
    QString type; // 用于候选和结构区展示的类型名称。
    QString summary; // 简短用途说明；目录作者负责其语义与语言。
    QString definition; // 供外层结构定义区展示的完整定义文本。
};

// 单个编辑器的局部辅助器：复用QCompleter，无Q_OBJECT、后台任务、全局快捷键或语义求值器。
class CodeEditorAssistance final : public QObject
{
public:
    explicit CodeEditorAssistance(CodeTextEdit* editor); // editor为唯一文档宿主，并拥有辅助器生命周期。
    ~CodeEditorAssistance() override;
    void setSymbols(const QList<CodeEditorSymbol>& symbols); // 拷贝并替换目录；空目录关闭所有辅助入口。
    // Widget安装名称通知回调；在原生编辑栈外调用，回调不接收内部控件或目录引用。
    void setCallbacks(std::function<void(const QString&)> context, std::function<void(const QString&)> definition);
    QString currentSymbol() const; // 返回光标处已知限定符号；编辑未完成成员时返回已知父级，未知返回空。
    void afterKeyPress(const QKeyEvent* event); // 原生键入完成后刷新候选，程序setText不主动弹出补全。
    void showContextMenu(QContextMenuEvent* event); // 保留标准编辑菜单并增加当前命中符号定义入口。
    bool enabled() const { return !m_symbols.isEmpty(); } // 旧编辑器未提供目录时保持原交互。
    static void insertText(CodeTextEdit* editor, const QString& text); // 光标/选区原文插入，形成一个undo编辑块。

protected:
    bool eventFilter(QObject* watched, QEvent* event) override; // 只处理本编辑器输入，候选导航仍交给QCompleter。

private:
    struct Token
    {
        QString prefix; // 光标左侧的完整限定前缀。
        QString name; // 包含当前成员右侧余字的限定词，不吞后续的.member。
        int begin = 0; // 当前限定词在文档中的起点。
        int end = 0; // 当前成员在文档中的终点，用于替换而非重复追加。
    };
    Token tokenAt(const QTextCursor& cursor) const; // 只扫描当前文本块，不扫描整篇文档或解释表达式。
    QString symbolAt(const QTextCursor& cursor) const; // 从目录中解析当前限定词及其已知父级。
    void complete(bool explicitRequest); // 按限定前缀生成直接成员候选；Ctrl+Space允许空前缀。
    void acceptCompletion(const QString& name); // 替换当前限定token，保留后续成员和一次undo语义。
    void requestDefinition(const QString& name); // 队列通知宿主，在原生输入/菜单栈返回后打开外部定义区。
    void scheduleContext(); // 合并光标/目录/正文变化，在下一轮通知最终符号，空值用于清除旧结构。
    void applyPopupTheme(); // 显示前接入共享不透明表面与全部文字状态，不修改编辑器内部布局。

    CodeTextEdit* m_editor = nullptr; // 生命周期由同一编辑器拥有，辅助器在其析构体中先销毁。
    QCompleter* m_completer = nullptr; // 唯一局部补全器，提供候选导航和鼠标选择。
    QStandardItemModel* m_model = nullptr; // 每编辑器唯一候选模型，最多64行，只存名称、类型及短摘要。
    QMap<QString, CodeEditorSymbol> m_symbols; // 拥有目录值；名称有序且重复名称只保留最后一次定义。
    QList<QString> m_completionNames; // 单份忽略大小写的名称索引，QString共享拥有字符，不复制类型/摘要/定义。
    std::function<void(const QString&)> m_contextCallback; // 宿主当前符号通知，不持有外部目录引用。
    std::function<void(const QString&)> m_definitionCallback; // 宿主定义查看通知，复用外层原结构区。
    QString m_lastSymbol; // 已通知的限定名，无变化不重复通知。
    bool m_contextPending = false; // 合并同一轮原生编辑栈内的多个光标/内容通知。
    bool m_contextKnown = false; // 新目录需要首个通知，包括空符号清除旧定义。
    bool m_popupThemePending = false; // 合并本编辑器的主题通知，避免Popup显示栈内反复polish。
};
