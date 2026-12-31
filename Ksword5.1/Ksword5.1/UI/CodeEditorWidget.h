#pragma once

// ============================================================
// CodeEditorWidget.h
// 作用：
// - 提供可复用的“即时窗口代码编辑器”组件；
// - 集成行号、查找替换、跳转行、文件读写、括号高亮与匹配；
// - 后续所有需要“类似记事本/代码编辑器输入框”的场景可直接复用。
// ============================================================

#include <QString>
#include <QStringList>
#include <QList>
#include <QPair>
#include <QStringConverter>
#include <QPointer>
#include <QWidget>
#include "CodeEditorAssistance.h"
#include <functional>
#include <memory>

struct CodeEditorReadOnlyViewState;
// CodeEditorOpenRestoreState：工具栏大文件打开期间保留的原文档与会话，定义在 CodeEditorWidget.cpp。
struct CodeEditorOpenRestoreState;

class QComboBox;
class QLabel;
class QLineEdit;
class QEvent;
class QToolButton;
class QVBoxLayout;
class QHBoxLayout;
class QWidget;

namespace ks::ui { class AsyncOperation; class BudgetedPlainTextTransfer; }
class CodeTextEdit;
class QMenu;
class QAction;

// CodeEditorWidget：
// - 统一的文本编辑器外壳；
// - 对外提供基础文本读写、当前文件路径与文件编码会话访问。
class CodeEditorWidget final : public QWidget
{
    Q_OBJECT

public:
    // 构造函数：
    // - parent：Qt 父控件，可为空。
    explicit CodeEditorWidget(QWidget* parent = nullptr);

    // 析构函数：
    // - 资源由 Qt 父子机制自动回收。
    ~CodeEditorWidget() override;

    // text：
    // - 未编辑的原文保留完整字符与 CRLF；编辑后返回当前文档。
    QString text() const;

    // setText：
    // - 覆盖设置编辑器文本内容；
    // - 与 setRawText 相同，始终保留原文，不根据只读状态猜测报告语义。
    // 入参 plainText：目标文本。
    void setText(const QString& plainText);

    // setRawText：
    // - 无条件按原文覆盖内容，不翻译，也不在 LanguageChange 时重绘；
    // - 用于用户文件、原始日志、API JSON 与字节 ASCII 视图；
    // - 若上一次 setRawTextInSlices 仍在分段载入，先停止它再写入新内容；
    // - 若工具栏大文件打开正在载入编辑器，先停止该打开并恢复打开前的文档，再写入新内容。
    void setRawText(const QString& plainText);

    // setRawTextInSlices：
    // - 作用：与 setRawText 相同的原文语义（不翻译、保留 CRLF 原文、重置文件会话、刷新状态栏），
    //   用于大段原文（如数百 KB 的十六进制转储），避免一次 setPlainText 卡住界面；
    // - 处理：不足 64K 字符的文本直接调用 setRawText；更长的文本先清空正文，再在界面线程
    //   按时间片分段写入，每轮只占用几毫秒并让出事件循环；
    // - 载入期间：正文暂时只读（结束后恢复 setReadOnly 的设置），text() 已返回完整原文，
    //   保存/导出入口暂不可用（避免写出半截内容），contentChanged 在载入完成后补发一次；
    // - 替换：再次调用本函数，或调用 setRawText/setText/clear/replaceRawText/appendRawText/
    //   openLocalFile 系列时，会先停止尚未完成的上一轮载入，旧内容不会再覆盖新内容；
    //   工具栏打开与 openInitialLocalFileAsync 在载入期间与原来一样被拒绝；
    // - 工具栏大文件打开正在载入编辑器时，先停止该打开并恢复打开前的文档，再按下面的规则写入；
    // - 退回同步写入：编辑器设置了行数上限，或文件后台打开仍在读取、或 openInitialLocalFileAsync
    //   正在进行时，直接调用 setRawText；
    // 调用方式：outputEditor->setRawTextInSlices(hexDump);
    // 入参 plainText：目标文本；无返回值，载入在后续事件循环中完成。
    void setRawTextInSlices(const QString& plainText);

    // 提示文字在外壳维护，报告页无需访问内部文本核心。
    void setPlaceholderText(const QString& placeholder);

    // 代码辅助只拥有符号值与展示能力，不扩展宿主求值器；外层通过信号更新自己的结构定义区。
    void setAssistanceSymbols(const QList<CodeEditorSymbol>& symbols);
    void insertTextAtCursor(const QString& text); // 在当前光标/选区插入原文并保留undo，只读时不写入。
    QString currentSymbol() const; // 返回当前已知完整限定名，未命中返回空。
    void setCSharpEditingEnabled(bool enabled); // 仅切换CSharp词法展示；关闭时恢复先前高亮，不表示CLR执行支持。
    // 约束用户输入及打开文件的规范化UTF-8大小；0不限，程序setRawText保留已有超限草稿以供修正。
    // 不截断输入或清空undo；拒绝时沿既有状态栏提示，普通文件/日志默认保持0。
    void setMaximumEditableTextBytes(qsizetype bytes);

    // 原文流式追加：语义与 appendPlainText 相同，不翻译且不进入结构模式。
    // autoScroll=true 仅在原来位于尾部时继续跟随；否则保留阅读位置。
    // false 始终保留当前滚动位置，容量裁剪时钳制到有效区间。
    // contentChanged 仍合并到下一轮事件循环；文档保留 Qt 本身的撤销策略。
    void appendRawText(const QString& rawText, bool autoScroll = true);
    // 完整原文日志重建：保持原有水平/垂直阅读位置及最大块数；原来位于尾部时可继续跟随。
    // followTailIfAtBottom=false 时始终恢复旧位置；追加循环应使用 appendRawText。
    void replaceRawText(const QString& rawText, bool followTailIfAtBottom = true);
    // 设置日志最多保留的文本块；0 为不限。正数按 Qt 文档规则禁用撤销。
    // 用于原文日志流；容量裁剪后复制仅包含实际保留的正文。
    void setMaximumBlockCount(int count);
    int maximumBlockCount() const;
    // 清空内容；保留容量限制和只读状态。
    void clear();

    // currentFilePath：
    // - 返回当前文件路径（未保存时为空）。
    QString currentFilePath() const;

    // setCurrentFilePath：
    // - 外部设置当前文件路径标签。
    // 入参 filePath：文件路径。
    void setCurrentFilePath(const QString& filePath);

    // setReadOnly：
    // - 设置编辑器是否只读；
    // - 只读模式下会禁用写入类按钮与替换功能。
    // 入参 readOnly：true=只读，false=可编辑。
    void setReadOnly(bool readOnly);

    // setReadOnlyExportEnabled：显式允许只读文档通过原另存为入口导出完整 UTF-8 文本。
    // 默认关闭；enabled 只控制导出入口，不改变正文只读性、文件路径或编码会话。
    void setReadOnlyExportEnabled(bool enabled);

    // isReadOnly：
    // - 返回当前是否只读。
    bool isReadOnly() const;
    QString copyTextForCurrentView() const;
    void setWordWrapEnabled(bool enabled);
    bool wordWrapEnabled() const;

    // Value-only reading state for bounded inline editor reuse. The caller owns
    // the canonical text snapshot and installs it before restoring this state.
    // Editable sessions are rejected; this port never transfers documents/undo.
    std::shared_ptr<const CodeEditorReadOnlyViewState> captureReadOnlyViewState() const;
    bool restoreReadOnlyViewState(const std::shared_ptr<const CodeEditorReadOnlyViewState>& state);

    // currentEncodingDisplayText：
    // - 返回当前文件编码展示文本（如 "UTF-8 BOM"）；
    // - 若当前内容不是来自文件加载，则返回 "未知"。
    QString currentEncodingDisplayText() const;

    // openLocalFile：
    // - 通过程序接口打开本地文本文件（自动识别编码）；
    // - 不依赖 UI 按钮，适合业务代码直接调用。
    // 返回：true=成功，false=失败。
    bool openLocalFile(const QString& filePath);
    // First-load variant for an empty editor: value-only file read/decode, then
    // shared GUI-budgeted complete document transfer. Editing waits for completion.
    bool openInitialLocalFileAsync(const QString& filePath, std::function<void(bool)> completed);

    // openLocalFileWithEncoding：
    // - 通过程序接口按指定编码打开本地文本文件；
    // - 用于“以其他编码重新打开”场景。
    // 返回：true=成功，false=失败。
    bool openLocalFileWithEncoding(const QString& filePath, QStringConverter::Encoding encoding);

    // reopenCurrentFileWithEncoding：
    // - 使用当前文件路径按指定编码重新加载；
    // - 当前文件路径为空时会直接失败。
    // 返回：true=成功，false=失败。
    bool reopenCurrentFileWithEncoding(QStringConverter::Encoding encoding);

signals:
    // contentChanged：统一通知外部详情布局当前可见文本已经变化。
    // 调用方式：程序写入、用户编辑或语言切换后在下一轮事件循环合并通知最新正文；
    // 避免观察者关闭窗口时，在 Qt 原生文档更新栈内销毁编辑器。
    // 入参 text：编辑器当前完整纯文本；返回：Qt 信号无返回值。
    void contentChanged(const QString& text);

    // 目录/光标变化在下一轮合并通知；空名称表示外层应清除旧符号结构，不接触原求值规则。
    void symbolContextChanged(const QString& qualifiedName);
    // F12或右键请求：在原生输入栈退出后通知外层查看其规范目录中的定义，无内部临时弹窗。
    void definitionRequested(const QString& qualifiedName);

protected:
    // changeEvent：更新界面主题与状态文字，正文始终保持原文。
    void changeEvent(QEvent* event) override;

    // eventFilter：同步工具图标状态及窄窗口工具栏布局。
    bool eventFilter(QObject* watchedObject, QEvent* eventObject) override;

private:
    // initializeUi：
    // - 创建工具栏、查找替换面板、跳转面板、编辑区与状态栏。
    void initializeUi();
    void populateMoreMenu();

    // initializeConnections：
    // - 连接按钮、快捷键与编辑器状态回调。
    void initializeConnections();

    // Explicit UI producers retain source templates and raw argument identity;
    // language changes refresh labels without rebuilding the source document.
    void bindUiToolTip(QWidget* widget, const QString& source);
    void refreshUiText();
    void setOperationStatus(const QString& sourceTemplate, const QStringList& arguments = {},
        quint32 translatedArgumentMask = 0, const QString& semanticKey = QString());
    void refreshOperationStatus();

    // applyThemeStyle：
    // - 统一应用工具按钮/输入框样式。
    void applyThemeStyle();

    // openFindReplacePanel：
    // - 显示查找替换面板；
    // - replaceEnabled=true 时同时激活替换输入框。
    void openFindReplacePanel(bool replaceEnabled);

    // openGotoPanel：
    // - 显示跳转行面板并聚焦输入。
    void openGotoPanel();

    // closeInlinePanels：
    // - 隐藏查找替换与跳转行面板。
    void closeInlinePanels();

    // updateStatusText：
    // - 刷新底部状态栏文本（行号、列号、长度、路径）。
    void updateStatusText();

    // findByDirection：
    // - 执行向前/向后查找（非阻塞）。
    // 入参 forward：true=向后查找，false=向前查找。
    // 返回：true=命中，false=未命中。
    bool findByDirection(bool forward);

    // replaceCurrentSelection：
    // - 若当前命中查找文本，则替换为目标文本。
    void replaceCurrentSelection();

    // replaceAllMatches：
    // - 执行全文替换并返回替换次数。
    int replaceAllMatches();

    // jumpToInputLine：
    // - 按跳转面板输入定位到指定行。
    void jumpToInputLine();

    // openTextFile：
    // - 通过文件选择框打开文本文件到编辑器（自动识别编码）。
    void openTextFile();

    // loadLocalFile：
    // - 文件加载内部实现；
    // - 支持自动识别编码或按指定编码强制解码。
    bool loadLocalFile(const QString& filePath, bool forceEncoding, QStringConverter::Encoding forcedEncoding);

    // saveTextFile：
    // - 保存文本到文件。
    // 入参 forceSaveAs：true=强制另存为，false=优先覆盖当前路径。
    void saveTextFile(bool forceSaveAs);

    // exportReadOnlyText：用户选择目标后原子导出完整原文，不绑定目标到当前文档。
    // 只在只读且显式允许导出时执行；取消或失败不改变目标与文件会话。
    void exportReadOnlyText();

    // refreshReadOnlyUiState：
    // - 根据只读状态更新按钮可用性和面板可见性。
    void refreshReadOnlyUiState();

    // 同步撤销/重做、选区、剪贴板与换行状态，避免图标可点但动作无效。
    void refreshActionButtonState();
    void updateToolbarLayout();
    void formatDocument();
    void updateFindHighlights();

    void copyCurrentView();

    // resetFileSessionMetadata：
    // - 重置当前文件会话元数据（编码/BOM/换行）。
    void resetFileSessionMetadata();

    // cancelRawTextTransfer：
    // - 停止 setRawTextInSlices 尚未完成的分段载入，并作废它的完成回调；
    // - 同时清除原文缓存与“正在写入原文”标记，按外壳的只读设置恢复正文；
    // - 没有进行中的原文载入时什么也不做（文件后台打开不受影响）。
    // 调用方式：任何会整体替换或追加正文的入口在写入前调用。
    void cancelRawTextTransfer();

    // captureDocumentBeforeOpen：
    // - 保存文件会话和选区，调用方在分段载入前把原文档连同撤销、重做历史换出。
    // - 调用方式：auto state = captureDocumentBeforeOpen();
    // - 返回：快照对象，取消或失败时交给 restoreDocumentBeforeOpen；编辑器不存在时返回空指针。
    std::shared_ptr<CodeEditorOpenRestoreState> captureDocumentBeforeOpen() const;

    // restoreDocumentBeforeOpen：
    // - 大文件打开取消或失败时调用：用快照整体替换半载入内容，并恢复文件路径、编码/BOM/换行、
    //   原文缓存、修改标记、光标选区与滚动位置，只读状态按外壳当前设置同步；
    // - 原文档由快照移交回编辑器，快照改为持有未完成的载入文档。
    // - 调用方式：restoreDocumentBeforeOpen(*state);
    // 入参 state：captureDocumentBeforeOpen 返回的快照；无返回值。
    void restoreDocumentBeforeOpen(CodeEditorOpenRestoreState& state);

    // stopLargeFileOpenBeforeWrite：
    // - 程序写入正文前调用；工具栏大文件打开正处于“载入编辑器”阶段时，按失败停止分段载入，
    //   由该打开的完成回调同步恢复打开前的文档并收起进度行，之后调用方再写入新内容；
    // - 读取阶段旧文档仍完整，其它时候（包括 setRawTextInSlices 与 openInitialLocalFileAsync 的载入）什么也不做；
    // - 调用方式：setRawText/setRawTextInSlices/appendRawText/setMaximumBlockCount/loadLocalFile 开头调用；无入参与返回值。
    void stopLargeFileOpenBeforeWrite();

    // queueContentNotification：
    // - 把 contentChanged 合并到下一轮事件循环发出，避免观察者在 Qt 文档更新栈内销毁编辑器；
    // - 分段载入仍在进行或没有观察者时，到期后不发出。
    void queueContentNotification();

    // applyStructuredAutoFormatIfNeeded：
    // - 若文本识别为 JSON/XML，则自动格式化；
    // - 返回格式化后的文本，无法识别或解析失败时原样返回。
    QString applyStructuredAutoFormatIfNeeded(const QString& inputText, QString* detectedKindOut = nullptr) const;


private:
    // m_rootLayout：根布局。
    QVBoxLayout* m_rootLayout = nullptr;

    // m_toolbarLayout：顶部快捷操作按钮布局。
    QHBoxLayout* m_toolbarLayout = nullptr;

    // m_toolbarWidget：顶部工具栏容器。
    QWidget* m_toolbarWidget = nullptr;

    // m_newButton：新建文本按钮。
    QToolButton* m_newButton = nullptr;

    // m_openButton：打开文本按钮。
    QToolButton* m_openButton = nullptr;

    // m_saveButton：保存文本按钮。
    QToolButton* m_saveButton = nullptr;

    // m_saveAsButton：另存为按钮。
    QToolButton* m_saveAsButton = nullptr;

    // m_undoButton：撤销按钮。
    QToolButton* m_undoButton = nullptr;

    // m_redoButton：重做按钮。
    QToolButton* m_redoButton = nullptr;

    // m_cutButton：剪切按钮。
    QToolButton* m_cutButton = nullptr;

    // m_copyButton：复制按钮。
    QToolButton* m_copyButton = nullptr;

    // m_pasteButton：粘贴按钮。
    QToolButton* m_pasteButton = nullptr;

    // m_findButton：打开查找面板按钮。
    QToolButton* m_findButton = nullptr;

    // m_replaceButton：打开替换面板按钮。
    QToolButton* m_replaceButton = nullptr;

    // m_gotoButton：打开跳转面板按钮。
    QToolButton* m_gotoButton = nullptr;

    // m_wrapButton：切换自动换行按钮。
    QToolButton* m_wrapButton = nullptr;

    // m_findPanel：查找替换面板。
    QWidget* m_findPanel = nullptr;

    // m_findLayout：查找替换面板布局。
    QHBoxLayout* m_findLayout = nullptr;

    // m_findEdit：查找输入框。
    QLineEdit* m_findEdit = nullptr;

    // m_replaceEdit：替换输入框。
    QLineEdit* m_replaceEdit = nullptr;

    // m_findPrevButton：查找上一个按钮。
    QToolButton* m_findPrevButton = nullptr;

    // m_findNextButton：查找下一个按钮。
    QToolButton* m_findNextButton = nullptr;

    // m_replaceOneButton：替换当前命中按钮。
    QToolButton* m_replaceOneButton = nullptr;

    // m_replaceAllButton：全部替换按钮。
    QToolButton* m_replaceAllButton = nullptr;

    // m_findCloseButton：关闭查找面板按钮。
    QToolButton* m_findCloseButton = nullptr;

    // m_gotoPanel：跳转行面板。
    QWidget* m_gotoPanel = nullptr;

    // m_gotoLayout：跳转行面板布局。
    QHBoxLayout* m_gotoLayout = nullptr;

    // m_gotoLineEdit：跳转行输入框。
    QLineEdit* m_gotoLineEdit = nullptr;

    // m_gotoApplyButton：执行跳转按钮。
    QToolButton* m_gotoApplyButton = nullptr;

    // m_gotoCloseButton：关闭跳转面板按钮。
    QToolButton* m_gotoCloseButton = nullptr;

    // m_editor：核心代码编辑器（行号 + 括号高亮）。
    CodeTextEdit* m_editor = nullptr;
    int m_syntaxBeforeCSharp = 0; // 启用CSharp展示前的语言索引，默认Auto，避免关闭辅助时丢失原展示选择。
    bool m_csharpEditingEnabled = false; // 仅记录此局部展示开关，不参与正文、保存或求值状态。
    QToolButton* m_moreButton = nullptr;
    QMenu* m_syntaxMenu = nullptr;
    QList<QPair<QPointer<QAction>, QPointer<QToolButton>>> m_toolActions;
    QList<QPointer<QAction>> m_syntaxActions;
    QLabel* m_gotoLabel = nullptr;
    QList<QPair<QPointer<QWidget>, QString>> m_uiToolTips;
    QString m_placeholderSource;
    QString m_statusSourceTemplate;
    QStringList m_statusArguments;
    quint32 m_statusTranslatedArgumentMask = 0;
    QString m_statusSemanticKey;
    QToolButton* m_matchCaseButton = nullptr;
    QToolButton* m_wholeWordButton = nullptr;
    QWidget* m_replaceRow = nullptr;
    QLabel* m_findResultLabel = nullptr;
    QComboBox* m_languageCombo = nullptr;
    QWidget* m_statusWidget = nullptr;
    QLabel* m_fileLabel = nullptr;
    QLabel* m_positionLabel = nullptr;
    QLabel* m_documentLabel = nullptr;
    QLabel* m_modeLabel = nullptr;
    QLabel* m_encodingLabel = nullptr;
    QAction* m_whitespaceAction = nullptr;
    QAction* m_formatAction = nullptr;

    // m_statusLabel：底部状态信息标签。
    QLabel* m_statusLabel = nullptr;

    // m_currentFilePath：当前文件路径（用于保存覆盖）。
    QString m_currentFilePath;

    // Cache only an untouched raw input to preserve CRLF when copied. Editing invalidates it.
    QString m_originalRawText;
    bool m_originalRawTextActive = false;
    bool m_settingRawText = false;

    // m_fileEncoding：当前文件编码（仅在文件加载后有效）。
    QStringConverter::Encoding m_fileEncoding = QStringConverter::Utf8;

    // m_fileHasBom：当前文件是否带 BOM。
    bool m_fileHasBom = false;

    // m_fileLineEnding：当前文件主导换行风格（"\r\n" / "\n" / "\r"）。
    QString m_fileLineEnding = QStringLiteral("\n");

    // m_fileSessionAvailable：当前编码元数据是否有效可展示。
    bool m_fileSessionAvailable = false;

    // m_replaceEnabled：标记查找面板当前是否显示替换控件。
    bool m_replaceEnabled = false;

    // m_readOnlyMode：标记当前是否只读模式。
    bool m_readOnlyMode = false;

    // m_readOnlyExportEnabled：仅明确资料页允许只读导出，普通只读窗口默认不新增动作。
    bool m_readOnlyExportEnabled = false;

    // m_destroying：标记组件正在析构。
    // - 输入/处理：析构函数置 true，所有延迟信号回调在刷新 UI 前检查；
    // - 返回行为：无返回值，用于避免 MainWindow 退出销毁链中访问已释放子控件。
    bool m_destroying = false;

    // m_themeRefreshPending：合并排队的样式更新，避免setStyleSheet引发palette事件递归。
    bool m_themeRefreshPending = false;
    bool m_contentNotificationPending = false;
    ks::ui::AsyncOperation* m_initialFileRead = nullptr;
    // m_initialFileTransfer：分段载入器；文件后台打开与 setRawTextInSlices 共用，同一时间只服务一方。
    ks::ui::BudgetedPlainTextTransfer* m_initialFileTransfer = nullptr;
    quint64 m_readOnlyViewRestoreGeneration = 0;
    // m_rawTextTransferActive：载入器当前是否在执行 setRawTextInSlices 发起的原文载入。
    bool m_rawTextTransferActive = false;
    // m_rawTextTransferGeneration：原文载入的轮次号；替换或取消时递增，旧轮次的完成回调据此丢弃。
    quint64 m_rawTextTransferGeneration = 0;
    // m_largeFileOpenLoading：工具栏大文件打开是否处于“载入编辑器”阶段（旧正文已清空，快照由完成回调持有）。
    bool m_largeFileOpenLoading = false;
};
