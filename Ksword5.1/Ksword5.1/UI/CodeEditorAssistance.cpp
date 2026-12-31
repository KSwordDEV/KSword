#include "CodeEditorAssistance.h"
#include "CodeTextEdit.h"
#include "CodeTextSurfaceColors.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QCompleter>
#include <QContextMenuEvent>
#include <QFocusEvent>
#include <QKeyEvent>
#include <QMenu>
#include <QPointer>
#include <QScrollBar>
#include <QStandardItemModel>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <algorithm>
#include <utility>

namespace
{
    constexpr int kNameRole = Qt::UserRole + 1; // 候选显示含类型，实际插入始终使用完整目录名。
    constexpr int kMaximumCandidates = 64; // 限制模型实际行数，多断点编辑器不为整个目录创建候选对象。
    constexpr qsizetype kSummaryCharacters = 256; // Tooltip只持有短摘要，完整root定义只保留在拥有型目录中。

    // 只识别限定名称字符；不解析调用、索引、运算或任何C#/PowerShell求值语法。
    bool nameCharacter(const QChar character)
    {
        return character.isLetterOrNumber() || character == QLatin1Char('_')
            || character == QLatin1Char('$') || character == QLatin1Char('@');
    }
}

CodeEditorAssistance::CodeEditorAssistance(CodeTextEdit* editor)
    : QObject(editor), m_editor(editor)
{
    m_model = new QStandardItemModel(this); // 目录与候选均由本辅助器拥有，不访问业务目录的临时对象。
    m_completer = new QCompleter(m_model, this);
    m_completer->setCompletionRole(kNameRole);
    m_completer->setCaseSensitivity(Qt::CaseInsensitive);
    m_completer->setCompletionMode(QCompleter::PopupCompletion);
    m_completer->setMaxVisibleItems(10);
    m_completer->setWidget(editor);
    ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(m_completer->popup()); // 原符号与定义属于目录数据，不二次翻译。
    editor->installEventFilter(this); // 最后安装以先处理Enter/Tab/Esc，余下导航由原QCompleter负责。
    connect(m_completer, qOverload<const QString&>(&QCompleter::activated), this,
        [this](const QString& name) { acceptCompletion(name); });
    connect(editor, &QPlainTextEdit::cursorPositionChanged, this, [this]() {
        m_completer->popup()->hide(); // 鼠标移动或左右导航不能保留旧位置的补全；原生键入后会重新匹配。
        scheduleContext();
    });
    connect(editor, &QPlainTextEdit::textChanged, this, [this]() {
        m_completer->popup()->hide(); // 程序重置/撤销文档同样撤销旧候选，不主动弹出菜单。
        scheduleContext();
    });
}

CodeEditorAssistance::~CodeEditorAssistance() = default; // QObject子对象回收候选及模型，未安装新的moc类型。

void CodeEditorAssistance::setSymbols(const QList<CodeEditorSymbol>& symbols)
{
    m_completer->popup()->hide();
    m_model->clear();
    m_symbols.clear();
    for (const auto& symbol : symbols)
    {
        if (!symbol.name.isEmpty()) m_symbols.insert(symbol.name, symbol); // 名称保留调用者原文，不格式化或执行。
    }
    // 目录替换时只排序一次名称；每次键入直接定位前缀区间，不扫描无关root或复制整份符号数据。
    m_completionNames = m_symbols.keys();
    std::sort(m_completionNames.begin(), m_completionNames.end(), [](const QString& first, const QString& second)
    {
        return first.compare(second, Qt::CaseInsensitive) < 0;
    });
    m_contextKnown = false; // 同名符号的定义也可能改变，让外层重新读取其拥有的目录。
    scheduleContext();
}

void CodeEditorAssistance::setCallbacks(std::function<void(const QString&)> context,
    std::function<void(const QString&)> definition)
{
    m_contextCallback = std::move(context); // 两回调只接收值名称，不泄露内部文本控件或目录指针。
    m_definitionCallback = std::move(definition);
}

CodeEditorAssistance::Token CodeEditorAssistance::tokenAt(const QTextCursor& cursor) const
{
    const QString line = cursor.block().text(); // 只扫描光标当前文本块，替换位置使用文档绝对坐标。
    const int column = cursor.positionInBlock();
    int begin = column; // 完整限定前缀左边界，允许$root.member形式。
    int end = column; // 当前成员右边界，不吞掉下一段.member。
    while (begin > 0 && (nameCharacter(line.at(begin - 1)) || line.at(begin - 1) == QLatin1Char('.'))) --begin;
    while (end < line.size() && nameCharacter(line.at(end))) ++end;
    return {line.mid(begin, column - begin), line.mid(begin, end - begin),
        cursor.block().position() + begin, cursor.block().position() + end};
}

QString CodeEditorAssistance::symbolAt(const QTextCursor& cursor) const
{
    if (!m_editor->isAssistancePosition(cursor.position())) return {};
    QString candidate = tokenAt(cursor).name; // 完整已知成员优先；未完成的成员只退至目录中实际存在的父级。
    while (!candidate.isEmpty())
    {
        if (m_symbols.contains(candidate)) return candidate;
        const auto separator = candidate.lastIndexOf(QLatin1Char('.'));
        if (separator < 0) break;
        candidate.truncate(separator);
    }
    return {};
}

QString CodeEditorAssistance::currentSymbol() const
{
    return symbolAt(m_editor->textCursor()); // 只提供已知名称，外层从其规范目录构建定义结构。
}

void CodeEditorAssistance::scheduleContext()
{
    if (m_contextPending) return;
    m_contextPending = true;
    QTimer::singleShot(0, this, [this]() {
        m_contextPending = false; // 避开Qt原生编辑/移动光标栈，外层可安全更新或关闭编辑器。
        const QString name = currentSymbol();
        if (m_contextKnown && name == m_lastSymbol) return;
        m_contextKnown = true;
        m_lastSymbol = name;
        const auto callback = m_contextCallback; // 回调可能销毁宿主，调用后不再访问任何成员。
        if (callback) callback(name);
    });
}

void CodeEditorAssistance::applyPopupTheme()
{
    auto* popup = m_completer->popup(); // 显示前应用共享编辑器表面，不在Popup的Show栈内重入改样式。
    const auto surface = ks::ui::CodeTextSurfaceColorsFor(m_editor->palette());
    const QColor background = surface.base;
    const QColor foreground = KswordTheme::EnsureTextContrast(m_editor->palette().color(QPalette::Text), background);
    const QColor highlight = m_editor->palette().color(QPalette::Highlight); // 透明强调色先合成到同一不透明候选底板。
    const QColor selected = KswordTheme::BlendColors(background, highlight, highlight.alpha());
    const QColor selectedText = KswordTheme::EnsureTextContrast(m_editor->palette().color(QPalette::HighlightedText), selected);
    QPalette palette = m_editor->palette(); // 活动、非活动和禁用项均指定实际底色，不继承透明视口。
    for (const auto group : {QPalette::Active, QPalette::Inactive, QPalette::Disabled})
    {
        palette.setColor(group, QPalette::Base, background);
        palette.setColor(group, QPalette::Window, background);
        palette.setColor(group, QPalette::Text, foreground);
        palette.setColor(group, QPalette::Highlight, selected);
        palette.setColor(group, QPalette::HighlightedText, selectedText);
    }
    popup->setPalette(palette);
    popup->setFont(m_editor->font());
    popup->setAutoFillBackground(true);
    popup->viewport()->setAutoFillBackground(true);
    const QString style = QStringLiteral(
        "QAbstractItemView{background-color:%1;color:%2;border:1px solid %3;selection-background-color:%4;selection-color:%5;}"
        "QAbstractItemView::item{background-color:%1;color:%2;}"
        "QAbstractItemView::item:selected,QAbstractItemView::item:hover{background-color:%4;color:%5;}"
        "QAbstractItemView::item:disabled{background-color:%1;color:%6;}")
        .arg(background.name(), foreground.name(), surface.divider.name(), selected.name(), selectedText.name(),
            KswordTheme::TextDisabledColor().name());
    if (popup->styleSheet() != style) popup->setStyleSheet(style); // 无变化不重复polish候选列表。
}

void CodeEditorAssistance::complete(const bool explicitRequest)
{
    const QTextCursor cursor = m_editor->textCursor(); // 当前真实光标，不复用上一次候选保存的坐标。
    if (!enabled() || m_editor->isReadOnly() || !m_editor->isEnabled() || cursor.hasSelection()
        || !m_editor->isAssistancePosition(cursor.position()))
    {
        m_completer->popup()->hide();
        return;
    }
    const Token token = tokenAt(cursor); // 先确认词法覆盖，再读取当前块，未扫描的超长尾部不触发辅助。
    if (!explicitRequest && token.prefix.isEmpty())
    {
        m_completer->popup()->hide();
        return;
    }
    const auto separator = token.prefix.lastIndexOf(QLatin1Char('.')); // 成员菜单仅显示目录中的直接成员。
    const QString owner = separator < 0 ? QString() : token.prefix.left(separator + 1);
    m_model->clear();
    // 只访问匹配前缀的有序名称；候选数达到上限后停止，用户继续键入即可缩小匹配范围。
    auto candidate = std::lower_bound(m_completionNames.cbegin(), m_completionNames.cend(), token.prefix,
        [](const QString& name, const QString& prefix)
        {
            return name.compare(prefix, Qt::CaseInsensitive) < 0;
        });
    for (; candidate != m_completionNames.cend() && m_model->rowCount() < kMaximumCandidates; ++candidate)
    {
        if (!candidate->startsWith(token.prefix, Qt::CaseInsensitive))
        {
            break;
        }
        if (!owner.isEmpty() && candidate->indexOf(QLatin1Char('.'), owner.size()) >= 0)
        {
            continue;
        }
        const CodeEditorSymbol& symbol = m_symbols.constFind(*candidate).value(); // 只借本编辑器目录的稳定值用于构造轻量行。
        auto* item = new QStandardItem(symbol.type.isEmpty() ? symbol.name : symbol.name + QStringLiteral(" : ") + symbol.type);
        item->setData(symbol.name, kNameRole); // 类型和说明仅展示，永远不进入实际替换文本。
        item->setToolTip(Qt::convertFromPlainText(symbol.summary.left(kSummaryCharacters))); // 不拼接、不复制definition。
        m_model->appendRow(item);
    }
    m_completer->setCompletionPrefix(token.prefix);
    if (!m_completer->completionCount())
    {
        m_completer->popup()->hide();
        return;
    }
    applyPopupTheme();
    QRect rectangle = m_editor->cursorRect(); // Popup只锚定本编辑器光标，保留原视口与行号/滚动结构。
    rectangle.setWidth(qMin(640, qMax(220, m_completer->popup()->sizeHintForColumn(0)
        + m_completer->popup()->verticalScrollBar()->sizeHint().width())));
    m_completer->complete(rectangle);
    m_completer->popup()->setCurrentIndex(m_completer->completionModel()->index(0, 0));
}

void CodeEditorAssistance::insertText(CodeTextEdit* editor, const QString& text)
{
    if (!editor || editor->isReadOnly() || !editor->isEnabled()
        || !editor->acceptsTextReplacement(editor->textCursor(), text)) return;
    const QPointer<CodeTextEdit> guard(editor); // 保留独立CodeTextEdit原有的同步监听者销毁保护。
    QTextCursor cursor = editor->textCursor(); // 用户选区按原生插入语义替换，不重设整个文档或清除undo。
    cursor.beginEditBlock();
    cursor.insertText(text);
    if (!guard) return;
    cursor.endEditBlock();
    if (!guard) return;
    editor->setTextCursor(cursor);
    if (guard) editor->ensureCursorVisible();
}

void CodeEditorAssistance::acceptCompletion(const QString& name)
{
    if (!m_symbols.contains(name) || m_editor->isReadOnly() || !m_editor->isEnabled()) return;
    const QPointer<CodeEditorAssistance> guard(this); // 插入可以触发宿主内容监听，后续动作须确认辅助器仍存在。
    QTextCursor cursor = m_editor->textCursor();
    if (cursor.hasSelection() || !m_editor->isAssistancePosition(cursor.position())) return;
    const Token token = tokenAt(cursor); // 光标可能已移动；必须对当前前缀重新核对，不能用旧Popup改写别处。
    if (!name.startsWith(token.prefix, Qt::CaseInsensitive)) return;
    cursor.setPosition(token.begin);
    cursor.setPosition(token.end, QTextCursor::KeepAnchor);
    if (!m_editor->acceptsTextReplacement(cursor, name))
    {
        m_completer->popup()->hide(); // 补全替换完整前缀，同样在修改前确认预算，不留下部分成员名。
        return;
    }
    cursor.beginEditBlock();
    cursor.insertText(name);
    if (!guard) return;
    cursor.endEditBlock();
    if (!guard) return;
    m_editor->setTextCursor(cursor);
    if (!guard) return;
    m_editor->ensureCursorVisible();
    m_completer->popup()->hide();
}

void CodeEditorAssistance::requestDefinition(const QString& name)
{
    if (name.isEmpty() || !m_symbols.contains(name)) return;
    QTimer::singleShot(0, this, [this, name]() {
        if (!m_symbols.contains(name)) return; // 菜单关闭期间目录可能被替换，旧名称不能打开过期定义。
        const auto callback = m_definitionCallback;
        if (callback) callback(name); // 外层复用自己的结构区，辅助器不新增定义弹窗。
    });
}

void CodeEditorAssistance::showContextMenu(QContextMenuEvent* event)
{
    const QString name = symbolAt(event->reason() == QContextMenuEvent::Keyboard
        ? m_editor->textCursor() : m_editor->cursorForPosition(event->pos())); // 鼠标动作使用真实命中词，不误用旧光标。
    QPointer<QMenu> menu(m_editor->createStandardContextMenu(event->pos())); // 宿主在嵌套菜单循环中关闭时不重复销毁子菜单。
    ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(menu.data()); // 标准项由Qt负责，定义动作在下方显式翻译。
    menu->setStyleSheet(KswordTheme::ContextMenuStyle()); // 标准编辑项及新增定义项统一不透明背景和全部文字状态。
    menu->setToolTipsVisible(true);
    menu->addSeparator();
    auto* definition = menu->addAction(ks::i18n::sourceText(QStringLiteral("查看定义")) + QStringLiteral("\tF12"));
    definition->setToolTip(ks::i18n::sourceText(QStringLiteral("查看光标符号的结构定义")));
    definition->setEnabled(!name.isEmpty());
    connect(definition, &QAction::triggered, this, [this, name]() { requestDefinition(name); });
    menu->exec(event->globalPos());
    delete menu.data();
}

void CodeEditorAssistance::afterKeyPress(const QKeyEvent* event)
{
    if (!enabled()) return;
    const bool editing = !(event->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier));
    const QString text = event->text(); // 仅键入名称、成员点号或删除后刷新，不因复制/粘贴/撤销主动弹出菜单。
    if (editing && ((!text.isEmpty() && (nameCharacter(text.back()) || text.back() == QLatin1Char('.')))
        || event->key() == Qt::Key_Backspace || event->key() == Qt::Key_Delete)) complete(false);
    else if (event->key() != Qt::Key_Up && event->key() != Qt::Key_Down) m_completer->popup()->hide();
}

bool CodeEditorAssistance::eventFilter(QObject* watched, QEvent* event)
{
    if (watched != m_editor || !enabled()) return QObject::eventFilter(watched, event);
    if (event->type() == QEvent::Show) scheduleContext(); // 初次展示后原高亮元数据就绪，再同步外层光标结构。
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange || event->type() == QEvent::FontChange)
    {
        if (!m_popupThemePending)
        {
            m_popupThemePending = true;
            QTimer::singleShot(0, this, [this]() {
                m_popupThemePending = false; // 只更新当前可见候选，不重建业务符号或扫描其它编辑器。
                if (m_completer->popup()->isVisible()) applyPopupTheme();
            });
        }
    }
    if ((event->type() == QEvent::FocusOut && static_cast<QFocusEvent*>(event)->reason() != Qt::PopupFocusReason)
        || event->type() == QEvent::Hide || event->type() == QEvent::ReadOnlyChange)
        m_completer->popup()->hide(); // 编辑器隐藏或离焦时撤销旧候选，不触发文档写入。
    if (event->type() != QEvent::KeyPress && event->type() != QEvent::ShortcutOverride)
        return QObject::eventFilter(watched, event);
    auto* key = static_cast<QKeyEvent*>(event); // 以下快捷语义只在本编辑器收到键盘输入时存在。
    const bool completion = key->key() == Qt::Key_Space && key->modifiers() == Qt::ControlModifier;
    const bool definition = key->key() == Qt::Key_F12 && key->modifiers() == Qt::NoModifier;
    const bool popup = m_completer->popup()->isVisible();
    const bool accept = popup && (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter || key->key() == Qt::Key_Tab)
        && key->modifiers() == Qt::NoModifier;
    const bool cancel = popup && key->key() == Qt::Key_Escape;
    if (event->type() == QEvent::ShortcutOverride)
    {
        if (completion || definition || accept || cancel) key->accept(); // 不注册全局QShortcut，不影响其它编辑器。
        return completion || definition || accept || cancel;
    }
    if (completion) complete(true);
    else if (definition) requestDefinition(currentSymbol());
    else if (cancel) m_completer->popup()->hide();
    else if (accept)
    {
        acceptCompletion(m_completer->popup()->currentIndex().data(kNameRole).toString());
    }
    else return QObject::eventFilter(watched, event); // 上下键和鼠标候选选择仍交给QCompleter原生处理。
    key->accept();
    return true;
}
