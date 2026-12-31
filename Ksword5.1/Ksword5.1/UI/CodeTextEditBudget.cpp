#include "../Framework.h"
#include "CodeTextEdit.h"

#include <QInputMethodEvent>
#include <QMimeData>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <algorithm>
#include <limits>

// 计算文档规范化后的UTF-8长度；直接扫描UTF-16，避免为大段粘贴再分配完整UTF-8副本。
// ceiling用于提前拒绝，返回值至多ceiling+1；调用者传非负且可加1的预算。
qsizetype CodeTextEdit::editableTextBytes(const QString& text, const qsizetype ceiling)
{
    qsizetype bytes = 0; // 当前已计算的字节数，超过预算立即停止。
    for (qsizetype at = 0; at < text.size(); ++at)
    {
        const auto character = text.at(at); // 当前UTF-16单元，CRLF与Qt文档换行使用相同计数。
        qsizetype width = 1; // ASCII、孤立代理与换行均输出一个字节。
        if (character == QLatin1Char('\r') && at + 1 < text.size() && text.at(at + 1) == QLatin1Char('\n'))
        {
            ++at;
        }
        else if (character.isHighSurrogate() && at + 1 < text.size() && text.at(at + 1).isLowSurrogate())
        {
            width = 4;
            ++at;
        }
        else if (character != QChar::ParagraphSeparator && character != QChar::LineSeparator && !character.isSurrogate())
        {
            width = character.unicode() < 0x80 ? 1 : character.unicode() < 0x800 ? 2 : 3;
        }
        if (width > ceiling - bytes)
        {
            return ceiling + 1;
        }
        bytes += width;
    }
    return bytes;
}

// 设置预算只改变后续用户输入准入；已有正文、光标、选择与undo均保留。
void CodeTextEdit::setMaximumEditableTextBytes(const qsizetype bytes)
{
    m_maximumEditableTextBytes = std::clamp<qsizetype>(bytes, 0, std::numeric_limits<qsizetype>::max() / 4 - 1);
}

// 输入removedBytes和addedBytes描述完整一次编辑，输出是否准入；超限旧稿只允许严格缩短。
bool CodeTextEdit::acceptsTextGrowth(const qsizetype removedBytes, const qsizetype addedBytes)
{
    if (!m_maximumEditableTextBytes)
    {
        return true;
    }
    const auto current = editableTextBytes(toPlainText(), std::numeric_limits<qsizetype>::max() - 1); // 只扫描这一个当前文档。
    const auto remaining = current - std::min(current, removedBytes); // 选区移除后保留的原文字节。
    if ((remaining <= m_maximumEditableTextBytes && addedBytes <= m_maximumEditableTextBytes - remaining)
        || (removedBytes > addedBytes))
    {
        return true;
    }
    reportTextLimit();
    return false;
}

// 在真正修改前核对完整选区；新增文本计数在原文大小或预算处停止，无完整候选文档副本。
bool CodeTextEdit::acceptsTextReplacement(const QTextCursor& cursor, const QString& text)
{
    if (!m_maximumEditableTextBytes)
    {
        return true;
    }
    const auto removed = editableTextBytes(cursor.selectedText(), std::numeric_limits<qsizetype>::max() - 1); // Qt段落分隔计为换行。
    const auto added = editableTextBytes(text, std::max(m_maximumEditableTextBytes, removed)); // 超限旧选区仍可替换为更短文本。
    return acceptsTextGrowth(removed, added);
}

// 用户打开文件与程序setRawText不同：新文件必须完整可编辑，不丢旧草稿再显示截断内容。
bool CodeTextEdit::acceptsLoadedText(const QString& text)
{
    if (!m_maximumEditableTextBytes || editableTextBytes(text, m_maximumEditableTextBytes) <= m_maximumEditableTextBytes)
    {
        return true;
    }
    reportTextLimit();
    return false;
}

// 回调排队且有QObject生命周期保护，外壳关闭或多个拒绝不会留下悬空回调或多次弹窗。
void CodeTextEdit::reportTextLimit()
{
    if (m_textLimitPending)
    {
        return;
    }
    m_textLimitPending = true;
    QTimer::singleShot(0, this, [this]()
    {
        m_textLimitPending = false;
        const auto callback = m_textLimitCallback; // 调用后可能销毁控件，不再访问成员。
        const auto maximum = m_maximumEditableTextBytes; // 提示读取当前有效预算，0表示已关闭限制。
        if (callback && maximum)
        {
            callback(maximum);
        }
    });
}

// QPlainTextEdit的粘贴、菜单粘贴及拖入最终复用此虚函数；全部拒绝，不截断输入文本。
void CodeTextEdit::insertFromMimeData(const QMimeData* source)
{
    if (!source || !acceptsTextReplacement(textCursor(), source->text()))
    {
        return;
    }
    QPlainTextEdit::insertFromMimeData(source);
}

// 输入法预编辑不属于正文；提交文本按Qt的替换区间计数，不以UTF-16字符数冒充UTF-8预算。
void CodeTextEdit::inputMethodEvent(QInputMethodEvent* event)
{
    if (!event->commitString().isEmpty() && m_maximumEditableTextBytes)
    {
        QTextCursor replacement = textCursor(); // 默认提交替换当前选区。
        if (event->replacementLength() || event->replacementStart())
        {
            const int begin = std::clamp(replacement.position() + event->replacementStart(), 0, document()->characterCount() - 1);
            const int end = std::clamp(begin + event->replacementLength(), begin, document()->characterCount() - 1);
            replacement.setPosition(begin);
            replacement.setPosition(end, QTextCursor::KeepAnchor);
        }
        if (!acceptsTextReplacement(replacement, event->commitString()))
        {
            event->accept();
            return;
        }
    }
    QPlainTextEdit::inputMethodEvent(event);
}
