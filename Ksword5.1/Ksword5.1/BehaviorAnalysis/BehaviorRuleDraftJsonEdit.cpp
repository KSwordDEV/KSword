#include "BehaviorRuleDraftJsonEdit.h"

#include <QHash>
#include <QStringList>

namespace ks::behavior_analysis::draft_json
{
namespace
{
    // MemberSpan：一个顶层成员在原文中的位置。
    struct MemberSpan
    {
        qsizetype memberBegin = 0; // 键名首引号。
        qsizetype valueBegin = 0; // 值的首字符。
        qsizetype valueEnd = 0; // 值结束后的第一个字符。
    };

    // TopLevel：顶层对象的扫描结果。
    struct TopLevel
    {
        bool ok = false; // 是否扫描成功。
        qsizetype objectEnd = -1; // 顶层右花括号的位置。
        QHash<QString, MemberSpan> members; // 成员名 → 位置。
        QStringList order; // 成员原顺序。
        QString indent = QStringLiteral("  "); // 新成员使用的缩进，取自第一个成员。
    };

    // SkipSpace：跳过 JSON 空白，返回第一个非空白位置。
    qsizetype SkipSpace(const QString& text, qsizetype at)
    {
        while (at < text.size() && (text[at] == QLatin1Char(' ') || text[at] == QLatin1Char('\t') ||
            text[at] == QLatin1Char('\n') || text[at] == QLatin1Char('\r')))
        {
            ++at;
        }
        return at;
    }

    // SkipString：at 指向首引号；返回闭引号之后的位置，未闭合返回 -1。
    qsizetype SkipString(const QString& text, qsizetype at)
    {
        ++at;
        while (at < text.size())
        {
            const auto ch = text[at]; // 当前字符。
            if (ch == QLatin1Char('\\'))
            {
                at += 2; // 转义符连同下一个字符一起跳过。
                continue;
            }
            ++at;
            if (ch == QLatin1Char('"'))
            {
                return at;
            }
        }
        return -1;
    }

    // SkipValue：跳过任意 JSON 值；对象和数组按深度计数并识别字符串，返回值结束位置，失败返回 -1。
    qsizetype SkipValue(const QString& text, qsizetype at)
    {
        if (at >= text.size())
        {
            return -1;
        }
        if (text[at] == QLatin1Char('"'))
        {
            return SkipString(text, at);
        }
        if (text[at] == QLatin1Char('{') || text[at] == QLatin1Char('['))
        {
            int depth = 0; // 当前嵌套深度。
            while (at < text.size())
            {
                const auto ch = text[at]; // 当前字符。
                if (ch == QLatin1Char('"'))
                {
                    at = SkipString(text, at);
                    if (at < 0)
                    {
                        return -1;
                    }
                    continue;
                }
                if (ch == QLatin1Char('{') || ch == QLatin1Char('['))
                {
                    ++depth;
                }
                else if (ch == QLatin1Char('}') || ch == QLatin1Char(']'))
                {
                    --depth;
                    if (depth == 0)
                    {
                        return at + 1;
                    }
                }
                ++at;
            }
            return -1;
        }
        // 数字、true、false、null：读到分隔符为止。
        while (at < text.size() && text[at] != QLatin1Char(',') && text[at] != QLatin1Char('}') &&
            text[at] != QLatin1Char(']') && text[at] != QLatin1Char(' ') && text[at] != QLatin1Char('\n') &&
            text[at] != QLatin1Char('\r') && text[at] != QLatin1Char('\t'))
        {
            ++at;
        }
        return at;
    }

    // ScanTopLevel：扫描顶层对象的成员位置；任何意外结构都返回 ok=false。
    TopLevel ScanTopLevel(const QString& text)
    {
        TopLevel result; // 扫描结果。
        qsizetype at = SkipSpace(text, 0); // 当前位置。
        if (at >= text.size() || text[at] != QLatin1Char('{'))
        {
            return {};
        }
        at = SkipSpace(text, at + 1);
        while (at < text.size())
        {
            if (text[at] == QLatin1Char('}'))
            {
                result.objectEnd = at;
                result.ok = true;
                return result;
            }
            if (text[at] != QLatin1Char('"'))
            {
                return {};
            }
            // 键名：只比较原文（本页涉及的键都不含转义）。
            const auto memberBegin = at; // 成员起点。
            const auto keyEnd = SkipString(text, at); // 键名结束位置。
            if (keyEnd < 0)
            {
                return {};
            }
            const auto key = text.mid(memberBegin + 1, keyEnd - memberBegin - 2); // 键名原文。
            at = SkipSpace(text, keyEnd);
            if (at >= text.size() || text[at] != QLatin1Char(':'))
            {
                return {};
            }
            at = SkipSpace(text, at + 1);
            const auto valueBegin = at; // 值起点。
            const auto valueEnd = SkipValue(text, at); // 值结束。
            if (valueEnd < 0)
            {
                return {};
            }
            result.members.insert(key, {memberBegin, valueBegin, valueEnd});
            result.order.append(key);
            if (result.order.size() == 1)
            {
                // 第一个成员所在行的前导空白作为新成员缩进。
                const auto lineStart = text.lastIndexOf(QLatin1Char('\n'), memberBegin); // 行首前一个换行。
                const auto prefix = text.mid(lineStart + 1, memberBegin - lineStart - 1); // 行首到键名之间。
                if (lineStart >= 0 && prefix.trimmed().isEmpty())
                {
                    result.indent = prefix;
                }
            }
            at = SkipSpace(text, valueEnd);
            if (at < text.size() && text[at] == QLatin1Char(','))
            {
                at = SkipSpace(text, at + 1);
            }
            else if (at >= text.size() || text[at] != QLatin1Char('}'))
            {
                return {};
            }
        }
        return {};
    }

    // Quote：把文本编码为 JSON 字符串字面量（转义引号、反斜杠和控制字符）。
    QString Quote(const QString& value)
    {
        QString quoted = QStringLiteral("\""); // 结果。
        for (const auto ch : value)
        {
            if (ch == QLatin1Char('"') || ch == QLatin1Char('\\'))
            {
                quoted += QLatin1Char('\\');
                quoted += ch;
            }
            else if (ch.unicode() < 0x20)
            {
                quoted += QStringLiteral("\\u%1").arg(static_cast<uint>(ch.unicode()), 4, 16, QLatin1Char('0'));
            }
            else
            {
                quoted += ch;
            }
        }
        quoted += QLatin1Char('"');
        return quoted;
    }
}

// 设置顶层字符串成员：已存在则只替换值，不存在则插在参考成员后。
TextEdit SetStringMember(const QString& text, const QString& key, const QString& value, const QString& afterKey)
{
    const auto top = ScanTopLevel(text); // 顶层位置。
    if (!top.ok)
    {
        return {};
    }
    const auto quoted = Quote(value); // 新值字面量。
    TextEdit edit; // 结果。
    edit.valid = true;
    if (top.members.contains(key))
    {
        const auto span = top.members.value(key); // 原成员位置。
        if (text.mid(span.valueBegin, span.valueEnd - span.valueBegin) == quoted)
        {
            return edit; // 值相同，不改。
        }
        edit.begin = span.valueBegin;
        edit.length = span.valueEnd - span.valueBegin;
        edit.replacement = quoted;
        return edit;
    }
    // 插入新成员：优先放在参考成员后，否则放在最后一个成员后。
    const auto member = QStringLiteral("\"%1\": %2").arg(key, quoted); // 新成员文本。
    QString anchor = top.members.contains(afterKey) ? afterKey : QString(); // 插入参考。
    if (anchor.isEmpty() && !top.order.isEmpty())
    {
        anchor = top.order.constLast();
    }
    if (anchor.isEmpty())
    {
        edit.begin = top.objectEnd;
        edit.replacement = QLatin1Char('\n') + top.indent + member + QLatin1Char('\n');
        return edit;
    }
    edit.begin = top.members.value(anchor).valueEnd;
    edit.replacement = QStringLiteral(",\n") + top.indent + member;
    return edit;
}

// 删除顶层成员：非首个成员连同前面的逗号一起删除，首个成员连同后面的逗号删除。
TextEdit RemoveMember(const QString& text, const QString& key)
{
    const auto top = ScanTopLevel(text); // 顶层位置。
    if (!top.ok)
    {
        return {};
    }
    TextEdit edit; // 结果。
    edit.valid = true;
    const auto position = top.order.indexOf(key); // 成员序号。
    if (position < 0)
    {
        return edit;
    }
    const auto span = top.members.value(key); // 要删除的成员。
    if (position > 0)
    {
        const auto previous = top.members.value(top.order.at(position - 1)); // 前一个成员。
        edit.begin = previous.valueEnd;
        edit.length = span.valueEnd - previous.valueEnd;
    }
    else if (top.order.size() > 1)
    {
        const auto next = top.members.value(top.order.at(1)); // 后一个成员。
        edit.begin = span.memberBegin;
        edit.length = next.memberBegin - span.memberBegin;
    }
    else
    {
        edit.begin = span.memberBegin;
        edit.length = span.valueEnd - span.memberBegin;
    }
    return edit;
}
}
