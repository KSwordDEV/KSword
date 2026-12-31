#include "RuleConditionInput.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/RuleExpression.h"

#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include <algorithm>
#include <array>
#include <commctrl.h>
#include <cmath>
#include <cwctype>
#include <richedit.h>
#include <richole.h>
#include <string_view>
#include <tom.h>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
namespace rules = Ksword::BehaviorAnalysis::Rules;
using Ui::Scale;
constexpr wchar_t kInputClass[] = L"KswordLight.RuleConditionInput";
constexpr UINT kCaretChanged = WM_APP + 1024; // 仅本编辑窗消费光标通知，不建立定时器或全局观察器。
constexpr UINT kHighlight = WM_APP + 1025; // 当前RichEdit合并一次着色，不在原生文本变更栈中改格式。
constexpr UINT_PTR kSyntaxSubclass = 0x4B534348; // 条件高亮子类身份，与查找、键盘辅助互不覆盖。
enum : int { kBasic = 100, kExpand, kSource, kVariables, kInsert, kDefinition, kMembers, kDescription, kComplete,
    kExampleText, kExampleSymbols, kExampleModules, kExampleFrames,
    kSyntaxHelp }; // kSyntaxHelp：展开编辑器里的“写法说明”按钮。

// 条件写法说明（断点条件）：原先塞在断点页悬停提示里的长说明移到展开编辑器，点“写法说明”后显示在右侧说明区。
// copy-lint: long-form
constexpr wchar_t kNativeStopSyntaxHelp[] =
    L"写法说明（断点条件）\r\n"
    L"\r\n"
    L"何时计算：条件在开始时锁定；结果为“假”或“未知”时自动继续运行。写入断点的条件在字节变化时计算，"
    L"执行断点的条件只在进入入口时计算，普通单步不使用条件；手动暂停不计算条件，也不会自动继续。\r\n"
    L"\r\n"
    L"可用字段：\r\n"
    L"  stop.address：命中地址（范围断点时是实际命中的指令地址，可能不同于范围起点）\r\n"
    L"  stop.data.changedByteMask、stop.data.watchedBytes、stop.data.enrolledAfterStop：写入断点的数据（执行断点为未知）\r\n"
    L"  stop.exceptionCode、stop.firstChance、stop.pid、stop.tid\r\n"
    L"  stop.thread.creationFileTime、stop.thread.enrolledAfterStop、stop.thread.enrolledThreads：线程登记信息，缺少来源时为未知\r\n"
    L"  stop.thread.rip、rax、rbx、rcx、rdx、rbp、rsi、rdi、rsp、r8 至 r15、eflags：命中线程的寄存器，读取失败时为未知\r\n"
    L"  stack.Count、stack.Depth：命中时的调用栈\r\n"
    L"\r\n"
    L"运算规则：\r\n"
    L"  数值与位运算的优先级与 C# 相同，组合时用括号写清楚，例如 (stop.thread.rax & 0xffu64) == 0u64\r\n"
    L"  数值带 u64 后缀，例如 stop.tid != 0u64、stop.thread.enrolledAfterStop > 0u64\r\n"
    L"  除以零时结果为未知\r\n"
    L"  条件 ? 值1 : 值2：两个分支类型必须相同；条件未知时不计算分支\r\n"
    L"  布尔 &、^、| 两侧都会计算，不能混用布尔值和数值\r\n"
    L"  布尔字段可以用 == 和 != 比较，不支持大小比较；任一侧未知则结果未知\r\n"
    L"\r\n"
    L"匹配调用栈：Regex.IsMatch、Regex.AnyMatch 和 $stack.Frames.Any(frame => …) 可以按函数名或模块名匹配；"
    L"缺少名称或调用栈不完整且没有匹配到时，结果为未知。上方的示例按钮会插入常用写法。";

// 条件写法说明（行为规则条件）：规则按单个事件计算，字段来自“变量与函数”列表。
// copy-lint: long-form
constexpr wchar_t kRuleSyntaxHelp[] =
    L"写法说明（规则条件）\r\n"
    L"\r\n"
    L"条件对每个事件单独计算；规则需要的字段没有记录时，结果为“未知”，不会算作命中。\r\n"
    L"可用字段和函数见“变量与函数”（Ctrl+空格），选中一项后点“查看定义”可看类型和含义。\r\n"
    L"\r\n"
    L"运算规则：数值与位运算的优先级与 C# 相同，组合时用括号写清楚；数值带 u64 后缀；"
    L"条件 ? 值1 : 值2 的两个分支类型必须相同；布尔 &、^、| 两侧都会计算。\r\n"
    L"文本匹配：Regex.IsMatch(字段, \"模式\")；上方的示例按钮会插入常用写法。";

// 正则函数的用法说明，显示在定义区；行为分析页面统一只用中文。
// 调用：SetWindowTextW(editor.description, RegexGuide())；返回静态字符串，无需释放。
// 内容只描述共享规则检查支持的写法，界面不做求值或正则编译。
const wchar_t* RegexGuide()
{
    return L"文本正则：Regex.IsMatch(文本字段, \"模式\")。栈上任一函数名或模块名匹配：Regex.AnyMatch($stack.Symbols, \"System\") 或 Regex.AnyMatch($stack.Modules, \"System\")。\r\n" // copy-lint: long-form
        L"逐帧匹配只支持 $stack.Frames.Any(frame => Regex.IsMatch(frame.Symbol, \"System\")) 这种写法；FunctionName 与 Symbol 相同，ModuleName 与 Module 相同。\r\n" // copy-lint: long-form
        L"模式最长 256 个 ASCII 字符，支持普通字符、. ^ $ () | [] [^]、字符范围、* + ?、\\d \\w \\s 和转义字符。反向引用、环视、{n,m} 计数和非 ASCII 字符不支持，检查规则时会报错。\r\n" // copy-lint: long-form
        L"函数名和模块名来自同一次命中时保存的调用栈：有一帧匹配即为“是”；没有匹配但有帧缺名称、栈被截断或展开失败时为“未知”；栈完整且每帧名称都已知仍没有匹配才为“否”。"; // copy-lint: long-form
}

// 输入原静态目录，生成四个常用草稿片段；空串明确表示当前来源不具备示例资格。
std::array<std::wstring, 4> RegexExamples(std::span<const rules::RuleVariableDescriptor> catalog)
{
    std::array<std::wstring, 4> examples; // 只保存短插入文本，不复制变量目录或任何停点名称集合。
    const auto available = [catalog](std::string_view name) {
        return std::any_of(catalog.begin(), catalog.end(), [name](const auto& field) {
            return field.name == name && field.available;
        });
    };
    const auto textField = std::find_if(catalog.begin(), catalog.end(), [](const auto& field) {
        return field.available && field.type == rules::FieldType::Text && field.declaredType == "string" && !field.canonicalField.empty();
    }); // 从实际来源选文本标量，函数和集合不误当string使用。
    if (available("Regex.IsMatch") && textField != catalog.end())
    {
        examples[0] = L"Regex.IsMatch(" + ks::r3::process::Utf8ToWide(std::string(textField->name)) + L", \"System\")";
    }
    if (available("Regex.AnyMatch") && available("$stack.Symbols"))
    {
        examples[1] = L"Regex.AnyMatch($stack.Symbols, \"System\")";
    }
    if (available("Regex.AnyMatch") && available("$stack.Modules"))
    {
        examples[2] = L"Regex.AnyMatch($stack.Modules, \"System\")";
    }
    if (available("Regex.IsMatch") && available("$stack.Frames"))
    {
        examples[3] = L"$stack.Frames.Any(frame => Regex.IsMatch(frame.Symbol, \"System\"))";
    }
    return examples;
}

std::wstring Utf8ToWide(std::string_view text)
{
    return ks::r3::process::Utf8ToWide(std::string(text)); // 静态目录是string_view，沿用Light既有UTF-8转换。
}

// 读取完整UTF-16，不按行切割、去空白或将CRLF替换为空格。
std::wstring Text(HWND control)
{
    const auto length = ::GetWindowTextLengthW(control); // 控件当前完整文档长度。
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const auto copied = ::GetWindowTextW(control, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(copied));
    return text;
}

// RichEdit内部段落只占一个CR；交回业务草稿时恢复EDIT既有CRLF表示，未编辑的原文另行保留。
std::wstring DraftText(HWND control)
{
    const auto text = Text(control); // 仅在保留或基本输入变更时建立业务原文。
    std::wstring draft;
    draft.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index)
    {
        draft.push_back(text[index]);
        if (text[index] == L'\r' && (index + 1 == text.size() || text[index + 1] != L'\n'))
            draft.push_back(L'\n');
    }
    return draft;
}

// 只比较真实UTF-8字节预算，不把8192个中文字符当成8192字节；旧超限原文仍可载入修正。
bool WithinConditionBudget(const std::wstring& text)
{
    if (text.empty()) return true;
    const int bytes = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    return bytes > 0 && static_cast<std::size_t>(bytes) <= rules::MaxPredicateExpressionBytes;
}

struct SyntaxState {
    ITextDocument* document = nullptr; // 控件自带TOM接口，只用于暂停格式撤销，不创建另一文档。
    bool pending = false, formatting = false; // 合并当前控件消息，避免格式通知递归到业务。
    COLORREF background = CLR_INVALID, foreground = CLR_INVALID, muted = CLR_INVALID; // 最近一次着色的主题种子。
    bool enabled = true; // 主题/禁用变化只在本控件重绘时校准，不轮询整页。
};

// 对实际不透明编辑底色求WCAG亮度，供深浅及自定义主题的语法文字共同校准。
double Luminance(COLORREF color)
{
    const auto linear = [](BYTE component) {
        const double value = component / 255.0; // sRGB通道归一化到线性亮度。
        return value <= 0.04045 ? value / 12.92 : std::pow((value + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * linear(GetRValue(color)) + 0.7152 * linear(GetGValue(color)) + 0.0722 * linear(GetBValue(color));
}

// 输入语义候选色与正文底色，返回至少4.5:1的文字色；保持色相直到确实需要调整明度。
COLORREF Readable(COLORREF candidate, COLORREF background)
{
    const double base = Luminance(background); // 所有token都与同一个真实面板底色比较。
    const COLORREF target = base > 0.179 ? RGB(0, 0, 0) : RGB(255, 255, 255);
    for (int step = 0; step <= 16; ++step)
    {
        const auto blend = [step](BYTE start, BYTE end) { return (start * (16 - step) + end * step) / 16; };
        const COLORREF color = RGB(blend(GetRValue(candidate), GetRValue(target)),
            blend(GetGValue(candidate), GetGValue(target)), blend(GetBValue(candidate), GetBValue(target)));
        const double light = Luminance(color); // 对比不足时逐步靠近黑/白，禁用态也保留可读文字。
        if (((std::max)(light, base) + 0.05) / ((std::min)(light, base) + 0.05) >= 4.5) return color;
    }
    return target;
}

// ASCII名称边界沿现有表达式词法，不新增可执行符号或解释规则；这里只为着色分段。
bool NameStart(wchar_t character)
{
    return (character >= L'a' && character <= L'z') || (character >= L'A' && character <= L'Z') || character == L'_';
}

// 输入单个UTF-16字符，返回是否为表达式目录使用的ASCII数字。
bool Digit(wchar_t character)
{
    return character >= L'0' && character <= L'9';
}

// 着色只改字符格式。TOM暂停格式撤销，保留文本、选区、滚动、modified和真实用户撤销历史。
void Highlight(HWND hwnd, SyntaxState& state)
{
    if (state.formatting) return;
    long ignored = 0; // TOM的撤销计数输出；暂停格式记录不消费任何用户编辑。
    if (FAILED(state.document->Undo(tomSuspend, &ignored))) return;
    state.formatting = true;
    const auto& theme = Ui::AppTheme(); // 使用Light原主题拥有者，不改Theme或建立第二套主题状态。
    state.background = theme.panelColor;
    state.foreground = theme.textColor;
    state.muted = theme.mutedTextColor;
    state.enabled = ::IsWindowEnabled(hwnd) != FALSE;
    const bool dark = Luminance(state.background) < 0.179; // 深浅模式以实际底色判定，不假定系统主题。
    const auto foreground = Readable(state.enabled ? state.foreground : state.muted, state.background);
    const auto variable = Readable(dark ? RGB(111, 195, 238) : RGB(0, 84, 145), state.background);
    const auto string = Readable(dark ? RGB(160, 207, 137) : RGB(35, 107, 43), state.background);
    const auto number = Readable(dark ? RGB(233, 181, 115) : RGB(145, 77, 0), state.background);
    const auto comment = Readable(state.muted, state.background);
    const auto operation = Readable(dark ? RGB(234, 160, 177) : RGB(153, 44, 72), state.background);

    CHARRANGE selection{}; // 字符位置与下方Text读取均使用RichEdit内部UTF-16段落坐标。
    POINT scroll{}; // 像素滚动位置不能用行号代替，否则自动换行后会跳视口。
    ::SendMessageW(hwnd, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&selection));
    ::SendMessageW(hwnd, EM_GETSCROLLPOS, 0, reinterpret_cast<LPARAM>(&scroll));
    const auto modified = ::SendMessageW(hwnd, EM_GETMODIFY, 0, 0);
    const auto mask = ::SendMessageW(hwnd, EM_SETEVENTMASK, 0, 0); // 格式/选区通知不得变成草稿变更。
    const bool visible = ::IsWindowVisible(hwnd) != FALSE; // 不对隐藏控件WM_SETREDRAW(TRUE)，避免把它意外显示。
    if (visible) ::SendMessageW(hwnd, WM_SETREDRAW, FALSE, 0);
    ::SendMessageW(hwnd, EM_SETBKGNDCOLOR, 0, state.background);

    // 范围仅用于投影格式，所有语法有效性、变量绑定和版本支持仍由原准备器判断。
    const auto paint = [&](LONG begin, LONG end, COLORREF color, bool italic = false) {
        CHARRANGE range{begin, end}; // 半开UTF-16范围，-1只用于正文清底色。
        CHARFORMAT2W format{}; // 清除继承的富文本装饰；编辑器只允许纯文本输入。
        format.cbSize = sizeof(format);
        format.dwMask = CFM_COLOR | CFM_BACKCOLOR | CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT;
        format.dwEffects = CFE_AUTOBACKCOLOR | (italic ? CFE_ITALIC : 0);
        format.crTextColor = state.enabled ? color : foreground;
        ::SendMessageW(hwnd, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&range));
        ::SendMessageW(hwnd, EM_SETCHARFORMAT, SCF_SELECTION, reinterpret_cast<LPARAM>(&format));
    };
    paint(0, -1, foreground); // 先清除上一轮token格式，删除引号/注释边界后不会残留旧色。
    const auto text = Text(hwnd); // GETTEXTEX不展开CRLF，索引与选区、查找、成员补全完全相同。
    const auto limit = (std::min)(text.size(), rules::MaxPredicateExpressionBytes); // 合法条件全量着色，旧超限草稿尾部保持可读正文。
    for (std::size_t cursor = 0; cursor < limit;)
    {
        const auto begin = cursor; // 同一次线性扫描，注释与字符串先消费，互不误判。
        COLORREF color = foreground;
        bool italic = false;
        const auto starts = [&](std::wstring_view token) { return std::wstring_view(text).substr(cursor, limit - cursor).starts_with(token); };
        if (starts(L"//"))
        {
            cursor += 2;
            while (cursor < limit && text[cursor] != L'\r' && text[cursor] != L'\n') ++cursor;
            color = comment;
            italic = true;
        }
        else if (starts(L"/*"))
        {
            const auto close = text.find(L"*/", cursor + 2); // 未闭合块注释按草稿当前位置延伸显示，不吞掉原文。
            cursor = close == std::wstring::npos ? limit : (std::min)(limit, close + 2);
            color = comment;
            italic = true;
        }
        else if (text[cursor] == L'"' || starts(L"@\""))
        {
            const bool verbatim = text[cursor] == L'@'; // 普通转义和逐字字符串成对引号分别处理。
            cursor += verbatim ? 2 : 1;
            while (cursor < limit)
            {
                const auto character = text[cursor++];
                if (character == L'"')
                {
                    if (verbatim && cursor < limit && text[cursor] == L'"') ++cursor;
                    else break;
                }
                else if (!verbatim && character == L'\\' && cursor < limit) ++cursor;
                else if (!verbatim && (character == L'\r' || character == L'\n')) break;
            }
            color = string;
        }
        else if (Digit(text[cursor]))
        {
            ++cursor; // 保留0x/0b、数字分隔符和u64/UL/LU后缀的完整展示，未完成数字也可继续编辑。
            while (cursor < limit && (NameStart(text[cursor]) || Digit(text[cursor]))) ++cursor;
            color = number;
        }
        else if (text[cursor] == L'$' || NameStart(text[cursor]))
        {
            ++cursor; // 变量与旧canonical路径同样使用点分名称；不以颜色承诺变量已绑定。
            while (cursor < limit && (NameStart(text[cursor]) || Digit(text[cursor]) || text[cursor] == L'.')) ++cursor;
            const auto word = std::wstring_view(text).substr(begin, cursor - begin);
            color = word == L"true" || word == L"false" || word == L"null" ? operation : variable;
            auto next = cursor; // 函数按调用外形着色，不复制共享函数目录，也不在UI编译pattern。
            while (next < limit && std::iswspace(text[next])) ++next;
            if (next < limit && text[next] == L'(') color = operation;
        }
        else
        {
            if (std::wstring_view(L"()?:,.!~+-*/%<>=&|^").find(text[cursor]) != std::wstring_view::npos) color = operation;
            ++cursor; // 空白和未知字符仍显示正文色，非法语法交给既有验证入口报告。
        }
        if (color != foreground || italic) paint(static_cast<LONG>(begin), static_cast<LONG>(cursor), color, italic);
    }
    ::SendMessageW(hwnd, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&selection));
    ::SendMessageW(hwnd, EM_SETSCROLLPOS, 0, reinterpret_cast<LPARAM>(&scroll));
    ::SendMessageW(hwnd, EM_SETMODIFY, modified, 0);
    state.document->Undo(tomResume, &ignored); // 只恢复原生编辑撤销，不清空或重建撤销栈。
    ::SendMessageW(hwnd, EM_SETEVENTMASK, 0, mask);
    state.formatting = false;
    if (visible)
    {
        ::SendMessageW(hwnd, WM_SETREDRAW, TRUE, 0);
        ::InvalidateRect(hwnd, nullptr, FALSE);
    }
}

// 高亮子类与请求入口共用一个稳定函数身份，不覆盖已有查找/导航子类。
LRESULT CALLBACK SyntaxProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data);

// 编辑事件仅投递给本控件；一个消息周期内连续输入/替换只着色最新正文。
void RequestHighlight(HWND hwnd)
{
    DWORD_PTR data = 0; // 查询本控件子类状态，失败或销毁后不再投递。
    if (::GetWindowSubclass(hwnd, SyntaxProc, kSyntaxSubclass, &data))
    {
        auto& state = *reinterpret_cast<SyntaxState*>(data);
        if (!state.formatting && !state.pending) state.pending = ::PostMessageW(hwnd, kHighlight, 0, 0) != FALSE;
    }
}

struct SourceStream {
    std::wstring_view remaining; // 原始条件片段；同步EM_STREAMIN期间借用，不存储另一份草稿。
};

// RichEdit的纯文本流回调：复制UTF-16字节，不让形似RTF的非法草稿被原生控件解释成富文本。
DWORD CALLBACK ReadSource(DWORD_PTR cookie, LPBYTE buffer, LONG capacity, LONG* copied)
{
    auto& stream = *reinterpret_cast<SourceStream*>(cookie);
    const auto count = (std::min)(stream.remaining.size(), static_cast<std::size_t>(capacity) / sizeof(wchar_t));
    std::copy_n(reinterpret_cast<const BYTE*>(stream.remaining.data()), count * sizeof(wchar_t), buffer);
    *copied = static_cast<LONG>(count * sizeof(wchar_t));
    stream.remaining.remove_prefix(count);
    return 0;
}

// RichEdit保持纯文本契约；共用TextFindSupport读取的坐标也不能被WM_GETTEXT默认CRLF展开改变。
LRESULT CALLBACK SyntaxProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data)
{
    auto& state = *reinterpret_cast<SyntaxState*>(data);
    switch (message)
    {
    case WM_SETTEXT:
    {
        SourceStream source{lp ? reinterpret_cast<const wchar_t*>(lp) : L""}; // 外部载入仍可展示旧超限草稿。
        EDITSTREAM stream{}; // 明确SF_TEXT使原文不受RTF自动探测影响。
        stream.dwCookie = reinterpret_cast<DWORD_PTR>(&source);
        stream.pfnCallback = ReadSource;
        ::SendMessageW(hwnd, EM_STREAMIN, SF_TEXT | SF_UNICODE, reinterpret_cast<LPARAM>(&stream));
        RequestHighlight(hwnd);
        return stream.dwError == 0;
    }
    case WM_GETTEXTLENGTH:
    {
        GETTEXTLENGTHEX options{GTL_NUMCHARS | GTL_PRECISE, 1200}; // 不带GTL_USECRLF，匹配EM_GETSEL/SETSEL。
        return ::SendMessageW(hwnd, EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&options), 0);
    }
    case WM_GETTEXT:
    {
        GETTEXTEX options{}; // 所有调用方都取得同一内部段落表示，最终业务输出由DraftText恢复CRLF。
        options.cb = static_cast<DWORD>(wp * sizeof(wchar_t));
        options.codepage = 1200;
        return wp && lp ? ::SendMessageW(hwnd, EM_GETTEXTEX, reinterpret_cast<WPARAM>(&options), lp) : 0;
    }
    case WM_PASTE:
        return ::SendMessageW(hwnd, EM_PASTESPECIAL, CF_UNICODETEXT, 0); // 不接收剪贴板RTF、OLE或图片。
    case EM_PASTESPECIAL:
        wp = CF_UNICODETEXT;
        lp = 0;
        break;
    case kHighlight:
        state.pending = false;
        Highlight(hwnd, state);
        return 0;
    case WM_PAINT:
        if (state.background != Ui::AppTheme().panelColor || state.foreground != Ui::AppTheme().textColor ||
            state.muted != Ui::AppTheme().mutedTextColor || state.enabled != (::IsWindowEnabled(hwnd) != FALSE))
            Highlight(hwnd, state); // 首帧前使用当前主题；普通重绘不重复扫描正文。
        break;
    case WM_NCDESTROY:
        ::RemoveWindowSubclass(hwnd, SyntaxProc, id);
        state.document->Release();
        delete &state;
        return ::DefSubclassProc(hwnd, message, wp, lp);
    }
    const auto result = ::DefSubclassProc(hwnd, message, wp, lp);
    if (message == WM_SETFONT || message == WM_THEMECHANGED ||
        message == WM_SYSCOLORCHANGE || message == WM_ENABLE) RequestHighlight(hwnd);
    return result;
}

// 使用Windows自带RichEdit，不引入第三方/部署文件；失败返回空，由原页面保留原草稿。
HWND CreateConditionEdit(HWND parent, int id, DWORD style)
{
    static const auto library = ::LoadLibraryExW(L"Msftedit.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32); // 系统控件类随进程复用。
    if (!library) return nullptr;
    const auto hwnd = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"RICHEDIT50W", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) return nullptr;
    auto* state = new SyntaxState; // 状态生命周期与此唯一原生编辑控件绑定。
    IRichEditOle* ole = nullptr; // 系统RichEdit提供的接口，仅取TOM，不启用嵌入对象。
    ::SendMessageW(hwnd, EM_GETOLEINTERFACE, 0, reinterpret_cast<LPARAM>(&ole));
    if (ole)
    {
        ole->QueryInterface(__uuidof(ITextDocument), reinterpret_cast<void**>(&state->document));
        ole->Release();
    }
    if (!state->document || !::SetWindowSubclass(hwnd, SyntaxProc, kSyntaxSubclass, reinterpret_cast<DWORD_PTR>(state)))
    {
        if (state->document) state->document->Release();
        delete state;
        ::DestroyWindow(hwnd);
        return nullptr;
    }
    ::SendMessageW(hwnd, EM_SETEVENTMASK, 0, ENM_CHANGE); // 原页面仍只接收真实正文变更。
    ::SendMessageW(hwnd, EM_EXLIMITTEXT, 0, 1024 * 1024); // 外部旧草稿可完整载入，业务仍使用8192 UTF-8预算。
    RequestHighlight(hwnd);
    return hwnd;
}

// 提示由窗口拥有，文字由提示控件复制保存；销毁父窗口时一同回收。
// 调用：Tip(tooltip, owner, control, L"释义")；同一控件重复调用时更新文字。
void Tip(HWND tooltip, HWND owner, HWND control, const wchar_t* text)
{
    TOOLINFOW info{sizeof(info)}; // 每个真实文字按钮一项释义。
    info.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    info.hwnd = owner;
    info.uId = reinterpret_cast<UINT_PTR>(control);
    info.lpszText = const_cast<wchar_t*>(text);
    if (!::SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&info)))
        ::SendMessageW(tooltip, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&info));
}

HWND Tooltip(HWND owner)
{
    const auto window = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, owner, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    ::SendMessageW(window, TTM_SETMAXTIPWIDTH, 0, Scale(520));
    return window;
}

struct Token {
    DWORD begin = 0, end = 0, caret = 0; // 当前变量边界和插入位置，均为UTF-16字符索引。
};

// 仅识别补全词边界；不解析条件语法，也不替代原AST验证。
Token CaretToken(HWND editor, const std::wstring& text)
{
    Token token;
    ::SendMessageW(editor, EM_GETSEL, reinterpret_cast<WPARAM>(&token.begin), reinterpret_cast<LPARAM>(&token.end));
    token.begin = (std::min)(token.begin, static_cast<DWORD>(text.size()));
    token.end = (std::min)(token.end, static_cast<DWORD>(text.size()));
    token.caret = token.begin;
    if (token.begin != token.end) return token; // 明确选区由用户决定，插入时只替换该选区。
    const auto memberCharacter = [](wchar_t c) { return std::iswalnum(c) || c == L'_' || c == L'$' || c == L'.'; };
    while (token.begin && memberCharacter(text[token.begin - 1])) --token.begin;
    while (token.end < text.size() && memberCharacter(text[token.end])) ++token.end;
    if (token.begin == token.end || (text[token.begin] != L'$' && !NameStart(text[token.begin])))
        token.begin = token.end = token.caret; // 函数限定名与有限lambda成员也可查目录，不再只接受$root。
    return token;
}

struct Editor {
    HWND hwnd = nullptr, source = nullptr, members = nullptr, description = nullptr, hint = nullptr, tooltip = nullptr;
    HWND variables = nullptr, insert = nullptr, definition = nullptr, keep = nullptr, cancel = nullptr;
    std::array<HWND, 4> examples{}; // 常用语法直接放原工具行，使用原参数动作换行布局。
    HWND syntax = nullptr; // “写法说明”按钮：在右侧说明区显示条件写法。
    std::array<std::wstring, 4> exampleText; // Tooltip借用此稳定文本，生命周期与弹窗一致。
    std::span<const rules::RuleVariableDescriptor> catalog; // 同一共享静态目录，不持有现场样本或另一变量表。
    rules::RuleVariableContext context = rules::RuleVariableContext::NativeStop;
    std::wstring correction; // 上次保留未通过编码/大小要求时带回同份草稿及可读原因。
    std::wstring original, initial, result, filter; // 原文与EDIT初始呈现分别保留，未改动时返回原始换行。
    bool populating = false, listed = false; // 初始化和列表更新不产生递归补全。
};

// 输入同一目录项，返回普通成员插入资格；函数与Frames保留查看能力，由示例插入完整调用。
bool CanInsert(const rules::RuleVariableDescriptor& variable)
{
    return variable.available && variable.declaredType != "function" && variable.declaredType != "StackFrame[]";
}

// 输入共享目录下标，显示原绑定字段、来源、类型及可用性；可绑定不冒充当前事件已有值。
void Describe(Editor& editor, std::size_t index)
{
    if (index >= editor.catalog.size()) return;
    const auto& variable = editor.catalog[index]; // 所有说明来自同份RuleVariableCatalog。
    // 行为分析页面只用中文：优先中文定义，目录缺中文时才退回英文原文。
    const std::string_view definition = variable.descriptionZh.empty() ? variable.descriptionEn : variable.descriptionZh;
    std::wstring description = Utf8ToWide(variable.name) + L" : " + Utf8ToWide(variable.declaredType) + L"\r\n" +
        Utf8ToWide(definition);
    description += L"\r\n对应字段：" + Utf8ToWide(variable.canonicalField);
    // 来源说明同样优先中文；目录缺中文时才退回英文原文。
    const std::string_view source = variable.sourceZh.empty() ? variable.source : variable.sourceZh;
    description += L"\r\n来源：" + Utf8ToWide(source);
    const bool callOnly = variable.declaredType == "function" || variable.declaredType == "StackFrame[]"; // 函数与Frames不是普通字段插入项。
    description += std::wstring(L"\r\n") + (!variable.available ?
        L"当前来源不提供这个变量，不能插入。" : callOnly ?
        L"只能在函数调用或逐帧匹配里使用，请参考上方示例按钮。" :
        L"可以使用；事件里没有这个字段时结果为“未知”。");
    if (variable.declaredType == "function" || variable.name.starts_with("$stack."))
        description += L"\r\n\r\n" + std::wstring(RegexGuide()); // 目录原说明和有限语法在同一文本容器中查看。
    ::SetWindowTextW(editor.description, description.c_str());
}

// 光标定义查看与显式按钮复用此入口；未知变量只说明缺失，不生成占位定义。
bool DescribeCaret(Editor& editor)
{
    const auto source = Text(editor.source);
    const auto token = CaretToken(editor.source, source);
    const auto name = source.substr(token.begin, token.end - token.begin);
    for (std::size_t index = 0; index < editor.catalog.size(); ++index)
    {
        if (Utf8ToWide(editor.catalog[index].name) == name)
        {
            Describe(editor, index);
            return true;
        }
    }
    return false;
}

// 成员补全只按当前$root.member前缀过滤这一只listbox；目录按钮可查看全部可用/不可用项。
void Members(Editor& editor, bool all = false)
{
    const auto source = Text(editor.source);
    const auto token = CaretToken(editor.source, source);
    const auto prefix = all || token.begin == token.end ? std::wstring{} : source.substr(token.begin, token.caret - token.begin);
    if (!editor.listed || prefix != editor.filter)
    {
        editor.populating = true;
        editor.filter = prefix;
        ::SendMessageW(editor.members, WM_SETREDRAW, FALSE, 0);
        ::SendMessageW(editor.members, LB_RESETCONTENT, 0, 0);
        for (std::size_t index = 0; index < editor.catalog.size(); ++index)
        {
            const auto& variable = editor.catalog[index]; // 不可用项也进入同一目录，保留真实结构说明。
            const auto name = Utf8ToWide(variable.name);
            if (!prefix.empty() && !name.starts_with(prefix)) continue;
            const auto label = name + (variable.available ? L"" : L"  [不可用]"); // 不可用项在列表里直接标出。
            const auto row = ::SendMessageW(editor.members, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
            if (row >= 0) ::SendMessageW(editor.members, LB_SETITEMDATA, row, static_cast<LPARAM>(index));
        }
        ::SendMessageW(editor.members, LB_SETCURSEL, 0, 0);
        ::SendMessageW(editor.members, WM_SETREDRAW, TRUE, 0);
        ::InvalidateRect(editor.members, nullptr, TRUE);
        editor.listed = true;
        editor.populating = false;
    }
    const auto row = ::SendMessageW(editor.members, LB_GETCURSEL, 0, 0); // 无候选有独立空态，不能沿用旧变量定义。
    const auto selected = row == LB_ERR ? editor.catalog.size() :
        static_cast<std::size_t>(::SendMessageW(editor.members, LB_GETITEMDATA, row, 0));
    ::EnableWindow(editor.insert, selected < editor.catalog.size() && CanInsert(editor.catalog[selected]));
    if (!DescribeCaret(editor))
    {
        if (row != LB_ERR) Describe(editor, selected);
        else ::SetWindowTextW(editor.description, RegexGuide()); // 有限lambda光标片段不伪造字段，仍可查原函数说明。
    }
}

// 文字按钮/双击/Enter只插入当前候选；保持选区外原文、注释及换行，不执行表达式。
void Insert(Editor& editor)
{
    const auto row = ::SendMessageW(editor.members, LB_GETCURSEL, 0, 0);
    if (row == LB_ERR) return;
    const auto index = static_cast<std::size_t>(::SendMessageW(editor.members, LB_GETITEMDATA, row, 0));
    if (index >= editor.catalog.size() || !CanInsert(editor.catalog[index])) return;
    const auto source = Text(editor.source);
    const auto token = CaretToken(editor.source, source);
    const auto variable = Utf8ToWide(editor.catalog[index].name); // 插入完整目录路径，不拼造不存在的成员。
    ::SendMessageW(editor.source, EM_SETSEL, token.begin, token.end);
    ::SendMessageW(editor.source, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(variable.c_str()));
    ::SetFocus(editor.source);
    Members(editor);
}

// 编辑和列表共享页内键盘辅助，保留Enter换行、Tab遍历及TextFindSupport原快捷键。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    const auto dialog = reinterpret_cast<HWND>(data); // 只向当前弹窗投递，销毁时子类与控件一起结束。
    if (message == WM_GETDLGCODE && lp)
    {
        const auto* key = reinterpret_cast<const MSG*>(lp);
        if (::GetDlgCtrlID(hwnd) == kMembers && key->wParam == VK_RETURN) return DLGC_WANTMESSAGE;
    }
    if (message == WM_GETDLGCODE && ::GetDlgCtrlID(hwnd) == kSource)
        return ::DefSubclassProc(hwnd, message, wp, lp) & ~DLGC_WANTTAB; // 展开框保留原Tab遍历，不改成RichEdit插入制表符。
    if (message == WM_KEYDOWN && wp == VK_SPACE && (::GetKeyState(VK_CONTROL) & 0x8000))
    {
        ::SendMessageW(dialog, WM_COMMAND, kComplete, 0);
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && ::GetDlgCtrlID(hwnd) == kMembers)
    {
        ::SendMessageW(dialog, WM_COMMAND, kInsert, 0);
        return 0;
    }
    if (message == WM_CHAR && ((wp == L'\r' && ::GetDlgCtrlID(hwnd) == kMembers) ||
        (wp == L' ' && (::GetKeyState(VK_CONTROL) & 0x8000)))) return 0;
    const auto result = ::DefSubclassProc(hwnd, message, wp, lp);
    if (::GetDlgCtrlID(hwnd) == kSource && (message == WM_KEYUP || message == WM_LBUTTONUP))
        ::PostMessageW(dialog, kCaretChanged, 0, 0); // 不在原EDIT处理选择的栈内重建列表。
    return result;
}

// 参数/执行工具弹窗：编辑正文占主区，列表和定义分区，底部动作固定；窄窗改为上下分区。
void Layout(Editor& editor)
{
    RECT area{};
    ::GetClientRect(editor.hwnd, &area);
    const int edge = Scale(8), gap = Scale(8), row = Scale(28); // 尺寸复用Light工具页度量。
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const std::array actions{editor.variables, editor.insert, editor.definition, editor.syntax,
        editor.examples[0], editor.examples[1], editor.examples[2], editor.examples[3]};
    const int actionsHeight = Ui::LayoutParameterActions(actions, edge, edge, width, Scale(128), row, gap);
    const int top = edge + actionsHeight + gap;
    RECT hint{0, 0, width, 0};
    const auto hintText = Text(editor.hint);
    const auto dc = ::GetDC(editor.hint);
    const auto previous = ::SelectObject(dc, Ui::SystemUIFont());
    ::DrawTextW(dc, hintText.c_str(), static_cast<int>(hintText.size()), &hint, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, previous);
    ::ReleaseDC(editor.hint, dc);
    const int hintHeight = (std::max)(Scale(28), static_cast<int>(hint.bottom));
    const int bottom = (std::max)(top + 1, static_cast<int>(area.bottom) - edge - row - gap - hintHeight);
    const int height = (std::max)(3, bottom - top - gap);
    const int textHeight = (std::max)(1, height * 3 / 5);
    ::MoveWindow(editor.source, edge, top, width, textHeight, TRUE);
    const int helpTop = top + textHeight + gap, helpHeight = (std::max)(1, height - textHeight);
    if (width >= Scale(560))
    {
        const int listWidth = (width - gap) / 2;
        ::MoveWindow(editor.members, edge, helpTop, listWidth, helpHeight, TRUE);
        ::MoveWindow(editor.description, edge + listWidth + gap, helpTop, width - listWidth - gap, helpHeight, TRUE);
    }
    else
    {
        const int listHeight = (std::max)(1, (helpHeight - gap) / 2);
        ::MoveWindow(editor.members, edge, helpTop, width, listHeight, TRUE);
        ::MoveWindow(editor.description, edge, helpTop + listHeight + gap, width, (std::max)(1, helpHeight - listHeight - gap), TRUE);
    }
    ::MoveWindow(editor.hint, edge, bottom + gap, width, hintHeight, TRUE);
    const int buttonWidth = (std::min)(Scale(184), (std::max)(1, (width - gap) / 2));
    ::MoveWindow(editor.keep, edge, static_cast<int>(area.bottom) - edge - row, buttonWidth, row, TRUE);
    ::MoveWindow(editor.cancel, edge + buttonWidth + gap, static_cast<int>(area.bottom) - edge - row, buttonWidth, row, TRUE);
}

// 弹窗只处理草稿、目录和选区；确认不触发求值、保存规则文件或任何原生控制。
INT_PTR CALLBACK EditorProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* editor = reinterpret_cast<Editor*>(::GetWindowLongPtrW(hwnd, DWLP_USER));
    if (message == WM_INITDIALOG)
    {
        editor = reinterpret_cast<Editor*>(lp); // DialogBox调用期间由栈上的唯一Editor拥有所有草稿状态。
        editor->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, DWLP_USER, reinterpret_cast<LONG_PTR>(editor));
        // 窗口标题写明编辑的是哪类条件：断点条件或行为规则条件。
        ::SetWindowTextW(hwnd, editor->context == rules::RuleVariableContext::NativeStop ?
            L"编辑断点条件" : L"编辑规则条件");
        editor->variables = Ui::CreateButton(hwnd, kVariables, L"变量与函数", 0, 0, 1, 1);
        editor->insert = Ui::CreateButton(hwnd, kInsert, L"插入所选项", 0, 0, 1, 1);
        editor->definition = Ui::CreateButton(hwnd, kDefinition, L"查看定义", 0, 0, 1, 1);
        editor->syntax = Ui::CreateButton(hwnd, kSyntaxHelp, L"写法说明", 0, 0, 1, 1);
        // titles 用途：四个示例按钮的文字，分别插入四种常用正则写法。
        const std::array<const wchar_t*, 4> titles{L"文本正则", L"栈函数名正则", L"栈模块名正则", L"逐帧匹配"};
        editor->exampleText = RegexExamples(editor->catalog);
        for (std::size_t index = 0; index < editor->examples.size(); ++index)
        {
            editor->examples[index] = Ui::CreateButton(hwnd, kExampleText + static_cast<int>(index), titles[index], 0, 0, 1, 1);
            ::EnableWindow(editor->examples[index], !editor->exampleText[index].empty());
        }
        const auto instance = ::GetModuleHandleW(nullptr); // 所有原生子控件属于同一弹窗和线程。
        editor->source = CreateConditionEdit(hwnd, kSource, ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL | WS_VSCROLL);
        editor->members = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
            LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL, 0, 0, 1, 1, hwnd,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kMembers)), instance, nullptr);
        editor->description = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
            ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, 0, 0, 1, 1, hwnd,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kDescription)), instance, nullptr);
        // 底部提示：修改先留在页面草稿里；列出的变量当前事件不一定有值。
        editor->hint = Ui::CreateText(hwnd, 0,
            L"修改会带回页面草稿，换行和注释都会保留。按 Ctrl+空格 列出可用变量；列出的变量在当前事件里不一定有值。", 0, 0, 1, 1);
        if (!editor->correction.empty()) ::SetWindowTextW(editor->hint, editor->correction.c_str());
        editor->keep = Ui::CreateButton(hwnd, IDOK, L"保留修改", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        editor->cancel = Ui::CreateButton(hwnd, IDCANCEL, L"取消", 0, 0, 1, 1);
        if (!editor->source || !editor->members || !editor->description || !editor->variables || !editor->insert ||
            !editor->definition || !editor->syntax || !editor->hint || !editor->keep || !editor->cancel ||
            std::any_of(editor->examples.begin(), editor->examples.end(), [](HWND control) { return !control; }))
        {
            ::EndDialog(hwnd, IDCANCEL); // 创建失败也不丢原条件，不交付半份编辑器。
            return TRUE;
        }
        editor->populating = true;
        ::SendMessageW(editor->source, EM_SETLIMITTEXT, 1024 * 1024, 0); // 不截断从规则草稿显式带入的原文。
        ::SetWindowTextW(editor->source, editor->original.c_str());
        editor->initial = Text(editor->source); // 区分EDIT自身换行呈现和用户实际编辑。
        editor->populating = false;
        Ui::AttachTextFindSupport(editor->source);
        Ui::AttachTextFindSupport(editor->description); // 复用原规则页查找/替换，不创建另一份文档。
        for (const auto control : {editor->source, editor->members})
            if (!::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(hwnd))) {
                ::EndDialog(hwnd, IDCANCEL);
                return TRUE;
            }
        editor->tooltip = Tooltip(hwnd);
        for (std::size_t index = 0; index < editor->examples.size(); ++index)
        {
            // 示例不可用时悬停说明原因；可用时悬停显示将插入的完整写法。
            Tip(editor->tooltip, hwnd, editor->examples[index], editor->exampleText[index].empty() ?
                L"当前来源没有这个示例需要的函数或字段。" : editor->exampleText[index].c_str());
        }
        Tip(editor->tooltip, hwnd, editor->variables, L"列出当前来源的全部变量和函数，不可用的也会标出。");
        Tip(editor->tooltip, hwnd, editor->insert, L"把所选变量插入光标处或替换选中文字，不会执行条件。");
        Tip(editor->tooltip, hwnd, editor->definition, L"查看光标处变量或函数的类型、来源和用法。");
        Tip(editor->tooltip, hwnd, editor->syntax, L"在右侧显示条件的写法：可用字段、运算规则和示例。");
        Tip(editor->tooltip, hwnd, editor->keep, L"把修改带回页面草稿；应用之前不会影响监控。");
        Tip(editor->tooltip, hwnd, editor->cancel, L"放弃这次修改，原来的条件保持不变。");
        Ui::SetWindowFontRecursive(hwnd);
        MONITORINFO monitor{sizeof(monitor)};
        if (::GetMonitorInfoW(::MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &monitor)) {
            RECT bounds{};
            ::GetWindowRect(hwnd, &bounds);
            const int width = (std::min)(static_cast<int>(bounds.right - bounds.left), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
            const int height = (std::min)(static_cast<int>(bounds.bottom - bounds.top), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
            ::SetWindowPos(hwnd, nullptr, monitor.rcWork.left + (monitor.rcWork.right - monitor.rcWork.left - width) / 2,
                monitor.rcWork.top + (monitor.rcWork.bottom - monitor.rcWork.top - height) / 2, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
        }
        Layout(*editor);
        Members(*editor, true);
        ::SetFocus(editor->source);
        return FALSE;
    }
    if (!editor) return FALSE;
    switch (message)
    {
    case WM_SIZE:
        Layout(*editor);
        return TRUE;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {Scale(400), Scale(480)};
        return TRUE;
    case kCaretChanged:
        if (!editor->populating) Members(*editor);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK)
        {
            const auto edited = Text(editor->source); // 未编辑时返回完整原文，不因RichEdit段落表示改写换行。
            auto draft = edited == editor->initial ? editor->original : DraftText(editor->source);
            if (draft != editor->original && !WithinConditionBudget(draft))
            {
                // 超限或含无法保存的字符：窗口不关闭，修改保留在编辑框里。
                ::SetWindowTextW(editor->hint, L"条件超过 8192 字节或含无法保存的字符，修改后再点“保留修改”，或点“取消”。");
                Layout(*editor); // 保持原窗口与撤销历史，不关闭后重建草稿。
                return TRUE;
            }
            editor->result = std::move(draft);
            ::EndDialog(hwnd, IDOK);
        }
        else if (LOWORD(wp) == IDCANCEL) ::EndDialog(hwnd, IDCANCEL);
        else if (LOWORD(wp) == kVariables || LOWORD(wp) == kComplete)
        {
            Members(*editor, LOWORD(wp) == kVariables);
            ::SetFocus(editor->members);
        }
        else if (LOWORD(wp) == kInsert || (LOWORD(wp) == kMembers && HIWORD(wp) == LBN_DBLCLK)) Insert(*editor);
        else if (LOWORD(wp) >= kExampleText && LOWORD(wp) <= kExampleFrames)
        {
            const auto& example = editor->exampleText[LOWORD(wp) - kExampleText]; // 只替换用户选区，不替换整份草稿或触发业务。
            if (!example.empty())
            {
                ::SendMessageW(editor->source, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(example.c_str()));
            }
            ::SetWindowTextW(editor->description, RegexGuide());
            ::SetFocus(editor->source);
        }
        else if (LOWORD(wp) == kDefinition && !DescribeCaret(*editor))
            ::SetWindowTextW(editor->description, RegexGuide());
        else if (LOWORD(wp) == kSyntaxHelp && HIWORD(wp) == BN_CLICKED)
        {
            // “写法说明”：在右侧说明区显示条件写法（断点条件与规则条件各一份），焦点回到编辑框。
            ::SetWindowTextW(editor->description,
                editor->context == rules::RuleVariableContext::NativeStop ? kNativeStopSyntaxHelp : kRuleSyntaxHelp);
            ::SetFocus(editor->source);
        }
        else if (LOWORD(wp) == kSource && HIWORD(wp) == EN_CHANGE && !editor->populating)
        {
            RequestHighlight(editor->source); // 真正正文变更后合并着色，不在格式通知中改写草稿。
            Members(*editor);
        }
        else if (LOWORD(wp) == kMembers && HIWORD(wp) == LBN_SELCHANGE && !editor->populating)
        {
            const auto row = ::SendMessageW(editor->members, LB_GETCURSEL, 0, 0); // 列表行映射回同一共享目录下标。
            const auto index = row == LB_ERR ? editor->catalog.size() :
                static_cast<std::size_t>(::SendMessageW(editor->members, LB_GETITEMDATA, row, 0));
            ::EnableWindow(editor->insert, index < editor->catalog.size() && CanInsert(editor->catalog[index]));
            Describe(*editor, index);
        }
        return TRUE;
    case WM_CLOSE:
        ::EndDialog(hwnd, IDCANCEL); // 关闭与取消同义；用户未明确保留时不改原草稿。
        return TRUE;
    case WM_CTLCOLORDLG:
        return reinterpret_cast<INT_PTR>(Ui::AppTheme().windowBrush());
    case WM_DRAWITEM:
        if (lp) Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<INT_PTR>(Ui::AppTheme().panelBrush()); // 文本/列表使用明确不透明底色。
    }
    return FALSE;
}

struct InlineInput {
    HWND hwnd = nullptr, edit = nullptr, expand = nullptr, tooltip = nullptr; // 每个页面字段仅一个基本编辑壳。
    rules::RuleVariableContext context = rules::RuleVariableContext::NativeStop;
    std::wstring source; // 完整原文是唯一提交源，基本框的多行预览不是源码。
    bool setting = false; // 程序回投预览时禁止EN_CHANGE覆盖完整多行草稿。
};

// 向原页面发送相同字段ID的编辑通知，不新增草稿控制器或后台操作。
void Notify(InlineInput& input)
{
    ::SendMessageW(::GetParent(input.hwnd), WM_COMMAND, MAKEWPARAM(::GetDlgCtrlID(input.hwnd), EN_CHANGE), reinterpret_cast<LPARAM>(input.hwnd));
}

// 只投影基本模式；多行草稿不可在单行控件中改写，必须展开编辑完整原文。
void Present(InlineInput& input)
{
    input.setting = true;
    const bool multiline = input.source.find_first_of(L"\r\n") != std::wstring::npos;
    ::SendMessageW(input.edit, EM_SETREADONLY, multiline, 0);
    // 多行条件在单行框里只显示提示，完整内容在“展开编辑…”窗口中查看和修改。
    ::SetWindowTextW(input.edit, multiline ? L"多行条件（点“展开编辑…”查看）" : input.source.c_str());
    input.setting = false;
}

// 两个内部控件参与原页面键盘路由，跨字段仍由页面已有Navigate/参数滚动负责。
LRESULT CALLBACK InlineNavigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    const auto& input = *reinterpret_cast<InlineInput*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000)) {
        const bool backwards = (::GetKeyState(VK_SHIFT) & 0x8000) != 0;
        if ((hwnd == input.edit && !backwards) || (hwnd == input.expand && backwards))
            ::SetFocus(backwards ? input.edit : input.expand);
        else ::SendMessageW(input.hwnd, message, wp, lp);
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN) {
        if (hwnd == input.expand && !(lp & (1LL << 30))) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || wp == L'\r')) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// 基本输入壳代理原字段的完整文本读写；原页面布局、身份和显式执行流程保持原所有者。
LRESULT CALLBACK InputProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* input = reinterpret_cast<InlineInput*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE)
    {
        input = new InlineInput;
        input->hwnd = hwnd;
        input->context = *static_cast<const rules::RuleVariableContext*>(reinterpret_cast<const CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(input));
    }
    if (!input) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message)
    {
    case WM_CREATE:
        // 单行几何使用多行文档模式，粘贴带换行条件时也保留完整源码，随后切到只读预览。
        input->edit = CreateConditionEdit(hwnd, kBasic, ES_MULTILINE | ES_AUTOHSCROLL | ES_AUTOVSCROLL);
        input->expand = Ui::CreateButton(hwnd, kExpand, L"展开编辑…", 0, 0, 1, 1);
        input->tooltip = Tooltip(hwnd);
        Tip(input->tooltip, hwnd, input->expand, L"在多行窗口中编辑条件，提供变量补全和定义查看。");
        ::SendMessageW(input->edit, EM_SETLIMITTEXT, 1024 * 1024, 0);
        return input->edit && input->expand &&
            ::SetWindowSubclass(input->edit, InlineNavigate, 1, reinterpret_cast<DWORD_PTR>(input)) &&
            ::SetWindowSubclass(input->expand, InlineNavigate, 1, reinterpret_cast<DWORD_PTR>(input)) ? 0 : -1;
    case WM_SIZE:
    {
        const int width = LOWORD(lp), height = HIWORD(lp); // 原参数行自然高度不被编辑器反向扩大。
        const int button = (std::min)(Scale(112), width / 2);
        ::MoveWindow(input->edit, 0, 0, (std::max)(1, width - button - Scale(8)), height, TRUE);
        ::MoveWindow(input->expand, width - button, 0, button, height, TRUE);
        return 0;
    }
    case WM_GETTEXTLENGTH:
        return static_cast<LRESULT>(input->source.size());
    case WM_GETTEXT:
        if (wp && lp)
        {
            const auto count = (std::min)(input->source.size(), static_cast<std::size_t>(wp) - 1);
            auto* destination = reinterpret_cast<wchar_t*>(lp); // 返回完整原文，绝不返回单行预览标签。
            std::copy_n(input->source.data(), count, destination);
            destination[count] = L'\0';
            return static_cast<LRESULT>(count);
        }
        return 0;
    case WM_SETTEXT:
        input->source = lp ? reinterpret_cast<const wchar_t*>(lp) : L"";
        if (input->edit) Present(*input);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == kBasic && HIWORD(wp) == EN_CHANGE && !input->setting)
        {
            input->source = DraftText(input->edit); // 基本模式只编辑真实原文，不经过换行压平。
            if (input->source.find_first_of(L"\r\n") != std::wstring::npos) Present(*input);
            RequestHighlight(input->edit);
            Notify(*input);
        }
        else if (LOWORD(wp) == kExpand && HIWORD(wp) == BN_CLICKED)
        {
            auto source = input->source; // 模态窗口持独立在途草稿；取消不改原字段。
            const auto identity = reinterpret_cast<LONG_PTR>(input);
            if (EditRuleConditionText(hwnd, source, input->context) && ::IsWindow(hwnd) && ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) == identity)
            {
                input->source = std::move(source);
                Present(*input);
                Notify(*input); // 原页面仍在显式执行时读取完整条件，不在保留草稿时执行。
            }
        }
        return 0;
    case WM_SETFOCUS:
        ::SetFocus((::GetKeyState(VK_SHIFT) & 0x8000) ? input->expand : input->edit);
        return 0;
    case WM_ENABLE:
        ::EnableWindow(input->edit, static_cast<BOOL>(wp));
        ::EnableWindow(input->expand, static_cast<BOOL>(wp));
        return 0;
    case WM_SETFONT:
        ::SendMessageW(input->edit, message, wp, lp);
        ::SendMessageW(input->expand, message, wp, lp);
        return 0;
    case WM_DRAWITEM:
        if (lp) Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC:
        ::SetTextColor(reinterpret_cast<HDC>(wp), ::IsWindowEnabled(hwnd) ? Ui::AppTheme().textColor : Ui::AppTheme().mutedTextColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
    case EM_SETCUEBANNER:
        // 多行文档模式不支持原生cue banner，将原字段提示保留在基本框悬停释义中。
        Tip(input->tooltip, hwnd, input->edit, reinterpret_cast<const wchar_t*>(lp));
        return TRUE;
    case EM_SETLIMITTEXT:
    case EM_GETSEL:
    case EM_SETSEL:
        return ::SendMessageW(input->edit, message, wp, lp); // 兼容原页面已使用的字段提示及选区消息。
    case WM_NCDESTROY:
        if (input->tooltip) ::DestroyWindow(input->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete input;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

bool EditRuleConditionText(HWND owner, std::wstring& source, rules::RuleVariableContext context, const std::wstring& correction)
{
    Editor editor; // 每次显式展开仅一个窗口、一个原生编辑壳、一个变量列表，无样本副本。
    editor.original = source;
    editor.catalog = rules::RuleVariableCatalog(context);
    editor.context = context;
    editor.correction = correction;
    struct EmptyDialog {
        DLGTEMPLATE dialog{};
        WORD menu = 0, windowClass = 0, title = 0; // 无资源菜单/自定义窗口类/字体附加数据。
    } layout;
    layout.dialog.style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | DS_MODALFRAME;
    layout.dialog.cx = 540;
    layout.dialog.cy = 380;
    const auto result = ::DialogBoxIndirectParamW(::GetModuleHandleW(nullptr), &layout.dialog, ::GetAncestor(owner, GA_ROOT),
        EditorProc, reinterpret_cast<LPARAM>(&editor)); // 原窗口禁用期间不能同时显式提交旧草稿。
    if (result != IDOK) return false;
    source = std::move(editor.result);
    return true;
}

HWND CreateRuleConditionInput(HWND parent, int id, rules::RuleVariableContext context)
{
    WNDCLASSW type{}; // 轻量字段外壳复用本项目控件、字体和底色，不注册新的编辑器系统。
    type.lpfnWndProc = InputProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.lpszClassName = kInputClass;
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kInputClass, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), type.hInstance, &context);
}
} // namespace Ksword::Features::BehaviorAnalysis
