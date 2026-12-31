// 网络流量页的布局模块：创建控件与悬停提示；参数区分“数据位置 / 采集 / 查看已保存流量”三段，
// 结果区为结论 + 记录表 + 详情正文。不执行采集或项目读写。

#include "NetworkTrafficPageState.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TextFindSupport.h"

#include <algorithm>
#include <array>
#include <commctrl.h>

namespace Ksword::Features::BehaviorAnalysis::network_traffic_page {
namespace {
using Ui::Scale;

// 创建编辑框。调用：Edit(parent, id, style)；返回新控件。
HWND Edit(HWND parent, int id, DWORD style)
{
    return CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
}

// 创建可折行的静态文字。调用：Text(parent, text)；返回静态控件。
HWND Text(HWND parent, const wchar_t* text)
{
    const HWND label = Ui::CreateText(parent, 0, text, 0, 0, 1, 1); // 共享静态文字。
    if (label) {
        const auto style = GetWindowLongPtrW(label, GWL_STYLE); // 只替换静态类型，允许折行。
        SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    return label;
}

// 为本页动作登记静态 tooltip，字符串生命周期覆盖窗口。
void Tip(const Page& page, HWND control, const wchar_t* text)
{
    if (!page.tooltip || !control) return;
    TOOLINFOW tool{sizeof(tool)}; // 以目标 HWND 标识提示项。
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    tool.lpszText = const_cast<wchar_t*>(text);
    SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// 使用真实字体测量折行文字高度。调用：TextHeight(control, width)。
int TextHeight(HWND control, int width)
{
    const std::wstring text = Ui::ReadControlText(control); // 本地静态文字。
    const HDC dc = GetDC(control); // 测量 DC，返回前释放。
    if (!dc) return Scale(20);
    const auto prior = SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0}; // 自然文字高度输出。
    DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, prior);
    ReleaseDC(control, dc);
    return (std::max)(Scale(20), static_cast<int>(bounds.bottom));
}

// 移动控件，宽高至少 1 像素。
void Move(HWND control, int x, int y, int w, int h)
{
    MoveWindow(control, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
}
} // namespace

bool CreateControls(Page& page)
{
    if (!page.parameters.Create(page.hwnd)) return false;
    const auto body = page.parameters.Body(); // 参数唯一滚动责任者。

    // 说明与“数据位置”：项目统一取当前项目，采样从当前项目里选。
    page.help = Ui::CreateParameterFoldSection(body, kHelp, L"说明",
        L"把目标进程的网络包写入当前项目的一个采样，或查看已保存的网络流量。"
        L"网卡抓包看不到本机回环通信；包与进程的对应来自 PID 线索，可能不完整。", false);
    page.locationTitle = Text(body, L"数据位置");
    page.projectLabel = Text(body, L"项目");
    page.project = Text(body, L"未打开项目");
    SetWindowLongPtrW(page.project, GWL_STYLE, GetWindowLongPtrW(page.project, GWL_STYLE) | SS_PATHELLIPSIS); // 长路径中间省略，悬停看全文。
    page.browse = Ui::CreateButton(body, kBrowse, L"打开项目…", 0, 0, 1, 1);
    page.sampleLabel = Text(body, L"采样");
    page.sample = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSample)), GetModuleHandleW(nullptr), nullptr);

    // “采集”：目标进程、抓包方式、时长（秒）。
    page.captureTitle = Text(body, L"采集");
    page.pidLabel = Text(body, L"目标进程");
    page.pid = Ui::CreateProcessPicker(body, kPid, 0, 0, 1, 0);
    page.sourceLabel = Text(body, L"抓包方式");
    page.source = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSource)), GetModuleHandleW(nullptr), nullptr);
    SendMessageW(page.source, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"网卡抓包（不含本机回环）"));
    SendMessageW(page.source, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Windows 防火墙（WFP）记录"));
    SendMessageW(page.source, CB_SETCURSEL, 0, 0);
    page.durationLabel = Text(body, L"采集时长（秒，1–60）");
    page.duration = Edit(body, kDuration, ES_AUTOHSCROLL | ES_NUMBER);
    SetWindowTextW(page.duration, L"5");

    // “查看已保存流量”：段号与翻页。
    page.viewTitle = Text(body, L"查看已保存流量");
    page.ordinalLabel = Text(body, L"段号（0 表示最新一段）");
    page.ordinal = Edit(body, kOrdinal, ES_AUTOHSCROLL | ES_NUMBER);
    SetWindowTextW(page.ordinal, L"0");
    page.previous = Ui::CreateButton(body, kPrevious, L"上一段", 0, 0, 1, 1);
    page.next = Ui::CreateButton(body, kNext, L"下一段", 0, 0, 1, 1);

    // 固定动作：采集与查看分开，状态行显示不可用原因与最近结果。
    page.capture = Ui::CreateButton(page.hwnd, kCapture, L"开始采集", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.cancel = Ui::CreateButton(page.hwnd, kCancel, L"停止采集", 0, 0, 1, 1);
    page.read = Ui::CreateButton(page.hwnd, kRead, L"读取已保存流量", 0, 0, 1, 1);
    page.fullBytes = Ui::CreateButton(page.hwnd, kFullBytes, L"查看完整字节", 0, 0, 1, 1);
    page.openSample = Ui::CreateButton(page.hwnd, kOpenSample, L"在行为分析中打开", 0, 0, 1, 1);
    page.statusLine = Ui::CreateParameterStatusLine(page.hwnd, kStatusLine);

    // 结果：结论、记录表（序号 / 摘要 / 进程归属）、详情正文与工具。
    page.summary = Text(page.hwnd, L"尚未采集或读取");
    page.records = Ui::CreateReportListView(page.hwnd, kRecords, 0, 0, 1, 1);
    Ui::AddListViewColumns(page.records, {{0, Scale(72), LVCFMT_RIGHT, L"序号"},
        {1, Scale(420), LVCFMT_LEFT, L"摘要"}, {2, Scale(120), LVCFMT_LEFT, L"进程归属"}});
    page.receipt = Edit(page.hwnd, 0, ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL);
    SendMessageW(page.receipt, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);
    Ui::AttachTextFindSupport(page.receipt);
    page.copy = Ui::CreateButton(page.hwnd, kCopy, L"复制正文", 0, 0, 1, 1);
    page.exportText = Ui::CreateButton(page.hwnd, kExport, L"导出正文", 0, 0, 1, 1);
    page.find = Ui::CreateButton(page.hwnd, kFind, L"搜索正文", 0, 0, 1, 1);
    const RECT overlayBounds{0, 0, 1, 1}; // 布局时再定位到结果区。
    page.overlay = Ui::CreateLoadingOverlay(page.hwnd, kOverlay, overlayBounds);

    // 悬停提示。
    page.tooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    Tip(page, page.browse, L"在“项目”页打开或更换项目；本页使用当前项目。");
    Tip(page, page.sample, L"网络包写入这个采样，也从这个采样读取。");
    Tip(page, page.source, L"网卡抓包看不到本机回环；WFP 记录只读取已启用的防火墙审计，不会自动切换。");
    Tip(page, page.duration, L"到时自动停止；也可点“停止采集”提前结束，已写入的数据会保留。");
    Tip(page, page.ordinal, L"0 读取最新一段；也可填写具体段号。");
    Tip(page, page.previous, L"读取上一段保存的流量。");
    Tip(page, page.next, L"读取下一段保存的流量。");
    Tip(page, page.capture, L"在当前项目的所选采样里采集目标进程的网络包。");
    Tip(page, page.cancel, L"提前结束本次采集，已写入的数据会保留。");
    Tip(page, page.read, L"读取所选采样里已保存的网络流量；目标进程不需要仍在运行。");
    Tip(page, page.fullBytes, L"读取所选记录保存的全部字节；列表里每条只预览前 64 字节。");
    Tip(page, page.openSample, L"切换到“监控与事件”并打开这个采样。");
    Tip(page, page.copy, L"复制下方正文。");
    Tip(page, page.exportText, L"把下方正文导出为文本文件。");
    Tip(page, page.find, L"在下方正文中查找文字。");
    Ui::SetWindowFontRecursive(page.hwnd);
    UpdateActions(page);
    Layout(page);
    return page.sample && page.pid && page.source && page.capture && page.records && page.receipt && page.overlay &&
        page.statusLine && page.help;
}

void Layout(Page& page)
{
    RECT bounds{}; // 当前客户区，四边留白只由本函数计算一次。
    GetClientRect(page.hwnd, &bounds);
    const int edge = Scale(6); // 页根外边距。
    const int gap = Scale(8); // 控件行距。
    const int row = Scale(28); // 输入和动作行高。
    const int width = (std::max)(1, static_cast<int>(bounds.right) - edge * 2);
    const std::array actions{page.capture, page.cancel, page.read, page.fullBytes, page.openSample}; // 固定页底动作。
    const int actionsHeight = Ui::LayoutParameterActionsWithStatus(actions, page.statusLine, edge, 0, width,
        Scale(120), row, gap, false);
    const int height = (std::max)(1, static_cast<int>(bounds.bottom) - edge * 2 - gap - actionsHeight);
    const bool columns = width >= Scale(820); // 宽窗参数有宽度上限。
    const int parameterWidth = columns ? Scale(360) : width;
    const int parameterHeight = columns ? height : (std::max)(1, height * 2 / 5);
    const int bodyWidth = (std::max)(1, parameterWidth - GetSystemMetrics(SM_CXVSCROLL));

    // 参数正文：分区标题之间的留白大于区内行距。
    int y = 0;
    const auto place = [&](HWND child, int h) {
        Move(child, 0, y, bodyWidth, h);
        y += h;
    };
    place(page.help, Ui::ParameterFoldSectionHeight(page.help, bodyWidth));
    y += gap;
    place(page.locationTitle, TextHeight(page.locationTitle, bodyWidth));
    y += gap / 2;
    place(page.projectLabel, TextHeight(page.projectLabel, bodyWidth));
    const int browseWidth = Scale(104); // 打开项目按钮宽度。
    Move(page.project, 0, y + Scale(5), (std::max)(1, bodyWidth - browseWidth - gap), row - Scale(5));
    Move(page.browse, bodyWidth - browseWidth, y, browseWidth, row);
    y += row + gap;
    place(page.sampleLabel, TextHeight(page.sampleLabel, bodyWidth));
    Move(page.sample, 0, y, bodyWidth, Scale(220));
    y += row + 2 * gap;
    place(page.captureTitle, TextHeight(page.captureTitle, bodyWidth));
    y += gap / 2;
    place(page.pidLabel, TextHeight(page.pidLabel, bodyWidth));
    const int pickerHeight = Ui::ProcessPickerPreferredHeight(page.pid);
    Move(page.pid, 0, y, (std::min)(bodyWidth, Scale(520)), pickerHeight);
    y += pickerHeight + gap;
    place(page.sourceLabel, TextHeight(page.sourceLabel, bodyWidth));
    Move(page.source, 0, y, bodyWidth, Scale(160));
    y += row + gap;
    place(page.durationLabel, TextHeight(page.durationLabel, bodyWidth));
    Move(page.duration, 0, y, (std::min)(bodyWidth, Scale(120)), row);
    y += row + 2 * gap;
    place(page.viewTitle, TextHeight(page.viewTitle, bodyWidth));
    y += gap / 2;
    place(page.ordinalLabel, TextHeight(page.ordinalLabel, bodyWidth));
    const int pageButton = Scale(72); // 翻页按钮宽度。
    Move(page.ordinal, 0, y, (std::max)(1, (std::min)(bodyWidth, Scale(320)) - 2 * pageButton - 2 * gap), row);
    Move(page.previous, (std::min)(bodyWidth, Scale(320)) - 2 * pageButton - gap, y, pageButton, row);
    Move(page.next, (std::min)(bodyWidth, Scale(320)) - pageButton, y, pageButton, row);
    y += row + gap;
    page.parameters.Layout(edge, edge, parameterWidth, parameterHeight, y);
    Ui::LayoutParameterActionsWithStatus(actions, page.statusLine, edge, edge + height + gap, width, Scale(120), row, gap);

    // 结果区：结论 → 记录表（45%）→ 工具行 → 正文；遮罩覆盖记录表与正文。
    const int resultX = columns ? edge + parameterWidth + gap : edge;
    const int resultY = columns ? edge : edge + parameterHeight + gap;
    const int resultWidth = columns ? width - parameterWidth - gap : width;
    const int resultHeight = columns ? height : height - parameterHeight - gap;
    const int summaryHeight = (std::min)(TextHeight(page.summary, resultWidth), Scale(44));
    Move(page.summary, resultX, resultY, resultWidth, summaryHeight);
    const int listY = resultY + summaryHeight + gap;
    const int flexible = (std::max)(2, resultHeight - summaryHeight - row - 3 * gap);
    const int listHeight = (std::max)(1, flexible * 9 / 20);
    Move(page.records, resultX, listY, resultWidth, listHeight);
    const std::array textActions{page.copy, page.exportText, page.find}; // 正文工具。
    const int toolsY = listY + listHeight + gap;
    const int toolsHeight = Ui::LayoutParameterActions(textActions, resultX, toolsY, resultWidth, Scale(100), row, gap);
    const int textY = toolsY + toolsHeight + gap;
    Move(page.receipt, resultX, textY, resultWidth, resultY + resultHeight - textY);
    Move(page.overlay, resultX, listY, resultWidth, resultY + resultHeight - listY);
}

} // namespace Ksword::Features::BehaviorAnalysis::network_traffic_page
