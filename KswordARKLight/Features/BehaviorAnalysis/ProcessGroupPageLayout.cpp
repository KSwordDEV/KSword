// 进程集合页的布局模块：创建共享控件、悬停提示，并按客户区排布参数、动作与结果。
// 不执行业务查询，也不提交原生动作。

#include "ProcessGroupPageState.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/Theme.h"
#include <algorithm>
#include <array>

namespace Ksword::Features::BehaviorAnalysis::process_group_page {
namespace {
using Ui::Scale;

// 创建单行或只读编辑框。调用：Edit(parent, id, style)；返回新控件或空句柄。
HWND Edit(HWND parent, int id, DWORD style)
{
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 创建可折行的静态文字。调用：Label(parent, text)；返回静态控件。
HWND Label(HWND parent, const wchar_t* text)
{
    const HWND label = Ui::CreateText(parent, 0, text, 0, 0, 1, 1); // 共享静态文字。
    if (label) {
        const LONG_PTR style = ::GetWindowLongPtrW(label, GWL_STYLE); // 只替换静态控件类型，允许折行。
        ::SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    return label;
}

// 向本页 tooltip 登记一条静态悬停说明。调用：Tip(page, control, text)；无返回值。
void Tip(const Page& page, HWND control, const wchar_t* text)
{
    if (!page.tooltip || !control) {
        return;
    }
    TOOLINFOW tool{sizeof(tool)}; // HWND 即本页内稳定提示 ID。
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    tool.lpszText = const_cast<wchar_t*>(text);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// 按当前字体量出文字在给定宽度下的自然高度。调用：TextHeight(control, width)；返回像素高度。
int TextHeight(HWND control, int width)
{
    const std::wstring text = Ui::ReadControlText(control); // 只量本地文字。
    RECT bounds{0, 0, width, 0}; // DT_CALCRECT 输出。
    const HDC dc = ::GetDC(control);
    if (!dc) {
        return Scale(20);
    }
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, prior);
    ::ReleaseDC(control, dc);
    return (std::max)(Scale(20), static_cast<int>(bounds.bottom));
}

// 移动控件，宽高至少 1 像素。调用：Move(child, x, y, w, h)。
void Move(HWND child, int x, int y, int w, int h)
{
    ::MoveWindow(child, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
}
} // namespace

void Layout(Page& page)
{
    // 页根四边 6px 只由此处负责；行高与间距统一。
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int edge = Scale(6); // 页根唯一外边距。
    const int gap = Scale(8); // 相邻控件间距。
    const int row = Scale(28); // 输入与按钮行高。
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge); // 可用宽度。
    int top = edge; // 当前顶部位置（消息条在最上方）。
    if (page.messageBar && Ui::IsMessageBarShown(page.messageBar)) {
        Move(page.messageBar, edge, top, width, Ui::MessageBarPreferredHeight());
        top += Ui::MessageBarPreferredHeight() + gap;
    }

    // 固定动作分三组各占一行：会话 / 控制 / 证据；状态行跟在证据组右侧。
    const std::array session{page.configureButton, page.refresh, page.newCollection, page.close};
    const std::array control{page.pauseAll, page.pauseSelected, page.continueAll, page.continueSelected, page.recover};
    const std::array evidence{page.readMemory, page.saveMemory};
    const int sessionHeight = Ui::LayoutParameterActions(session, edge, 0, width, Scale(112), row, gap, false);
    const int controlHeight = Ui::LayoutParameterActions(control, edge, 0, width, Scale(112), row, gap, false);
    const int evidenceHeight = Ui::LayoutParameterActionsWithStatus(evidence, page.statusLine, edge, 0, width,
        Scale(112), row, gap, false);
    const int actionsHeight = sessionHeight + controlHeight + evidenceHeight + 2 * gap;
    const int contentHeight = (std::max)(1, static_cast<int>(area.bottom) - top - edge - actionsHeight - gap);

    // 宽窗参数与结果并排，窄窗上下；参数宽度有上限，结果吸收剩余空间。
    const bool columns = width >= Scale(1000);
    const int parameterWidth = columns ? Scale(400) : width;
    const int parameterHeight = columns ? contentHeight : (std::max)(1, contentHeight * 2 / 5);
    const int bodyWidth = (std::max)(1, parameterWidth - ::GetSystemMetrics(SM_CXVSCROLL)); // 预留滚动条。

    // 参数正文按自然高度逐行排列，不把剩余高度分给字段行。
    int y = 0;
    const int helpHeight = Ui::ParameterFoldSectionHeight(page.help, bodyWidth);
    Move(page.help, 0, y, bodyWidth, helpHeight);
    y += helpHeight + gap;
    const auto labelRow = [&](HWND label) {
        const int height = TextHeight(label, bodyWidth); // 窄窗标签独占一行。
        Move(label, 0, y, bodyWidth, height);
        y += height;
    };
    labelRow(page.pickerLabel);
    const int pickerHeight = Ui::ProcessPickerPreferredHeight(page.picker);
    Move(page.picker, 0, y, (std::min)(bodyWidth, Scale(520)), pickerHeight);
    y += pickerHeight + gap;
    const std::array draftActions{page.addButton, page.removeButton}; // 草稿编辑动作不混入固定动作栏。
    y += Ui::LayoutParameterActions(draftActions, 0, y, bodyWidth, Scale(112), row, gap) + gap;
    const int authorizationHeight = TextHeight(page.authorized, bodyWidth - Scale(24)) + Scale(8);
    Move(page.authorized, 0, y, bodyWidth, authorizationHeight);
    y += authorizationHeight + 2 * gap; // 分区之间的留白大于区内行距。

    // 新项目文件夹：输入框 + 选择按钮同行。
    labelRow(page.projectLabel);
    const int browseWidth = Scale(96); // 选择按钮宽度。
    Move(page.projectDirectory, 0, y, (std::max)(1, bodyWidth - browseWidth - gap), row);
    Move(page.browseProject, bodyWidth - browseWidth, y, browseWidth, row);
    y += row + 2 * gap;

    // 读取范围：输入框下方一行回显。
    const auto echoField = [&](HWND label, HWND input, HWND echo) {
        labelRow(label);
        Move(input, 0, y, (std::min)(bodyWidth, Scale(320)), row);
        y += row;
        const int echoHeight = TextHeight(echo, bodyWidth);
        Move(echo, 0, y, bodyWidth, echoHeight);
        y += echoHeight + gap;
    };
    echoField(page.memoryBaseLabel, page.memoryBase, page.memoryBaseEcho);
    echoField(page.memoryBytesLabel, page.memoryBytes, page.memoryBytesEcho);
    page.parameters.Layout(edge, top, parameterWidth, parameterHeight, y);

    // 固定动作三行，状态行在证据组右侧，不够宽时另起一行。
    int actionY = top + contentHeight + gap;
    Ui::LayoutParameterActions(session, edge, actionY, width, Scale(112), row, gap);
    actionY += sessionHeight + gap;
    Ui::LayoutParameterActions(control, edge, actionY, width, Scale(112), row, gap);
    actionY += controlHeight + gap;
    Ui::LayoutParameterActionsWithStatus(evidence, page.statusLine, edge, actionY, width, Scale(112), row, gap);

    // 结果区：摘要 → 成员表 → 操作记录 → 详情工具 → 字段视图。
    const int resultX = columns ? edge + parameterWidth + gap : edge;
    const int resultY = columns ? top : top + parameterHeight + gap;
    const int resultWidth = columns ? width - parameterWidth - gap : width;
    const int resultHeight = columns ? contentHeight : contentHeight - parameterHeight - gap;
    const int summaryHeight = (std::min)(TextHeight(page.summary, resultWidth), Scale(44));
    Move(page.summary, resultX, resultY, resultWidth, summaryHeight);
    const int listY = resultY + summaryHeight + gap;
    const int fixedHeight = summaryHeight + row * 2 + gap * 4; // 摘要、操作记录行与工具行的固定高度。
    const int flexible = (std::max)(2, resultHeight - fixedHeight);
    const int listHeight = (std::max)(1, flexible * 2 / 5); // 成员表 40%，字段视图 60%。
    Move(page.members, resultX, listY, resultWidth, listHeight);
    const int historyY = listY + listHeight + gap;
    const int historyLabelWidth = Scale(72); // “操作记录”标签宽度。
    Move(page.historyLabel, resultX, historyY + Scale(5), historyLabelWidth, row - Scale(5));
    const int toolWidth = Scale(96); // 复制 / 导出按钮宽度。
    const int comboWidth = (std::max)(1, resultWidth - historyLabelWidth - 2 * toolWidth - 3 * gap);
    Move(page.history, resultX + historyLabelWidth + gap, historyY, comboWidth, Scale(220)); // 高度含下拉列表。
    Move(page.copyDetails, resultX + resultWidth - 2 * toolWidth - gap, historyY, toolWidth, row);
    Move(page.exportDetails, resultX + resultWidth - toolWidth, historyY, toolWidth, row);
    const int detailY = historyY + row + gap;
    Move(page.details, resultX, detailY, resultWidth, resultY + resultHeight - detailY);
}

bool CreateControls(Page& page)
{
    if (!page.parameters.Create(page.hwnd)) {
        return false;
    }
    const HWND body = page.parameters.Body(); // 参数统一进入共享滚动正文。

    // 页顶消息条（初始隐藏），后台会话未启动时显示原因与“重试”。
    page.messageBar = Ui::CreateMessageBar(page.hwnd, kMessageBar, 0, 0, 1, Ui::MessageBarPreferredHeight());

    // 参数：说明（默认收起）→ 目标进程 → 草稿动作 → 授权 → 项目 → 读取范围。
    page.help = Ui::CreateParameterFoldSection(body, kHelp, L"说明",
        L"选择进程加入集合，勾选授权后点“启动集合”。启动只核对进程身份，不会暂停进程。"
        L"之后可以一起暂停、继续这些进程，并在进程停下时读取一段内存。读取按页进行，结果不是整个进程的原子快照。", false);
    page.pickerLabel = Label(body, L"目标进程");
    Ui::ProcessPickerOptions pickerOptions; // 默认排除自身与系统进程，只列出能读到启动时间的进程。
    page.picker = Ui::CreateProcessPicker(body, kPicker, 0, 0, 1, 0, pickerOptions);
    page.addButton = Ui::CreateButton(body, kAdd, L"加入集合", 0, 0, 1, 1);
    page.removeButton = Ui::CreateButton(body, kRemove, L"移除所选", 0, 0, 1, 1);
    page.authorized = ::CreateWindowExW(0, L"BUTTON", L"我已获得对这些进程的明确授权",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kAuthorized)), ::GetModuleHandleW(nullptr), nullptr);
    page.projectLabel = Label(body, L"保存内存快照的新项目文件夹（可选）");
    page.projectDirectory = Edit(body, kProject, ES_AUTOHSCROLL);
    page.browseProject = Ui::CreateButton(body, kBrowseProject, L"选择…", 0, 0, 1, 1);
    page.memoryBaseLabel = Label(body, L"读取起点（十六进制）");
    page.memoryBase = Edit(body, kMemoryBase, ES_AUTOHSCROLL);
    page.memoryBaseEcho = Label(body, L"");
    page.memoryBytesLabel = Label(body, L"读取长度（字节）");
    page.memoryBytes = Edit(body, kMemoryBytes, ES_AUTOHSCROLL);
    page.memoryBytesEcho = Label(body, L"");
    ::SetWindowTextW(page.memoryBytes, L"4096"); // 默认读一页，用户可改。

    // 固定动作：会话组、控制组、证据组；状态行显示不可用原因与最近结果。
    page.configureButton = Ui::CreateButton(page.hwnd, kConfigure, L"启动集合", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.refresh = Ui::CreateButton(page.hwnd, kRefresh, L"刷新状态", 0, 0, 1, 1);
    page.newCollection = Ui::CreateButton(page.hwnd, kNewCollection, L"准备新集合", 0, 0, 1, 1);
    page.close = Ui::CreateButton(page.hwnd, kClose, L"结束集合", 0, 0, 1, 1, Ui::ButtonRole::Danger);
    page.pauseAll = Ui::CreateButton(page.hwnd, kPauseAll, L"暂停全部", 0, 0, 1, 1);
    page.pauseSelected = Ui::CreateButton(page.hwnd, kPauseSelected, L"暂停所选", 0, 0, 1, 1);
    page.continueAll = Ui::CreateButton(page.hwnd, kContinueAll, L"继续全部", 0, 0, 1, 1);
    page.continueSelected = Ui::CreateButton(page.hwnd, kContinueSelected, L"继续所选", 0, 0, 1, 1);
    page.recover = Ui::CreateButton(page.hwnd, kRecover, L"恢复继续", 0, 0, 1, 1);
    page.readMemory = Ui::CreateButton(page.hwnd, kReadMemory, L"读取内存", 0, 0, 1, 1);
    page.saveMemory = Ui::CreateButton(page.hwnd, kSaveMemory, L"保存快照", 0, 0, 1, 1);
    page.statusLine = Ui::CreateParameterStatusLine(page.hwnd, kStatusLine);

    // 结果区：摘要、成员表（进程名 / PID / 状态 / 收尾 / 路径）、操作记录、字段视图。
    page.summary = Label(page.hwnd, L"尚未启动集合");
    page.members = Ui::CreateReportListView(page.hwnd, kMembers, 0, 0, 1, 1);
    if (page.members) {
        const auto style = ::GetWindowLongPtrW(page.members, GWL_STYLE); // 保留共享列表样式，仅允许多选。
        ::SetWindowLongPtrW(page.members, GWL_STYLE, style & ~static_cast<LONG_PTR>(LVS_SINGLESEL));
        Ui::AddListViewColumns(page.members, {{0, Scale(150), LVCFMT_LEFT, L"进程名"},
            {1, Scale(72), LVCFMT_RIGHT, L"PID"}, {2, Scale(140), LVCFMT_LEFT, L"状态"},
            {3, Scale(80), LVCFMT_LEFT, L"收尾确认"}, {4, Scale(320), LVCFMT_LEFT, L"映像路径"}});
    }
    page.historyLabel = Label(page.hwnd, L"操作记录");
    page.history = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
        CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 1, 1, page.hwnd,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kHistory)), ::GetModuleHandleW(nullptr), nullptr);
    page.copyDetails = Ui::CreateButton(page.hwnd, kCopyDetails, L"复制详情", 0, 0, 1, 1);
    page.exportDetails = Ui::CreateButton(page.hwnd, kExportDetails, L"导出详情", 0, 0, 1, 1);
    page.details = Ui::CreateFieldListView(page.hwnd, kDetails, 0, 0, 1, 1);
    Ui::SetFieldListEmptyText(page.details, L"选择成员查看状态与结果");

    // 全部控件必须创建成功；键盘导航子类化。
    const std::array controls{page.picker, page.addButton, page.removeButton, page.authorized,
        page.projectDirectory, page.browseProject, page.memoryBase, page.memoryBytes,
        page.configureButton, page.refresh, page.newCollection, page.close, page.pauseAll, page.pauseSelected,
        page.continueAll, page.continueSelected, page.recover, page.readMemory, page.saveMemory,
        page.members, page.history, page.copyDetails, page.exportDetails}; // 键盘目标控件集合。
    for (const auto control : controls) {
        if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) {
            return false;
        }
    }
    for (const auto required : {page.messageBar, page.help, page.pickerLabel, page.projectLabel, page.memoryBaseLabel,
        page.memoryBaseEcho, page.memoryBytesLabel, page.memoryBytesEcho, page.statusLine, page.summary,
        page.historyLabel, page.details}) {
        if (!required) {
            return false;
        }
    }
    ::SendMessageW(page.projectDirectory, EM_SETLIMITTEXT, 32767, 0);
    ::SendMessageW(page.memoryBase, EM_SETLIMITTEXT, 40, 0); // 允许 0x 前缀与 ` 分隔符。
    ::SendMessageW(page.memoryBytes, EM_SETLIMITTEXT, 32, 0); // 允许千位分隔符。

    // 悬停提示：一句话写“做什么 + 后果或前提”。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) {
        ::SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    }
    Tip(page, page.addButton, L"把选中的进程加入草稿；同一进程只加入一次。");
    Tip(page, page.removeButton, L"从草稿移除成员表里选中的进程。");
    Tip(page, page.authorized, L"确认已获授权；勾选后才能启动集合。");
    Tip(page, page.projectDirectory, L"填写不存在的新文件夹，用于保存内存快照；留空可读取但不能保存。");
    Tip(page, page.browseProject, L"选择上级文件夹，自动生成新的子文件夹名。");
    Tip(page, page.memoryBase, L"十六进制地址，0x 可省略；只在所选进程停下时读取。");
    Tip(page, page.memoryBytes, L"十进制字节数；读取失败的页会单独列出，不补零。");
    Tip(page, page.configureButton, L"核对草稿中进程的身份并建立集合；不会暂停进程。");
    Tip(page, page.refresh, L"重新读取各成员状态；不会暂停或继续进程。");
    Tip(page, page.newCollection, L"集合结束后清空草稿，重新选择进程。");
    Tip(page, page.close, L"释放对全部成员的控制并结束集合。");
    Tip(page, page.pauseAll, L"暂停集合里的全部进程；各成员分别停下，不保证同一时刻。");
    Tip(page, page.pauseSelected, L"只暂停成员表里选中的进程。");
    Tip(page, page.continueAll, L"全部成员都已停下时，让它们一起继续运行。");
    Tip(page, page.continueSelected, L"只让选中且已停下的进程继续运行。");
    Tip(page, page.recover, L"按所选“继续”记录再次尝试继续，用于上次继续未确认时。");
    Tip(page, page.readMemory, L"读取所选进程停下时的这段内存；不会让进程继续。");
    Tip(page, page.saveMemory, L"把最近一次读取结果保存到新项目；保存失败后停止继续保存。");
    Tip(page, page.history, L"选择一条操作记录，在下方查看各成员结果。");
    Tip(page, page.copyDetails, L"复制下方全部详情，包括折叠的技术信息。");
    Tip(page, page.exportDetails, L"把下方全部详情导出为文本文件。");

    Ui::SetWindowFontRecursive(page.hwnd);
    Layout(page);
    return true;
}
} // namespace Ksword::Features::BehaviorAnalysis::process_group_page
