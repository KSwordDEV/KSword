// 行为分析“项目”页的布局模块：创建控件与悬停释义，排布“项目 / 采样 / 备注”三个分区，
// 绘制分区标题，维护失败消息条、项目说明与采样表遮罩（读取中、空态）。
// 不读写项目文件，也不提交监控动作。

#include "ProjectPageState.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/Theme.h"

#include <commctrl.h>

#include <algorithm>
#include <array>

namespace Ksword::Features::BehaviorAnalysis::project_page {
namespace {

using Ui::Scale;

// 页面键盘辅助：Tab / Shift+Tab 在页内控件间移动；回车在采样表上查看采样，在按钮上点击按钮。
// 调用：SetWindowSubclass(control, Navigate, 1, page)；多行编辑框保留回车换行。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    const auto& page = *reinterpret_cast<const ProjectPage*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000)) {
        // 详情正文可能在浮动窗口里，此时按其顶层窗口计算下一个焦点。
        const HWND root = ::IsChild(page.hwnd, hwnd) ? page.hwnd : ::GetAncestor(hwnd, GA_ROOT);
        const HWND next = ::GetNextDlgTabItem(root, hwnd, (::GetKeyState(VK_SHIFT) & 0x8000) != 0);
        if (next) {
            ::SetFocus(next);
        }
        return 0;
    }
    const bool multiline = hwnd == page.details || hwnd == page.noteEditor; // 多行编辑框需要回车换行。
    if (message == WM_KEYDOWN && wp == VK_RETURN && !multiline) {
        if (!(lp & (1LL << 30))) {
            if (hwnd == page.list.hwnd()) {
                ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(kReplay, BN_CLICKED), 0);
            } else if (::IsWindowEnabled(hwnd)) {
                ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            }
        }
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || (wp == L'\r' && !multiline))) {
        return 0;
    }
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// 创建带边框的编辑框。调用：CreateEdit(parent, id, style)；返回控件句柄，失败返回 nullptr。
HWND CreateEdit(HWND parent, int id, DWORD style)
{
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 给静态文字追加样式位（省略号、垂直居中、接收鼠标以显示悬停提示）。
// 调用：AddStaticStyle(label, SS_PATHELLIPSIS | SS_CENTERIMAGE)；无返回值。
void AddStaticStyle(HWND label, LONG_PTR extra)
{
    if (!label) {
        return;
    }
    const LONG_PTR style = ::GetWindowLongPtrW(label, GWL_STYLE); // 原样式。
    ::SetWindowLongPtrW(label, GWL_STYLE, style | extra);
}

// 返回分区标题用的半粗体字体：按系统界面字体派生，系统字体变化时重建。
// 调用：SectionFont()；返回进程内缓存的字体，调用方不得删除。
HFONT SectionFont()
{
    static HFONT base = nullptr; // 派生时使用的系统界面字体。
    static HFONT bold = nullptr; // 派生出的半粗体字体。
    const HFONT current = Ui::SystemUIFont();
    if (current != base || !bold) {
        LOGFONTW font{}; // 系统字体参数。
        if (::GetObjectW(current, static_cast<int>(sizeof(font)), &font) == 0) {
            return current;
        }
        font.lfWeight = FW_SEMIBOLD;
        const HFONT created = ::CreateFontIndirectW(&font);
        if (!created) {
            return current;
        }
        if (bold) {
            ::DeleteObject(bold);
        }
        bold = created;
        base = current;
    }
    return bold;
}

// 采样表遮罩的空态按钮说明（与对应按钮的悬停提示一致）。
constexpr wchar_t kNewTip[] = L"新建一个项目文件夹，之后的监控结果会保存到这里。";
constexpr wchar_t kOpenTip[] = L"打开已有项目（project.ksaproj），查看其中的采样。";
constexpr wchar_t kCaptureTip[] = L"转到“监控与事件”页设置目标，点“开始”后才会监控。";

} // namespace

void SetControlTip(const ProjectPage& page, HWND control, const std::wstring& text)
{
    if (!page.tooltip || !control) {
        return;
    }
    TOOLINFOW tool{}; // 以控件句柄为编号的提示工具。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    // 先删后加：重复设置时不会叠加多条提示。
    ::SendMessageW(page.tooltip, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    if (text.empty()) {
        return;
    }
    std::wstring copy = text; // TOOLINFOW 需要可写指针；提示控件会自行复制文字。
    tool.lpszText = copy.data();
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

bool CreateProjectControls(ProjectPage& page)
{
    const HWND hwnd = page.hwnd; // 所有子控件的父窗口。
    // 创建顺序即 Tab 顺序：消息条 → 项目分区 → 采样分区 → 采样表 → 备注分区。
    page.messageBar = Ui::CreateMessageBar(hwnd, kMessageBar, 0, 0, 1, Ui::MessageBarPreferredHeight());
    page.create = Ui::CreateButton(hwnd, kNew, L"新建项目", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.open = Ui::CreateButton(hwnd, kOpen, L"打开项目", 0, 0, 1, 1);
    page.projectSummary = Ui::CreateText(hwnd, kProjectSummary, L"", 0, 0, 1, 1);
    AddStaticStyle(page.projectSummary, SS_PATHELLIPSIS | SS_CENTERIMAGE | SS_NOTIFY);

    // 采样分区：针对所选采样的动作在前，“开始监控…”在后。
    page.replay = Ui::CreateButton(hwnd, kReplay, L"查看采样", 0, 0, 1, 1);
    page.sampleDetails = Ui::CreateButton(hwnd, kSampleDetails, L"采样详情", 0, 0, 1, 1);
    page.memoryPayload = Ui::CreateButton(hwnd, kMemoryPayload, L"内存载荷…", 0, 0, 1, 1);
    page.capture = Ui::CreateButton(hwnd, kCapture, L"开始监控…", 0, 0, 1, 1);
    page.sampleStatus = Ui::CreateParameterStatusLine(hwnd, kSampleStatus);

    // 采样表：序号 / 名称 / 时间（本地时间）/ 备注；表格操作条为 None，动作都在上方分区与右键菜单。
    if (!page.list.create(hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER)) {
        return false;
    }
    if (!page.list.addColumns({{0, 56, LVCFMT_RIGHT, L"序号"}, {1, 240, LVCFMT_LEFT, L"名称"},
        {2, 150, LVCFMT_LEFT, L"时间"}, {3, 360, LVCFMT_LEFT, L"备注"}})) {
        return false;
    }
    page.details = CreateEdit(hwnd, kDetails, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL);
    if (page.details) {
        ::SendMessageW(page.details, EM_SETLIMITTEXT, 0, 0);
    }
    page.overlay = Ui::CreateLoadingOverlay(hwnd, kOverlay, RECT{0, 0, 1, 1});

    // 备注分区：标题右侧写明备注属于哪个采样。
    page.noteLabel = Ui::CreateText(hwnd, kNoteLabel, L"", 0, 0, 1, 1);
    AddStaticStyle(page.noteLabel, SS_ENDELLIPSIS | SS_CENTERIMAGE);
    page.noteEditor = CreateEdit(hwnd, kNoteEditor, ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN);
    if (page.noteEditor) {
        ::SendMessageW(page.noteEditor, EM_SETLIMITTEXT, 64 * 1024, 0); // 字节上限仍由项目文档校验。
    }
    page.editNote = Ui::CreateButton(hwnd, kEditNote, L"编辑备注", 0, 0, 1, 1);
    page.saveNote = Ui::CreateButton(hwnd, kSaveNote, L"保存备注", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.discardNote = Ui::CreateButton(hwnd, kDiscardNote, L"放弃修改", 0, 0, 1, 1);
    page.readNotes = Ui::CreateButton(hwnd, kReadNotes, L"重新读取备注", 0, 0, 1, 1);
    page.noteStatusLine = Ui::CreateParameterStatusLine(hwnd, kNoteStatus);

    // required 用途：任一必需控件创建失败都不交付半个页面。
    const std::array<HWND, 18> required{page.messageBar, page.create, page.open, page.projectSummary, page.replay,
        page.sampleDetails, page.memoryPayload, page.capture, page.sampleStatus, page.details, page.overlay,
        page.noteLabel, page.noteEditor, page.editNote, page.saveNote, page.discardNote, page.readNotes, page.noteStatusLine};
    if (std::any_of(required.begin(), required.end(), [](HWND control) { return control == nullptr; })) {
        return false;
    }

    // 键盘辅助只挂在按钮、表格与编辑框上；复合控件自带键盘处理。
    const std::array<HWND, 13> navigable{page.create, page.open, page.replay, page.sampleDetails, page.memoryPayload,
        page.capture, page.list.hwnd(), page.details, page.noteEditor, page.editNote, page.saveNote, page.discardNote, page.readNotes};
    for (const HWND control : navigable) {
        if (!::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) {
            return false;
        }
    }

    // 悬停释义：一句话写清“做什么 + 前提或后果”。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) {
        ::SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(480));
    }
    SetControlTip(page, page.create, kNewTip);
    SetControlTip(page, page.open, kOpenTip);
    SetControlTip(page, page.replay, L"在“监控与事件”页查看所选采样的事件；需要先选中采样。");
    SetControlTip(page, page.sampleDetails, L"显示所选采样的时间、备注和编号；需要先选中采样。");
    SetControlTip(page, page.memoryPayload, L"查看或导出所选采样保存的内存数据，不会开始监控。");
    SetControlTip(page, page.capture, kCaptureTip);
    SetControlTip(page, page.noteEditor, L"备注先作为草稿保留，点“保存备注”后才写入项目。");
    SetControlTip(page, page.editNote, L"编辑所选采样的备注；有未保存的修改时继续编辑它。");
    SetControlTip(page, page.saveNote, L"把备注写入项目；保存失败时修改会保留，可以重试。");
    SetControlTip(page, page.discardNote, L"放弃未保存的备注修改，恢复为项目里保存的内容。");
    SetControlTip(page, page.readNotes, L"重新读取项目里保存的采样时间和备注，不会覆盖草稿。");
    Ui::SetWindowFontRecursive(hwnd);
    return true;
}

void PlaceProjectOverlay(ProjectPage& page)
{
    if (!page.overlay || !page.list.hwnd()) {
        return;
    }
    // 详情宿主可能把表格缩到左侧或上方，遮罩始终跟随表格的实际位置。
    RECT bounds{}; // 表格在页面客户区中的矩形。
    ::GetWindowRect(page.list.hwnd(), &bounds);
    ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&bounds), 2);
    ::SetWindowPos(page.overlay, HWND_TOP, bounds.left, bounds.top, (std::max)(1L, bounds.right - bounds.left),
        (std::max)(1L, bounds.bottom - bounds.top), SWP_NOACTIVATE);
}

void LayoutProjectPage(ProjectPage& page)
{
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    // 度量：页根四边 6px 只由这里负责；分区之间的留白（16px）大于区内行距（8px）。
    const int edge = Scale(6);         // 页根外边距。
    const int gap = Scale(8);          // 区内控件间距。
    const int row = Scale(28);         // 按钮与输入行高。
    const int titleHeight = Scale(24); // 分区标题行高。
    const int titleGap = Scale(4);     // 标题与区内内容的间距。
    const int sectionGap = Scale(16);  // 分区之间的留白。
    const int buttonWidth = Scale(120); // 动作按钮的首选宽度，窄窗自动换行。
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge); // 可用宽度。
    int top = edge; // 自上而下的当前位置。

    // 失败消息条：只在打开/新建项目失败时出现在最上方。
    if (page.messageBar && Ui::IsMessageBarShown(page.messageBar)) {
        const int barHeight = Ui::MessageBarPreferredHeight();
        ::MoveWindow(page.messageBar, edge, top, width, barHeight, TRUE);
        top += barHeight + gap;
    }

    // 项目分区：标题 + [新建项目][打开项目] + 当前项目说明（窄窗换到下一行）。
    page.sections[0] = SectionTitle{L"项目", RECT{edge, top, edge + width, top + titleHeight}, true};
    top += titleHeight + titleGap;
    const std::array<HWND, 2> projectActions{page.create, page.open};
    top += Ui::LayoutParameterActionsWithStatus(projectActions, page.projectSummary, edge, top, width,
        buttonWidth, row, gap) + sectionGap;

    // 采样分区：标题 + 采样动作 + 灰显原因状态行，下面是采样表与详情。
    page.sections[1] = SectionTitle{L"采样", RECT{edge, top, edge + width, top + titleHeight}, true};
    top += titleHeight + titleGap;
    const std::array<HWND, 4> sampleActions{page.replay, page.sampleDetails, page.memoryPayload, page.capture};
    top += Ui::LayoutParameterActionsWithStatus(sampleActions, page.sampleStatus, edge, top, width,
        buttonWidth, row, gap) + gap;

    // 备注分区按自然高度放在底部；剩余高度全部交给采样表与详情。
    const std::array<HWND, 4> noteActions{page.editNote, page.saveNote, page.discardNote, page.readNotes};
    const int noteActionsHeight = Ui::LayoutParameterActionsWithStatus(noteActions, page.noteStatusLine, edge, 0, width,
        buttonWidth, row, gap, false);
    const int editorHeight = Scale(64); // 备注框高度（约三行）。
    const int noteBlockHeight = titleHeight + titleGap + editorHeight + gap + noteActionsHeight;
    const int bottom = static_cast<int>(area.bottom) - edge; // 页面底边。
    const int listHeight = (std::max)(Scale(60), bottom - top - sectionGap - noteBlockHeight);
    if (page.detailHost) {
        page.detailHost->layout(RECT{edge, top, edge + width, top + listHeight});
    }
    PlaceProjectOverlay(page);

    // 备注分区：“备注”标题右侧是所属采样说明；备注框有最大宽度，不拉满超宽窗口。
    int noteTop = top + listHeight + sectionGap; // 备注分区顶部。
    const int noteTitleWidth = Scale(52);        // “备注”标题占用的宽度。
    page.sections[2] = SectionTitle{L"备注", RECT{edge, noteTop, edge + noteTitleWidth, noteTop + titleHeight}, false};
    ::MoveWindow(page.noteLabel, edge + noteTitleWidth, noteTop, (std::max)(1, width - noteTitleWidth), titleHeight, TRUE);
    noteTop += titleHeight + titleGap;
    ::MoveWindow(page.noteEditor, edge, noteTop, (std::min)(width, Scale(960)), editorHeight, TRUE);
    noteTop += editorHeight + gap;
    Ui::LayoutParameterActionsWithStatus(noteActions, page.noteStatusLine, edge, noteTop, width, buttonWidth, row, gap);

    // 分区标题由页面自绘，布局变化后整页重绘一次（子控件区域被 WS_CLIPCHILDREN 排除）。
    ::InvalidateRect(page.hwnd, nullptr, TRUE);
}

void PaintProjectSections(const ProjectPage& page, HDC dc)
{
    const HFONT font = SectionFont(); // 分区标题字体。
    for (const auto& section : page.sections) {
        if (section.text.empty() || section.rect.right <= section.rect.left) {
            continue;
        }
        Ui::DrawTextLine(dc, section.text, section.rect, Ui::AppTheme().textColor, font,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (!section.divider) {
            continue;
        }
        // 标题右侧画一条细分隔线，区分分区而不加外框。
        SIZE size{}; // 标题文字宽度。
        const HGDIOBJ previous = ::SelectObject(dc, font);
        ::GetTextExtentPoint32W(dc, section.text.c_str(), static_cast<int>(section.text.size()), &size);
        ::SelectObject(dc, previous);
        const LONG lineLeft = section.rect.left + size.cx + Scale(8); // 分隔线起点。
        const LONG lineY = (section.rect.top + section.rect.bottom) / 2; // 分隔线所在行。
        if (lineLeft >= section.rect.right) {
            continue;
        }
        RECT line{lineLeft, lineY, section.rect.right, lineY + 1};
        const HBRUSH brush = ::CreateSolidBrush(Ui::AppTheme().borderColor);
        ::FillRect(dc, &line, brush);
        ::DeleteObject(brush);
    }
}

void UpdateProjectSummary(ProjectPage& page)
{
    const auto& workspace = *page.workspace;
    std::wstring text; // 项目分区的一行说明。
    if (workspace.catalogBusy) {
        text = L"正在读取项目…";
    } else if (page.shownCatalog) {
        text = page.shownCatalog->manifestPath + L" · " + std::to_wstring(page.shownCatalog->choices.size()) + L" 个采样";
        if (page.shownCatalog->recoveredPrevious) {
            text += L" · 读取的是上次完整保存的版本";
        }
    } else if (!workspace.projectFailurePath.empty()) {
        text = std::wstring(workspace.projectFailureCreating ? L"未能新建：" : L"未能打开：") + workspace.projectFailurePath;
    } else {
        text = L"还没有打开项目";
    }
    if (text == page.summaryText) {
        return;
    }
    page.summaryText = text;
    ::SetWindowTextW(page.projectSummary, text.c_str());
    SetControlTip(page, page.projectSummary, text); // 路径过长被省略时悬停可看全文。
}

void UpdateProjectFailureBar(ProjectPage& page)
{
    if (!page.messageBar) {
        return;
    }
    const auto& workspace = *page.workspace;
    // 没有失败或正在重新读取时隐藏；清空记录，下一次失败（即使文案相同）会重新显示。
    if (workspace.projectFailure.empty() || workspace.catalogBusy) {
        page.shownFailure.clear();
        if (Ui::IsMessageBarShown(page.messageBar)) {
            Ui::HideMessageBar(page.messageBar);
        }
        return;
    }
    std::wstring text = workspace.projectFailure; // 失败原因与建议（内部码在末尾括号里）。
    if (!workspace.projectFailurePath.empty() && text.find(workspace.projectFailurePath) == std::wstring::npos) {
        text += L" · " + workspace.projectFailurePath;
    }
    if (text == page.shownFailure) {
        return; // 同一条失败已显示过；用户关闭后不再反复弹出。
    }
    page.shownFailure = text;
    Ui::MessageBarContent content; // 失败消息：可重试时给“重试”，否则给“重新选择”。
    content.level = Ui::MessageLevel::Error;
    content.text = text;
    content.actionCommandId = workspace.projectFailureCanRetry ? kRetryProject : kReselectProject;
    content.actionText = workspace.projectFailureCanRetry ? L"重试" : L"重新选择";
    content.closable = true;
    Ui::ShowMessageBar(page.messageBar, content);
}

void UpdateProjectOverlay(ProjectPage& page)
{
    if (!page.overlay) {
        return;
    }
    // next 用途：本次应显示的遮罩内容；与当前一致时不重设，避免闪烁。
    OverlayState next = OverlayState::Hidden;
    if (page.workspace->catalogBusy) {
        next = OverlayState::Loading;
    } else if (!page.shownCatalog) {
        next = OverlayState::NoProject;
    } else if (page.shownCatalog->choices.empty()) {
        next = OverlayState::NoSamples;
    }
    if (next == page.overlayState) {
        return;
    }
    page.overlayState = next;
    PlaceProjectOverlay(page);
    if (next == OverlayState::Loading) {
        Ui::SetLoadingOverlay(page.overlay, true, L"正在读取项目…", true);
    } else if (next == OverlayState::NoProject) {
        Ui::OverlayEmptyState empty; // 未打开项目：给出新建与打开两个出路。
        empty.message = L"还没有打开项目";
        empty.detail = L"新建一个项目来保存监控结果，或打开已有项目查看以前的采样。";
        empty.actions = {{kNew, L"新建项目", kNewTip}, {kOpen, L"打开项目", kOpenTip}};
        Ui::ShowLoadingOverlayEmptyState(page.overlay, empty);
    } else if (next == OverlayState::NoSamples) {
        Ui::OverlayEmptyState empty; // 项目里没有采样：给出“开始监控…”。
        empty.message = L"该项目还没有采样";
        empty.detail = L"开始一次监控后，结果会保存为这个项目的采样。";
        empty.actions = {{kCapture, L"开始监控…", kCaptureTip}};
        Ui::ShowLoadingOverlayEmptyState(page.overlay, empty);
    } else {
        Ui::SetLoadingOverlay(page.overlay, false);
    }
}

} // namespace Ksword::Features::BehaviorAnalysis::project_page
