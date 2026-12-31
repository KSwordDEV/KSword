// 行为分析“行为规则”页：规则表（名称 / 类别 / 来源 / 状态）+ 右侧字段详情，
// 选中规则后可编辑条件，应用前确认，支持恢复默认、选择/导出规则文件和查看原文（高级）。
// 本文件负责窗口过程、布局、表格与详情、右键与“更多”菜单，以及 ShowBehaviorAnalysisRule；
// 文件事务与命令见 BehaviorRulesPageCommands.cpp，后台数据见 BehaviorRulesCatalog.cpp。

#include "BehaviorRulesPageState.h"
#include "BehaviorAnalysisPage.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Core/PathUtils.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/FilterBar.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace behavior_rules {
namespace {

using Ui::Scale;

// 页面键盘辅助：Tab 在页内控件间移动；回车在规则表上编辑条件，在按钮上点击按钮；原文编辑框保留回车换行。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    const auto& page = *reinterpret_cast<const RulesPage*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000)) {
        const HWND next = ::GetNextDlgTabItem(page.hwnd, hwnd, (::GetKeyState(VK_SHIFT) & 0x8000) != 0);
        if (next) {
            ::SetFocus(next);
        }
        return 0;
    }
    const bool multiline = hwnd == page.editor; // 原文编辑框需要回车换行。
    if (message == WM_KEYDOWN && wp == VK_RETURN && !multiline) {
        if (!(lp & (1LL << 30))) {
            if (hwnd == page.list.hwnd()) {
                ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(kEditCondition, BN_CLICKED), 0);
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

// 移动控件，宽高至少 1 像素。调用：Move(child, x, y, w, h)。
void Move(HWND child, int x, int y, int width, int height)
{
    ::MoveWindow(child, x, y, (std::max)(1, width), (std::max)(1, height), TRUE);
}

// 登记或替换某个控件的悬停提示（先删后加，文字由提示控件复制保存）。
void SetTip(const RulesPage& page, HWND control, const std::wstring& text)
{
    if (!page.tooltip || !control) {
        return;
    }
    TOOLINFOW tool{}; // 以控件句柄为编号的提示工具。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    ::SendMessageW(page.tooltip, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    if (text.empty()) {
        return;
    }
    std::wstring copy = text; // TOOLINFOW 需要可写指针。
    tool.lpszText = copy.data();
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// 选中条目在当前可见行中的位置并滚动过去；条目不可见返回 false。
// 调用：SelectBackingRow(page, index)；index 为条目下标。
bool SelectBackingRow(RulesPage& page, std::size_t index)
{
    const auto& visible = page.list.visibleIndexes();
    const auto found = std::find(visible.begin(), visible.end(), index);
    if (found == visible.end()) {
        return false;
    }
    const int position = static_cast<int>(found - visible.begin()); // 显示行号。
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_SetItemState(page.list.hwnd(), position, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_EnsureVisible(page.list.hwnd(), position, FALSE);
    return true;
}

// 按筛选框文字重新计算可见行。调用：ApplyRuleFilter(page)。
void ApplyRuleFilter(RulesPage& page)
{
    const std::wstring query = Ui::GetFilterBarText(page.filter); // 筛选文字（已去掉首尾空白）。
    if (query.empty()) {
        page.list.resetVisibleIndexes();
    } else {
        page.list.setVisibleIndexes(Ui::VirtualListView::FilterRowIndexes(page.list.rows(), query,
            Ui::GetFilterBarRegexEnabled(page.filter)));
    }
    ::InvalidateRect(page.list.hwnd(), nullptr, FALSE);
}

// 筛选文字变化：保留当前选中的规则（若仍可见），刷新详情与按钮。
void OnFilterChanged(RulesPage& page)
{
    const auto* selected = SelectedRule(page);
    const std::wstring key = selected ? selected->key : std::wstring(); // 筛选前选中的行键。
    ApplyRuleFilter(page);
    if (!key.empty()) {
        for (std::size_t index = 0; index < page.entries.size(); ++index) {
            if (page.entries[index].key == key) {
                SelectBackingRow(page, index);
                break;
            }
        }
    }
    UpdateRuleDetails(page, false);
    UpdateRuleControls(page);
}

// 把遮罩移到规则表当前位置。调用：PlaceRulesOverlay(page)。
void PlaceRulesOverlay(RulesPage& page)
{
    if (!page.overlay || !page.list.hwnd()) {
        return;
    }
    RECT bounds{}; // 表格在页面客户区中的矩形。
    ::GetWindowRect(page.list.hwnd(), &bounds);
    ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&bounds), 2);
    ::SetWindowPos(page.overlay, HWND_TOP, bounds.left, bounds.top, (std::max)(1L, bounds.right - bounds.left),
        (std::max)(1L, bounds.bottom - bounds.top), SWP_NOACTIVATE);
}

// “编辑条件”当前是否可用；不可用时 reason 写原因。调用：CanEditCondition(page, &reason)。
bool CanEditCondition(const RulesPage& page, std::wstring* reason)
{
    const auto fail = [reason](const std::wstring& text) {
        if (reason) {
            *reason = text;
        }
        return false;
    };
    const auto* entry = SelectedRule(page);
    if (page.retiring) {
        return fail(L"页面正在关闭");
    }
    if (!page.task || page.task->running()) {
        return fail(L"正在处理规则文件");
    }
    if (page.rawView) {
        return fail(L"正在查看原文，可直接在原文中修改");
    }
    if (!entry) {
        return fail(L"未选中规则");
    }
    if (!entry->editable) {
        return fail(entry->lockedReason);
    }
    return true;
}

// 规则表右键菜单：编辑条件、复制规则 ID；不可用项写明原因。
void ShowRuleContextMenu(RulesPage& page, LPARAM lp)
{
    const HWND list = page.list.hwnd();
    POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 菜单弹出位置（屏幕坐标）。
    if (lp == static_cast<LPARAM>(-1)) {
        // 键盘触发：菜单出现在选中行下方。
        RECT itemRect{};
        const int selectedRow = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        if (selectedRow < 0 || !ListView_GetItemRect(list, selectedRow, &itemRect, LVIR_BOUNDS)) {
            itemRect = RECT{0, 0, 0, 0};
        }
        point = POINT{itemRect.left + Scale(8), itemRect.bottom};
        ::ClientToScreen(list, &point);
    } else {
        // 鼠标触发：先选中右键所在行。
        LVHITTESTINFO hit{};
        hit.pt = point;
        ::ScreenToClient(list, &hit.pt);
        if (ListView_HitTest(list, &hit) >= 0) {
            ListView_SetItemState(list, hit.iItem, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    std::wstring editReason; // “编辑条件…”不可用的原因。
    const bool canEdit = CanEditCondition(page, &editReason);
    const bool hasRule = SelectedRule(page) != nullptr;
    std::vector<Ui::PopupMenuItem> items;
    items.push_back(Ui::MakeMenuItem(kEditCondition, L"编辑条件…", canEdit, editReason));
    items.push_back(Ui::MakeMenuItem(kCopyRuleId, L"复制规则 ID", hasRule, L"未选中规则"));
    const UINT command = Ui::ShowPopupMenuForCommand(page.hwnd, point, items);
    if (command != 0) {
        ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(command, BN_CLICKED), 0);
    }
}

// “更多…”菜单：查看原文、选择 / 导出规则文件、支持清单；不可用项写明原因。
void ShowMoreMenu(RulesPage& page)
{
    RECT button{}; // “更多…”按钮的屏幕位置，菜单出现在它下方。
    ::GetWindowRect(page.more, &button);
    const POINT point{button.left, button.bottom};
    const bool idle = !page.retiring && page.task && !page.task->running(); // 后台槽空闲。
    const std::wstring busy = L"正在处理规则文件";
    std::vector<Ui::PopupMenuItem> items;
    items.push_back(Ui::MakeMenuItem(kToggleRaw, page.rawView ? L"返回规则表" : L"查看原文（高级）", idle, busy));
    Ui::PopupMenuItem separator;
    separator.separator = true;
    items.push_back(separator);
    items.push_back(Ui::MakeMenuItem(kChooseRulesFile, L"选择规则文件…", idle, busy));
    const bool canExport = idle && page.baselineKnown && page.baselineExists; // 规则文件存在且已读到。
    items.push_back(Ui::MakeMenuItem(kExportRules, L"导出当前规则…", canExport, idle ? std::wstring(L"规则文件不存在或无法读取") : busy));
    items.push_back(Ui::MakeMenuItem(kExportDraft, L"导出草稿…", idle && page.draftDirty, idle ? std::wstring(L"没有未应用的修改") : busy));
    items.push_back(separator);
    items.push_back(Ui::MakeMenuItem(kChooseSupport, L"选择支持清单…", idle && page.usesSupportCatalog,
        idle ? std::wstring(L"当前规则文件不需要支持清单") : busy));
    const UINT command = Ui::ShowPopupMenuForCommand(page.hwnd, point, items);
    if (command != 0) {
        ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(command, BN_CLICKED), 0);
    }
}

// 复制选中规则的 ID。调用：CopyRuleId(page)。
void CopyRuleId(RulesPage& page)
{
    const auto* entry = SelectedRule(page);
    if (!entry) {
        return;
    }
    if (!Ui::CopyTextToClipboard(page.hwnd, ks::r3::process::Utf8ToWide(entry->ruleId), L"行为规则 ID")) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"复制失败，剪贴板可能被其它程序占用，请重试。");
    }
}

// 分发按钮、遮罩、消息条与菜单命令。调用：HandleRulesCommand(page, LOWORD(wp))。
void HandleRulesCommand(RulesPage& page, int command)
{
    switch (command) {
    case kReload:
        ReloadRules(page, true);
        break;
    case kEditCondition:
        EditSelectedRuleCondition(page);
        break;
    case kApply:
        ApplyRules(page);
        break;
    case kDiscard:
        DiscardRuleDraft(page);
        break;
    case kRestore:
        RequestRestoreDefault(page);
        break;
    case kMore:
        ShowMoreMenu(page);
        break;
    case kChooseRulesFile:
        ChooseRulesFile(page);
        break;
    case kExportRules:
        ExportRules(page, false);
        break;
    case kExportDraft:
        ExportRules(page, true);
        break;
    case kToggleRaw:
        SetRawView(page, !page.rawView);
        break;
    case kChooseSupport:
        ChooseSupportCatalog(page);
        break;
    case kCopyRuleId:
        CopyRuleId(page);
        break;
    default:
        break;
    }
}

// 创建页面全部子控件与悬停释义。调用：CreateRulesControls(page)；失败返回 false。
bool CreateRulesControls(RulesPage& page)
{
    const HWND hwnd = page.hwnd;
    // 规则文件位置：与监控使用的正式加载器相同，exe 同目录 profiles\behavior_analysis_api_rules.json。
    const auto directory = Core::ModuleDirectory();
    if (directory.empty()) {
        return false;
    }
    page.profilePath = (std::filesystem::path(directory) / Ksword::BehaviorAnalysis::Rules::ApiPresetProfilePath)
        .make_preferred().wstring();
    page.defaultPath = DefaultRulesPath(page.profilePath);

    // 创建顺序即 Tab 顺序：消息条 → 动作 → 筛选 → 规则表 → 详情 → 原文。
    page.messageBar = Ui::CreateMessageBar(hwnd, kMessageBar, 0, 0, 1, Ui::MessageBarPreferredHeight());
    page.summary = Ui::CreateText(hwnd, kSummary, L"", 0, 0, 1, 1);
    if (page.summary) {
        const LONG_PTR style = ::GetWindowLongPtrW(page.summary, GWL_STYLE); // 路径省略、垂直居中、可悬停。
        ::SetWindowLongPtrW(page.summary, GWL_STYLE, style | SS_PATHELLIPSIS | SS_CENTERIMAGE | SS_NOTIFY);
    }
    page.reload = Ui::CreateButton(hwnd, kReload, L"重新读取", 0, 0, 1, 1);
    page.editCondition = Ui::CreateButton(hwnd, kEditCondition, L"编辑条件…", 0, 0, 1, 1);
    page.apply = Ui::CreateButton(hwnd, kApply, L"应用修改", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.discard = Ui::CreateButton(hwnd, kDiscard, L"放弃修改", 0, 0, 1, 1);
    page.restore = Ui::CreateButton(hwnd, kRestore, L"恢复默认", 0, 0, 1, 1);
    page.more = Ui::CreateButton(hwnd, kMore, L"更多…", 0, 0, 1, 1);
    page.statusLine = Ui::CreateParameterStatusLine(hwnd, kStatusLine);
    page.filter = Ui::CreateFilterBar(hwnd, kFilter, L"筛选规则名称、类别、来源或状态", 0, 0, 1, 1);

    // 规则表：表格操作条为 None，动作都在上方动作栏与右键菜单。
    if (!page.list.create(hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER)) {
        return false;
    }
    if (!page.list.addColumns({{0, 300, LVCFMT_LEFT, L"名称"}, {1, 130, LVCFMT_LEFT, L"类别"},
        {2, 130, LVCFMT_LEFT, L"来源"}, {3, 120, LVCFMT_LEFT, L"状态"}})) {
        return false;
    }
    page.overlay = Ui::CreateLoadingOverlay(hwnd, kOverlay, RECT{0, 0, 1, 1});
    page.fields = Ui::CreateFieldListView(hwnd, kFields, 0, 0, 1, 1);
    if (page.fields) {
        Ui::SetFieldListEmptyText(page.fields, L"选择一条规则查看详情");
    }
    // 草稿原文：规则表视图下隐藏；“查看原文（高级）”时显示并可直接编辑。
    page.editor = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP |
        ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN, 0, 0, 1, 1, hwnd,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kRawEditor)), ::GetModuleHandleW(nullptr), nullptr);
    if (page.editor) {
        ::SendMessageW(page.editor, EM_SETLIMITTEXT, kProfileBytes, 0);
        Ui::AttachTextFindSupport(page.editor); // Ctrl+F 查找、Ctrl+H 替换。
    }

    // required 用途：任一必需控件失败都不交付半个页面。
    const std::array<HWND, 14> required{page.messageBar, page.summary, page.reload, page.editCondition, page.apply,
        page.discard, page.restore, page.more, page.statusLine, page.filter, page.overlay, page.fields, page.editor,
        page.list.hwnd()};
    if (std::any_of(required.begin(), required.end(), [](HWND control) { return control == nullptr; })) {
        return false;
    }
    const std::array<HWND, 8> navigable{page.reload, page.editCondition, page.apply, page.discard, page.restore,
        page.more, page.list.hwnd(), page.editor};
    for (const HWND control : navigable) {
        if (!::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) {
            return false;
        }
    }
    // 字段视图内部的列表也参与 Tab 遍历。
    if (const HWND fieldList = Ui::FieldListListView(page.fields)) {
        ::SetWindowSubclass(fieldList, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page));
    }

    // 悬停释义：一句话写清“做什么 + 前提或后果”。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) {
        ::SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(480));
    }
    SetTip(page, page.reload, L"重新读取规则文件和来源规则包；未应用的修改会保留。");
    SetTip(page, page.editCondition, L"在多行编辑器中修改所选规则的条件；应用后才生效。");
    SetTip(page, page.apply, L"检查草稿后写入规则文件；之后开始的监控使用新规则。");
    SetTip(page, page.discard, L"放弃所有未应用的修改，恢复为规则文件中的内容。");
    SetTip(page, page.more, L"查看原文、选择或导出规则文件。");
    Ui::SetWindowFontRecursive(hwnd);
    return true;
}

// 行为规则页窗口过程。
LRESULT CALLBACK RulesProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<RulesPage*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto owned = std::make_unique<RulesPage>();
        owned->hwnd = hwnd;
        page = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) {
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
    switch (message) {
    case WM_CREATE:
        if (!CreateRulesControls(*page)) {
            return -1;
        }
        page->task = std::make_unique<Ui::AsyncSnapshotTask<RuleCatalog>>(hwnd, kRulesLoaded);
        LayoutRulesPage(*page);
        ReloadRules(*page, true);
        return 0;
    case kRulesLoaded:
        page->task->consume(hwnd, wp, lp);
        UpdateRuleControls(*page);
        return 0;
    case WM_SIZE:
        LayoutRulesPage(*page);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == kMessageBar && HIWORD(wp) == Ui::kMessageBarVisibilityChanged) {
            LayoutRulesPage(*page);
            return 0;
        }
        if (LOWORD(wp) == kFilter && HIWORD(wp) == EN_CHANGE) {
            OnFilterChanged(*page);
            return 0;
        }
        if (LOWORD(wp) == kRawEditor && HIWORD(wp) == EN_CHANGE) {
            HandleRuleEditorChange(*page);
            return 0;
        }
        if (HIWORD(wp) != BN_CLICKED || page->retiring) {
            break;
        }
        HandleRulesCommand(*page, LOWORD(wp));
        return 0;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp);
        LRESULT result = 0;
        if (page->list.handleNotify(*notice, result)) {
            return result;
        }
        if (notice->hwndFrom == page->list.hwnd()) {
            if (notice->code == LVN_ITEMCHANGED) {
                UpdateRuleDetails(*page, false);
                UpdateRuleControls(*page);
            } else if (notice->code == NM_DBLCLK) {
                // 双击可编辑的规则即编辑条件；不可编辑时状态行已写明原因。
                if (CanEditCondition(*page, nullptr)) {
                    EditSelectedRuleCondition(*page);
                }
                return 0;
            }
        }
        break;
    }
    case WM_CONTEXTMENU:
        if (reinterpret_cast<HWND>(wp) == page->list.hwnd() && !page->retiring) {
            ShowRuleContextMenu(*page, lp);
            return 0;
        }
        break;
    case WM_DRAWITEM: {
        const auto& item = *reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (item.hwndItem == page->apply) {
            Ui::DrawThemedButton(item);
            return TRUE;
        }
        break;
    }
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        // 原文编辑框使用不透明面板底色，深浅主题下都可读。
        if (reinterpret_cast<HWND>(lp) == page->editor) {
            ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
            ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
            return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
        }
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        UpdateRuleControls(*page);
        return page->task && page->task->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return page->task && page->task->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        UpdateRuleControls(*page);
        return 0;
    case WM_NCDESTROY:
        page->task.reset();
        if (page->tooltip) {
            ::DestroyWindow(page->tooltip);
        }
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace

std::optional<std::size_t> SelectedRuleIndex(const RulesPage& page)
{
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED); // 选中的显示行。
    const auto& visible = page.list.visibleIndexes();
    if (selected < 0 || static_cast<std::size_t>(selected) >= visible.size()) {
        return std::nullopt;
    }
    const std::size_t index = visible[static_cast<std::size_t>(selected)];
    if (index >= page.entries.size()) {
        return std::nullopt;
    }
    return index;
}

const RuleEntry* SelectedRule(const RulesPage& page)
{
    const auto index = SelectedRuleIndex(page);
    return index ? &page.entries[*index] : nullptr;
}

void ReinstallRuleRows(RulesPage& page, const std::wstring& selectKey)
{
    std::vector<Ui::VirtualListRow> rows; // 与条目一一对应的表格行。
    rows.reserve(page.entries.size());
    for (const auto& entry : page.entries) {
        const bool pending = page.pendingEdits.count(entry.key) != 0; // 条件已改但未应用。
        Ui::VirtualListRow row;
        row.stableKey = entry.key;
        row.cells = {entry.name, entry.category, entry.source, pending ? std::wstring(L"已修改，未应用") : entry.state};
        rows.push_back(std::move(row));
    }
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    page.list.setRows(std::move(rows));
    ApplyRuleFilter(page);
    if (!selectKey.empty()) {
        for (std::size_t index = 0; index < page.entries.size(); ++index) {
            if (page.entries[index].key == selectKey) {
                SelectBackingRow(page, index);
                break;
            }
        }
    }
}

bool SelectRuleById(RulesPage& page, const std::string& ruleId)
{
    // 先找条目：规则 ID 或原规则 ID 完全一致。
    std::size_t target = page.entries.size(); // 找到的条目下标。
    for (std::size_t index = 0; index < page.entries.size() && target == page.entries.size(); ++index) {
        const auto& ids = page.entries[index].ids;
        if (std::find(ids.begin(), ids.end(), ruleId) != ids.end()) {
            target = index;
        }
    }
    if (target == page.entries.size()) {
        return false;
    }
    SetRawView(page, false);
    if (!SelectBackingRow(page, target)) {
        // 被筛选隐藏：清除筛选后再选。
        Ui::SetFilterBarText(page.filter, L"", false);
        ApplyRuleFilter(page);
        if (!SelectBackingRow(page, target)) {
            return false;
        }
    }
    UpdateRuleDetails(page, true);
    UpdateRuleControls(page);
    ::SetFocus(page.list.hwnd());
    return true;
}

void UpdateRuleDetails(RulesPage& page, bool force)
{
    const auto index = SelectedRuleIndex(page);
    const std::wstring key = index ? page.entries[*index].key : std::wstring(); // 当前选中的行键。
    if (!force && key == page.shownKey && page.shownRevision == page.editRevision) {
        return;
    }
    page.shownKey = key;
    page.shownRevision = page.editRevision;
    if (!index) {
        Ui::SetFieldListGroups(page.fields, {});
        return;
    }
    auto groups = page.entries[*index].fields; // 详情字段副本，下面补上未应用的修改。
    const auto pending = page.pendingEdits.find(key);
    if (pending != page.pendingEdits.end()) {
        for (auto& group : groups) {
            if (group.title == L"规则") {
                Ui::FieldEntry state; // 状态改为“已修改，未应用”。
                state.name = L"状态";
                state.value = L"已修改，未应用（点“应用修改”后生效）";
                group.fields.insert(group.fields.begin(), std::move(state));
            } else if (group.title == L"条件") {
                Ui::FieldEntry modified; // 修改后的条件。
                modified.name = L"修改后的条件";
                modified.value = pending->second;
                group.fields.push_back(std::move(modified));
            }
        }
    }
    Ui::SetFieldListGroups(page.fields, std::move(groups));
}

void UpdateRuleControls(RulesPage& page)
{
    const bool idle = !page.retiring && page.task && !page.task->running(); // 后台槽空闲。
    std::wstring editReason; // “编辑条件…”不可用的原因。
    const bool canEdit = CanEditCondition(page, &editReason);
    ::EnableWindow(page.reload, idle);
    ::EnableWindow(page.editCondition, canEdit);
    ::EnableWindow(page.apply, idle && page.draftDirty);
    ::EnableWindow(page.discard, idle && page.draftDirty);
    ::EnableWindow(page.restore, idle && page.defaultExists);
    ::EnableWindow(page.more, idle);
    ::SendMessageW(page.editor, EM_SETREADONLY, !idle, 0); // 文件事务进行中冻结草稿，查找/替换也不能改写。

    // 状态行：进行中 > 原文视图 > 未应用修改 > 编辑条件不可用的原因 > 操作提示。
    if (page.retiring) {
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Blocked, L"页面正在关闭");
    } else if (!idle) {
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Running,
            page.loading ? L"正在读取规则…" : L"正在处理规则文件…");
    } else if (page.rawView) {
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Hint, page.draftDirty ?
            L"原文已修改，尚未应用；规则表仍显示规则文件中的内容" : L"正在查看原文；修改后点“应用修改”写入规则文件");
    } else if (page.draftDirty) {
        const std::wstring text = !page.pendingEdits.empty() && !page.rawEdited ?
            L"有 " + std::to_wstring(page.pendingEdits.size()) + L" 条规则的条件已修改，尚未应用" :
            std::wstring(L"草稿已修改，尚未应用");
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Hint, text);
    } else if (!canEdit) {
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Blocked,
            editReason == L"未选中规则" ? std::wstring(L"选中一条规则后可以编辑条件") : editReason);
    } else {
        Ui::SetParameterStatus(page.statusLine, Ui::ParameterStatusKind::Hint, L"双击规则或点“编辑条件…”修改条件");
    }
    // “恢复默认”灰显时在悬停提示里写明原因；文字不变时不重设提示。
    const std::wstring restoreTip = page.defaultExists ? std::wstring(L"用出厂默认规则覆盖规则文件；会先请你确认。") :
        L"找不到出厂默认副本，无法恢复：" + page.defaultPath;
    if (restoreTip != page.restoreTip) {
        page.restoreTip = restoreTip;
        SetTip(page, page.restore, restoreTip);
    }
}

void UpdateRulesSummary(RulesPage& page)
{
    std::wstring text = L"规则文件：" + page.profilePath; // 一行摘要：路径在前，便于确认改的是哪个文件。
    if (page.loading && page.entries.empty()) {
        text += L" · 正在读取…";
    } else if (!page.loadProblem.empty()) {
        text += L" · " + page.loadProblem;
    } else if (!page.fileSummary.empty()) {
        text += L" · " + page.fileSummary;
    }
    if (!page.sourceNote.empty()) {
        text += L" · " + page.sourceNote;
    }
    if (text == page.summaryText) {
        return;
    }
    page.summaryText = text;
    ::SetWindowTextW(page.summary, text.c_str());
    SetTip(page, page.summary, text);
}

void UpdateRulesOverlay(RulesPage& page)
{
    if (!page.overlay) {
        return;
    }
    // next 用途：本次应显示的遮罩；只有规则表为空时才遮住表格。
    RulesOverlayState next = RulesOverlayState::Hidden;
    std::wstring detail; // 失败或空态的说明，用于判断是否需要重设。
    if (!page.rawView && page.entries.empty()) {
        if (page.loading) {
            next = RulesOverlayState::Loading;
        } else if (!page.loadProblem.empty()) {
            next = RulesOverlayState::Failed;
            detail = page.loadProblem + L"\n" + page.loadAdvice;
        } else if (page.rulesValid) {
            next = RulesOverlayState::Empty;
        }
    }
    detail += page.defaultExists ? L"\n1" : L"\n0"; // 默认副本是否存在会改变按钮。
    if (next == page.overlayState && detail == page.overlayDetail) {
        return;
    }
    page.overlayState = next;
    page.overlayDetail = detail;
    PlaceRulesOverlay(page);
    if (next == RulesOverlayState::Loading) {
        Ui::SetLoadingOverlay(page.overlay, true, L"正在读取规则…", true);
    } else if (next == RulesOverlayState::Failed) {
        Ui::OverlayEmptyState state; // 读取失败：写明原因，并给出重新读取 / 选择文件 / 查看原文 / 恢复默认。
        state.error = true;
        state.message = page.loadProblem;
        state.detail = page.loadAdvice;
        // 内容有误：先给“查看原文”；读不到文件：先给“选择规则文件”。第二个按钮优先“恢复默认”。
        if (page.parseError) {
            state.actions.push_back({kToggleRaw, L"查看原文", L"在原文中修改规则文件的错误，改好后点“应用修改”。"});
        } else {
            state.actions.push_back({kChooseRulesFile, L"选择规则文件", L"选择一份规则文件载入草稿，应用后写回规则文件位置。"});
        }
        if (page.defaultExists) {
            state.actions.push_back({kRestore, L"恢复默认", L"用出厂默认规则覆盖规则文件；会先请你确认。"});
        } else if (page.parseError) {
            state.actions.push_back({kChooseRulesFile, L"选择规则文件", L"选择一份规则文件载入草稿，应用后写回规则文件位置。"});
        } else {
            state.actions.push_back({kReload, L"重新读取", L"再读一次规则文件。"});
        }
        Ui::ShowLoadingOverlayEmptyState(page.overlay, state);
    } else if (next == RulesOverlayState::Empty) {
        Ui::OverlayEmptyState state; // 规则文件里没有规则。
        state.message = L"规则文件里没有规则";
        state.detail = L"可以选择一份规则文件，或恢复默认规则。";
        state.actions.push_back({kChooseRulesFile, L"选择规则文件", L"选择一份规则文件载入草稿，应用后写回规则文件位置。"});
        if (page.defaultExists) {
            state.actions.push_back({kRestore, L"恢复默认", L"用出厂默认规则覆盖规则文件；会先请你确认。"});
        }
        Ui::ShowLoadingOverlayEmptyState(page.overlay, state);
    } else {
        Ui::SetLoadingOverlay(page.overlay, false);
    }
}

void LayoutRulesPage(RulesPage& page)
{
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int edge = Scale(6); // 页根四边外边距，只由这里负责。
    const int gap = Scale(8);  // 控件间距。
    const int row = Scale(28); // 行高。
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge); // 可用宽度。
    int top = edge; // 自上而下的当前位置。
    if (page.messageBar && Ui::IsMessageBarShown(page.messageBar)) {
        const int barHeight = Ui::MessageBarPreferredHeight();
        Move(page.messageBar, edge, top, width, barHeight);
        top += barHeight + gap;
    }
    // 规则文件摘要一行；路径过长时中间省略，悬停看全文。
    Move(page.summary, edge, top, width, row);
    top += row + gap;
    // 动作栏：窄窗自动换行，状态行跟在最后一行右侧或另起一行。
    const std::array<HWND, 6> actions{page.reload, page.editCondition, page.apply, page.discard, page.restore, page.more};
    top += Ui::LayoutParameterActionsWithStatus(actions, page.statusLine, edge, top, width, Scale(112), row, gap) + gap;

    // 原文视图：编辑框占满下方；规则表视图：筛选框 + 规则表 + 详情。
    ::ShowWindow(page.editor, page.rawView ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.filter, page.rawView ? SW_HIDE : SW_SHOW);
    ::ShowWindow(page.list.hwnd(), page.rawView ? SW_HIDE : SW_SHOW);
    ::ShowWindow(page.fields, page.rawView ? SW_HIDE : SW_SHOW);
    const int bottom = static_cast<int>(area.bottom) - edge; // 页面底边。
    if (page.rawView) {
        Move(page.editor, edge, top, width, bottom - top);
        return;
    }
    Move(page.filter, edge, top, (std::min)(width, Scale(420)), row); // 筛选框有最大宽度。
    top += row + gap;
    const int height = (std::max)(1, bottom - top); // 表格与详情可用高度。
    if (width >= Scale(760)) {
        // 宽窗：规则表在左，详情在右。
        const int listWidth = width * 58 / 100;
        Move(page.list.hwnd(), edge, top, listWidth, height);
        Move(page.fields, edge + listWidth + gap, top, width - listWidth - gap, height);
    } else {
        // 窄窗：规则表在上，详情在下。
        const int listHeight = (std::max)(1, (height - gap) * 55 / 100);
        Move(page.list.hwnd(), edge, top, width, listHeight);
        Move(page.fields, edge, top + listHeight + gap, width, height - listHeight - gap);
    }
    PlaceRulesOverlay(page);
}

void SetRawView(RulesPage& page, bool raw)
{
    if (page.rawView == raw) {
        return;
    }
    page.rawView = raw;
    LayoutRulesPage(page);
    UpdateRulesOverlay(page);
    UpdateRuleControls(page);
    ::SetFocus(raw ? page.editor : page.list.hwnd());
}

void ShowRulesMessage(RulesPage& page, Ui::MessageLevel level, const std::wstring& text, int actionId, const std::wstring& actionText)
{
    Ui::MessageBarContent content; // 一条操作结果。
    content.level = level;
    content.text = text;
    content.actionCommandId = actionId;
    content.actionText = actionText;
    content.closable = true;
    Ui::ShowMessageBar(page.messageBar, content);
}

} // namespace behavior_rules

HWND CreateBehaviorAnalysisRulesPage(HWND parent, const RECT& bounds)
{
    WNDCLASSW type{};
    type.lpfnWndProc = behavior_rules::RulesProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = behavior_rules::kRulesPageClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return nullptr;
    }
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, behavior_rules::kRulesPageClass, L"行为规则", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, nullptr);
}

bool ShowBehaviorAnalysisRule(HWND rulesPage, const std::string& ruleId)
{
    // 先核对窗口确实是行为规则页，再取页面状态；不对任意窗口的 GWLP_USERDATA 强转。
    if (ruleId.empty() || !::IsWindow(rulesPage)) {
        return false;
    }
    wchar_t className[64] = {}; // 窗口类名。
    if (::GetClassNameW(rulesPage, className, static_cast<int>(std::size(className))) == 0 ||
        ::lstrcmpW(className, behavior_rules::kRulesPageClass) != 0) {
        return false;
    }
    auto* page = reinterpret_cast<behavior_rules::RulesPage*>(::GetWindowLongPtrW(rulesPage, GWLP_USERDATA));
    if (!page || page->hwnd != rulesPage || page->retiring) {
        return false;
    }
    if (behavior_rules::SelectRuleById(*page, ruleId)) {
        return true;
    }
    // 规则还在读取：记下请求，读取完成后再定位（找不到时页面消息条会说明）。
    if (page->loading) {
        page->pendingShowRule = ruleId;
        return true;
    }
    return false;
}

} // namespace Ksword::Features::BehaviorAnalysis
