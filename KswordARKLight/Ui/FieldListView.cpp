#include "FieldListView.h"

#include "Controls.h"
#include "Dpi.h"
#include "EntityNavigation.h"
#include "ExportUtil.h"
#include "ListViewUtil.h"
#include "MenuUtil.h"
#include "VirtualListView.h" // 搜索字段时复用列表筛选框的同一匹配规则（不区分大小写 / 正则）。

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <climits>
#include <map>
#include <memory>
#include <utility>

namespace Ksword::Ui {
namespace {

// kFieldListClass 是字段视图容器的窗口类名。
constexpr wchar_t kFieldListClass[] = L"KswordARKLight.FieldListView";
// kListId 是内部列表控件编号。
constexpr int kListId = 1;
// 右键菜单命令编号。
constexpr UINT kCopyValueMenuId = 1;
constexpr UINT kCopyPairMenuId = 2;
constexpr UINT kCopyAllMenuId = 3;
constexpr UINT kNavigateMenuId = 4;

// FieldListCreateParams 是传给 WM_NCCREATE 的创建参数。
struct FieldListCreateParams {
    int id = 0; // 控件 ID。
};

// FieldRowRef 记录列表中每一行对应哪一组的哪一个字段（作为 LVITEM 的 lParam 下标）。
struct FieldRowRef {
    std::size_t group = 0; // 分组下标。
    std::size_t field = 0; // 组内字段下标。
};

// FieldListState 是字段视图实例状态，WM_NCCREATE 分配、WM_NCDESTROY 释放。
struct FieldListState {
    HWND hwnd = nullptr;                          // 容器自身。
    HWND list = nullptr;                          // 内部列表控件。
    int notifyId = 0;                             // 控件 ID。
    std::vector<FieldGroup> groups;               // 当前全部字段（复制与导出的唯一来源）。
    std::vector<FieldRowRef> rows;                // 列表行到字段的映射。
    bool groupView = false;                       // 当前是否启用了分组显示。
    std::wstring emptyText = L"暂无字段";         // 空列表时中央显示的文字。
    std::map<std::wstring, bool> collapsedByTitle; // 用户折叠/展开过的分组状态（按标题记忆）。
    std::wstring infoTipBuffer;                   // 悬停提示文字缓冲。
    std::wstring filterQuery;                     // 当前搜索文字；空表示显示全部字段。
    bool filterRegex = false;                     // 搜索文字是否按正则表达式匹配。
    bool filteredView = false;                    // 列表当前是否是搜索结果（此时分组全部展开，不记忆折叠状态）。
};

// StateFromWindow 取出容器状态。
FieldListState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<FieldListState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// DisplayValue 把多行值压成一行显示：换行改为“ ↵ ”，制表符改为空格。
std::wstring DisplayValue(const std::wstring& value)
{
    std::wstring text;              // 单行显示文本。
    text.reserve(value.size());
    for (std::size_t index = 0; index < value.size(); ++index) {
        const wchar_t ch = value[index];
        if (ch == L'\r') {
            continue;
        }
        if (ch == L'\n') {
            text += L" \x21B5 ";
        } else if (ch == L'\t') {
            text.push_back(L' ');
        } else {
            text.push_back(ch);
        }
    }
    return text;
}

// CopyValueOf 返回某字段复制时使用的值。
const std::wstring& CopyValueOf(const FieldEntry& entry)
{
    return entry.copyValue.empty() ? entry.value : entry.copyValue;
}

// SelectedRow 返回选中行对应的字段；没有选中时返回 nullptr。
const FieldEntry* SelectedEntry(const FieldListState& state)
{
    const int item = ListView_GetNextItem(state.list, -1, LVNI_SELECTED); // 选中行。
    if (item < 0) {
        return nullptr;
    }
    LVITEMW query{};
    query.mask = LVIF_PARAM;
    query.iItem = item;
    if (!ListView_GetItem(state.list, &query)) {
        return nullptr;
    }
    const auto rowIndex = static_cast<std::size_t>(query.lParam); // 行映射下标。
    if (rowIndex >= state.rows.size()) {
        return nullptr;
    }
    const FieldRowRef& ref = state.rows[rowIndex];
    return &state.groups[ref.group].fields[ref.field];
}

// RememberCollapseState 记下当前各分组是否折叠，下次替换字段时沿用用户的选择。
void RememberCollapseState(FieldListState& state)
{
    // 搜索结果里的分组是临时全部展开的，不能当成用户的选择记下来。
    if (!state.groupView || state.filteredView) {
        return;
    }
    for (std::size_t index = 0; index < state.groups.size(); ++index) {
        const FieldGroup& group = state.groups[index];
        if (!group.collapsible || group.title.empty()) {
            continue;
        }
        const UINT groupState = ListView_GetGroupState(state.list, static_cast<int>(index) + 1, LVGS_COLLAPSED); // 该组状态位。
        state.collapsedByTitle[group.title] = (groupState & LVGS_COLLAPSED) != 0;
    }
}

// Rebuild 按 state.groups 重建列表行与分组。
void Rebuild(FieldListState& state)
{
    ScopedListViewRedrawLock redraw(state.list); // 批量插入期间停止重绘。
    ListView_DeleteAllItems(state.list);
    ListView_RemoveAllGroups(state.list);
    state.rows.clear();

    // 只要有一个分组带标题就启用分组显示；全部无标题时显示为普通两列表。
    state.groupView = std::any_of(state.groups.begin(), state.groups.end(),
        [](const FieldGroup& group) { return !group.title.empty(); });
    ListView_EnableGroupView(state.list, state.groupView ? TRUE : FALSE);

    // 搜索时先算出要显示的字段：名称、显示值、复制值任一匹配即保留（与列表筛选框同一规则）。
    const bool filtering = !state.filterQuery.empty(); // 本次是否按搜索文字筛选。
    std::vector<bool> keep;                             // 按扁平下标记录字段是否显示。
    if (filtering) {
        std::vector<VirtualListRow> candidates; // 每个字段一行，三列依次为名称、显示值、复制值。
        for (const FieldGroup& group : state.groups) {
            for (const FieldEntry& entry : group.fields) {
                VirtualListRow row;
                row.cells = { entry.name, entry.value, entry.copyValue };
                candidates.push_back(std::move(row));
            }
        }
        keep.assign(candidates.size(), false);
        for (const std::size_t matched : VirtualListView::FilterRowIndexes(candidates, state.filterQuery, state.filterRegex)) {
            if (matched < keep.size()) {
                keep[matched] = true;
            }
        }
    }
    state.filteredView = filtering;

    std::size_t flatIndex = 0; // 当前字段在全部字段中的扁平下标，与 keep 对应。
    for (std::size_t groupIndex = 0; groupIndex < state.groups.size(); ++groupIndex) {
        const FieldGroup& group = state.groups[groupIndex];
        const int groupId = static_cast<int>(groupIndex) + 1; // 分组编号（从 1 起）。
        const std::size_t groupStart = flatIndex;            // 本组第一个字段的扁平下标。
        flatIndex += group.fields.size();
        // 搜索时本组没有匹配字段就整组跳过，不插入空分组标题。
        if (filtering && std::none_of(keep.begin() + static_cast<std::ptrdiff_t>(groupStart),
                keep.begin() + static_cast<std::ptrdiff_t>(flatIndex), [](bool value) { return value; })) {
            continue;
        }
        if (state.groupView) {
            // 折叠状态：用户操作过的按记忆，否则按默认值；不可折叠的组始终展开；搜索期间全部展开。
            bool collapsed = group.collapsedByDefault;
            const auto remembered = state.collapsedByTitle.find(group.title);
            if (remembered != state.collapsedByTitle.end()) {
                collapsed = remembered->second;
            }
            if (filtering) {
                collapsed = false;
            }
            std::wstring header = group.title; // LVGROUP 需要可写指针。
            LVGROUP native{};
            native.cbSize = sizeof(native);
            native.mask = LVGF_HEADER | LVGF_GROUPID | LVGF_STATE;
            native.pszHeader = header.data();
            native.iGroupId = groupId;
            native.stateMask = LVGS_COLLAPSIBLE | LVGS_COLLAPSED;
            native.state = group.collapsible ? (LVGS_COLLAPSIBLE | (collapsed ? LVGS_COLLAPSED : 0U)) : 0U;
            ListView_InsertGroup(state.list, -1, &native);
        }
        for (std::size_t fieldIndex = 0; fieldIndex < group.fields.size(); ++fieldIndex) {
            if (filtering && !keep[groupStart + fieldIndex]) {
                continue; // 搜索时不匹配的字段不显示；复制全部仍从 state.groups 输出。
            }
            const FieldEntry& entry = group.fields[fieldIndex];
            std::wstring name = entry.name;                 // 名称列文字。
            std::wstring value = DisplayValue(entry.value); // 值列文字（单行）。
            LVITEMW item{};
            item.mask = LVIF_TEXT | LVIF_PARAM | (state.groupView ? LVIF_GROUPID : 0U);
            item.iItem = INT_MAX;
            item.pszText = name.data();
            item.lParam = static_cast<LPARAM>(state.rows.size());
            item.iGroupId = groupId;
            const int inserted = ListView_InsertItem(state.list, &item);
            if (inserted < 0) {
                continue;
            }
            ListView_SetItemText(state.list, inserted, 1, value.data());
            state.rows.push_back(FieldRowRef{ groupIndex, fieldIndex });
        }
    }
}

// Layout 让列表占满容器，名称列按比例取宽，值列吃掉剩余宽度。
void Layout(FieldListState& state)
{
    RECT client{}; // 容器客户区。
    ::GetClientRect(state.hwnd, &client);
    ::MoveWindow(state.list, 0, 0, client.right - client.left, client.bottom - client.top, TRUE);
    RECT listClient{}; // 列表客户区（已扣除滚动条）。
    ::GetClientRect(state.list, &listClient);
    const int width = static_cast<int>(listClient.right - listClient.left); // 可用宽度。
    const int nameWidth = std::clamp(width * 32 / 100, Scale(96), Scale(220)); // 名称列宽度。
    SetListViewColumnWidth(state.list, 0, nameWidth);
    SetListViewColumnWidth(state.list, 1, (std::max)(Scale(80), width - nameWidth));
}

// CopyText 复制文字到剪贴板（并记入证据会话，与项目其它复制入口一致）。
bool CopyText(const FieldListState& state, const std::wstring& text)
{
    return !text.empty() && CopyTextToClipboard(state.hwnd, text, L"字段视图");
}

// ShowContextMenu 显示右键菜单并执行所选动作。
void ShowContextMenu(FieldListState& state, POINT screenPoint)
{
    const FieldEntry* entry = SelectedEntry(state); // 当前选中字段。
    if (screenPoint.x == -1 && screenPoint.y == -1) {
        // 键盘呼出：锚在选中行，没有选中时锚在列表左上角。
        RECT anchor{};
        const int item = ListView_GetNextItem(state.list, -1, LVNI_SELECTED);
        if (item >= 0 && ListView_GetItemRect(state.list, item, &anchor, LVIR_LABEL)) {
            ::MapWindowPoints(state.list, nullptr, reinterpret_cast<POINT*>(&anchor), 2);
        } else {
            ::GetWindowRect(state.list, &anchor);
        }
        screenPoint = POINT{ anchor.left + Scale(16), anchor.top + Scale(8) };
    }

    std::vector<PopupMenuItem> items; // 菜单项。
    items.push_back(MakeMenuItem(kCopyValueMenuId, L"复制值\tCtrl+C", entry != nullptr, L"未选中字段"));
    items.push_back(MakeMenuItem(kCopyPairMenuId, L"复制名称和值", entry != nullptr, L"未选中字段"));
    items.push_back(MakeMenuItem(kCopyAllMenuId, L"复制全部", !state.rows.empty(), L"没有字段"));
    if (entry && entry->navigation && !entry->navigationText.empty()) {
        PopupMenuItem separator;
        separator.separator = true;
        items.push_back(separator);
        items.push_back(MakeMenuItem(kNavigateMenuId, entry->navigationText, true));
    }

    const UINT command = ShowPopupMenuForCommand(state.hwnd, screenPoint, items);
    // 菜单弹出期间字段可能被替换，执行前重新取一次选中项。
    entry = SelectedEntry(state);
    switch (command) {
    case kCopyValueMenuId:
        if (entry) {
            CopyText(state, CopyValueOf(*entry));
        }
        break;
    case kCopyPairMenuId:
        if (entry) {
            CopyText(state, entry->name + L"\t" + CopyValueOf(*entry));
        }
        break;
    case kCopyAllMenuId:
        CopyFieldListAll(state.hwnd);
        break;
    case kNavigateMenuId:
        if (entry && entry->navigation) {
            RequestEntityNavigation(state.hwnd, *entry->navigation);
        }
        break;
    default:
        break;
    }
}

// HandleNotify 处理列表通知：Ctrl+C、悬停全文、空列表文字。返回 true 表示已处理，result 为返回值。
bool HandleNotify(FieldListState& state, const NMHDR& header, LRESULT& result)
{
    if (header.hwndFrom != state.list) {
        return false;
    }
    switch (header.code) {
    case LVN_KEYDOWN: {
        const auto& key = reinterpret_cast<const NMLVKEYDOWN&>(header);
        // Ctrl+C 复制选中行的值，与右键“复制值”一致。
        if (key.wVKey == 'C' && (::GetKeyState(VK_CONTROL) & 0x8000) != 0) {
            if (const FieldEntry* entry = SelectedEntry(state)) {
                CopyText(state, CopyValueOf(*entry));
            }
            result = 0;
            return true;
        }
        return false;
    }
    case LVN_GETINFOTIPW: {
        auto& tip = const_cast<NMLVGETINFOTIPW&>(reinterpret_cast<const NMLVGETINFOTIPW&>(header));
        if (tip.iItem < 0 || !tip.pszText || tip.cchTextMax <= 0) {
            return false;
        }
        LVITEMW query{};
        query.mask = LVIF_PARAM;
        query.iItem = tip.iItem;
        if (!ListView_GetItem(state.list, &query) || static_cast<std::size_t>(query.lParam) >= state.rows.size()) {
            return false;
        }
        const FieldRowRef& ref = state.rows[static_cast<std::size_t>(query.lParam)];
        const FieldEntry& entry = state.groups[ref.group].fields[ref.field];
        // 悬停显示完整值（含原换行），被截断的长路径也能看全。
        state.infoTipBuffer = entry.name + L"：" + entry.value;
        ::lstrcpynW(tip.pszText, state.infoTipBuffer.c_str(), tip.cchTextMax);
        result = 0;
        return true;
    }
    case LVN_GETEMPTYMARKUP: {
        auto& markup = const_cast<NMLVEMPTYMARKUP&>(reinterpret_cast<const NMLVEMPTYMARKUP&>(header));
        markup.dwFlags = EMF_CENTERED;
        // 搜索没有结果时说明是“没有匹配”，和“本来就没有字段”区分开。
        const std::wstring emptyText = state.filteredView && !state.groups.empty()
            ? std::wstring(L"没有匹配的字段，换个搜索词或清空搜索框") : state.emptyText; // 本次显示的空列表文字。
        ::lstrcpynW(markup.szMarkup, emptyText.c_str(), L_MAX_URL_LENGTH);
        result = TRUE;
        return true;
    }
    default:
        return false;
    }
}

// FieldListProc 是字段视图容器的窗口过程。
LRESULT CALLBACK FieldListProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    FieldListState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const FieldListCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params) {
            return FALSE;
        }
        auto owned = std::make_unique<FieldListState>();
        owned->hwnd = hwnd;
        owned->notifyId = params->id;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_CREATE:
        if (!state) {
            return -1;
        }
        // 列表不排序（字段顺序由调用方决定），开启悬停全文提示。
        state->list = CreateReportListView(hwnd, kListId, 0, 0, 0, 0, LVS_NOSORTHEADER);
        if (!state->list) {
            return -1;
        }
        ListView_SetExtendedListViewStyleEx(state->list, LVS_EX_INFOTIP | LVS_EX_LABELTIP, LVS_EX_INFOTIP | LVS_EX_LABELTIP);
        AddListViewColumns(state->list, {
            ListViewColumn{ 0, Scale(140), LVCFMT_LEFT, L"名称" },
            ListViewColumn{ 1, Scale(320), LVCFMT_LEFT, L"值" } });
        return 0;
    case WM_SIZE:
        if (state && state->list) {
            Layout(*state);
        }
        return 0;
    case WM_SETFOCUS:
        if (state && state->list) {
            ::SetFocus(state->list);
        }
        return 0;
    case WM_NOTIFY:
        if (state && lParam != 0) {
            LRESULT result = 0; // 通知处理结果。
            if (HandleNotify(*state, *reinterpret_cast<const NMHDR*>(lParam), result)) {
                return result;
            }
        }
        break;
    case WM_CONTEXTMENU:
        if (state && reinterpret_cast<HWND>(wParam) == state->list) {
            ShowContextMenu(*state, POINT{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) });
            return 0;
        }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_NCDESTROY:
        if (state) {
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            delete state;
        }
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// EnsureFieldListClass 注册窗口类（只注册一次）。
bool EnsureFieldListClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = FieldListProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kFieldListClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

FieldGroup MakeTechnicalFieldGroup(std::vector<FieldEntry> fields)
{
    FieldGroup group;              // 默认折叠的技术信息分组。
    group.title = L"技术信息";
    group.fields = std::move(fields);
    group.collapsible = true;
    group.collapsedByDefault = true;
    return group;
}

HWND CreateFieldListView(HWND parent, const int id, const int x, const int y, const int width, const int height)
{
    if (!parent || !EnsureFieldListClass()) {
        return nullptr;
    }
    FieldListCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kFieldListClass, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, (std::max)(1, width), (std::max)(1, height), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
}

void SetFieldListGroups(HWND view, std::vector<FieldGroup> groups)
{
    FieldListState* state = StateFromWindow(view);
    if (!state || !state->list) {
        return;
    }
    RememberCollapseState(*state);
    state->groups = std::move(groups);
    Rebuild(*state);
    Layout(*state);
}

void SetFieldListEmptyText(HWND view, const std::wstring& text)
{
    FieldListState* state = StateFromWindow(view);
    if (!state) {
        return;
    }
    state->emptyText = text.empty() ? std::wstring(L"暂无字段") : text;
    if (state->list) {
        ::InvalidateRect(state->list, nullptr, TRUE);
    }
}

void SetFieldListFilter(HWND view, const std::wstring& query, const bool useRegex)
{
    FieldListState* state = StateFromWindow(view);
    if (!state || !state->list) {
        return;
    }
    // 条件没变时不重建，避免列表滚动位置与选中行被重置。
    if (state->filterQuery == query && state->filterRegex == useRegex) {
        return;
    }
    RememberCollapseState(*state); // 进入搜索前先记下用户当前的折叠选择（搜索中不会改写）。
    state->filterQuery = query;
    state->filterRegex = useRegex;
    Rebuild(*state);
    Layout(*state);
}

std::wstring BuildFieldListText(HWND view)
{
    const FieldListState* state = StateFromWindow(view);
    if (!state) {
        return {};
    }
    std::wstring text; // 汇总文本。
    // 折叠的分组同样输出：复制全部与导出必须是完整数据。
    for (const FieldGroup& group : state->groups) {
        if (group.fields.empty()) {
            continue;
        }
        if (!group.title.empty()) {
            if (!text.empty()) {
                text += L"\r\n";
            }
            text += L"【" + group.title + L"】\r\n";
        }
        for (const FieldEntry& entry : group.fields) {
            text += entry.name + L"\t" + CopyValueOf(entry) + L"\r\n";
        }
    }
    return text;
}

bool CopyFieldListAll(HWND view)
{
    const FieldListState* state = StateFromWindow(view);
    if (!state) {
        return false;
    }
    return CopyText(*state, BuildFieldListText(view));
}

HWND FieldListListView(HWND view)
{
    const FieldListState* state = StateFromWindow(view);
    return state ? state->list : nullptr;
}

} // namespace Ksword::Ui
