#include "ModuleExportDialog.h"

#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/IconButton.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/ParameterSections.h"
#include "../../Ui/Theme.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/ModuleExportList.h"

#include <algorithm>
#include <atomic>
#include <commctrl.h>
#include <cwctype>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

using Ui::Scale;
namespace control = ks::cli::behavior_analysis::control;

constexpr wchar_t kDialogClass[] = L"KswordLight.ModuleExportDialog";
constexpr UINT kExportsLoaded = WM_APP + 0x2E1; // 后台解析完成消息（只带任务身份与代次）。
constexpr int kClientWidthDips = 640;           // 客户区宽度（DIP）。
constexpr int kClientHeightDips = 480;          // 客户区高度（DIP）。
// 子控件编号；确认和取消沿用 IDOK / IDCANCEL，回车与 Esc 由 IsDialogMessage 映射过来。
enum : int { kModuleText = 1201, kSearchLabel, kSearch, kList, kStatus };

// DialogState 是一次对话框的全部状态，归 ShowModuleExportDialog 的栈所有，窗口只保存指针。
struct DialogState {
    HWND hwnd = nullptr;                                  // 对话框窗口。
    const ModuleExportDialogRequest* request = nullptr;   // 调用方请求（对话框期间有效）。
    HWND tooltip = nullptr;                               // 悬停释义宿主。
    HWND moduleText = nullptr;                            // 顶部模块说明（名称与路径）。
    HWND searchLabel = nullptr, search = nullptr;         // 筛选标签与筛选框。
    HWND list = nullptr;                                  // 导出函数表。
    HWND status = nullptr;                                // 底部状态行。
    HWND okButton = nullptr, cancelButton = nullptr;      // 确认与取消。
    std::unique_ptr<Ui::AsyncSnapshotTask<control::ModuleExportListResult>> task; // 唯一的后台解析任务。
    std::shared_ptr<std::atomic_bool> canceled = std::make_shared<std::atomic_bool>(false); // 关闭窗口时通知后台停止。
    std::vector<control::ModuleExportEntry> entries;      // 全部导出项（后端已排序）。
    std::vector<std::size_t> visible;                     // 列表各行对应的 entries 下标。
    std::wstring summary;                                 // 没有选中行时状态行显示的概要。
    Ui::ParameterStatusKind summaryKind = Ui::ParameterStatusKind::Running; // 概要的状态种类。
    std::wstring capNotice;                               // 行数超过列表上限时的提示。
    ModuleExportDialogChoice result;                      // 确认时的结果。
    bool finished = false;                                // 是否结束模态循环。
    bool accepted = false;                                // 是否确认。
};

DialogState* StateFromWindow(HWND hwnd) {
    return hwnd ? reinterpret_cast<DialogState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// Trim 去掉首尾空格与制表符。
std::wstring Trim(const std::wstring& value) {
    const auto first = value.find_first_not_of(L" \t");
    if (first == std::wstring::npos) return L"";
    return value.substr(first, value.find_last_not_of(L" \t") - first + 1);
}

// ContainsNoCase 判断 text 是否包含 needle（不区分大小写）；needle 为空时视为包含。
bool ContainsNoCase(const std::wstring& text, const std::wstring& needle) {
    if (needle.empty()) return true;
    const auto found = std::search(text.begin(), text.end(), needle.begin(), needle.end(),
        [](wchar_t left, wchar_t right) { return std::towupper(left) == std::towupper(right); });
    return found != text.end();
}

// DisplayName 返回导出名；没有名称时写成“序号 N”。
std::wstring DisplayName(const control::ModuleExportEntry& entry) {
    return entry.name.empty() ? L"序号 " + std::to_wstring(entry.ordinal) : entry.name;
}

// KindText 返回“类型”列文字：代码、数据或转发目标。
std::wstring KindText(const control::ModuleExportEntry& entry) {
    if (entry.forwarded) return entry.forwarder.empty() ? std::wstring(L"转发") : L"转发到 " + entry.forwarder;
    return entry.executable ? L"代码" : L"数据";
}

// ReasonFor 判断导出项能否用来设执行断点；needName 为 true 时还要求有导出名。能用时返回空串，否则返回原因。
std::wstring ReasonFor(const control::ModuleExportEntry& entry, bool needName) {
    if (entry.forwarded) {
        return entry.forwarder.empty() ? DisplayName(entry) + L" 是转发导出，本模块里没有它的代码"
            : DisplayName(entry) + L" 转发到 " + entry.forwarder + L"，本模块里没有它的代码";
    }
    if (!entry.executable) return DisplayName(entry) + L" 位于数据节，不能设执行断点";
    if (needName && entry.name.empty()) return DisplayName(entry) + L" 没有名称，这里需要导出名";
    return {};
}

// TextHeight 测量静态文字在给定宽度下的自然高度。
int TextHeight(HWND label, int width) {
    const auto text = Ui::ReadControlText(label);
    const HDC dc = ::GetDC(label);
    if (!dc) return Scale(40);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0};
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, prior);
    ::ReleaseDC(label, dc);
    return (std::max)(Scale(20), static_cast<int>(bounds.bottom));
}

// LayoutDialog 摆放全部子控件：模块说明、筛选行、导出函数表、底栏（状态行 + 确认/取消）。
void LayoutDialog(DialogState& state) {
    RECT client{};
    ::GetClientRect(state.hwnd, &client);
    const int edge = Scale(16), gap = Scale(8), row = Scale(28), label = Scale(64);
    const int width = (std::max)(Scale(200), static_cast<int>(client.right) - 2 * edge); // 内容宽度。
    const int buttonWidth = Scale(96);                                                     // 底栏按钮宽度。
    int y = edge; // 自上而下的游标。
    const int moduleHeight = TextHeight(state.moduleText, width);
    ::MoveWindow(state.moduleText, edge, y, width, moduleHeight, TRUE);
    y += moduleHeight + gap;
    ::MoveWindow(state.searchLabel, edge, y + Scale(5), label - Scale(4), Scale(22), TRUE);
    ::MoveWindow(state.search, edge + label, y, width - label, row, TRUE);
    y += row + gap;
    // 列表占用剩余高度，底栏固定在窗口底部。
    const int bottomTop = static_cast<int>(client.bottom) - edge - row; // 底栏上边。
    ::MoveWindow(state.list, edge, y, width, (std::max)(Scale(80), bottomTop - gap - y), TRUE);
    const int cancelLeft = edge + width - buttonWidth;     // 取消按钮左端。
    const int okLeft = cancelLeft - gap - buttonWidth;     // 确认按钮左端。
    ::MoveWindow(state.cancelButton, cancelLeft, bottomTop, buttonWidth, row, TRUE);
    ::MoveWindow(state.okButton, okLeft, bottomTop, buttonWidth, row, TRUE);
    ::MoveWindow(state.status, edge, bottomTop + (row - Scale(22)) / 2, (std::max)(1, okLeft - gap - edge), Scale(22), TRUE);
}

// SelectedEntry 返回当前选中行对应的导出项；没有选中或行号越界时返回空指针。
const control::ModuleExportEntry* SelectedEntry(const DialogState& state) {
    const int row = ListView_GetNextItem(state.list, -1, LVNI_SELECTED); // 选中的显示行。
    if (row < 0 || static_cast<std::size_t>(row) >= state.visible.size()) return nullptr;
    const std::size_t index = state.visible[static_cast<std::size_t>(row)]; // 对应的导出项下标。
    return index < state.entries.size() ? &state.entries[index] : nullptr;
}

// RefreshStatus 按选中项更新状态行与确认按钮：可用时写出名称与偏移，不可用时写原因，没选时显示概要。
void RefreshStatus(DialogState& state) {
    const auto* entry = SelectedEntry(state); // 当前选中项。
    if (!entry) {
        const std::wstring text = state.capNotice.empty() ? state.summary : state.summary + L"；" + state.capNotice;
        Ui::SetParameterStatus(state.status, state.summaryKind, text);
        ::EnableWindow(state.okButton, FALSE);
        return;
    }
    const std::wstring reason = ReasonFor(*entry, state.request->needName); // 不能使用的原因。
    if (!reason.empty()) {
        Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Blocked, reason);
        ::EnableWindow(state.okButton, FALSE);
        return;
    }
    Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Hint,
        L"已选择 " + DisplayName(*entry) + L"，偏移 " + Ui::FormatAddress(entry->rva));
    ::EnableWindow(state.okButton, TRUE);
}

// RebuildRows 按筛选框重建列表：导出名、序号、偏移或类型包含关键字即显示。
void RebuildRows(DialogState& state) {
    const std::wstring needle = Trim(Ui::ReadControlText(state.search)); // 筛选关键字。
    std::vector<std::size_t> visible;                                     // 新的行 → 下标映射。
    std::vector<std::vector<std::wstring>> rows;                          // 新的行文字。
    for (std::size_t index = 0; index < state.entries.size(); ++index) {
        const auto& entry = state.entries[index]; // 当前导出项。
        std::vector<std::wstring> cells{entry.name.empty() ? std::wstring(L"（无名称）") : entry.name,
            std::to_wstring(entry.ordinal), Ui::FormatAddress(entry.rva), KindText(entry)};
        const bool match = std::any_of(cells.begin(), cells.end(),
            [&needle](const std::wstring& cell) { return ContainsNoCase(cell, needle); });
        if (!match) continue;
        visible.push_back(index);
        rows.push_back(std::move(cells));
    }
    state.visible = std::move(visible);
    const Ui::RowCapResult shown = Ui::ReplaceListViewRowsCapped(state.list, rows); // 实际放进列表的行数。
    state.visible.resize(shown.shown);
    state.capNotice = Ui::RowCapNotice(shown);
    RefreshStatus(state);
}

// SelectRow 选中并滚动到某一显示行。
void SelectRow(DialogState& state, int row) {
    ListView_SetItemState(state.list, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_EnsureVisible(state.list, row, FALSE);
}

// SelectPreferred 载入后按期望导出名（区分大小写）或十六进制偏移自动选中一行。
void SelectPreferred(DialogState& state) {
    const std::wstring wanted = Trim(state.request->preferredExport); // 期望值。
    if (wanted.empty()) return;
    std::optional<std::size_t> found; // 命中的导出项下标。
    for (std::size_t index = 0; index < state.entries.size() && !found; ++index) {
        if (state.entries[index].name == wanted) found = index;
    }
    std::uint64_t rva = 0; // 期望值按十六进制偏移解析的结果。
    Ui::AddressParseOptions options;
    options.fieldName = L"模块内偏移";
    if (!found && Ui::ParseAddressText(wanted, rva, nullptr, options)) {
        for (std::size_t index = 0; index < state.entries.size() && !found; ++index) {
            if (state.entries[index].rva == rva && ReasonFor(state.entries[index], state.request->needName).empty()) found = index;
        }
    }
    if (!found) return;
    const auto row = std::find(state.visible.begin(), state.visible.end(), *found); // 该项所在的显示行。
    if (row != state.visible.end()) SelectRow(state, static_cast<int>(row - state.visible.begin()));
}

// ApplyResult 写入后台解析结果：失败写原因（可以关闭窗口后手动填写），成功写列表与概要。
void ApplyResult(DialogState& state, std::optional<control::ModuleExportListResult>&& result, std::exception_ptr failure) {
    const std::wstring& name = state.request->moduleName; // 状态文字里的模块名。
    if (failure || !result) {
        state.summary = L"读取导出函数时出错，请关闭窗口后重试";
        state.summaryKind = Ui::ParameterStatusKind::Failure;
        RefreshStatus(state);
        return;
    }
    const std::wstring code = L"（错误 " + std::to_wstring(result->win32Error) + L"）"; // 原始错误码。
    state.summaryKind = Ui::ParameterStatusKind::Failure;
    switch (result->status) {
    case control::ModuleExportListStatus::InvalidRequest:
        state.summary = L"模块路径无效，无法列出导出函数";
        break;
    case control::ModuleExportListStatus::ProcessGone:
        state.summary = L"进程已退出或 PID 已被复用，请重新选择模块";
        break;
    case control::ModuleExportListStatus::ProcessAccess:
        state.summary = L"无法打开进程核对身份，可以关闭窗口后手动填写偏移" + code;
        break;
    case control::ModuleExportListStatus::FileOpenFailed:
        state.summary = L"打不开模块文件，可以关闭窗口后手动填写偏移" + code;
        break;
    case control::ModuleExportListStatus::NotPe:
        state.summary = name + L" 不是有效的 PE 文件，可以关闭窗口后手动填写偏移";
        break;
    case control::ModuleExportListStatus::ReadFailed:
        state.summary = L"读取 " + name + L" 的导出表失败，可以关闭窗口后手动填写偏移" +
            (result->win32Error != 0U ? code : std::wstring());
        break;
    case control::ModuleExportListStatus::Canceled:
        return; // 只有窗口关闭时才取消，这时不再更新界面。
    case control::ModuleExportListStatus::Ok:
        state.summaryKind = Ui::ParameterStatusKind::Hint;
        break;
    }
    if (state.summaryKind == Ui::ParameterStatusKind::Failure) {
        RefreshStatus(state);
        return;
    }

    // 成功：概要 = 数量 + 部分读取 / 大小不一致提醒；提醒存在时改用醒目的失败色以免被忽略。
    state.entries = std::move(result->exports);
    state.summary = state.entries.empty() ? name + L" 没有导出函数"
        : name + L" 共 " + std::to_wstring(state.entries.size()) + L" 个导出函数";
    if (result->truncated) state.summary += L"；导出项过多，只列出了一部分";
    if (result->malformed) state.summary += L"；导出表有损坏，只列出了能读取的部分";
    if (result->imageSizeMismatch) {
        state.summary += L"；磁盘上的文件与已加载的模块大小不同，偏移可能不准";
        state.summaryKind = Ui::ParameterStatusKind::Failure;
    }
    RebuildRows(state);
    SelectPreferred(state);
    RefreshStatus(state);
}

// StartLoad 提交后台解析；后台只持有值请求和取消标记，不持有窗口。
void StartLoad(DialogState& state) {
    const ModuleExportDialogRequest& request = *state.request; // 调用方请求。
    control::ModuleExportListRequest work;                     // 后端请求（值）。
    work.pid = request.processId;
    work.creation = request.processCreationTime100ns;
    work.modulePath = request.modulePath;
    work.moduleBase = request.moduleBase;
    work.moduleSize = request.moduleSize;
    state.summary = L"正在读取 " + request.moduleName + L" 的导出函数…";
    state.summaryKind = Ui::ParameterStatusKind::Running;
    RefreshStatus(state);
    const auto canceled = state.canceled; // 关闭窗口时置位。
    DialogState* owner = &state;          // 回投只在窗口存活时由 consume 调用。
    state.task->request([work, canceled]() {
        return control::ListModuleExports(work, [canceled] { return canceled->load(); });
    }, [owner](std::uint64_t, std::optional<control::ModuleExportListResult>&& result, std::exception_ptr failure) {
        ApplyResult(*owner, std::move(result), failure);
    });
    if (!state.task->running()) {
        // 程序正在退出等情况下后台任务不会启动，直接说明而不是一直显示“正在读取”。
        state.summary = L"后台任务没有启动，请关闭窗口后重试";
        state.summaryKind = Ui::ParameterStatusKind::Failure;
        RefreshStatus(state);
    }
}

// TryAccept 确认：只接受可用的选中项；不可用时原因已在状态行。
void TryAccept(DialogState& state) {
    const auto* entry = SelectedEntry(state); // 当前选中项。
    if (!entry) {
        Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Blocked, L"请先在列表中选择一个导出函数");
        ::SetFocus(state.list);
        return;
    }
    if (!ReasonFor(*entry, state.request->needName).empty()) {
        RefreshStatus(state);
        return;
    }
    state.result.name = entry->name;
    state.result.ordinal = entry->ordinal;
    state.result.rva = entry->rva;
    state.accepted = true;
    state.finished = true;
}

// CreateChildren 在 WM_CREATE 中创建子控件与后台任务，并开始解析。返回是否创建成功。
bool CreateChildren(DialogState& state) {
    const auto& request = *state.request; // 调用方请求。
    state.tooltip = Ui::CreateToolTipHost(state.hwnd);
    const std::wstring moduleLine = L"模块：" + request.moduleName +
        (request.moduleBase ? L" · " + Ui::FormatAddress(request.moduleBase) : std::wstring()) + L"\n" + request.modulePath;
    state.moduleText = Ui::CreateText(state.hwnd, kModuleText, moduleLine, 0, 0, 1, 1);
    state.searchLabel = Ui::CreateText(state.hwnd, kSearchLabel, L"筛选", 0, 0, 1, 1);
    state.search = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 1, 1, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSearch)), ::GetModuleHandleW(nullptr), nullptr);
    state.list = Ui::CreateReportListView(state.hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS);
    state.status = Ui::CreateParameterStatusLine(state.hwnd, kStatus);
    state.okButton = Ui::CreateButton(state.hwnd, IDOK, request.needName ? L"填入导出名" : L"填入偏移", 0, 0, 1, 1,
        Ui::ButtonRole::Primary);
    state.cancelButton = Ui::CreateButton(state.hwnd, IDCANCEL, L"取消", 0, 0, 1, 1);
    for (const HWND child : {state.moduleText, state.searchLabel, state.search, state.list, state.status,
        state.okButton, state.cancelButton}) {
        if (!child) return false;
    }
    // 模块说明允许换行显示完整路径。
    const auto style = ::GetWindowLongPtrW(state.moduleText, GWL_STYLE);
    ::SetWindowLongPtrW(state.moduleText, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    Ui::AddListViewColumns(state.list, {
        {0, Scale(220), LVCFMT_LEFT, L"导出名"},
        {1, Scale(64), LVCFMT_RIGHT, L"序号"},
        {2, Scale(110), LVCFMT_LEFT, L"RVA"},
        {3, Scale(180), LVCFMT_LEFT, L"类型"}});
    ::SendMessageW(state.search, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"按导出名、序号或 RVA 筛选"));
    Ui::SetToolTipText(state.tooltip, state.okButton, request.needName
        ? L"把所选导出函数的名称填回原窗口" : L"把所选导出函数的模块内偏移填回原窗口");
    Ui::SetToolTipText(state.tooltip, state.cancelButton, L"关闭窗口，不填写任何内容");
    ::EnableWindow(state.okButton, FALSE);
    Ui::SetWindowFontRecursive(state.hwnd);
    state.task = std::make_unique<Ui::AsyncSnapshotTask<control::ModuleExportListResult>>(state.hwnd, kExportsLoaded);
    StartLoad(state);
    return true;
}

LRESULT CALLBACK DialogProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    DialogState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        // 状态归 ShowModuleExportDialog 的栈所有，窗口只保存指针。
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lp);
        auto* owner = create ? static_cast<DialogState*>(create->lpCreateParams) : nullptr;
        if (!owner || !owner->request) return FALSE;
        owner->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owner));
        break;
    }
    case WM_CREATE:
        return state && CreateChildren(*state) ? 0 : -1;
    case WM_SIZE:
        if (state && state->okButton) LayoutDialog(*state);
        return 0;
    case kExportsLoaded:
        if (state && state->task) state->task->consume(hwnd, wp, lp);
        return 0;
    case WM_COMMAND:
        if (!state) break;
        switch (LOWORD(wp)) {
        case kSearch:
            if (HIWORD(wp) == EN_CHANGE) RebuildRows(*state);
            return 0;
        case IDOK:
            if (HIWORD(wp) == BN_CLICKED) TryAccept(*state);
            return 0;
        case IDCANCEL:
            if (HIWORD(wp) == BN_CLICKED) state->finished = true;
            return 0;
        default:
            break;
        }
        break;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp);
        if (state && notice && notice->hwndFrom == state->list) {
            if (notice->code == LVN_ITEMCHANGED) {
                const auto* change = reinterpret_cast<const NMLISTVIEW*>(lp);
                if ((change->uChanged & LVIF_STATE) != 0U) RefreshStatus(*state);
            } else if (notice->code == NM_DBLCLK) {
                TryAccept(*state);
            }
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        // 关闭按钮与 Alt+F4 都按取消处理；窗口由模态循环结束后统一销毁。
        if (state) state->finished = true;
        return 0;
    case WM_DRAWITEM:
        if (lp != 0) {
            Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
            return TRUE;
        }
        break;
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        const bool muted = state && child == state->moduleText;
        const LRESULT brush = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), child, Ui::AppTheme().windowBrush(),
            muted ? Ui::AppTheme().mutedTextColor : Ui::AppTheme().textColor);
        if (brush != 0) return brush;
        break;
    }
    case WM_DESTROY:
        if (state && state->tooltip) {
            ::DestroyWindow(state->tooltip);
            state->tooltip = nullptr;
        }
        break;
    case WM_NCDESTROY:
        // 先通知后台停止并取消回投，再解除窗口与状态的关联。
        if (state) {
            state->canceled->store(true);
            if (state->task) state->task->cancel();
        }
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

bool EnsureDialogClass() {
    static bool registered = false; // 是否已注册成功。
    if (registered) return true;
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = DialogProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = Ui::AppTheme().windowBrush();
    windowClass.lpszClassName = kDialogClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

bool ShowModuleExportDialog(HWND owner, const ModuleExportDialogRequest& request, ModuleExportDialogChoice& choice) {
    if (!EnsureDialogClass()) return false;
    HWND root = owner ? ::GetAncestor(owner, GA_ROOT) : nullptr; // 对话框期间禁用的顶层窗口。
    DialogState state;                                           // 本次对话框状态（栈上）。
    state.request = &request;
    const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;          // 固定大小的对话框样式。
    const DWORD exStyle = WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT; // 模态边框，Tab 可进入复合控件。
    RECT anchor{};                                                   // 居中参照矩形。
    if (!root || !::GetWindowRect(root, &anchor)) ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &anchor, 0);
    RECT frame{0, 0, Scale(kClientWidthDips), Scale(kClientHeightDips)}; // 客户区，用于换算外框。
    ::AdjustWindowRectEx(&frame, style, FALSE, exStyle);
    const int frameWidth = static_cast<int>(frame.right - frame.left);
    const int frameHeight = static_cast<int>(frame.bottom - frame.top);
    const int left = static_cast<int>(anchor.left + (anchor.right - anchor.left - frameWidth) / 2);
    const int top = static_cast<int>(anchor.top + (anchor.bottom - anchor.top - frameHeight) / 2);
    HWND hwnd = ::CreateWindowExW(exStyle, kDialogClass, L"选择导出函数", style,
        left, top, frameWidth, frameHeight, root, nullptr, ::GetModuleHandleW(nullptr), &state);
    if (!hwnd) return false;
    LayoutDialog(state);
    // 模态：禁用所属顶层窗口，跑自己的消息循环；IsDialogMessage 提供 Tab / 回车 / Esc。
    const bool rootEnabled = root && ::IsWindowEnabled(root);
    if (rootEnabled) ::EnableWindow(root, FALSE);
    ::ShowWindow(hwnd, SW_SHOW);
    ::SetFocus(state.search);
    MSG message{};     // 当前消息。
    int getResult = 1; // GetMessageW 返回值；0 表示收到 WM_QUIT。
    while (!state.finished && (getResult = static_cast<int>(::GetMessageW(&message, nullptr, 0, 0))) > 0) {
        if (!::IsDialogMessageW(hwnd, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }
    // 先恢复所属窗口再销毁对话框，激活状态回到所属窗口。
    if (rootEnabled) {
        ::EnableWindow(root, TRUE);
        ::SetActiveWindow(root);
    }
    if (::IsWindow(hwnd)) ::DestroyWindow(hwnd);
    // 模态期间收到退出消息时重新投递，让主消息循环正常结束。
    if (getResult == 0) ::PostQuitMessage(static_cast<int>(message.wParam));
    if (state.accepted) choice = state.result;
    return state.accepted;
}

} // namespace Ksword::Features::BehaviorAnalysis
