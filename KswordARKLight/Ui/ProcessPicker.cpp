#include "ProcessPicker.h"

#include "AsyncTask.h"
#include "Controls.h"
#include "Dpi.h"
#include "IconButton.h"
#include "Theme.h"
#include "TimeFormat.h"

#include "../../shared/usermode/backend/process/ProcessEnumerator.h"
#include "../../shared/usermode/backend/process/ProcessNavigationIdentity.h"

#include <commctrl.h>

#include <algorithm>
#include <cwchar>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Ksword::Ui {
namespace {

using PickerDetail::PickerChoice;
using PickerDetail::PickerStatusTone;

// kProcessPickerClass 是选进程控件的窗口类名。
constexpr wchar_t kProcessPickerClass[] = L"KswordARKLight.ProcessPicker";
// kComboId / kRefreshId 是内部子控件编号，只在本控件内部使用。
constexpr int kComboId = 1;
constexpr int kRefreshId = 2;
// kMsgLoadCompleted 是后台读取完成消息；kMsgAutoRefresh 是首次显示后的自动读取消息。
constexpr UINT kMsgLoadCompleted = WM_APP + 0x2B0;
constexpr UINT kMsgAutoRefresh = WM_APP + 0x2B1;
// kStatusToolId 是状态行悬停提示的工具编号（显示被截断的完整路径或原因）。
constexpr UINT_PTR kStatusToolId = 1;

// ProcessPickerCreateParams 通过 CreateWindowExW 的 lpParam 传给 WM_NCCREATE 的创建参数。
struct ProcessPickerCreateParams {
    int id = 0;                                     // 控件 ID。
    const ProcessPickerOptions* options = nullptr;  // 创建选项（只在创建期间有效）。
};

// ProcessPickerEntry 是快照中的一个候选进程。
struct ProcessPickerEntry {
    DWORD processId = 0;                  // 进程 ID。
    std::uint64_t creationTime100ns = 0;  // 创建时间。
    std::wstring imageName;               // 映像名。
    std::wstring imagePath;               // 完整路径（可能为空）。
};

// ProcessPickerSnapshot 是一次后台读取的完整结果，交给界面线程后不再修改。
struct ProcessPickerSnapshot {
    bool success = false;                     // 枚举是否成功。
    std::wstring error;                       // 失败时的原始诊断文字。
    std::vector<ProcessPickerEntry> entries;  // 按名称排序后的候选。
    std::vector<PickerChoice> choices;        // 与 entries 一一对应的下拉项。
};

using SnapshotPtr = std::shared_ptr<const ProcessPickerSnapshot>;

// ProcessPickerState 是控件实例状态，挂在窗口 GWLP_USERDATA 上，WM_NCDESTROY 时释放。
struct ProcessPickerState {
    HWND hwnd = nullptr;                    // 控件自身。
    HWND combo = nullptr;                   // 可搜索下拉框。
    HWND refresh = nullptr;                 // 刷新按钮。
    HWND tooltip = nullptr;                 // 悬停提示窗口。
    int notifyId = 0;                       // 通知父窗口时使用的控件 ID。
    ProcessPickerOptions options;           // 创建选项。
    RECT statusRect{};                      // 状态行区域（最近一次布局结果）。
    std::unique_ptr<AsyncSnapshotTask<SnapshotPtr>> loadTask; // 后台读取任务。
    SnapshotPtr snapshot;                   // 最近一次读取结果。
    PickerListState listState = PickerListState::NotLoaded; // 列表状态。
    std::wstring listError;                 // 读取失败时显示给用户的文字。
    std::optional<ProcessPickerSelection> selection; // 已锁定的进程。
    bool selectionInList = true;            // 锁定的进程是否在最新列表里。
    std::optional<std::pair<DWORD, std::uint64_t>> prefill; // 等待列表匹配的预填 PID 与创建时间。
    std::wstring statusNote;                // 预填/解析时的附加说明。
    std::wstring statusTipText;             // 状态行悬停提示的文字缓冲（TTN_GETDISPINFO 返回其指针）。
    bool updatingCombo = false;             // 程序修改下拉框期间忽略其通知。
    bool autoRefreshQueued = false;         // 首次显示的自动读取是否已安排。
};

// StateFromWindow 取出窗口上挂的状态指针。
ProcessPickerState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<ProcessPickerState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// NotifyParent 以 WM_COMMAND 把通知码发给父窗口。
void NotifyParent(const ProcessPickerState& state, const WORD code)
{
    HWND parent = ::GetParent(state.hwnd); // 直接父窗口（参数正文画布会再转发给页面）。
    if (parent && state.notifyId != 0) {
        ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state.notifyId, code), reinterpret_cast<LPARAM>(state.hwnd));
    }
}

// LoadProcessSnapshot 在后台线程枚举进程并生成下拉项。
// 入参：options 过滤选项；selfProcessId 本进程 PID；返回只读快照（失败时 success=false）。
SnapshotPtr LoadProcessSnapshot(const ProcessPickerOptions& options, const DWORD selfProcessId)
{
    auto snapshot = std::make_shared<ProcessPickerSnapshot>(); // 待返回的快照。
    ks::r3::process::ProcessEnumerationResult result = ks::r3::process::EnumerateProcessesByNtQuerySystemInformation();
    if (!result.success) {
        snapshot->error = result.diagnosticText;
        return snapshot;
    }

    // 过滤：系统进程、本进程、没有创建时间（无法锁定实例）的行按选项跳过。
    for (auto& row : result.rows) {
        if (options.excludeSystem && row.processId <= 4U) {
            continue;
        }
        if (options.excludeSelf && row.processId == selfProcessId) {
            continue;
        }
        if (options.requireCreationTime && row.creationTime100ns == 0U) {
            continue;
        }
        ProcessPickerEntry entry;
        entry.processId = row.processId;
        entry.creationTime100ns = row.creationTime100ns;
        entry.imagePath = std::move(row.imagePath);
        entry.imageName = !row.imageName.empty() ? std::move(row.imageName) : PickerDetail::LeafNameFromPath(entry.imagePath);
        snapshot->entries.push_back(std::move(entry));
    }

    // 排序：名称不区分大小写升序，同名按 PID 升序，方便找同名多开实例。
    std::sort(snapshot->entries.begin(), snapshot->entries.end(),
        [](const ProcessPickerEntry& left, const ProcessPickerEntry& right) {
            const int compared = ::lstrcmpiW(left.imageName.c_str(), right.imageName.c_str());
            return compared != 0 ? compared < 0 : left.processId < right.processId;
        });

    // 生成下拉项：显示“名称 (PID) · 启动于 …”，搜索时也匹配完整路径。
    snapshot->choices.reserve(snapshot->entries.size());
    for (std::size_t index = 0; index < snapshot->entries.size(); ++index) {
        const ProcessPickerEntry& entry = snapshot->entries[index];
        PickerChoice choice;
        choice.label = FormatProcessIdentity(entry.imageName, entry.processId, entry.creationTime100ns);
        choice.searchKey = PickerDetail::LowerPickerText(choice.label + L" " + entry.imagePath);
        choice.sourceIndex = index;
        snapshot->choices.push_back(std::move(choice));
    }
    snapshot->success = true;
    return snapshot;
}

// SelectionFromEntry 把快照中的一项转换成对外的选中结构。
ProcessPickerSelection SelectionFromEntry(const ProcessPickerEntry& entry)
{
    ProcessPickerSelection selection;
    selection.processId = entry.processId;
    selection.creationTime100ns = entry.creationTime100ns;
    selection.imageName = entry.imageName;
    selection.imagePath = entry.imagePath;
    return selection;
}

// FindEntry 在快照中按 PID（及非 0 的创建时间）查找候选；返回下标或 -1。
int FindEntry(const ProcessPickerState& state, const DWORD processId, const std::uint64_t creationTime100ns)
{
    if (!state.snapshot) {
        return -1;
    }
    const auto& entries = state.snapshot->entries; // 当前快照候选。
    for (std::size_t index = 0; index < entries.size(); ++index) {
        if (entries[index].processId == processId &&
            (creationTime100ns == 0U || entries[index].creationTime100ns == creationTime100ns)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

// SetComboTextQuietly 修改下拉框文字但不触发搜索与选中清除。
void SetComboTextQuietly(ProcessPickerState& state, const std::wstring& text)
{
    state.updatingCombo = true;
    PickerDetail::SetPickerComboText(state.combo, text);
    state.updatingCombo = false;
}

// LockEntry 锁定快照中的某一项，并把下拉框文字换成它的完整显示文字。
void LockEntry(ProcessPickerState& state, const std::size_t index)
{
    state.selection = SelectionFromEntry(state.snapshot->entries[index]);
    state.selectionInList = true;
    state.statusNote.clear();
    SetComboTextQuietly(state, state.snapshot->choices[index].label);
}

// BuildStatus 根据当前状态生成状态行文字与颜色。
std::pair<std::wstring, PickerStatusTone> BuildStatus(const ProcessPickerState& state)
{
    switch (state.listState) {
    case PickerListState::NotLoaded:
        return { L"打开下拉框或点刷新读取进程列表", PickerStatusTone::Muted };
    case PickerListState::Loading:
        return { L"正在读取进程列表…", PickerStatusTone::Muted };
    case PickerListState::Failed:
        return { state.listError, PickerStatusTone::Error };
    case PickerListState::Empty:
        return { L"没有可选择的进程，点刷新重试", PickerStatusTone::Muted };
    case PickerListState::Ready:
        break;
    }
    // 已锁定进程时显示路径或“已不在列表中”的提醒；否则显示说明或候选数量。
    if (state.selection) {
        if (!state.selectionInList) {
            return { L"所选进程不在最新列表中，可能已退出", PickerStatusTone::Error };
        }
        if (state.selection->imagePath.empty()) {
            return { L"路径未知（权限不足或进程已退出）", PickerStatusTone::Muted };
        }
        return { state.selection->imagePath, PickerStatusTone::Normal };
    }
    if (!state.statusNote.empty()) {
        return { state.statusNote, PickerStatusTone::Error };
    }
    const std::size_t count = state.snapshot ? state.snapshot->entries.size() : 0U; // 候选数量。
    return { L"共 " + std::to_wstring(count) + L" 个进程，可输入名称或 PID 筛选", PickerStatusTone::Muted };
}

// InvalidateStatus 重绘状态行（状态文字在 WM_PAINT 中按当前状态现算）。
void InvalidateStatus(ProcessPickerState& state)
{
    if (state.options.showStatus) {
        ::InvalidateRect(state.hwnd, &state.statusRect, TRUE);
    }
}

// UpdateStatusToolRect 让状态行悬停提示的区域跟随最近一次布局。
void UpdateStatusToolRect(ProcessPickerState& state)
{
    if (!state.tooltip) {
        return;
    }
    TOOLINFOW tool{};          // 以固定编号标识的矩形工具。
    tool.cbSize = sizeof(tool);
    tool.hwnd = state.hwnd;
    tool.uId = kStatusToolId;
    tool.rect = state.statusRect;
    ::SendMessageW(state.tooltip, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
}

// ApplyPrefill 列表读到后处理等待中的预填 PID。
// 返回：是否已向父窗口发送过“选中变化”通知（调用方据此避免重复通知）。
bool ApplyPrefill(ProcessPickerState& state)
{
    if (!state.prefill || !state.snapshot || !state.snapshot->success) {
        return false;
    }
    const auto [processId, creationTime] = *state.prefill; // 预填的 PID 与创建时间。
    state.prefill.reset();
    const int index = FindEntry(state, processId, creationTime);
    if (index >= 0) {
        LockEntry(state, static_cast<std::size_t>(index));
        NotifyParent(state, kProcessPickerSelectionChanged);
        return true;
    }
    // 带创建时间的预填已在 SetProcessPickerPid 中锁定，这里只标记它不在列表里。
    if (creationTime != 0U) {
        state.selectionInList = false;
        return false;
    }
    state.statusNote = L"PID " + std::to_wstring(processId) + L" 不在当前进程列表中，可能已退出";
    return false;
}

// ApplySnapshot 把后台结果装进控件：更新状态、重建下拉项、核对锁定进程与预填。
void ApplySnapshot(ProcessPickerState& state, SnapshotPtr snapshot)
{
    state.snapshot = std::move(snapshot);
    if (!state.snapshot || !state.snapshot->success) {
        state.listState = PickerListState::Failed;
        const std::wstring detail = state.snapshot ? state.snapshot->error : std::wstring(); // 原始诊断。
        state.listError = detail.empty()
            ? L"读取进程列表失败，点刷新重试"
            : L"读取进程列表失败，点刷新重试（" + detail + L"）";
    } else {
        state.listState = state.snapshot->entries.empty() ? PickerListState::Empty : PickerListState::Ready;
        state.listError.clear();
    }

    // 已锁定时下拉列表显示全部候选；未锁定时按当前输入过滤。
    const std::wstring text = PickerDetail::PickerComboText(state.combo); // 当前输入文字。
    if (state.snapshot && state.snapshot->success) {
        state.updatingCombo = true;
        PickerDetail::FillPickerCombo(state.combo, state.snapshot->choices, state.selection ? std::wstring() : text, text);
        state.updatingCombo = false;
    }

    // 已锁定的进程：在新列表里找到则补全名称与路径，找不到就提醒“可能已退出”。
    if (state.selection && !state.prefill && state.snapshot && state.snapshot->success) {
        const int index = FindEntry(state, state.selection->processId, state.selection->creationTime100ns);
        state.selectionInList = index >= 0;
        if (index >= 0 && state.selection->imageName.empty()) {
            LockEntry(state, static_cast<std::size_t>(index));
        }
    }
    ApplyPrefill(state);
    InvalidateStatus(state);
    NotifyParent(state, kProcessPickerListChanged);
}

// BeginLoad 发起一次后台读取；读取中重复调用由 AsyncSnapshotTask 合并为最新一次。
void BeginLoad(ProcessPickerState& state)
{
    if (!state.loadTask) {
        return;
    }
    state.listState = PickerListState::Loading;
    InvalidateStatus(state);
    const ProcessPickerOptions options = state.options;     // 工作线程只拿值拷贝。
    const DWORD selfProcessId = ::GetCurrentProcessId();    // 本进程 PID。
    HWND hwnd = state.hwnd;                                 // 交付时按窗口重新取状态，不持有状态指针。
    state.loadTask->request(
        [options, selfProcessId]() {
            return LoadProcessSnapshot(options, selfProcessId);
        },
        [hwnd](std::uint64_t, std::optional<SnapshotPtr>&& result, std::exception_ptr error) {
            ProcessPickerState* current = StateFromWindow(hwnd);
            if (!current) {
                return;
            }
            if (error || !result.has_value() || !*result) {
                // 工作线程异常也按“读取失败”呈现，保证用户能看到原因并重试。
                auto failed = std::make_shared<ProcessPickerSnapshot>();
                failed->error = L"读取过程异常结束";
                ApplySnapshot(*current, failed);
                return;
            }
            ApplySnapshot(*current, std::move(*result));
        });
}

// HandleEditChange 处理用户在下拉框里输入：撤销锁定、按输入过滤候选。
void HandleEditChange(ProcessPickerState& state)
{
    if (state.updatingCombo) {
        return;
    }
    const bool hadSelection = state.selection.has_value(); // 改动前是否已锁定。
    state.selection.reset();
    state.prefill.reset();
    state.statusNote.clear();
    state.selectionInList = true;
    const std::wstring text = PickerDetail::PickerComboText(state.combo); // 当前输入。
    if (state.snapshot && state.snapshot->success) {
        state.updatingCombo = true;
        PickerDetail::FillPickerCombo(state.combo, state.snapshot->choices, text, text);
        state.updatingCombo = false;
    }
    InvalidateStatus(state);
    if (hadSelection) {
        NotifyParent(state, kProcessPickerSelectionChanged);
    }
}

// HandleSelectionChange 处理用户从下拉列表选中一项：锁定该进程并通知父窗口。
void HandleSelectionChange(ProcessPickerState& state)
{
    if (state.updatingCombo || !state.snapshot) {
        return;
    }
    std::size_t index = 0; // 选中项在快照中的下标。
    if (!PickerDetail::SelectedPickerSource(state.combo, index) || index >= state.snapshot->entries.size()) {
        return;
    }
    state.selection = SelectionFromEntry(state.snapshot->entries[index]);
    state.selectionInList = true;
    state.prefill.reset();
    state.statusNote.clear();
    InvalidateStatus(state);
    NotifyParent(state, kProcessPickerSelectionChanged);
}

// CreateChildren 在 WM_CREATE 中创建下拉框、刷新按钮和提示。返回是否全部创建成功。
bool CreateChildren(ProcessPickerState& state)
{
    state.tooltip = CreateToolTipHost(state.hwnd);
    state.combo = PickerDetail::CreatePickerCombo(state.hwnd, kComboId, state.options.cueText);
    state.refresh = CreateIconButton(state.hwnd, kRefreshId, kGlyphRefresh, L"重新读取进程列表", state.tooltip,
        0, 0, Scale(24), Scale(24));
    if (!state.combo || !state.refresh) {
        return false;
    }
    // 提示挂在下拉框的编辑子窗口上，鼠标停在输入区时才会出现。
    COMBOBOXINFO info{};
    info.cbSize = sizeof(info);
    HWND hoverTarget = ::GetComboBoxInfo(state.combo, &info) && info.hwndItem ? info.hwndItem : state.combo;
    SetToolTipText(state.tooltip, hoverTarget, L"输入名称或 PID 筛选；选中后按 PID 和启动时间锁定");
    // 状态行提示：文字由 TTN_GETDISPINFO 现取，长路径被截断时悬停可看全文。
    if (state.tooltip && state.options.showStatus) {
        TOOLINFOW tool{};
        tool.cbSize = sizeof(tool);
        tool.uFlags = TTF_SUBCLASS;
        tool.hwnd = state.hwnd;
        tool.uId = kStatusToolId;
        tool.lpszText = LPSTR_TEXTCALLBACKW;
        ::SendMessageW(state.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    }
    state.loadTask = std::make_unique<AsyncSnapshotTask<SnapshotPtr>>(state.hwnd, kMsgLoadCompleted);
    return true;
}

// ProcessPickerProc 是选进程控件的窗口过程。
LRESULT CALLBACK ProcessPickerProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    ProcessPickerState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        // 状态在这里分配、在 WM_NCDESTROY 释放；CreateWindowExW 任何阶段失败都不会泄漏或重复释放。
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const ProcessPickerCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params || !params->options) {
            return FALSE;
        }
        auto owned = std::make_unique<ProcessPickerState>();
        owned->hwnd = hwnd;
        owned->notifyId = params->id;
        owned->options = *params->options;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        break;
    }
    case WM_CREATE:
        return state && CreateChildren(*state) ? 0 : -1;
    case WM_SIZE:
        if (state) {
            PickerDetail::LayoutPicker(hwnd, state->combo, state->refresh, state->options.showStatus, state->statusRect);
            UpdateStatusToolRect(*state);
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_NOTIFY: {
        // 状态行提示向控件索取文字：返回当前状态行的完整文本。
        auto* header = reinterpret_cast<NMHDR*>(lParam);
        if (state && header && header->hwndFrom == state->tooltip && header->code == TTN_GETDISPINFOW &&
            header->idFrom == kStatusToolId) {
            auto* info = reinterpret_cast<NMTTDISPINFOW*>(lParam);
            state->statusTipText = BuildStatus(*state).first;
            info->lpszText = state->statusTipText.data();
            return 0;
        }
        break;
    }
    case WM_SETFOCUS:
        // 焦点交给下拉框，页面 SetFocus(picker) 即可聚焦输入。
        if (state && state->combo) {
            ::SetFocus(state->combo);
        }
        return 0;
    case WM_ENABLE:
        // 禁用时子控件一起灰显，避免“看起来能点却没反应”。
        if (state) {
            ::EnableWindow(state->combo, wParam != FALSE);
            ::EnableWindow(state->refresh, wParam != FALSE);
            ::InvalidateRect(hwnd, nullptr, TRUE);
        }
        return 0;
    case WM_COMMAND:
        if (!state) {
            break;
        }
        if (LOWORD(wParam) == kComboId) {
            switch (HIWORD(wParam)) {
            case CBN_EDITCHANGE:
                HandleEditChange(*state);
                return 0;
            case CBN_SELCHANGE:
                HandleSelectionChange(*state);
                return 0;
            case CBN_DROPDOWN:
                // 还没读过或上次失败时，展开下拉即重新读取。
                if (state->listState == PickerListState::NotLoaded || state->listState == PickerListState::Failed) {
                    BeginLoad(*state);
                }
                return 0;
            default:
                return 0;
            }
        }
        if (LOWORD(wParam) == kRefreshId && HIWORD(wParam) == BN_CLICKED) {
            BeginLoad(*state);
            return 0;
        }
        break;
    case kMsgAutoRefresh:
        if (state && state->listState == PickerListState::NotLoaded) {
            BeginLoad(*state);
        }
        return 0;
    case kMsgLoadCompleted:
        if (state && state->loadTask) {
            state->loadTask->consume(hwnd, wParam, lParam);
        }
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        HDC dc = ::BeginPaint(hwnd, &paint);
        if (state) {
            RECT client{}; // 控件客户区。
            ::GetClientRect(hwnd, &client);
            const auto [text, tone] = BuildStatus(*state);
            PickerDetail::PaintPicker(dc, client, state->options.panelBackground,
                state->options.showStatus ? state->statusRect : RECT{}, text, tone);
            // 第一次真正画到屏幕上时才安排自动读取，隐藏页签里的控件不会提前枚举。
            if (state->options.autoRefresh && !state->autoRefreshQueued &&
                state->listState == PickerListState::NotLoaded) {
                state->autoRefreshQueued = true;
                ::PostMessageW(hwnd, kMsgAutoRefresh, 0, 0);
            }
        }
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_DESTROY:
        if (state && state->tooltip) {
            ::DestroyWindow(state->tooltip);
            state->tooltip = nullptr;
        }
        break;
    case WM_NCDESTROY:
        if (state) {
            if (state->loadTask) {
                state->loadTask->cancel();
            }
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            delete state;
        }
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// EnsureProcessPickerClass 注册窗口类（只注册一次）。
bool EnsureProcessPickerClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = ProcessPickerProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kProcessPickerClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

HWND CreateProcessPicker(HWND parent, const int id, const int x, const int y, const int width, const int height,
    const ProcessPickerOptions& options)
{
    if (!parent || !EnsureProcessPickerClass()) {
        return nullptr;
    }
    ProcessPickerCreateParams params; // 只在创建期间使用的参数，状态由窗口过程自己分配。
    params.id = id;
    params.options = &options;
    HWND picker = ::CreateWindowExW(WS_EX_CONTROLPARENT, kProcessPickerClass, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, (std::max)(1, width), (std::max)(1, height), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
    if (!picker) {
        return nullptr;
    }
    // 高度传 0 时按实际字体计算建议高度。
    if (height <= 0) {
        ::MoveWindow(picker, x, y, (std::max)(1, width), ProcessPickerPreferredHeight(picker), TRUE);
    }
    return picker;
}

int ProcessPickerPreferredHeight(HWND picker)
{
    const ProcessPickerState* state = StateFromWindow(picker);
    if (!state) {
        return Scale(24);
    }
    return PickerDetail::PreferredPickerHeight(state->combo, state->options.showStatus);
}

bool GetProcessPickerSelection(HWND picker, ProcessPickerSelection& selection)
{
    const ProcessPickerState* state = StateFromWindow(picker);
    if (!state || !state->selection) {
        return false;
    }
    selection = *state->selection;
    return true;
}

bool ResolveProcessPickerSelection(HWND picker, ProcessPickerSelection& selection, std::wstring* error)
{
    ProcessPickerState* state = StateFromWindow(picker);
    if (!state) {
        if (error) {
            *error = L"选进程控件不可用";
        }
        return false;
    }
    if (state->selection) {
        selection = *state->selection;
        return true;
    }
    const std::wstring text = PickerDetail::TrimPickerText(PickerDetail::PickerComboText(state->combo)); // 用户输入。
    if (text.empty()) {
        if (error) {
            *error = L"请选择一个进程";
        }
        return false;
    }

    // 纯数字按 PID 处理：先在列表中找，不在列表时直接读取该 PID 的创建时间。
    if (PickerDetail::IsDecimalText(text) && text.size() <= 10U) {
        const unsigned long long parsed = std::wcstoull(text.c_str(), nullptr, 10); // 解析出的 PID。
        if (parsed == 0ULL || parsed > 0xFFFFFFFFULL) {
            if (error) {
                *error = L"PID 必须是 1 到 4294967295 之间的整数";
            }
            return false;
        }
        const auto processId = static_cast<DWORD>(parsed);
        const int index = FindEntry(*state, processId, 0U);
        if (index >= 0) {
            LockEntry(*state, static_cast<std::size_t>(index));
            selection = *state->selection;
            return true;
        }
        ks::r3::process::ProcessIdentityEvidence evidence; // 打开进程与读取时间的结果。
        const ULONGLONG creation = ks::r3::process::QueryProcessCreationTimeR3(processId, 0U, &evidence);
        if (creation == 0U) {
            if (error) {
                *error = evidence.openError != 0U
                    ? L"无法打开 PID " + text + L" 的进程，可能已退出或权限不足（错误 " + std::to_wstring(evidence.openError) + L"）"
                    : L"读取 PID " + text + L" 的启动时间失败，进程可能已退出";
            }
            return false;
        }
        ProcessPickerSelection resolved; // 直接读取得到的进程。
        resolved.processId = processId;
        resolved.creationTime100ns = creation;
        resolved.imagePath = ks::r3::process::QueryProcessImagePath(processId, creation);
        resolved.imageName = PickerDetail::LeafNameFromPath(resolved.imagePath);
        state->selection = resolved;
        state->selectionInList = true;
        state->statusNote.clear();
        SetComboTextQuietly(*state, FormatProcessIdentity(resolved.imageName, processId, creation));
        InvalidateStatus(*state);
        selection = resolved;
        return true;
    }

    // 名称：优先完全同名，其次按显示文字/路径包含；恰好一个时锁定。
    if (!state->snapshot || !state->snapshot->success) {
        if (error) {
            *error = state->listState == PickerListState::Loading
                ? L"进程列表还在读取，请稍候再试"
                : L"进程列表不可用，请点刷新后从列表中选择";
        }
        return false;
    }
    const std::wstring lowered = PickerDetail::LowerPickerText(text); // 小写输入。
    std::vector<std::size_t> exact;     // 名称完全相同的候选。
    std::vector<std::size_t> partial;   // 显示文字或路径包含输入的候选。
    for (std::size_t index = 0; index < state->snapshot->entries.size(); ++index) {
        if (PickerDetail::LowerPickerText(state->snapshot->entries[index].imageName) == lowered) {
            exact.push_back(index);
        }
        if (state->snapshot->choices[index].searchKey.find(lowered) != std::wstring::npos) {
            partial.push_back(index);
        }
    }
    const std::vector<std::size_t>& matches = !exact.empty() ? exact : partial; // 实际采用的匹配集合。
    if (matches.size() == 1U) {
        LockEntry(*state, matches.front());
        InvalidateStatus(*state);
        selection = *state->selection;
        return true;
    }
    if (error) {
        *error = matches.empty()
            ? L"没有找到与“" + text + L"”匹配的进程"
            : L"有 " + std::to_wstring(matches.size()) + L" 个进程与“" + text + L"”匹配，请从列表中选择一个";
    }
    return false;
}

void SetProcessPickerPid(HWND picker, const DWORD processId, const std::uint64_t creationTime100ns, const bool notifyParent)
{
    ProcessPickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    state->selection.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    bool notified = false; // 预填匹配时 ApplyPrefill 已通知过，避免重复发送。
    if (processId == 0U) {
        state->prefill.reset();
        SetComboTextQuietly(*state, L"");
    } else {
        state->prefill = std::make_pair(processId, creationTime100ns);
        // 带创建时间时身份已确定，立即锁定；名称与路径等列表读到后补全。
        if (creationTime100ns != 0U) {
            ProcessPickerSelection locked;
            locked.processId = processId;
            locked.creationTime100ns = creationTime100ns;
            state->selection = locked;
        }
        SetComboTextQuietly(*state, creationTime100ns != 0U
            ? FormatProcessIdentity(L"", processId, creationTime100ns)
            : std::to_wstring(processId));
        // 列表已有就立即匹配；还没读过就现在开始读。
        if (state->snapshot && state->snapshot->success) {
            notified = ApplyPrefill(*state);
        } else if (state->listState == PickerListState::NotLoaded) {
            BeginLoad(*state);
        }
    }
    InvalidateStatus(*state);
    if (notifyParent && !notified) {
        NotifyParent(*state, kProcessPickerSelectionChanged);
    }
}

void ClearProcessPickerSelection(HWND picker)
{
    ProcessPickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    state->selection.reset();
    state->prefill.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    SetComboTextQuietly(*state, L"");
    InvalidateStatus(*state);
}

void RefreshProcessPicker(HWND picker)
{
    ProcessPickerState* state = StateFromWindow(picker);
    if (state) {
        BeginLoad(*state);
    }
}

PickerListState GetProcessPickerListState(HWND picker, std::wstring* detail)
{
    const ProcessPickerState* state = StateFromWindow(picker);
    if (!state) {
        return PickerListState::NotLoaded;
    }
    if (detail) {
        switch (state->listState) {
        case PickerListState::Failed:
            *detail = state->listError;
            break;
        case PickerListState::Ready:
            *detail = L"共 " + std::to_wstring(state->snapshot ? state->snapshot->entries.size() : 0U) + L" 个进程";
            break;
        case PickerListState::Empty:
            *detail = L"没有可选择的进程";
            break;
        case PickerListState::Loading:
            *detail = L"正在读取进程列表…";
            break;
        case PickerListState::NotLoaded:
            detail->clear();
            break;
        }
    }
    return state->listState;
}

} // namespace Ksword::Ui
