#include "ThreadPicker.h"

#include "AddressInput.h"
#include "AsyncTask.h"
#include "Controls.h"
#include "Dpi.h"
#include "IconButton.h"
#include "Theme.h"
#include "TimeFormat.h"

#include "../../shared/usermode/backend/process/ProcessNavigationIdentity.h"
#include "../../shared/usermode/backend/process/ProcessThreadsSupport.h"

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

// kThreadPickerClass 是选线程控件的窗口类名。
constexpr wchar_t kThreadPickerClass[] = L"KswordARKLight.ThreadPicker";
// kComboId / kRefreshId 是内部子控件编号。
constexpr int kComboId = 1;
constexpr int kRefreshId = 2;
// kMsgLoadCompleted 是后台读取完成消息。
constexpr UINT kMsgLoadCompleted = WM_APP + 0x2C0;
// kStatusToolId 是状态行悬停提示的工具编号。
constexpr UINT_PTR kStatusToolId = 1;

// ThreadPickerCreateParams 是传给 WM_NCCREATE 的创建参数。
struct ThreadPickerCreateParams {
    int id = 0;                                    // 控件 ID。
    const ThreadPickerOptions* options = nullptr;  // 创建选项（只在创建期间有效）。
};

// ThreadPickerEntry 是快照中的一个候选线程。
struct ThreadPickerEntry {
    DWORD threadId = 0;                  // 线程 ID。
    std::uint64_t creationTime100ns = 0; // 线程创建时间。
    std::uint64_t startAddress = 0;      // Win32 起始地址。
    bool startAddressKnown = false;      // 起始地址是否读到。
};

// ThreadPickerSnapshot 是一次后台读取的完整结果，交给界面线程后不再修改。
struct ThreadPickerSnapshot {
    DWORD processId = 0;                    // 本次读取针对的进程。
    std::uint64_t processCreationTime100ns = 0; // 本次读取针对的进程创建时间。
    bool success = false;                   // 读取是否成功。
    std::wstring error;                     // 失败时给用户看的原因。
    std::vector<ThreadPickerEntry> entries; // 按启动时间排序的候选。
    std::vector<PickerChoice> choices;      // 与 entries 一一对应的下拉项。
    std::size_t skippedWithoutTime = 0;     // 读不到启动时间、未列入候选的线程数。
};

using SnapshotPtr = std::shared_ptr<const ThreadPickerSnapshot>;

// ThreadPickerState 是控件实例状态，WM_NCCREATE 分配、WM_NCDESTROY 释放。
struct ThreadPickerState {
    HWND hwnd = nullptr;                    // 控件自身。
    HWND combo = nullptr;                   // 可搜索下拉框。
    HWND refresh = nullptr;                 // 刷新按钮。
    HWND tooltip = nullptr;                 // 悬停提示窗口。
    int notifyId = 0;                       // 通知父窗口时使用的控件 ID。
    ThreadPickerOptions options;            // 创建选项。
    RECT statusRect{};                      // 状态行区域。
    DWORD processId = 0;                    // 当前进程 PID；0 表示还没指定。
    std::uint64_t processCreationTime100ns = 0; // 当前进程创建时间。
    std::unique_ptr<AsyncSnapshotTask<SnapshotPtr>> loadTask; // 后台读取任务。
    SnapshotPtr snapshot;                   // 最近一次读取结果。
    PickerListState listState = PickerListState::NotLoaded; // 列表状态。
    std::optional<ThreadPickerSelection> selection; // 已锁定的线程。
    bool selectionInList = true;            // 锁定的线程是否在最新列表中。
    std::optional<std::pair<DWORD, std::uint64_t>> prefill; // 等待列表匹配的预填 TID 与创建时间。
    std::wstring statusNote;                // 预填说明。
    std::wstring statusTipText;             // 状态行提示文字缓冲。
    bool updatingCombo = false;             // 程序修改下拉框期间忽略其通知。
};

// StateFromWindow 取出窗口上挂的状态指针。
ThreadPickerState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<ThreadPickerState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// NotifyParent 以 WM_COMMAND 把通知码发给父窗口。
void NotifyParent(const ThreadPickerState& state, const WORD code)
{
    HWND parent = ::GetParent(state.hwnd); // 直接父窗口。
    if (parent && state.notifyId != 0) {
        ::SendMessageW(parent, WM_COMMAND, MAKEWPARAM(state.notifyId, code), reinterpret_cast<LPARAM>(state.hwnd));
    }
}

// IdentityFailureText 把进程身份核对失败的证据翻译成用户能看懂的原因。
std::wstring IdentityFailureText(const ks::r3::process::ProcessIdentityEvidence& evidence)
{
    if (evidence.timeKnown && !evidence.matched) {
        return L"进程已退出，PID 已被其它进程使用，请重新选择进程";
    }
    if (evidence.openError != 0U) {
        return L"无法打开进程，可能已退出或权限不足（错误 " + std::to_wstring(evidence.openError) + L"）";
    }
    return L"无法确认进程身份，进程可能已退出";
}

// LoadThreadSnapshot 在后台线程读取某进程的线程列表并生成下拉项。
// 入参：processId / processCreationTime100ns 为目标进程身份；返回只读快照。
SnapshotPtr LoadThreadSnapshot(const DWORD processId, const std::uint64_t processCreationTime100ns)
{
    auto snapshot = std::make_shared<ThreadPickerSnapshot>(); // 待返回的快照。
    snapshot->processId = processId;
    snapshot->processCreationTime100ns = processCreationTime100ns;

    // 读取前先核对进程身份：PID 被复用时不能把别的进程的线程列出来。
    if (processCreationTime100ns != 0U) {
        ks::r3::process::ProcessIdentityEvidence evidence; // 身份核对证据。
        if (ks::r3::process::QueryProcessCreationTimeR3(processId, processCreationTime100ns, &evidence) == 0U) {
            snapshot->error = IdentityFailureText(evidence);
            return snapshot;
        }
    }

    bool succeeded = false;     // 线程枚举是否成功。
    std::wstring status;        // 枚举状态文字（失败时含原始系统错误）。
    ks::r3::process_detail::detail::ThreadEnumerationEvidence evidence; // 枚举完整性证据。
    std::vector<ks::r3::process_detail::ProcessThreadInfo> rows =
        ks::r3::process_detail::detail::CollectThreads(processId, succeeded, status, &evidence);
    if (!succeeded) {
        snapshot->error = status.empty() ? L"读取线程列表失败，点刷新重试" : L"读取线程列表失败，点刷新重试（" + status + L"）";
        return snapshot;
    }
    // 枚举后再核对一次，防止读取期间进程退出、PID 被复用。
    if (processCreationTime100ns != 0U &&
        ks::r3::process::QueryProcessCreationTimeR3(processId, processCreationTime100ns) == 0U) {
        snapshot->error = L"读取期间进程已退出，请重新选择进程";
        return snapshot;
    }

    // 只有读到启动时间的线程才能按“TID + 启动时间”唯一锁定。
    for (const auto& row : rows) {
        if (!row.identityKnown || row.creationTime100ns == 0U) {
            ++snapshot->skippedWithoutTime;
            continue;
        }
        ThreadPickerEntry entry;
        entry.threadId = row.threadId;
        entry.creationTime100ns = row.creationTime100ns;
        entry.startAddress = static_cast<std::uint64_t>(row.startAddress);
        entry.startAddressKnown = row.startAddressKnown;
        snapshot->entries.push_back(entry);
    }
    // 按启动时间升序：主线程通常排在最前。
    std::sort(snapshot->entries.begin(), snapshot->entries.end(),
        [](const ThreadPickerEntry& left, const ThreadPickerEntry& right) {
            return left.creationTime100ns != right.creationTime100ns
                ? left.creationTime100ns < right.creationTime100ns
                : left.threadId < right.threadId;
        });

    // 生成下拉项：TID、启动时间，能取到时附起始地址。
    snapshot->choices.reserve(snapshot->entries.size());
    for (std::size_t index = 0; index < snapshot->entries.size(); ++index) {
        const ThreadPickerEntry& entry = snapshot->entries[index];
        PickerChoice choice;
        choice.label = L"TID " + std::to_wstring(entry.threadId) + L" · " + FormatStartedAt(entry.creationTime100ns);
        if (entry.startAddressKnown) {
            choice.label += L" · 起始 " + FormatAddress(entry.startAddress);
        }
        choice.searchKey = PickerDetail::LowerPickerText(choice.label);
        choice.sourceIndex = index;
        snapshot->choices.push_back(std::move(choice));
    }
    snapshot->success = true;
    return snapshot;
}

// SelectionFromEntry 把快照中的一项转换成对外的选中结构。
ThreadPickerSelection SelectionFromEntry(const ThreadPickerState& state, const ThreadPickerEntry& entry)
{
    ThreadPickerSelection selection;
    selection.threadId = entry.threadId;
    selection.creationTime100ns = entry.creationTime100ns;
    selection.startAddress = entry.startAddress;
    selection.startAddressKnown = entry.startAddressKnown;
    selection.processId = state.processId;
    selection.processCreationTime100ns = state.processCreationTime100ns;
    return selection;
}

// FindEntry 按 TID（及非 0 的创建时间）查找候选；返回下标或 -1。
int FindEntry(const ThreadPickerState& state, const DWORD threadId, const std::uint64_t creationTime100ns)
{
    if (!state.snapshot) {
        return -1;
    }
    const auto& entries = state.snapshot->entries; // 当前快照候选。
    for (std::size_t index = 0; index < entries.size(); ++index) {
        if (entries[index].threadId == threadId &&
            (creationTime100ns == 0U || entries[index].creationTime100ns == creationTime100ns)) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

// SetComboTextQuietly 修改下拉框文字但不触发搜索与选中清除。
void SetComboTextQuietly(ThreadPickerState& state, const std::wstring& text)
{
    state.updatingCombo = true;
    PickerDetail::SetPickerComboText(state.combo, text);
    state.updatingCombo = false;
}

// LockEntry 锁定快照中的某一项并显示它的完整文字。
void LockEntry(ThreadPickerState& state, const std::size_t index)
{
    state.selection = SelectionFromEntry(state, state.snapshot->entries[index]);
    state.selectionInList = true;
    state.statusNote.clear();
    SetComboTextQuietly(state, state.snapshot->choices[index].label);
}

// SkippedSuffix 返回“另有 N 个线程读不到启动时间”的补充说明；没有时返回空。
std::wstring SkippedSuffix(const ThreadPickerState& state)
{
    if (!state.snapshot || state.snapshot->skippedWithoutTime == 0U) {
        return {};
    }
    return L"，另有 " + std::to_wstring(state.snapshot->skippedWithoutTime) + L" 个读不到启动时间未列出";
}

// BuildStatus 根据当前状态生成状态行文字与颜色。
std::pair<std::wstring, PickerStatusTone> BuildStatus(const ThreadPickerState& state)
{
    switch (state.listState) {
    case PickerListState::NotLoaded:
        return { state.processId == 0U ? L"先选择进程" : L"点刷新读取线程列表", PickerStatusTone::Muted };
    case PickerListState::Loading:
        return { L"正在读取线程列表…", PickerStatusTone::Muted };
    case PickerListState::Failed:
        return { state.snapshot ? state.snapshot->error : std::wstring(L"读取线程列表失败，点刷新重试"), PickerStatusTone::Error };
    case PickerListState::Empty:
        return { L"该进程没有可选择的线程" + SkippedSuffix(state), PickerStatusTone::Muted };
    case PickerListState::Ready:
        break;
    }
    if (state.selection && !state.selectionInList) {
        return { L"所选线程不在最新列表中，可能已结束", PickerStatusTone::Error };
    }
    if (!state.selection && !state.statusNote.empty()) {
        return { state.statusNote, PickerStatusTone::Error };
    }
    const std::size_t count = state.snapshot ? state.snapshot->entries.size() : 0U; // 候选数量。
    return { L"共 " + std::to_wstring(count) + L" 个线程" + SkippedSuffix(state), PickerStatusTone::Muted };
}

// InvalidateStatus 重绘状态行。
void InvalidateStatus(ThreadPickerState& state)
{
    if (state.options.showStatus) {
        ::InvalidateRect(state.hwnd, &state.statusRect, TRUE);
    }
}

// UpdateStatusToolRect 让状态行提示区域跟随布局。
void UpdateStatusToolRect(ThreadPickerState& state)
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

// ApplyPrefill 列表读到后处理等待中的预填 TID。
// 返回：是否已向父窗口发送过“选中变化”通知（调用方据此避免重复通知）。
bool ApplyPrefill(ThreadPickerState& state)
{
    if (!state.prefill || !state.snapshot || !state.snapshot->success) {
        return false;
    }
    const auto [threadId, creationTime] = *state.prefill; // 预填的 TID 与创建时间。
    state.prefill.reset();
    const int index = FindEntry(state, threadId, creationTime);
    if (index >= 0) {
        LockEntry(state, static_cast<std::size_t>(index));
        NotifyParent(state, kThreadPickerSelectionChanged);
        return true;
    }
    if (creationTime != 0U) {
        state.selectionInList = false;
        return false;
    }
    state.statusNote = L"TID " + std::to_wstring(threadId) + L" 不在该进程的线程列表中，可能已结束";
    return false;
}

// ApplySnapshot 把后台结果装进控件。结果与当前进程不一致（用户已换进程）时丢弃。
void ApplySnapshot(ThreadPickerState& state, SnapshotPtr snapshot)
{
    if (!snapshot || snapshot->processId != state.processId ||
        snapshot->processCreationTime100ns != state.processCreationTime100ns) {
        return;
    }
    state.snapshot = std::move(snapshot);
    if (!state.snapshot->success) {
        state.listState = PickerListState::Failed;
    } else {
        state.listState = state.snapshot->entries.empty() ? PickerListState::Empty : PickerListState::Ready;
    }

    const std::wstring text = PickerDetail::PickerComboText(state.combo); // 当前输入文字。
    static const std::vector<PickerChoice> kNoChoices; // 读取失败时用空列表清掉旧候选，不复制快照。
    state.updatingCombo = true;
    PickerDetail::FillPickerCombo(state.combo, state.snapshot->success ? state.snapshot->choices : kNoChoices,
        state.selection ? std::wstring() : text, text);
    state.updatingCombo = false;

    // 已锁定的线程：在新列表中补全起始地址，找不到时提醒“可能已结束”。
    if (state.selection && !state.prefill && state.snapshot->success) {
        const int index = FindEntry(state, state.selection->threadId, state.selection->creationTime100ns);
        state.selectionInList = index >= 0;
        if (index >= 0) {
            LockEntry(state, static_cast<std::size_t>(index));
        }
    }
    ApplyPrefill(state);
    InvalidateStatus(state);
    NotifyParent(state, kThreadPickerListChanged);
}

// BeginLoad 发起一次后台读取；没有指定进程时什么也不做。
void BeginLoad(ThreadPickerState& state)
{
    if (!state.loadTask || state.processId == 0U) {
        return;
    }
    state.listState = PickerListState::Loading;
    InvalidateStatus(state);
    const DWORD processId = state.processId;                         // 工作线程只拿值拷贝。
    const std::uint64_t processCreation = state.processCreationTime100ns;
    HWND hwnd = state.hwnd;                                          // 交付时按窗口重新取状态。
    state.loadTask->request(
        [processId, processCreation]() {
            return LoadThreadSnapshot(processId, processCreation);
        },
        [hwnd, processId, processCreation](std::uint64_t, std::optional<SnapshotPtr>&& result, std::exception_ptr error) {
            ThreadPickerState* current = StateFromWindow(hwnd);
            if (!current) {
                return;
            }
            if (error || !result.has_value() || !*result) {
                auto failed = std::make_shared<ThreadPickerSnapshot>();
                failed->processId = processId;
                failed->processCreationTime100ns = processCreation;
                failed->error = L"读取线程列表时出现异常，点刷新重试";
                ApplySnapshot(*current, failed);
                return;
            }
            ApplySnapshot(*current, std::move(*result));
        });
}

// HandleEditChange 处理用户输入：撤销锁定并按输入过滤。
void HandleEditChange(ThreadPickerState& state)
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
        NotifyParent(state, kThreadPickerSelectionChanged);
    }
}

// HandleSelectionChange 处理用户从下拉列表选中一项。
void HandleSelectionChange(ThreadPickerState& state)
{
    if (state.updatingCombo || !state.snapshot) {
        return;
    }
    std::size_t index = 0; // 选中项在快照中的下标。
    if (!PickerDetail::SelectedPickerSource(state.combo, index) || index >= state.snapshot->entries.size()) {
        return;
    }
    state.selection = SelectionFromEntry(state, state.snapshot->entries[index]);
    state.selectionInList = true;
    state.prefill.reset();
    state.statusNote.clear();
    InvalidateStatus(state);
    NotifyParent(state, kThreadPickerSelectionChanged);
}

// CreateChildren 在 WM_CREATE 中创建子控件与提示。
bool CreateChildren(ThreadPickerState& state)
{
    state.tooltip = CreateToolTipHost(state.hwnd);
    state.combo = PickerDetail::CreatePickerCombo(state.hwnd, kComboId, state.options.cueText);
    state.refresh = CreateIconButton(state.hwnd, kRefreshId, kGlyphRefresh, L"重新读取该进程的线程列表", state.tooltip,
        0, 0, Scale(24), Scale(24));
    if (!state.combo || !state.refresh) {
        return false;
    }
    COMBOBOXINFO info{};
    info.cbSize = sizeof(info);
    HWND hoverTarget = ::GetComboBoxInfo(state.combo, &info) && info.hwndItem ? info.hwndItem : state.combo;
    SetToolTipText(state.tooltip, hoverTarget, L"输入 TID 或地址筛选；选中后按 TID 和启动时间锁定");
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

// ThreadPickerProc 是选线程控件的窗口过程。
LRESULT CALLBACK ThreadPickerProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    ThreadPickerState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const ThreadPickerCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params || !params->options) {
            return FALSE;
        }
        auto owned = std::make_unique<ThreadPickerState>();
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
        if (state && state->combo) {
            ::SetFocus(state->combo);
        }
        return 0;
    case WM_ENABLE:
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

// EnsureThreadPickerClass 注册窗口类（只注册一次）。
bool EnsureThreadPickerClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = ThreadPickerProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kThreadPickerClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

HWND CreateThreadPicker(HWND parent, const int id, const int x, const int y, const int width, const int height,
    const ThreadPickerOptions& options)
{
    if (!parent || !EnsureThreadPickerClass()) {
        return nullptr;
    }
    ThreadPickerCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    params.options = &options;
    HWND picker = ::CreateWindowExW(WS_EX_CONTROLPARENT, kThreadPickerClass, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, (std::max)(1, width), (std::max)(1, height), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
    if (!picker) {
        return nullptr;
    }
    if (height <= 0) {
        ::MoveWindow(picker, x, y, (std::max)(1, width), ThreadPickerPreferredHeight(picker), TRUE);
    }
    return picker;
}

int ThreadPickerPreferredHeight(HWND picker)
{
    const ThreadPickerState* state = StateFromWindow(picker);
    if (!state) {
        return Scale(24);
    }
    return PickerDetail::PreferredPickerHeight(state->combo, state->options.showStatus);
}

void SetThreadPickerProcess(HWND picker, const DWORD processId, const std::uint64_t processCreationTime100ns)
{
    ThreadPickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    const bool hadSelection = state->selection.has_value(); // 换进程前是否锁定了线程。
    state->processId = processId;
    state->processCreationTime100ns = processCreationTime100ns;
    state->selection.reset();
    state->prefill.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    state->snapshot.reset();
    state->listState = PickerListState::NotLoaded;
    // 换进程后旧候选全部作废：清空下拉项与输入。
    state->updatingCombo = true;
    PickerDetail::FillPickerCombo(state->combo, {}, {}, {});
    state->updatingCombo = false;
    if (processId != 0U) {
        BeginLoad(*state);
    }
    InvalidateStatus(*state);
    if (hadSelection) {
        NotifyParent(*state, kThreadPickerSelectionChanged);
    }
}

void SetThreadPickerTid(HWND picker, const DWORD threadId, const std::uint64_t creationTime100ns, const bool notifyParent)
{
    ThreadPickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    state->selection.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    bool notified = false; // 预填匹配时 ApplyPrefill 已通知过，避免重复发送。
    if (threadId == 0U) {
        state->prefill.reset();
        SetComboTextQuietly(*state, L"");
    } else {
        state->prefill = std::make_pair(threadId, creationTime100ns);
        // 带创建时间时身份已确定，立即锁定；起始地址等列表读到后补全。
        if (creationTime100ns != 0U) {
            ThreadPickerSelection locked;
            locked.threadId = threadId;
            locked.creationTime100ns = creationTime100ns;
            locked.processId = state->processId;
            locked.processCreationTime100ns = state->processCreationTime100ns;
            state->selection = locked;
        }
        SetComboTextQuietly(*state, creationTime100ns != 0U
            ? L"TID " + std::to_wstring(threadId) + L" · " + FormatStartedAt(creationTime100ns)
            : std::to_wstring(threadId));
        if (state->snapshot && state->snapshot->success) {
            notified = ApplyPrefill(*state);
        } else if (state->listState == PickerListState::NotLoaded) {
            BeginLoad(*state);
        }
    }
    InvalidateStatus(*state);
    if (notifyParent && !notified) {
        NotifyParent(*state, kThreadPickerSelectionChanged);
    }
}

bool GetThreadPickerSelection(HWND picker, ThreadPickerSelection& selection)
{
    const ThreadPickerState* state = StateFromWindow(picker);
    if (!state || !state->selection) {
        return false;
    }
    selection = *state->selection;
    return true;
}

bool ResolveThreadPickerSelection(HWND picker, ThreadPickerSelection& selection, std::wstring* error)
{
    ThreadPickerState* state = StateFromWindow(picker);
    if (!state) {
        if (error) {
            *error = L"选线程控件不可用";
        }
        return false;
    }
    if (state->selection) {
        selection = *state->selection;
        return true;
    }
    if (state->processId == 0U) {
        if (error) {
            *error = L"请先选择进程";
        }
        return false;
    }
    const std::wstring text = PickerDetail::TrimPickerText(PickerDetail::PickerComboText(state->combo)); // 用户输入。
    if (text.empty()) {
        if (error) {
            *error = L"请选择一个线程";
        }
        return false;
    }
    if (!state->snapshot || !state->snapshot->success) {
        if (error) {
            *error = state->listState == PickerListState::Loading
                ? L"线程列表还在读取，请稍候再试"
                : L"线程列表不可用，请点刷新后从列表中选择";
        }
        return false;
    }

    // 纯数字按 TID 查找；其它文字按显示内容包含匹配，恰好一个才锁定。
    std::vector<std::size_t> matches; // 匹配到的候选下标。
    if (PickerDetail::IsDecimalText(text) && text.size() <= 10U) {
        const unsigned long long parsed = std::wcstoull(text.c_str(), nullptr, 10); // 解析出的 TID。
        const int index = parsed <= 0xFFFFFFFFULL ? FindEntry(*state, static_cast<DWORD>(parsed), 0U) : -1;
        if (index >= 0) {
            matches.push_back(static_cast<std::size_t>(index));
        } else {
            if (error) {
                *error = L"TID " + text + L" 不在该进程的线程列表中";
            }
            return false;
        }
    } else {
        const std::wstring lowered = PickerDetail::LowerPickerText(text); // 小写输入。
        for (std::size_t index = 0; index < state->snapshot->choices.size(); ++index) {
            if (state->snapshot->choices[index].searchKey.find(lowered) != std::wstring::npos) {
                matches.push_back(index);
            }
        }
    }
    if (matches.size() == 1U) {
        LockEntry(*state, matches.front());
        InvalidateStatus(*state);
        selection = *state->selection;
        return true;
    }
    if (error) {
        *error = matches.empty()
            ? L"没有找到与“" + text + L"”匹配的线程"
            : L"有 " + std::to_wstring(matches.size()) + L" 个线程与“" + text + L"”匹配，请从列表中选择一个";
    }
    return false;
}

void ClearThreadPickerSelection(HWND picker)
{
    ThreadPickerState* state = StateFromWindow(picker);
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

void RefreshThreadPicker(HWND picker)
{
    ThreadPickerState* state = StateFromWindow(picker);
    if (state) {
        BeginLoad(*state);
    }
}

PickerListState GetThreadPickerListState(HWND picker, std::wstring* detail)
{
    const ThreadPickerState* state = StateFromWindow(picker);
    if (!state) {
        return PickerListState::NotLoaded;
    }
    if (detail) {
        *detail = BuildStatus(*state).first;
    }
    return state->listState;
}

} // namespace Ksword::Ui
