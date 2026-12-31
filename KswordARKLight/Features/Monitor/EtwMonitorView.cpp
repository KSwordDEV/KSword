#include "../../../shared/usermode/backend/process/EventProcessImagePath.h"
#include "EtwMonitorView.h"
#include "MonitorFilterWindow.h"

#include "../../Ui/Controls.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/FilterBar.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "EtwFilterDialog.h"

#include <commctrl.h>
#include <shellapi.h>
#include <windowsx.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <iomanip>
#include <iterator>
#include <regex>
#include <sstream>
#include <string_view>
#include <vector>
#include <unordered_set>

namespace Ksword::Features::Monitor {
namespace {
using namespace ks::r3::process;

constexpr wchar_t kEtwMonitorViewClass[] = L"KswordARKLight.EtwMonitorView";
constexpr int kStartButtonId = 52001;
constexpr int kStopButtonId = 52002;
constexpr int kFilterButtonId = 52003;
constexpr int kClearButtonId = 52004;
constexpr int kExportButtonId = 52007;
constexpr int kListId = 52005;
constexpr int kLocalFilterBarId = 52006;
constexpr int kCategoryComboId = 52008;
constexpr int kLevelComboId = 52009;
constexpr UINT kLocalFilterMessage = WM_APP + 63;
constexpr UINT kExternalProcessFilterMessage = WM_APP + 64;
constexpr UINT kExternalFilterDialogMessage = WM_APP + 67; // 与session完成和图标回调保持独立。
constexpr UINT kEtwMenuBlockProvider = 52620; // 屏蔽原Provider身份。
constexpr UINT kEtwMenuBlockEvent = 52621; // 屏蔽原Provider+ID身份。
constexpr UINT kEtwMenuClearExclusions = 52622; // 恢复独立屏蔽层。
constexpr UINT kSessionControlMessage = WM_APP + 65;
constexpr UINT kIconsReadyMessage = WM_APP + 66;
constexpr UINT_PTR kEventFlushTimerId = 52061;
constexpr UINT kEventFlushIntervalMs = 150;
constexpr std::size_t kMaxEventRows = 5000;
constexpr std::size_t kMaxEventsPerFlush = 200;
constexpr wchar_t kEtwEventDetailClass[] = L"KswordARKLight.EtwEventDetail";
constexpr UINT kEtwMenuDetail = 52601;
constexpr UINT kEtwMenuCopyRow = 52602;
constexpr UINT kEtwMenuCopyDetail = 52603;
constexpr UINT kEtwMenuClear = 52604;
constexpr UINT kEtwMenuStart = 52605;
constexpr UINT kEtwMenuStop = 52606;
constexpr UINT kEtwMenuFilter = 52607;
constexpr UINT kEtwMenuCopyCell = 52608;
constexpr UINT kEtwMenuCopyVisible = 52609;
constexpr UINT kEtwMenuOpenProcess = 52610;
constexpr UINT kEtwMenuExportVisible = 52611;

void EnsureViewClass() {
    static bool registered = false;
    if (registered) {
        return;
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = &EtwMonitorView::WndProc;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = Ksword::Ui::AppTheme().windowBrush();
    wc.lpszClassName = kEtwMonitorViewClass;
    ::RegisterClassW(&wc);
    registered = true;
}

// DetailWindowProc owns a small read-only detail window used by ETW row
// double-click. Inputs are ordinary Win32 messages; processing creates and
// resizes one multiline EDIT child containing the supplied text; output is the
// standard message LRESULT.
LRESULT CALLBACK DetailWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        auto* text = static_cast<std::wstring*>(create ? create->lpCreateParams : nullptr);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(text));
        return TRUE;
    }
    case WM_CREATE: {
        auto* text = reinterpret_cast<std::wstring*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        HWND edit = ::CreateWindowExW(WS_EX_CLIENTEDGE,
            L"EDIT",
            text ? text->c_str() : L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
            0,
            0,
            0,
            0,
            hwnd,
            nullptr,
            ::GetModuleHandleW(nullptr),
            nullptr);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(edit));
        if (edit != nullptr) {
            ::SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(Ksword::Ui::SystemUIFont()), TRUE);
            Ksword::Ui::AttachTextFindSupport(edit);
        }
        delete text;
        return 0;
    }
    case WM_SIZE: {
        HWND edit = reinterpret_cast<HWND>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (edit != nullptr) {
            ::MoveWindow(edit, 0, 0, LOWORD(lParam), HIWORD(lParam), TRUE);
        }
        return 0;
    }
    case WM_CLOSE:
        ::DestroyWindow(hwnd);
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

// EnsureDetailWindowClass registers the ETW detail window class once. Input is
// none; processing is idempotent; no value is returned.
void EnsureDetailWindowClass() {
    static bool registered = false;
    if (registered) {
        return;
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = DetailWindowProc;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = kEtwEventDetailClass;
    ::RegisterClassW(&wc);
    registered = true;
}

void InsertColumn(HWND list, int index, const wchar_t* title, int width) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    column.pszText = const_cast<LPWSTR>(title);
    column.cx = width;
    ListView_InsertColumn(list, index, &column);
}

std::wstring NumberText(const unsigned long long value) {
    wchar_t buffer[64] = {};
    std::swprintf(buffer, std::size(buffer), L"%llu", value);
    return buffer;
}

bool ContainsCaseInsensitive(const std::wstring& value, const std::wstring& query) {
    if (query.empty()) {
        return true;
    }
    const auto found = std::search(value.begin(), value.end(), query.begin(), query.end(), [](const wchar_t left, const wchar_t right) {
        return std::towlower(left) == std::towlower(right);
    });
    return found != value.end();
}

// MatchesEvent tests one captured event against the current query. Events are
// matched field by field instead of through the shared row filter because the
// ETW table is fed from a live ring of EtwEvent records rather than from a
// materialized VirtualListRow snapshot. A non-null pattern means the ".*" toggle
// is on and the expression compiled.
bool MatchesEvent(const EtwEvent& eventRow, const std::wstring& query, const std::wregex* pattern) {
    constexpr std::wstring_view pidPrefix = L"pid:";
    if (query.size() > pidPrefix.size() && query.compare(0, pidPrefix.size(), pidPrefix) == 0) {
        return query.substr(pidPrefix.size()) == NumberText(eventRow.processId);
    }
    const auto matches = [&query, pattern](const std::wstring& text) {
        return pattern != nullptr ? std::regex_search(text, *pattern) : ContainsCaseInsensitive(text, query);
    };
    return matches(NumberText(eventRow.processId)) ||
        matches(eventRow.timeText) ||
        matches(eventRow.providerText) ||
        matches(NumberText(eventRow.threadId)) ||
        matches(NumberText(eventRow.eventId)) ||
        matches(NumberText(eventRow.level)) ||
        matches(eventRow.summary);
}

// CopyTextToClipboard writes Unicode text for ETW menu actions. Inputs are owner
// HWND and text; processing transfers CF_UNICODETEXT to the system clipboard;
// output reports success.
bool CopyTextToClipboard(HWND owner, const std::wstring& text) {
    return Ksword::Ui::CopyTextToClipboard(owner, text, L"ETW 监控");
}

} // namespace

EtwMonitorView::EtwMonitorView() = default;

EtwMonitorView::~EtwMonitorView() {
    iconLoader_.reset();
    retireSession();
    if (eventImageList_ != nullptr) {
        ImageList_Destroy(eventImageList_);
        eventImageList_ = nullptr;
    }
}

bool EtwMonitorView::create(HWND parent, const RECT& bounds) {
    EnsureViewClass();
    hwnd_ = ::CreateWindowExW(
        0,
        kEtwMonitorViewClass,
        L"ETW Monitor",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        bounds.left,
        bounds.top,
        bounds.right - bounds.left,
        bounds.bottom - bounds.top,
        parent,
        nullptr,
        ::GetModuleHandleW(nullptr),
        this);
    return hwnd_ != nullptr;
}

HWND EtwMonitorView::hwnd() const {
    return hwnd_;
}

void EtwMonitorView::setDeleteOnDestroy(const bool enabled) {
    deleteOnDestroy_ = enabled;
}

LRESULT CALLBACK EtwMonitorView::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    EtwMonitorView* view = reinterpret_cast<EtwMonitorView*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        view = cs ? static_cast<EtwMonitorView*>(cs->lpCreateParams) : nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(view));
        if (view != nullptr) {
            view->hwnd_ = hwnd;
        }
    }
    return view != nullptr ? view->handleMessage(hwnd, msg, wParam, lParam) : ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT EtwMonitorView::handleMessage(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        createControls();
        layout();
        ::SetTimer(hwnd_, kEventFlushTimerId, kEventFlushIntervalMs, nullptr);
        updateButtonState();
        return 0;
    case WM_SHOWWINDOW:
        if (wParam && eventProjectionDirty_) {
            commitEventProjection(deferredViewAnchor_);
        }
        break;
    case WM_SIZE:
        layout();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wParam) == kLocalFilterBarId && HIWORD(wParam) == EN_CHANGE) {
            requestLocalFilter(Ksword::Ui::GetFilterBarText(localFilterBar_));
            return 0;
        }
        if ((LOWORD(wParam) == kCategoryComboId || LOWORD(wParam) == kLevelComboId) &&
            HIWORD(wParam) == CBN_SELCHANGE) {
            // requestLocalFilter re-reads both combos and bumps the generation
            // when either selection actually changed, so a stray notification
            // does not throw away the accumulated projection.
            requestLocalFilter(Ksword::Ui::GetFilterBarText(localFilterBar_));
            return 0;
        }
        if (LOWORD(wParam) == kStartButtonId) {
            startSession();
            return 0;
        }
        if (LOWORD(wParam) == kStopButtonId) {
            stopSession();
            return 0;
        }
        if (LOWORD(wParam) == kFilterButtonId) {
            openFilterDialog();
            return 0;
        }
        if (LOWORD(wParam) == kClearButtonId) {
            clearPendingEvents();
            eventRows_.clear();
            clearEventList();
            return 0;
        }
        if (LOWORD(wParam) == kExportButtonId) {
            exportVisibleEventRows();
            return 0;
        }
        break;
    case WM_NOTIFY:
        if (const auto* header = reinterpret_cast<const NMHDR*>(lParam);
            header != nullptr && header->hwndFrom == eventList_ && header->code == LVN_GETDISPINFOW) {
            handleVirtualEventDisplayInfo(reinterpret_cast<NMLVDISPINFOW*>(lParam));
            return 0;
        }
        if (const auto* header = reinterpret_cast<const NMHDR*>(lParam);
            header != nullptr && header->hwndFrom == eventList_ && header->code == NM_DBLCLK) {
            openSelectedEventDetail();
            return 0;
        }
        if (const auto* header = reinterpret_cast<const NMHDR*>(lParam);
            header != nullptr && header->hwndFrom == eventList_ && header->code == NM_RCLICK) {
            POINT pt{};
            ::GetCursorPos(&pt);
            showEventContextMenu(pt);
            return 0;
        }
        break;
    case WM_CONTEXTMENU:
        if (reinterpret_cast<HWND>(wParam) == eventList_) {
            POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            if (pt.x == -1 && pt.y == -1) {
                RECT rc{};
                ::GetWindowRect(eventList_, &rc);
                pt = { rc.left + 24, rc.top + 24 };
            }
            showEventContextMenu(pt);
            return 0;
        }
        break;
    case Ksword::Ui::kBeginNativeRetirementMessage:
        retirementCancelled_ = false;
        retireSession();
        return 0;
    case Ksword::Ui::kPollNativeRetirementMessage:
        return pollRetirement() ? 0 : 1;
    case Ksword::Ui::kCancelNativeRetirementMessage:
        retirementCancelled_ = true;
        pollRetirement();
        return 0;
    case WM_TIMER:
        if (wParam == kEventFlushTimerId) {
            if (retirementCancelled_) pollRetirement();
            flushPendingEvents();
            return 0;
        }
        break;
    case kSessionControlMessage:
        if (sessionTask_) sessionTask_->consume(hwnd, wParam, lParam);
        return 0;
    case kIconsReadyMessage:
        if (iconLoader_) {
            const auto changed = iconLoader_->consume(wParam);
            const std::unordered_set<std::wstring> keys(changed.begin(), changed.end());
            const int top = (std::max)(0, ListView_GetTopIndex(eventList_));
            const int end = (std::min)(static_cast<int>(visibleEventIndexes_.size()),
                top + ListView_GetCountPerPage(eventList_) + 1);
            for (int item = top; item < end; ++item) {
                const auto index = visibleEventIndexes_[static_cast<std::size_t>(item)];
                if (index < eventRows_.size() && keys.contains(std::to_wstring(eventRows_[index]->processId))) {
                    ListView_RedrawItems(eventList_, item, item);
                }
            }
        }
        return 0;
    case kLocalFilterMessage:
        if (localFilterTask_ && localFilterTask_->consume(hwnd, wParam, lParam)) {
            return 0;
        }
        break;
    case kExternalProcessFilterMessage:
        if (wParam != 0 && localFilterBar_) {
            const std::wstring query = L"pid:" + std::to_wstring(static_cast<DWORD>(wParam));
            Ksword::Ui::SetFilterBarText(localFilterBar_, query, false);
            requestLocalFilter(query);
            Ksword::Ui::FocusFilterBar(localFilterBar_);
            return 1;
        }
        return 0;
    case kExternalFilterDialogMessage:
        openFilterDialog();
        return 1;
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wParam);
        ::SetBkMode(dc, TRANSPARENT);
        ::SetTextColor(dc, Ksword::Ui::AppTheme().textColor);
        return reinterpret_cast<LRESULT>(Ksword::Ui::AppTheme().windowBrush());
    }
    case WM_DESTROY:
        if (filterTooltip_) {
            ::DestroyWindow(filterTooltip_);
            filterTooltip_ = nullptr;
        }
        iconLoader_.reset();
        ::KillTimer(hwnd_, kEventFlushTimerId);
        if (localFilterTask_) {
            localFilterTask_->cancel();
        }
        retireSession();
        return 0;
    case WM_NCDESTROY:
        if (deleteOnDestroy_) {
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            delete this;
            return 0;
        }
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, msg, wParam, lParam);
}

void EtwMonitorView::createControls() {
    startButton_ = Ksword::Ui::CreateButton(hwnd_, kStartButtonId, L"开始", 12, 12, 78, 28);
    stopButton_ = Ksword::Ui::CreateButton(hwnd_, kStopButtonId, L"停止", 96, 12, 78, 28);
    filterButton_ = Ksword::Ui::CreateButton(hwnd_, kFilterButtonId, L"筛选器...", 180, 12, 96, 28);
    clearButton_ = Ksword::Ui::CreateButton(hwnd_, kClearButtonId, L"清空", 282, 12, 78, 28);
    exportButton_ = Ksword::Ui::CreateButton(hwnd_, kExportButtonId, L"导出...", 366, 12, 88, 28);
    filterTooltip_ = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, hwnd_, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    const std::pair<HWND, const wchar_t*> tooltips[]{
        {startButton_, L"按已确认的订阅范围和前置规则开始同一个ETW会话。"},
        {stopButton_, L"停止当前会话并保留已收到的事件。"},
        {filterButton_, L"打开原ETW筛选器，编辑前后置规则并导入或导出原Qt配置。"},
        {clearButton_, L"清空当前页面已保留的事件列表。"},
        {exportButton_, L"导出当前可见事件，保留当前筛选后的显示顺序。"}
    };
    for (const auto& [control, text] : tooltips) {
        TOOLINFOW tip{sizeof(tip)};
        tip.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        tip.hwnd = hwnd_;
        tip.uId = reinterpret_cast<UINT_PTR>(control);
        tip.lpszText = const_cast<wchar_t*>(text);
        ::SendMessageW(filterTooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tip));
    }
    statusText_ = Ksword::Ui::CreateText(hwnd_, 0, L"ETW 已停止。筛选器在弹窗中配置。", 470, 18, 520, 22);
    categoryCombo_ = ::CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCategoryComboId)),
        ::GetModuleHandleW(nullptr), nullptr);
    levelCombo_ = ::CreateWindowExW(0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLevelComboId)),
        ::GetModuleHandleW(nullptr), nullptr);
    if (categoryCombo_ != nullptr) {
        for (int value = 0; value <= static_cast<int>(EtwCategory::Other); ++value) {
            ::SendMessageW(categoryCombo_, CB_ADDSTRING, 0,
                reinterpret_cast<LPARAM>(EtwCategoryText(static_cast<EtwCategory>(value))));
        }
        ::SendMessageW(categoryCombo_, CB_SETCURSEL, 0, 0);
    }
    if (levelCombo_ != nullptr) {
        // Index 0 is "全部"; the rest line up with ETW level numbers 1..5 so the
        // filter comparison stays a plain equality test.
        ::SendMessageW(levelCombo_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"全部级别"));
        for (std::uint8_t level = 1; level <= 5; ++level) {
            ::SendMessageW(levelCombo_, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(EtwLevelText(level)));
        }
        ::SendMessageW(levelCombo_, CB_SETCURSEL, 0, 0);
    }
    localFilterBar_ = Ksword::Ui::CreateFilterBar(hwnd_, kLocalFilterBarId, L"本地筛选所有事件字段和摘要", 232, 46, 320, 24);

    eventList_ = ::CreateWindowExW(
        WS_EX_CLIENTEDGE,
        WC_LISTVIEWW,
        L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL | LVS_OWNERDATA,
        12,
        76,
        860,
        400,
        hwnd_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kListId)),
        ::GetModuleHandleW(nullptr),
        nullptr);
    ListView_SetExtendedListViewStyle(eventList_, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    eventImageList_ = ImageList_Create(::GetSystemMetrics(SM_CXSMICON),
        ::GetSystemMetrics(SM_CYSMICON),
        ILC_COLOR32 | ILC_MASK,
        64,
        64);
    if (eventImageList_ != nullptr) {
        iconLoader_ = std::make_unique<Ksword::Ui::AsyncShellIconLoader>(eventImageList_, hwnd_, kIconsReadyMessage);
        ListView_SetImageList(eventList_, eventImageList_, LVSIL_SMALL);
    }
    InsertColumn(eventList_, 0, L"PID", 96);
    InsertColumn(eventList_, 1, L"时间", 160);
    InsertColumn(eventList_, 2, L"Provider", 285);
    InsertColumn(eventList_, 3, L"TID", 70);
    InsertColumn(eventList_, 4, L"EventId", 70);
    InsertColumn(eventList_, 5, L"Level", 60);
    InsertColumn(eventList_, 6, L"摘要", 420);
    InsertColumn(eventList_, 7, L"分类", 76);
    ::SendMessageW(eventList_, WM_SETFONT, reinterpret_cast<WPARAM>(Ksword::Ui::SystemUIFont()), TRUE);
    localFilterTask_ = std::make_unique<Ksword::Ui::AsyncSnapshotTask<EtwEventFilterResult>>(hwnd_, kLocalFilterMessage);

    sessionTask_ = std::make_unique<Ksword::Ui::AsyncSnapshotTask<std::wstring>>(hwnd_, kSessionControlMessage);
    const auto inbox = inbox_;
    session_->controller.setEventCallback([inbox](const EtwEvent& eventRow) {
        std::lock_guard lock(inbox->mutex);
        if (!inbox->accepting) return;
        inbox->events.push_back(eventRow);
        while (inbox->events.size() > kMaxEventRows) inbox->events.pop_front();
    });
    session_->controller.setStatusCallback([inbox](const std::wstring& text) {
        std::lock_guard lock(inbox->mutex);
        if (inbox->accepting) inbox->status = text;
    });
}

void EtwMonitorView::layout() {
    RECT rc{};
    ::GetClientRect(hwnd_, &rc);
    const int width = rc.right - rc.left;
    const int height = rc.bottom - rc.top;
    ::MoveWindow(statusText_, 470, 17, width - 482, 24, TRUE);
    // The combo popups size themselves from the control height, not from the
    // item count, so the height passed here is intentionally taller than a row.
    ::MoveWindow(levelCombo_, 12, 46, 100, 24 * 8, TRUE);
    ::MoveWindow(categoryCombo_, 118, 46, 108, 24 * 12, TRUE);
    ::MoveWindow(localFilterBar_, 232, 46, (std::max)(120, width - 244), 24, TRUE);
    ::MoveWindow(eventList_, 12, 76, width - 24, height - 88, TRUE);
}

void EtwMonitorView::startSession() {
    if (Ksword::Ui::BackgroundWorkRegistry::global().closing()) return;
    if (sessionRetired_ || sessionControlPending_ || !sessionTask_ || session_->controller.running()) return;
    sessionControlPending_ = true;
    updateStatusText(L"正在启动 ETW...");
    updateButtonState();
    const auto session = session_;
    const auto filter = filterModel_.state();
    const auto lease = Ksword::Ui::TryAcceptBackgroundWork();
    if (!lease) { sessionControlPending_ = false; updateButtonState(); return; }
    const auto pending = Ksword::Ui::HoldPendingOperation(session);
    sessionTask_->request(
        [session, filter, lease, pending] {
            std::lock_guard lock(session->operationMutex);
            return session->controller.start(filter) ? std::wstring{} : session->controller.lastError();
        },
        [this](std::uint64_t, std::optional<std::wstring>&& errorText, std::exception_ptr error) {
            sessionControlPending_ = false;
            if (error) updateStatusText(session_->controller.lastError());
            else if (errorText && !errorText->empty()) updateStatusText(*errorText);
            updateButtonState();
        });
}

void EtwMonitorView::stopSession() {
    if (Ksword::Ui::BackgroundWorkRegistry::global().closing()) return;
    if (sessionRetired_ && retirement_ && retirement_->failure() == Ksword::Ui::BackgroundWorkRegistry::Failure::Operation) {
        Ksword::Ui::BackgroundWorkRegistry::global().retry(true);
        return;
    }
    if (sessionRetired_ || sessionControlPending_ || !sessionTask_) return;
    sessionControlPending_ = true;
    updateButtonState();
    const auto session = session_;
    const auto lease = Ksword::Ui::TryAcceptBackgroundWork();
    if (!lease) { sessionControlPending_ = false; updateButtonState(); return; }
    const auto pending = Ksword::Ui::HoldPendingOperation(session);
    sessionTask_->request(
        [session, lease, pending] {
            std::lock_guard lock(session->operationMutex);
            return session->controller.stopChecked() ? std::wstring{} : session->controller.lastError();
        },
        [this](std::uint64_t, std::optional<std::wstring>&& errorText, std::exception_ptr error) {
            sessionControlPending_ = false;
            if (error) updateStatusText(session_->controller.lastError());
            else if (errorText && !errorText->empty()) updateStatusText(*errorText);
            flushPendingEvents();
            updateButtonState();
        });
}

void EtwMonitorView::retireSession() {
    if (sessionRetired_) return;
    sessionRetired_ = true;
    session_->retiring.store(true, std::memory_order_release);
    const auto session = session_;
    const auto inbox = inbox_;
    retirement_ = Ksword::Ui::RunBackgroundRetirement([session, inbox] {
        std::unique_lock lock(session->operationMutex);
        session->idle.wait(lock, [&] { return session->pending.load(std::memory_order_acquire) == 0; });
        const bool stopped = session->controller.stopChecked();
        // STOP joins the event producer first. Already accepted rows remain in
        // this inbox and are drained into the retained canonical view on UI.
        std::lock_guard inboxLock(inbox->mutex);
        if (stopped) inbox->accepting = false;
        const auto evidence = session->controller.evidence();
        const bool closeFailed = evidence.closeAttempted && evidence.closeStatus != ERROR_SUCCESS &&
            evidence.closeStatus != ERROR_CTX_CLOSE_PENDING && evidence.closeStatus != ERROR_INVALID_HANDLE;
        session->stopError.store(stopped ? ERROR_SUCCESS : closeFailed ? evidence.closeStatus :
            (evidence.stopStatuses.empty() ? ERROR_GEN_FAILURE : evidence.stopStatuses.back()));
        return stopped;
    });
    updateButtonState();
}

bool EtwMonitorView::pollRetirement() {
    if (!sessionRetired_) return true;
    Ksword::Ui::BackgroundWorkRegistry::global().retry();
    flushPendingEvents();
    if (retirement_ && retirement_->failure() == Ksword::Ui::BackgroundWorkRegistry::Failure::Operation) {
        updateStatusText(L"ETW 停止失败：Win32=" + std::to_wstring(session_->stopError.load()) + L" / Retry cleanup.");
    }
    bool inboxEmpty = false;
    { std::lock_guard lock(inbox_->mutex); inboxEmpty = inbox_->events.empty(); }
    const bool ready = retirement_ && retirement_->complete() && !sessionControlPending_ && inboxEmpty;
    if (ready && retirementCancelled_) {
        sessionRetired_ = false;
        session_->retiring.store(false, std::memory_order_release);
        { std::lock_guard lock(inbox_->mutex); inbox_->accepting = true; }
        retirementCancelled_ = false;
        updateStatusText(L"已停止采集；请手动开始。 / Stopped; start manually to resume.");
        updateButtonState();
    }
    return ready;
}

void EtwMonitorView::openFilterDialog() {
    EtwFilterState editedState = filterModel_.state();
    if (ShowEtwFilterDialog(hwnd_, editedState)) {
        std::wstring error; // 原独立窗和嵌入编辑器使用同一应用路径。
        if (!applyFilterState(editedState, error)) {
            updateStatusText(error);
        }
    }
}

EtwAppliedFilterSnapshot EtwMonitorView::appliedFilterSnapshot() const {
    return {filterModel_.state(), exclusions_, filterRevision_};
}

bool EtwMonitorView::applyFilterState(const EtwFilterState& state, std::wstring& error) {
    // 原controller验证并原子替换规则；失败时保留owner的旧配置。
    if (!session_->controller.setFilterConfig(state.config, error)) {
        return false;
    }
    filterModel_.setState(state);
    ++filterRevision_;
    ++localFilterGeneration_;
    filteredThroughSequence_ = firstEventSequence_;
    visibleEventIndexes_.clear();
    requestLocalFilter(localFilterQuery_);
    updateStatusText(session_->controller.running()
        ? L"前置规则对新事件生效，后置已刷新显示；订阅范围/PID/级别更改在重新开始后生效。"
        : L"筛选器已更新；后置规则只隐藏显示，已有事件仍保留。");
    return true;
}

// 屏蔽身份来自请求时冻结的原事件，沿原详细规则解释器叠加AND谓词。
void EtwMonitorView::excludeSelectedEvent(bool providerOnly) {
    EtwEvent row;
    if (!selectedEvent(&row)) {
        return;
    }
    excludeEvent(row.providerText, providerOnly ? -1 : row.eventId);
}

bool EtwMonitorView::excludeEvent(const std::wstring& providerGuid, int eventId) {
    ks::r3::monitor::EtwFilterConfig exclusion; // 原右键规则模型，不合并进用户草稿。
    if (!ks::r3::monitor::MakeEtwEventExclusion(providerGuid, eventId, exclusion)) {
        updateStatusText(L"所选事件的 Provider/ID 无效，未更改筛选。");
        return false;
    }
    exclusions_.push_back(std::move(exclusion));
    ++filterRevision_;
    ++localFilterGeneration_;
    filteredThroughSequence_ = firstEventSequence_;
    visibleEventIndexes_.clear();
    requestLocalFilter(localFilterQuery_);
    updateStatusText(L"已隐藏所选 Provider/事件 ID；可通过“恢复屏蔽事件”撤销，原事件仍保留。");
    return true;
}

void EtwMonitorView::enqueueEventFromWorker(const EtwEvent& eventRow) {
    // enqueueEventFromWorker intentionally does not touch HWND/ListView state:
    // - input: one ETW row on the ETW processing thread;
    // - processing: bounded append to a private queue protected by a mutex;
    // - return: none.  WM_TIMER later performs all UI work on the UI thread.
    std::lock_guard<std::mutex> lock(inbox_->mutex);
    inbox_->events.push_back(eventRow);
    while (inbox_->events.size() > kMaxEventRows) {
        inbox_->events.pop_front();
    }
}

void EtwMonitorView::flushPendingEvents() {
    // flushPendingEvents is the only high-volume UI update path:
    // - input: queued ETW rows accumulated by worker callbacks;
    // - processing: drain at most kMaxEventsPerFlush rows per timer tick;
    // - return: none.  Remaining rows stay queued for the next timer tick.
    std::vector<EtwEvent> batch;
    std::optional<std::wstring> status;
    {
        std::lock_guard<std::mutex> lock(inbox_->mutex);
        status.swap(inbox_->status);
        const std::size_t takeCount = std::min<std::size_t>(inbox_->events.size(), kMaxEventsPerFlush);
        batch.reserve(takeCount);
        for (std::size_t index = 0; index < takeCount; ++index) {
            batch.push_back(std::move(inbox_->events.front()));
            inbox_->events.pop_front();
        }
    }

    if (status) {
        updateStatusText(*status);
        updateButtonState();
    }
    if (!batch.empty()) {
        appendEventsToView(std::move(batch));
    }
}

void EtwMonitorView::clearPendingEvents() {
    // clearPendingEvents supports the explicit "clear list" command only:
    // - input: none;
    // - processing: discard queued rows that have not reached the ListView;
    // - return: none.  Historical rendered rows are cleared by the caller.
    std::lock_guard<std::mutex> lock(inbox_->mutex);
    inbox_->events.clear();
}

EtwMonitorView::ViewAnchor EtwMonitorView::captureViewAnchor() const {
    if (eventProjectionDirty_) return deferredViewAnchor_;
    ViewAnchor anchor;
    const auto sequenceAt = [this](const int item) {
        return item >= 0 && static_cast<std::size_t>(item) < visibleEventIndexes_.size()
            ? firstEventSequence_ + visibleEventIndexes_[static_cast<std::size_t>(item)] : UINT64_MAX;
    };
    for (int item = ListView_GetNextItem(eventList_, -1, LVNI_SELECTED); item >= 0;
         item = ListView_GetNextItem(eventList_, item, LVNI_SELECTED)) {
        anchor.selected.push_back(sequenceAt(item));
    }
    const int top = ListView_GetTopIndex(eventList_);
    anchor.top = sequenceAt(top);
    anchor.followTail = visibleEventIndexes_.empty() ||
        top + ListView_GetCountPerPage(eventList_) >= static_cast<int>(visibleEventIndexes_.size()) - 1;
    return anchor;
}

void EtwMonitorView::commitEventProjection(const ViewAnchor& anchor) {
    if (!::IsWindowVisible(hwnd_)) {
        deferredViewAnchor_ = anchor;
        eventProjectionDirty_ = true;
        return;
    }
    eventProjectionDirty_ = false;
    ListView_SetItemCountEx(eventList_, static_cast<int>(visibleEventIndexes_.size()), LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
    ListView_SetItemState(eventList_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    int topItem = -1;
    bool focused = false;
    const std::unordered_set<std::uint64_t> selected(anchor.selected.begin(), anchor.selected.end());
    for (std::size_t item = 0; item < visibleEventIndexes_.size(); ++item) {
        const auto sequence = firstEventSequence_ + visibleEventIndexes_[item];
        if (sequence == anchor.top) topItem = static_cast<int>(item);
        if (selected.contains(sequence)) {
            ListView_SetItemState(eventList_, static_cast<int>(item),
                LVIS_SELECTED | (focused ? 0 : LVIS_FOCUSED), LVIS_SELECTED | LVIS_FOCUSED);
            focused = true;
        }
    }
    if (anchor.followTail && !visibleEventIndexes_.empty()) {
        ListView_EnsureVisible(eventList_, static_cast<int>(visibleEventIndexes_.size()) - 1, FALSE);
    } else if (topItem >= 0) {
        ListView_EnsureVisible(eventList_, topItem, FALSE);
    }
    ::InvalidateRect(eventList_, nullptr, FALSE);
}

void EtwMonitorView::readStructuredFilters() {
    if (categoryCombo_ != nullptr) {
        const int selection = static_cast<int>(::SendMessageW(categoryCombo_, CB_GETCURSEL, 0, 0));
        categoryFilter_ = selection >= 0 ? static_cast<EtwCategory>(selection) : EtwCategory::All;
    }
    if (levelCombo_ != nullptr) {
        const int selection = static_cast<int>(::SendMessageW(levelCombo_, CB_GETCURSEL, 0, 0));
        levelFilter_ = selection > 0 ? selection : 0;
    }
}

void EtwMonitorView::requestLocalFilter(std::wstring query) {
    const ViewAnchor anchor = captureViewAnchor();
    const bool useRegex = Ksword::Ui::GetFilterBarRegexEnabled(localFilterBar_);
    const EtwCategory previousCategory = categoryFilter_;
    const int previousLevel = levelFilter_;
    readStructuredFilters();
    const bool changed = query != localFilterQuery_ || useRegex != localFilterUseRegex_
        || categoryFilter_ != previousCategory || levelFilter_ != previousLevel;
    localFilterQuery_ = std::move(query);
    localFilterUseRegex_ = useRegex;
    if (changed) {
        ++localFilterGeneration_;
        filteredThroughSequence_ = firstEventSequence_;
    }
    if (eventList_ == nullptr) {
        return;
    }
    // A text query is no longer the only way to narrow the list: "only file
    // events at warning level" is a valid filter with an empty query, and it
    // must not take the show-everything shortcut below.
    const auto config = filterModel_.state().config; // 冻结本次后置规则，后台不访问页面。
    const bool structuredActive = categoryFilter_ != EtwCategory::All || levelFilter_ > 0 ||
        !config.postSimple.fields.empty() || !config.postSimple.providers.empty() ||
        !config.postSimple.actions.empty() || !config.postGroups.empty() || !exclusions_.empty();
    if (localFilterQuery_.empty() && !structuredActive) {
        visibleEventIndexes_.resize(eventRows_.size());
        for (std::size_t index = 0; index < visibleEventIndexes_.size(); ++index) {
            visibleEventIndexes_[index] = index;
        }
        commitEventProjection(anchor);
        return;
    }
    if (!localFilterTask_) {
        return;
    }
    // Arriving data never supersedes a matching in-flight segment. Only a
    // different query invalidates it; the accepted segment schedules its tail.
    if (!changed && localFilterTask_->running()) {
        return;
    }
    const std::uint64_t firstSequence = (std::max)(filteredThroughSequence_, firstEventSequence_);
    if (firstSequence >= nextEventSequence_) {
        return;
    }
    const auto begin = eventRows_.begin() + static_cast<std::ptrdiff_t>(firstSequence - firstEventSequence_);
    const auto snapshot = std::make_shared<const std::vector<std::shared_ptr<const EtwEvent>>>(begin, eventRows_.end());
    const std::uint64_t generation = localFilterGeneration_;
    const int categoryFilter = static_cast<int>(categoryFilter_);
    const int levelFilter = levelFilter_;
    localFilterTask_->request(
        [snapshot, generation, useRegex, firstSequence, categoryFilter, levelFilter, config, exclusions = exclusions_,
            query = localFilterQuery_]() mutable {
            EtwEventFilterResult result{};
            result.generation = generation;
            result.query = std::move(query);
            result.useRegex = useRegex;
            result.categoryFilter = categoryFilter;
            result.levelFilter = levelFilter;
            std::wregex compiled;
            bool regexReady = false;
            if (useRegex && !result.query.empty()) {
                try {
                    compiled.assign(result.query, std::regex_constants::ECMAScript | std::regex_constants::icase);
                    regexReady = true;
                } catch (const std::regex_error&) {
                    regexReady = false;
                }
            }
            result.firstSequence = firstSequence;
            result.endSequence = firstSequence + snapshot->size();
            result.visibleSequences.reserve(snapshot->size());
            for (std::size_t index = 0; index < snapshot->size(); ++index) {
                const EtwEvent& row = *(*snapshot)[index];
                if (!ks::r3::monitor::EventMatchesEtwConfig(row, config, true) ||
                    !std::all_of(exclusions.begin(), exclusions.end(), [&](const auto& exclusion) {
                        return ks::r3::monitor::EventMatchesEtwConfig(row, exclusion, true);
                    })) {
                    continue;
                }
                if (!EtwLevelFilterMatches(result.levelFilter, row.level)) {
                    continue;
                }
                if (!EtwCategoryFilterMatches(static_cast<EtwCategory>(result.categoryFilter), row)) {
                    continue;
                }
                if (!MatchesEvent(row, result.query, regexReady ? &compiled : nullptr)) {
                    continue;
                }
                result.visibleSequences.push_back(firstSequence + index);
            }
            return result;
        },
        [this](std::uint64_t, std::optional<EtwEventFilterResult>&& result, std::exception_ptr error) {
            if (error || !result.has_value()) {
                updateStatusText(L"ETW 本地筛选异常结束，已保留当前可见结果。");
                return;
            }
            applyLocalFilter(std::move(*result));
        });
}

void EtwMonitorView::applyLocalFilter(EtwEventFilterResult result) {
    if (result.generation != localFilterGeneration_ || result.query != localFilterQuery_ ||
        result.useRegex != localFilterUseRegex_ ||
        result.categoryFilter != static_cast<int>(categoryFilter_) || result.levelFilter != levelFilter_) {
        requestLocalFilter(localFilterQuery_);
        return;
    }
    const ViewAnchor anchor = captureViewAnchor();
    if (appliedFilterGeneration_ != result.generation) {
        visibleEventIndexes_.clear();
        appliedFilterGeneration_ = result.generation;
    }
    for (const std::uint64_t sequence : result.visibleSequences) {
        if (sequence >= firstEventSequence_ && sequence < nextEventSequence_) {
            visibleEventIndexes_.push_back(static_cast<std::size_t>(sequence - firstEventSequence_));
        }
    }
    filteredThroughSequence_ = (std::max)(filteredThroughSequence_, result.endSequence);
    commitEventProjection(anchor);
    if (::IsWindowVisible(hwnd_)) {
        std::wstring scope = L"ETW 筛选结果：" + std::to_wstring(visibleEventIndexes_.size()) + L" 项";
        if (categoryFilter_ != EtwCategory::All) {
            scope += L"；分类 ";
            scope += EtwCategoryText(categoryFilter_);
        }
        if (levelFilter_ > 0) {
            scope += L"；级别 ";
            scope += EtwLevelText(static_cast<std::uint8_t>(levelFilter_));
        }
        scope += L"。";
        updateStatusText(scope);
    }
    requestLocalFilter(localFilterQuery_);
}

void EtwMonitorView::appendEventsToView(std::vector<EtwEvent> events) {
    if (events.empty() || eventList_ == nullptr) {
        return;
    }

    const ViewAnchor anchor = captureViewAnchor();
    for (auto& event : events) {
        eventRows_.push_back(std::make_shared<const EtwEvent>(std::move(event)));
        ++nextEventSequence_;
    }
    if (eventRows_.size() > kMaxEventRows) {
        const std::size_t trimmed = eventRows_.size() - kMaxEventRows;
        eventRows_.erase(eventRows_.begin(), eventRows_.begin() + static_cast<std::ptrdiff_t>(trimmed));
        firstEventSequence_ += trimmed;
        visibleEventIndexes_.erase(std::remove_if(visibleEventIndexes_.begin(), visibleEventIndexes_.end(),
            [trimmed](const std::size_t index) { return index < trimmed; }), visibleEventIndexes_.end());
        for (auto& index : visibleEventIndexes_) index -= trimmed;
    }
    ++eventGeneration_;
    // 所有新增事件均走同一个投影入口，不能因文本为空跳过分类/后置规则。
    requestLocalFilter(localFilterQuery_);
    commitEventProjection(anchor);
}

// handleVirtualEventDisplayInfo answers only the ListView's visible-cell
// requests from the bounded event ring. High-frequency ETW flushes now update
// one item count instead of issuing one insert and six text messages per event.
bool EtwMonitorView::handleVirtualEventDisplayInfo(NMLVDISPINFOW* displayInfo) {
    if (displayInfo == nullptr || displayInfo->item.iItem < 0 ||
        static_cast<std::size_t>(displayInfo->item.iItem) >= visibleEventIndexes_.size()) {
        return false;
    }

    const std::size_t sourceIndex = visibleEventIndexes_[static_cast<std::size_t>(displayInfo->item.iItem)];
    if (sourceIndex >= eventRows_.size()) {
        return false;
    }
    const EtwEvent& eventRow = *eventRows_[sourceIndex];
    if ((displayInfo->item.mask & LVIF_TEXT) != 0) {
        switch (displayInfo->item.iSubItem) {
        case 0: eventTextScratch_ = NumberText(eventRow.processId); break;
        case 1: eventTextScratch_ = eventRow.timeText; break;
        case 2: eventTextScratch_ = eventRow.providerText; break;
        case 3: eventTextScratch_ = NumberText(eventRow.threadId); break;
        case 4: eventTextScratch_ = NumberText(eventRow.eventId); break;
        case 5: eventTextScratch_ = NumberText(eventRow.level); break;
        case 7: eventTextScratch_ = EtwCategoryText(ClassifyEtwEvent(eventRow)); break;
        case 6: eventTextScratch_ = eventRow.summary; break;
        default: eventTextScratch_.clear(); break;
        }
        displayInfo->item.pszText = eventTextScratch_.data();
    }
    if ((displayInfo->item.mask & LVIF_IMAGE) != 0) {
        displayInfo->item.iImage = iconIndexForProcessId(eventRow.processId);
    }
    if ((displayInfo->item.mask & LVIF_PARAM) != 0) {
        displayInfo->item.lParam = static_cast<LPARAM>(sourceIndex);
    }
    return true;
}

void EtwMonitorView::clearEventList() {
    // clearEventList is used only by explicit user clear actions:
    // - input: none;
    // - processing: reset only the owner-data count;
    // - return: none.  No historical rows are reinserted or repainted.
    visibleEventIndexes_.clear();
    ++eventGeneration_;
    ++localFilterGeneration_;
    firstEventSequence_ = nextEventSequence_;
    filteredThroughSequence_ = nextEventSequence_;
    appliedFilterGeneration_ = localFilterGeneration_;
    eventProjectionDirty_ = false;
    deferredViewAnchor_ = {};
    ListView_SetItemCountEx(eventList_, 0, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
    ::InvalidateRect(eventList_, nullptr, FALSE);
}

void EtwMonitorView::updateStatusText(const std::wstring& text) {
    if (statusText_ != nullptr) {
        ::SetWindowTextW(statusText_, text.c_str());
    }
}

void EtwMonitorView::updateButtonState() {
    const BOOL running = session_->controller.running() ? TRUE : FALSE;
    ::EnableWindow(startButton_, !sessionRetired_ && !sessionControlPending_ && !running);
    const bool retryStop = retirement_ && retirement_->failure() == Ksword::Ui::BackgroundWorkRegistry::Failure::Operation;
    ::EnableWindow(stopButton_, retryStop || (!sessionRetired_ && !sessionControlPending_ &&
        (running || session_->controller.cleanupPending())));
}

int EtwMonitorView::iconIndexForProcessId(const std::uint32_t processId) {
    if (!iconLoader_) return -1;
    // ETW carries a historical PID, not creation time. Resolve the current
    // process image and its creation identity only on the read-only worker;
    // periodically revalidate PID reuse rather than treating this icon as proof.
    return iconLoader_->indexFor(std::to_wstring(processId), [processId] {
        ks::r3::process::ProcessImageEvidence evidence;
        auto path = ks::r3::process::QueryEventProcessImagePath(processId, &evidence);
        return Ksword::Ui::AsyncShellIconLoader::Source{ std::move(path),
            evidence.timeKnown ? std::to_wstring(evidence.creationTime) : std::wstring{} };
    }, 2000);
}

void EtwMonitorView::openSelectedEventDetail() {
    EtwEvent eventRow;
    if (!selectedEvent(&eventRow)) {
        return;
    }
    showEventDetail(eventRow);
}

// openSelectedEventProcess routes only the numeric PID captured by ETW. ETW
// rows do not carry a stable process creation-time identity, so the receiving
// process page deliberately resolves the PID again and may reject an exited or
// recycled instance rather than claiming it is the historical event owner.
void EtwMonitorView::openSelectedEventProcess() {
    EtwEvent eventRow;
    if (!selectedEvent(&eventRow)) {
        return;
    }
    if (eventRow.processId == 0U) {
        updateStatusText(L"该 ETW 事件没有可导航的进程 PID。");
        return;
    }

    Ksword::Core::NavigationRequest request{};
    request.target = Ksword::Core::NavigationTarget::ProcessDetails;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = eventRow.processId;
    const bool routed = Ksword::Ui::RequestEntityNavigation(hwnd_, request);
    updateStatusText(routed
        ? L"已请求打开当前 PID " + std::to_wstring(eventRow.processId) + L" 的进程详细信息；历史 ETW 归属会重新校验。"
        : L"无法导航到该 ETW 事件的当前进程实例。");
}

void EtwMonitorView::showEventDetail(const EtwEvent& eventRow) {
    EnsureDetailWindowClass();

    auto* text = new std::wstring(formatEventDetailText(eventRow));
    HWND detailWindow = ::CreateWindowExW(WS_EX_APPWINDOW,
        kEtwEventDetailClass,
        L"ETW 监控项详细信息",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        720,
        520,
        hwnd_,
        nullptr,
        ::GetModuleHandleW(nullptr),
        text);
    if (detailWindow == nullptr) {
        delete text;
        updateStatusText(L"创建监控项详细信息窗口失败。");
        return;
    }

    ::ShowWindow(detailWindow, SW_SHOWNORMAL);
    ::UpdateWindow(detailWindow);
    updateStatusText(L"已打开监控项详细信息。");
}

int EtwMonitorView::selectedEventIndex() const {
    if (eventList_ == nullptr) {
        return -1;
    }
    return ListView_GetNextItem(eventList_, -1, LVNI_SELECTED);
}

bool EtwMonitorView::selectedEvent(EtwEvent* eventRow) const {
    const int selected = selectedEventIndex();
    if (selected < 0) {
        const_cast<EtwMonitorView*>(this)->updateStatusText(L"没有选中监控项。");
        return false;
    }
    if (selected >= static_cast<int>(visibleEventIndexes_.size())) {
        const_cast<EtwMonitorView*>(this)->updateStatusText(L"监控项索引已过期，请刷新列表后重试。");
        return false;
    }
    const std::size_t sourceIndex = visibleEventIndexes_[static_cast<std::size_t>(selected)];
    if (sourceIndex >= eventRows_.size()) {
        const_cast<EtwMonitorView*>(this)->updateStatusText(L"监控项索引已过期，请刷新列表后重试。");
        return false;
    }
    if (eventRow) {
        *eventRow = *eventRows_[sourceIndex];
    }
    return true;
}

std::wstring EtwMonitorView::formatEventDetailText(const EtwEvent& eventRow) const {
    std::wostringstream detail;
    detail << L"时间: " << eventRow.timeText << L"\r\n"
           << L"Provider: " << eventRow.providerText << L"\r\n"
           << L"PID: " << eventRow.processId << L"\r\n"
           << L"TID: " << eventRow.threadId << L"\r\n"
           << L"EventId: " << eventRow.eventId << L"\r\n"
           << L"Version: " << static_cast<unsigned int>(eventRow.version) << L"\r\n"
           << L"Level: " << static_cast<unsigned int>(eventRow.level) << L"\r\n"
           << L"Opcode: " << static_cast<unsigned int>(eventRow.opcode) << L"\r\n"
           << L"Task: " << eventRow.task << L"\r\n"
           << L"Keyword: 0x" << std::hex << std::uppercase << eventRow.keyword << std::dec << L"\r\n\r\n"
           << L"摘要:\r\n" << eventRow.summary << L"\r\n";
    return detail.str();
}

void EtwMonitorView::copySelectedEventRow() {
    EtwEvent eventRow;
    if (!selectedEvent(&eventRow)) {
        return;
    }
    std::wostringstream row;
    row << eventRow.timeText << L'\t'
        << eventRow.providerText << L'\t'
        << eventRow.processId << L'\t'
        << eventRow.threadId << L'\t'
        << eventRow.eventId << L'\t'
        << static_cast<unsigned int>(eventRow.level) << L'\t'
        << eventRow.summary << L'\t'
        << EtwCategoryText(ClassifyEtwEvent(eventRow));
    updateStatusText(CopyTextToClipboard(hwnd_, row.str()) ? L"已复制 ETW 行。" : L"复制 ETW 行失败。");
}

void EtwMonitorView::copySelectedEventCell() {
    EtwEvent eventRow;
    if (!selectedEvent(&eventRow)) {
        return;
    }
    std::wstring text;
    switch (eventContextColumn_) {
    case 0: text = NumberText(eventRow.processId); break;
    case 1: text = eventRow.timeText; break;
    case 2: text = eventRow.providerText; break;
    case 3: text = NumberText(eventRow.threadId); break;
    case 4: text = NumberText(eventRow.eventId); break;
    case 5: text = NumberText(eventRow.level); break;
    case 6: text = eventRow.summary; break;
    case 7: text = EtwCategoryText(ClassifyEtwEvent(eventRow)); break;
    default: break;
    }
    updateStatusText(CopyTextToClipboard(hwnd_, text) ? L"已复制 ETW 单元格。" : L"复制 ETW 单元格失败。");
}

void EtwMonitorView::copyVisibleEventRows() {
    std::wostringstream output;
    for (const std::size_t sourceIndex : visibleEventIndexes_) {
        if (sourceIndex >= eventRows_.size()) {
            continue;
        }
        const EtwEvent& eventRow = *eventRows_[sourceIndex];
        output << eventRow.timeText << L'\t'
               << eventRow.providerText << L'\t'
               << eventRow.processId << L'\t'
               << eventRow.threadId << L'\t'
               << eventRow.eventId << L'\t'
               << static_cast<unsigned int>(eventRow.level) << L'\t'
               << eventRow.summary << L'\t'
               << EtwCategoryText(ClassifyEtwEvent(eventRow)) << L"\r\n";
    }
    updateStatusText(CopyTextToClipboard(hwnd_, output.str()) ? L"已复制 ETW 可见结果。" : L"复制 ETW 可见结果失败。");
}

void EtwMonitorView::exportVisibleEventRows() {
    const std::size_t visibleCount = visibleEventIndexes_.size();
    if (visibleCount == 0) {
        updateStatusText(L"没有可导出的 ETW 可见结果。");
        return;
    }
    // The shared serializer writes seven columns and knows nothing about the
    // 分类 column this page now shows; exporting through it would hand the user
    // a file whose header does not match the table they were reading. The
    // header order here is the on-screen column order.
    std::wstring text = L"PID\t时间\tProvider\tTID\tEventId\tLevel\t摘要\t分类\r\n";
    for (const auto index : visibleEventIndexes_) {
        if (index >= eventRows_.size()) {
            continue;
        }
        const EtwEvent& eventRow = *eventRows_[index];
        text += NumberText(eventRow.processId);
        text += L'\t';
        text += Ksword::Ui::SanitizeTsvCell(eventRow.timeText);
        text += L'\t';
        text += Ksword::Ui::SanitizeTsvCell(eventRow.providerText);
        text += L'\t';
        text += NumberText(eventRow.threadId);
        text += L'\t';
        text += NumberText(eventRow.eventId);
        text += L'\t';
        text += NumberText(eventRow.level);
        text += L'\t';
        text += Ksword::Ui::SanitizeTsvCell(eventRow.summary);
        text += L'\t';
        text += EtwCategoryText(ClassifyEtwEvent(eventRow));
        text += L"\r\n";
    }
    if (text.size() <= 64U) {
        updateStatusText(L"没有可导出的 ETW 可见结果。");
        return;
    }

    std::wstring error;
    const Ksword::Ui::SaveTextFileResult result = Ksword::Ui::SaveUtf8TextFileWithDialog(
        hwnd_,
        L"ksword-arklight-etw.tsv",
        L"导出 ETW 可见结果",
        L"TSV 文件 (*.tsv)\0*.tsv\0所有文件 (*.*)\0*.*\0",
        L"tsv",
        text,
        &error);
    switch (result) {
    case Ksword::Ui::SaveTextFileResult::Saved:
        updateStatusText(L"ETW 可见结果已导出，并已记录到证据会话。");
        break;
    case Ksword::Ui::SaveTextFileResult::Cancelled:
        updateStatusText(L"已取消导出 ETW 可见结果。");
        break;
    case Ksword::Ui::SaveTextFileResult::Failed:
        updateStatusText(error.empty() ? L"导出 ETW 可见结果失败。" : error);
        break;
    default:
        break;
    }
}

void EtwMonitorView::copySelectedEventDetail() {
    EtwEvent eventRow;
    if (!selectedEvent(&eventRow)) {
        return;
    }
    updateStatusText(CopyTextToClipboard(hwnd_, formatEventDetailText(eventRow)) ? L"已复制 ETW 详情。" : L"复制 ETW 详情失败。");
}

void EtwMonitorView::showEventContextMenu(POINT screenPoint) {
    // showEventContextMenu keeps the ETW-only monitor page compact by grouping
    // event actions and session actions under submenus. Inputs are a screen
    // coordinate from mouse or keyboard context-menu invocation; processing
    // updates the selected row, creates transient HMENU objects, then dispatches
    // the returned command. There is no return value.
    if (eventList_ == nullptr) {
        return;
    }
    POINT clientPoint = screenPoint;
    ::ScreenToClient(eventList_, &clientPoint);
    LVHITTESTINFO hit{};
    hit.pt = clientPoint;
    const int hitRow = ListView_SubItemHitTest(eventList_, &hit);
    if (hitRow >= 0) {
        eventContextColumn_ = hit.iSubItem;
        ListView_SetItemState(eventList_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_SetItemState(eventList_, hitRow, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }

    const bool hasSelection = selectedEventIndex() >= 0;
    EtwEvent selectedRow{};
    const bool canOpenProcess = hasSelection && selectedEvent(&selectedRow) && selectedRow.processId != 0U;
    HMENU menu = ::CreatePopupMenu();
    if (!menu) {
        return;
    }
    HMENU eventMenu = ::CreatePopupMenu();
    if (eventMenu) {
        ::AppendMenuW(eventMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuDetail, L"详细信息");
        ::AppendMenuW(eventMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuBlockProvider, L"屏蔽此 Provider");
        ::AppendMenuW(eventMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuBlockEvent, L"屏蔽此 Provider / 事件 ID");
        ::AppendMenuW(eventMenu, MF_STRING | (exclusions_.empty() ? MF_GRAYED : 0U), kEtwMenuClearExclusions, L"恢复屏蔽事件");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(eventMenu), L"事件");
    }
    HMENU investigationMenu = ::CreatePopupMenu();
    if (investigationMenu) {
        ::AppendMenuW(investigationMenu, MF_STRING | (canOpenProcess ? 0U : MF_GRAYED),
            kEtwMenuOpenProcess, L"打开所属进程详细信息");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(investigationMenu), L"关联调查");
    }
    HMENU copyMenu = ::CreatePopupMenu();
    if (copyMenu) {
        ::AppendMenuW(copyMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuCopyCell, L"复制单元格");
        ::AppendMenuW(copyMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuCopyRow, L"复制当前行");
        ::AppendMenuW(copyMenu, MF_STRING | (hasSelection ? 0U : MF_GRAYED), kEtwMenuCopyDetail, L"复制详情");
        ::AppendMenuW(copyMenu, MF_STRING | (!visibleEventIndexes_.empty() ? 0U : MF_GRAYED), kEtwMenuCopyVisible, L"复制可见结果");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(copyMenu), L"复制");
    }
    HMENU exportMenu = ::CreatePopupMenu();
    if (exportMenu) {
        ::AppendMenuW(exportMenu, MF_STRING | (!visibleEventIndexes_.empty() ? 0U : MF_GRAYED),
            kEtwMenuExportVisible, L"导出可见结果...");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(exportMenu), L"导出");
    }
    HMENU sessionMenu = ::CreatePopupMenu();
    if (sessionMenu) {
        ::AppendMenuW(sessionMenu, MF_STRING | (session_->controller.running() ? MF_GRAYED : 0U), kEtwMenuStart, L"开始");
        ::AppendMenuW(sessionMenu, MF_STRING | ((session_->controller.running() || session_->controller.cleanupPending()) ? 0U : MF_GRAYED), kEtwMenuStop, L"停止");
        ::AppendMenuW(sessionMenu, MF_STRING, kEtwMenuFilter, L"筛选器...");
        ::AppendMenuW(sessionMenu, MF_SEPARATOR, 0, nullptr);
        ::AppendMenuW(sessionMenu, MF_STRING, kEtwMenuClear, L"清空列表");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(sessionMenu), L"ETW 会话");
    }

    const UINT command = ::TrackPopupMenu(menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON,
        screenPoint.x,
        screenPoint.y,
        0,
        hwnd_,
        nullptr);
    ::DestroyMenu(menu);

    switch (command) {
    case kEtwMenuBlockProvider:
        excludeSelectedEvent(true);
        break;
    case kEtwMenuBlockEvent:
        excludeSelectedEvent(false);
        break;
    case kEtwMenuClearExclusions:
        exclusions_.clear();
        ++filterRevision_;
        ++localFilterGeneration_;
        filteredThroughSequence_ = firstEventSequence_;
        visibleEventIndexes_.clear();
        requestLocalFilter(localFilterQuery_);
        break;
    case kEtwMenuDetail:
        openSelectedEventDetail();
        break;
    case kEtwMenuOpenProcess:
        openSelectedEventProcess();
        break;
    case kEtwMenuCopyRow:
        copySelectedEventRow();
        break;
    case kEtwMenuCopyCell:
        copySelectedEventCell();
        break;
    case kEtwMenuCopyDetail:
        copySelectedEventDetail();
        break;
    case kEtwMenuCopyVisible:
        copyVisibleEventRows();
        break;
    case kEtwMenuExportVisible:
        exportVisibleEventRows();
        break;
    case kEtwMenuClear:
        clearPendingEvents();
        eventRows_.clear();
        clearEventList();
        updateStatusText(L"ETW 列表已清空。");
        break;
    case kEtwMenuStart:
        startSession();
        break;
    case kEtwMenuStop:
        stopSession();
        break;
    case kEtwMenuFilter:
        openFilterDialog();
        break;
    default:
        break;
    }
}

HWND CreateEtwMonitorPage(HWND parent, const RECT& bounds) {
    auto* view = new EtwMonitorView();
    if (!view->create(parent, bounds)) {
        delete view;
        return nullptr;
    }
    view->setDeleteOnDestroy(true);
    return view->hwnd();
}

bool RequestEtwMonitorProcessFilter(HWND page, const DWORD processId) {
    return page && processId != 0 &&
        ::SendMessageW(page, kExternalProcessFilterMessage, static_cast<WPARAM>(processId), 0) != 0;
}

bool RequestEtwMonitorFilterDialog(HWND page) {
    return page && ::SendMessageW(page, kExternalFilterDialogMessage, 0, 0) != 0;
}

std::function<bool(const EVENT_RECORD&)> EtwAppliedFilterSnapshot::preFilter() const {
    return [frozen = state](const EVENT_RECORD& record) {
        // Provider订阅目录沿同采样全量策略；这里仅冻结原Pre规则。
        const auto row = ks::r3::monitor::DecodeEtwRecordSnapshot(record, frozen);
        return ks::r3::monitor::EventMatchesEtwConfig(row, frozen.config, false);
    };
}

bool EtwAppliedFilterSnapshot::matchesPost(const EtwEvent& row) const {
    if (!ks::r3::monitor::EventMatchesEtwConfig(row, state.config, true)) {
        return false;
    }
    for (const auto& exclusion : exclusions) {
        if (!ks::r3::monitor::EventMatchesEtwConfig(row, exclusion, true)) {
            return false;
        }
    }
    return true;
}

// facade先验证真实页面身份，防止嵌入编辑器晚于原owner销毁后访问无关窗口。
static EtwMonitorView* EtwFilterOwner(HWND page) {
    wchar_t type[64]{}; // 原owner窗口类名。
    if (::GetClassNameW(page, type, static_cast<int>(std::size(type))) == 0 ||
        std::wstring_view(type) != kEtwMonitorViewClass) {
        return nullptr;
    }
    return reinterpret_cast<EtwMonitorView*>(::GetWindowLongPtrW(page, GWLP_USERDATA));
}

std::optional<EtwAppliedFilterSnapshot> ReadEtwMonitorFilters(HWND page) {
    const auto* view = EtwFilterOwner(page); // 调用者与owner同在UI线程。
    return view ? std::optional{view->appliedFilterSnapshot()} : std::nullopt;
}

std::uint64_t ReadEtwMonitorFilterRevision(HWND page) {
    const auto* view = EtwFilterOwner(page); // 原owner不存在时不复制或合成规则。
    return view ? view->filterRevision() : 0;
}

HWND CreateEtwMonitorFilterPage(HWND page, HWND parent, const RECT& bounds) {
    const auto snapshot = ReadEtwMonitorFilters(page); // 首次草稿来自原owner的已应用值。
    if (!snapshot) {
        return nullptr;
    }
    return CreateEtwFilterPage(parent, bounds, snapshot->state,
        [page, parent](const EtwFilterState& state, std::wstring& error) {
            auto* view = EtwFilterOwner(page); // 每次提交重新核对原窗口身份。
            if (!view) {
                error = L"打开 ETW 筛选重试…";
                return false;
            }
            if (!view->applyFilterState(state, error)) {
                return false;
            }
            // 原owner已应用后通知三路工具窗，由它转交AA刷新Post显示。
            ::PostMessageW(::GetAncestor(parent, GA_ROOT), kMonitorFiltersChangedMessage, 0, 0);
            return true;
        });
}

bool RequestEtwMonitorEventExclusion(HWND page, const std::wstring& providerGuid, int eventId) {
    auto* view = EtwFilterOwner(page); // 原页面和AA使用同一屏蔽所有者。
    return view && view->excludeEvent(providerGuid, eventId);
}

} // namespace Ksword::Features::Monitor

namespace Ksword::Features::Monitor { namespace {

}}
