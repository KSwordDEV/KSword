#pragma once

#include "../../Core/Win32Lean.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/AsyncShellIconLoader.h"
#include "EtwEventClassifier.h"
#include "EtwFilterModel.h"
#include "EtwSessionController.h"

#include <commctrl.h>

#include <deque>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <condition_variable>

namespace Ksword::Features::Monitor {

// UI线程从原owner取得的已应用值；后台只持有副本，不访问窗口或模型。
struct EtwAppliedFilterSnapshot {
    EtwFilterState state; // 原订阅目录及同格式前后置配置。
    std::vector<ks::r3::monitor::EtwFilterConfig> exclusions; // 原右键后置AND屏蔽层。
    std::uint64_t revision = 0; // 原配置或屏蔽变化时递增。

    // 用原decoder和匹配器创建启动冻结的Pre谓词，不应用Post屏蔽。
    std::function<bool(const EVENT_RECORD&)> preFilter() const;
    // 对原解码行应用Post与原右键屏蔽；不改变归档。
    bool matchesPost(const EtwEvent& row) const;
};

struct EtwSessionLifetime final {
    EtwSessionController controller;
    std::mutex operationMutex;
    std::condition_variable idle;
    std::atomic_size_t pending{0};
    std::atomic_ulong stopError{ERROR_SUCCESS};
    std::atomic_bool retiring{false};
};

struct EtwEventInbox final {
    std::mutex mutex;
    std::deque<EtwEvent> events;
    std::optional<std::wstring> status;
    bool accepting = true;
};

struct EtwEventFilterResult {
    std::uint64_t generation = 0;
    std::wstring query;
    bool useRegex = false;
    // Structured filters travel with the result so a stale completion can be
    // rejected on every input that produced it, not only on the text query.
    int categoryFilter = 0;
    int levelFilter = 0;
    std::uint64_t firstSequence = 0;
    std::uint64_t endSequence = 0;
    std::vector<std::uint64_t> visibleSequences;
};

// EtwMonitorView is the ETW-only monitoring page. Inputs are parent HWND and
// bounds; processing creates a Win32 child page with Start/Stop/Filter buttons
// and a ListView event table; output is the created page HWND.
class EtwMonitorView final {
public:
    EtwMonitorView();
    ~EtwMonitorView();

    EtwMonitorView(const EtwMonitorView&) = delete;
    EtwMonitorView& operator=(const EtwMonitorView&) = delete;

    // create builds the page window. Input is parent and initial bounds; output
    // is true when all child controls are created.
    bool create(HWND parent, const RECT& bounds);

    // hwnd returns the root child window. There are no inputs.
    HWND hwnd() const;

    // WndProc dispatches messages for the Win32 page class. Inputs are the
    // standard window-procedure parameters; output is the handled LRESULT.
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

    // setDeleteOnDestroy controls ownership when the facade creates the page
    // with new. Input true means WM_NCDESTROY deletes this; no value returns.
    void setDeleteOnDestroy(bool enabled);
    // 原页面筛选弹窗公开入口；供行为分析直接复用同模型、同文件操作。
    void openFilterDialog();
    // 以下入口仅供UI线程调用：读取已应用值，或一次应用原编辑器输出。
    EtwAppliedFilterSnapshot appliedFilterSnapshot() const;
    std::uint64_t filterRevision() const { return filterRevision_; } // UI轮询只读修订，不复制全部规则。
    bool applyFilterState(const EtwFilterState& state, std::wstring& error);
    // 与原事件右键共用的Provider/ID屏蔽动作；id=-1表示整Provider。
    bool excludeEvent(const std::wstring& providerGuid, int eventId);

private:
    LRESULT handleMessage(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    void createControls();
    void layout();
    void startSession();
    void stopSession();
    void retireSession();
    bool pollRetirement();
    void excludeSelectedEvent(bool providerOnly);
    // enqueueEventFromWorker receives ETW rows from the controller callback.
    // Input is one compact event row from the ETW worker thread; processing only
    // appends to a mutex-protected pending queue; there is no return value.
    void enqueueEventFromWorker(const EtwEvent& eventRow);

    // flushPendingEvents runs on the UI thread from WM_TIMER. Input is implicit
    // pending queue state; processing drains a bounded batch and updates the
    // ListView with redraw suppressed; there is no return value.
    void flushPendingEvents();

    // clearPendingEvents drops queued but not-yet-rendered rows. There are no
    // inputs; processing is mutex-protected; there is no return value.
    void clearPendingEvents();

    void appendEventsToView(std::vector<EtwEvent> events);
    struct ViewAnchor {
        std::vector<std::uint64_t> selected;
        std::uint64_t top = UINT64_MAX;
        bool followTail = false;
    };
    ViewAnchor captureViewAnchor() const;
    void commitEventProjection(const ViewAnchor& anchor);
    void requestLocalFilter(std::wstring query);
    // readStructuredFilters pulls the two combo selections into the member
    // filters. There are no inputs and no return value.
    void readStructuredFilters();
    void applyLocalFilter(EtwEventFilterResult result);
    void clearEventList();
    void updateStatusText(const std::wstring& text);
    void updateButtonState();
    int iconIndexForProcessId(std::uint32_t processId);
    void openSelectedEventDetail();
    void openSelectedEventProcess();
    void showEventDetail(const EtwEvent& eventRow);
    int selectedEventIndex() const;
    bool selectedEvent(EtwEvent* eventRow) const;
    std::wstring formatEventDetailText(const EtwEvent& eventRow) const;
    void copySelectedEventRow();
    void copySelectedEventCell();
    void copyVisibleEventRows();
    void exportVisibleEventRows();
    void copySelectedEventDetail();
    void showEventContextMenu(POINT screenPoint);
    bool handleVirtualEventDisplayInfo(NMLVDISPINFOW* displayInfo);

    HWND hwnd_ = nullptr;
    HWND startButton_ = nullptr;
    HWND stopButton_ = nullptr;
    HWND filterButton_ = nullptr;
    HWND filterTooltip_ = nullptr; // 原筛选器及工具行文本按钮的释义宿主。
    HWND clearButton_ = nullptr;
    HWND exportButton_ = nullptr;
    HWND statusText_ = nullptr;
    HWND localFilterBar_ = nullptr;
    HWND categoryCombo_ = nullptr;
    HWND levelCombo_ = nullptr;
    HWND eventList_ = nullptr;
    HIMAGELIST eventImageList_ = nullptr;
    std::vector<std::shared_ptr<const EtwEvent>> eventRows_;
    std::uint64_t firstEventSequence_ = 0;
    std::uint64_t nextEventSequence_ = 0;
    std::uint64_t filteredThroughSequence_ = 0;
    std::uint64_t localFilterGeneration_ = 0;
    std::uint64_t appliedFilterGeneration_ = 0;
    bool eventProjectionDirty_ = false;
    ViewAnchor deferredViewAnchor_;
    std::vector<std::size_t> visibleEventIndexes_;
    std::wstring localFilterQuery_;
    bool localFilterUseRegex_ = false;
    // Structured filters narrow the live stream by subsystem and severity. They
    // are separate from the text query because typing "file" would also match a
    // summary that merely mentions the word.
    EtwCategory categoryFilter_ = EtwCategory::All;
    int levelFilter_ = 0;
    std::uint64_t eventGeneration_ = 0;
    int eventContextColumn_ = 0;
    std::wstring eventTextScratch_;
    EtwFilterModel filterModel_;
    std::uint64_t filterRevision_ = 1; // 不随列表查询变化，供AA识别真正配置变更。
    std::vector<ks::r3::monitor::EtwFilterConfig> exclusions_; // 原规则谓词的独立AND屏蔽层。
    std::shared_ptr<EtwSessionLifetime> session_ = std::make_shared<EtwSessionLifetime>();
    std::shared_ptr<EtwEventInbox> inbox_ = std::make_shared<EtwEventInbox>();
    std::unique_ptr<Ksword::Ui::AsyncSnapshotTask<std::wstring>> sessionTask_;
    bool sessionControlPending_ = false;
    bool sessionRetired_ = false;
    bool retirementCancelled_ = false;
    std::shared_ptr<Ksword::Ui::BackgroundCleanup> retirement_;
    std::unique_ptr<Ksword::Ui::AsyncShellIconLoader> iconLoader_;
    std::unique_ptr<Ksword::Ui::AsyncSnapshotTask<EtwEventFilterResult>> localFilterTask_;
    bool deleteOnDestroy_ = false;
};

// CreateEtwMonitorPage is the module-level facade used by the app integration
// session. Inputs are parent and bounds; output is the page HWND or null.
HWND CreateEtwMonitorPage(HWND parent, const RECT& bounds);

// RequestEtwMonitorProcessFilter focuses the local ETW event view on one PID.
// The page may be running or stopped; the filter is retained for later events.
bool RequestEtwMonitorProcessFilter(HWND page, DWORD processId);
// 打开原页面筛选器，不新建第二套规则页或第二个采集会话。
bool RequestEtwMonitorFilterDialog(HWND page);
// UI线程的原owner facade；页面不存在时不发布默认值冒充已应用配置。
std::optional<EtwAppliedFilterSnapshot> ReadEtwMonitorFilters(HWND page);
std::uint64_t ReadEtwMonitorFilterRevision(HWND page);
HWND CreateEtwMonitorFilterPage(HWND page, HWND parent, const RECT& bounds);
bool RequestEtwMonitorEventExclusion(HWND page, const std::wstring& providerGuid, int eventId);

} // namespace Ksword::Features::Monitor
