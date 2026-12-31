#include "../../Core/Common.h"
#include "../../Core/Win32Lean.h"
#include "../../Ui/FilterBar.h"
#include "../../Ui/TableCompareActions.h"

#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"
#include "../../../shared/ThreadAffinityR3.h"

#include <commctrl.h>

#include "ProcessDetailPage.h"
#include "../../../shared/usermode/backend/process/ThreadActions.h"

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace Ksword::Features::ProcessDetail {
namespace {
using ks::r3::process_detail::thread_actions::Utf8ToWide;
using ks::r3::process_detail::thread_actions::DecimalText;
using ks::r3::process_detail::thread_actions::Win32ErrorText;

constexpr UINT kThreadCopyCellCommand = 64101;
constexpr UINT kThreadCopyRowCommand = 64102;
constexpr UINT kThreadCopyAllCommand = 64103;
constexpr UINT kThreadShowDetailCommand = 64104;
constexpr UINT kThreadSuspendCommand = 64105;
constexpr UINT kThreadResumeCommand = 64106;
constexpr UINT kThreadTerminateCommand = 64107;
constexpr UINT kThreadR0TerminateCommand = 64108;
constexpr UINT kThreadR0SuspendCommand = 64109;
constexpr UINT kThreadR0ResumeCommand = 64110;
constexpr UINT kThreadExportCommand = 64111;
constexpr UINT kThreadAffinityFollowProcessCommand = 50000;
constexpr UINT kThreadAffinityProcessorBaseCommand = 50001;
constexpr std::size_t kThreadAffinityMaxProcessorCommands = 15000U;

constexpr UINT_PTR kThreadLayoutSubclassId = 0x54485244U; // "THRD"
constexpr UINT_PTR kThreadLayoutTimerId = 0x54485245U;

// ThreadColumnTitles 同时喂表头和快照采集。快照只存显示文本，列序一旦分叉，
// 比对就会拿"寄存器"去比"R0 栈边界"。
const std::vector<std::wstring>& ThreadColumnTitles() {
    static const std::vector<std::wstring> titles{
        L"ThreadID", L"状态", L"优先级", L"上下文切换", L"起始地址",
        L"TEB地址", L"亲和性", L"寄存器", L"R0栈边界", L"R0详情"
    };
    return titles;
}

struct ThreadLayoutState {
    HWND group = nullptr;
    HWND refresh = nullptr;
    HWND sample = nullptr;
    HWND stack = nullptr;
    HWND status = nullptr;
    HWND filter = nullptr;
    HWND list = nullptr;
    HWND output = nullptr;
    // virtualList points at the page-owned thread table so the subclass can sort
    // it without routing through ProcessDetailPage::HandlePageNotify.
    Ksword::Ui::VirtualListView* virtualList = nullptr;
};

struct ThreadAffinityMenuState {
    ksword::thread_affinity_r3::Snapshot snapshot;
    bool readable = false;
};



std::wstring ThreadAffinityProcessorText(
    const ksword::thread_affinity_r3::LogicalProcessorState& processor) {
    std::wstring text = L"G" + std::to_wstring(processor.coordinate.group) +
        L":L" + std::to_wstring(processor.coordinate.logicalIndex);
    if (!processor.topologyLabel.empty()) {
        text += L" (" + Utf8ToWide(processor.topologyLabel) + L")";
    }
    return text;
}

void AppendThreadAffinitySubMenu(
    HMENU parentMenu,
    DWORD processId,
    DWORD threadId,
    ULONGLONG threadCreationTime100ns,
    ThreadAffinityMenuState& state) {
    HMENU affinityMenu = ::CreatePopupMenu();
    if (!affinityMenu) {
        return;
    }

    std::string detailText;
    state.readable = ksword::thread_affinity_r3::QueryThreadAffinityState(
        threadId,
        processId,
        threadCreationTime100ns,
        &state.snapshot,
        &detailText);
    if (!state.readable) {
        ::AppendMenuW(
            affinityMenu,
            MF_STRING | MF_GRAYED,
            0,
            L"当前线程亲和性不可用");
    } else {
        ::AppendMenuW(
            affinityMenu,
            MF_STRING | (state.snapshot.followsProcessCpuSets ? MF_CHECKED : MF_UNCHECKED),
            kThreadAffinityFollowProcessCommand,
            L"跟随进程 CPU Set");
        ::AppendMenuW(affinityMenu, MF_SEPARATOR, 0, nullptr);

        const std::size_t processorCount = std::min(
            state.snapshot.processors.size(),
            kThreadAffinityMaxProcessorCommands);
        for (std::size_t index = 0; index < processorCount; ++index) {
            const auto& processor = state.snapshot.processors[index];
            UINT flags = MF_STRING | (processor.selected ? MF_CHECKED : MF_UNCHECKED);
            if (!processor.available) {
                flags |= MF_GRAYED;
            }
            const std::wstring text = ThreadAffinityProcessorText(processor);
            ::AppendMenuW(
                affinityMenu,
                flags,
                kThreadAffinityProcessorBaseCommand + static_cast<UINT>(index),
                text.c_str());
        }
    }

    ::AppendMenuW(
        parentMenu,
        MF_POPUP,
        reinterpret_cast<UINT_PTR>(affinityMenu),
        L"线程亲和性");
}

bool BuildThreadAffinityRule(
    const ThreadAffinityMenuState& state,
    UINT command,
    ksword::thread_affinity_r3::Rule& rule) {
    rule = {};
    if (!state.readable) {
        return false;
    }
    if (command == kThreadAffinityFollowProcessCommand) {
        rule.followProcessCpuSets = true;
        return true;
    }
    if (command < kThreadAffinityProcessorBaseCommand) {
        return false;
    }
    const std::size_t processorIndex =
        static_cast<std::size_t>(command - kThreadAffinityProcessorBaseCommand);
    if (processorIndex >= state.snapshot.processors.size() ||
        !state.snapshot.processors[processorIndex].available) {
        return false;
    }

    for (const auto& processor : state.snapshot.processors) {
        if (processor.available &&
            (state.snapshot.followsProcessCpuSets || processor.selected)) {
            rule.processors.push_back(processor.coordinate);
        }
    }
    const auto clickedCoordinate = state.snapshot.processors[processorIndex].coordinate;
    const auto existing = std::find(
        rule.processors.begin(),
        rule.processors.end(),
        clickedCoordinate);
    if (existing == rule.processors.end()) {
        rule.processors.push_back(clickedCoordinate);
    } else {
        rule.processors.erase(existing);
    }
    ksword::thread_affinity_r3::normalizeCoordinates(&rule.processors);
    return !rule.processors.empty();
}

int ClientWidth(HWND hwnd) {
    RECT client{};
    return hwnd && ::GetClientRect(hwnd, &client)
        ? std::max(0L, client.right - client.left)
        : 0;
}

int ClientHeight(HWND hwnd) {
    RECT client{};
    return hwnd && ::GetClientRect(hwnd, &client)
        ? std::max(0L, client.bottom - client.top)
        : 0;
}

void MoveControl(HWND hwnd, int x, int y, int width, int height) {
    if (hwnd) {
        ::MoveWindow(hwnd, x, y, std::max(0, width), std::max(0, height), TRUE);
    }
}

void LayoutThreadControls(HWND page, const ThreadLayoutState& state) {
    const int width = ClientWidth(page);
    const int height = ClientHeight(page);
    if (width <= 0 || height <= 0) {
        return;
    }

    constexpr int outerMargin = 6;
    constexpr int innerMargin = 8;
    constexpr int spacing = 6;
    constexpr int toolbarY = 25;
    constexpr int toolbarHeight = 28;
    constexpr int filterY = 59;
    constexpr int filterHeight = 26;
    constexpr int listY = filterY + filterHeight + spacing;
    constexpr int preferredOutputHeight = 220;
    constexpr int minimumOutputHeight = 90;
    constexpr int minimumListHeight = 80;

    MoveControl(
        state.group,
        outerMargin,
        outerMargin,
        width - outerMargin * 2,
        height - outerMargin * 2);

    int x = outerMargin + innerMargin;
    MoveControl(state.refresh, x, toolbarY, 92, toolbarHeight);
    x += 92 + spacing;
    MoveControl(state.sample, x, toolbarY, 112, toolbarHeight);
    x += 112 + spacing;
    MoveControl(state.stack, x, toolbarY, 108, toolbarHeight);
    x += 108 + spacing;
    MoveControl(state.status, x, toolbarY, width - x - outerMargin - innerMargin, toolbarHeight);
    MoveControl(state.filter, outerMargin + innerMargin, filterY, width - (outerMargin + innerMargin) * 2, filterHeight);

    const int contentBottom = height - outerMargin - innerMargin;
    const int availableBelowToolbar = std::max(0, contentBottom - listY);
    int outputHeight = std::min(preferredOutputHeight, std::max(minimumOutputHeight, availableBelowToolbar / 3));
    if (availableBelowToolbar < minimumListHeight + spacing + minimumOutputHeight) {
        outputHeight = std::max(48, availableBelowToolbar - minimumListHeight - spacing);
    }
    const int outputY = std::max(listY + minimumListHeight + spacing, contentBottom - outputHeight);
    const int listHeight = std::max(0, outputY - spacing - listY);
    const int contentWidth = width - (outerMargin + innerMargin) * 2;
    MoveControl(state.list, outerMargin + innerMargin, listY, contentWidth, listHeight);
    MoveControl(state.output, outerMargin + innerMargin, outputY, contentWidth, contentBottom - outputY);
}

LRESULT CALLBACK ThreadLayoutSubclassProc(
    HWND hwnd,
    UINT message,
    WPARAM wParam,
    LPARAM lParam,
    UINT_PTR subclassId,
    DWORD_PTR referenceData) {
    auto* state = reinterpret_cast<ThreadLayoutState*>(referenceData);
    if (!state) {
        return ::DefSubclassProc(hwnd, message, wParam, lParam);
    }

    if (message == WM_SIZE) {
        // The common page subclass applies the frozen placement table first.
        // Re-run the thread-specific bottom anchoring after that pass completes.
        const LRESULT result = ::DefSubclassProc(hwnd, message, wParam, lParam);
        ::SetTimer(hwnd, kThreadLayoutTimerId, 1, nullptr);
        return result;
    }
    if (message == WM_TIMER && wParam == kThreadLayoutTimerId) {
        ::KillTimer(hwnd, kThreadLayoutTimerId);
        LayoutThreadControls(hwnd, *state);
        return 0;
    }
    if (message == WM_NOTIFY && state->virtualList) {
        const auto* header = reinterpret_cast<const NMHDR*>(lParam);
        if (header && header->hwndFrom == state->list && header->code == LVN_COLUMNCLICK) {
            const auto* clicked = reinterpret_cast<const NMLISTVIEW*>(lParam);
            const Ksword::Ui::SortSpec next =
                Ksword::Ui::NextSortSpec(state->virtualList->sortSpec(), clicked ? clicked->iSubItem : -1);
            state->virtualList->applySort(next);
            Ksword::Ui::ShowSortIndicator(state->list, next);
            return 0;
        }
    }
    if (message == WM_NCDESTROY) {
        ::KillTimer(hwnd, kThreadLayoutTimerId);
        ::RemoveWindowSubclass(hwnd, ThreadLayoutSubclassProc, subclassId);
        delete state;
    }
    return ::DefSubclassProc(hwnd, message, wParam, lParam);
}



std::wstring SignedDecimalText(LONG value) {
    return std::to_wstring(static_cast<long long>(value));
}

std::wstring HexAddressText(std::uintptr_t value) {
    if (value == 0) {
        return L"-";
    }
    std::wostringstream text;
    text << L"0x" << std::hex << std::uppercase << value;
    return text.str();
}





std::vector<Ksword::Ui::VirtualListRow> BuildThreadVirtualRows(const std::vector<ProcessThreadInfo>& threads) {
    std::vector<Ksword::Ui::VirtualListRow> rows;
    rows.reserve(threads.size());
    for (std::size_t index = 0; index < threads.size(); ++index) {
        const ProcessThreadInfo& thread = threads[index];
        Ksword::Ui::VirtualListRow row{};
        row.stableKey = DecimalText(thread.threadId) + L"\n" + HexAddressText(thread.startAddress);
        row.itemData = static_cast<LPARAM>(index + 1);
        row.cells = {
            DecimalText(thread.threadId),
            thread.statusText.empty() ? L"-" : thread.statusText,
            SignedDecimalText(thread.basePriority),
            L"-",
            HexAddressText(thread.startAddress),
            L"Unavailable",
            L"Unavailable",
            L"Unavailable",
            L"U:Unavailable | K:Unavailable | Unavailable",
            L"Unavailable"
        };
        rows.push_back(std::move(row));
    }
    return rows;
}

std::wstring StableKeyAt(const Ksword::Ui::VirtualListView& list, int visibleIndex) {
    if (visibleIndex < 0 || static_cast<std::size_t>(visibleIndex) >= list.visibleIndexes().size()) {
        return {};
    }
    const std::size_t rowIndex = list.visibleIndexes()[static_cast<std::size_t>(visibleIndex)];
    return rowIndex < list.rows().size() ? list.rows()[rowIndex].stableKey : std::wstring{};
}

void RestoreListPosition(
    HWND list,
    const Ksword::Ui::VirtualListView& virtualList,
    const std::wstring& selectedKey,
    const std::wstring& topKey) {
    int selectedIndex = -1;
    int topIndex = -1;
    for (std::size_t index = 0; index < virtualList.visibleIndexes().size(); ++index) {
        const std::size_t rowIndex = virtualList.visibleIndexes()[index];
        if (rowIndex >= virtualList.rows().size()) {
            continue;
        }
        const std::wstring& stableKey = virtualList.rows()[rowIndex].stableKey;
        if (!selectedKey.empty() && stableKey == selectedKey) {
            selectedIndex = static_cast<int>(index);
        }
        if (!topKey.empty() && stableKey == topKey) {
            topIndex = static_cast<int>(index);
        }
    }
    if (selectedIndex >= 0) {
        ListView_SetItemState(list, selectedIndex, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    if (topIndex >= 0) {
        ListView_EnsureVisible(list, topIndex, FALSE);
    }
}

bool SelectedItemData(HWND list, std::size_t& indexOut) {
    indexOut = 0;
    if (!list) {
        return false;
    }
    const int row = ListView_GetNextItem(list, -1, LVNI_SELECTED);
    if (row < 0) {
        return false;
    }
    LVITEMW item{};
    item.mask = LVIF_PARAM;
    item.iItem = row;
    if (!ListView_GetItem(list, &item) || item.lParam <= 0) {
        return false;
    }
    indexOut = static_cast<std::size_t>(item.lParam - 1);
    return true;
}

} // namespace

bool ProcessDetailPage::OpenVerifiedProcessActionTarget(
    DWORD targetProcessId,
    ULONGLONG expectedProcessCreationTime100ns,
    DWORD requestedProcessAccess,
    Ksword::Core::UniqueHandle& processOut,
    std::wstring& errorText) {
    return ks::r3::process_detail::OpenVerifiedProcessActionTarget(targetProcessId, expectedProcessCreationTime100ns, requestedProcessAccess, processOut, errorText);
}

bool ProcessDetailPage::OpenVerifiedThreadActionTarget(
    DWORD targetProcessId,
    ULONGLONG expectedProcessCreationTime100ns,
    DWORD targetThreadId,
    ULONGLONG expectedThreadCreationTime100ns,
    DWORD requestedThreadAccess,
    Ksword::Core::UniqueHandle& processOut,
    Ksword::Core::UniqueHandle& threadOut,
    std::wstring& errorText) {
    return ks::r3::process_detail::OpenVerifiedThreadActionTarget(targetProcessId, expectedProcessCreationTime100ns, targetThreadId, expectedThreadCreationTime100ns, requestedThreadAccess, processOut, threadOut, errorText);
}

bool ProcessDetailPage::CreateThreadTab() {
    const TabIndex tab = TabIndex::Threads;
    HWND group = AddGroup(tab, L"线程枚举与上下文摘要", 6, 6, -6, -6);
    HWND refresh = AddButton(tab, ThreadRefresh, L"刷新线程", 14, 25, 92, 28);
    HWND sample = AddButton(tab, ThreadSample, L"采样PDB字段", 112, 25, 112, 28);
    HWND stack = AddButton(tab, ThreadStack, L"查看调用栈", 230, 25, 108, 28);
    HWND status = AddLabel(tab, ThreadStatus, L"● 尚未刷新", 344, 25, -14, 28);
    HWND page = pages_[static_cast<std::size_t>(tab)].hwnd;
    HWND filter = Ksword::Ui::CreateFilterBar(page, ThreadFilter, L"筛选线程字段与 R0 详情", 14, 59, 100, 26);
    if (filter) {
        pages_[static_cast<std::size_t>(tab)].placements.push_back(Placement{ filter, 14, 59, -14, 26 });
    }
    HWND list = AddVirtualList(tab, ThreadList, 14, 91, -14, -244, threadVirtualList_);
    HWND output = AddEdit(
        tab,
        ThreadRuntimeOutput,
        L"选择线程行后可查看 runtime detail；当前快照未提供的字段将明确显示为 Unavailable。",
        true,
        true,
        14,
        430,
        -14,
        -14);

    if (!group || !refresh || !sample || !stack || !status || !filter || !list || !output) {
        return false;
    }

    {
        static const int widths[] = { 96, 82, 72, 96, 130, 130, 108, 100, 260, 360 };
        const std::vector<std::wstring>& titles = ThreadColumnTitles();
        for (std::size_t index = 0; index < titles.size(); ++index) {
            AddListColumn(list, static_cast<int>(index), titles[index].c_str(), widths[index]);
        }
    }
    listColumnCounts_[list] = 10;
    listExportLabels_[list] = L"threads";
    if (threadFilterRows_) {
        threadVirtualList_.setSharedRows(threadFilterRows_);
        threadVirtualList_.setVisibleIndexes(threadVisibleIndexes_);
    }

    auto* layoutState = new ThreadLayoutState{
        group,
        refresh,
        sample,
        stack,
        status,
        filter,
        list,
        output,
        &threadVirtualList_
    };
    if (!page || !::SetWindowSubclass(
            page,
            ThreadLayoutSubclassProc,
            kThreadLayoutSubclassId,
            reinterpret_cast<DWORD_PTR>(layoutState))) {
        delete layoutState;
        return false;
    }
    LayoutThreadControls(page, *layoutState);
    return true;
}

void ProcessDetailPage::PopulateThreadTab() {
    HWND list = Control(TabIndex::Threads, ThreadList);
    if (!list) {
        return;
    }
    if (threadFilterRows_) {
        threadVirtualList_.setSharedRows(threadFilterRows_);
        threadVirtualList_.setVisibleIndexes(threadVisibleIndexes_);
    }
    if (pendingThreadEntries_ || !threadFilterRows_) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 正在后台准备线程表...");
    }
}

void ProcessDetailPage::RequestThreadFilter(bool rebuildRows) {
    if (!threadFilterTask_) {
        return;
    }
    const HWND filter = Control(TabIndex::Threads, ThreadFilter);
    threadFilterQuery_ = filter ? Ksword::Ui::GetFilterBarText(filter) : threadFilterQuery_;
    threadFilterUseRegex_ = Ksword::Ui::GetFilterBarRegexEnabled(filter);
    const auto existingRows = threadFilterRows_;
    const auto source = pendingThreadEntries_ ? pendingThreadEntries_ : threadEntries_;
    // A newer collector snapshot remains pending until its display rows are
    // installed. Any coalesced filter request must therefore rebuild from the
    // pending immutable source instead of applying the new query to old rows.
    const bool buildRows = rebuildRows || !existingRows || pendingThreadEntries_;
    if (!source && buildRows) {
        return;
    }
    const std::uint64_t generation = threadSourceGeneration_;
    const bool useRegex = threadFilterUseRegex_;
    SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 正在后台筛选线程表...");
    threadFilterTask_->request(
        [source, existingRows, buildRows, generation, useRegex, query = threadFilterQuery_]() mutable {
            DetailTableFilterResult result{};
            result.sourceGeneration = generation;
            result.query = std::move(query);
            result.useRegex = useRegex;
            result.rows = buildRows
                ? std::make_shared<const std::vector<Ksword::Ui::VirtualListRow>>(BuildThreadVirtualRows(*source))
                : existingRows;
            if (result.rows) {
                result.visibleIndexes = Ksword::Ui::VirtualListView::FilterRowIndexes(*result.rows, result.query, useRegex);
            }
            return result;
        },
        [this](std::uint64_t, std::optional<DetailTableFilterResult>&& result, std::exception_ptr error) {
            if (error || !result.has_value() || result->sourceGeneration != threadSourceGeneration_ ||
                result->query != threadFilterQuery_ || result->useRegex != threadFilterUseRegex_ || !result->rows) {
                return;
            }
            const HWND list = threadVirtualList_.hwnd();
            const std::wstring selectedKey = ::IsWindow(list)
                ? StableKeyAt(threadVirtualList_, ListView_GetNextItem(list, -1, LVNI_SELECTED))
                : std::wstring{};
            const std::wstring topKey = ::IsWindow(list)
                ? StableKeyAt(threadVirtualList_, ListView_GetTopIndex(list))
                : std::wstring{};
            const bool replaceRows = result->rows != threadFilterRows_;
            threadFilterRows_ = result->rows;
            threadVisibleIndexes_ = result->visibleIndexes;
            if (replaceRows) {
                threadEntries_ = pendingThreadEntries_ ? pendingThreadEntries_ : threadEntries_;
                pendingThreadEntries_.reset();
            }
            if (::IsWindow(list)) {
                if (replaceRows) {
                    threadVirtualList_.setSharedRows(threadFilterRows_);
                }
                threadVirtualList_.setVisibleIndexes(std::move(result->visibleIndexes));
                RestoreListPosition(list, threadVirtualList_, selectedKey, topKey);
            }
            if (snapshot_.threadsSucceeded) {
                SetPageStatus(
                    TabIndex::Threads,
                    ThreadStatus,
                    L"● 刷新完成 | 线程 " + DecimalText(threadVirtualList_.rowCount()) +
                        L" / " + DecimalText(ThreadEntries().size()));
            } else {
                std::wstring status = L"● 线程刷新失败";
                if (!snapshot_.errorText.empty()) {
                    status += L" | " + snapshot_.errorText;
                }
                SetPageStatus(TabIndex::Threads, ThreadStatus, status);
            }
            SelectRequestedThreadInstance();
        });
}

bool ProcessDetailPage::HandleThreadCommand(int controlId) {
    switch (controlId) {
    case ThreadRefresh:
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 正在后台刷新线程细节...");
        RefreshAll();
        return true;

    case ThreadFilter:
        RequestThreadFilter(false);
        return true;

    case ThreadSample: {
        HWND list = Control(TabIndex::Threads, ThreadList);
        std::size_t index = 0;
        const auto& threads = ThreadEntries();
        if (!SelectedItemData(list, index) || index >= threads.size()) {
            SetControlText(TabIndex::Threads, ThreadRuntimeOutput, L"请先在线程表中选择一条线程记录。");
            SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 请先选择一个线程。");
            return true;
        }
        const ProcessThreadInfo& thread = threads[index];
        std::wostringstream text;
        text << L"[Selected Thread Runtime Context]\r\n"
             << L"TID/PID: " << thread.threadId << L"/" << thread.ownerProcessId << L"\r\n"
             << L"Start/Win32Start: " << HexAddressText(thread.startAddress) << L" / Unavailable\r\n"
             << L"TEB: Unavailable\r\n"
             << L"R0 fixed detail: Unavailable\r\n\r\n"
             << L"当前 Light 快照未包含 PDB deep runtime 字段，未执行伪造采样。";
        SetControlText(TabIndex::Threads, ThreadRuntimeOutput, text.str());
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 当前线程 PDB 字段不可用");
        return true;
    }

    case ThreadStack:
        ShowSelectedThreadSummary();
        return true;

    default:
        return false;
    }
}

bool ProcessDetailPage::HandleThreadContextMenu(POINT screenPoint) {
    HWND list = Control(TabIndex::Threads, ThreadList);
    if (!list) {
        return true;
    }
    if (SelectedListRow(list) < 0) {
        return ShowListOnlyContextMenu(list, screenPoint, L"threads");
    }

    std::size_t selectedIndex = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, selectedIndex) || selectedIndex >= threads.size()) {
        return true;
    }
    const ProcessThreadInfo selectedThread = threads[selectedIndex];
    ThreadAffinityMenuState affinityMenuState{};

    HMENU menu = ::CreatePopupMenu();
    if (!menu) {
        return true;
    }
    ::AppendMenuW(menu, MF_STRING, kThreadCopyCellCommand, L"复制当前单元格");
    ::AppendMenuW(menu, MF_STRING, kThreadCopyRowCommand, L"复制当前行");
    ::AppendMenuW(menu, MF_STRING, kThreadCopyAllCommand, L"复制全部");
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    // Thread ownership and creation times are gone the moment the process exits,
    // so the table has to be exportable as a file and not only to the clipboard.
    ::AppendMenuW(menu, MF_STRING, kThreadExportCommand, L"导出线程表为 TSV…");
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    ::AppendMenuW(menu, MF_STRING, kThreadShowDetailCommand, L"线程详细信息");
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendThreadAffinitySubMenu(
        menu,
        selectedThread.ownerProcessId,
        selectedThread.threadId,
        selectedThread.creationTime100ns,
        affinityMenuState);
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    ::AppendMenuW(menu, MF_STRING, kThreadSuspendCommand, L"挂起线程");
    ::AppendMenuW(menu, MF_STRING, kThreadResumeCommand, L"恢复线程");
    ::AppendMenuW(menu, MF_STRING, kThreadR0SuspendCommand, L"R0挂起线程");
    ::AppendMenuW(menu, MF_STRING, kThreadR0ResumeCommand, L"R0恢复线程");
    ::AppendMenuW(menu, MF_STRING, kThreadTerminateCommand, L"终止线程");
    ::AppendMenuW(menu, MF_STRING, kThreadR0TerminateCommand, L"R0结束线程");
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    Ksword::Ui::AppendTableCompareMenuItems(menu, threadSnapshotEngine_);

    const UINT command = ::TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON,
        screenPoint.x,
        screenPoint.y,
        0,
        hwnd_,
        nullptr);
    ::DestroyMenu(menu);

    const bool affinityCommand =
        command == kThreadAffinityFollowProcessCommand ||
        (command >= kThreadAffinityProcessorBaseCommand &&
            command < kThreadAffinityProcessorBaseCommand +
                static_cast<UINT>(std::min(
                    affinityMenuState.snapshot.processors.size(),
                    kThreadAffinityMaxProcessorCommands)));
    if (affinityCommand) {
        ksword::thread_affinity_r3::Rule rule;
        if (!BuildThreadAffinityRule(affinityMenuState, command, rule)) {
            SetPageStatus(
                TabIndex::Threads,
                ThreadStatus,
                L"● 至少保留一个可用逻辑处理器。" );
            return true;
        }
        const DWORD threadId = selectedThread.threadId;
        const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
        const DWORD targetProcessId = processId_;
        const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
        if (threadId == 0U || expectedThreadCreationTime100ns == 0U ||
            selectedThread.ownerProcessId != targetProcessId ||
            expectedProcessCreationTime100ns == 0U) {
            SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 线程身份不可用，无法安全设置亲和性。" );
            return true;
        }
        ExecuteBackgroundAction(
            TabIndex::Threads,
            ThreadStatus,
            L"● 正在通过 R3 设置线程亲和性 " + DecimalText(threadId) + L"…",
            [threadId,
                expectedThreadCreationTime100ns,
                targetProcessId,
                expectedProcessCreationTime100ns,
                rule] {
            return ks::r3::process_detail::SetDetailThreadAffinity(threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns, rule);
        });
        return true;
    }

    switch (command) {
    case kThreadCopyCellCommand: CopyListCell(list); break;
    case kThreadCopyRowCommand: CopyListRow(list); break;
    case kThreadCopyAllCommand: CopyListAll(list); break;
    case kThreadExportCommand: ExportListTsv(list, L"threads"); break;
    case kThreadShowDetailCommand: ShowSelectedThreadSummary(); break;
    case kThreadSuspendCommand: SuspendSelectedThread(); break;
    case kThreadResumeCommand: ResumeSelectedThread(); break;
    case kThreadR0SuspendCommand: SetSelectedThreadSuspendedByR0(true); break;
    case kThreadR0ResumeCommand: SetSelectedThreadSuspendedByR0(false); break;
    case kThreadTerminateCommand: TerminateSelectedThread(); break;
    case kThreadR0TerminateCommand: TerminateSelectedThreadByR0(); break;
    default: {
        std::wstring snapshotMessage;
        if (Ksword::Ui::HandleTableCompareCommand(threadSnapshotEngine_, command,
                threadVirtualList_, ThreadColumnTitles(), snapshotMessage, L"线程")) {
            SetPageStatus(TabIndex::Threads, ThreadStatus, snapshotMessage);
        }
        break;
    }
    }
    return true;
}

void ProcessDetailPage::SuspendSelectedThread() {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        return;
    }
    const ProcessThreadInfo& selectedThread = threads[index];
    const DWORD threadId = selectedThread.threadId;
    const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
    const DWORD targetProcessId = processId_;
    const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
    if (threadId == 0U || expectedThreadCreationTime100ns == 0U ||
        selectedThread.ownerProcessId != targetProcessId || expectedProcessCreationTime100ns == 0U) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 线程身份不可用，无法安全操作。");
        return;
    }
    if (threadId == ::GetCurrentThreadId()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 拒绝挂起当前 Light UI 线程。");
        return;
    }

    ExecuteBackgroundAction(
        TabIndex::Threads,
        ThreadStatus,
        L"● 正在后台挂起线程 " + DecimalText(threadId) + L"…",
        [threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns] {
            return ks::r3::process_detail::SuspendDetailThread(threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns);
        });
}

void ProcessDetailPage::ResumeSelectedThread() {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        return;
    }
    const ProcessThreadInfo& selectedThread = threads[index];
    const DWORD threadId = selectedThread.threadId;
    const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
    const DWORD targetProcessId = processId_;
    const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
    if (threadId == 0U || expectedThreadCreationTime100ns == 0U ||
        selectedThread.ownerProcessId != targetProcessId || expectedProcessCreationTime100ns == 0U) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 线程身份不可用，无法安全操作。");
        return;
    }
    ExecuteBackgroundAction(
        TabIndex::Threads,
        ThreadStatus,
        L"● 正在后台恢复线程 " + DecimalText(threadId) + L"…",
        [threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns] {
            return ks::r3::process_detail::ResumeDetailThread(threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns);
        });
}

void ProcessDetailPage::SetSelectedThreadSuspendedByR0(bool suspended) {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        return;
    }
    const ProcessThreadInfo& selectedThread = threads[index];
    const DWORD threadId = selectedThread.threadId;
    const DWORD targetProcessId = processId_;
    const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
    const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
    if (targetProcessId <= 4U || threadId == 0U ||
        expectedThreadCreationTime100ns == 0U || expectedProcessCreationTime100ns == 0U ||
        selectedThread.ownerProcessId != targetProcessId || threadId == ::GetCurrentThreadId()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 拒绝操作系统、当前 UI 或未验证身份的线程。");
        return;
    }
    if (suspended) {
        const std::wstring prompt = L"将通过 R0 挂起 PID " + DecimalText(targetProcessId) +
            L" 的线程 " + DecimalText(threadId) + L"。目标程序可能失去响应，是否继续？";
        if (::MessageBoxW(hwnd_, prompt.c_str(), L"R0挂起线程",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
            SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 已取消 R0 挂起线程。");
            return;
        }
    }

    ExecuteBackgroundAction(
        TabIndex::Threads,
        ThreadStatus,
        L"● 正在后台通过 R0 " + std::wstring(suspended ? L"挂起" : L"恢复") +
            L"线程 " + DecimalText(threadId) + L"…",
        [threadId, expectedThreadCreationTime100ns, targetProcessId,
            expectedProcessCreationTime100ns, suspended] {
            ProcessDetailActionResult action{};
            Ksword::Core::UniqueHandle verifiedProcess;
            Ksword::Core::UniqueHandle verifiedThread;
            std::wstring identityError;
            if (!ProcessDetailPage::OpenVerifiedThreadActionTarget(
                    targetProcessId,
                    expectedProcessCreationTime100ns,
                    threadId,
                    expectedThreadCreationTime100ns,
                    0,
                    verifiedProcess,
                    verifiedThread,
                    identityError)) {
                action.statusText = L"● R0线程操作失败 | " + identityError;
                return action;
            }
            const ksword::ark::IoResult result = ksword::ark::DriverClient().setThreadSuspended(
                threadId, targetProcessId, suspended);
            if (!result.ok) {
                action.statusText = L"● R0线程操作失败 | " + Utf8ToWide(result.message);
                return action;
            }
            action.refreshRequired = true;
            action.statusText = L"● R0 已请求" + std::wstring(suspended ? L"挂起" : L"恢复") +
                L"线程 " + DecimalText(threadId) + L"。";
            return action;
        });
}

void ProcessDetailPage::TerminateSelectedThread() {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        return;
    }
    const ProcessThreadInfo& selectedThread = threads[index];
    const DWORD threadId = selectedThread.threadId;
    const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
    const DWORD targetProcessId = processId_;
    const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
    if (threadId == 0U || expectedThreadCreationTime100ns == 0U ||
        selectedThread.ownerProcessId != targetProcessId || expectedProcessCreationTime100ns == 0U) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 线程身份不可用，无法安全操作。");
        return;
    }
    if (threadId == ::GetCurrentThreadId()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 拒绝终止当前 Light UI 线程。");
        return;
    }
    const int answer = ::MessageBoxW(
        hwnd_,
        L"确定要终止选中的线程吗？这可能导致目标进程崩溃。",
        L"终止线程",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
    if (answer != IDYES) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 已取消终止线程。");
        return;
    }

    ExecuteBackgroundAction(
        TabIndex::Threads,
        ThreadStatus,
        L"● 正在后台终止线程 " + DecimalText(threadId) + L"…",
        [threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns] {
            return ks::r3::process_detail::TerminateDetailThread(threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns);
        });
}

void ProcessDetailPage::TerminateSelectedThreadByR0() {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        return;
    }

    const ProcessThreadInfo& selectedThread = threads[index];
    const DWORD threadId = selectedThread.threadId;
    const ULONGLONG expectedThreadCreationTime100ns = selectedThread.creationTime100ns;
    const DWORD targetProcessId = processId_;
    const ULONGLONG expectedProcessCreationTime100ns = expectedCreationTime100ns_;
    if (threadId == 0U || targetProcessId == 0U || targetProcessId <= 4 ||
        expectedThreadCreationTime100ns == 0U || expectedProcessCreationTime100ns == 0U ||
        selectedThread.ownerProcessId != targetProcessId) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 拒绝结束系统、无效或未验证身份的线程。");
        return;
    }
    if (threadId == ::GetCurrentThreadId()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 拒绝终止当前 Light UI 线程。");
        return;
    }
    const std::wstring confirmationText =
        L"将通过 R0 结束 PID " + DecimalText(targetProcessId) +
        L" 的线程 " + DecimalText(threadId) + L"。该操作不可撤销，是否继续？";
    const int answer = ::MessageBoxW(
        hwnd_,
        confirmationText.c_str(),
        L"R0结束线程",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
    if (answer != IDYES) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 已取消 R0 结束线程。");
        return;
    }

    ExecuteBackgroundAction(
        TabIndex::Threads,
        ThreadStatus,
        L"● 正在后台通过 R0 结束线程 " + DecimalText(threadId) + L"…",
        [threadId, expectedThreadCreationTime100ns, targetProcessId, expectedProcessCreationTime100ns] {
            ProcessDetailActionResult action{};
            Ksword::Core::UniqueHandle verifiedProcess;
            Ksword::Core::UniqueHandle verifiedThread;
            std::wstring identityError;
            if (!ProcessDetailPage::OpenVerifiedThreadActionTarget(
                    targetProcessId,
                    expectedProcessCreationTime100ns,
                    threadId,
                    expectedThreadCreationTime100ns,
                    0,
                    verifiedProcess,
                    verifiedThread,
                    identityError)) {
                action.statusText = L"● R0结束线程失败 | " + identityError;
                return action;
            }
            const ksword::ark::IoResult result = ksword::ark::DriverClient().terminateThread(
                threadId,
                targetProcessId,
                static_cast<long>(0xC0000005u));
            if (!result.ok) {
                action.statusText = L"● R0结束线程失败 | " + Utf8ToWide(result.message);
                return action;
            }
            action.refreshRequired = true;
            action.statusText = L"● R0 已请求结束线程 " + DecimalText(threadId) + L"。";
            return action;
        });
}

void ProcessDetailPage::SelectRequestedThreadInstance() {
    if (!requestedThreadId_) return;
    const auto& threads = ThreadEntries();
    const auto found = std::find_if(threads.begin(), threads.end(), [this](const auto& thread) {
        return thread.ownerProcessId == processId_ && thread.threadId == requestedThreadId_ &&
            thread.identityKnown && thread.creationTime100ns == requestedThreadCreation_;
    });
    if (found == threads.end()) {
        SetControlText(TabIndex::Threads, ThreadRuntimeOutput, archivedThreadDetails_ +
            L"\r\n\r\n[现场核验]\r\n该强线程实例尚未在当前快照中核验；可能已退出、被复用或读取失败。历史字段保持归档值。");
        return;
    }
    const auto index = static_cast<std::size_t>(found - threads.begin());
    const auto visible = std::find(threadVisibleIndexes_.begin(), threadVisibleIndexes_.end(), index);
    if (visible == threadVisibleIndexes_.end()) return;
    HWND list = Control(TabIndex::Threads, ThreadList);
    ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_SetItemState(list, static_cast<int>(visible - threadVisibleIndexes_.begin()),
        LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    ShowSelectedThreadSummary(false);
}

void ProcessDetailPage::ShowSelectedThreadSummary(bool popup) {
    HWND list = Control(TabIndex::Threads, ThreadList);
    std::size_t index = 0;
    const auto& threads = ThreadEntries();
    if (!SelectedItemData(list, index) || index >= threads.size()) {
        SetPageStatus(TabIndex::Threads, ThreadStatus, L"● 没有选中线程。");
        SetControlText(TabIndex::Threads, ThreadRuntimeOutput, L"请选择一条线程记录查看 runtime detail。");
        return;
    }

    const ProcessThreadInfo& thread = threads[index];
    std::wostringstream detail;
    if (thread.threadId == requestedThreadId_ && thread.creationTime100ns == requestedThreadCreation_)
        detail << archivedThreadDetails_ << L"\r\n\r\n";
    detail << L"[现场线程快照 / Thread Runtime Detail]\r\n"
           << L"TID/PID: " << thread.threadId << L"/" << thread.ownerProcessId << L"\r\n"
           << L"Process creation: " << expectedCreationTime100ns_ << L"\r\n"
           << L"Thread creation: " << thread.creationTime100ns << L"\r\n"
           << L"State: " << (thread.statusText.empty() ? L"-" : thread.statusText) << L"\r\n"
           << L"Priority: " << thread.basePriority << L" (Delta " << thread.deltaPriority << L")\r\n"
           << L"Context switches: Unavailable\r\n"
           << L"Start/Win32Start: " << HexAddressText(thread.startAddress) << L" / Unavailable\r\n"
           << L"TEB: Unavailable\r\n"
           << L"Affinity: Unavailable\r\n"
           << L"Registers: Unavailable\r\n"
           << L"User/R0 stack: Unavailable\r\n"
           << L"R0 detail: Unavailable\r\n\r\n"
           << L"当前快照没有调用栈帧数据，调用栈功能暂不可用。";
    const std::wstring detailText = detail.str();
    SetControlText(TabIndex::Threads, ThreadRuntimeOutput, detailText);
    if (popup) ::MessageBoxW(hwnd_, detailText.c_str(), L"线程详细信息", MB_OK | MB_ICONINFORMATION);
    SetPageStatus(
        TabIndex::Threads,
        ThreadStatus,
        L"● 已显示线程 " + DecimalText(thread.threadId) + L" 的详细信息");
}

} // namespace Ksword::Features::ProcessDetail
