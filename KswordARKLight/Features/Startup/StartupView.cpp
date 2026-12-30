#include "StartupView.h"

#include "StartupActions.h"
#include "StartupEnumerator.h"
#include "StartupModel.h"
#include "../File/PathNavigator.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/FilterBar.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/TableCompareActions.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <sstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace Ksword::Features::Startup {
namespace {

constexpr wchar_t kStartupViewClass[] = L"KswordARKLight.Startup.FeatureView";
constexpr int kRefreshButtonId = 63001;
constexpr int kEnableButtonId = 63002;
constexpr int kDisableButtonId = 63003;
constexpr int kDeleteButtonId = 63004;
constexpr int kOpenButtonId = 63005;
constexpr int kEntryListId = 63006;
constexpr int kDetailListId = 63007;
constexpr int kFilterBarId = 63008;
constexpr int kLoadingOverlayId = 63009;
// kStartupColumnTitles feeds the header row and the TSV export from one list, so
// a saved start-up inventory always carries the captions it was read from.
constexpr const wchar_t* kStartupColumnTitles[6] = {
    L"名称", L"类型", L"范围", L"状态", L"命令", L"位置"
};

// StartupColumnTitles 是 kStartupColumnTitles 的 vector 形态，给导出和快照比对用。
// 两张表头必须来自同一个数组：快照只存显示文本，列序一分叉就比错列。
const std::vector<std::wstring>& StartupColumnTitles() {
    static const std::vector<std::wstring> titles(
        std::begin(kStartupColumnTitles), std::end(kStartupColumnTitles));
    return titles;
}

constexpr UINT kStartupMenuEnable = 63601;
constexpr UINT kStartupMenuDisable = 63602;
constexpr UINT kStartupMenuDelete = 63603;
constexpr UINT kStartupMenuOpen = 63604;
constexpr UINT kStartupMenuCopyCell = 63605;
constexpr UINT kStartupMenuCopyRow = 63606;
constexpr UINT kStartupMenuCopyVisible = 63607;
constexpr UINT kStartupMenuCopyDetail = 63608;
constexpr UINT kStartupMenuRefresh = 63609;
constexpr UINT kStartupMenuOpenProvenance = 63610;
constexpr UINT kStartupMenuExportVisible = 63611;
constexpr UINT kStartupMenuExportAll = 63612;
constexpr UINT kStartupMenuExportDetail = 63613;
constexpr UINT kMsgRefreshCompleted = WM_APP + 575;
constexpr UINT kMsgFilterCompleted = WM_APP + 576;
constexpr UINT kMsgActionCompleted = WM_APP + 577;
constexpr int kHeaderHeight = 66;
constexpr int kGap = 6;
constexpr int kDetailHeight = 220;

int Width(const RECT& rc) {
    return rc.right > rc.left ? rc.right - rc.left : 0;
}

int Height(const RECT& rc) {
    return rc.bottom > rc.top ? rc.bottom - rc.top : 0;
}

struct StartupFilterResult final {
    std::uint64_t generation = 0;
    std::wstring query;
    bool useRegex = false;
    std::wstring selectedStableKey;
    std::wstring topStableKey;
    std::vector<std::size_t> visibleIndexes;
};

struct StartupActionTaskResult final {
    StartupActionResult action;
    bool refreshRequired = false;
};

// StartupViewState holds immutable display rows separately from the model.
// Worker threads create snapshots only; the UI thread installs snapshots and
// responds to owner-data requests for visible rows.
struct StartupViewState {
    HWND hwnd = nullptr;
    HWND refreshButton = nullptr;
    HWND enableButton = nullptr;
    HWND disableButton = nullptr;
    HWND deleteButton = nullptr;
    HWND openButton = nullptr;
    HWND filterBar = nullptr;
    HWND detailList = nullptr;
    HWND loadingOverlay = nullptr;
    Ksword::Ui::VirtualListView entryList;
    StartupModel model;
    std::shared_ptr<const std::vector<Ksword::Ui::VirtualListRow>> filterRows;
    std::wstring statusText = L"正在等待启动项快照…";
    // 启动项是持久化配置，两次扫描之间可能被安装程序或用户改动。列表只呈现
    // 当前清单，比对才能指出这次多出/消失了哪一条自启动项。
    Ksword::Ui::TableSnapshotEngine snapshotEngine;
    std::wstring filterQuery;
    bool filterUseRegex = false;
    std::uint64_t displayGeneration = 0;
    bool actionInProgress = false;
    std::unique_ptr<Ksword::Ui::AsyncSnapshotTask<StartupEnumerationResult>> refreshTask;
    std::unique_ptr<Ksword::Ui::AsyncSnapshotTask<StartupFilterResult>> filterTask;
    std::unique_ptr<Ksword::Ui::AsyncSnapshotTask<StartupActionTaskResult>> actionTask;
};

void AddColumn(HWND list, int index, const wchar_t* title, int width) {
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    column.pszText = const_cast<LPWSTR>(title);
    column.cx = width;
    column.iSubItem = index;
    ListView_InsertColumn(list, index, &column);
}

void SetListText(HWND list, int row, int column, const std::wstring& text) {
    if (column == 0) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = row;
        item.iSubItem = 0;
        item.pszText = const_cast<LPWSTR>(text.c_str());
        ListView_InsertItem(list, &item);
        return;
    }
    ListView_SetItemText(list, row, column, const_cast<LPWSTR>(text.c_str()));
}

std::wstring ListText(HWND list, int row, int column) {
    if (!list || row < 0 || column < 0) {
        return {};
    }
    std::vector<wchar_t> buffer(4096, L'\0');
    ListView_GetItemText(list, row, column, buffer.data(), static_cast<int>(buffer.size()));
    return std::wstring(buffer.data());
}

bool CopyText(HWND owner, const std::wstring& text) {
    // An empty payload stays a failure: the callers show "复制失败" and a
    // clipboard that silently keeps its previous contents would contradict
    // that message. Otherwise use the shared writer so the copied text also
    // reaches the evidence session.
    if (text.empty()) {
        return false;
    }
    return Ksword::Ui::CopyTextToClipboard(owner, text, L"启动项导出");
}

std::wstring StableKeyForEntry(const StartupEntry& entry) {
    return std::to_wstring(static_cast<int>(entry.kind)) + L"|" +
        std::to_wstring(static_cast<int>(entry.scope)) + L"|" +
        entry.registrySubKey + L"|" + entry.registryValueName + L"|" +
        entry.filePath + L"|" + entry.disabledFilePath + L"|" +
        entry.serviceName + L"|" + entry.taskPath + L"|" + entry.name;
}

int SelectedModelIndex(const StartupViewState& state) {
    const HWND list = state.entryList.hwnd();
    const int selected = list ? ListView_GetNextItem(list, -1, LVNI_SELECTED) : -1;
    const auto& visible = state.entryList.visibleIndexes();
    if (selected < 0 || static_cast<std::size_t>(selected) >= visible.size()) {
        return -1;
    }
    const std::size_t modelIndex = visible[static_cast<std::size_t>(selected)];
    return modelIndex <= static_cast<std::size_t>(INT_MAX) ? static_cast<int>(modelIndex) : -1;
}

const StartupEntry* SelectedEntry(const StartupViewState& state) {
    return state.model.entryAt(SelectedModelIndex(state));
}

std::wstring StableKeyFromListItem(const StartupViewState& state, int item) {
    const auto& visible = state.entryList.visibleIndexes();
    const auto& rows = state.entryList.rows();
    if (item < 0 || static_cast<std::size_t>(item) >= visible.size()) {
        return {};
    }
    const std::size_t sourceIndex = visible[static_cast<std::size_t>(item)];
    return sourceIndex < rows.size() ? rows[sourceIndex].stableKey : std::wstring{};
}

void SetActionControlsEnabled(StartupViewState& state, bool enabled);

void ShowDetail(StartupViewState& state, int modelIndex) {
    const StartupEntry* entry = state.model.entryAt(modelIndex);
    SetActionControlsEnabled(state, !state.actionInProgress);
    if (!state.detailList) {
        return;
    }
    ListView_DeleteAllItems(state.detailList);
    if (!entry) {
        SetListText(state.detailList, 0, 0, L"选择");
        SetListText(state.detailList, 0, 1, L"未选择启动项");
        return;
    }
    const std::vector<StartupProperty> properties = state.model.propertiesForEntry(*entry);
    for (int row = 0; row < static_cast<int>(properties.size()); ++row) {
        SetListText(state.detailList, row, 0, properties[static_cast<std::size_t>(row)].name);
        SetListText(state.detailList, row, 1, properties[static_cast<std::size_t>(row)].value);
    }
}

// EntryAllowsStartupActions separates mutable startup rows from read-only service
// observations. It is used by both toolbar and context-menu state; StartupActions
// independently enforces the same boundary for posted commands.
bool EntryAllowsStartupActions(const StartupEntry* entry) {
    // 隐藏项交叉检查记录与驱动、注册表观察服务一样只读：后端对它们不提供可复核的动作定位器。
    return entry != nullptr && entry->kind != StartupEntryKind::DriverService &&
        entry->kind != StartupEntryKind::RegistryOnlyService &&
        entry->kind != StartupEntryKind::HiddenFinding;
}

// ReadOnlyActionText：
// - 作用：返回只读启动项被请求操作时的状态栏说明；
// - 调用方式：RunAction 在 EntryAllowsStartupActions 拒绝后调用；
// - 传入：entry 为当前选中的只读启动项；
// - 传出：说明文字。
std::wstring ReadOnlyActionText(const StartupEntry& entry) {
    if (entry.kind == StartupEntryKind::RegistryOnlyService) {
        return L"该服务本次未由 SCM 返回（可能受访问过滤），仅供只读调查，不能启用、禁用、删除或打开位置。";
    }
    if (entry.kind == StartupEntryKind::HiddenFinding) {
        return L"隐藏项检查结果只报告不操作，不能启用、禁用、删除或打开位置；判定与证据见下方详情。";
    }
    return L"驱动启动项仅供 SCM 只读调查，不能启用、禁用、删除或打开位置。";
}

void SetActionControlsEnabled(StartupViewState& state, bool enabled) {
    const bool allowActions = enabled && EntryAllowsStartupActions(SelectedEntry(state));
    for (HWND control : { state.enableButton, state.disableButton, state.deleteButton, state.openButton }) {
        if (control) {
            ::EnableWindow(control, allowActions);
        }
    }
}

void ApplyStartupFilter(StartupViewState& state, StartupFilterResult result) {
    if (result.generation != state.displayGeneration || result.query != state.filterQuery ||
        result.useRegex != state.filterUseRegex || !state.entryList.hwnd()) {
        return;
    }

    state.entryList.setVisibleIndexes(std::move(result.visibleIndexes));
    const auto& visible = state.entryList.visibleIndexes();
    const auto& rows = state.entryList.rows();
    int selectedItem = -1;
    int topItem = -1;
    for (std::size_t item = 0; item < visible.size(); ++item) {
        const std::size_t sourceIndex = visible[item];
        if (sourceIndex >= rows.size()) {
            continue;
        }
        if (selectedItem < 0 && rows[sourceIndex].stableKey == result.selectedStableKey) {
            selectedItem = static_cast<int>(item);
        }
        if (topItem < 0 && rows[sourceIndex].stableKey == result.topStableKey) {
            topItem = static_cast<int>(item);
        }
    }

    HWND list = state.entryList.hwnd();
    ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (selectedItem >= 0) {
        ListView_SetItemState(list, selectedItem, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ShowDetail(state, SelectedModelIndex(state));
    } else if (!visible.empty()) {
        ListView_SetItemState(list, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ShowDetail(state, SelectedModelIndex(state));
    } else {
        ShowDetail(state, -1);
    }
    if (topItem >= 0) {
        ListView_EnsureVisible(list, topItem, FALSE);
    }
    if (!result.query.empty()) {
        state.statusText = L"筛选结果 " + std::to_wstring(visible.size()) + L" / " +
            std::to_wstring(state.entryList.rows().size()) + L" 项。";
    }
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

void RequestStartupFilter(StartupViewState& state,
    std::wstring query,
    std::wstring selectedStableKey,
    std::wstring topStableKey) {
    state.filterQuery = std::move(query);
    state.filterUseRegex = Ksword::Ui::GetFilterBarRegexEnabled(state.filterBar);
    const auto rows = state.filterRows;
    const std::uint64_t generation = state.displayGeneration;
    const bool useRegex = state.filterUseRegex;
    if (!state.filterTask || !rows) {
        return;
    }
    state.filterTask->request(
        [rows, generation, useRegex, query = state.filterQuery, selectedStableKey = std::move(selectedStableKey), topStableKey = std::move(topStableKey)]() mutable {
            StartupFilterResult result{};
            result.generation = generation;
            result.query = std::move(query);
            result.useRegex = useRegex;
            result.selectedStableKey = std::move(selectedStableKey);
            result.topStableKey = std::move(topStableKey);
            result.visibleIndexes = Ksword::Ui::VirtualListView::FilterRowIndexes(*rows, result.query, useRegex);
            return result;
        },
        [&state](std::uint64_t, std::optional<StartupFilterResult>&& result, std::exception_ptr error) {
            if (error || !result.has_value()) {
                state.statusText = L"启动项筛选任务异常结束，已保留当前结果。";
                ::InvalidateRect(state.hwnd, nullptr, TRUE);
                return;
            }
            ApplyStartupFilter(state, std::move(*result));
        });
}

void BuildRows(StartupViewState& state) {
    std::vector<Ksword::Ui::VirtualListRow> rows;
    const auto& entries = state.model.entries();
    rows.reserve(entries.size());
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const StartupEntry& entry = entries[index];
        Ksword::Ui::VirtualListRow row{};
        row.stableKey = StableKeyForEntry(entry);
        row.itemData = static_cast<LPARAM>(index);
        row.cells.reserve(6);
        for (int column = 0; column != 6; ++column) {
            row.cells.push_back(state.model.textForColumn(entry, column));
        }
        // Detail-only fields are included in the background filter without
        // adding hidden columns or running another enumeration.
        row.cells.push_back(entry.description);
        row.cells.push_back(entry.publisher);
        for (const StartupProperty& property : entry.properties) {
            row.cells.push_back(property.name);
            row.cells.push_back(property.value);
        }
        rows.push_back(std::move(row));
    }
    auto filterRows = std::make_shared<std::vector<Ksword::Ui::VirtualListRow>>(std::move(rows));
    state.entryList.setSharedRows(filterRows);
    state.filterRows = std::move(filterRows);
    ++state.displayGeneration;
}

void BeginStartupRefresh(StartupViewState& state) {
    if (!state.refreshTask) {
        return;
    }
    const bool firstLoad = state.entryList.rows().empty();
    state.statusText = state.refreshTask->running() ? L"启动项刷新已排队，等待当前快照完成…" : L"正在后台枚举启动项…";
    if (state.refreshButton) {
        ::EnableWindow(state.refreshButton, FALSE);
    }
    if (firstLoad) {
        Ksword::Ui::SetLoadingOverlay(state.loadingOverlay, true, L"正在加载启动项…");
    }
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
    state.refreshTask->request(
        [] { return EnumerateStartupEntries(); },
        [&state](std::uint64_t, std::optional<StartupEnumerationResult>&& snapshot, std::exception_ptr error) {
            if (state.refreshButton) {
                ::EnableWindow(state.refreshButton, TRUE);
            }
            Ksword::Ui::SetLoadingOverlay(state.loadingOverlay, false);
            if (error || !snapshot.has_value()) {
                state.statusText = L"启动项刷新异常结束，请检查访问权限。";
                ::InvalidateRect(state.hwnd, nullptr, TRUE);
                return;
            }
            if (!snapshot->success) {
                state.statusText = snapshot->diagnosticText.empty() ? L"启动项枚举失败。" : snapshot->diagnosticText;
                ::InvalidateRect(state.hwnd, nullptr, TRUE);
                return;
            }
            const std::wstring selectedStableKey = StableKeyFromListItem(state, ListView_GetNextItem(state.entryList.hwnd(), -1, LVNI_SELECTED));
            const std::wstring topStableKey = StableKeyFromListItem(state, ListView_GetTopIndex(state.entryList.hwnd()));
            const std::size_t entryCount = snapshot->entries.size();
            state.model.setEntries(std::move(snapshot->entries));
            BuildRows(state);
            state.statusText = L"已加载 " + std::to_wstring(entryCount) + L" 个启动项。";
            if (!snapshot->diagnosticText.empty() && snapshot->diagnosticText != L"OK") {
                state.statusText += L" " + snapshot->diagnosticText;
            }
            RequestStartupFilter(state,
                state.filterBar ? Ksword::Ui::GetFilterBarText(state.filterBar) : state.filterQuery,
                selectedStableKey,
                topStableKey);
            ::InvalidateRect(state.hwnd, nullptr, TRUE);
        });
}

StartupActionTaskResult ExecuteAction(const StartupEntry& entry, int commandId) {
    StartupActionTaskResult result{};
    switch (commandId) {
    case kEnableButtonId:
        result.action = EnableStartupEntry(entry);
        break;
    case kDisableButtonId:
        result.action = DisableStartupEntry(entry);
        break;
    case kDeleteButtonId:
        result.action = DeleteStartupEntry(entry);
        break;
    case kOpenButtonId:
        result.action = OpenStartupEntryLocation(entry);
        break;
    default:
        result.action = { false, L"未知启动项操作。" };
        break;
    }
    result.refreshRequired = result.action.success && commandId != kOpenButtonId;
    return result;
}

void RunAction(StartupViewState& state, int commandId) {
    const StartupEntry* selected = SelectedEntry(state);
    if (!selected) {
        state.statusText = L"未选择启动项。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }
    if (!EntryAllowsStartupActions(selected)) {
        state.statusText = ReadOnlyActionText(*selected);
        SetActionControlsEnabled(state, false);
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }
    if (state.actionInProgress || !state.actionTask) {
        state.statusText = L"启动项操作正在执行。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }

    const StartupEntry entry = *selected;
    state.actionInProgress = true;
    SetActionControlsEnabled(state, false);
    state.statusText = L"正在后台执行启动项操作…";
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
    state.actionTask->request(
        [entry, commandId] { return ExecuteAction(entry, commandId); },
        [&state](std::uint64_t, std::optional<StartupActionTaskResult>&& result, std::exception_ptr error) {
            state.actionInProgress = false;
            SetActionControlsEnabled(state, true);
            if (error || !result.has_value()) {
                state.statusText = L"启动项操作异常结束。";
            } else {
                state.statusText = result->action.message;
                if (result->refreshRequired) {
                    BeginStartupRefresh(state);
                    return;
                }
            }
            ::InvalidateRect(state.hwnd, nullptr, TRUE);
        });
}

std::wstring SelectedRowsAsText(const StartupViewState& state, bool visibleRows) {
    const auto& rows = state.entryList.rows();
    const auto& visible = state.entryList.visibleIndexes();
    const HWND list = state.entryList.hwnd();
    std::wstring text;
    for (std::size_t item = 0; item < visible.size(); ++item) {
        if (!visibleRows && (!list || (ListView_GetItemState(list, static_cast<int>(item), LVIS_SELECTED) & LVIS_SELECTED) == 0)) {
            continue;
        }
        const std::size_t rowIndex = visible[item];
        if (rowIndex >= rows.size()) {
            continue;
        }
        const auto& cells = rows[rowIndex].cells;
        for (std::size_t column = 0; column < std::min<std::size_t>(6, cells.size()); ++column) {
            if (column != 0) {
                text += L'\t';
            }
            text += cells[column];
        }
        text += L"\r\n";
    }
    return text;
}

void CopyCurrentDetail(StartupViewState& state) {
    std::wstring text;
    const int rows = state.detailList ? ListView_GetItemCount(state.detailList) : 0;
    for (int row = 0; row < rows; ++row) {
        text += ListText(state.detailList, row, 0);
        text += L'\t';
        text += ListText(state.detailList, row, 1);
        text += L"\r\n";
    }
    state.statusText = CopyText(state.hwnd, text) ? L"已复制启动项详细信息。" : L"复制启动项详细信息失败。";
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

// ExportEntryList writes one scope of the start-up inventory as TSV. The list is
// what makes a machine "persistently configured", so the saved copy is meant to
// be diffed against a later scan; a header row is what makes that readable.
void ExportEntryList(StartupViewState& state, const Ksword::Ui::ExportRowScope scope) {
    const std::vector<std::wstring>& titles = StartupColumnTitles();
    Ksword::Ui::ExportRowCount count{};
    std::wstring error;
    const Ksword::Ui::SaveTextFileResult result = Ksword::Ui::ExportVirtualListTsvWithDialog(
        state.hwnd,
        state.entryList,
        titles,
        scope,
        L"startup_items.tsv",
        scope == Ksword::Ui::ExportRowScope::Visible
            ? L"导出启动项（可见项）"
            : L"导出启动项（全部项）",
        L"启动项导出",
        &count,
        &error);
    if (result == Ksword::Ui::SaveTextFileResult::Failed) {
        state.statusText = error.empty() ? L"启动项导出失败。" : L"启动项导出失败：" + error;
    } else if (result == Ksword::Ui::SaveTextFileResult::Saved) {
        std::wostringstream summary;
        summary << L"已导出 " << count.exportedRows << L" / " << count.totalRows << L" 个启动项";
        if (count.filteredRows) {
            summary << L"（筛选隐藏的 " << (count.totalRows - count.exportedRows) << L" 个未写入）";
        }
        summary << L"。";
        state.statusText = summary.str();
    }
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

// ExportCurrentDetail writes the selected entry's attribute table as a text
// file. The detail pane is formatted for reading, so it keeps its .txt nature
// rather than being flattened into two columns of TSV.
void ExportCurrentDetail(StartupViewState& state) {
    std::wstring text;
    const int rows = state.detailList ? ListView_GetItemCount(state.detailList) : 0;
    for (int row = 0; row < rows; ++row) {
        text += ListText(state.detailList, row, 0);
        text += L"：";
        text += ListText(state.detailList, row, 1);
        text += L"\r\n";
    }
    if (text.empty()) {
        state.statusText = L"当前没有可导出的启动项详细信息。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }
    std::wstring error;
    const Ksword::Ui::SaveTextFileResult result = Ksword::Ui::SaveUtf8TextFileWithDialog(
        state.hwnd,
        L"startup_detail.txt",
        L"导出启动项详细信息",
        L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0",
        L"txt",
        text,
        &error);
    if (result == Ksword::Ui::SaveTextFileResult::Failed) {
        state.statusText = error.empty() ? L"启动项详细信息导出失败。" : L"启动项详细信息导出失败：" + error;
    } else if (result == Ksword::Ui::SaveTextFileResult::Saved) {
        state.statusText = L"已导出启动项详细信息。";
    }
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

void CopyCell(StartupViewState& state) {
    const HWND list = state.entryList.hwnd();
    const int row = list ? ListView_GetNextItem(list, -1, LVNI_SELECTED) : -1;
    if (row < 0) {
        state.statusText = L"未选择启动项。";
    } else {
        const auto& visible = state.entryList.visibleIndexes();
        const auto& rows = state.entryList.rows();
        const std::size_t index = static_cast<std::size_t>(row) < visible.size() ? visible[static_cast<std::size_t>(row)] : rows.size();
        const std::wstring text = index < rows.size() && !rows[index].cells.empty() ? rows[index].cells.front() : std::wstring{};
        state.statusText = CopyText(state.hwnd, text) ? L"已复制单元格。" : L"复制单元格失败。";
    }
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

// StartupProvenanceRoute carries one exact, cached source route. It deliberately
// contains no command-line parsing, no filesystem probe and no registry-view
// emulation: unavailable means Lite cannot name a precise target.
struct StartupProvenanceRoute final {
    bool available = false;
    Ksword::Core::NavigationRequest request;
    std::wstring menuText = L"打开来源";
    std::wstring unavailableText = L"当前启动项没有可精确导航的来源。";
    std::wstring successText;
    std::wstring failureText = L"关联模块当前无法接收该启动项来源。";
};

std::wstring RegistryRootText(const HKEY root) {
    if (root == HKEY_CURRENT_USER) {
        return L"HKCU";
    }
    if (root == HKEY_LOCAL_MACHINE) {
        return L"HKLM";
    }
    return {};
}

StartupProvenanceRoute BuildStartupProvenanceRoute(const StartupEntry& entry) {
    StartupProvenanceRoute route;
    switch (entry.kind) {
    case StartupEntryKind::RegistryRun:
    case StartupEntryKind::RegistryRunOnce: {
        route.menuText = L"打开来源注册表键";
        route.failureText = L"注册表模块当前无法接收该启动项来源键。";
        route.successText = L"已打开启动项来源注册表键；Lite 不会伪称已选中具体值。";
        std::wstring subKey;
        std::wstring rootText;
        if (entry.state == StartupEntryState::Disabled) {
            rootText = L"HKCU";
            subKey = entry.disabledRegistrySubKey;
        } else {
            if (entry.registryRoot == HKEY_LOCAL_MACHINE && (entry.registryView & KEY_WOW64_32KEY) != 0U) {
                route.unavailableText = L"该启动项位于 HKLM 32 位注册表视图；Lite 注册表浏览器不能精确定位，已不跳转。";
                return route;
            }
            rootText = RegistryRootText(entry.registryRoot);
            subKey = entry.registrySubKey;
        }
        if (rootText.empty() || subKey.empty()) {
            route.unavailableText = L"启动项注册表来源不完整，无法精确定位。";
            return route;
        }
        route.request.target = Ksword::Core::NavigationTarget::RegistryBrowser;
        route.request.entity.kind = Ksword::Core::EntityKind::RegistryKey;
        route.request.entity.text = rootText + L"\\" + subKey;
        route.available = true;
        return route;
    }
    case StartupEntryKind::StartupFolder: {
        route.menuText = L"打开当前启动目录";
        route.failureText = L"文件模块当前无法接收启动项存储目录。";
        route.successText = L"已打开启动项当前存储目录。";
        const std::wstring directory =
            Ksword::Features::File::PathNavigator::normalizeKnownDirectoryPath(entry.location);
        if (directory.empty()) {
            route.unavailableText = L"启动项存储目录不是可精确导航的 DOS/UNC 路径。";
            return route;
        }
        route.request.target = Ksword::Core::NavigationTarget::FileBrowser;
        route.request.entity.kind = Ksword::Core::EntityKind::File;
        route.request.entity.text = directory;
        route.available = true;
        return route;
    }
    case StartupEntryKind::ScheduledTaskFacade: {
        route.menuText = L"打开任务存储目录";
        route.failureText = L"文件模块当前无法接收计划任务存储目录。";
        route.successText = L"已打开计划任务存储文件所在目录。";
        const std::wstring directory =
            Ksword::Features::File::PathNavigator::parentDirectoryForKnownFilePath(entry.location);
        if (directory.empty()) {
            route.unavailableText = L"计划任务存储文件不是可精确导航的 DOS/UNC 路径。";
            return route;
        }
        route.request.target = Ksword::Core::NavigationTarget::FileBrowser;
        route.request.entity.kind = Ksword::Core::EntityKind::File;
        route.request.entity.text = directory;
        route.available = true;
        return route;
    }
    case StartupEntryKind::Service:
        route.unavailableText = L"服务启动项没有可精确导航的注册表或文件存储来源。";
        return route;
    case StartupEntryKind::DriverService:
        route.unavailableText = L"驱动启动项只显示 SCM 快照；Lite 不会打开或管理驱动位置。";
        return route;
    case StartupEntryKind::RegistryOnlyService:
        route.unavailableText = L"该服务本次未由 SCM 返回（可能受访问过滤）；Lite 不会打开或管理该位置。";
        return route;
    case StartupEntryKind::HiddenFinding:
        // 隐藏项的位置是交叉比对的证据，不是可复核的动作定位器，因此不做跳转。
        route.unavailableText = L"隐藏项检查结果只报告不操作；位置列给出证据所在的注册表键，请手动核对。";
        return route;
    }
    return route;
}

void OpenSelectedStartupProvenance(StartupViewState& state) {
    const StartupEntry* entry = SelectedEntry(state);
    if (!entry) {
        state.statusText = L"未选择启动项。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }
    const StartupProvenanceRoute route = BuildStartupProvenanceRoute(*entry);
    if (!route.available) {
        state.statusText = route.unavailableText;
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        return;
    }
    const bool routed = Ksword::Ui::RequestEntityNavigation(state.hwnd, route.request);
    state.statusText = routed ? route.successText : route.failureText;
    ::InvalidateRect(state.hwnd, nullptr, TRUE);
}

void ShowStartupContextMenu(StartupViewState& state, POINT screenPoint) {
    HWND list = state.entryList.hwnd();
    if (!list) {
        return;
    }
    POINT clientPoint = screenPoint;
    ::ScreenToClient(list, &clientPoint);
    LVHITTESTINFO hit{};
    hit.pt = clientPoint;
    const int hitRow = ListView_HitTest(list, &hit);
    if (hitRow >= 0 && (ListView_GetItemState(list, hitRow, LVIS_SELECTED) & LVIS_SELECTED) == 0) {
        ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_SetItemState(list, hitRow, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ShowDetail(state, SelectedModelIndex(state));
    }

    const StartupEntry* selectedEntry = SelectedEntry(state);
    const bool hasEntry = selectedEntry != nullptr && !state.actionInProgress;
    const bool canRunActions = hasEntry && EntryAllowsStartupActions(selectedEntry);
    const StartupProvenanceRoute provenance = selectedEntry
        ? BuildStartupProvenanceRoute(*selectedEntry)
        : StartupProvenanceRoute{};
    HMENU menu = ::CreatePopupMenu();
    if (!menu) {
        return;
    }
    ::AppendMenuW(menu, MF_STRING, kStartupMenuRefresh, L"刷新");
    HMENU actionMenu = ::CreatePopupMenu();
    if (actionMenu) {
        ::AppendMenuW(actionMenu, MF_STRING | (canRunActions ? 0U : MF_GRAYED), kStartupMenuEnable, L"启用");
        ::AppendMenuW(actionMenu, MF_STRING | (canRunActions ? 0U : MF_GRAYED), kStartupMenuDisable, L"禁用");
        ::AppendMenuW(actionMenu, MF_STRING | (canRunActions ? 0U : MF_GRAYED), kStartupMenuDelete, L"删除");
        ::AppendMenuW(actionMenu, MF_STRING | (canRunActions ? 0U : MF_GRAYED), kStartupMenuOpen, L"打开位置");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(actionMenu), L"启动项操作");
    }
    HMENU investigationMenu = ::CreatePopupMenu();
    if (investigationMenu) {
        ::AppendMenuW(investigationMenu, MF_STRING | (provenance.available ? 0U : MF_GRAYED),
            kStartupMenuOpenProvenance, provenance.menuText.c_str());
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(investigationMenu), L"关联调查");
    }
    HMENU copyMenu = ::CreatePopupMenu();
    if (copyMenu) {
        ::AppendMenuW(copyMenu, MF_STRING | (hasEntry ? 0U : MF_GRAYED), kStartupMenuCopyCell, L"复制单元格");
        ::AppendMenuW(copyMenu, MF_STRING | (hasEntry ? 0U : MF_GRAYED), kStartupMenuCopyRow, L"复制行");
        ::AppendMenuW(copyMenu, MF_STRING | (!state.entryList.visibleIndexes().empty() ? 0U : MF_GRAYED), kStartupMenuCopyVisible, L"复制可见结果");
        ::AppendMenuW(copyMenu, MF_STRING | (hasEntry ? 0U : MF_GRAYED), kStartupMenuCopyDetail, L"复制详细信息");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(copyMenu), L"复制");
    }

    HMENU exportMenu = ::CreatePopupMenu();
    if (exportMenu) {
        // Start-up entries are persistence: users want a copy of "what was set
        // to run today" to diff against a later scan, and that copy has to be a
        // file, not a clipboard paste.
        const bool hasVisible = !state.entryList.visibleIndexes().empty();
        ::AppendMenuW(exportMenu, MF_STRING | (hasVisible ? 0U : MF_GRAYED), kStartupMenuExportVisible, L"导出可见项为 TSV…");
        ::AppendMenuW(exportMenu, MF_STRING | (hasVisible ? 0U : MF_GRAYED), kStartupMenuExportAll, L"导出全部项为 TSV…");
        ::AppendMenuW(exportMenu, MF_SEPARATOR, 0, nullptr);
        ::AppendMenuW(exportMenu, MF_STRING | (hasEntry ? 0U : MF_GRAYED), kStartupMenuExportDetail, L"导出详细信息…");
        ::AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(exportMenu), L"导出");
    }
    ::AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    Ksword::Ui::AppendTableCompareMenuItems(menu, state.snapshotEngine);
    const UINT command = ::TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, screenPoint.x, screenPoint.y, 0, state.hwnd, nullptr);
    ::DestroyMenu(menu);
    switch (command) {
    case kStartupMenuRefresh: BeginStartupRefresh(state); break;
    case kStartupMenuEnable: RunAction(state, kEnableButtonId); break;
    case kStartupMenuDisable: RunAction(state, kDisableButtonId); break;
    case kStartupMenuDelete: RunAction(state, kDeleteButtonId); break;
    case kStartupMenuOpen: RunAction(state, kOpenButtonId); break;
    case kStartupMenuOpenProvenance: OpenSelectedStartupProvenance(state); break;
    case kStartupMenuCopyCell: CopyCell(state); break;
    case kStartupMenuCopyRow:
        state.statusText = CopyText(state.hwnd, SelectedRowsAsText(state, false)) ? L"已复制行。" : L"复制行失败。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        break;
    case kStartupMenuCopyVisible:
        state.statusText = CopyText(state.hwnd, SelectedRowsAsText(state, true)) ? L"已复制可见结果。" : L"复制可见结果失败。";
        ::InvalidateRect(state.hwnd, nullptr, TRUE);
        break;
    case kStartupMenuCopyDetail: CopyCurrentDetail(state); break;
    case kStartupMenuExportVisible:
        ExportEntryList(state, Ksword::Ui::ExportRowScope::Visible);
        break;
    case kStartupMenuExportAll:
        ExportEntryList(state, Ksword::Ui::ExportRowScope::All);
        break;
    case kStartupMenuExportDetail:
        ExportCurrentDetail(state);
        break;
    default:
        if (Ksword::Ui::HandleTableCompareCommand(state.snapshotEngine, command,
                state.entryList, StartupColumnTitles(), state.statusText, L"启动项")) {
            ::InvalidateRect(state.hwnd, nullptr, TRUE);
        }
        break;
    }
}

void LayoutView(StartupViewState& state) {
    RECT rc{};
    ::GetClientRect(state.hwnd, &rc);
    const int width = Width(rc);
    const int height = Height(rc);
    int x = kGap;
    ::MoveWindow(state.refreshButton, x, kGap, 78, 24, TRUE); x += 84;
    ::MoveWindow(state.enableButton, x, kGap, 78, 24, TRUE); x += 84;
    ::MoveWindow(state.disableButton, x, kGap, 78, 24, TRUE); x += 84;
    ::MoveWindow(state.deleteButton, x, kGap, 78, 24, TRUE); x += 84;
    ::MoveWindow(state.openButton, x, kGap, 94, 24, TRUE);
    ::MoveWindow(state.filterBar, kGap, 35, std::max(80, width - kGap * 2), 24, TRUE);

    const int detailHeight = height > 500 ? kDetailHeight : std::max(80, height / 3);
    const int listTop = kHeaderHeight + kGap;
    const int listHeight = std::max(80, height - listTop - detailHeight - (kGap * 2));
    ::MoveWindow(state.entryList.hwnd(), kGap, listTop, std::max(80, width - (kGap * 2)), listHeight, TRUE);
    ::MoveWindow(state.detailList, kGap, listTop + listHeight + kGap, std::max(80, width - (kGap * 2)), detailHeight, TRUE);
    ::MoveWindow(state.loadingOverlay, kGap, listTop, std::max(80, width - (kGap * 2)), listHeight, TRUE);
}

bool CreateChildControls(StartupViewState& state) {
    state.refreshButton = Ksword::Ui::CreateButton(state.hwnd, kRefreshButtonId, L"刷新", 0, 0, 78, 24);
    state.enableButton = Ksword::Ui::CreateButton(state.hwnd, kEnableButtonId, L"启用", 0, 0, 78, 24);
    state.disableButton = Ksword::Ui::CreateButton(state.hwnd, kDisableButtonId, L"禁用", 0, 0, 78, 24);
    state.deleteButton = Ksword::Ui::CreateButton(state.hwnd, kDeleteButtonId, L"删除", 0, 0, 78, 24);
    state.openButton = Ksword::Ui::CreateButton(state.hwnd, kOpenButtonId, L"打开位置", 0, 0, 94, 24);
    state.filterBar = Ksword::Ui::CreateFilterBar(state.hwnd, kFilterBarId, L"筛选名称、类型、命令、位置和详情", 0, 0, 200, 24);
    state.detailList = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL,
        0, 0, 100, 100, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kDetailListId)), ::GetModuleHandleW(nullptr), nullptr);
    if (!state.refreshButton || !state.enableButton || !state.disableButton || !state.deleteButton || !state.openButton ||
        !state.filterBar || !state.detailList || !state.entryList.create(state.hwnd, kEntryListId, 0, 0, 100, 100)) {
        return false;
    }
    ::SendMessageW(state.entryList.hwnd(), WM_SETFONT, reinterpret_cast<WPARAM>(Ksword::Ui::SystemUIFont()), TRUE);
    ::SendMessageW(state.detailList, WM_SETFONT, reinterpret_cast<WPARAM>(Ksword::Ui::SystemUIFont()), TRUE);
    ListView_SetExtendedListViewStyle(state.entryList.hwnd(), LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES | LVS_EX_LABELTIP);
    ListView_SetExtendedListViewStyle(state.detailList, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES | LVS_EX_LABELTIP);
    state.entryList.addColumns({
        { 0, 230, LVCFMT_LEFT, kStartupColumnTitles[0] }, { 1, 130, LVCFMT_LEFT, kStartupColumnTitles[1] },
        { 2, 120, LVCFMT_LEFT, kStartupColumnTitles[2] }, { 3, 90, LVCFMT_LEFT, kStartupColumnTitles[3] },
        { 4, 360, LVCFMT_LEFT, kStartupColumnTitles[4] }, { 5, 360, LVCFMT_LEFT, kStartupColumnTitles[5] }
    });
    AddColumn(state.detailList, 0, L"属性", 170);
    AddColumn(state.detailList, 1, L"值", 760);
    state.loadingOverlay = Ksword::Ui::CreateLoadingOverlay(state.hwnd, kLoadingOverlayId, { 0, 0, 1, 1 });
    SetActionControlsEnabled(state, false);
    return true;
}

bool RegisterStartupViewClass() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = [](HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) -> LRESULT {
        auto* state = reinterpret_cast<StartupViewState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        switch (msg) {
        case WM_NCCREATE: {
            const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
            state = create ? static_cast<StartupViewState*>(create->lpCreateParams) : nullptr;
            if (state) {
                state->hwnd = hwnd;
                ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
            }
            return TRUE;
        }
        case WM_CREATE:
            if (!state || !CreateChildControls(*state)) {
                return -1;
            }
            state->refreshTask = std::make_unique<Ksword::Ui::AsyncSnapshotTask<StartupEnumerationResult>>(hwnd, kMsgRefreshCompleted);
            state->filterTask = std::make_unique<Ksword::Ui::AsyncSnapshotTask<StartupFilterResult>>(hwnd, kMsgFilterCompleted);
            state->actionTask = std::make_unique<Ksword::Ui::AsyncSnapshotTask<StartupActionTaskResult>>(hwnd, kMsgActionCompleted);
            LayoutView(*state);
            BeginStartupRefresh(*state);
            return 0;
        case WM_SIZE:
            if (state) {
                LayoutView(*state);
            }
            return 0;
        case WM_COMMAND:
            if (state && LOWORD(wParam) == kFilterBarId && HIWORD(wParam) == EN_CHANGE) {
                RequestStartupFilter(*state,
                    Ksword::Ui::GetFilterBarText(state->filterBar),
                    StableKeyFromListItem(*state, ListView_GetNextItem(state->entryList.hwnd(), -1, LVNI_SELECTED)),
                    StableKeyFromListItem(*state, ListView_GetTopIndex(state->entryList.hwnd())));
                return 0;
            }
            if (state && LOWORD(wParam) == kRefreshButtonId) {
                BeginStartupRefresh(*state);
                return 0;
            }
            if (state && (LOWORD(wParam) == kEnableButtonId || LOWORD(wParam) == kDisableButtonId || LOWORD(wParam) == kDeleteButtonId || LOWORD(wParam) == kOpenButtonId)) {
                RunAction(*state, LOWORD(wParam));
                return 0;
            }
            break;
        case kMsgRefreshCompleted:
            if (state && state->refreshTask && state->refreshTask->consume(hwnd, wParam, lParam)) {
                return 0;
            }
            break;
        case kMsgFilterCompleted:
            if (state && state->filterTask && state->filterTask->consume(hwnd, wParam, lParam)) {
                return 0;
            }
            break;
        case kMsgActionCompleted:
            if (state && state->actionTask && state->actionTask->consume(hwnd, wParam, lParam)) {
                return 0;
            }
            break;
        case WM_NOTIFY: {
            const auto* notify = reinterpret_cast<NMHDR*>(lParam);
            if (state && notify && notify->idFrom == kEntryListId) {
                LRESULT result = 0;
                if (state->entryList.handleNotify(*notify, result)) {
                    return result;
                }
                if (notify->code == LVN_COLUMNCLICK) {
                    const auto* clicked = reinterpret_cast<const NMLISTVIEW*>(lParam);
                    const Ksword::Ui::SortSpec next =
                        Ksword::Ui::NextSortSpec(state->entryList.sortSpec(), clicked->iSubItem);
                    state->entryList.applySort(next);
                    Ksword::Ui::ShowSortIndicator(state->entryList.hwnd(), next);
                    return 0;
                }
                if (notify->code == LVN_ITEMCHANGED) {
                    const auto* changed = reinterpret_cast<const NMLISTVIEW*>(notify);
                    if ((changed->uNewState & LVIS_SELECTED) != 0) {
                        ShowDetail(*state, SelectedModelIndex(*state));
                    }
                    return 0;
                }
                if (notify->code == NM_RCLICK) {
                    POINT point{};
                    ::GetCursorPos(&point);
                    ShowStartupContextMenu(*state, point);
                    return 0;
                }
            }
            break;
        }
        case WM_CONTEXTMENU:
            if (state && reinterpret_cast<HWND>(wParam) == state->entryList.hwnd()) {
                POINT point{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
                if (point.x == -1 && point.y == -1) {
                    RECT rc{};
                    ::GetWindowRect(state->entryList.hwnd(), &rc);
                    point = { rc.left + 20, rc.top + 20 };
                }
                ShowStartupContextMenu(*state, point);
                return 0;
            }
            break;
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = ::BeginPaint(hwnd, &ps);
            RECT rc{};
            ::GetClientRect(hwnd, &rc);
            ::FillRect(dc, &rc, Ksword::Ui::AppTheme().panelBrush());
            // 第一行按钮：kGap 起、步进 84、宽 78，最后一个「打开」宽 94，
            // 右边界 = 6 + 84*4 + 94 = 436。这里原来从 430 起画，首字符被按钮
            // 压掉 6px，改成 442 留 6px 间距。
            RECT textRc{ 442, 7, rc.right - kGap, 31 };
            Ksword::Ui::DrawTextLine(dc, state ? state->statusText : L"启动项", textRc, Ksword::Ui::AppTheme().mutedTextColor,
                Ksword::Ui::SystemUIFont(), DT_SINGLELINE | DT_LEFT | DT_VCENTER | DT_END_ELLIPSIS);
            ::EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_NCDESTROY:
            if (state) {
                if (state->refreshTask) state->refreshTask->cancel();
                if (state->filterTask) state->filterTask->cancel();
                if (state->actionTask) state->actionTask->cancel();
            }
            delete state;
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            return 0;
        default:
            break;
        }
        return ::DefWindowProcW(hwnd, msg, wParam, lParam);
    };
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = Ksword::Ui::AppTheme().panelBrush();
    wc.lpszClassName = kStartupViewClass;
    return ::RegisterClassW(&wc) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

} // namespace

HWND CreateStartupFeatureView(HWND parent, const RECT& bounds) {
    if (!parent || !RegisterStartupViewClass()) {
        return nullptr;
    }
    auto* state = new StartupViewState();
    HWND hwnd = ::CreateWindowExW(0, kStartupViewClass, L"启动项",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        bounds.left, bounds.top, Width(bounds), Height(bounds), parent, nullptr, ::GetModuleHandleW(nullptr), state);
    if (!hwnd) {
        delete state;
    }
    return hwnd;
}

} // namespace Ksword::Features::Startup
