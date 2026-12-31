#include "ModulePicker.h"

#include "AddressInput.h"
#include "AsyncTask.h"
#include "Controls.h"
#include "Dpi.h"
#include "IconButton.h"
#include "Theme.h"

#include "../../shared/usermode/backend/process/ProcessModulesSupport.h"
#include "../../shared/usermode/backend/process/ProcessNavigationIdentity.h"

#include <commctrl.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace Ksword::Ui {
namespace {

using PickerDetail::PickerChoice;
using PickerDetail::PickerStatusTone;

// kModulePickerClass 是选模块控件的窗口类名。
constexpr wchar_t kModulePickerClass[] = L"KswordARKLight.ModulePicker";
// kComboId / kRefreshId 是内部子控件编号。
constexpr int kComboId = 1;
constexpr int kRefreshId = 2;
// kMsgLoadCompleted 是后台读取完成消息。
constexpr UINT kMsgLoadCompleted = WM_APP + 0x2D0;
// kStatusToolId 是状态行悬停提示的工具编号。
constexpr UINT_PTR kStatusToolId = 1;
// kMinDroppedWidthDips 是下拉列表最小宽度：候选文字含完整路径，比输入框更宽才读得全。
constexpr int kMinDroppedWidthDips = 640;
// kUnknownModuleName 是路径读不到时的模块名。
constexpr wchar_t kUnknownModuleName[] = L"未知模块";

// ModulePickerCreateParams 是传给 WM_NCCREATE 的创建参数。
struct ModulePickerCreateParams {
    int id = 0;                                    // 控件 ID。
    const ModulePickerOptions* options = nullptr;  // 创建选项（只在创建期间有效）。
};

// ModulePickerEntry 是快照中的一个候选模块。
struct ModulePickerEntry {
    std::wstring name;              // 模块文件名（或“未知模块”）。
    std::wstring path;              // 完整路径（读不到时为空）。
    std::uint64_t baseAddress = 0;  // 基址（大小未知时为模块句柄值）。
    std::uint32_t imageSize = 0;    // 映像大小。
    bool pathKnown = false;         // 路径是否读到。
    bool sizeKnown = false;         // 基址与大小是否读到。
};

// ModulePickerSnapshot 是一次后台读取的完整结果，交给界面线程后不再修改。
struct ModulePickerSnapshot {
    DWORD processId = 0;                        // 本次读取针对的进程。
    std::uint64_t processCreationTime100ns = 0; // 本次读取针对的进程创建时间。
    bool success = false;                       // 读取是否成功。
    bool complete = true;                       // 列表是否完整（读取期间模块变化时可能不完整）。
    std::wstring error;                         // 失败时给用户看的原因。
    std::vector<ModulePickerEntry> entries;     // 按模块名排序的候选。
    std::vector<PickerChoice> choices;          // 与 entries 一一对应的下拉项。
};

using SnapshotPtr = std::shared_ptr<const ModulePickerSnapshot>;

// ModulePickerState 是控件实例状态，WM_NCCREATE 分配、WM_NCDESTROY 释放。
struct ModulePickerState {
    HWND hwnd = nullptr;                    // 控件自身。
    HWND combo = nullptr;                   // 可搜索下拉框。
    HWND refresh = nullptr;                 // 刷新按钮。
    HWND tooltip = nullptr;                 // 悬停提示窗口。
    int notifyId = 0;                       // 通知父窗口时使用的控件 ID。
    ModulePickerOptions options;            // 创建选项。
    RECT statusRect{};                      // 状态行区域。
    DWORD processId = 0;                    // 当前进程 PID；0 表示还没指定。
    std::uint64_t processCreationTime100ns = 0; // 当前进程创建时间。
    std::unique_ptr<AsyncSnapshotTask<SnapshotPtr>> loadTask; // 后台读取任务。
    SnapshotPtr snapshot;                   // 最近一次读取结果。
    PickerListState listState = PickerListState::NotLoaded; // 列表状态。
    std::optional<ModulePickerSelection> selection; // 已锁定的模块。
    bool selectionInList = true;            // 锁定的模块是否在最新列表中。
    std::wstring preferredModule;           // 预选模块名或路径（换进程后继续生效）。
    std::wstring statusNote;                // 预选未命中等说明。
    std::wstring statusTipText;             // 状态行提示文字缓冲。
    bool updatingCombo = false;             // 程序修改下拉框期间忽略其通知。
};

// StateFromWindow 取出窗口上挂的状态指针。
ModulePickerState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<ModulePickerState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// NotifyParent 以 WM_COMMAND 把通知码发给父窗口。
void NotifyParent(const ModulePickerState& state, const WORD code)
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

// LoadModuleSnapshot 在后台线程读取某进程已加载的模块并生成下拉项。
// 入参：processId / processCreationTime100ns 为目标进程身份；返回只读快照。
SnapshotPtr LoadModuleSnapshot(const DWORD processId, const std::uint64_t processCreationTime100ns)
{
    auto snapshot = std::make_shared<ModulePickerSnapshot>(); // 待返回的快照。
    snapshot->processId = processId;
    snapshot->processCreationTime100ns = processCreationTime100ns;

    // 读取前核对进程身份：PID 被复用时不能把别的进程的模块列出来。
    if (processCreationTime100ns != 0U) {
        ks::r3::process::ProcessIdentityEvidence identity; // 身份核对证据。
        if (ks::r3::process::QueryProcessCreationTimeR3(processId, processCreationTime100ns, &identity) == 0U) {
            snapshot->error = IdentityFailureText(identity);
            return snapshot;
        }
    }

    bool succeeded = false;   // 模块枚举是否成功。
    std::wstring status;      // 枚举状态文字（失败时含原始系统错误）。
    ks::r3::process_detail::detail::ModuleEnumerationEvidence evidence; // 枚举完整性证据。
    std::vector<ks::r3::process_detail::ProcessModuleInfo> rows =
        ks::r3::process_detail::detail::CollectModules(processId, succeeded, status, &evidence);
    if (!succeeded) {
        if (evidence.unsupported) {
            snapshot->error = L"系统不支持读取模块列表";
        } else {
            snapshot->error = status.empty()
                ? L"读取模块列表失败，可能权限不足，点刷新重试"
                : L"读取模块列表失败，可能权限不足，点刷新重试（" + status + L"）";
        }
        return snapshot;
    }
    // 读取后再核对一次，防止读取期间进程退出、PID 被复用。
    if (processCreationTime100ns != 0U &&
        ks::r3::process::QueryProcessCreationTimeR3(processId, processCreationTime100ns) == 0U) {
        snapshot->error = L"读取期间进程已退出，请重新选择进程";
        return snapshot;
    }
    snapshot->complete = evidence.complete;

    // 转换为候选：基址/大小读不到时基址退回模块句柄值（即映像基址），大小记为未知。
    for (const auto& row : rows) {
        ModulePickerEntry entry;
        entry.sizeKnown = row.infoKnown;
        entry.baseAddress = row.infoKnown ? static_cast<std::uint64_t>(row.baseAddress)
                                          : static_cast<std::uint64_t>(row.moduleHandle);
        entry.imageSize = row.infoKnown ? static_cast<std::uint32_t>(row.imageSize) : 0U;
        entry.pathKnown = row.pathKnown;
        entry.path = row.pathKnown ? row.modulePath : std::wstring();
        entry.name = row.pathKnown && !row.moduleName.empty() ? row.moduleName : std::wstring(kUnknownModuleName);
        if (entry.baseAddress == 0U) {
            continue;
        }
        snapshot->entries.push_back(std::move(entry));
    }
    // 按模块名排序（不区分大小写），同名按基址，方便搜索与区分同名模块。
    std::sort(snapshot->entries.begin(), snapshot->entries.end(),
        [](const ModulePickerEntry& left, const ModulePickerEntry& right) {
            const int compared = ::lstrcmpiW(left.name.c_str(), right.name.c_str());
            return compared != 0 ? compared < 0 : left.baseAddress < right.baseAddress;
        });

    // 生成下拉项：模块名 · 基址 · 大小 · 完整路径。
    snapshot->choices.reserve(snapshot->entries.size());
    for (std::size_t index = 0; index < snapshot->entries.size(); ++index) {
        const ModulePickerEntry& entry = snapshot->entries[index];
        PickerChoice choice;
        choice.label = entry.name + L" · " + FormatAddress(entry.baseAddress) + L" · " +
            (entry.sizeKnown ? FormatReadableSize(entry.imageSize) : std::wstring(L"大小未知")) + L" · " +
            (entry.pathKnown ? entry.path : std::wstring(L"路径未知"));
        choice.searchKey = PickerDetail::LowerPickerText(choice.label);
        choice.sourceIndex = index;
        snapshot->choices.push_back(std::move(choice));
    }
    snapshot->success = true;
    return snapshot;
}

// SelectionFromEntry 把快照中的一项转换成对外的选中结构。
ModulePickerSelection SelectionFromEntry(const ModulePickerState& state, const ModulePickerEntry& entry)
{
    ModulePickerSelection selection;
    selection.moduleName = entry.name;
    selection.modulePath = entry.path;
    selection.baseAddress = entry.baseAddress;
    selection.imageSize = entry.imageSize;
    selection.pathKnown = entry.pathKnown;
    selection.sizeKnown = entry.sizeKnown;
    selection.processId = state.processId;
    selection.processCreationTime100ns = state.processCreationTime100ns;
    return selection;
}

// FindEntryByBase 按基址与模块名查找候选（用于刷新后核对已锁定的模块）；返回下标或 -1。
int FindEntryByBase(const ModulePickerState& state, const std::uint64_t baseAddress, const std::wstring& name)
{
    if (!state.snapshot) {
        return -1;
    }
    const auto& entries = state.snapshot->entries; // 当前快照候选。
    for (std::size_t index = 0; index < entries.size(); ++index) {
        if (entries[index].baseAddress == baseAddress && ::lstrcmpiW(entries[index].name.c_str(), name.c_str()) == 0) {
            return static_cast<int>(index);
        }
    }
    return -1;
}

// SetComboTextQuietly 修改下拉框文字但不触发搜索与选中清除。
void SetComboTextQuietly(ModulePickerState& state, const std::wstring& text)
{
    state.updatingCombo = true;
    PickerDetail::SetPickerComboText(state.combo, text);
    state.updatingCombo = false;
}

// LockEntry 锁定快照中的某一项并显示它的完整文字。
void LockEntry(ModulePickerState& state, const std::size_t index)
{
    state.selection = SelectionFromEntry(state, state.snapshot->entries[index]);
    state.selectionInList = true;
    state.statusNote.clear();
    SetComboTextQuietly(state, state.snapshot->choices[index].label);
}

// BuildStatus 根据当前状态生成状态行文字与颜色。
std::pair<std::wstring, PickerStatusTone> BuildStatus(const ModulePickerState& state)
{
    switch (state.listState) {
    case PickerListState::NotLoaded:
        return { state.processId == 0U ? L"先选择进程" : L"点刷新读取模块列表", PickerStatusTone::Muted };
    case PickerListState::Loading:
        return { L"正在读取模块列表…", PickerStatusTone::Muted };
    case PickerListState::Failed:
        return { state.snapshot ? state.snapshot->error : std::wstring(L"读取模块列表失败，点刷新重试"), PickerStatusTone::Error };
    case PickerListState::Empty:
        return { L"该进程没有可读取的模块", PickerStatusTone::Muted };
    case PickerListState::Ready:
        break;
    }
    // 已锁定：显示完整路径；不在最新列表中时提醒可能已卸载。
    if (state.selection) {
        if (!state.selectionInList) {
            return { L"所选模块不在最新列表中，可能已卸载", PickerStatusTone::Error };
        }
        return { state.selection->pathKnown ? state.selection->modulePath : std::wstring(L"路径未知（权限不足）"),
            state.selection->pathKnown ? PickerStatusTone::Normal : PickerStatusTone::Muted };
    }
    if (!state.statusNote.empty()) {
        return { state.statusNote, PickerStatusTone::Error };
    }
    const std::size_t count = state.snapshot ? state.snapshot->entries.size() : 0U; // 候选数量。
    std::wstring text = L"共 " + std::to_wstring(count) + L" 个模块"; // 候选数量说明。
    if (state.snapshot && !state.snapshot->complete) {
        text += L"，读取期间模块有变化，列表可能不完整，可点刷新重试";
    }
    return { text, PickerStatusTone::Muted };
}

// InvalidateStatus 重绘状态行。
void InvalidateStatus(ModulePickerState& state)
{
    if (state.options.showStatus) {
        ::InvalidateRect(state.hwnd, &state.statusRect, TRUE);
    }
}

// UpdateStatusToolRect 让状态行提示区域跟随布局。
void UpdateStatusToolRect(ModulePickerState& state)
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

// ApplyPreferred 在没有锁定模块时按预选名/路径自动选中同名模块。
// 入参：notify 命中时是否向父窗口发送“选中变化”通知（列表异步读到时必须通知，页面主动设置时由调用方决定）。
// 返回：是否命中并锁定了模块。
bool ApplyPreferred(ModulePickerState& state, const bool notify)
{
    if (state.selection || state.preferredModule.empty() || !state.snapshot || !state.snapshot->success) {
        return false;
    }
    const auto& entries = state.snapshot->entries;                                   // 当前候选。
    const std::wstring loweredPreferred = PickerDetail::LowerPickerText(state.preferredModule); // 小写预选值。
    std::vector<std::size_t> matches;                                                // 命中的候选下标。

    // 含路径分隔符时先按完整路径精确匹配。
    if (state.preferredModule.find_first_of(L"\\/") != std::wstring::npos) {
        for (std::size_t index = 0; index < entries.size(); ++index) {
            if (entries[index].pathKnown && PickerDetail::LowerPickerText(entries[index].path) == loweredPreferred) {
                matches.push_back(index);
            }
        }
    }
    // 路径没命中（或只给了模块名）时按文件名匹配。
    const std::wstring leafName = PickerDetail::LeafNameFromPath(state.preferredModule); // 预选的文件名部分。
    if (matches.empty()) {
        const std::wstring loweredLeaf = PickerDetail::LowerPickerText(leafName);
        for (std::size_t index = 0; index < entries.size(); ++index) {
            if (entries[index].pathKnown && PickerDetail::LowerPickerText(entries[index].name) == loweredLeaf) {
                matches.push_back(index);
            }
        }
    }
    if (matches.size() == 1U) {
        LockEntry(state, matches.front());
        if (notify) {
            NotifyParent(state, kModulePickerSelectionChanged);
        }
        return true;
    }
    // 没命中或有多个同名模块时不替用户猜，状态行说明原因。
    state.statusNote = matches.empty()
        ? L"当前进程没有加载 " + leafName + L"，请从列表中选择"
        : L"有 " + std::to_wstring(matches.size()) + L" 个名为 " + leafName + L" 的模块，请从列表中选择一个";
    return false;
}

// ApplySnapshot 把后台结果装进控件。结果与当前进程不一致（用户已换进程）时丢弃。
void ApplySnapshot(ModulePickerState& state, SnapshotPtr snapshot)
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

    // 已锁定的模块：在新列表中按基址与名称核对，找不到时提醒“可能已卸载”。
    if (state.selection && state.snapshot->success) {
        const int index = FindEntryByBase(state, state.selection->baseAddress, state.selection->moduleName);
        state.selectionInList = index >= 0;
        if (index >= 0) {
            LockEntry(state, static_cast<std::size_t>(index));
        }
    }
    // 用户正在输入搜索词时不自动预选，避免覆盖输入。
    if (!state.selection && PickerDetail::TrimPickerText(text).empty()) {
        ApplyPreferred(state, true);
    }
    InvalidateStatus(state);
    NotifyParent(state, kModulePickerListChanged);
}

// BeginLoad 发起一次后台读取；没有指定进程时什么也不做。
void BeginLoad(ModulePickerState& state)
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
            return LoadModuleSnapshot(processId, processCreation);
        },
        [hwnd, processId, processCreation](std::uint64_t, std::optional<SnapshotPtr>&& result, std::exception_ptr error) {
            ModulePickerState* current = StateFromWindow(hwnd);
            if (!current) {
                return;
            }
            if (error || !result.has_value() || !*result) {
                auto failed = std::make_shared<ModulePickerSnapshot>();
                failed->processId = processId;
                failed->processCreationTime100ns = processCreation;
                failed->error = L"读取模块列表时出现异常，点刷新重试";
                ApplySnapshot(*current, failed);
                return;
            }
            ApplySnapshot(*current, std::move(*result));
        });
}

// HandleEditChange 处理用户输入：撤销锁定并按输入过滤。
void HandleEditChange(ModulePickerState& state)
{
    if (state.updatingCombo) {
        return;
    }
    const bool hadSelection = state.selection.has_value(); // 改动前是否已锁定。
    state.selection.reset();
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
        NotifyParent(state, kModulePickerSelectionChanged);
    }
}

// HandleSelectionChange 处理用户从下拉列表选中一项；同时把预选名更新为该模块名。
void HandleSelectionChange(ModulePickerState& state)
{
    if (state.updatingCombo || !state.snapshot) {
        return;
    }
    std::size_t index = 0; // 选中项在快照中的下标。
    if (!PickerDetail::SelectedPickerSource(state.combo, index) || index >= state.snapshot->entries.size()) {
        return;
    }
    const ModulePickerEntry& entry = state.snapshot->entries[index];
    state.selection = SelectionFromEntry(state, entry);
    state.selectionInList = true;
    state.statusNote.clear();
    // 记住用户选的模块名，换进程后自动预选同名模块。
    if (entry.pathKnown) {
        state.preferredModule = entry.name;
    }
    InvalidateStatus(state);
    NotifyParent(state, kModulePickerSelectionChanged);
}

// UpdateDroppedWidth 让下拉列表比输入框更宽，长路径也能看全。
void UpdateDroppedWidth(const ModulePickerState& state)
{
    RECT comboRect{}; // 下拉框窗口矩形。
    if (!state.combo || !::GetWindowRect(state.combo, &comboRect)) {
        return;
    }
    const int comboWidth = static_cast<int>(comboRect.right - comboRect.left); // 输入框宽度。
    ::SendMessageW(state.combo, CB_SETDROPPEDWIDTH, static_cast<WPARAM>((std::max)(comboWidth, Scale(kMinDroppedWidthDips))), 0);
}

// CreateChildren 在 WM_CREATE 中创建子控件与提示。
bool CreateChildren(ModulePickerState& state)
{
    state.tooltip = CreateToolTipHost(state.hwnd);
    state.combo = PickerDetail::CreatePickerCombo(state.hwnd, kComboId, state.options.cueText);
    state.refresh = CreateIconButton(state.hwnd, kRefreshId, kGlyphRefresh, L"重新读取该进程的模块列表", state.tooltip,
        0, 0, Scale(24), Scale(24));
    if (!state.combo || !state.refresh) {
        return false;
    }
    COMBOBOXINFO info{};
    info.cbSize = sizeof(info);
    HWND hoverTarget = ::GetComboBoxInfo(state.combo, &info) && info.hwndItem ? info.hwndItem : state.combo;
    SetToolTipText(state.tooltip, hoverTarget, L"输入模块名、路径或 0x 地址筛选；选中后锁定该模块");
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

// ModulePickerProc 是选模块控件的窗口过程。
LRESULT CALLBACK ModulePickerProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    ModulePickerState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        const auto* params = create ? static_cast<const ModulePickerCreateParams*>(create->lpCreateParams) : nullptr;
        if (!params || !params->options) {
            return FALSE;
        }
        auto owned = std::make_unique<ModulePickerState>();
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
            UpdateDroppedWidth(*state);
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

// EnsureModulePickerClass 注册窗口类（只注册一次）。
bool EnsureModulePickerClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = ModulePickerProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kModulePickerClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

HWND CreateModulePicker(HWND parent, const int id, const int x, const int y, const int width, const int height,
    const ModulePickerOptions& options)
{
    if (!parent || !EnsureModulePickerClass()) {
        return nullptr;
    }
    ModulePickerCreateParams params; // 只在创建期间使用的参数。
    params.id = id;
    params.options = &options;
    HWND picker = ::CreateWindowExW(WS_EX_CONTROLPARENT, kModulePickerClass, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        x, y, (std::max)(1, width), (std::max)(1, height), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), &params);
    if (!picker) {
        return nullptr;
    }
    if (height <= 0) {
        ::MoveWindow(picker, x, y, (std::max)(1, width), ModulePickerPreferredHeight(picker), TRUE);
    }
    return picker;
}

int ModulePickerPreferredHeight(HWND picker)
{
    const ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        return Scale(24);
    }
    return PickerDetail::PreferredPickerHeight(state->combo, state->options.showStatus);
}

void SetModulePickerProcess(HWND picker, const DWORD processId, const std::uint64_t processCreationTime100ns)
{
    ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    const bool hadSelection = state->selection.has_value(); // 换进程前是否锁定了模块。
    state->processId = processId;
    state->processCreationTime100ns = processCreationTime100ns;
    state->selection.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    state->snapshot.reset();
    state->listState = PickerListState::NotLoaded;
    // 换进程后旧候选全部作废：清空下拉项与输入；预选名保留，列表读到后再预选。
    state->updatingCombo = true;
    PickerDetail::FillPickerCombo(state->combo, {}, {}, {});
    state->updatingCombo = false;
    if (processId != 0U) {
        BeginLoad(*state);
    }
    InvalidateStatus(*state);
    if (hadSelection) {
        NotifyParent(*state, kModulePickerSelectionChanged);
    }
}

void SetModulePickerPreferredModule(HWND picker, const std::wstring& nameOrPath, const bool notifyParent)
{
    ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    state->preferredModule = PickerDetail::TrimPickerText(nameOrPath);
    state->statusNote.clear();
    // 列表已在且尚未锁定时立即尝试预选（命中时按 notifyParent 决定是否通知）；
    // 否则等列表读到后由 ApplySnapshot 处理，那时命中一定会通知。
    if (!state->selection && state->snapshot && state->snapshot->success &&
        PickerDetail::TrimPickerText(PickerDetail::PickerComboText(state->combo)).empty()) {
        ApplyPreferred(*state, notifyParent);
    }
    InvalidateStatus(*state);
}

bool GetModulePickerSelection(HWND picker, ModulePickerSelection& selection)
{
    const ModulePickerState* state = StateFromWindow(picker);
    if (!state || !state->selection) {
        return false;
    }
    selection = *state->selection;
    return true;
}

bool ResolveModulePickerSelection(HWND picker, ModulePickerSelection& selection, std::wstring* error)
{
    ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        if (error) {
            *error = L"选模块控件不可用";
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
            *error = L"请选择一个模块";
        }
        return false;
    }
    if (!state->snapshot || !state->snapshot->success) {
        if (error) {
            *error = state->listState == PickerListState::Loading
                ? L"模块列表还在读取，请稍候再试"
                : L"模块列表不可用，请点刷新后从列表中选择";
        }
        return false;
    }

    const auto& entries = state->snapshot->entries; // 当前候选。
    std::vector<std::size_t> matches;               // 命中的候选下标。
    // 以 0x 开头时按地址查找包含它的模块（例如粘贴了断点地址）。
    const bool addressInput = text.size() > 2U && text[0] == L'0' && (text[1] == L'x' || text[1] == L'X');
    if (addressInput) {
        std::uint64_t address = 0;  // 解析出的地址。
        std::wstring parseError;    // 地址解析失败原因。
        if (!ParseAddressText(text, address, &parseError)) {
            if (error) {
                *error = parseError;
            }
            return false;
        }
        for (std::size_t index = 0; index < entries.size(); ++index) {
            const ModulePickerEntry& entry = entries[index];
            if (entry.sizeKnown && address >= entry.baseAddress && address - entry.baseAddress < entry.imageSize) {
                matches.push_back(index);
            }
        }
        if (matches.empty()) {
            if (error) {
                *error = L"地址 " + FormatAddress(address) + L" 不在该进程任何已加载模块的范围内";
            }
            return false;
        }
    } else {
        // 名称：优先完全同名，其次按显示文字/路径包含。
        const std::wstring lowered = PickerDetail::LowerPickerText(text); // 小写输入。
        std::vector<std::size_t> partial;                                 // 包含匹配的候选。
        for (std::size_t index = 0; index < entries.size(); ++index) {
            if (PickerDetail::LowerPickerText(entries[index].name) == lowered) {
                matches.push_back(index);
            }
            if (state->snapshot->choices[index].searchKey.find(lowered) != std::wstring::npos) {
                partial.push_back(index);
            }
        }
        if (matches.empty()) {
            matches = std::move(partial);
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
            ? L"没有找到与“" + text + L"”匹配的模块"
            : L"有 " + std::to_wstring(matches.size()) + L" 个模块与“" + text + L"”匹配，请从列表中选择一个";
    }
    return false;
}

void ClearModulePickerSelection(HWND picker)
{
    ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        return;
    }
    state->selection.reset();
    state->statusNote.clear();
    state->selectionInList = true;
    SetComboTextQuietly(*state, L"");
    InvalidateStatus(*state);
}

void RefreshModulePicker(HWND picker)
{
    ModulePickerState* state = StateFromWindow(picker);
    if (state) {
        BeginLoad(*state);
    }
}

PickerListState GetModulePickerListState(HWND picker, std::wstring* detail)
{
    const ModulePickerState* state = StateFromWindow(picker);
    if (!state) {
        return PickerListState::NotLoaded;
    }
    if (detail) {
        *detail = BuildStatus(*state).first;
    }
    return state->listState;
}

} // namespace Ksword::Ui
