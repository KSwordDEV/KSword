// “监控与事件”页的关系入口实现（lg1-29）。
// 关系图是唯一入口：鼠标点击/双击、键盘方向键与回车都在画布上完成；隐藏的关系树只保存节点身份与选择，
// 画布把树选择写回树，页面通过树的选择通知更新详情、线程控制资格与断点草稿动作。

#include "BehaviorAnalysisRelations.h"
#include "BehaviorAnalysisEventDetails.h"
#include "BehaviorAnalysisEventFilters.h"
#include "BehaviorAnalysisNavigation.h"
#include "DataWatchPage.h"
#include "ProjectBreakpointPane.h"
#include "../../Ui/Controls.h"

#include <commctrl.h>

#include <algorithm>
#include <array>
#include <span>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {
namespace {

constexpr LPARAM kBehaviorGroup = -10; // 关系树“命中的行为规则”分组；前九个负值由候选、历史和网络根拥有。
constexpr LPARAM kBehaviorLeaf = -1000000; // 规则叶子的独立编码空间，不能与文件 -12 和来源 -13 分类根重叠。

// RecordPlaceText 作用：把一条记录在采样里的位置写成界面文字，只用于显示。
// 调用：title += RecordPlaceText(row, page.liveView)。
// 入参 row：记录；liveView：是否实时视图（实时记录只有序号，没有段号）。
// 返回：例如“采样数据第 3 段第 120 条”“网络记录第 1 段第 8 条”“实时第 57 条”。
// 说明：RawLocation（raw/N #M）仍是行的稳定键，这里不改它，只换显示写法。
std::wstring RecordPlaceText(const EvidenceRecord& row, bool liveView)
{
    if (liveView)
    {
        return L"实时第 " + std::to_wstring(row.sequence) + L" 条";
    }
    // laneName：记录所在数据类别的显示名称，与 RawLocation 的三个目录一一对应。
    const wchar_t* laneName = row.lane == RawEvidenceLane::NetworkTraffic ? L"网络记录" :
        row.lane == RawEvidenceLane::MixedEtw ? L"ETW 记录" : L"采样数据";
    return std::wstring(laneName) + L"第 " + std::to_wstring(row.segmentOrdinal) + L" 段第 " +
        std::to_wstring(row.sequence) + L" 条";
}

// BehaviorSummary 返回规则在树里显示的标题：优先中文名称，没有时用原名称（行为分析界面只用中文）。
const std::string& BehaviorSummary(const Rules::ApiPresetBehavior& behavior)
{
    if (!behavior.titleZh.empty())
    {
        return behavior.titleZh;
    }
    if (!behavior.summaryZh.empty())
    {
        return behavior.summaryZh;
    }
    return behavior.title.empty() ? behavior.summary : behavior.title;
}

// SelectedBehaviorKey 返回关系树当前选中的规则叶子身份；树中只存稳定坐标，不依赖当前表格行号。
std::optional<BehaviorTreeKey> SelectedBehaviorKey(const Page& page)
{
    TVITEMW item{};
    item.mask = TVIF_PARAM;
    item.hItem = TreeView_GetSelection(page.transferTree.hwnd());
    if (!item.hItem || !TreeView_GetItem(page.transferTree.hwnd(), &item) || item.lParam > kBehaviorLeaf)
    {
        return std::nullopt;
    }
    const auto index = static_cast<std::size_t>(kBehaviorLeaf - item.lParam);
    return index < page.behaviorCoordinates.size() ? std::optional(page.behaviorCoordinates[index]) : std::nullopt;
}

// SelectedBehaviorCoordinate 返回当前规则叶子对应的记录坐标。
std::optional<RawCoordinate> SelectedBehaviorCoordinate(const Page& page)
{
    const auto selected = SelectedBehaviorKey(page);
    return selected ? std::optional{selected->coordinate} : std::nullopt;
}

// HasTreeSelectionTarget 判断关系树当前选择能否定位或显示详情（规则叶子、记录、文件或执行记录）。
bool HasTreeSelectionTarget(const Page& page)
{
    return SelectedBehaviorRecord(page) || page.transferTree.Activate() || page.transferTree.File() ||
        page.transferTree.Execution() || page.transferTree.History();
}

} // namespace

bool CreateRelationControls(Page& page)
{
    // 关系树：画布的数据模型，始终隐藏；节点身份、选择与动作资格仍由它拥有。
    page.transferTree.Create(page.hwnd, kTransferCandidates);
    if (!page.transferTree.hwnd())
    {
        return false;
    }
    ::ShowWindow(page.transferTree.hwnd(), SW_HIDE);
    // 画布右上角的“适应窗口”和“100%”沿用页面原有按钮，由画布接管位置。
    page.relationshipFit = Ui::CreateButton(page.hwnd, kRelationshipFit, L"适应窗口", 0, 0, 0, 0);
    page.relationshipActualSize = Ui::CreateButton(page.hwnd, kRelationshipActualSize, L"100%", 0, 0, 0, 0);
    if (!page.relationshipFit || !page.relationshipActualSize)
    {
        return false;
    }
    // 画布回调：回车/双击定位事件，右键打开节点菜单，缩放比例写回“100%”按钮。
    if (!page.relationshipCanvas.Create(page.hwnd, kRelationshipCanvas, page.transferTree.hwnd(),
        [&page] { LocateTransferCandidate(page, true); },
        [&page](POINT point) { FileContextMenu(page, point, true); },
        [&page](int percent)
        {
            const auto label = std::to_wstring(percent) + L"%"; // 当前缩放百分比文字。
            ::SetWindowTextW(page.relationshipActualSize, label.c_str());
        }))
    {
        return false;
    }
    if (!page.relationshipCanvas.AttachViewControls(page.relationshipFit, page.relationshipActualSize))
    {
        return false;
    }
    // 两个断点草稿动作：把选中执行记录的地址或范围填进断点页，在断点页确认后才生效。
    page.prepareExecutionAddress = Ui::CreateButton(page.hwnd, kPrepareExecutionAddress, L"在此地址设断点…", 0, 0, 0, 0);
    page.prepareExecutionRange = Ui::CreateButton(page.hwnd, kPrepareExecutionRange, L"在此范围设断点…", 0, 0, 0, 0);
    if (!page.prepareExecutionAddress || !page.prepareExecutionRange)
    {
        return false;
    }
    UpdateRelationActions(page); // 没有执行记录时不可用，并登记灰显原因。
    // 悬停提示：一句话说明“做什么 + 前提/后果”。
    AddButtonTip(page.tooltip, page.hwnd, page.prepareExecutionAddress, L"把这次执行的进程和指令地址填进断点页，在断点页确认后才生效。");
    AddButtonTip(page.tooltip, page.hwnd, page.prepareExecutionRange, L"把包含这条指令的内存范围填进断点页，在断点页确认后才生效。");
    AddButtonTip(page.tooltip, page.hwnd, page.relationshipFit, L"缩放关系图，让当前显示的全部节点放进窗口。");
    AddButtonTip(page.tooltip, page.hwnd, page.relationshipActualSize, L"当前缩放比例；点击恢复 100%。拖动空白处平移，滚轮缩放。");
    return true;
}

// 与原 API、网络树一样，范围不变时恢复展开和选择；换采样不沿用旧节点身份。
BehaviorTreeState CaptureBehaviorTreeState(const Page& page, bool sameScope)
{
    BehaviorTreeState state;
    if (sameScope && page.behaviorGroup)
    {
        const auto tree = page.transferTree.hwnd();
        state.expanded = (TreeView_GetItemState(tree, page.behaviorGroup, TVIS_EXPANDED) & TVIS_EXPANDED) != 0;
        state.groupSelected = TreeView_GetSelection(tree) == page.behaviorGroup;
        state.selected = SelectedBehaviorKey(page);
    }
    return state;
}

// 只追加当前不可变快照中真实带行为解释的原行，和原候选、网络根共用主题及滚动。
void ProjectBehaviorTree(Page& page, const Snapshot* archive, const BehaviorTreeState& state)
{
    page.behaviorGroup = nullptr;
    page.behaviorCoordinates.clear();
    page.behaviorLanguage = ::GetThreadUILanguage();
    const auto* evidence = page.liveView && page.liveProjection ? &page.liveProjection->evidence
        : archive ? &archive->evidence : nullptr; // 活行沿自身快照，不冒用历史归档身份。
    const NativeLiveRuleProjection* rules = page.liveView && page.liveProjection
        ? static_cast<const NativeLiveRuleProjection*>(&*page.liveProjection) : archive;
    if (!evidence || !rules || !rules->apiRules)
    {
        return;
    }
    const auto tree = page.transferTree.hwnd();
    // 在关系树里插入一个节点；value 是节点编码（分组或规则叶子）。
    const auto insert = [&](HTREEITEM parent, const std::wstring& text, LPARAM value)
    {
        TVINSERTSTRUCTW item{};
        item.hParent = parent;
        item.hInsertAfter = TVI_LAST;
        item.item.mask = TVIF_TEXT | TVIF_PARAM;
        item.item.pszText = const_cast<wchar_t*>(text.c_str());
        item.item.lParam = value;
        return TreeView_InsertItem(tree, &item);
    };
    for (std::size_t index = 0; index < evidence->rows.size() && index < rules->apiRules->size(); ++index)
    {
        const auto& row = evidence->rows[index];
        const auto& behaviors = (*rules->apiRules)[index].behaviors;
        const auto& detail = (*rules->apiRules)[index]; // 当前索引仅在同一结果坐标下可用。
        if (behaviors.empty() || detail.lane != row.lane || detail.segment != row.segmentOrdinal || detail.sequence != row.sequence)
        {
            continue;
        }
        if (!page.behaviorGroup)
        {
            page.behaviorGroup = insert(TVI_ROOT, L"命中的行为规则", kBehaviorGroup); // 只用中文（lg1-32）。
        }
        for (const auto& behavior : behaviors)
        {
            const auto& summary = BehaviorSummary(behavior);
            auto title = Utf8ToWide(summary.empty() ? behavior.ruleId : summary) + L" · " + Utf8ToWide(behavior.ruleId);
            if (!behavior.sourceId.empty()) title += L" · " + Utf8ToWide(behavior.sourceId);
            title += L" · " + RecordPlaceText(row, page.liveView) + L" · " + RecordName(row);
            const BehaviorTreeKey key{CoordinateOf(row), behavior.ruleId, behavior.sourceId, behavior.sourceRuleId};
            const auto leaf = insert(page.behaviorGroup, title,
                kBehaviorLeaf - static_cast<LPARAM>(page.behaviorCoordinates.size()));
            page.behaviorCoordinates.push_back(key);
            if (state.selected == key)
            {
                TreeView_SelectItem(tree, leaf);
            }
        }
    }
    if (page.behaviorGroup && state.expanded)
    {
        TreeView_Expand(tree, page.behaviorGroup, TVE_EXPAND);
    }
    if (page.behaviorGroup && state.groupSelected)
    {
        TreeView_SelectItem(tree, page.behaviorGroup);
    }
}

// 激活时再次核对当前快照的同一坐标及行为回执，交给原有证据行定位路径。
const EvidenceRecord* SelectedBehaviorRecord(const Page& page)
{
    const auto coordinate = SelectedBehaviorCoordinate(page);
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    const auto* evidence = page.liveView && page.liveProjection ? &page.liveProjection->evidence
        : archive ? &archive->evidence : nullptr; // 使用当前活/历史快照自身行坐标。
    const NativeLiveRuleProjection* rules = page.liveView && page.liveProjection
        ? static_cast<const NativeLiveRuleProjection*>(&*page.liveProjection) : archive;
    if (!coordinate || !evidence || !rules || !rules->apiRules)
    {
        return nullptr;
    }
    for (std::size_t index = 0; index < evidence->rows.size() && index < rules->apiRules->size(); ++index)
    {
        const auto& row = evidence->rows[index];
        const auto& detail = (*rules->apiRules)[index]; // 树定位同时复核冻结结果坐标。
        if (CoordinateOf(row) == *coordinate && !detail.behaviors.empty() && detail.lane == row.lane &&
            detail.segment == row.segmentOrdinal && detail.sequence == row.sequence)
        {
            return &row;
        }
    }
    return nullptr;
}

// 选择只预览原详情；只有Enter、双击或画布明确激活允许跨窗口读取。
void LocateTransferCandidate(Page& page, bool activate)
{
    if (page.retiring || page.liveView) {
        return;
    }
    page.rawLocateStatus.clear();
    const auto* file = page.transferTree.File(); // 文件节点只提供原归档详情，不获取现场控制资格。
    page.selectedFile = file ? std::optional(*file) : std::nullopt;
    if (file)
    {
        page.selectedExecution.reset();
        page.selectedNativeHistory.reset();
        page.selectedCandidate.reset();
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        UpdateDetails(page);
        UpdateStatus(page);
        return;
    }
    const auto* execution = page.transferTree.Execution(); // API一致性候选中的原生叶。
    const auto* history = page.transferTree.History(); // 无API依赖的独立历史叶。
    if (execution || history)
    {
        page.selectedExecution = execution ? std::optional(*execution) : std::nullopt;
        page.selectedNativeHistory = history ? std::optional(*history) : std::nullopt; // 均只读，不授实时控制权。
        page.selectedCandidate.reset();
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED); // 避免旧 API 行仍显示为选中。
        if (page.samplePreview)
        {
            page.previewSelection.reset();
        }
        else
        {
            page.historySelection.reset();
        }
        UpdateDetails(page);
        UpdateStatus(page); // 原生选择清除了API选择，状态同步显示当前来源。
        return;
    }
    const auto* row = SelectedBehaviorRecord(page); // 行为叶复用原列表定位及 ApiRuleDetails 详情。
    if (row && page.liveView && page.liveProjection)
    {
        const auto& rows = page.liveProjection->evidence.rows; // 活行为定位只用同窗口live序号，不伪装归档选择。
        const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& record) {
            return CoordinateOf(record) == CoordinateOf(*row);
        });
        if (found != rows.end())
        {
            const auto index = static_cast<std::size_t>(found - rows.begin());
            SelectRecord(page, index);
            SetListSelection(page, index, true);
        }
        return;
    }
    if (!row)
    {
        row = page.transferTree.Activate(); // 当前候选双方中的真实 raw 原包。
    }
    const auto* archive = DisplayedArchive(page); // 当前已发布的同采样证据。
    if (!row || !archive) {
        return;
    }
    page.selectedExecution.reset(); // 同一树里的 API 叶仍走原定位路径。
    page.selectedNativeHistory.reset();
    const auto& rows = archive->evidence.rows; // 在有界近期表中按完整物理坐标查找。
    const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& record) {
        return CoordinateOf(record) == CoordinateOf(*row);
    });
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (found != rows.end()) {
        const auto index = static_cast<std::size_t>(found - rows.begin()); // 表和详情共享行下标。
        SelectRecord(page, index);
        SetListSelection(page, index, true);
    } else {
        page.selectedCandidate = *row; // 保存真实详情，不把候选原包追加进筛选后的事件表。
        page.selected.reset();
        if (page.samplePreview) {
            page.previewSelection.reset();
        } else {
            page.historySelection.reset(); // 后续同采样发布不恢复无关旧表行。
        }
        page.timeline.select(std::nullopt, false);
        UpdateDetails(page);
        UpdateStatus(page);
        if (activate) LocateArchivedRecord(page, *row);
    }
}

bool RelationAreaVisible(const Page& page)
{
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page); // 与详情共用发布快照。
    return archive != nullptr || (page.liveView && page.behaviorGroup != nullptr); // 实时视图只显示命中规则的关系。
}

void LayoutRelationArea(Page& page, const RECT& area, bool visible)
{
    const int gap = Scale(8), height = Scale(28); // 控件间距与行高。
    const int width = (std::max)(0, static_cast<int>(area.right - area.left)); // 关系区宽度。
    const int areaHeight = (std::max)(0, static_cast<int>(area.bottom - area.top)); // 关系区高度。
    const HWND canvas = page.relationshipCanvas.hwnd(); // 关系图画布。
    // 有执行记录（关系树非空）时，画布上方放两个断点草稿动作。
    const bool showCandidates = visible && !page.liveView && DisplayedArchive(page) &&
        TreeView_GetCount(page.transferTree.hwnd()) != 0;
    const std::array relationActions{page.prepareExecutionAddress, page.prepareExecutionRange};
    const std::span<const HWND> visibleActions(relationActions.data(), showCandidates ? 2 : 0);
    const int actionsHeight = showCandidates ? Ui::LayoutParameterActions(visibleActions, area.left, 0, width,
        Scale(128), height, gap, false) : 0;
    const int chromeHeight = showCandidates ? actionsHeight + gap : 0; // 画布上方动作行占用的高度。

    // 关系区隐藏时，键盘焦点若在画布里就交回筛选框。
    const HWND focus = ::GetFocus(); // 当前键盘焦点。
    if (!visible && focus && (focus == canvas || ::IsChild(canvas, focus)))
    {
        FocusEventFilter(page);
    }
    ::ShowWindow(page.transferTree.hwnd(), SW_HIDE); // 关系树只作数据模型，始终隐藏。
    ::ShowWindow(canvas, visible ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.relationshipFit, visible ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.relationshipActualSize, visible ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.prepareExecutionAddress, showCandidates ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.prepareExecutionRange, showCandidates ? SW_SHOW : SW_HIDE);
    page.graph = visible ? area : RECT{area.left, area.top, area.right, area.top};
    if (!visible)
    {
        return;
    }
    // 正文不足时缩到关系区底边，不用人为最小高度把画布推到窗外。
    const auto moveClipped = [&area](HWND control, int x, int y, int w, int h) {
        const int bottom = static_cast<int>(area.bottom); // 关系区底边。
        const int visibleY = (std::min)(y, bottom);
        ::MoveWindow(control, x, visibleY, (std::max)(0, w), (std::max)(0, (std::min)(h, bottom - visibleY)), TRUE);
    };
    Ui::LayoutParameterActions(visibleActions, area.left, area.top, width, Scale(128), height, gap, true);
    for (const HWND action : visibleActions)
    {
        RECT bounds{}; // 仅裁切本次排好的固定动作，不改变共享换行结果或动作身份。
        ::GetWindowRect(action, &bounds);
        ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&bounds), 2);
        moveClipped(action, bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top);
    }
    moveClipped(canvas, area.left, area.top + chromeHeight, width, areaHeight - chromeHeight);
}

void UpdateRelationActions(Page& page)
{
    const auto* history = page.transferTree.History(); // 新旧树切换也立即清除原草稿动作资格。
    const auto* candidate = page.transferTree.Execution();
    const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
    const bool addressReady = !page.retiring && source &&
        Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, false).has_value(); // 能否填指令地址。
    const bool rangeReady = !page.retiring && source &&
        Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, true).has_value(); // 能否填内存范围。
    ::EnableWindow(page.prepareExecutionAddress, addressReady);
    ::EnableWindow(page.prepareExecutionRange, rangeReady);
    // 灰显原因（lg1-25），与上面的条件一一对应。
    const auto reason = [&page, source](bool range) -> std::wstring {
        if (page.retiring) return L"页面正在关闭";
        if (!source) return L"先在关系图里选择一条执行记录";
        return range ? L"这条执行记录没有可用的内存范围" : L"这条执行记录没有可用的指令地址";
    };
    page.buttonTips.SetReason(page.prepareExecutionAddress, addressReady ? std::wstring() : reason(false));
    page.buttonTips.SetReason(page.prepareExecutionRange, rangeReady ? std::wstring() : reason(true));
}

bool HandleRelationCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp); // 控件编号。
    if (HIWORD(wp) != BN_CLICKED)
    {
        return false;
    }
    // 画布右上角的“适应窗口”“100%”（画布把命令转回页面）。
    if (id == kRelationshipFit)
    {
        page.relationshipCanvas.Fit();
        return true;
    }
    if (id == kRelationshipActualSize)
    {
        page.relationshipCanvas.ActualSize();
        return true;
    }
    if (id != kPrepareExecutionAddress && id != kPrepareExecutionRange)
    {
        return false;
    }
    if (page.retiring || page.liveView)
    {
        return true;
    }
    const auto* history = page.transferTree.History(); // 点击时冻结当前树来源，不使用残留旧详情。
    const auto* candidate = page.transferTree.Execution(); // 一致性候选和独立历史共用同一转换。
    const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
    const auto draft = source ? Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source,
        id == kPrepareExecutionRange) : std::nullopt;
    bool prepared = false; // 断点页是否接收了这条草稿。
    if (draft && page.workspace)
    {
        // 断点页签（ID 3）含义不变，通过导航常量取页面。
        const HWND pane = BehaviorAnalysisTabPage(page.hwnd, kBehaviorAnalysisTabBreakpoints, true);
        prepared = PrepareDataWatchEvidenceDraft(ProjectBreakpointEditor(pane), *draft);
        if (prepared) ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabBreakpoints);
    }
    if (draft && !prepared)
    {
        ReportResult(page, Ui::MessageLevel::Warning,
            L"断点页没有接收这条断点：断点页可能正在编辑另一条断点，请先保存或取消后重试。");
    }
    return true;
}

bool HandleRelationNotify(Page& page, const NMHDR& notice, LPARAM lp)
{
    if (notice.idFrom != kTransferCandidates)
    {
        return false;
    }
    if (notice.code == TVN_SELCHANGEDW)
    {
        page.relationshipCanvas.SelectionChanged(); // 选择由原树拥有，画布只更新同一节点强调。
        if (!page.applyingProjection)
        {
            QuerySelectedThread(page); // 仅明确选择请求核验，程序恢复原树选择不查询或重新绑定owner。
            UpdateLiveControls(page);
        }
        UpdateRelationActions(page);
        if (!page.applyingProjection && HasTreeSelectionTarget(page))
        {
            LocateTransferCandidate(page, false); // 行为和原生叶随选择更新只读详情，不发起 I/O。
        }
    }
    if (notice.code == NM_DBLCLK || (notice.code == TVN_KEYDOWN &&
        reinterpret_cast<const NMTVKEYDOWN*>(lp)->wVKey == VK_RETURN))
    {
        if (HasTreeSelectionTarget(page))
        {
            LocateTransferCandidate(page, true);
        }
        else if (notice.code == TVN_KEYDOWN)
        {
            const auto node = TreeView_GetSelection(page.transferTree.hwnd()); // Enter 只切换分组展开。
            TreeView_Expand(page.transferTree.hwnd(), node, TVE_TOGGLE);
        }
        return true;
    }
    return false;
}

std::vector<HWND> RelationTabStops(const Page& page)
{
    return {page.prepareExecutionAddress, page.prepareExecutionRange,
        page.relationshipCanvas.zoomOutButton(), page.relationshipActualSize, page.relationshipCanvas.zoomInButton(),
        page.relationshipFit, page.relationshipCanvas.hwnd()};
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
