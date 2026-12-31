// “监控与事件”页的筛选区实现（lg1-28）：类别栏、共享筛选框、来源开关与“监控筛选…”入口。
// 筛选框改用 Light 共享的 Ui::CreateFilterBar（带清除与正则开关、输入防抖），
// 筛选逻辑（ApplyFilter）与两个视图各自的筛选草稿（historyFilter / liveFilter）行为保持不变。

#include "BehaviorAnalysisEventFilters.h"
#include "MonitorFilterProjection.h"
#include "../Monitor/ApiMonitorLightConfig.h"
#include "../Monitor/MonitorFeature.h"
#include "../Monitor/MonitorFilterWindow.h"
#include "../Network/TrafficFilterSettingsShared.h"
#include "../../Ui/Controls.h"
#include "../../Ui/FilterBar.h"

#include <commctrl.h>

#include <algorithm>
#include <array>
#include <iterator>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {
namespace {

// FilterBarChildren 按创建顺序返回共享筛选框内部的子控件（输入框、正则开关、清除按钮）。
// 入参 bar：筛选框窗口；返回：子控件列表，筛选框为空时返回空列表。
std::vector<HWND> FilterBarChildren(HWND bar)
{
    std::vector<HWND> children; // 按 Z 序（即创建顺序）收集的子控件。
    for (HWND child = bar ? ::GetWindow(bar, GW_CHILD) : nullptr; child; child = ::GetWindow(child, GW_HWNDNEXT))
    {
        children.push_back(child);
    }
    return children;
}

// FilterBarEdit 返回共享筛选框内部的输入框；找不到时返回空。用于登记悬停释义。
HWND FilterBarEdit(HWND bar)
{
    for (const HWND child : FilterBarChildren(bar))
    {
        wchar_t className[16]{}; // 子控件的窗口类名。
        if (::GetClassNameW(child, className, static_cast<int>(std::size(className))) && ::lstrcmpiW(className, L"Edit") == 0)
        {
            return child;
        }
    }
    return nullptr;
}

// CreateSourceToggle 创建一个来源开关（复选框）。入参 id：控件编号；text：显示文字。返回：控件句柄。
HWND CreateSourceToggle(Page& page, int id, const wchar_t* text)
{
    return ::CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

} // namespace

bool CreateEventFilterControls(Page& page)
{
    // 创建顺序与原页面一致：类别栏、筛选框、“监控筛选…”、ETW、API、流量。
    page.categories = page.timeline.createCategoryBar(page.hwnd, kCategories);
    page.filter = Ui::CreateFilterBar(page.hwnd, kFilter, L"输入文字筛选事件", 0, 0, 1, 1);
    page.monitorFilters = Ui::CreateButton(page.hwnd, kMonitorFilters, L"监控筛选…", 0, 0, 0, 0);
    page.etwOnly = CreateSourceToggle(page, kEtwOnly, L"ETW");
    page.apiOnly = CreateSourceToggle(page, kApiOnly, L"API");
    page.networkOnly = CreateSourceToggle(page, kNetworkOnly, L"流量");
    if (!page.categories || !page.filter || !page.monitorFilters || !page.etwOnly || !page.apiOnly || !page.networkOnly)
    {
        return false;
    }
    ::EnableWindow(page.categories, FALSE); // 没有数据前没有可筛选的类别。
    page.buttonTips.SetReason(page.categories, L"当前显示的事件没有可筛选的类别"); // 灰显原因（lg1-25）。
    // 来源筛选默认全勾：打开采样先看到全部事件，取消勾选后只看命中规则的事件（lg1-26）。
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly})
    {
        ::SendMessageW(source, BM_SETCHECK, BST_CHECKED, 0);
    }

    // 悬停释义：一句话说明“做什么 + 前提/后果”。
    AddButtonTip(page.tooltip, page.hwnd, page.categories, L"按文件、注册表、内存、线程、进程、网络、服务等类别筛选事件。");
    if (const HWND filterEdit = FilterBarEdit(page.filter)) // 筛选框内部的输入框，找不到时不登记。
    {
        AddButtonTip(page.tooltip, page.hwnd, filterEdit, L"按文字筛选事件表的所有列；按下“.*”改用正则。");
    }
    AddButtonTip(page.tooltip, page.hwnd, page.apiOnly, L"显示 API 记录；全部取消勾选时只显示命中规则的事件。只影响显示。");
    AddButtonTip(page.tooltip, page.hwnd, page.etwOnly, L"显示 ETW 事件；全部取消勾选时只显示命中规则的事件。只影响显示。");
    AddButtonTip(page.tooltip, page.hwnd, page.networkOnly, L"显示网络流量；全部取消勾选时只显示命中规则的事件。只影响显示。");
    AddButtonTip(page.tooltip, page.hwnd, page.monitorFilters, L"打开 API、ETW、流量的筛选设置，与各监控页共用同一份设置。");
    return true;
}

int LayoutEventFilters(Page& page, int left, int top, int right)
{
    const int gap = Scale(8), height = Scale(28); // 控件间距与行高。
    const int controlStep = height + gap;          // 一行控件加行距。
    const int width = (std::max)(1, right - left); // 筛选区可用宽度。
    const int sourceWidth = Scale(88);             // 三个来源开关与“监控筛选…”同宽，对齐为一组。
    const int sourcesWidth = sourceWidth * 4 + gap * 3; // 来源组总宽度。
    const int filterMinimum = Scale(300);          // 筛选框与来源同行时的最小宽度。
    const int filterMaximum = Scale(560);          // 筛选框最大宽度，宽窗里不拉满整行。
    const bool wrapSources = width < sourcesWidth + gap + filterMinimum; // 窄窗时来源组换到下一行。
    const std::array sourceActions{page.apiOnly, page.etwOnly, page.networkOnly, page.monitorFilters};

    // 第一行：类别栏占满宽度。
    ::MoveWindow(page.categories, left, top, width, height, TRUE);

    // 第二行：筛选框；同行放得下时来源组紧跟在筛选框右侧。
    const int filterY = top + controlStep; // 筛选框所在行的顶部。
    const int filterWidth = wrapSources ? width : (std::min)(width - sourcesWidth - gap, filterMaximum);
    ::MoveWindow(page.filter, left, filterY, (std::max)(1, filterWidth), height, TRUE);
    const int sourceX = wrapSources ? left : left + filterWidth + gap; // 来源组左边界。
    const int sourceY = wrapSources ? filterY + controlStep : filterY; // 来源组顶部。
    const int sourceRowsHeight = Ui::LayoutParameterActions(sourceActions, sourceX, sourceY,
        wrapSources ? width : sourcesWidth, sourceWidth, height, gap);
    // 总高度：类别行 + 筛选行（各含行距），来源组换行时再加它自己的高度。
    return 2 * controlStep + (wrapSources ? sourceRowsHeight + gap : 0);
}

void ApplyFilter(Page& page)
{
    const std::wstring query = Ui::GetFilterBarText(page.filter); // 筛选框文字（已去掉首尾空白）。
    const bool useRegex = Ui::GetFilterBarRegexEnabled(page.filter); // 是否按正则匹配。
    const auto matches = Ui::VirtualListView::FilterRowIndexes(page.list.rows(), query, useRegex);
    std::vector<std::size_t> visible; // 最终显示行按原事件时间排序，每组保持原始＋语义相邻。
    std::vector<std::size_t> visibleRecords; // 同一原记录只向时间线和状态提交一次。
    const auto apiFilters = Monitor::ApiMonitorLightFilters()->Read(); // 原子回读，无文件访问。
    const auto trafficFilters = Network::SharedTrafficFilterSettings(); // UI线程唯一共享活动状态。
    const auto etwFilters = Monitor::SharedMonitorEtwFilters(); // 本次Post投影冻结原owner已应用值。
    page.apiPostRevision = apiFilters->revision;
    page.trafficPostRevision = trafficFilters->revision;
    page.etwPostRevision = etwFilters ? etwFilters->revision : 0;
    if (const auto* evidence = DisplayedEvidence(page)) {
        const auto& records = evidence->rows;
        const bool etwOnly = Checked(page.etwOnly);
        const bool apiOnly = Checked(page.apiOnly);
        const bool networkOnly = Checked(page.networkOnly);
        const auto& rows = page.list.rows(); // 两行的搜索命中合并回同一原包，再展开为完整一组。
        std::vector<bool> textMatch(records.size(), false);
        // 每个原包最多一条紧随的语义行，用连续范围避免每次筛选逐包分配小数组。
        struct RowSpan {
            std::size_t first = 0; // 该包在未筛选投影中的普通行位置。
            std::size_t count = 0; // 普通行及其紧随释义合计；未投影原包保持零。
        };
        std::vector<RowSpan> byRecord(records.size());
        for (const auto displayIndex : matches)
        {
            if (const auto index = EventRecordIndex(page, displayIndex)) textMatch[*index] = true;
        }
        for (std::size_t displayIndex = 0; displayIndex < rows.size(); ++displayIndex)
        {
            if (const auto index = EventRecordIndex(page, displayIndex)) {
                auto& span = byRecord[*index]; // 投影保证同包两行相邻、普通行在前。
                if (!span.count) span.first = displayIndex;
                ++span.count;
            }
        }
        for (std::size_t index = 0; index < records.size(); ++index)
        {
            const auto& row = records[index]; // 来源开关不再承担类别；全不选表示语义视图。
            const bool hasSemantic = byRecord[index].count > 1;
            // 语义命中始终为基底；勾选来源只叠加对应普通事件，不放行无来源元数据。
            const bool sourceMatch = hasSemantic || (apiOnly && !row.apiName.empty()) ||
                (etwOnly && row.etw) || (networkOnly && row.network);
            if (textMatch[index] && sourceMatch && page.timeline.includes(index) && page.timeline.includesTime(index) &&
                MatchesMonitorPostFilters(row, apiFilters->rules.post, trafficFilters->active, etwFilters))
            {
                visibleRecords.push_back(index);
            }
        }
        page.timeline.orderVisible(visibleRecords); // 只比较原事件时钟，语义行没有独立采样时间。
        for (const auto index : visibleRecords)
        {
            const auto& span = byRecord[index]; // 先提交普通行，再提交同包语义行。
            for (std::size_t offset = 0; offset < span.count; ++offset) {
                visible.push_back(span.first + offset);
            }
        }
    }
    const bool reveal = !page.liveView && page.selected && !EventRecordVisible(page, *page.selected);
    const bool wasProjecting = page.applyingProjection; // 重入筛选不能撤销外层快照提交通知屏障。
    page.applyingProjection = true;
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    page.visibleRecords = std::move(visibleRecords);
    page.timeline.setVisible(page.visibleRecords);
    page.list.setVisibleIndexes(std::move(visible));
    if (page.selected) SetListSelection(page, *page.selected, reveal);
    page.applyingProjection = wasProjecting;
    UpdateStatus(page);
}

void UpdateEventFilterAvailability(Page& page)
{
    const bool categories = page.timeline.hasCategories(); // 当前数据是否有可筛选的类别。
    // 灰显前若焦点正落在该控件（或其内部按钮）上，先把焦点交回筛选框。
    const auto enableSource = [&page](HWND control, bool enabled) {
        const HWND focus = ::GetFocus(); // 当前键盘焦点。
        if (!enabled && focus && (focus == control || ::IsChild(control, focus))) FocusEventFilter(page);
        ::EnableWindow(control, enabled);
    };
    enableSource(page.categories, categories);
    // 来源勾选是显示偏好；空来源仍可预选，后续提交数据不会改变用户的选择或采集状态。
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly}) enableSource(source, !page.retiring);

    // 灰显原因（lg1-25）：与可用条件一一对应，可用时撤下提示。
    page.buttonTips.SetReason(page.categories, categories ? std::wstring() : std::wstring(L"当前显示的事件没有可筛选的类别"));
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly})
    {
        page.buttonTips.SetReason(source, page.retiring ? std::wstring(L"页面正在关闭") : std::wstring());
    }
}

void SaveEventFilterDraft(Page& page)
{
    (page.liveView ? page.liveFilter : page.historyFilter) = Ui::GetFilterBarText(page.filter);
}

void LoadEventFilterDraft(Page& page)
{
    page.applyingProjection = true;
    // notifyParent=false：只换文字，不发防抖后的 EN_CHANGE；调用方随后自己刷新结果。
    Ui::SetFilterBarText(page.filter, page.liveView ? page.liveFilter : page.historyFilter, false);
    page.applyingProjection = false;
}

void FocusEventFilter(const Page& page)
{
    Ui::FocusFilterBar(page.filter);
}

bool HandleEventFilterCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp);   // 控件编号。
    const int code = HIWORD(wp); // 通知码。
    // 三个来源开关：只重做显示筛选。
    if ((id == kEtwOnly || id == kApiOnly || id == kNetworkOnly) && code == BN_CLICKED)
    {
        ApplyFilter(page);
        return true;
    }
    // 共享筛选框在输入停顿 200 毫秒后发 EN_CHANGE；发布快照期间不重入。
    if (id == kFilter && code == EN_CHANGE)
    {
        if (page.status && !page.applyingProjection) ApplyFilter(page);
        return true;
    }
    // “监控筛选…”：打开三路共用的筛选设置窗口。
    if (id == kMonitorFilters && code == BN_CLICKED)
    {
        if (!page.retiring) Monitor::ShowMonitorFilterWindow(page.hwnd);
        return true;
    }
    return false;
}

std::vector<HWND> EventFilterTabStops(const Page& page)
{
    std::vector<HWND> stops{page.categories}; // 类别栏自己把 Tab 交回页面导航。
    for (const HWND child : FilterBarChildren(page.filter))
    {
        if (::GetWindowLongPtrW(child, GWL_STYLE) & WS_TABSTOP) stops.push_back(child);
    }
    for (const HWND control : {page.apiOnly, page.etwOnly, page.networkOnly, page.monitorFilters})
    {
        stops.push_back(control);
    }
    return stops;
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
