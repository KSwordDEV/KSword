#include "TrafficMonitorPageState.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Dpi.h"

namespace Ksword::Features::Network::traffic_monitor_page {
using namespace traffic_ui;
using Ui::Scale;

// 本页是现场列表＋原包详情；表格操作条 None，业务工具行提供复制与列组。
bool CreateControls(Page& page)
{
    page.start = Ui::CreateButton(page.hwnd, kStart, L"开始采集", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.stop = Ui::CreateButton(page.hwnd, kStop, L"停止采集", 0, 0, 1, 1);
    page.clear = Ui::CreateButton(page.hwnd, kClear, L"清空列表", 0, 0, 1, 1);
    page.rules = Ui::CreateButton(page.hwnd, kRules, L"筛选配置", 0, 0, 1, 1);
    page.overview = Ui::CreateButton(page.hwnd, kOverview, L"A", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.address = Ui::CreateButton(page.hwnd, kAddress, L"B", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.copyRows = Ui::CreateButton(page.hwnd, kCopyRows, L"复制列表", 0, 0, 1, 1);
    page.backendLabel = Ui::CreateText(page.hwnd, 0, L"采集来源", 0, 0, 1, 1);
    page.backendChoice = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBackend)), GetModuleHandleW(nullptr), nullptr);
    SendMessageW(page.backendChoice, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"raw-socket"));
    SendMessageW(page.backendChoice, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"existing-wfp"));
    SendMessageW(page.backendChoice, CB_SETCURSEL, 0, 0);
    page.status = Ui::CreateText(page.hwnd, 0, L"尚未采集。请选择来源后显式开始；来源不可用不会自动切换。", 0, 0, 1, 1);
    page.source = Ui::CreateText(page.hwnd, 0, L"raw-socket 启动自有接口抓包；existing-wfp 只读已经启用的自有逐包来源。覆盖率未知。", 0, 0, 1, 1);
    for (const auto text : {page.status, page.source}) SetWindowLongPtrW(text, GWL_STYLE, WS_CHILD | WS_VISIBLE | SS_LEFT);
    if (!page.list.create(page.hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL)) return false;
    page.list.addColumns({{0, 80, LVCFMT_LEFT, L"序号"}, {1, 180, LVCFMT_LEFT, L"时间"},
        {2, 80, LVCFMT_LEFT, L"PID"}, {3, 140, LVCFMT_LEFT, L"进程"},
        {4, 120, LVCFMT_LEFT, L"协议/方向"}, {5, 220, LVCFMT_LEFT, L"本地端点"},
        {6, 220, LVCFMT_LEFT, L"远端端点"}, {7, 80, LVCFMT_LEFT, L"字节"}, {8, 140, LVCFMT_LEFT, L"来源"}});
    page.detail = Edit(page.hwnd, 0, true);
    SendMessageW(page.detail, EM_SETREADONLY, TRUE, 0);
    SendMessageW(page.detail, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);
    Ui::AttachTextFindSupport(page.detail); // Light 原生完整正文搜索，不依赖 Qt 编辑器。
    page.copy = Ui::CreateButton(page.hwnd, kCopy, L"复制详情", 0, 0, 1, 1);
    page.exportFile = Ui::CreateButton(page.hwnd, kExport, L"导出详情…", 0, 0, 1, 1);
    page.find = Ui::CreateButton(page.hwnd, kFind, L"搜索详情", 0, 0, 1, 1);
    page.back = Ui::CreateButton(page.hwnd, kBack, L"返回流量列表", 0, 0, 1, 1);
    RECT initial{0, 0, 1, 1}; // 同一配置页懒显隐，配置草稿始终保留。
    page.filterPage = CreateTrafficFilterPage(page.hwnd, initial, page.settings);
    page.tooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, page.hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    Tip(page.tooltip, page.hwnd, page.backendChoice, L"显式选择自有来源，开始时冻结。existing-wfp 沿原 CLI 只读已经启用的 WFP，不负责全局启停；不可用时不会回退。");
    Tip(page.tooltip, page.hwnd, page.start, L"开始所选自有来源；Raw Socket 不保证回环覆盖，WFP 须已由原所有者启用。不安装新组件。");
    Tip(page.tooltip, page.hwnd, page.stop, L"停止本次来源并排空报文；existing-wfp 只结束本页 reader，不关闭全局 WFP。保留列表与原包详情。");
    Tip(page.tooltip, page.hwnd, page.clear, L"清空本页保留报文和详情；不会修改来源或规则。");
    Tip(page.tooltip, page.hwnd, page.rules, L"编辑与 Qt 原配置兼容的规则组；应用后筛选本页事件。");
    Tip(page.tooltip, page.hwnd, page.overview, L"A：时间、进程、协议与包长概览。表头右键可逐列自定义。");
    Tip(page.tooltip, page.hwnd, page.address, L"B：PID、本地/远端端点与来源。表头右键可逐列自定义。");
    Tip(page.tooltip, page.hwnd, page.copyRows, L"复制当前筛选范围的完整列表，保持当前排序。");
    Tip(page.tooltip, page.hwnd, page.copy, L"复制选中原包的完整保留字节与来源正文。");
    Tip(page.tooltip, page.hwnd, page.exportFile, L"后台导出点击时冻结的报文详情。");
    Tip(page.tooltip, page.hwnd, page.find, L"在选中报文的完整详情中搜索。");
    Tip(page.tooltip, page.hwnd, page.back, L"返回已有流量列表，不丢弃规则草稿或采集记录。");
    Ui::SetWindowFontRecursive(page.hwnd);
    Columns(page, false);
    UpdateActions(page);
    Layout(page);
    return page.filterPage && page.detail && page.start && page.backendChoice;
}

// 互补列组避免所有字段挤在一屏；选中标识与手动列设置分别呈现。
void Columns(Page& page, bool address)
{
    constexpr std::array widths{80, 180, 80, 140, 120, 220, 220, 80, 140}; // 原始自然列宽。
    for (int index = 0; index < static_cast<int>(widths.size()); ++index) {
        const bool visible = address ? (index == 0 || index == 2 || index == 5 || index == 6 || index == 8) :
            (index == 0 || index == 1 || index == 2 || index == 3 || index == 4 || index == 7);
        ListView_SetColumnWidth(page.list.hwnd(), index, visible ? Scale(widths[static_cast<std::size_t>(index)]) : 0);
    }
    SetWindowTextW(page.overview, address ? L"A" : L"A · 当前");
    SetWindowTextW(page.address, address ? L"B · 当前" : L"B");
    // 共享 DrawThemedButton 读取稳定业务角色，当前列组沿主题强调色呈现。
    SetWindowLongPtrW(page.overview, GWLP_USERDATA, static_cast<LONG_PTR>(address ? Ui::ButtonRole::Default : Ui::ButtonRole::Primary));
    SetWindowLongPtrW(page.address, GWLP_USERDATA, static_cast<LONG_PTR>(address ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default));
    InvalidateRect(page.overview, nullptr, TRUE);
    InvalidateRect(page.address, nullptr, TRUE);
}

// 工具行按宽度折行；列表占主空间，详情保留可读高度，配置独立切页。
void Layout(Page& page)
{
    RECT bounds{}; // 页根四边均由同一层留白。
    GetClientRect(page.hwnd, &bounds);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28); // 共享自然度量。
    const int width = (std::max)(1, static_cast<int>(bounds.right) - edge * 2);
    const auto move = [](HWND control, int x, int y, int w, int h) {
        MoveWindow(control, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    const std::array controls{page.start, page.stop, page.clear, page.rules, page.overview, page.address, page.copyRows,
        page.backendLabel, page.backendChoice, page.status, page.source, page.list.hwnd(), page.detail, page.copy, page.exportFile, page.find};
    for (const auto control : controls) ShowWindow(control, page.configuring ? SW_HIDE : SW_SHOW);
    ShowWindow(page.back, page.configuring ? SW_SHOW : SW_HIDE);
    ShowWindow(page.filterPage, page.configuring ? SW_SHOW : SW_HIDE);
    if (page.configuring) {
        move(page.back, edge, edge, (std::min)(width, Scale(156)), row);
        move(page.filterPage, 0, row + edge + gap, bounds.right, bounds.bottom - row - edge - gap);
        return;
    }
    const std::array actions{page.start, page.stop, page.clear, page.rules, page.overview, page.address, page.copyRows};
    const int toolbar = Ui::LayoutParameterActions(actions, edge, edge, width, Scale(112), row, gap);
    int top = edge + toolbar + gap; // 来源与状态固定在结果上方。
    const int labelWidth = (std::min)(width, Scale(76)); // 标签自然宽度，窄窗改为上下排列。
    if (width >= Scale(260)) {
        move(page.backendLabel, edge, top + Scale(3), labelWidth, row);
        move(page.backendChoice, edge + labelWidth + gap, top, (std::min)(Scale(240), width - labelWidth - gap), Scale(180));
        top += row + gap;
    } else {
        move(page.backendLabel, edge, top, width, row);
        top += row;
        move(page.backendChoice, edge, top, width, Scale(180));
        top += row + gap;
    }
    move(page.status, edge, top, width, Scale(42));
    top += Scale(42) + gap;
    move(page.source, edge, top, width, Scale(48));
    top += Scale(48) + gap;
    const std::array detailActions{page.copy, page.exportFile, page.find}; // 仅作用于详情。
    const int detailTools = Ui::LayoutParameterActions(detailActions, 0, 0, width, Scale(112), row, gap, false);
    const int available = (std::max)(1, static_cast<int>(bounds.bottom) - top - edge - detailTools - gap * 2);
    const int listHeight = (std::max)(1, available * 3 / 5); // 现场列表为主，正文不吞全部空间。
    move(page.list.hwnd(), edge, top, width, listHeight);
    top += listHeight + gap;
    Ui::LayoutParameterActions(detailActions, edge, top, width, Scale(112), row, gap);
    top += detailTools + gap;
    move(page.detail, edge, top, width, bounds.bottom - edge - top);
}
} // namespace Ksword::Features::Network::traffic_monitor_page
