#include "TrafficMonitorPageState.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/MenuUtil.h"
#include <windowsx.h>

namespace Ksword::Features::Network::traffic_monitor_page {
using namespace traffic_ui;
namespace {
constexpr wchar_t kClass[] = L"KswordARKLight.TrafficMonitorPage"; // 顶层导航只需登记此工厂。

// 显式开始建立唯一后台来源；启动新会话保留旧结果并用 generation 区分来源。
void Start(Page& page)
{
    if (page.retiring || page.capture->running()) return;
    const auto selected = SendMessageW(page.backendChoice, CB_GETCURSEL, 0, 0); // 点击时冻结显式来源草稿。
    if (selected != 0 && selected != 1) {
        SetWindowTextW(page.status, L"请选择 raw-socket 或 existing-wfp 来源后再开始。");
        return;
    }
    page.session = std::make_shared<TrafficMonitorSession>();
    page.session->backend = selected == 0 ? TrafficMonitorBackend::RawSocket : TrafficMonitorBackend::ExistingWfp;
    ++page.generation;
    page.session->generation = page.generation;
    const auto session = page.session; // 工作线程只捕获共享会话，不捕获页面。
    page.capture->request([session]() { return RunTrafficMonitorSession(session); },
        [&page](std::uint64_t, std::optional<bool>&& cleaned, std::exception_ptr failure) {
            Drain(page); // 终态前排空原包；不以最后一次定时器是否到达判定包数。
            SetWindowTextW(page.status, failure || !cleaned || !*cleaned ?
                L"所选来源不可用或未完整结束；保留原包，请查看来源诊断。未切换来源。" :
                L"采集已停止。列表保留当前记录；零包不证明目标没有网络通信。");
            UpdateActions(page);
        });
    SetWindowTextW(page.status, page.capture->running() ?
        (page.session->backend == TrafficMonitorBackend::RawSocket ? L"正在启动自有 Raw Socket 来源…" :
            L"正在连接已经启用的自有 WFP 来源；本页只读，不启停全局 WFP…") :
            L"后台暂不接受采集请求，原列表已保留，可稍后重试。");
    UpdateActions(page);
}

// 导出冻结详情文本，系统对话框之外的磁盘写入全部在后台。
void Export(Page& page)
{
    if (page.retiring || page.shownDetail.empty() || page.exporter->running()) return;
    Ui::TextExportDestination destination; // 选定路径与覆盖确认结果。
    if (Ui::ChooseTextExportDestination(page.hwnd, L"network-packet.txt", L"导出报文详情",
        L"Text (*.txt)\0*.txt\0\0", L"txt", destination) != Ui::SaveTextFileResult::Saved) return;
    const auto text = page.shownDetail; // 导出内容属于点击时的原选中包。
    page.exporter->request([destination, text]() {
        std::wstring error; // 返回真实文件写入诊断。
        Ui::WriteUtf8TextToDestination(destination, text, L"网络流量", L"text", &error);
        return error;
    }, [&page](std::uint64_t, std::optional<std::wstring>&& error, std::exception_ptr failure) {
        if (failure || !error || !error->empty()) SetWindowTextW(page.status, L"报文导出失败，请重新选择路径。");
        UpdateActions(page);
    });
    UpdateActions(page);
}

// 表头原生菜单复用公共 menu 工具；仅改变列显隐，不重排报文数据身份。
void HeaderMenu(Page& page, POINT point)
{
    const auto header = ListView_GetHeader(page.list.hwnd()); // 当前真实表头。
    RECT bounds{}; // 只对表头区域提供逐列设置。
    GetWindowRect(header, &bounds);
    if (!PtInRect(&bounds, point)) return;
    std::vector<Ui::PopupMenuItem> items; // 原生菜单保留系统不透明文字/选择/禁用态。
    for (int index = 0; index < Header_GetItemCount(header); ++index) {
        wchar_t text[128]{}; // 读取真实列标题，不复制另一套列名。
        HDITEMW item{}; // 表头文本查询参数。
        item.mask = HDI_TEXT;
        item.pszText = text;
        item.cchTextMax = static_cast<int>(std::size(text));
        Header_GetItem(header, index, &item);
        items.push_back({static_cast<UINT>(69901 + index), text, false, true, ListView_GetColumnWidth(page.list.hwnd(), index) > 0});
    }
    const auto command = Ui::ShowPopupMenuForCommand(page.hwnd, point, items); // 系统原生菜单所有颜色由 OS 拥有。
    if (command >= 69901 && command < 69901 + items.size()) {
        const int column = static_cast<int>(command - 69901); // 用户显式选择的真实列。
        const int width = ListView_GetColumnWidth(page.list.hwnd(), column);
        ListView_SetColumnWidth(page.list.hwnd(), column, width ? 0 : 160);
        SetWindowTextW(page.overview, L"A");
        SetWindowTextW(page.address, L"B");
        SetWindowLongPtrW(page.overview, GWLP_USERDATA, static_cast<LONG_PTR>(Ui::ButtonRole::Default));
        SetWindowLongPtrW(page.address, GWLP_USERDATA, static_cast<LONG_PTR>(Ui::ButtonRole::Default));
        InvalidateRect(page.overview, nullptr, TRUE);
        InvalidateRect(page.address, nullptr, TRUE);
    }
}

// 页面消息只负责 UI 投影、草稿入口和停止信号，不在 UI 线程 join 采集器。
LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<Page*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA)); // 页根唯一状态。
    if (message == WM_NCCREATE) {
        page = new Page;
        page->hwnd = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        page->capture = std::make_unique<Ui::AsyncSnapshotTask<bool>>(hwnd, kStopped);
        page->exporter = std::make_unique<Ui::AsyncSnapshotTask<std::wstring>>(hwnd, kExported);
        page->projection = std::make_unique<Ui::AsyncSnapshotTask<std::vector<Ui::VirtualListRow>>>(hwnd, kProjected);
        if (!CreateControls(*page)) return -1;
        SetTimer(hwnd, 1, 200, nullptr); // 单一常驻 UI 排空，无逐轮线程/后台任务。
        return 0;
    case WM_SIZE:
        if (page->status) Layout(*page);
        return 0;
    case WM_TIMER:
        Drain(*page);
        return 0;
    case kStopped:
        page->capture->consume(hwnd, wp, lp);
        return 0;
    case kExported:
        page->exporter->consume(hwnd, wp, lp);
        return 0;
    case kProjected:
        page->projection->consume(hwnd, wp, lp);
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case kStart: Start(*page); return 0;
        case kStop:
            if (page->session) page->session->stop.store(true);
            SetWindowTextW(page->status, L"正在停止来源并排空已有报文…");
            UpdateActions(*page);
            return 0;
        case kClear:
            page->packets.clear();
            page->displayedPackets.clear();
            page->list.setRows({});
            page->evicted = 0;
            page->shownDetail.clear();
            SetWindowTextW(page->detail, L"");
            Rebuild(*page);
            return 0;
        case kRules:
        case kBack:
            page->configuring = LOWORD(wp) == kRules;
            Layout(*page);
            return 0;
        case kOverview: Columns(*page, false); return 0;
        case kAddress: Columns(*page, true); return 0;
        case kCopy:
            Ui::CopyTextToClipboard(hwnd, page->shownDetail, L"网络流量");
            return 0;
        case kExport: Export(*page); return 0;
        case kFind: Ui::OpenTextFindSupport(page->detail); return 0;
        case kCopyRows:
            Ui::CopyTextToClipboard(hwnd, Ui::BuildVisibleVirtualListTsv(
                {L"序号", L"时间", L"PID", L"进程", L"协议/方向", L"本地端点", L"远端端点", L"字节", L"来源"}, page->list), L"网络流量");
            return 0;
        }
        break;
    case WM_NOTIFY: {
        const auto* notify = reinterpret_cast<NMHDR*>(lp); // 实际列表通知。
        LRESULT result = 0; // 虚拟列表按需提供单元格。
        if (page->list.handleNotify(*notify, result)) return result;
        if (notify->hwndFrom == page->list.hwnd()) {
            if (notify->code == LVN_ITEMCHANGED) SelectDetail(*page);
            else if (notify->code == LVN_COLUMNCLICK) {
                const auto* click = reinterpret_cast<NMLISTVIEW*>(lp); // 当前真实列。
                page->list.applySort(Ui::NextSortSpec(page->list.sortSpec(), click->iSubItem));
            }
        }
        break;
    }
    case WM_CONTEXTMENU: {
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 原生菜单屏幕位置。
        HeaderMenu(*page, point);
        return 0;
    }
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        if (page->session) page->session->stop.store(true);
        SendMessageW(page->filterPage, message, wp, lp);
        UpdateActions(*page);
        return page->capture->running() || page->exporter->running() || page->projection->running() ||
            SendMessageW(page->filterPage, Ui::kPollNativeRetirementMessage, 0, 0);
    case Ui::kPollNativeRetirementMessage:
        return page->capture->running() || page->exporter->running() || page->projection->running() ||
            SendMessageW(page->filterPage, message, wp, lp);
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        SendMessageW(page->filterPage, message, wp, lp);
        UpdateActions(*page);
        return 0;
    case WM_DRAWITEM:
        Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        return PaintText(wp);
    case WM_ERASEBKGND: {
        RECT bounds{}; // 页根不透明，避免特殊宿主背景透入。
        GetClientRect(hwnd, &bounds);
        FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return TRUE;
    }
    case WM_NCDESTROY:
        KillTimer(hwnd, 1);
        if (page->session) page->session->stop.store(true);
        if (page->capture) page->capture->cancel();
        if (page->exporter) page->exporter->cancel();
        if (page->projection) page->projection->cancel();
        if (page->tooltip) DestroyWindow(page->tooltip);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return DefWindowProcW(hwnd, message, wp, lp);
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

// 动作资格基于实际在途任务与终态，不拿列表非空冒充来源运行。
void UpdateActions(Page& page)
{
    const bool running = page.capture && page.capture->running(); // 唯一来源任务。
    EnableWindow(page.start, !running && !page.retiring);
    EnableWindow(page.backendChoice, !running && !page.retiring);
    EnableWindow(page.stop, running && page.session && !page.session->stop.load());
    EnableWindow(page.copy, !page.shownDetail.empty());
    EnableWindow(page.find, !page.shownDetail.empty());
    EnableWindow(page.exportFile, !page.retiring && !page.shownDetail.empty() && !page.exporter->running());
    EnableWindow(page.copyRows, page.list.rowCount() != 0);
}
} // namespace Ksword::Features::Network::traffic_monitor_page

namespace Ksword::Features::Network {
// Light 导航登记本工厂即可，所有 HWND 为现宿主子页，不新起程序或运行副本。
HWND CreateTrafficMonitorPage(HWND parent, const RECT& bounds)
{
    WNDCLASSW type{}; // 页面类只登记一次。
    type.lpfnWndProc = traffic_monitor_page::WindowProc;
    type.hInstance = GetModuleHandleW(nullptr);
    type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = traffic_monitor_page::kClass;
    if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return CreateWindowExW(WS_EX_CONTROLPARENT, type.lpszClassName, L"流量监控", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, type.hInstance, nullptr);
}
} // namespace Ksword::Features::Network
