// 网络流量页的业务模块：窗口过程、参数校验（逐字段并聚焦）、后台采集/读取、剩余时间与遮罩、
// 结果去处（在行为分析中打开此采样）。UI 线程不做进程查询、抓包或项目读写。

#include "NetworkTrafficPageState.h"
#include "BehaviorAnalysisPage.h"
#include "ProjectReplay.h"
#include "../../Ui/Controls.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/WorkspaceHost.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"

#include <commctrl.h>
#include <iterator>
#include <limits>

namespace Ksword::Features::BehaviorAnalysis::network_traffic_page {
namespace project = Ksword::BehaviorAnalysis;
namespace {
constexpr wchar_t kClass[] = L"KswordARKLight.BehaviorAnalysisNetworkTraffic"; // 原生页稳定类名。
constexpr int kMonitorTabId = 2; // “监控与事件”页签编号（原“行为分析”页签，含义不变）。
constexpr int kProjectTabId = 1; // “项目”页签编号。

// 当前所选采样；没有可用采样时返回空指针。调用：SelectedChoice(page)。
const ProjectReplayChoice* SelectedChoice(const Page& page)
{
    if (!page.workspace || !page.workspace->catalog || !page.workspace->catalog->diagnostic.empty()) return nullptr;
    const auto item = SendMessageW(page.sample, CB_GETCURSEL, 0, 0);
    if (item < 0) return nullptr;
    const auto data = SendMessageW(page.sample, CB_GETITEMDATA, static_cast<WPARAM>(item), 0);
    const auto& choices = page.workspace->catalog->choices;
    if (data < 0 || static_cast<std::size_t>(data) >= choices.size()) return nullptr;
    return &choices[static_cast<std::size_t>(data)];
}

// 记录最近一次结果说明并刷新状态行。调用：SetMessage(page, kind, text)。
void SetMessage(Page& page, Ui::ParameterStatusKind kind, const std::wstring& text)
{
    page.lastKind = kind;
    page.lastMessage = text;
    UpdateActions(page);
}

// 校验失败：写原因并把焦点放到出错的控件。调用：Reject(page, control, text)；返回 false。
bool Reject(Page& page, HWND control, const std::wstring& text)
{
    SetMessage(page, Ui::ParameterStatusKind::Failure, text);
    if (control) {
        page.parameters.Reveal(control);
        SetFocus(control);
    }
    return false;
}

// 读取十进制无符号整数；空文本或非数字返回 false。调用：Number(control, value)。
bool Number(HWND control, std::uint64_t& value)
{
    wchar_t text[32]{}; // 输入原文。
    const int length = GetWindowTextW(control, text, static_cast<int>(std::size(text)));
    value = 0;
    if (length <= 0) return false;
    for (int index = 0; index < length; ++index) {
        const wchar_t ch = text[index];
        if (ch < L'0' || ch > L'9' || value > (UINT64_MAX - static_cast<std::uint64_t>(ch - L'0')) / 10) return false;
        value = value * 10 + static_cast<std::uint64_t>(ch - L'0');
    }
    return true;
}

// 显示结果区遮罩：采集时显示剩余秒数与“停止采集”，读取时只显示进度文字。
// 调用：ShowProgress(page)；无返回值。
void ShowProgress(Page& page)
{
    SetWindowPos(page.overlay, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (page.running == Operation::Capture) {
        const ULONGLONG now = GetTickCount64(); // 当前系统时刻。
        const ULONGLONG left = page.captureEndTick > now ? (page.captureEndTick - now + 999) / 1000 : 0; // 剩余秒数。
        Ui::OverlayProgress progress; // 采集进度。
        progress.stageName = left ? L"正在采集 · 剩余 " + std::to_wstring(left) + L" 秒" : L"正在停止并保存…";
        progress.cancelCommandId = kCancel;
        progress.cancelText = L"停止采集";
        Ui::ShowLoadingOverlayProgress(page.overlay, progress);
    } else {
        Ui::SetLoadingOverlay(page.overlay, true, page.running == Operation::ReadRecord ? L"正在读取完整字节…" : L"正在读取已保存流量…");
    }
}

// 按完成的结果判断是否完整成功。调用：Succeeded(view)；返回 true 表示完整成功。
bool Succeeded(const LightNetworkTrafficView& view)
{
    const auto& result = view.result; // 实际结果，不从当前输入重建来源。
    if (!result.opened) return false;
    if (!result.request.capture) return bool(result.read.status);
    return result.receipt.status && result.receipt.sourceReady && result.receipt.cleanupConfirmed &&
        result.receipt.reason == "duration-elapsed" && !result.receipt.queueDropped && !result.receipt.sourceGap &&
        !result.receipt.unsupportedPackets && result.receipt.checkpoint.ordinal && result.read.status;
}

// 提交一个冻结请求；已有任务时不合并、不替换。调用：Execute(page, operation, ordinal, sequence)。
void Execute(Page& page, Operation operation, std::uint64_t ordinal, std::uint64_t sequence)
{
    if (page.retiring || page.worker->running()) return;

    // 逐字段校验：项目 → 采样 → （采集）进程、时长。
    const auto* choice = SelectedChoice(page);
    if (!page.workspace || !page.workspace->catalog || !page.workspace->catalog->diagnostic.empty()) {
        Reject(page, page.browse, L"请先在“项目”页打开项目");
        return;
    }
    if (!choice) {
        Reject(page, page.sample, L"该项目还没有采样，请先在“监控与事件”中开始一次监控");
        return;
    }
    project::NetworkTrafficRequest request; // worker 使用的独立值副本。
    request.capture = operation == Operation::Capture;
    request.projectPath = page.workspace->catalog->manifestPath;
    request.plan.sampleId = choice->request.sampleId;
    if (request.capture) {
        Ui::ProcessPickerSelection target; // 目标进程。
        std::wstring error; // 选进程失败原因。
        if (!Ui::ResolveProcessPickerSelection(page.pid, target, &error) || target.creationTime100ns == 0) {
            Reject(page, page.pid, error.empty() ? std::wstring(L"请先选择目标进程") : error);
            return;
        }
        std::uint64_t seconds = 0; // 采集时长（秒）。
        if (!Number(page.duration, seconds) || seconds < 1 || seconds > 60) {
            Reject(page, page.duration, L"采集时长需要是 1 到 60 之间的整数秒");
            return;
        }
        request.plan.pid = target.processId;
        request.plan.creationFileTime = target.creationTime100ns;
        request.plan.durationMs = static_cast<std::uint32_t>(seconds * 1000);
        request.plan.backend = SendMessageW(page.source, CB_GETCURSEL, 0, 0) == 0 ?
            project::NetworkTrafficBackend::RawSocket : project::NetworkTrafficBackend::ExistingWfp;
        page.captureEndTick = GetTickCount64() + seconds * 1000;
    } else {
        request.ordinal = ordinal;
        request.recordSequence = sequence;
    }

    // 后台执行；完成后发布结果与结论，失败保留上次结果。
    const auto cancelled = std::make_shared<std::atomic_bool>(false); // 页面销毁后仍由 worker 持有。
    page.cancelled = request.capture ? cancelled : nullptr;
    page.running = operation;
    page.worker->request([request, cancelled]() { return RunLightNetworkTraffic(request, *cancelled); },
        [&page](std::uint64_t, std::optional<LightNetworkTrafficView>&& view, std::exception_ptr failure) {
            const Operation finished = page.running; // 刚完成的事务种类。
            page.cancelled.reset();
            page.running = Operation::None;
            KillTimer(page.hwnd, kCountdownTimer);
            Ui::SetLoadingOverlay(page.overlay, false);
            if (failure || !view) {
                SetMessage(page, Ui::ParameterStatusKind::Failure, L"后台操作异常，上次结果已保留，请检查项目后重试");
                return;
            }
            const bool ok = Succeeded(*view);
            page.shown = std::move(*view);
            if (page.shown->result.read.status) {
                SetWindowTextW(page.ordinal, std::to_wstring(page.shown->result.read.checkpoint.ordinal).c_str());
            }
            ShowResult(page);
            if (finished == Operation::Capture) {
                SetMessage(page, ok ? Ui::ParameterStatusKind::Success : Ui::ParameterStatusKind::Failure,
                    ok ? L"采集完成，已保存到所选采样" : L"采集未完整完成，部分结果与原因见下方正文");
            } else {
                SetMessage(page, ok ? Ui::ParameterStatusKind::Success : Ui::ParameterStatusKind::Failure,
                    ok ? L"读取完成" : L"读取失败，原因见下方正文");
            }
        });
    if (!page.worker->running()) {
        page.cancelled.reset();
        page.running = Operation::None;
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"后台没有受理本次操作，请稍后重试");
        return;
    }
    SetMessage(page, Ui::ParameterStatusKind::Running, request.capture ? L"正在采集…" : L"正在读取…");
    if (request.capture) SetTimer(page.hwnd, kCountdownTimer, 500, nullptr);
    ShowProgress(page);
}

// 读取所选记录的完整字节：沿用当前显示的段号。
void ReadSelectedRecord(Page& page)
{
    if (!page.shown) return;
    const int row = ListView_GetNextItem(page.records, -1, LVNI_SELECTED); // 所选记录。
    const auto& records = page.shown->result.read.records;
    if (row < 0 || static_cast<std::size_t>(row) >= records.size()) {
        SetMessage(page, Ui::ParameterStatusKind::Blocked, L"请先在记录表里选择一条记录");
        return;
    }
    Execute(page, Operation::ReadRecord, page.shown->result.read.checkpoint.ordinal,
        records[static_cast<std::size_t>(row)].flow.recordSequence);
}

// 翻页：在当前显示的段号基础上前后移动。
void ReadAdjacent(Page& page, bool forward)
{
    if (!page.shown || !page.shown->result.read.status) return;
    const auto current = page.shown->result.read.checkpoint.ordinal; // 当前段号。
    if (!forward && current <= 1) return;
    Execute(page, Operation::Read, forward ? current + 1 : current - 1, 0);
}

// 在行为分析中打开此采样：切到“监控与事件”并回放所选采样。
void OpenSample(Page& page)
{
    const auto* choice = SelectedChoice(page);
    if (!choice || !page.workspace || !IsWindow(page.workspace->analysis)) {
        SetMessage(page, Ui::ParameterStatusKind::Blocked, L"没有可打开的采样");
        return;
    }
    ReplayBehaviorAnalysisProjectSample(page.workspace->analysis, choice->request);
    if (page.workspace->host) Ui::ActivateWorkspaceHostTab(page.workspace->host, kMonitorTabId);
}

// 打开或更换项目：交给“监控与事件”页的项目选择；没有时切到“项目”页。
void OpenProject(Page& page)
{
    if (page.workspace && IsWindow(page.workspace->analysis)) {
        ChooseBehaviorAnalysisProject(page.workspace->analysis, false);
    } else if (page.workspace && page.workspace->host) {
        Ui::ActivateWorkspaceHostTab(page.workspace->host, kProjectTabId);
    }
}

// 系统选择目标文件后，固定正文副本在后台写盘。
void Export(Page& page)
{
    if (page.retiring || page.shownText.empty() || page.exporter->running()) return;
    Ui::TextExportDestination destination; // UI 线程只选路径。
    if (Ui::ChooseTextExportDestination(page.hwnd, L"network-traffic.txt", L"导出网络流量正文",
        L"文本文件 (*.txt)\0*.txt\0\0", L"txt", destination) != Ui::SaveTextFileResult::Saved) {
        return;
    }
    const auto text = page.shownText; // 正文在点击时冻结。
    page.exporter->request([destination, text]() {
        std::wstring error; // 后台保存失败原因。
        const auto saved = Ui::WriteUtf8TextToDestination(destination, text, L"BehaviorAnalysis raw-network", L"text", &error);
        return saved == Ui::SaveTextFileResult::Saved ? std::wstring{} : error;
    }, [&page](std::uint64_t, std::optional<std::wstring>&& error, std::exception_ptr failure) {
        if (failure || !error || !error->empty()) {
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"导出失败：" + (error && !error->empty() ? *error : std::wstring(L"后台任务异常")) +
                L"，请重新选择保存位置");
        } else {
            SetMessage(page, Ui::ParameterStatusKind::Success, L"已导出");
        }
    });
    UpdateActions(page);
}

// WM_COMMAND 处理。调用：HandleCommand(page, wp)；返回 true 表示已处理。
bool HandleCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp); // 控件编号。
    const int code = HIWORD(wp); // 通知码。
    if (id == kHelp && code == Ui::kParameterFoldToggled) {
        Layout(page);
        return true;
    }
    if ((id == kSample && code == CBN_SELCHANGE) || (id == kPid && code == Ui::kProcessPickerSelectionChanged)) {
        UpdateActions(page);
        return true;
    }
    if (code != BN_CLICKED) return false;
    switch (id) {
    case kBrowse:
        OpenProject(page);
        return true;
    case kCapture:
        Execute(page, Operation::Capture, 0, 0);
        return true;
    case kRead: {
        std::uint64_t ordinal = 0; // 段号（0 为最新）。
        if (GetWindowTextLengthW(page.ordinal) > 0 && !Number(page.ordinal, ordinal)) {
            Reject(page, page.ordinal, L"段号需要是非负整数，0 表示最新一段");
            return true;
        }
        Execute(page, Operation::Read, ordinal, 0);
        return true;
    }
    case kPrevious:
        ReadAdjacent(page, false);
        return true;
    case kNext:
        ReadAdjacent(page, true);
        return true;
    case kFullBytes:
        ReadSelectedRecord(page);
        return true;
    case kOpenSample:
        OpenSample(page);
        return true;
    case kCancel:
        if (page.cancelled) {
            page.cancelled->store(true);
            page.captureEndTick = 0;
            SetMessage(page, Ui::ParameterStatusKind::Running, L"正在停止采集并保存已收到的数据…");
            ShowProgress(page);
        }
        return true;
    case kCopy:
        if (!Ui::CopyTextToClipboard(page.hwnd, page.shownText, L"BehaviorAnalysis raw-network")) {
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"复制失败，剪贴板可能被占用，请重试");
        }
        return true;
    case kExport:
        Export(page);
        return true;
    case kFind:
        Ui::OpenTextFindSupport(page.receipt);
        return true;
    default:
        return false;
    }
}

// 原生页消息只管理控件和值投递，不在 UI 线程做进程查询、抓包或项目读写。
LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<Page*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA)); // 页根唯一状态。
    if (message == WM_NCCREATE) {
        page = new Page;
        page->hwnd = hwnd;
        const auto* workspace = static_cast<const std::shared_ptr<BehaviorAnalysisWorkspace>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (workspace) page->workspace = *workspace;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        page->worker = std::make_unique<Ui::AsyncSnapshotTask<LightNetworkTrafficView>>(hwnd, kCompleted);
        page->exporter = std::make_unique<Ui::AsyncSnapshotTask<std::wstring>>(hwnd, kExported);
        if (!CreateControls(*page)) return -1;
        RefreshCatalog(*page);
        SetTimer(hwnd, kCatalogTimer, 1000, nullptr); // 只比较项目目录指针，换了项目才重填。
        return 0;
    case WM_SIZE:
        if (page->receipt) Layout(*page);
        return 0;
    case WM_SHOWWINDOW:
        if (wp && page->receipt) RefreshCatalog(*page);
        break;
    case WM_TIMER:
        if (wp == kCountdownTimer && page->running == Operation::Capture) {
            ShowProgress(*page);
            return 0;
        }
        if (wp == kCatalogTimer) {
            if (IsWindowVisible(hwnd)) RefreshCatalog(*page);
            return 0;
        }
        break;
    case kCompleted:
        page->worker->consume(hwnd, wp, lp);
        return 0;
    case kExported:
        page->exporter->consume(hwnd, wp, lp);
        return 0;
    case WM_COMMAND:
        if (HandleCommand(*page, wp)) return 0;
        break;
    case WM_NOTIFY: {
        const auto* header = reinterpret_cast<const NMHDR*>(lp);
        if (header && header->hwndFrom == page->records) {
            if (header->code == LVN_ITEMCHANGED) {
                ShowSelectedRecord(*page);
                return 0;
            }
            if (header->code == NM_DBLCLK) {
                ReadSelectedRecord(*page);
                return 0;
            }
        }
        break;
    }
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        if (page->cancelled) page->cancelled->store(true);
        UpdateActions(*page);
        return page->worker->running() || page->exporter->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return page->worker->running() || page->exporter->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        UpdateActions(*page);
        return 0;
    case WM_DRAWITEM:
        Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        const auto dc = reinterpret_cast<HDC>(wp); // 当前绘制上下文。
        auto& theme = Ui::AppTheme(); // 动态主题唯一拥有者。
        if (const auto brush = Ui::PaintLabelBackground(dc, reinterpret_cast<HWND>(lp), theme.windowBrush(), theme.textColor)) {
            return brush;
        }
        SetTextColor(dc, theme.textColor);
        SetBkColor(dc, theme.panelColor);
        return reinterpret_cast<LRESULT>(theme.panelBrush());
    }
    case WM_ERASEBKGND: {
        RECT bounds{}; // 页根实际不透明主题底色。
        GetClientRect(hwnd, &bounds);
        FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return TRUE;
    }
    case WM_NCDESTROY:
        KillTimer(hwnd, kCountdownTimer);
        KillTimer(hwnd, kCatalogTimer);
        if (page->cancelled) page->cancelled->store(true);
        if (page->worker) page->worker->cancel();
        if (page->exporter) page->exporter->cancel();
        if (page->tooltip) DestroyWindow(page->tooltip);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return DefWindowProcW(hwnd, message, wp, lp);
    default:
        break;
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

void UpdateActions(Page& page)
{
    // 资格：后台是否忙、项目与采样是否可用、是否有已显示的结果。
    const bool busy = page.worker && page.worker->running(); // 单个本端在途操作。
    const bool hasSample = SelectedChoice(page) != nullptr;
    const bool hasRead = page.shown && page.shown->result.read.status; // 是否有成功读取的段。
    const int selectedRecord = ListView_GetNextItem(page.records, -1, LVNI_SELECTED);
    EnableWindow(page.capture, !busy && !page.retiring && hasSample);
    EnableWindow(page.read, !busy && !page.retiring && hasSample);
    EnableWindow(page.cancel, busy && page.cancelled && !page.cancelled->load());
    EnableWindow(page.previous, !busy && !page.retiring && hasRead && page.shown->result.read.checkpoint.ordinal > 1);
    EnableWindow(page.next, !busy && !page.retiring && hasRead);
    EnableWindow(page.fullBytes, !busy && !page.retiring && hasRead && selectedRecord >= 0);
    EnableWindow(page.openSample, hasSample && page.workspace && IsWindow(page.workspace->analysis));
    EnableWindow(page.copy, !page.shownText.empty());
    EnableWindow(page.find, !page.shownText.empty());
    EnableWindow(page.exportText, !page.retiring && !page.shownText.empty() && page.exporter && !page.exporter->running());
    EnableWindow(page.sample, !busy);
    EnableWindow(page.browse, !busy && page.workspace != nullptr);

    // 状态行：进行中或最近结果优先，其次是不可用原因。
    using Kind = Ui::ParameterStatusKind;
    if (busy || !page.lastMessage.empty()) {
        Ui::SetParameterStatus(page.statusLine, page.lastKind, page.lastMessage);
    } else if (!page.workspace) {
        Ui::SetParameterStatus(page.statusLine, Kind::Blocked, L"本页未接入项目，无法采集或读取");
    } else if (!page.workspace->catalog || !page.workspace->catalog->diagnostic.empty()) {
        Ui::SetParameterStatus(page.statusLine, Kind::Blocked, L"请先点“打开项目…”");
    } else if (!hasSample) {
        Ui::SetParameterStatus(page.statusLine, Kind::Blocked, L"该项目还没有采样，请先在“监控与事件”中开始一次监控");
    } else {
        Ui::SetParameterStatus(page.statusLine, Kind::Hint, L"选择目标进程后点“开始采集”，或直接“读取已保存流量”");
    }
}

} // namespace Ksword::Features::BehaviorAnalysis::network_traffic_page

namespace Ksword::Features::BehaviorAnalysis {

HWND CreateNetworkTrafficPage(HWND parent, const RECT& bounds)
{
    return CreateNetworkTrafficPage(parent, bounds, {});
}

HWND CreateNetworkTrafficPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace)
{
    WNDCLASSW type{}; // 幂等登记本页独立原生类。
    type.lpfnWndProc = network_traffic_page::WindowProc;
    type.hInstance = GetModuleHandleW(nullptr);
    type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = network_traffic_page::kClass;
    if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return CreateWindowExW(WS_EX_CONTROLPARENT, type.lpszClassName, L"网络流量", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, &workspace);
}

} // namespace Ksword::Features::BehaviorAnalysis
