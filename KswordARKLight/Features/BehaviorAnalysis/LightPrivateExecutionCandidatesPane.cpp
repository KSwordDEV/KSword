#include "LightPrivateExecutionCandidatesPane.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/TimeFormat.h"
#include <algorithm>
#include <array>
#include <commctrl.h>
#include <limits>
#include <utility>
#include <windowsx.h>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
using Ui::Scale;
constexpr wchar_t kClass[] = L"KswordLight.PrivateExecutionCandidates";
// 控件 ID；kOverlay 为结果遮罩（空态/读取中）。
enum : int { kRead = 58801, kNext, kWhole, kBase, kPages, kPrepare, kColumns, kList, kCopy, kExport, kDetails, kColumnsB, kOverlay };
constexpr UINT_PTR kDisplayTimer = 1;
constexpr UINT kColumnMenu = 58900; // 表头逐列显隐的局部命令范围。
constexpr std::array<const wchar_t*, 9> kColumnNames{
    L"操作", L"目标进程", L"实际起点", L"实际字节", L"新保护",
    L"记录位置", L"来源 / 代次", L"来源序号", L"释放请求"};
constexpr std::array<int, 9> kColumnWidths{100, 200, 140, 90, 150, 130, 240, 100, 100};
struct Pane {
    HWND hwnd = nullptr, hint = nullptr, identity = nullptr; // 页面、说明与当前会话身份。
    HWND baseLabel = nullptr, base = nullptr, baseEcho = nullptr, pagesLabel = nullptr, pages = nullptr, whole = nullptr; // 子范围草稿。
    HWND status = nullptr, read = nullptr, next = nullptr, prepare = nullptr, columns = nullptr, columnsB = nullptr, list = nullptr;
    HWND overlay = nullptr; // 结果遮罩：读取中、尚未读取、没有候选。
    HWND tooltip = nullptr; // 提示窗由本页持有，不借用临时字符串。
    int columnPreset = 0; // 0=A 实际范围、1=B 来源、-1=用户逐列自定义。
    std::array<int, 9> columnWidths{}; // 隐藏前保存真实宽度，切换列组仍保留用户调整。
    HWND details = nullptr, copy = nullptr, exportText = nullptr;
    Ui::ParameterWorkspace parameters;
    LightPrivateExecutionCandidatesPort port;
    LightPrivateExecutionCandidatesContext context;
    std::shared_ptr<const private_execution::PrivateExecutionCandidatesPage> page;
    std::shared_ptr<const private_execution::PrivateExecutionCandidatesPage> draftPage;
    std::shared_ptr<const LightPrivateExecutionCandidatesView> requestedView; // 发起读取时的旧结果；结果变化即读取完成。
    std::wstring pageDirectory, identityText, statusText, detailsText, error, overlayText;
    int draftRow = -1;
    int pageNumber = 0; // 当前显示第几页（读取候选为第 1 页，下一页依次加一）。
    bool awaitingRead = false; // 已提交读取，等待结果。
    bool awaitingNext = false; // 本次读取是“下一页”。
    bool retiring = false, loading = false, preparing = false;
    bool rebuilding = false; // 列表同步通知不能重入刷新并改写尚在重建的行选择。
};
// 输入共享服务的ASCII标识，输出显示文本；不涉及文件编码或系统查询。
std::wstring Wide(std::string_view text) {
    return {text.begin(), text.end()};
}
// 返回当前单选行；-1为未选择，不默认使用第一条调用。
int Selected(const Pane& pane) {
    return ListView_GetNextItem(pane.list, -1, LVNI_SELECTED);
}
// 输入Pane已成功页与选中索引，返回同一页行的只读借用。
const private_execution::PrivateExecutionCandidate* Row(const Pane& pane) {
    const int row = Selected(pane);
    return pane.page && row >= 0 && static_cast<std::size_t>(row) < pane.page->rows.size() ? &pane.page->rows[static_cast<std::size_t>(row)] : nullptr;
}
// 核对显示页与原页最新发布身份；失败旧页仍可读，不能借到新会话。
bool SameSession(const Pane& pane) {
    return pane.page && pane.context.sessionIdentity && pane.context.projectId == pane.page->scope.projectId &&
        pane.context.sampleId == pane.page->scope.sampleId && pane.context.projectDirectory == pane.pageDirectory &&
        pane.context.view && pane.context.view->page == pane.page;
}
// ReadBlockedReason 返回不能读取候选的原因；空串表示可以读取。
std::wstring ReadBlockedReason(const Pane& pane) {
    if (pane.retiring || pane.context.retiring) return L"正在关闭。";
    if (pane.preparing) return L"正在填入范围。";
    if (!pane.context.active) return L"断点页的监视没有运行。";
    if (pane.context.busy) return L"有操作正在进行，请稍候。";
    if (pane.context.projectId.empty() || pane.context.sampleId.empty()) return L"没有打开项目，候选来自项目里保存的 API 记录。";
    if (!pane.context.committedSegments) return L"当前采样还没有保存 API 记录；先在断点页“附加 API 采集”里采集。";
    return {};
}
// 只判定读取入队资格，不执行查询或自动读取。
bool ReadReady(const Pane& pane) {
    return ReadBlockedReason(pane).empty();
}
// SelectBlockedReason 返回不能填入所选候选的原因；空串表示可以。
std::wstring SelectBlockedReason(const Pane& pane) {
    const auto* row = Row(pane);
    if (!ReadReady(pane)) return ReadBlockedReason(pane);
    if (!SameSession(pane)) return L"显示的候选属于之前的监视或采样，只能查看。";
    if (!pane.context.target.attached || !pane.context.nxBinding) return L"需要正在进行的“执行范围内任一页”监视。";
    if (!row) return L"先在列表里选择一行。";
    if (!row->rangeCandidate || !row->strongTarget || !row->origin.record.apiMemoryLifecycle) return L"所选行不能作为执行范围候选。";
    const auto& fields = *row->origin.record.apiMemoryLifecycle; // 释放与解除映射没有可用的实际范围。
    const bool rangeOperation = fields.operation == Ksword::Evidence::ApiMemoryOperation::Allocate ||
        fields.operation == Ksword::Evidence::ApiMemoryOperation::Protect; // 与共享范围准备服务的操作边界一致。
    if (!rangeOperation) return L"只有分配内存或修改保护的调用能作为候选。";
    if (fields.targetPid != pane.context.target.pid || fields.targetCreationFileTime != pane.context.target.creationFileTime) {
        return L"所选调用的目标不是当前调试的进程。";
    }
    return {};
}
// 从纯值快照核对候选和调试目标；最终仍由共享准备服务和监控会话复核。
bool SelectReady(const Pane& pane) {
    return SelectBlockedReason(pane).empty();
}
// 使用当前系统字体测量自然折行高度，供窄窗参数滚动布局使用。
int Height(HWND label, int width) {
    const auto text = Ui::ReadControlText(label);
    const auto dc = ::GetDC(label);
    if (!dc) return Scale(48);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0};
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, prior);
    ::ReleaseDC(label, dc);
    return (std::max)(Scale(20), static_cast<int>(bounds.bottom));
}
// 输入页根尺寸，输出共享参数滚动区、固定动作和独立结果视口几何。
void Layout(Pane& pane) {
    if (!pane.details) return;
    RECT area{};
    ::GetClientRect(pane.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const bool columns = width >= Scale(900);
    const int parameterWidth = columns ? (std::min)(Scale(370), width * 2 / 5) : width;
    const int bodyWidth = (std::max)(1, parameterWidth - ::GetSystemMetrics(SM_CXVSCROLL));
    const auto move = [](HWND child, int x, int y, int w, int h) { ::MoveWindow(child, x, y, (std::max)(1, w), (std::max)(1, h), TRUE); };
    int y = 0;
    for (const HWND label : {pane.hint, pane.identity}) {
        const int height = Height(label, bodyWidth);
        move(label, 0, y, bodyWidth, height);
        y += height + gap;
    }
    const auto field = [&](HWND label, HWND input) {
        const int height = Height(label, bodyWidth);
        move(label, 0, y, bodyWidth, height);
        y += height;
        move(input, 0, y, bodyWidth, row);
        y += row + gap;
    };
    field(pane.baseLabel, pane.base);
    move(pane.baseEcho, 0, y - gap, bodyWidth, Scale(20));
    y += Scale(20) - gap / 2;
    field(pane.pagesLabel, pane.pages);
    move(pane.whole, 0, y, (std::min)(Scale(160), bodyWidth), row);
    y += row + gap;
    const int statusHeight = Height(pane.status, bodyWidth);
    move(pane.status, 0, y, bodyWidth, statusHeight);
    y += statusHeight + gap;
    const std::array actions{pane.read, pane.next, pane.prepare};
    const int actionsHeight = Ui::LayoutParameterActions(actions, 0, 0, parameterWidth, Scale(120), row, gap, false);
    const int available = (std::max)(1, static_cast<int>(area.bottom) - 2 * edge);
    const int parameterHeight = columns ? (std::max)(1, (std::min)(y, available - actionsHeight - gap)) :
        (std::max)(1, (std::min)(y, available / 3));
    pane.parameters.Layout(edge, edge, parameterWidth, parameterHeight, y);
    Ui::LayoutParameterActions(actions, edge, edge + parameterHeight + gap, parameterWidth, Scale(120), row, gap);
    const int resultX = columns ? edge + parameterWidth + gap : edge;
    const int resultY = columns ? edge : edge + parameterHeight + actionsHeight + 2 * gap;
    const int resultWidth = columns ? (std::max)(1, width - parameterWidth - gap) : width;
    const int resultHeight = (std::max)(1, static_cast<int>(area.bottom) - resultY - edge);
    const int segmentWidth = (std::min)(Scale(36), resultWidth / 2);
    move(pane.columns, resultX, resultY, segmentWidth, row);
    move(pane.columnsB, resultX + segmentWidth, resultY, segmentWidth, row); // A/B 紧贴。
    const int flexible = (std::max)(2, resultHeight - 2 * row - 3 * gap);
    const int listHeight = flexible * 3 / 5;
    move(pane.list, resultX, resultY + row + gap, resultWidth, listHeight);
    move(pane.overlay, resultX, resultY + row + gap, resultWidth, listHeight);
    const int toolsY = resultY + row + gap + listHeight + gap;
    move(pane.copy, resultX, toolsY, (std::min)(Scale(96), resultWidth / 2), row);
    move(pane.exportText, resultX + (std::min)(Scale(96), resultWidth / 2) + gap, toolsY, (std::min)(Scale(96), resultWidth / 2), row);
    move(pane.details, resultX, toolsY + row + gap, resultWidth, flexible - listHeight);
}
// 只切换同一份目录的互补列组；输入预设/列宽，输出真实ListView列宽和按钮强调。
void ApplyColumns(Pane& pane) {
    for (std::size_t index = 0; index < kColumnNames.size(); ++index) {
        if (pane.columnPreset >= 0) {
            const bool show = pane.columnPreset == 0 ? index < 5 : index >= 5;
            Ui::SetListViewColumnWidth(pane.list, static_cast<int>(index), show ? pane.columnWidths[index] : 0);
        }
    }
    for (const auto button : {pane.columns, pane.columnsB}) {
        const bool selected = (button == pane.columns && pane.columnPreset == 0) || (button == pane.columnsB && pane.columnPreset == 1);
        ::SetWindowLongPtrW(button, GWLP_USERDATA, static_cast<LONG_PTR>(selected ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default));
        ::InvalidateRect(button, nullptr, TRUE);
    }
}

// 页快照更换时重建最多8行；列配置和选择由本Pane保存，不执行后台读取。
void Rebuild(Pane& pane) {
    pane.rebuilding = true;
    const int selected = Selected(pane);
    Ui::ScopedListViewRedrawLock redraw(pane.list);
    Ui::ClearListViewRows(pane.list);
    if (pane.page) {
        for (const auto& candidate : pane.page->rows) {
            auto cells = LightPrivateExecutionCandidateCells(candidate, false); // A：实际范围。
            const auto source = LightPrivateExecutionCandidateCells(candidate, true); // B：记录来源。
            cells.insert(cells.end(), source.begin(), source.end());
            Ui::InsertListViewTextRow(pane.list, cells);
        }
    }
    if (selected >= 0 && pane.page && static_cast<std::size_t>(selected) < pane.page->rows.size())
        ListView_SetItemState(pane.list, selected, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    pane.rebuilding = false;
}

// 表头菜单只改本地列显隐；选择自定义后两枚预设都取消强调，不冒充A/B。
void ColumnMenu(Pane& pane, POINT point) {
    std::vector<Ui::PopupMenuItem> items; // 所有真实列的并行菜单，最多9项。
    int visible = 0;
    for (int index = 0; index < static_cast<int>(kColumnNames.size()); ++index) {
        if (ListView_GetColumnWidth(pane.list, index) > 0) ++visible;
    }
    for (int index = 0; index < static_cast<int>(kColumnNames.size()); ++index) {
        const bool shown = ListView_GetColumnWidth(pane.list, index) > 0;
        items.push_back({kColumnMenu + static_cast<UINT>(index), kColumnNames[static_cast<std::size_t>(index)], false, !shown || visible > 1, shown});
    }
    const HMENU menu = Ui::BuildPopupMenu(items); // 借用原生菜单创建与Track入口。
    if (!menu) return;
    MENUINFO surface{sizeof(surface)}; // 明确不透明主题底色，菜单文字状态由本Pane绘制。
    surface.fMask = MIM_BACKGROUND;
    surface.hbrBack = Ui::AppTheme().panelBrush();
    ::SetMenuInfo(menu, &surface);
    for (UINT index = 0; index < static_cast<UINT>(items.size()); ++index) {
        MENUITEMINFOW item{sizeof(item)};
        item.fMask = MIIM_FTYPE;
        item.fType = MFT_OWNERDRAW;
        ::SetMenuItemInfoW(menu, index, TRUE, &item);
    }
    const UINT command = Ui::TrackPopupMenuForCommand(pane.hwnd, menu, point);
    ::DestroyMenu(menu);
    if (command < kColumnMenu || command >= kColumnMenu + kColumnNames.size()) return;
    const int index = static_cast<int>(command - kColumnMenu);
    const int width = ListView_GetColumnWidth(pane.list, index);
    if (width > 0 && visible <= 1) return;
    if (width > 0) pane.columnWidths[static_cast<std::size_t>(index)] = width;
    Ui::SetListViewColumnWidth(pane.list, index, width > 0 ? 0 : pane.columnWidths[static_cast<std::size_t>(index)]);
    pane.columnPreset = -1;
    ApplyColumns(pane);
}

// 仅绘制本菜单的既有文字，正常、选中和禁用状态各自采用明确主题颜色。
void DrawColumnMenu(const DRAWITEMSTRUCT& item) {
    if (item.itemID < kColumnMenu || item.itemID >= kColumnMenu + kColumnNames.size()) return;
    const bool selected = (item.itemState & ODS_SELECTED) != 0;
    const bool disabled = (item.itemState & (ODS_DISABLED | ODS_GRAYED)) != 0;
    const auto& theme = Ui::AppTheme();
    ::FillRect(item.hDC, &item.rcItem, selected && !disabled ? theme.accentBrush() : theme.panelBrush());
    const auto color = disabled ? theme.mutedTextColor : selected ? theme.dangerTextColor : theme.textColor;
    const std::wstring label = std::wstring((item.itemState & ODS_CHECKED) ? L"✓  " : L"    ") + kColumnNames[item.itemID - kColumnMenu];
    Ui::DrawTextLine(item.hDC, label, item.rcItem, color, Ui::SystemUIFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

// UpdateOverlay 按读取状态显示遮罩：读取中转圈；没读过、没有记录或没有候选时显示空态与出路。
void UpdateOverlay(Pane& pane) {
    std::wstring key; // key 用途：当前遮罩状态的签名，状态不变时不重设。
    if (pane.awaitingRead) {
        key = L"loading";
        if (key != pane.overlayText) Ui::SetLoadingOverlay(pane.overlay, true, L"正在读取私有范围候选…");
    } else if (pane.page && !pane.page->rows.empty()) {
        key = L"hidden";
        if (key != pane.overlayText) Ui::SetLoadingOverlay(pane.overlay, false);
    } else {
        Ui::OverlayEmptyState empty;
        if (pane.page) {
            empty.message = L"没有找到分配内存或修改保护的记录";
            empty.detail = L"当前采样的 API 记录里没有可作为执行范围的调用。";
        } else if (!pane.context.committedSegments) {
            empty.message = L"还没有可读取的 API 记录";
            empty.detail = L"先在断点页“附加 API 采集”里采集，再回来读取候选。";
        } else {
            empty.message = L"还没有读取候选";
            empty.detail = L"读取当前采样里已保存的全部 API 记录。";
            if (ReadReady(pane)) empty.actions = {{kRead, L"读取候选", L"读取当前采样已保存的全部 API 记录"}};
        }
        key = empty.message + (empty.actions.empty() ? L"" : L"+");
        if (key != pane.overlayText) Ui::ShowLoadingOverlayEmptyState(pane.overlay, empty);
    }
    pane.overlayText = std::move(key);
}

// 消费原页发布值，只更新变化文字和资格；失败不替换成功目录。
void Refresh(Pane& pane) {
    if (pane.rebuilding || !pane.port.read || !pane.details) return;
    pane.context = pane.port.read(); // 原页已发布纯值，不读盘、不查询目标。
    std::wstring identity = L"项目：" + (pane.context.projectDirectory.empty() ? std::wstring(L"未打开") : pane.context.projectDirectory) +
        L"\r\n调试目标：PID " + std::to_wstring(pane.context.target.pid) + L" · " +
        Ui::FormatStartedAt(pane.context.target.creationFileTime);
    if (pane.awaitingRead && (pane.context.view != pane.requestedView || (!pane.context.busy && pane.context.view == pane.requestedView &&
        pane.context.diagnostic.empty()))) {
        pane.awaitingRead = false; // 结果已发布，或后台空闲且没有在途说明。
    }
    if (pane.context.view && pane.context.view->page && pane.page != pane.context.view->page) {
        pane.page = pane.context.view->page;
        pane.pageDirectory = pane.context.view->pageProjectDirectory;
        pane.pageNumber = pane.awaitingNext ? pane.pageNumber + 1 : 1; // “下一页”加一，重新读取从第 1 页开始。
        pane.awaitingNext = false;
        pane.draftPage.reset();
        pane.draftRow = -1;
        pane.rebuilding = true;
        Ui::ClearListViewRows(pane.list); // 页身份变化后不按旧行号自动选中新页对象。
        pane.rebuilding = false;
        Rebuild(pane); // 每次完整成功页才换表，不以失败空表替换旧结果。
    }
    std::wstring status;
    if (!pane.context.diagnostic.empty()) status += pane.context.diagnostic + L"\r\n";
    if (const auto& view = pane.context.view; view && !view->result) {
        status += L"最近一次读取失败，下面保留之前的结果；可以重新读取（" +
            Wide(Ksword::BehaviorAnalysis::ProjectErrorName(view->result.error)) + L" / " + Wide(view->result.detail) +
            L"，Win32 " + std::to_wstring(view->result.nativeError) + L"）\r\n";
    }
    if (pane.page) {
        status += L"第 " + std::to_wstring((std::max)(1, pane.pageNumber)) + L" 页 · 本页 " + std::to_wstring(pane.page->rows.size()) +
            L" 条 · 读取到第 " + std::to_wstring(pane.page->throughOrdinal) + L" 段";
        status += L"\r\n内存操作 " + std::to_wstring(pane.page->lifecycleCount) + L" 条，其中候选 " +
            std::to_wstring(pane.page->rangeCandidateCount) + L" 条、释放请求 " + std::to_wstring(pane.page->freeRequestCount) + L" 条";
        if (pane.page->malformedLifecycleCount || pane.page->legacyLifecycleCount) {
            status += L"\r\n另有 " + std::to_wstring(pane.page->malformedLifecycleCount) + L" 条记录损坏、" +
                std::to_wstring(pane.page->legacyLifecycleCount) + L" 条是旧格式，未列出";
        }
        if (!SameSession(pane)) status += L"\r\n显示的候选属于之前的监视或采样，只能查看。";
    }
    const auto selectReason = SelectBlockedReason(pane);
    if (pane.page && !selectReason.empty()) status += L"\r\n不能填入：" + selectReason;
    else if (pane.page && (pane.draftPage != pane.page || pane.draftRow != Selected(pane))) status += L"\r\n点“使用整段”或修改起点、页数后再填入。";
    if (!pane.error.empty()) status += L"\r\n" + pane.error;
    bool relayout = false;
    if (identity != pane.identityText) {
        pane.identityText = std::move(identity);
        ::SetWindowTextW(pane.identity, pane.identityText.c_str());
        relayout = true;
    }
    if (status != pane.statusText) {
        pane.statusText = std::move(status);
        ::SetWindowTextW(pane.status, pane.statusText.c_str());
        relayout = true;
    }
    std::wstring details;
    if (const auto* row = Row(pane)) details = FormatLightPrivateExecutionCandidate(*row);
    else details = pane.page ? L"在上面的列表里选择一行，查看它的范围、保护和记录位置。" : L"还没有读取候选。";
    if (pane.page) {
        details += L"\r\n\r\n技术信息\r\n项目 / 采样：" + Wide(pane.page->scope.projectId) + L" / " + Wide(pane.page->scope.sampleId) +
            L"\r\n目录：" + pane.pageDirectory + L"\r\n快照标识：" + Wide(pane.page->snapshot) +
            L"\r\n下一页位置：" + (pane.page->nextAfter ? L"第 " + std::to_wstring(pane.page->nextAfter->segmentOrdinal) + L" 段第 " +
            std::to_wstring(pane.page->nextAfter->sequence) + L" 条" : std::wstring(L"无（已是最后一页）"));
    }
    if (details != pane.detailsText) {
        pane.detailsText = std::move(details);
        ::SetWindowTextW(pane.details, pane.detailsText.c_str());
    }
    const bool readReady = ReadReady(pane) && !pane.awaitingRead;
    ::EnableWindow(pane.read, readReady);
    ::EnableWindow(pane.next, readReady && SameSession(pane) && pane.page->nextAfter.has_value());
    const auto* selected = Row(pane);
    ::EnableWindow(pane.whole, SelectReady(pane) && selected && selected->wholeRangeDraft.has_value());
    ::EnableWindow(pane.base, !pane.preparing && !pane.retiring && selected && selected->rangeCandidate);
    ::EnableWindow(pane.pages, !pane.preparing && !pane.retiring && selected && selected->rangeCandidate);
    ::EnableWindow(pane.prepare, SelectReady(pane) && pane.draftPage == pane.page && pane.draftRow == Selected(pane));
    UpdateOverlay(pane);
    if (relayout) Layout(pane);
}
// 点击读取或下一页时冻结会话身份与快照，交给后台后立即返回。
void Read(Pane& pane, bool next) {
    const auto frozen = pane.context; // 用户看到的会话与目录；刷新后不能换成后来的会话再发请求。
    const auto page = pane.page;
    if (!ReadReady(pane) || !pane.port.request) return;
    LightPrivateExecutionCandidatesRequest request;
    request.projectId = frozen.projectId;
    request.sampleId = frozen.sampleId;
    if (next) {
        if (!SameSession(pane) || !page->nextAfter) return;
        request.throughOrdinal = page->throughOrdinal; // 下一页沿用同一次读取的范围。
        request.after = page->nextAfter;
        request.expectedSnapshot = page->snapshot;
    } else {
        request.throughOrdinal = frozen.committedSegments; // 默认读取当前采样已提交的全部段。
    }
    const bool accepted = pane.port.request(frozen.sessionIdentity, request);
    pane.error = accepted ? L"" : L"没有读取：监视或采样已变化、正在进行其它操作或正在关闭，请稍后重试。";
    if (accepted) {
        pane.awaitingRead = true;
        pane.awaitingNext = next;
        pane.requestedView = frozen.view;
    }
    Refresh(pane);
}
// 采用共享服务给出的合法整段；只填本页草稿，不改变目标。
void Whole(Pane& pane) {
    const auto* row = Row(pane);
    if (!SelectReady(pane) || !row || !row->wholeRangeDraft) return;
    const auto& draft = *row->wholeRangeDraft;
    pane.loading = true;
    ::SetWindowTextW(pane.base, PrivateCandidateHex(draft.address).c_str());
    ::SetWindowTextW(pane.pages, std::to_wstring(draft.bytes / 4096).c_str());
    pane.loading = false;
    Ui::AddressParseOptions options;
    options.fieldName = L"子范围起点";
    Ui::UpdateAddressEcho(pane.base, pane.baseEcho, options);
    pane.draftPage = pane.page;
    pane.draftRow = Selected(pane);
    pane.error.clear();
    Refresh(pane);
}
// 用户点“填入纳入范围”时由共享服务核验子范围，再交断点页确认替换并再次核对身份。
void Prepare(Pane& pane) {
    const auto* row = Row(pane);
    if (!SelectReady(pane) || !row || pane.draftPage != pane.page || pane.draftRow != Selected(pane) || !pane.port.prepare) return;
    std::uint64_t base = 0;
    std::uint64_t pages = 0; // 十进制页数；先确认乘法不溢出再算字节数。
    Ui::AddressParseOptions addressOptions;
    addressOptions.fieldName = L"子范围起点";
    Ui::CountParseOptions countOptions;
    countOptions.fieldName = L"页数";
    countOptions.maximum = (std::numeric_limits<std::uint64_t>::max)() / 4096;
    countOptions.allowHexPrefix = false;
    if (!Ui::ParseAddressText(Ui::ReadControlText(pane.base), base, &pane.error, addressOptions) ||
        !Ui::ParseDecimalCount(Ui::ReadControlText(pane.pages), pages, &pane.error, countOptions)) {
        Refresh(pane);
        return;
    }
    const auto bytes = pages * 4096; // 上方已确认乘法不溢出；共享服务核对范围是否在实际输出内。
    private_execution::PrivateExecutionRangeDraft draft;
    const auto status = private_execution::PreparePrivateExecutionRangeDraft(*row, base, bytes, draft);
    if (!status) {
        pane.error = L"子范围必须完整落在所选调用的实际范围内，并按 4 KiB 对齐（" + Wide(status.detail) + L"）";
        Refresh(pane);
        return;
    }
    const LightPrivateExecutionCandidateSelection selection{pane.context.sessionIdentity, pane.page, static_cast<std::size_t>(Selected(pane)), base, bytes};
    pane.preparing = true;
    Refresh(pane);
    const bool accepted = pane.port.prepare(selection); // 断点页负责确认替换和再次核对，不自动纳入。
    pane.preparing = false;
    pane.error = accepted ? L"已填入断点页的“纳入执行范围”；目标完整停下时点“纳入执行范围”。"
        : L"没有填入：你取消了替换，或调试目标、项目、采样已变化。";
    Refresh(pane);
}
// 保留本页Tab遍历和按钮Enter语义，滚动参数区揭示真实焦点控件。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto& pane = *reinterpret_cast<Pane*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const std::array order{pane.base, pane.pages, pane.whole, pane.read, pane.next, pane.prepare, pane.columns, pane.columnsB, pane.list, pane.copy, pane.exportText, pane.details};
        const int count = static_cast<int>(order.size()), direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        int at = static_cast<int>(std::find(order.begin(), order.end(), hwnd) - order.begin());
        for (int i = 0; i < count; ++i) {
            at = (at + direction + count) % count;
            if (::IsWindowEnabled(order[static_cast<std::size_t>(at)])) {
                pane.parameters.Reveal(order[static_cast<std::size_t>(at)]);
                ::SetFocus(order[static_cast<std::size_t>(at)]);
                break;
            }
        }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && (hwnd == pane.read || hwnd == pane.next || hwnd == pane.prepare ||
        hwnd == pane.whole || hwnd == pane.copy || hwnd == pane.exportText || hwnd == pane.columns || hwnd == pane.columnsB)) {
        if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || wp == L'\r')) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}
// 创建共享布局及原生文本视口；纯 Win32 Light 不依赖 Qt CodeEditorWidget。
bool Create(Pane& pane) {
    if (!pane.parameters.Create(pane.hwnd)) return false;
    const HWND body = pane.parameters.Body();
    pane.hint = Ui::CreateText(body, 0, L"列出当前采样里分配内存或修改保护的调用；选中一行可把范围填入断点页的“纳入执行范围”。", 0, 0, 1, 1);
    pane.identity = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    pane.status = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    pane.baseLabel = Ui::CreateText(body, 0, L"子范围起点（十六进制）", 0, 0, 1, 1);
    pane.pagesLabel = Ui::CreateText(body, 0, L"页数（每页 4 KiB）", 0, 0, 1, 1);
    pane.baseEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    pane.pages = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_NUMBER,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPages)), ::GetModuleHandleW(nullptr), nullptr);
    pane.base = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBase)), ::GetModuleHandleW(nullptr), nullptr);
    pane.whole = Ui::CreateButton(body, kWhole, L"使用整段", 0, 0, 1, 1);
    pane.read = Ui::CreateButton(pane.hwnd, kRead, L"读取候选", 0, 0, 1, 1);
    pane.next = Ui::CreateButton(pane.hwnd, kNext, L"下一页", 0, 0, 1, 1);
    pane.prepare = Ui::CreateButton(pane.hwnd, kPrepare, L"填入纳入范围", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    pane.columns = Ui::CreateButton(pane.hwnd, kColumns, L"A", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    pane.columnsB = Ui::CreateButton(pane.hwnd, kColumnsB, L"B", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    pane.list = Ui::CreateReportListView(pane.hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL);
    pane.overlay = Ui::CreateLoadingOverlay(pane.hwnd, kOverlay, RECT{0, 0, 1, 1});
    pane.copy = Ui::CreateButton(pane.hwnd, kCopy, L"复制详情", 0, 0, 1, 1);
    pane.exportText = Ui::CreateButton(pane.hwnd, kExport, L"导出详情", 0, 0, 1, 1);
    pane.details = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
        0, 0, 1, 1, pane.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kDetails)), ::GetModuleHandleW(nullptr), nullptr);
    for (const HWND control : {pane.hint, pane.identity, pane.status, pane.baseLabel, pane.pagesLabel, pane.baseEcho}) {
        if (!control) return false;
        const auto style = ::GetWindowLongPtrW(control, GWL_STYLE);
        ::SetWindowLongPtrW(control, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    if (!pane.overlay) return false;
    ::SetWindowPos(pane.overlay, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); // 遮罩盖在列表之上。
    for (const HWND control : {pane.pages, pane.base, pane.whole, pane.read, pane.next, pane.prepare,
        pane.columns, pane.columnsB, pane.list, pane.copy, pane.exportText, pane.details})
        if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&pane))) return false;
    // 所有列只创建一次，A/B 各自精简；表格操作条为 None，业务动作在固定动作区。
    for (int index = 0; index < static_cast<int>(kColumnNames.size()); ++index) {
        const auto slot = static_cast<std::size_t>(index);
        pane.columnWidths[slot] = Scale(kColumnWidths[slot]);
        if (!Ui::AddListViewColumn(pane.list, {index, pane.columnWidths[slot], LVCFMT_LEFT, kColumnNames[slot]})) return false;
    }
    ApplyColumns(pane);
    ListView_SetBkColor(pane.list, Ui::AppTheme().panelColor);
    ListView_SetTextBkColor(pane.list, Ui::AppTheme().panelColor);
    ListView_SetTextColor(pane.list, Ui::AppTheme().textColor);
    pane.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, pane.hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (!pane.tooltip) return false;
    const auto tip = [&](HWND control, const wchar_t* text) {
        TOOLINFOW tool{sizeof(tool)};
        tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        tool.hwnd = pane.hwnd;
        tool.uId = reinterpret_cast<UINT_PTR>(control);
        tool.lpszText = const_cast<wchar_t*>(text);
        ::SendMessageW(pane.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    };
    tip(pane.read, L"读取当前采样已保存的全部 API 记录，列出前 8 条候选；失败时保留之前的结果。");
    tip(pane.next, L"读取同一批记录的后 8 条候选。");
    tip(pane.whole, L"把所选调用的整段实际范围填入起点和页数（要求按 4 KiB 对齐）。");
    tip(pane.prepare, L"把起点和页数填入断点页的“纳入执行范围”；不会暂停、继续或纳入。");
    tip(pane.columns, L"A：实际范围（操作、目标进程、起点、字节、保护）。表头右键可逐列选择。");
    tip(pane.columnsB, L"B：记录来源（位置、来源、序号、释放请求）。自定义列后 A/B 都不高亮。");
    tip(pane.copy, L"复制所选候选的完整详情。");
    tip(pane.exportText, L"把所选候选的完整详情保存为文本文件。");
    tip(pane.base, L"子范围起点，十六进制，必须在所选调用的实际范围内并按 4 KiB 对齐。");
    tip(pane.pages, L"子范围页数，十进制，每页 4 KiB。");
    ::SendMessageW(pane.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    ::SendMessageW(pane.details, EM_SETLIMITTEXT, 0, 0);
    ::SendMessageW(pane.base, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十六进制，按 4 KiB 对齐"));
    Ui::AttachTextFindSupport(pane.details);
    Ui::SetWindowFontRecursive(pane.hwnd);
    Rebuild(pane);
    Refresh(pane);
    Layout(pane);
    return true;
}
// 页窗口分派本地交互与显示刷新；销毁只回收Pane资源，调试会话仍归断点页。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* pane = reinterpret_cast<Pane*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto owned = std::make_unique<Pane>();
        owned->hwnd = hwnd;
        owned->port = *static_cast<LightPrivateExecutionCandidatesPort*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        pane = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(pane));
    }
    if (!pane) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: return Create(*pane) ? 0 : -1;
    case WM_SIZE: Layout(*pane); return 0;
    case WM_SHOWWINDOW:
        if (wp) {
            Refresh(*pane);
            ::SetTimer(hwnd, kDisplayTimer, 200, nullptr);
        } else {
            ::KillTimer(hwnd, kDisplayTimer);
        }
        return 0;
    case WM_TIMER: if (wp == kDisplayTimer) { Refresh(*pane); return 0; } break;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<NMHDR*>(lp);
        if (notice->hwndFrom == pane->list && notice->code == LVN_ITEMCHANGED) { Refresh(*pane); return 0; }
        break;
    }
    case WM_CONTEXTMENU: {
        const auto source = reinterpret_cast<HWND>(wp);
        if (source != pane->list && source != ListView_GetHeader(pane->list)) break;
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        if (point.x == -1 && point.y == -1) {
            point = {0, Scale(28)};
            ::ClientToScreen(pane->list, &point);
        }
        ColumnMenu(*pane, point);
        return 0;
    }
    case WM_MEASUREITEM: {
        auto& item = *reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (item.CtlType == ODT_MENU) {
            item.itemWidth = static_cast<UINT>(Scale(250));
            item.itemHeight = static_cast<UINT>(Scale(28));
            return TRUE;
        }
        break;
    }
    case WM_DRAWITEM: {
        const auto& item = *reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        if (item.CtlType == ODT_MENU) {
            DrawColumnMenu(item);
            return TRUE;
        }
        if (item.CtlType == ODT_BUTTON) {
            Ui::DrawThemedButton(item);
            return TRUE;
        }
        break;
    }
    case WM_COMMAND:
        if (!pane->loading && ((LOWORD(wp) == kBase || LOWORD(wp) == kPages) && HIWORD(wp) == EN_CHANGE)) {
            if (LOWORD(wp) == kBase) {
                Ui::AddressParseOptions options;
                options.fieldName = L"子范围起点";
                Ui::UpdateAddressEcho(pane->base, pane->baseEcho, options);
            }
            pane->draftPage = pane->page;
            pane->draftRow = Selected(*pane);
            pane->error.clear();
            Refresh(*pane);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !pane->retiring) {
            switch (LOWORD(wp)) {
            case kColumns:
            case kColumnsB:
                for (int index = 0; index < static_cast<int>(kColumnNames.size()); ++index) {
                    const int width = ListView_GetColumnWidth(pane->list, index);
                    if (width > 0) pane->columnWidths[static_cast<std::size_t>(index)] = width;
                }
                pane->columnPreset = LOWORD(wp) == kColumns ? 0 : 1;
                ApplyColumns(*pane);
                return 0;
            case kRead: Read(*pane, false); return 0;
            case kNext: Read(*pane, true); return 0;
            case kWhole: Whole(*pane); return 0;
            case kPrepare: Prepare(*pane); return 0;
            case kCopy:
                pane->error = Ui::CopyTextToClipboard(hwnd, pane->detailsText, L"私有范围候选详情") ? L"" : L"复制失败，请重试。";
                Refresh(*pane);
                return 0;
            case kExport: {
                std::wstring error;
                if (Ui::SaveUtf8TextFileWithDialog(hwnd, L"private-execution-candidate.txt", L"导出候选详情", L"文本文件 (*.txt)\0*.txt\0", L"txt", pane->detailsText, &error) == Ui::SaveTextFileResult::Failed)
                    pane->error = L"导出失败：" + error;
                Refresh(*pane);
                return 0;
            }
            default: break;
            }
        }
        break;
    case Ui::kBeginNativeRetirementMessage: pane->retiring = true; Refresh(*pane); return 0;
    case Ui::kCancelNativeRetirementMessage: pane->retiring = false; Refresh(*pane); return 0;
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        const bool muted = child == pane->baseEcho || child == pane->hint;
        if (const auto brush = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), child, Ui::AppTheme().windowBrush(),
            muted ? Ui::AppTheme().mutedTextColor : Ui::AppTheme().textColor)) return brush;
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY:
        ::KillTimer(hwnd, kDisplayTimer);
        if (pane->tooltip) ::DestroyWindow(pane->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete pane;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}
// 结果区页签首次切换时创建：输入父窗、尺寸和纯界面端口，输出新窗口。
HWND CreateLightPrivateExecutionCandidatesPane(HWND parent, const RECT& bounds, LightPrivateExecutionCandidatesPort port) {
    WNDCLASSW type{};
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"私有范围候选", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, type.hInstance, &port);
}
} // namespace Ksword::Features::BehaviorAnalysis
