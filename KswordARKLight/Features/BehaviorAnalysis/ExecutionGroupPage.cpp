// 执行组页的窗口模块：窗口过程、键盘导航、A/B 列组按钮绘制、工厂与证据草稿入口。
// 原生集合与调试 owner 属于会话 worker；页面只保存纯值快照。

#include "ExecutionGroupPage.h"
#include "ExecutionGroupPageState.h"
#include "BehaviorAnalysisPage.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/Theme.h"
#include "../../Ui/WorkspaceHost.h"
#include <algorithm>
#include <cwchar>
#include <memory>
#include <windowsx.h>

namespace Ksword::Features::BehaviorAnalysis {
namespace execution_group_page {
namespace {
constexpr wchar_t kClass[] = L"KswordARKLight.ExecutionGroup"; // 页根窗口类名。
constexpr UINT_PTR kDisplayTimer = 1; // 显示刷新计时器（只复制本地快照）。

// TODO(L2)：行为分析工作区的页签控件编号与“执行组”页签编号，由 L2 在 CreateWorkspace 中确定后替换。
// 目前页签控件沿用 DataWatchPage.cpp 的 kWorkspaceTabs（58400）；执行组页签编号为占位值。
constexpr int kWorkspaceTabControlId = 58400; // 工作区页签控件编号。
constexpr int kExecutionGroupTabId = 6; // “执行组”页签编号（占位，待 L2 提供）。

// 键盘 Tab 顺序：参数 → 固定动作 → 结果区。
std::vector<HWND> Navigation(const Page& page)
{
    std::vector<HWND> controls{page.siteMode, page.picker}; // 先类型与进程。
    for (std::size_t i = 0; i < FieldCount; ++i) {
        controls.push_back(page.inputs[i]);
        if (i == Module) {
            controls.push_back(page.moduleBrowse);
            controls.push_back(page.moduleFromProcess);
        }
        if (i == ImageSha256) controls.push_back(page.readHash);
    }
    for (const auto control : {page.add, page.remove, page.loadDraft, page.projectDirectory, page.useProject,
        page.openProject, page.autoSaveExecution, page.holdPeersOnHit, page.apiPicker, page.apiInputs[2],
        page.memoryInputs[0], page.memoryInputs[1], page.authorized,
        page.start, page.appendMembers, page.query, page.close, page.pauseAll, page.pauseSelected, page.continueAll,
        page.continueSelected, page.stepInto, page.stepOver, page.stepOut, page.cancelStep, page.addRange,
        page.saveExecution, page.captureApi, page.readMemory, page.saveMemory,
        page.columnA, page.columnB, page.textMode, page.copy, page.exportText, page.members, page.text}) controls.push_back(control);
    return controls;
}

// 绘制 A/B 列组按钮：当前预设用主题强调色，自定义时两个都不着色。
// 调用：DrawColumnButton(page, item)；无返回值。
void DrawColumnButton(const Page& page, const DRAWITEMSTRUCT& item)
{
    const auto& theme = Ui::AppTheme();
    const bool active = (item.CtlID == static_cast<UINT>(kColumnA) && page.preset_ == ColumnPreset::A) ||
        (item.CtlID == static_cast<UINT>(kColumnB) && page.preset_ == ColumnPreset::B); // 是否为当前预设。
    RECT rect = item.rcItem; // 按钮区域。
    ::FillRect(item.hDC, &rect, active ? theme.accentBrush() : theme.panelBrush());
    const HBRUSH border = ::CreateSolidBrush(theme.borderColor); // 细边框区分两个紧贴的按钮。
    ::FrameRect(item.hDC, &rect, border);
    ::DeleteObject(border);
    const wchar_t* text = item.CtlID == static_cast<UINT>(kColumnA) ? L"A" : L"B";
    const COLORREF color = (item.itemState & ODS_DISABLED) ? theme.mutedTextColor :
        active ? theme.accentTextColor() : theme.textColor;
    Ui::DrawTextLine(item.hDC, text, rect, color, Ui::SystemUIFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if ((item.itemState & ODS_FOCUS) && !(item.itemState & ODS_NOFOCUSRECT)) {
        RECT focus = rect; // 键盘焦点框。
        ::InflateRect(&focus, -3, -3);
        ::DrawFocusRect(item.hDC, &focus);
    }
}

// 处理输入回显与字段显隐：地址、长度、读取范围与导出名变化时调用。
// 调用：HandleEdit(page, id)；无返回值。
void HandleEdit(Page& page, int id)
{
    if (id == kAddress || id == kExport) {
        Ui::AddressParseOptions options; // 地址回显。
        options.fieldName = ::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) == 1 ? L"映像页起点" : L"私有地址";
        if (id == kAddress) Ui::UpdateAddressEcho(page.inputs[Address], page.addressEcho, options);
        const bool imageMode = ::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) == 1; // 映像页写入监视。
        const bool image = !imageMode && InputText(page.inputs[Address]).empty(); // 模块站点。
        const bool shown = (::GetWindowLongPtrW(page.inputs[ImageSha256], GWL_STYLE) & WS_VISIBLE) != 0;
        const bool definition = image && InputText(page.inputs[Export]).empty();
        const bool definitionShown = (::GetWindowLongPtrW(page.inputs[DefinitionId], GWL_STYLE) & WS_VISIBLE) != 0;
        if (image != shown || definition != definitionShown) Layout(page); // 只在显隐变化时重排。
    } else if (id == kRange) {
        Ui::CountParseOptions options; // 长度回显，允许 0（单地址）。
        options.fieldName = L"范围长度";
        options.minimum = 0;
        Ui::UpdateCountEcho(page.inputs[Range], page.rangeEcho, options);
    } else if (id == kMemoryAddress) {
        Ui::AddressParseOptions options; // 读取起点回显。
        options.fieldName = L"读取起点";
        Ui::UpdateAddressEcho(page.memoryInputs[0], page.memoryEchoes[0], options);
    } else if (id == kMemoryBytes) {
        Ui::CountParseOptions options; // 读取长度回显。
        options.fieldName = L"读取长度";
        options.maximum = 256 * 1024;
        Ui::UpdateCountEcho(page.memoryInputs[1], page.memoryEchoes[1], options);
    }
}

// 接收证据草稿：只在未启动时加入下一轮草稿，不覆盖表单。
// 调用：AcceptEvidenceDraft(page, draft)；返回是否加入。
bool AcceptEvidenceDraft(Page& page, const Ksword::Evidence::NativeExecutionSiteDraft* draft)
{
    const auto state = page.session.ReadStatus(); // 只读已发布状态，不发原生查询。
    if (!draft || page.retiring || !state.canStart || state.busy || state.active || state.closing ||
        std::any_of(page.sites.begin(), page.sites.end(), [&](const auto& site) { return site.pid == draft->pid; })) {
        return false;
    }
    execution_native::ExecutionGroupSite site; // 纯参数站点，不继承历史授权、停点或 owner。
    site.pid = draft->pid;
    site.creationFileTime = draft->creationFileTime;
    site.address = draft->address;
    site.rangeBytes = draft->rangeBytes;
    std::erase_if(page.evidenceDrafts, [&](const auto& origin) { // 删除已不在草稿中的旧来源。
        return std::none_of(page.sites.begin(), page.sites.end(), [&](const auto& existing) {
            return existing.pid == origin.pid && existing.creationFileTime == origin.creationFileTime &&
                existing.address == origin.address && existing.rangeBytes == origin.rangeBytes;
        });
    });
    page.sites.push_back(std::move(site));
    page.evidenceDrafts.push_back(*draft);
    RefreshDraft(page);
    page.error.clear();
    Refresh(page);
    return true;
}

LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto state = std::make_unique<Page>(); // 页面状态随窗口销毁。
        state->hwnd = hwnd;
        const auto* workspace = static_cast<const std::shared_ptr<BehaviorAnalysisWorkspace>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (workspace) state->workspace = *workspace;
        page = state.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        page->hashTask = std::make_unique<Ui::AsyncSnapshotTask<std::wstring>>(hwnd, kHashCompleted);
        if (!CreateControls(*page)) return -1;
        const auto error = page->session.StartWorker(); // 失败时页内显示原因，可点“重试后台会话”。
        if (error) page->error = L"后台会话未启动，可点“重试后台会话”（错误 " + std::to_wstring(error) + L"）";
        if (!::SetTimer(hwnd, kDisplayTimer, 250, nullptr)) return -1;
        HandleEdit(*page, kMemoryBytes);
        RefreshProjectChoices(*page);
        Refresh(*page);
        return 0;
    }
    case WM_SIZE:
        Layout(*page);
        return 0;
    case WM_TIMER:
        if (wp == kDisplayTimer && ::IsWindowVisible(hwnd)) {
            RefreshProjectChoices(*page); // 只比较项目目录指针，换了项目才重填。
            const auto snapshot = page->session.ReadStatus();
            if (snapshot.revision != page->shown.revision || snapshot.busy != page->shown.busy ||
                snapshot.closing != page->shown.closing || snapshot.active != page->shown.active ||
                snapshot.canStart != page->shown.canStart) Refresh(*page);
        }
        return 0;
    case kHashCompleted:
        if (page->hashTask) page->hashTask->consume(hwnd, wp, lp);
        return 0;
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        page->session.BeginRetirement();
        Refresh(*page);
        return page->session.Ready() ? TRUE : FALSE;
    case Ui::kPollNativeRetirementMessage:
        return page->session.Ready() ? TRUE : FALSE;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        page->session.CancelRetirement();
        Refresh(*page);
        return TRUE;
    case kEvidenceDraft:
        return AcceptEvidenceDraft(*page, reinterpret_cast<const Ksword::Evidence::NativeExecutionSiteDraft*>(lp)) ? TRUE : FALSE;
    case WM_COMMAND: {
        const int id = LOWORD(wp), code = HIWORD(wp); // 控件编号与通知码。
        if (code == EN_CHANGE && (id == kAddress || id == kExport || id == kRange || id == kMemoryAddress || id == kMemoryBytes)) {
            HandleEdit(*page, id);
        } else if ((id == kColumnA || id == kColumnB) && code == BN_CLICKED) {
            ApplyColumnPreset(*page, id == kColumnA ? ColumnPreset::A : ColumnPreset::B);
            Refresh(*page);
        } else if (id == kTextMode && code == CBN_SELCHANGE) {
            Layout(*page); // 摘要与技术信息切换显示控件。
            RefreshText(*page);
        } else if (id == kSiteMode && code == CBN_SELCHANGE) {
            Layout(*page); // 只改变可见参数，不覆盖草稿或当前执行组。
            Refresh(*page);
        } else if (id == kHelp && code == Ui::kParameterFoldToggled) {
            Layout(*page);
        } else if (id == kPid && code == Ui::kProcessPickerSelectionChanged) {
            Refresh(*page);
        } else if (((id == kAuthorized || id == kAutoSaveExecution || id == kOpenProject) && code == BN_CLICKED) ||
            (id == kProjectDirectory && code == EN_CHANGE)) {
            Refresh(*page); // 启动资格取当前草稿，立即更新状态行。
        } else if (code == BN_CLICKED && id == kModuleBrowse) {
            BrowseModuleFile(*page);
            Layout(*page);
        } else if (code == BN_CLICKED && id == kModuleFromProcess) {
            ChooseModuleFromProcess(*page);
        } else if (code == BN_CLICKED && id == kReadHash) {
            ReadModuleHash(*page);
        } else if (code == BN_CLICKED && id == kUseProject) {
            UseCurrentProject(*page);
        } else if (code == BN_CLICKED && (id == kAdd || id == kRemove || id == kLoadDraft ||
            id == kStart || id == kAppendMembers || id == kQuery || id == kPauseAll || id == kPauseSelected || id == kContinueAll ||
            id == kContinueSelected || id == kStepInto || id == kStepOver || id == kStepOut || id == kCancelStep ||
            id == kClose || id == kAddRange || id == kSaveExecution || id == kCaptureApi || id == kReadMemory ||
            id == kSaveMemory || id == kCopy || id == kExportText)) {
            Command(*page, id);
        }
        return 0;
    }
    case WM_NOTIFY: {
        const auto* notify = reinterpret_cast<NMHDR*>(lp);
        if (notify && notify->hwndFrom == page->members && notify->code == LVN_ITEMCHANGED && !page->publishing) Refresh(*page);
        return 0;
    }
    case WM_CONTEXTMENU: {
        const auto source = reinterpret_cast<HWND>(wp);
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 屏幕坐标；键盘触发时为 -1。
        if (source == ListView_GetHeader(page->members) || source == page->members) {
            if (point.x == -1 && point.y == -1) {
                RECT rect{};
                ::GetWindowRect(source, &rect);
                point = {rect.left + Ui::Scale(24), source == page->members ? rect.top + Ui::Scale(24) : rect.bottom};
            }
            if (source == page->members) ShowRowMenu(*page, point);
            else HeaderMenu(*page, point);
            return 0;
        }
        break;
    }
    case WM_DRAWITEM:
        if (lp) {
            const auto& item = *reinterpret_cast<DRAWITEMSTRUCT*>(lp);
            if (item.CtlID == static_cast<UINT>(kColumnA) || item.CtlID == static_cast<UINT>(kColumnB)) DrawColumnButton(*page, item);
            else Ui::DrawThemedButton(item);
        }
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        const auto& theme = Ui::AppTheme();
        const auto brush = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp), theme.windowBrush(), theme.textColor);
        if (brush) return brush;
        break;
    }
    case WM_ERASEBKGND: {
        RECT rect{};
        ::GetClientRect(hwnd, &rect);
        ::FillRect(reinterpret_cast<HDC>(wp), &rect, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY:
        ::KillTimer(hwnd, kDisplayTimer);
        if (page->hashTask) page->hashTask->cancel();
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page; // 析构只移交收尾责任；不在 UI 线程销毁原生集合。
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    auto& page = *reinterpret_cast<Page*>(data);
    if (message == WM_CONTEXTMENU && hwnd == ListView_GetHeader(page.members))
        return ::SendMessageW(page.hwnd, WM_CONTEXTMENU, reinterpret_cast<WPARAM>(hwnd), lp);
    if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000)) {
        const auto controls = Navigation(page);
        const auto found = std::find(controls.begin(), controls.end(), hwnd);
        const int count = static_cast<int>(controls.size());
        const int step = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        int index = found == controls.end() ? 0 : static_cast<int>(found - controls.begin());
        for (int attempt = 0; attempt < count; ++attempt) {
            index = (index + step + count) % count;
            const auto next = controls[static_cast<std::size_t>(index)];
            if (next && ::IsWindowVisible(next) && ::IsWindowEnabled(next)) {
                ::SetFocus(next);
                page.parameters.Reveal(next);
                break;
            }
        }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && ::IsWindowEnabled(hwnd)) {
        wchar_t type[24]{};
        ::GetClassNameW(hwnd, type, 24);
        if (::lstrcmpiW(type, L"BUTTON") == 0 && !(lp & (1LL << 30))) {
            ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
    }
    if (message == WM_CHAR && wp == L'\t') return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// 创建页根窗口；workspace 可为空（无当前项目与断点定义来源）。
HWND CreateExecutionGroupWindow(HWND parent, const RECT& bounds, const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace)
{
    WNDCLASSW wc{};
    wc.lpfnWndProc = Proc;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = Ui::AppTheme().windowBrush();
    wc.lpszClassName = kClass;
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"执行组", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent,
        nullptr, wc.hInstance, const_cast<std::shared_ptr<BehaviorAnalysisWorkspace>*>(&workspace));
}
}

HWND CreateExecutionGroupPage(HWND parent, const RECT& bounds)
{
    return execution_group_page::CreateExecutionGroupWindow(parent, bounds, {});
}

HWND CreateExecutionGroupPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace)
{
    return execution_group_page::CreateExecutionGroupWindow(parent, bounds, workspace);
}

bool PrepareExecutionGroupEvidenceDraftOnPage(HWND page, const Ksword::Evidence::NativeExecutionSiteDraft& draft)
{
    // 只发给执行组页（按窗口类名核对），避免页签编号变化时发错页面。
    wchar_t type[96]{};
    if (!::IsWindow(page) || !::GetClassNameW(page, type, static_cast<int>(std::size(type))) ||
        std::wcscmp(type, execution_group_page::kClass) != 0) {
        return false;
    }
    return ::SendMessageW(page, execution_group_page::kEvidenceDraft, 0, reinterpret_cast<LPARAM>(&draft)) != FALSE;
}

// 来源页位于同一工作区；按页签控件编号找到工作区，再惰性创建执行组页并加入草稿。
bool PrepareExecutionGroupEvidenceDraft(HWND source, const Ksword::Evidence::NativeExecutionSiteDraft& draft)
{
    for (HWND host = source; host; host = ::GetParent(host)) {
        if (!::GetDlgItem(host, execution_group_page::kWorkspaceTabControlId)) {
            continue;
        }
        const HWND target = Ui::WorkspaceHostPage(host, execution_group_page::kExecutionGroupTabId, true);
        if (!PrepareExecutionGroupEvidenceDraftOnPage(target, draft)) {
            return false;
        }
        return Ui::ActivateWorkspaceHostTab(host, execution_group_page::kExecutionGroupTabId); // 成功加入才切换，启动仍由用户执行。
    }
    return false;
}
}
