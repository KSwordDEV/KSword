// 行为分析“项目”页：新建/打开项目、浏览采样、查看采样详情与备注。
// 本文件负责窗口过程、命令分发、采样表与详情正文；
// 控件创建与布局见 ProjectPageLayout.cpp，备注读写见 ProjectPageNotes.cpp。
// “行为规则”页已拆到 BehaviorRulesPage.cpp（CreateBehaviorAnalysisRulesPage 也在那里实现）。

#include "ProjectPageState.h"
#include "ArchivedMemoryPayloadWindow.h"
#include "BehaviorAnalysisNavigation.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/Theme.h"
#include "../../Ui/TimeFormat.h"

#include <commctrl.h>
#include <windowsx.h>

#include <algorithm>
#include <memory>
#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
namespace project_page {
namespace {

using ks::r3::process::Utf8ToWide;
using Ui::Scale;

// 项目页窗口类名。
constexpr wchar_t kClass[] = L"KswordLight.BehaviorAnalysisWorkspacePage";

// 把备注压成表格里的一行：换行显示为“ ↵ ”，完整内容在详情和备注框里。
// 调用：NoteCellText(note.notes)；入参为项目里的 UTF-8 备注；返回单行文字。
std::wstring NoteCellText(const std::string& notes)
{
    const std::wstring text = Utf8ToWide(notes); // 备注原文。
    std::wstring cell;                           // 表格单元格文字。
    cell.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        const wchar_t character = text[index];
        if (character == L'\r' || character == L'\n') {
            // CRLF 只算一次换行。
            if (character == L'\r' && index + 1 < text.size() && text[index + 1] == L'\n') {
                ++index;
            }
            cell += L" ↵ ";
        } else {
            cell += character;
        }
    }
    return cell;
}

// 生成所选采样的详情正文：先写用户关心的时间、备注与项目，编号类信息放在“技术信息”。
// 调用：SampleDetailsText(page, catalog, index)；index 必须小于 catalog.choices.size()。
std::wstring SampleDetailsText(const ProjectPage& page, const ProjectReplayCatalog& catalog, std::size_t index)
{
    const auto& choice = catalog.choices[index];
    const auto& request = choice.request;
    const auto* sample = FindSampleInfo(page, request.sampleId); // 已读到的采样目录项（含创建时间）。
    std::wstring text = L"采样 " + std::to_wstring(index + 1);
    if (!choice.title.empty()) {
        text += L"：" + Utf8ToWide(choice.title);
    }
    text += L"\r\n时间：" + (sample ? Ui::FormatFileTimeLocal(sample->createdUtc) : std::wstring(L"未读取"));

    // 备注：读成功后空备注写“无”，还没读到写“未读取”。
    std::wstring notes = L"未读取";
    if (page.projectNotes && page.projectNotes->catalog == page.shownCatalog) {
        const auto& list = page.projectNotes->notes;
        const auto found = std::find_if(list.begin(), list.end(), [&](const auto& note) { return note.sampleId == request.sampleId; });
        if (found == list.end() || found->notes.empty()) {
            notes = L"无";
        } else {
            notes = NoteEditorText(found->notes);
        }
    }
    text += L"\r\n备注：" + notes;
    text += L"\r\n项目：" + catalog.manifestPath;

    // 技术信息：编号与散列，复制排查时使用。
    text += L"\r\n\r\n技术信息";
    text += L"\r\n采样 ID：" + Utf8ToWide(request.sampleId);
    text += L"\r\n项目 ID：" + Utf8ToWide(request.projectId);
    text += L"\r\n采样描述 SHA-256：" + Utf8ToWide(request.descriptionHash);
    text += L"\r\n项目修订：" + Utf8ToWide(catalog.revisionId);
    if (sample) {
        text += L"\r\n时间原值（FILETIME）：" + Ui::FormatFileTimeRaw(sample->createdUtc);
    }
    return text;
}

// 刷新采样动作旁的状态行：最近一次失败优先，其次写出按钮灰显的原因。
// 调用：UpdateSampleStatus(page, hasSample, selected)；无返回值。
void UpdateSampleStatus(ProjectPage& page, bool hasSample, std::optional<std::size_t> selected)
{
    const auto catalog = page.shownCatalog; // 当前显示的项目目录。
    const bool busy = page.workspace->catalogBusy;
    if (!page.sampleMessage.empty()) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Failure, page.sampleMessage);
    } else if (page.retiring) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Blocked, L"页面正在关闭");
    } else if (busy) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Running, L"正在读取项目…");
    } else if (!catalog) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Blocked, L"需要先打开项目");
    } else if (catalog->choices.empty()) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Hint, L"该项目还没有采样，点“开始监控…”开始第一次监控");
    } else if (!hasSample || !selected) {
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Blocked, L"选择一个采样后，才能查看事件、详情和内存载荷");
    } else {
        // 已选中：写出是哪一个采样，便于确认动作对象。
        std::wstring text = L"已选采样 " + std::to_wstring(*selected + 1);
        if (const auto* sample = FindSampleInfo(page, catalog->choices[*selected].request.sampleId)) {
            text += L" · " + Ui::FormatFileTimeLocal(sample->createdUtc);
        }
        Ui::SetParameterStatus(page.sampleStatus, Ui::ParameterStatusKind::Hint, text);
    }
}

// 记录一次采样动作失败并刷新状态行。调用：ReportSampleFailure(page, L"原因与建议")。
void ReportSampleFailure(ProjectPage& page, const std::wstring& text)
{
    page.sampleMessage = text;
    UpdateSelection(page);
}

// 查看采样：交给“监控与事件”页按冻结身份读取，并切换到该页。
// 调用：ReplaySelection(page, activated)；activated 为双击命中的目录下标，空时用当前选中行。
void ReplaySelection(ProjectPage& page, std::optional<std::size_t> activated)
{
    const auto selected = activated ? activated : SelectedIndex(page); // 不把显示行号当采样身份。
    const auto catalog = page.shownCatalog;
    if (page.retiring || page.workspace->catalogBusy || !catalog || !selected || *selected >= catalog->choices.size()) {
        return;
    }
    const auto request = catalog->choices[*selected].request; // 冻结的采样身份。
    ReplayBehaviorAnalysisProjectSample(page.workspace->analysis, request);
    if (!ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabMonitor)) {
        ReportSampleFailure(page, L"已开始读取采样，但没能切换到“监控与事件”页，请手动切换查看。");
    }
}

// 开始监控：让“监控与事件”页准备监控设置并切换过去；真正开始需要用户在该页点“开始”。
// 调用：StartCapture(page)；未打开项目或正在读取时不做任何事。
void StartCapture(ProjectPage& page)
{
    if (page.retiring || page.workspace->catalogBusy || !page.shownCatalog) {
        return;
    }
    PrepareBehaviorAnalysisCapture(page.workspace->analysis);
    if (!ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabMonitor)) {
        ReportSampleFailure(page, L"没能切换到“监控与事件”页，请手动切换后设置监控。");
    }
}

// 显示采样详情：按全局“详细信息位置”展开共享详情宿主。
// 调用：ShowSampleDetails(page)；未选中采样时在状态行说明原因。
void ShowSampleDetails(ProjectPage& page)
{
    UpdateSelection(page); // 先同步正文与真实选区。
    if (page.detailHost && !page.detailHost->showDetails()) {
        ReportSampleFailure(page, L"无法显示采样详情，请先选中一个采样。");
    }
}

// 打开所选采样的内存载荷窗口；只读取已保存的采样数据，不开始监控。
// 调用：OpenMemoryPayload(page)；身份校验不通过时不打开。
void OpenMemoryPayload(ProjectPage& page)
{
    const auto index = SelectedIndex(page);
    const auto* selected = index ? NoteRequest(page, *index) : nullptr; // 校验过的采样身份。
    if (!selected || page.workspace->catalogBusy || page.retiring) {
        return;
    }
    const auto sample = *selected;
    if (!ShowArchivedMemoryPayloadWindow(page.hwnd, sample)) {
        ReportSampleFailure(page, L"无法打开内存载荷窗口，请稍后重试。");
    }
}

// 复制所选采样的 ID 到剪贴板。调用：CopySampleId(page)。
void CopySampleId(ProjectPage& page)
{
    const auto index = SelectedIndex(page);
    if (!index || !page.shownCatalog || *index >= page.shownCatalog->choices.size()) {
        return;
    }
    const auto text = Utf8ToWide(page.shownCatalog->choices[*index].request.sampleId);
    if (!Ui::CopyTextToClipboard(page.hwnd, text, L"行为分析采样 ID")) {
        ReportSampleFailure(page, L"复制失败，剪贴板可能被其它程序占用，请重试。");
    }
}

// 采样表右键菜单：查看、详情、内存载荷、编辑备注、复制 ID；不可用项写明原因。
// 调用：ShowContextMenu(page, lp)；lp 为 WM_CONTEXTMENU 的屏幕坐标，键盘触发时为 -1。
void ShowContextMenu(ProjectPage& page, LPARAM lp)
{
    const HWND list = page.list.hwnd();
    POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 菜单弹出位置（屏幕坐标）。
    if (lp == static_cast<LPARAM>(-1)) {
        // 键盘触发：菜单出现在选中行下方，没有选中行时出现在表格左上角。
        RECT itemRect{};
        const int selectedRow = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        if (selectedRow < 0 || !ListView_GetItemRect(list, selectedRow, &itemRect, LVIR_BOUNDS)) {
            itemRect = RECT{0, 0, 0, 0};
        }
        point = POINT{itemRect.left + Scale(8), itemRect.bottom};
        ::ClientToScreen(list, &point);
    } else {
        // 鼠标触发：先选中右键所在的行，菜单动作作用于这一行。
        LVHITTESTINFO hit{};
        hit.pt = point;
        ::ScreenToClient(list, &hit.pt);
        if (ListView_HitTest(list, &hit) >= 0) {
            ListView_SetItemState(list, hit.iItem, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    const auto index = SelectedIndex(page);
    const bool hasSample = index && page.shownCatalog && *index < page.shownCatalog->choices.size(); // 是否选中采样。
    const bool busy = page.workspace->catalogBusy;
    const std::wstring noSample = L"未选中采样";
    const std::wstring blocked = busy ? std::wstring(L"正在读取项目") : noSample; // 查看/载荷灰显原因。
    std::vector<Ui::PopupMenuItem> items;
    items.push_back(Ui::MakeMenuItem(kReplay, L"查看采样", hasSample && !busy, blocked));
    items.push_back(Ui::MakeMenuItem(kSampleDetails, L"采样详情", hasSample, noSample));
    items.push_back(Ui::MakeMenuItem(kMemoryPayload, L"内存载荷…", hasSample && !busy, blocked));
    Ui::PopupMenuItem separator;
    separator.separator = true;
    items.push_back(separator);
    std::wstring noteReason; // “编辑备注”不可用的原因。
    const bool canEdit = CanEditNote(page, &noteReason);
    items.push_back(Ui::MakeMenuItem(kEditNote, L"编辑备注", canEdit, noteReason));
    items.push_back(Ui::MakeMenuItem(kCopySampleId, L"复制采样 ID", hasSample, noSample));
    const UINT command = Ui::ShowPopupMenuForCommand(page.hwnd, point, items);
    if (command != 0) {
        ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(command, BN_CLICKED), 0);
    }
}

// 分发按钮、消息条动作、遮罩按钮与右键菜单命令。调用：HandleCommand(page, LOWORD(wp))。
void HandleCommand(ProjectPage& page, int command)
{
    auto& workspace = *page.workspace;
    switch (command) {
    case kRetryProject:
        if (!workspace.catalogBusy) {
            RetryBehaviorAnalysisProject(workspace.analysis);
        }
        break;
    case kReselectProject:
        if (!workspace.catalogBusy) {
            ChooseBehaviorAnalysisProject(workspace.analysis, workspace.projectFailureCreating);
        }
        break;
    case kNew:
    case kOpen:
        if (!workspace.catalogBusy) {
            ChooseBehaviorAnalysisProject(workspace.analysis, command == kNew);
        }
        break;
    case kReplay:
        ReplaySelection(page, std::nullopt);
        break;
    case kCapture:
        StartCapture(page);
        break;
    case kSampleDetails:
        ShowSampleDetails(page);
        break;
    case kMemoryPayload:
        OpenMemoryPayload(page);
        break;
    case kEditNote:
        EditNote(page, SelectedIndex(page));
        break;
    case kSaveNote:
        RequestNotes(page, true);
        break;
    case kDiscardNote:
        DiscardNoteDraft(page);
        break;
    case kReadNotes:
        if (!page.noteDraft) {
            page.noteReadByUser = true;
            RequestNotes(page, false);
        }
        break;
    case kCopySampleId:
        CopySampleId(page);
        break;
    default:
        break;
    }
}

// 项目页窗口过程。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<ProjectPage*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        // 创建参数是指向工作区 shared_ptr 的指针，复制一份由页面持有。
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lp);
        const auto* input = static_cast<const std::shared_ptr<BehaviorAnalysisWorkspace>*>(create->lpCreateParams);
        auto owned = std::make_unique<ProjectPage>();
        owned->hwnd = hwnd;
        if (input) {
            owned->workspace = *input;
        }
        page = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) {
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
    switch (message) {
    case WM_CREATE:
        if (!page->workspace || !CreateProjectControls(*page)) {
            return -1;
        }
        // 共享详情宿主接管表格与详情正文的位置（右侧 / 下方 / 浮动按全局设置）。
        page->detailHost = std::make_unique<Ui::DetailLayoutHost>();
        if (!page->detailHost->create(hwnd, page->list.hwnd(), page->details, L"采样详情")) {
            return -1;
        }
        page->noteTask = std::make_unique<Ui::AsyncSnapshotTask<ProjectNotes>>(hwnd, kNotesLoaded);
        RefreshProject(*page);
        LayoutProjectPage(*page);
        return 0;
    case kProjectChanged:
        RefreshProject(*page);
        return 0;
    case kNotesLoaded:
        page->noteTask->consume(hwnd, wp, lp);
        UpdateSelection(*page); // 回投只发布结果，不自动提交另一轮读取，保留失败原因与草稿。
        return 0;
    case WM_SIZE:
        LayoutProjectPage(*page);
        return 0;
    case WM_SHOWWINDOW:
        if (page->detailHost) {
            page->detailHost->setPageVisible(wp != 0);
        }
        break;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const HDC dc = ::BeginPaint(hwnd, &paint);
        PaintProjectSections(*page, dc);
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == kMessageBar && HIWORD(wp) == Ui::kMessageBarVisibilityChanged) {
            LayoutProjectPage(*page); // 消息条出现/消失后，表格上移或下移。
            return 0;
        }
        if (LOWORD(wp) == kNoteEditor && HIWORD(wp) == EN_CHANGE) {
            HandleNoteEditorChange(*page);
            return 0;
        }
        if (HIWORD(wp) != BN_CLICKED || page->retiring) {
            break;
        }
        HandleCommand(*page, LOWORD(wp));
        return 0;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp);
        LRESULT result = 0;
        if (page->list.handleNotify(*notice, result)) {
            return result;
        }
        if (notice->hwndFrom == page->list.hwnd()) {
            if (notice->code == LVN_ITEMCHANGED) {
                page->sampleMessage.clear(); // 换了选择，旧的动作失败不再适用。
                // 没有草稿时，旧的“已保存/已读取”提示让位给新选择的状态说明；失败与进行中保留。
                if (!page->noteDraft && page->noteStatusKind != Ui::ParameterStatusKind::Failure &&
                    page->noteStatusKind != Ui::ParameterStatusKind::Running) {
                    page->noteStatus.clear();
                }
                UpdateSelection(*page);
            } else if (notice->code == NM_DBLCLK) {
                // 双击任一列：查看命中行对应的采样；显示行先映射回目录下标。
                const auto& activated = *reinterpret_cast<const NMITEMACTIVATE*>(lp);
                const auto& visible = page->list.visibleIndexes();
                if (activated.iItem >= 0 && static_cast<std::size_t>(activated.iItem) < visible.size()) {
                    ReplaySelection(*page, visible[static_cast<std::size_t>(activated.iItem)]);
                }
                return 0;
            }
        }
        break;
    }
    case WM_CONTEXTMENU:
        if (reinterpret_cast<HWND>(wp) == page->list.hwnd() && !page->retiring) {
            ShowContextMenu(*page, lp);
            return 0;
        }
        break;
    case WM_DRAWITEM: {
        // 主动作按钮（新建项目、保存备注）是自绘按钮。
        const auto& item = *reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (item.hwndItem == page->create || item.hwndItem == page->saveNote) {
            Ui::DrawThemedButton(item);
            return TRUE;
        }
        break;
    }
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        // 编辑框使用不透明的面板底色，深浅主题下文字都可读。
        if (reinterpret_cast<HWND>(lp) == page->details || reinterpret_cast<HWND>(lp) == page->noteEditor) {
            ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
            ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
            return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
        }
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        if (page->detailHost) {
            page->detailHost->setPageVisible(false);
        }
        UpdateSelection(*page);
        return page->noteTask && page->noteTask->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return page->noteTask && page->noteTask->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        if (page->detailHost) {
            page->detailHost->setPageVisible(::IsWindowVisible(hwnd) != FALSE);
        }
        RefreshProject(*page);
        return 0;
    case WM_DESTROY:
        page->detailHost.reset(); // 先退共享详情宿主，再让页面销毁唯一的详情正文，避免残留浮窗。
        break;
    case WM_NCDESTROY:
        page->noteTask.reset();
        if (page->tooltip) {
            ::DestroyWindow(page->tooltip);
        }
        if (page->workspace && page->workspace->project == hwnd) {
            page->workspace->project = nullptr;
        }
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

// 注册窗口类并创建项目页。调用：CreatePageWindow(parent, bounds, workspace)；失败返回 nullptr。
HWND CreatePageWindow(HWND parent, const RECT& bounds, const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace)
{
    WNDCLASSW type{};
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return nullptr;
    }
    // 创建参数传工作区指针的地址；WM_NCCREATE 中复制，创建结束后不再使用。
    auto input = workspace;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"项目", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, &input);
}

} // namespace

std::optional<std::size_t> SelectedIndex(const ProjectPage& page)
{
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED); // 选中的显示行。
    const auto& visible = page.list.visibleIndexes();
    if (selected < 0 || static_cast<std::size_t>(selected) >= visible.size()) {
        return std::nullopt;
    }
    return visible[static_cast<std::size_t>(selected)];
}

void PresentProjectRows(ProjectPage& page)
{
    std::vector<Ui::VirtualListRow> rows; // 新的表格行。
    const auto catalog = page.shownCatalog;
    const bool notesReady = page.projectNotes && page.projectNotes->catalog == catalog; // 备注与时间已读到。
    const bool notesLoading = page.noteTask && page.noteTask->running();              // 备注正在读取。
    if (catalog) {
        rows.reserve(catalog->choices.size());
        for (std::size_t index = 0; index < catalog->choices.size(); ++index) {
            const auto& choice = catalog->choices[index];
            const auto& request = choice.request;
            // 还没读到时写“读取中…/未读取”，不把未读到冒充成空备注。
            std::wstring time = notesLoading ? L"读取中…" : L"未读取";
            std::wstring notes = time;
            if (notesReady) {
                const auto* sample = FindSampleInfo(page, request.sampleId);
                time = sample ? Ui::FormatFileTimeLocal(sample->createdUtc) : std::wstring(L"未知");
                const auto& noteList = page.projectNotes->notes;
                const auto found = std::find_if(noteList.begin(), noteList.end(),
                    [&](const auto& note) { return note.sampleId == request.sampleId; });
                notes = found == noteList.end() ? std::wstring() : NoteCellText(found->notes);
            }
            Ui::VirtualListRow row;
            row.stableKey = Utf8ToWide(request.projectId + "/" + request.sampleId); // 行键 = 项目 ID / 采样 ID。
            row.cells = {std::to_wstring(index + 1), Utf8ToWide(choice.title), time, notes};
            rows.push_back(std::move(row));
        }
    }
    page.list.setRows(std::move(rows));
    ::InvalidateRect(page.list.hwnd(), nullptr, FALSE); // 行数不变时也重画可见行的新文字。
}

void UpdateSelection(ProjectPage& page)
{
    const auto selected = SelectedIndex(page);
    const auto catalog = page.shownCatalog;
    const bool hasSample = catalog && selected && *selected < catalog->choices.size(); // 是否选中了有效采样。
    const bool busy = page.workspace && page.workspace->catalogBusy;
    std::wstring text; // 详情正文。
    if (hasSample) {
        text = SampleDetailsText(page, *catalog, *selected);
    } else if (catalog) {
        text = L"选择一个采样后，这里显示它的时间、备注和编号。";
    } else {
        text = L"打开项目并选择采样后，这里显示采样详情。";
    }
    // 动作可用性；灰显原因写在状态行里。
    ::EnableWindow(page.replay, hasSample && !busy && !page.retiring);
    ::EnableWindow(page.memoryPayload, hasSample && !busy && !page.retiring);
    ::EnableWindow(page.sampleDetails, hasSample && !page.retiring);
    ::EnableWindow(page.capture, catalog && !busy && !page.retiring);
    UpdateSampleStatus(page, hasSample, selected);
    UpdateNoteControls(page);
    if (page.shownDetails != text) {
        page.shownDetails = std::move(text);
        ::SetWindowTextW(page.details, page.shownDetails.c_str());
    }
    if (page.detailHost) {
        page.detailHost->setSelectionAvailable(hasSample && !page.retiring); // 先写正文，再呈现同一选择的详情。
    }
    PlaceProjectOverlay(page); // 详情出现/消失会改变表格大小。
}

void RefreshProject(ProjectPage& page)
{
    if (!page.workspace) {
        return;
    }
    const auto catalog = page.workspace->catalog; // 工作区里最新发布的项目目录。
    if (page.shownCatalog != catalog) {
        // 同一项目刷新时按采样 ID 恢复选择；换了项目则清空选择。
        std::string selectedId;
        const auto selected = SelectedIndex(page);
        if (selected && page.shownCatalog && catalog && page.shownCatalog->projectId == catalog->projectId &&
            *selected < page.shownCatalog->choices.size()) {
            selectedId = page.shownCatalog->choices[*selected].request.sampleId;
        }
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        page.shownCatalog = catalog;
        PresentProjectRows(page);
        if (catalog && !selectedId.empty()) {
            for (std::size_t index = 0; index < catalog->choices.size(); ++index) {
                if (catalog->choices[index].request.sampleId == selectedId) {
                    ListView_SetItemState(page.list.hwnd(), static_cast<int>(index), LVIS_SELECTED | LVIS_FOCUSED,
                        LVIS_SELECTED | LVIS_FOCUSED);
                    ListView_EnsureVisible(page.list.hwnd(), static_cast<int>(index), FALSE);
                    break;
                }
            }
        }
    }
    const bool enabled = !page.workspace->catalogBusy && !page.retiring; // 新建/打开是否可用。
    ::EnableWindow(page.create, enabled);
    ::EnableWindow(page.open, enabled);
    UpdateProjectSummary(page);
    UpdateProjectFailureBar(page);
    UpdateProjectOverlay(page);
    if (catalog && !page.noteDraft && page.requestedNotes != catalog && page.noteTask && !page.noteTask->running()) {
        RequestNotes(page, false);
    }
    UpdateSelection(page);
}

} // namespace project_page

HWND CreateBehaviorAnalysisProjectPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace)
{
    return project_page::CreatePageWindow(parent, bounds, workspace);
}

void RefreshBehaviorAnalysisProjectPage(const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace)
{
    if (workspace && ::IsWindow(workspace->project)) {
        ::SendMessageW(workspace->project, project_page::kProjectChanged, 0, 0);
    }
}

} // namespace Ksword::Features::BehaviorAnalysis
