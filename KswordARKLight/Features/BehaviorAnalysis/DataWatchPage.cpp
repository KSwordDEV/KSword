#include "DataWatchPage.h"

#include "ApiTransferPresentation.h"
#include "BehaviorAnalysisNavigation.h"
#include "BehaviorAnalysisPage.h"
#include "DataWatchPresentation.h"
#include "LightDataWatchSession.h"
#include "LightNativeControlToolbar.h"
#include "LightPrivateExecutionCandidatesPane.h"
#include "NativeExecutionPresentation.h"
#include "NativeSessionApiFields.h"
#include "ProjectReplay.h"
#include "RuleConditionInput.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/FieldListView.h"
#include "../../Ui/ModulePicker.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TabUtil.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/TimeFormat.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <commdlg.h>
#include <cwchar>
#include <limits>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

constexpr wchar_t kPageClass[] = L"KswordARKLight.BehaviorAnalysisDataWatch";
// 控件 ID：参数区（父窗口为参数正文）、固定动作区与结果区（父窗口为页面）。
enum : int { kPath = 58401, kBrowse, kExport, kBytes, kStart, kContinue, kClose, kReceipt, kCondition,
    kStepInto, kStepOver, kStepOut, kCancelStep, kObject, kTrigger, kAdvanced,
    kMemoryBase, kMemoryBytes, kReadMemory, kSaveMemory, kSaveExecution, kCopyReceipt, kExportReceipt, kFollowExecution,
    kProcessPicker, kModulePicker, kPrivateAddress, kPrivatePages, kRangeBase, kRangePages, kAddRange,
    kApiPicker, kApiDuration, kCaptureApi, kPause, kCaptureMember, kReturnCapture,
    kImageExecutionAddress, kFollowImageExecution, kResultTabs, kSummary, kChangeProject, kShowToolbar,
    kFillRip, kFillRsp, kOpenSample, kActionStatus, kApiFold };
constexpr UINT_PTR kDisplayTimer = 1;
constexpr UINT kDisplayIntervalMs = 200;
constexpr UINT kPrepareImageDraft = WM_APP + 973; // 同线程同步传纯值，未保存指针。
constexpr UINT kPrepareEvidenceDraft = WM_APP + 1013;
constexpr UINT kCaptureExecutionChanged = WM_APP + 1014; // 合并原采集状态通知，不注册新轮询器。
constexpr UINT kProjectChanged = WM_APP + 1015; // 当前项目目录变化，只刷新“项目”一行。
constexpr UINT kCandidateContext = WM_APP + 981, kReadCandidates = WM_APP + 982, kPrepareRangeDraft = WM_APP + 983;
constexpr UINT_PTR kActionToolBase = 2000; // 禁用动作按钮的矩形提示编号起点。
struct CandidateReadCommand {
    std::shared_ptr<const std::uint8_t> sessionIdentity;
    LightPrivateExecutionCandidatesRequest request;
};
constexpr std::array<std::uint32_t, 4> kWatchWidths{1, 2, 4, 8};

// 内部模式编号（0..11）沿用原实现，作为两级选择（监视对象 + 触发方式）的结果。
constexpr LRESULT kNoMode = -1;
constexpr LRESULT kCooperativeData = 0, kCooperativeRange = 1, kCooperativeEntry = 2; // 配合程序三种触发。
constexpr LRESULT kPrivateWrite = 3, kPrivateExecution = 4, kPrivatePageExecution = 5; // 已有进程的私有地址。
constexpr LRESULT kImageExportExecution = 6, kImageRvaExecution = 7; // 已有进程的模块函数。
constexpr LRESULT kSuspendedImageLaunch = 8; // 启动程序并停在入口。
constexpr LRESULT kImageWritePages = 9; // 映像页被写入前。
constexpr LRESULT kCaptureExport = 10, kCaptureRva = 11; // 当前采样的函数（交给监控会话执行）。

bool CaptureMode(LRESULT mode) { return mode == kCaptureExport || mode == kCaptureRva; }
bool RvaMode(LRESULT mode) { return mode == kImageRvaExecution || mode == kCaptureRva; }
bool DirectMode(LRESULT mode) { return (mode >= kPrivateWrite && mode <= kPrivatePageExecution) || mode == kImageWritePages; }
bool ImageMode(LRESULT mode) { return mode == kImageExportExecution || mode == kImageRvaExecution || CaptureMode(mode); }
bool CooperativeMode(LRESULT mode) { return mode >= kCooperativeData && mode <= kCooperativeEntry; }
bool ExecutionMode(LRESULT mode) {
    return mode == kCooperativeEntry || mode == kPrivateExecution || mode == kPrivatePageExecution || ImageMode(mode) ||
        mode == kSuspendedImageLaunch;
}

// 第一级“监视对象”；编号等于下拉框下标（配合程序在最后，折叠时可以不列出）。
constexpr int kObjectLaunch = 0, kObjectImage = 1, kObjectAddress = 2, kObjectCapture = 3, kObjectCooperative = 4;
constexpr std::array<const wchar_t*, 5> kObjectLabels{
    L"启动程序", L"已有进程的函数", L"已有进程的地址", L"当前采样的函数", L"配合程序（高级）"};
// 第二级“触发方式”：每个监视对象对应的内部模式与显示文字。
struct TriggerChoice {
    LRESULT mode; // 内部模式编号。
    const wchar_t* label; // 下拉框显示文字。
};
constexpr std::array<TriggerChoice, 1> kLaunchTriggers{{{kSuspendedImageLaunch, L"停在程序入口"}}};
constexpr std::array<TriggerChoice, 2> kImageTriggers{{{kImageRvaExecution, L"按模块内偏移"}, {kImageExportExecution, L"按导出函数名"}}};
constexpr std::array<TriggerChoice, 4> kAddressTriggers{{{kPrivateExecution, L"执行到该地址时"}, {kPrivateWrite, L"写入该地址时"},
    {kPrivatePageExecution, L"执行范围内任一页时"}, {kImageWritePages, L"映像页被写入前"}}};
constexpr std::array<TriggerChoice, 2> kCaptureTriggers{{{kCaptureRva, L"按模块内偏移"}, {kCaptureExport, L"按导出函数名"}}};
constexpr std::array<TriggerChoice, 3> kCooperativeTriggers{{{kCooperativeData, L"数据导出被写入时"},
    {kCooperativeRange, L"指针指向的区间被写入时"}, {kCooperativeEntry, L"指针指向的入口被执行时"}}};

// TriggersFor 返回某个监视对象可选的触发方式；object 无效时返回空。
std::span<const TriggerChoice> TriggersFor(int object) {
    switch (object) {
    case kObjectLaunch: return kLaunchTriggers;
    case kObjectImage: return kImageTriggers;
    case kObjectAddress: return kAddressTriggers;
    case kObjectCapture: return kCaptureTriggers;
    case kObjectCooperative: return kCooperativeTriggers;
    default: return {};
    }
}

// ObjectOfMode 返回内部模式所属的监视对象编号；无效模式返回 -1。
int ObjectOfMode(LRESULT mode) {
    for (int object = kObjectLaunch; object <= kObjectCooperative; ++object) {
        for (const auto& choice : TriggersFor(object)) {
            if (choice.mode == mode) return object;
        }
    }
    return -1;
}

using Ui::Scale;
namespace native = ks::cli::behavior_analysis::control;
using CaptureControl = Ksword::BehaviorAnalysis::ApiTransferControl;

// 固定动作按钮在动态提示数组里的位置。
enum ActionSlot : std::size_t { kSlotStart, kSlotClose, kSlotPause, kSlotResume, kSlotStepInto, kSlotStepOver, kSlotStepOut,
    kSlotCancelStep, kSlotFollow, kSlotReturn, kSlotRead, kSlotSaveMemory, kSlotSaveExecution, kSlotShowToolbar, kSlotCount };

struct Page {
    HWND hwnd = nullptr; // 页面窗口。
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace; // 工作区共享引用：读取当前项目、打开采样。
    // —— 参数区（父窗口为 parameters.Body()）——
    HWND hint = nullptr; // 当前模式的一句话说明。
    HWND objectLabel = nullptr, object = nullptr; // 第一级：监视对象。
    HWND triggerLabel = nullptr, trigger = nullptr; // 第二级：触发方式。
    HWND advanced = nullptr; // “高级”折叠分区：展开后监视对象里出现“配合程序”。
    HWND captureMemberLabel = nullptr, captureMember = nullptr; // 当前采样的成员。
    HWND processLabel = nullptr, processPicker = nullptr; // 已有进程（PID + 启动时间锁定）。
    HWND moduleLabel = nullptr, modulePicker = nullptr; // 进程里已加载的模块。
    HWND pathLabel = nullptr, path = nullptr, browse = nullptr; // 启动程序 / 配合程序的文件路径。
    HWND exportLabel = nullptr, exportName = nullptr, exportEcho = nullptr; // 模块内偏移（十六进制）或导出名。
    HWND addressLabel = nullptr, privateAddress = nullptr, addressEcho = nullptr; // 私有地址或页起点（十六进制）。
    HWND pagesLabel = nullptr, privatePages = nullptr; // 页数（十进制，每页 4 KiB）。
    HWND bytesLabel = nullptr, bytes = nullptr; // 写入宽度。
    HWND conditionLabel = nullptr, condition = nullptr; // 停下条件。
    HWND imageExecutionLabel = nullptr, imageExecutionAddress = nullptr, imageExecutionEcho = nullptr, followImageExecution = nullptr; // 映像写入后改为执行断点。
    HWND rangeTitle = nullptr, rangeSource = nullptr, rangeBaseLabel = nullptr, rangeBase = nullptr, rangeBaseEcho = nullptr;
    HWND rangePagesLabel = nullptr, rangePages = nullptr, addRange = nullptr; // 纳入新的执行范围。
    HWND projectTitle = nullptr, projectText = nullptr, changeProject = nullptr; // 当前项目与“更换项目”。
    HWND memoryTitle = nullptr, memoryBaseLabel = nullptr, memoryBase = nullptr, memoryBaseEcho = nullptr; // 读取内存起点。
    HWND memoryBytesLabel = nullptr, memoryBytes = nullptr, memoryBytesEcho = nullptr, fillRip = nullptr, fillRsp = nullptr; // 长度与快捷填入。
    HWND apiFold = nullptr, apiTarget = nullptr, apiProcessLabel = nullptr, apiPicker = nullptr; // 附加 API 采集（折叠）。
    HWND apiDurationLabel = nullptr, apiDuration = nullptr, captureApi = nullptr;
    // —— 固定动作区（父窗口为页面）——
    HWND start = nullptr, close = nullptr, pause = nullptr, resume = nullptr; // 会话与控制。
    HWND stepInto = nullptr, stepOver = nullptr, stepOut = nullptr, cancelStep = nullptr; // 单步三按钮紧贴。
    HWND followExecution = nullptr, returnCapture = nullptr; // 改为执行断点、返回监控采样。
    HWND readMemory = nullptr, saveMemory = nullptr, saveExecution = nullptr, showToolbar = nullptr; // 证据与控制条。
    HWND status = nullptr; // 动作栏旁的状态行（不可用原因或最近结果）。
    // —— 结果区 ——
    HWND copyReceipt = nullptr, exportReceipt = nullptr, openSample = nullptr; // 记录工具行。
    HWND resultTabs = nullptr, summary = nullptr, receipt = nullptr, candidates = nullptr; // 概要 / 完整记录 / 私有范围候选。
    int resultTab = 0; // 当前结果页签。
    HWND tooltip = nullptr; // 本页提示窗。
    std::array<std::wstring, kSlotCount> actionTips; // 动作按钮的动态释义（提示窗借用这些缓冲）。
    Ui::ParameterWorkspace parameters; // 参数独立滚动，执行动作及结果固定可见。
    // —— 当前采样成员（当前采样的函数）——
    LightCaptureExecutionSnapshot captureShown;
    bool captureInstanceOwned = false; // 所选进程已由当前采样的监控占用。
    std::optional<native::ExecutionGroupSessionEntry> captureSelected; // 完整显示值，不由 PID 补票。
    std::optional<CaptureControl::ExecutionState> captureLastState;
    std::optional<CaptureControl::ExecutionState> captureInterruptedState; // 被取消的单步与取消请求各自保留。
    std::shared_ptr<const CaptureControl> captureResultSource; // 只保留原请求结果，不持有后台或调试会话。
    std::string captureRequestDefinitionId, captureRequestProjectId; // 原请求的位置来源。
    std::vector<std::wstring> captureMemberLabels;
    DWORD modulePickerPid = 0; // 模块选择器当前读取的进程，避免重复读取。
    std::uint64_t modulePickerCreation = 0;
    // —— 范围候选与定义草稿 ——
    std::shared_ptr<const private_execution::PrivateExecutionRangeDraft> rangeOrigin;
    std::shared_ptr<const std::uint8_t> rangeOriginSession;
    bool preparingRange = false;
    std::wstring rangeSourceText;
    std::string definitionId; // 草稿来自哪条断点定义；手工改动位置后清除。
    std::string definitionProjectId; // 载入定义时的项目身份。
    std::wstring definitionModule; // 载入定义时的模块路径；开始时与所选模块对照。
    bool preparingDefinition = false; // 正在程序化填写草稿，不当作用户编辑。
    bool apiConfirming = false;
    std::wstring apiTargetText;
    // —— 会话 ——
    LightDataWatchSession session;
    std::shared_ptr<LightNativeControlPort> controlPort; // 工作区控制条端口，不持有第二个后台会话。
    std::shared_ptr<LightNativeControlSource> controlSource; // 页面销毁时撤回，控制条只持弱引用。
    std::shared_ptr<std::function<void()>> controlObserver;
    bool captureRefreshPosted = false, publishingToolbar = false;
    LightDataWatchSnapshot shown;
    std::shared_ptr<const native::NativeControlResult> prefilledStop; // 已自动填过内存起点的停点。
    std::wstring message; // 最近一次操作的结果或错误（显示在状态行与记录末尾）。
    Ui::ParameterStatusKind messageKind = Ui::ParameterStatusKind::Failure;
    std::wstring shownText; // 当前完整记录。
    std::wstring summaryText; // 当前概要的签名，内容不变时不重设字段。
    std::wstring projectLine; // 当前“项目”一行。
    bool displayTimer = false;
    bool retiring = false;
    bool refreshing = false; // Refresh 进行中，避免设置文字时的 EN_CHANGE 重入。
};

// Shown 判断控件自身是否设为显示（不看祖先，页面隐藏时也能正确布局）。
bool Shown(HWND control) {
    return control && (::GetWindowLongPtrW(control, GWL_STYLE) & WS_VISIBLE) != 0;
}

// SetMessage 记录最近一次操作的结果或错误；kind 决定状态行的图标与颜色。
void SetMessage(Page& page, Ui::ParameterStatusKind kind, std::wstring text) {
    page.message = std::move(text);
    page.messageKind = kind;
}

// ClearMessage 清除最近消息（用户开始编辑草稿后不再显示旧的校验错误）。
void ClearMessage(Page& page) {
    page.message.clear();
}

// LeafName 返回路径最后一段（文件名）。
std::wstring LeafName(const std::wstring& path) {
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

// SamePath 不区分大小写比较两个路径。
bool SamePath(const std::wstring& left, const std::wstring& right) {
    return !left.empty() && ::CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

bool CaptureRoute(const Page& page);

int SelectedObject(const Page& page) {
    return static_cast<int>(::SendMessageW(page.object, CB_GETCURSEL, 0, 0));
}

// DraftMode 由两级选择算出内部模式；未选择时返回 kNoMode。
LRESULT DraftMode(const Page& page) {
    const auto triggers = TriggersFor(SelectedObject(page));
    const auto index = ::SendMessageW(page.trigger, CB_GETCURSEL, 0, 0);
    if (index < 0 || static_cast<std::size_t>(index) >= triggers.size()) return kNoMode;
    return triggers[static_cast<std::size_t>(index)].mode;
}

// FillTriggers 按监视对象重建“触发方式”下拉框，选中 preferred（不在列表里时选第一项）。
void FillTriggers(Page& page, int object, LRESULT preferred) {
    ::SendMessageW(page.trigger, CB_RESETCONTENT, 0, 0);
    int selected = 0; // selected 用途：要选中的下标。
    int index = 0; // index 用途：当前插入的下标。
    for (const auto& choice : TriggersFor(object)) {
        ::SendMessageW(page.trigger, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(choice.label));
        if (choice.mode == preferred) selected = index;
        ++index;
    }
    ::SendMessageW(page.trigger, CB_SETCURSEL, static_cast<WPARAM>(index > 0 ? selected : -1), 0);
}

// FillObjects 重建“监视对象”下拉框：配合程序只在“高级”展开或当前已选中时列出。
void FillObjects(Page& page) {
    const int current = SelectedObject(page);
    const bool advanced = page.advanced && Ui::IsParameterFoldSectionExpanded(page.advanced);
    const int count = advanced || current == kObjectCooperative ? kObjectCooperative + 1 : kObjectCooperative;
    if (static_cast<int>(::SendMessageW(page.object, CB_GETCOUNT, 0, 0)) == count) return;
    ::SendMessageW(page.object, CB_RESETCONTENT, 0, 0);
    for (int object = 0; object < count; ++object) {
        ::SendMessageW(page.object, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(kObjectLabels[static_cast<std::size_t>(object)]));
    }
    ::SendMessageW(page.object, CB_SETCURSEL, static_cast<WPARAM>(current < count ? current : -1), 0);
}

// SetDraftMode 把内部模式写回两级下拉框（载入定义或历史草稿时使用）。
void SetDraftMode(Page& page, LRESULT mode) {
    const int object = ObjectOfMode(mode);
    if (object < 0) return;
    if (object == kObjectCooperative && page.advanced) Ui::SetParameterFoldSectionExpanded(page.advanced, true);
    ::SendMessageW(page.object, CB_SETCURSEL, static_cast<WPARAM>(object), 0);
    FillObjects(page);
    ::SendMessageW(page.object, CB_SETCURSEL, static_cast<WPARAM>(object), 0);
    FillTriggers(page, object, mode);
}

HWND MakeEdit(HWND parent, int id, DWORD style) {
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

HWND MakeCombo(HWND parent, int id) {
    return ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// TextHeight 用当前字体测量多行静态文字在给定宽度下的自然高度。
int TextHeight(HWND label, int width) {
    const auto text = Ui::ReadControlText(label);
    const HDC dc = ::GetDC(label);
    if (!dc) return Scale(40);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0};
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, prior);
    ::ReleaseDC(label, dc);
    return (std::max)(Scale(22), static_cast<int>(bounds.bottom));
}

// ButtonWidth 按按钮文字测量宽度（左右各留白），保证中文按钮不被截断。
int ButtonWidth(HWND button) {
    const auto text = Ui::ReadControlText(button);
    const HDC dc = ::GetDC(button);
    if (!dc) return Scale(96);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    SIZE extent{}; // extent 用途：文字像素尺寸。
    ::GetTextExtentPoint32W(dc, text.c_str(), static_cast<int>(text.size()), &extent);
    ::SelectObject(dc, prior);
    ::ReleaseDC(button, dc);
    return (std::max)(Scale(64), static_cast<int>(extent.cx) + Scale(24));
}

// ActionButton 返回动作栏某个位置的按钮。
HWND ActionButton(const Page& page, std::size_t slot) {
    switch (slot) {
    case kSlotStart: return page.start;
    case kSlotClose: return page.close;
    case kSlotPause: return page.pause;
    case kSlotResume: return page.resume;
    case kSlotStepInto: return page.stepInto;
    case kSlotStepOver: return page.stepOver;
    case kSlotStepOut: return page.stepOut;
    case kSlotCancelStep: return page.cancelStep;
    case kSlotFollow: return page.followExecution;
    case kSlotReturn: return page.returnCapture;
    case kSlotRead: return page.readMemory;
    case kSlotSaveMemory: return page.saveMemory;
    case kSlotSaveExecution: return page.saveExecution;
    case kSlotShowToolbar: return page.showToolbar;
    default: return nullptr;
    }
}

// AddTip 给控件登记固定的悬停释义；文字为静态字符串，生命周期与程序相同。
void AddTip(const Page& page, HWND control, const wchar_t* description) {
    if (!page.tooltip || !control) return;
    TOOLINFOW tool{}; // 控件句柄是提示项的稳定标识。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    tool.lpszText = const_cast<wchar_t*>(description);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// ActionToolRect 返回动作按钮在页面坐标中的矩形（禁用按钮的提示按矩形登记在页面上）。
RECT ActionToolRect(const Page& page, HWND button) {
    RECT rect{};
    ::GetWindowRect(button, &rect);
    ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&rect), 2);
    return rect;
}

// SetActionTip 更新动作按钮的悬停释义：启用时由按钮自身显示，禁用时由页面按矩形显示同一份文字。
void SetActionTip(Page& page, std::size_t slot, std::wstring text) {
    const HWND button = ActionButton(page, slot);
    if (!page.tooltip || !button || page.actionTips[slot] == text) return;
    const bool add = page.actionTips[slot].empty();
    page.actionTips[slot] = std::move(text);
    TOOLINFOW tool{};
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(button);
    tool.lpszText = page.actionTips[slot].data();
    ::SendMessageW(page.tooltip, add ? TTM_ADDTOOLW : TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&tool));
    tool.uFlags = TTF_SUBCLASS;
    tool.uId = kActionToolBase + slot;
    tool.rect = ActionToolRect(page, button);
    ::SendMessageW(page.tooltip, add ? TTM_ADDTOOLW : TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&tool));
}

// UpdateActionToolRects 在布局后同步禁用按钮提示的矩形。
void UpdateActionToolRects(const Page& page) {
    if (!page.tooltip) return;
    for (std::size_t slot = 0; slot < kSlotCount; ++slot) {
        const HWND button = ActionButton(page, slot);
        if (!button || page.actionTips[slot].empty()) continue;
        TOOLINFOW tool{};
        tool.cbSize = sizeof(tool);
        tool.hwnd = page.hwnd;
        tool.uId = kActionToolBase + slot;
        tool.rect = Shown(button) ? ActionToolRect(page, button) : RECT{};
        ::SendMessageW(page.tooltip, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
    }
}

// TipWithReason 组合按钮释义：可用时只写动作说明，不可用时追加原因。
std::wstring TipWithReason(const wchar_t* action, bool enabled, const std::wstring& reason) {
    return enabled || reason.empty() ? std::wstring(action) : std::wstring(action) + L"\r\n当前不可用：" + reason;
}

// HasProject 判断工作区当前是否打开了可用的项目。
bool HasProject(const Page& page) {
    return page.workspace && page.workspace->catalog && page.workspace->catalog->diagnostic.empty() &&
        !page.workspace->catalog->manifestPath.empty();
}

// UpdateProjectLine 刷新“项目”一行与按钮文字；运行中显示本次实际打开的项目。返回文字是否变化。
bool UpdateProjectLine(Page& page) {
    std::wstring line; // line 用途：要显示的项目说明。
    if (page.shown.active && !page.shown.memoryProject.projectDirectory.empty()) {
        line = page.shown.memoryProject.projectDirectory;
    } else if (HasProject(page)) {
        line = page.workspace->catalog->manifestPath;
    } else {
        line = L"未打开项目：停点证据和内存快照不会保存";
    }
    ::SetWindowTextW(page.changeProject, HasProject(page) ? L"更换项目" : L"打开项目");
    if (line == page.projectLine) return false;
    page.projectLine = std::move(line);
    ::SetWindowTextW(page.projectText, page.projectLine.c_str());
    return true;
}

// BindModulePicker 让模块选择器读取当前模式对应的进程：当前采样的函数用所选成员，已有进程的函数用所选进程。
void BindModulePicker(Page& page) {
    const auto mode = DraftMode(page);
    DWORD pid = 0; // pid 用途：要读取模块的进程。
    std::uint64_t creation = 0; // creation 用途：该进程的启动时间，用来防止 PID 被复用。
    if (CaptureMode(mode) && page.captureSelected) {
        pid = page.captureSelected->control.pid;
        creation = page.captureSelected->control.processCreationTime;
    } else if (ImageMode(mode)) {
        Ui::ProcessPickerSelection selection;
        if (Ui::GetProcessPickerSelection(page.processPicker, selection)) {
            pid = selection.processId;
            creation = selection.creationTime100ns;
        }
    }
    if (pid == page.modulePickerPid && creation == page.modulePickerCreation) return;
    page.modulePickerPid = pid;
    page.modulePickerCreation = creation;
    Ui::SetModulePickerProcess(page.modulePicker, pid, creation);
}

// RefreshEchoes 按当前模式刷新各输入框下方的十六进制/数量回显。
void RefreshEchoes(const Page& page) {
    const auto mode = DraftMode(page);
    Ui::AddressParseOptions rva;
    rva.fieldName = mode == kSuspendedImageLaunch ? L"入口偏移" : L"模块内偏移";
    if (RvaMode(mode) || mode == kSuspendedImageLaunch) Ui::UpdateAddressEcho(page.exportName, page.exportEcho, rva);
    else ::SetWindowTextW(page.exportEcho, L"");
    Ui::AddressParseOptions address;
    address.fieldName = mode == kImageWritePages ? L"映像页起点" : mode == kPrivatePageExecution ? L"范围起点" : L"地址";
    Ui::UpdateAddressEcho(page.privateAddress, page.addressEcho, address);
    Ui::AddressParseOptions entry;
    entry.fieldName = L"执行入口";
    Ui::UpdateAddressEcho(page.imageExecutionAddress, page.imageExecutionEcho, entry);
    Ui::AddressParseOptions range;
    range.fieldName = L"新范围起点";
    Ui::UpdateAddressEcho(page.rangeBase, page.rangeBaseEcho, range);
    Ui::AddressParseOptions memory;
    memory.fieldName = L"读取起点";
    Ui::UpdateAddressEcho(page.memoryBase, page.memoryBaseEcho, memory);
    Ui::CountParseOptions length;
    length.fieldName = L"读取长度";
    Ui::UpdateCountEcho(page.memoryBytes, page.memoryBytesEcho, length);
}

// DescribeDraftMode 按当前模式更新说明、标签、提示文字和按钮文字；只改界面，不读取目标。
void DescribeDraftMode(Page& page) {
    const auto mode = DraftMode(page);
    const bool capture = CaptureRoute(page);
    const bool launch = mode == kSuspendedImageLaunch;
    const wchar_t* hint = L"先选择监视对象和触发方式。";
    switch (mode) {
    case kSuspendedImageLaunch: hint = L"以挂起方式启动程序，在入口处停下。"; break;
    case kImageRvaExecution:
    case kImageExportExecution: hint = L"在已运行进程的模块函数上设置执行断点；模块还没加载时会等它加载。"; break;
    case kPrivateWrite: hint = L"已运行进程的私有内存地址被写入时停下。"; break;
    case kPrivateExecution: hint = L"已运行进程的私有内存地址被执行时停下。"; break;
    case kPrivatePageExecution: hint = L"范围内任一页的代码执行时停下；起点须按 4 KiB 对齐。"; break;
    case kImageWritePages: hint = L"映像页被写入之前停下；起点须按 4 KiB 对齐，只支持初始可写的页。"; break;
    case kCaptureRva:
    case kCaptureExport: hint = L"在当前采样正在监控的进程里设置函数断点。"; break;
    case kCooperativeData:
    case kCooperativeRange:
    case kCooperativeEntry: hint = L"启动导出 KSwordBehaviorAnalysisDataWatchV1 的配合程序，指定数据被访问时停下。"; break;
    default: break;
    }
    ::SetWindowTextW(page.hint, hint);
    ::SetWindowTextW(page.start, capture ? L"设置函数断点" : launch ? L"启动并停在入口" :
        CooperativeMode(mode) ? L"启动并监视" : L"附加并监视");
    ::SetWindowTextW(page.pathLabel, launch ? L"程序" : L"配合程序");
    ::SetWindowTextW(page.exportLabel, launch ? L"入口偏移" : RvaMode(mode) ? L"模块内偏移" :
        ImageMode(mode) ? L"导出函数" : L"数据导出");
    ::SendMessageW(page.exportName, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(
        launch ? L"可选；留空使用程序入口点" : RvaMode(mode) ? L"十六进制，如 1A2B0" :
        ImageMode(mode) ? L"区分大小写，如 CreateFileW" : L"区分大小写的导出名"));
    ::SetWindowTextW(page.addressLabel, mode == kImageWritePages ? L"映像页起点" : mode == kPrivatePageExecution ? L"范围起点" : L"地址");
    ::SetWindowTextW(page.pagesLabel, mode == kImageWritePages ? L"监视页数" : L"页数");
    RefreshEchoes(page);
    BindModulePicker(page);
}

// CaptureRoute 判断当前是否把操作交给当前采样的监控会话（当前采样的函数，或所选进程已被监控占用）。
bool CaptureRoute(const Page& page) {
    return CaptureMode(DraftMode(page)) || page.captureInstanceOwned;
}

// LayoutActions 摆放固定动作区：会话 / 控制 / 证据三组，组间多留间距，单步三按钮紧贴；
// 状态行放在最后一行右侧，不够宽时另起一行。arrange=false 只计算高度。返回占用高度。
int LayoutActions(Page& page, int left, int top, int width, bool arrange) {
    const int gap = Scale(8), row = Scale(28);
    std::vector<std::vector<HWND>> groups; // groups 用途：按组排列的动作按钮。
    if (CaptureRoute(page)) {
        groups = {{page.start}, {page.resume, page.stepInto, page.stepOver, page.stepOut, page.cancelStep},
            {page.returnCapture, page.showToolbar}};
    } else {
        groups = {{page.start, page.close},
            {page.pause, page.resume, page.stepInto, page.stepOver, page.stepOut, page.cancelStep, page.followExecution},
            {page.readMemory, page.saveMemory, page.saveExecution}, {page.showToolbar}};
    }
    const int right = left + (std::max)(1, width);
    int x = left; // x 用途：下一个按钮的左边。
    int y = top; // y 用途：当前行的上边。
    for (const auto& group : groups) {
        for (const HWND button : group) {
            if (!Shown(button)) continue;
            const int buttonWidth = ButtonWidth(button);
            if (x > left && x + buttonWidth > right) {
                x = left;
                y += row + gap;
            }
            if (arrange) ::MoveWindow(button, x, y, buttonWidth, row, TRUE);
            const bool tight = button == page.stepInto || button == page.stepOver; // 单步三按钮之间不留缝。
            x += buttonWidth + (tight ? 0 : gap);
        }
        x += gap; // 组与组之间多留一段间距。
    }
    if (page.status) {
        if (right - x >= Scale(220)) {
            if (arrange) ::MoveWindow(page.status, x, y, right - x, row, TRUE);
        } else {
            y += row + gap;
            if (arrange) ::MoveWindow(page.status, left, y, right - left, row, TRUE);
        }
    }
    return y + row - top;
}

// SelectResultTab 切换结果页签：0 概要、1 完整记录、2 私有范围候选（首次切换时创建）。
void SelectResultTab(Page& page, int index);

void Layout(Page& page) {
    if (!page.receipt || !page.resultTabs) return; // 创建阶段不访问尚未创建的控件。
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int fullWidth = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const bool columns = fullWidth >= Scale(840); // 宽窗参数在左、结果在右；窄窗上下排列。
    const int panelWidth = columns ? (std::min)(Scale(480), fullWidth / 2) : fullWidth;
    const int width = (std::max)(1, panelWidth - ::GetSystemMetrics(SM_CXVSCROLL)); // 参数正文扣除滚动条。
    const bool stacked = width < Scale(360); // 窄时标签单独一行。
    const int label = Scale(96);
    const int echoHeight = Scale(20);
    const auto place = [](HWND child, int x, int y, int w, int h) {
        ::MoveWindow(child, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    const auto show = [](HWND child, bool visible) { ::ShowWindow(child, visible ? SW_SHOWNA : SW_HIDE); };
    // 模式决定显示哪些参数；隐藏只影响呈现，草稿值保留。
    const auto mode = DraftMode(page);
    const bool capture = CaptureMode(mode);
    const bool captureControl = CaptureRoute(page);
    const bool launch = mode == kSuspendedImageLaunch;
    const bool cooperative = CooperativeMode(mode);
    const bool image = ImageMode(mode);
    const bool direct = DirectMode(mode);
    const bool needsProcess = !capture && (direct || image);
    const bool needsPath = launch || cooperative;
    const bool needsLocation = launch || image || cooperative;
    const bool rvaEcho = launch || RvaMode(mode);
    const bool pagesField = mode == kPrivatePageExecution || mode == kImageWritePages;
    const bool bytesField = mode == kPrivateWrite || mode == kCooperativeData || mode == kCooperativeRange;
    const bool conditionField = !capture && mode != kImageWritePages && mode != kNoMode;
    const bool imageWriteMode = page.shown.active
        ? (page.shown.binding ? page.shown.binding->imageWritePages : page.shown.request.imageWritePages)
        : mode == kImageWritePages;
    const bool showRanges = !captureControl && !imageWriteMode &&
        (page.shown.active ? page.shown.binding && page.shown.binding->rangeBytes != 0 : mode == kPrivatePageExecution);
    const bool showImageFollow = !captureControl &&
        (page.shown.active ? page.shown.request.imageWritePages : mode == kImageWritePages);
    const bool apiExpanded = Ui::IsParameterFoldSectionExpanded(page.apiFold);
    for (const HWND control : {page.captureMemberLabel, page.captureMember}) show(control, capture);
    for (const HWND control : {page.processLabel, page.processPicker}) show(control, needsProcess);
    for (const HWND control : {page.moduleLabel, page.modulePicker}) show(control, image);
    for (const HWND control : {page.pathLabel, page.path, page.browse}) show(control, needsPath);
    for (const HWND control : {page.exportLabel, page.exportName}) show(control, needsLocation);
    show(page.exportEcho, needsLocation && rvaEcho);
    for (const HWND control : {page.addressLabel, page.privateAddress, page.addressEcho}) show(control, direct);
    for (const HWND control : {page.pagesLabel, page.privatePages}) show(control, pagesField);
    for (const HWND control : {page.bytesLabel, page.bytes}) show(control, bytesField);
    for (const HWND control : {page.conditionLabel, page.condition}) show(control, conditionField);
    for (const HWND control : {page.imageExecutionLabel, page.imageExecutionAddress, page.imageExecutionEcho, page.followImageExecution})
        show(control, showImageFollow);
    for (const HWND control : {page.rangeTitle, page.rangeSource, page.rangeBaseLabel, page.rangeBase, page.rangeBaseEcho,
        page.rangePagesLabel, page.rangePages, page.addRange}) show(control, showRanges);
    for (const HWND control : {page.projectTitle, page.projectText, page.changeProject, page.memoryTitle, page.memoryBaseLabel,
        page.memoryBase, page.memoryBaseEcho, page.memoryBytesLabel, page.memoryBytes, page.memoryBytesEcho, page.fillRip,
        page.fillRsp, page.apiFold}) show(control, !captureControl);
    for (const HWND control : {page.apiTarget, page.apiProcessLabel, page.apiPicker, page.apiDurationLabel, page.apiDuration, page.captureApi})
        show(control, !captureControl && apiExpanded);
    for (const HWND control : {page.pause, page.followExecution, page.close, page.saveExecution, page.readMemory, page.saveMemory})
        show(control, !captureControl);
    show(page.returnCapture, captureControl);

    int y = 0; // y 用途：参数正文里下一行的上边（参数正文坐标）。
    // field：左侧标签、右侧输入；inputHeight 为输入的可见高度，dropHeight 为下拉框展开高度（0 表示与可见高度相同）。
    const auto field = [&](HWND caption, HWND input, int inputHeight, int dropHeight) {
        place(caption, 0, y + (stacked ? 0 : Scale(5)), stacked ? width : label - Scale(4), Scale(22));
        if (stacked) y += Scale(22);
        place(input, stacked ? 0 : label, y, width - (stacked ? 0 : label), dropHeight ? dropHeight : inputHeight);
        y += inputHeight + gap;
    };
    // echo：回显紧贴在上一个输入框下面（占用原本的行间距并补足高度）。
    const auto echo = [&](HWND echoLabel) {
        place(echoLabel, stacked ? 0 : label, y - gap, width - (stacked ? 0 : label), echoHeight);
        y += echoHeight - gap / 2;
    };
    const auto fullRow = [&](HWND control, int height) {
        place(control, 0, y, width, height);
        y += height + gap;
    };
    fullRow(page.hint, TextHeight(page.hint, width));
    field(page.objectLabel, page.object, row, Scale(240));
    field(page.triggerLabel, page.trigger, row, Scale(240));
    fullRow(page.advanced, Ui::ParameterFoldSectionHeight(page.advanced, width));
    if (capture) field(page.captureMemberLabel, page.captureMember, row, Scale(240));
    if (needsProcess) field(page.processLabel, page.processPicker, Ui::ProcessPickerPreferredHeight(page.processPicker), 0);
    if (image) field(page.moduleLabel, page.modulePicker, Ui::ModulePickerPreferredHeight(page.modulePicker), 0);
    if (needsPath) {
        const int browseWidth = (std::min)(Scale(104), width / 3);
        place(page.pathLabel, 0, y + (stacked ? 0 : Scale(5)), stacked ? width : label - Scale(4), Scale(22));
        if (stacked) y += Scale(22);
        const int inputX = stacked ? 0 : label;
        place(page.path, inputX, y, width - inputX - gap - browseWidth, row);
        place(page.browse, width - browseWidth, y, browseWidth, row);
        y += row + gap;
    }
    if (needsLocation) {
        field(page.exportLabel, page.exportName, row, 0);
        if (rvaEcho) echo(page.exportEcho);
    }
    if (direct) {
        field(page.addressLabel, page.privateAddress, row, 0);
        echo(page.addressEcho);
    }
    if (pagesField) field(page.pagesLabel, page.privatePages, row, 0);
    if (bytesField) field(page.bytesLabel, page.bytes, row, Scale(180));
    if (conditionField) field(page.conditionLabel, page.condition, row, 0);
    if (showImageFollow) {
        y += gap;
        field(page.imageExecutionLabel, page.imageExecutionAddress, row, 0);
        echo(page.imageExecutionEcho);
        place(page.followImageExecution, stacked ? 0 : label, y, (std::min)(ButtonWidth(page.followImageExecution), width), row);
        y += row + gap;
    }
    if (showRanges) {
        y += gap;
        fullRow(page.rangeTitle, TextHeight(page.rangeTitle, width));
        fullRow(page.rangeSource, TextHeight(page.rangeSource, width));
        field(page.rangeBaseLabel, page.rangeBase, row, 0);
        echo(page.rangeBaseEcho);
        field(page.rangePagesLabel, page.rangePages, row, 0);
        place(page.addRange, stacked ? 0 : label, y, (std::min)(ButtonWidth(page.addRange), width), row);
        y += row + gap;
    }
    if (!captureControl) {
        // 保存与读取内存：分区之间留白大于区内行距。
        y += gap;
        fullRow(page.projectTitle, Scale(22));
        const int changeWidth = (std::min)(ButtonWidth(page.changeProject), width / 3);
        const int projectHeight = (std::max)(row, TextHeight(page.projectText, (std::max)(1, width - changeWidth - gap)));
        place(page.projectText, 0, y + Scale(4), width - changeWidth - gap, projectHeight);
        place(page.changeProject, width - changeWidth, y, changeWidth, row);
        y += projectHeight + gap;
        fullRow(page.memoryTitle, Scale(22));
        field(page.memoryBaseLabel, page.memoryBase, row, 0);
        echo(page.memoryBaseEcho);
        field(page.memoryBytesLabel, page.memoryBytes, row, 0);
        echo(page.memoryBytesEcho);
        const int fillX = stacked ? 0 : label;
        const int ripWidth = ButtonWidth(page.fillRip);
        place(page.fillRip, fillX, y, ripWidth, row);
        place(page.fillRsp, fillX + ripWidth + gap, y, ButtonWidth(page.fillRsp), row);
        y += row + gap;
        y += gap;
        fullRow(page.apiFold, Ui::ParameterFoldSectionHeight(page.apiFold, width));
        if (apiExpanded) {
            fullRow(page.apiTarget, TextHeight(page.apiTarget, width));
            field(page.apiProcessLabel, page.apiPicker, Ui::ProcessPickerPreferredHeight(page.apiPicker), 0);
            field(page.apiDurationLabel, page.apiDuration, row, 0);
            place(page.captureApi, stacked ? 0 : label, y, (std::min)(ButtonWidth(page.captureApi), width), row);
            y += row + gap;
        }
    }
    // 固定动作区：先测量高度，再给参数视口分配剩余空间（参数内容短时不留空白）。
    const int actionHeight = LayoutActions(page, edge, 0, panelWidth, false);
    const int available = columns
        ? (std::max)(Scale(80), static_cast<int>(area.bottom) - 2 * edge - gap - actionHeight)
        : (std::max)(Scale(64), (static_cast<int>(area.bottom) - actionHeight - 3 * edge) / 2);
    const int viewportHeight = (std::max)(Scale(64), (std::min)(y, available));
    page.parameters.Layout(edge, edge, panelWidth, viewportHeight, y);
    const int actionTop = edge + viewportHeight + gap;
    LayoutActions(page, edge, actionTop, panelWidth, true);
    // 结果区：工具行（复制 / 导出 / 查看采样）+ 页签。
    const int resultX = columns ? edge + panelWidth + gap : edge;
    const int resultY = columns ? edge : actionTop + actionHeight + gap;
    const int resultWidth = columns ? (std::max)(1, fullWidth - panelWidth - gap) : fullWidth;
    const int resultBottom = static_cast<int>(area.bottom) - edge;
    int toolX = resultX; // toolX 用途：工具行下一个按钮的左边。
    for (const HWND button : {page.copyReceipt, page.exportReceipt, page.openSample}) {
        const int buttonWidth = ButtonWidth(button);
        place(button, toolX, resultY, buttonWidth, row);
        toolX += buttonWidth + gap;
    }
    const int tabsY = resultY + row + gap;
    place(page.resultTabs, resultX, tabsY, resultWidth, resultBottom - tabsY);
    RECT display = Ui::GetTabDisplayRect(page.resultTabs);
    ::MapWindowPoints(page.resultTabs, page.hwnd, reinterpret_cast<POINT*>(&display), 2);
    for (const HWND content : {page.summary, page.receipt, page.candidates}) {
        if (content) place(content, display.left, display.top, display.right - display.left, display.bottom - display.top);
    }
    show(page.summary, page.resultTab == 0);
    show(page.receipt, page.resultTab == 1);
    if (page.candidates) show(page.candidates, page.resultTab == 2 && !captureControl);
    UpdateActionToolRects(page);
}

// ParseMemoryInputs 把读取起点（十六进制）和长度（十进制）解析成后端接受的文字（0x 前缀十六进制 / 十进制）。
// 失败时 error 返回中文原因。返回 true 表示两项都有效。
bool ParseMemoryInputs(const Page& page, std::wstring& base, std::wstring& bytes, std::wstring& error) {
    std::uint64_t address = 0; // address 用途：读取起点。
    std::uint64_t length = 0; // length 用途：读取长度。
    Ui::AddressParseOptions addressOptions;
    addressOptions.fieldName = L"读取起点";
    Ui::CountParseOptions countOptions;
    countOptions.fieldName = L"读取长度";
    if (!Ui::ParseAddressText(Ui::ReadControlText(page.memoryBase), address, &error, addressOptions) ||
        !Ui::ParseDecimalCount(Ui::ReadControlText(page.memoryBytes), length, &error, countOptions)) {
        return false;
    }
    wchar_t hex[24]{}; // hex 用途：后端要求的 0x 前缀十六进制文字。
    swprintf_s(hex, L"0x%llX", static_cast<unsigned long long>(address));
    base = hex;
    bytes = std::to_wstring(length);
    return true;
}

// PrepareStopMemory 从停点和页面草稿组装一次读取计划（只读按钮与内存转储共用）；不查询目标。
bool PrepareStopMemory(const std::shared_ptr<const native::NativeControlResult>& stop,
    const std::wstring& base, const std::wstring& bytes, native::ProcessMemorySnapshotRequest& request,
    LightMemoryInputRejection& rejection) {
    if (!stop || !stop->responsibility || !stop->group) return false;
    native::ProcessGroupResult view;
    native::ProcessGroupMember member;
    member.target = {stop->pid, stop->processCreationTime};
    member.control = *stop;
    member.stop = native::ProcessGroupStop{member.target, stop->responsibility->groupId,
        stop->responsibility->stopId, stop->responsibility->event, stop->group->stateRevision};
    view.members.push_back(member);
    return PrepareHeldMemoryRequest(view, member.target, stop->group->epoch, base, bytes, request, rejection);
}

// CanPause 判断能否手动暂停，并给出释义（含不可用原因）。
bool CanPause(const Page& page, std::wstring& hint) {
    const auto& result = page.shown;
    hint = L"暂停已接入的目标进程；停下后可以继续或转储内存，手动暂停后不能单步。";
    if (page.retiring || !result.active || result.state == LightDataWatchState::Closing) {
        hint += L"\r\n当前不可用：监视没有运行，或正在结束。";
    } else if (!result.nativeTarget.attached) {
        hint += L"\r\n当前不可用：还没有接入目标。";
    } else if (result.continuing) {
        hint += L"\r\n当前不可用：上一个操作还没完成。";
    } else if (result.armedPause && result.armedPause->state == native::NativeArmedPauseState::Pending) {
        hint += L"\r\n当前不可用：已经在暂停，正在等目标停下。";
    } else if (result.state != LightDataWatchState::Armed || !result.displayedSession ||
        !native::CanPauseDataWatchSession(*result.displayedSession)) {
        hint += L"\r\n当前不可用：目标已经停下，或正在单步、恢复。";
    } else {
        return true;
    }
    return false;
}

// CanDumpMemory 判断能否内存转储（读取并保存），并给出释义（含范围或不可用原因）。
bool CanDumpMemory(const Page& page, std::wstring& hint) {
    const auto& result = page.shown;
    hint = L"读取停下目标在内存范围内的数据并保存到项目；缺页会保留已读到的部分。";
    if (result.memoryProject.sampleId.empty()) {
        hint += L"\r\n当前不可用：没有打开项目，开始监视前请先在“项目”页打开项目。";
        return false;
    }
    if (result.memoryProject.archiveBlocked) {
        hint += L"\r\n当前不可用：之前的内存保存失败，已停止保存；请查看完整记录。";
        return false;
    }
    if (page.retiring || !result.active || result.continuing || result.state == LightDataWatchState::Closing ||
        !result.displayedStop || !result.displayedStop->group || result.displayedStop->group->historical ||
        result.displayedStop->group->state != native::GroupState::HeldComplete || !native::DataWatchHeldStop(*result.displayedStop)) {
        hint += L"\r\n当前不可用：目标没有完整停下，或有操作尚未完成。";
        return false;
    }
    std::wstring base, bytes, error;
    if (!ParseMemoryInputs(page, base, bytes, error)) {
        hint += L"\r\n当前不可用：" + error;
        return false;
    }
    native::ProcessMemorySnapshotRequest request;
    LightMemoryInputRejection rejection;
    if (!PrepareStopMemory(result.displayedStop, base, bytes, request, rejection)) {
        hint += L"\r\n当前不可用：" + LightMemoryInputRejectionText(rejection);
        return false;
    }
    hint += L"\r\n范围：从 " + base + L" 开始 " + Ui::FormatCount(std::wcstoull(bytes.c_str(), nullptr, 10)) + L" 字节。";
    return true;
}

bool SameCaptureMember(const native::ExecutionGroupSessionEntry& first, const native::ExecutionGroupSessionEntry& second) {
    return first.owner == second.owner && first.control.pid == second.control.pid &&
        first.control.processCreationTime == second.control.processCreationTime;
}

const CaptureControl::ExecutionState* CaptureState(const Page& page, const native::ExecutionGroupSessionEntry& entry) {
    const CaptureControl::ExecutionState* latest = nullptr;
    for (const auto& state : page.captureShown.states) {
        if (SameCaptureMember(state.request.displayed, entry) && (!latest || state.request.revision > latest->request.revision))
            latest = &state;
    }
    return latest; // 取消单步与被取消的单步可同时保留，不以数组顺序冒充最近请求。
}

// 只判断监控会话已发布的完整显示值；现场与暂停来源仍由监控会话最终核验。
bool CaptureMatches(const native::NativeControlResult& displayed, const native::NativeControlResult& current,
    CaptureControl::ExecutionAction action) {
    using Action = CaptureControl::ExecutionAction;
    if (action == Action::CancelStep)
        return displayed.step && current.step && displayed.step->state == native::NativeStepState::Running &&
            current.step->state == native::NativeStepState::Running && native::OwnedExecutionGroup::MatchesStep(displayed, current);
    if (action == Action::BindImage) {
        // 设置函数断点是同一活会话的动作；两份票据分别须完整，跨事件核验交给监控会话。
        const bool displayedLive = native::OwnedExecutionGroup::Matches(displayed, displayed) ||
            native::OwnedExecutionGroup::MatchesPause(displayed, displayed);
        const bool currentLive = native::OwnedExecutionGroup::Matches(current, current) ||
            native::OwnedExecutionGroup::MatchesPause(current, current);
        return displayedLive && currentLive;
    }
    const bool held = native::OwnedExecutionGroup::Matches(displayed, current);
    if (action == Action::Resume) return held;
    if (!CaptureControl::IsExecutionStep(action) || !held || displayed.stopReason == native::NativeStopReason::ManualPause ||
        current.stopReason == native::NativeStopReason::ManualPause)
        return false;
    const auto* write = current.breakpoint && current.breakpoint->imageWritePages && current.breakpoint->imageWrite
        ? &*current.breakpoint->imageWrite : nullptr;
    return (!write || write->completed || (write->advanceSupported && action != Action::StepOut));
}

bool CaptureReady(const Page& page, CaptureControl::ExecutionAction action) {
    if (page.retiring || page.shown.active || !page.captureShown.active || !page.captureSelected) return false;
    if (action == CaptureControl::ExecutionAction::BindImage && !ImageMode(DraftMode(page))) return false;
    if (action == CaptureControl::ExecutionAction::BindImage && !page.definitionId.empty() &&
        page.definitionProjectId != page.captureShown.projectId) return false;
    const auto& selected = *page.captureSelected;
    const auto found = std::find_if(page.captureShown.entries.begin(), page.captureShown.entries.end(), [&](const auto& entry) {
        return SameCaptureMember(entry, selected);
    });
    if (found == page.captureShown.entries.end() || selected.owner.sampleId != page.captureShown.sampleId) return false;
    for (const auto& state : page.captureShown.states) {
        if (!SameCaptureMember(state.request.displayed, selected) || state.completed) continue;
        const bool cancellingOriginal = action == CaptureControl::ExecutionAction::CancelStep &&
            CaptureControl::IsExecutionStep(state.request.action) && state.step && selected.control.step &&
            state.step->state == native::NativeStepState::Running && state.step->request == selected.control.step->request;
        if (!cancellingOriginal) return false;
    }
    return CaptureMatches(selected.control, found->control, action);
}

void PublishToolbar(Page& page) {
    if (!page.controlPort || !page.controlSource) return;
    LightNativeControlState state;
    if (CaptureRoute(page)) {
        state.projectId = page.captureShown.projectId;
        state.sampleId = page.captureShown.sampleId;
        state.scope = L"断点页 · 当前采样的函数";
        if (page.captureSelected) state.scope += L"\r\n所选成员：" + DataWatchCaptureMemberText(*page.captureSelected);
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::Continue)] = CaptureReady(page, CaptureControl::ExecutionAction::Resume);
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepInto)] = CaptureReady(page, CaptureControl::ExecutionAction::StepInto);
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOverCall)] = CaptureReady(page, CaptureControl::ExecutionAction::StepOver);
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOut)] = CaptureReady(page, CaptureControl::ExecutionAction::StepOut);
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::CancelStep)] = CaptureReady(page, CaptureControl::ExecutionAction::CancelStep);
        state.canStepOut = state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOut)];
        state.pauseHint = L"当前不可用：当前采样的成员由“监控与事件”页暂停和结束。";
        state.dumpHint = L"当前不可用：当前采样的函数模式不支持内存转储。";
        page.publishingToolbar = true;
        page.controlPort->Publish(page.controlSource, std::move(state));
        page.publishingToolbar = false;
        return;
    }
    state.projectDirectory = page.shown.memoryProject.projectDirectory; // 只传本次会话实际使用的项目。
    state.projectId = page.shown.projectId;
    state.sampleId = page.shown.memoryProject.sampleId;
    const auto enable = [&](LightNativeControlAction action, HWND button) {
        state.enabled[static_cast<std::size_t>(action)] = !page.retiring && ::IsWindowEnabled(button);
    };
    const auto* writeObservation = page.shown.displayedStop && page.shown.displayedStop->breakpoint &&
        page.shown.displayedStop->breakpoint->imageWrite
        ? &*page.shown.displayedStop->breakpoint->imageWrite : nullptr; // 控制条只看当前停点的映像写入观察。
    const bool imageWriteBefore = writeObservation && !writeObservation->completed;
    const bool imageWriteAdvanceSupported = !imageWriteBefore || writeObservation->advanceSupported;
    enable(LightNativeControlAction::Continue, page.resume);
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::Continue)] =
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::Continue)] && imageWriteAdvanceSupported;
    const bool canStep = !page.retiring && page.shown.displayedStop && !page.shown.continuing &&
        page.shown.stopReason != native::NativeStopReason::ManualPause && imageWriteAdvanceSupported;
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepInto)] = canStep;
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOverCall)] = canStep;
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOut)] = canStep && !imageWriteBefore;
    state.canStepOut = state.enabled[static_cast<std::size_t>(LightNativeControlAction::StepOut)];
    enable(LightNativeControlAction::CancelStep, page.cancelStep);
    enable(LightNativeControlAction::Detach, page.close);
    state.attached = page.shown.nativeTarget.attached; // 路由依据实际附加，不以按钮可用性决定。
    state.canPause = CanPause(page, state.pauseHint);
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::Pause)] = state.canPause;
    state.canDump = CanDumpMemory(page, state.dumpHint);
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::DumpMemory)] = state.canDump;
    state.scope = L"断点页 · " + DataWatchProcessText(page.shown.pid, page.shown.creation);
    if (!page.shown.active) state.scope += L" · 未运行";
    state.scope += L"\r\n" + DataWatchStateText(page.shown);
    if (page.shown.request.imageExecutionAttachment || page.shown.request.suspendedImageLaunch) {
        state.scope += L"\r\n" + LeafName(page.shown.request.executable) + L" · " + DataWatchImageSiteText(page.shown.request);
    }
    const auto range = page.shown.binding ? page.shown.binding->rangeBytes : page.shown.request.privateRangeBytes; // 当前实际范围。
    const bool imageWriteMode = page.shown.binding ? page.shown.binding->imageWritePages : page.shown.request.imageWritePages;
    if (range) {
        state.scope += imageWriteMode ? L"\r\n写入监视范围 " : L"\r\n执行监视范围 ";
        state.scope += std::to_wstring(range / 4096) + L" 页";
        if (!imageWriteMode && page.shown.binding && !page.shown.binding->executionRanges.empty()) {
            std::uint64_t total = 0;
            for (const auto& item : page.shown.binding->executionRanges) total += item.bytes;
            state.scope += L" · 已纳入 " + std::to_wstring(total / 4096) + L" 页";
        }
    }
    page.publishingToolbar = true;
    page.controlPort->Publish(page.controlSource, std::move(state));
    page.publishingToolbar = false;
}

// 原请求结果不依赖当前草稿或活动成员；停止监控后仍按身份与修订从原结果源读取。
void RefreshCaptureResults(Page& page) {
    if (!page.captureLastState) return;
    const auto& previous = page.captureLastState->request;
    const auto states = page.captureResultSource ? page.captureResultSource->ReadExecutionStates() : page.captureShown.states;
    const auto found = std::find_if(states.begin(), states.end(), [&](const auto& state) {
        return state.request.revision == previous.revision && SameCaptureMember(state.request.displayed, previous.displayed);
    });
    if (found != states.end()) page.captureLastState = *found;
    if (page.captureInterruptedState) {
        const auto& original = page.captureInterruptedState->request;
        const auto interrupted = std::find_if(states.begin(), states.end(), [&](const auto& state) {
            return state.request.revision == original.revision && SameCaptureMember(state.request.displayed, original.displayed);
        });
        if (interrupted != states.end()) page.captureInterruptedState = *interrupted;
    }
}

// CaptureStateText 返回一次成员请求的“已完成/处理中（阶段，Win32）”说明。
std::wstring CaptureStateText(const CaptureControl::ExecutionState& state) {
    return std::wstring(state.completed ? L"已完成" : L"处理中") + L"（阶段 " +
        std::wstring(state.stage.begin(), state.stage.end()) + L"，Win32 " + std::to_wstring(state.error) + L"）";
}

std::wstring CaptureReceiptText(const Page& page) {
    std::wstring text;
    if (page.captureLastState) {
        const auto& state = *page.captureLastState;
        const auto& request = state.request;
        text += L"\r\n\r\n最近一次请求：" + std::wstring(DataWatchCaptureActionText(request.action)) + L" · " + CaptureStateText(state);
        text += L"\r\n成员：" + DataWatchCaptureMemberText(request.displayed);
        if (request.action == CaptureControl::ExecutionAction::BindImage) {
            text += L"\r\n模块：" + request.modulePath;
            text += request.rva ? L"\r\n模块内偏移：" + Ui::FormatAddress(*request.rva)
                : L"\r\n导出函数：" + std::wstring(request.exactExport.begin(), request.exactExport.end());
            text += page.captureRequestDefinitionId.empty() ? std::wstring(L"\r\n位置：手动填写") :
                L"\r\n位置来自断点定义 " + std::wstring(page.captureRequestDefinitionId.begin(), page.captureRequestDefinitionId.end());
            if (state.completed && state.error == ERROR_SUCCESS) text += L"\r\n函数断点已设置；目标保持停下，需要手动继续。";
        }
        text += L"\r\n" + DataWatchCaptureTechnicalText(request.displayed);
        text += DataWatchCaptureStopText(request.displayed.control);
        text += L"\r\n请求修订 " + std::to_wstring(request.revision);
        if (state.step) text += DataWatchCaptureStepText(*state.step);
    }
    if (page.captureInterruptedState) {
        const auto& state = *page.captureInterruptedState;
        text += L"\r\n\r\n被取消的单步：" + std::wstring(DataWatchCaptureActionText(state.request.action)) + L" · " + CaptureStateText(state);
        text += L"\r\n成员：" + DataWatchCaptureMemberText(state.request.displayed);
        text += DataWatchCaptureStopText(state.request.displayed.control);
        text += L"\r\n请求修订 " + std::to_wstring(state.request.revision);
        if (state.step) text += DataWatchCaptureStepText(*state.step);
    }
    return text;
}

// SummarySignature 把字段分组拼成一段文字，用来判断概要是否需要重设。
std::wstring SummarySignature(const std::vector<Ui::FieldGroup>& groups) {
    std::wstring signature;
    for (const auto& group : groups) {
        signature += group.title + L"\x1F";
        for (const auto& field : group.fields) signature += field.name + L"\x1E" + field.value + L"\x1D";
    }
    return signature;
}

// ApplySummary 只在内容变化时更新“概要”字段，保留用户折叠状态与选择。
void ApplySummary(Page& page, std::vector<Ui::FieldGroup> groups) {
    auto signature = SummarySignature(groups);
    if (signature == page.summaryText) return;
    page.summaryText = std::move(signature);
    Ui::SetFieldListGroups(page.summary, std::move(groups));
}

// ApplyRecord 更新完整记录（附上最近消息）；内容不变时不重写，保留滚动位置。
void ApplyRecord(Page& page, std::wstring text) {
    if (!page.message.empty()) text += L"\r\n\r\n最近消息：" + page.message;
    if (text == page.shownText) return;
    page.shownText = std::move(text);
    ::SetWindowTextW(page.receipt, page.shownText.c_str());
}

// UpdateCaptureStatus 刷新“当前采样的函数”模式下的状态行与按钮释义。
void UpdateCaptureStatus(Page& page) {
    const bool bindReady = ::IsWindowEnabled(page.start) != FALSE;
    const bool resumeReady = ::IsWindowEnabled(page.resume) != FALSE;
    const std::wstring stopReason = page.captureSelected ? L"所选成员没有停下，或有请求正在处理。" : L"还没有选择成员。";
    SetActionTip(page, kSlotStart, TipWithReason(L"在所选成员的模块函数上设置断点；设置后目标保持停下，需要手动继续。", bindReady,
        page.captureSelected ? L"所选成员当前不能设置断点，或位置来自其它项目的断点定义。" : L"还没有选择成员。"));
    SetActionTip(page, kSlotResume, TipWithReason(L"让所选成员继续运行。", resumeReady, stopReason));
    SetActionTip(page, kSlotStepInto, TipWithReason(L"执行一条指令后停下，遇到调用会进入函数。", ::IsWindowEnabled(page.stepInto) != FALSE, stopReason));
    SetActionTip(page, kSlotStepOver, TipWithReason(L"执行完当前调用后停下。", ::IsWindowEnabled(page.stepOver) != FALSE, stopReason));
    SetActionTip(page, kSlotStepOut, TipWithReason(L"执行到当前函数返回上一层后停下。", ::IsWindowEnabled(page.stepOut) != FALSE, stopReason));
    SetActionTip(page, kSlotCancelStep, TipWithReason(L"取消所选成员正在进行的单步。", ::IsWindowEnabled(page.cancelStep) != FALSE,
        L"所选成员没有进行中的单步。"));
    SetActionTip(page, kSlotReturn, TipWithReason(L"回到“监控与事件”页查看当前采样；不执行任何操作。",
        ::IsWindowEnabled(page.returnCapture) != FALSE, L"当前采样已结束或不可用。"));
    SetActionTip(page, kSlotShowToolbar, L"显示浮动控制条，切换页面时也能继续、单步或暂停。");
    if (!page.message.empty()) {
        Ui::SetParameterStatus(page.status, page.messageKind, page.message);
    } else if (page.retiring) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Blocked, L"正在关闭行为分析，暂不能操作");
    } else if (page.captureShown.entries.empty()) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Blocked, L"当前采样没有可操作的成员");
    } else if (!page.captureSelected) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Hint, L"选择一个采样成员");
    } else if (bindReady) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Hint, L"可以设置函数断点");
    } else if (resumeReady) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Hint, L"成员已停下，可以继续或单步");
    } else {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Blocked, L"所选成员当前不能操作");
    }
}

// 沿原采集通知复制内存快照；“当前采样的函数”模式不新增定时器或调试查询。
void RefreshCapture(Page& page) {
    std::vector<std::wstring> labels; // labels 用途：成员下拉框的显示文字。
    int selectedIndex = -1;
    for (std::size_t index = 0; index < page.captureShown.entries.size(); ++index) {
        const auto& entry = page.captureShown.entries[index];
        labels.push_back(DataWatchCaptureMemberText(entry));
        if (page.captureSelected && SameCaptureMember(*page.captureSelected, entry)) {
            selectedIndex = static_cast<int>(index);
            page.captureSelected = entry; // 同一成员更新整份数据，绝不按行号换成后来的成员。
        }
    }
    if (labels != page.captureMemberLabels) {
        ::SendMessageW(page.captureMember, CB_RESETCONTENT, 0, 0);
        bool filled = true; // filled 用途：成员列表是否完整显示。
        for (const auto& item : labels) {
            if (::SendMessageW(page.captureMember, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item.c_str())) < 0) {
                filled = false;
                break;
            }
        }
        if (filled) {
            page.captureMemberLabels = std::move(labels);
        } else {
            ::SendMessageW(page.captureMember, CB_RESETCONTENT, 0, 0);
            page.captureMemberLabels.clear();
            page.captureShown.entries.clear(); // 显示不完整时不给未显示的成员控制资格。
            selectedIndex = -1;
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"成员列表显示失败，请切回本页重试；位置草稿保留。");
        }
    }
    ::SendMessageW(page.captureMember, CB_SETCURSEL, static_cast<WPARAM>(selectedIndex), 0);
    BindModulePicker(page);
    for (const auto control : {page.pause, page.followExecution, page.close, page.saveExecution, page.readMemory, page.saveMemory}) {
        ::EnableWindow(control, FALSE);
    }
    const bool editable = !page.retiring && !page.shown.active;
    for (const auto control : {page.object, page.trigger, page.path, page.browse, page.exportName, page.modulePicker}) {
        ::EnableWindow(control, editable);
    }
    for (const auto control : {page.processPicker, page.privateAddress, page.privatePages}) {
        ::EnableWindow(control, editable);
    }
    for (const auto control : {page.bytes, page.condition, page.addRange, page.imageExecutionAddress, page.followImageExecution,
        page.memoryBase, page.memoryBytes, page.fillRip, page.fillRsp, page.apiPicker, page.apiDuration, page.captureApi, page.openSample}) {
        ::EnableWindow(control, FALSE); // 草稿保留，但不能从这里另行附加同一个进程。
    }
    ::EnableWindow(page.captureMember, editable && !page.captureShown.entries.empty());
    ::EnableWindow(page.start, CaptureReady(page, CaptureControl::ExecutionAction::BindImage));
    ::EnableWindow(page.resume, CaptureReady(page, CaptureControl::ExecutionAction::Resume));
    ::EnableWindow(page.stepInto, CaptureReady(page, CaptureControl::ExecutionAction::StepInto));
    ::EnableWindow(page.stepOver, CaptureReady(page, CaptureControl::ExecutionAction::StepOver));
    ::EnableWindow(page.stepOut, CaptureReady(page, CaptureControl::ExecutionAction::StepOut));
    ::EnableWindow(page.cancelStep, CaptureReady(page, CaptureControl::ExecutionAction::CancelStep));
    ::EnableWindow(page.returnCapture, !page.retiring && page.controlPort && page.captureShown.resultSource &&
        !page.captureShown.projectId.empty() && !page.captureShown.sampleId.empty());

    // 完整记录：结论在前，内部编号在后。
    std::wstring text = page.captureShown.active ? L"当前采样的监控：进行中" : L"当前采样的监控：已结束或只能查看";
    text += L"\r\n采样：" + std::wstring(page.captureShown.sampleId.begin(), page.captureShown.sampleId.end());
    text += L"\r\n只能选择当前采样里正在监控的进程。设置函数断点后目标保持停下，需要手动继续。";
    if (!page.definitionId.empty()) {
        text += L"\r\n位置来自断点定义 " + std::wstring(page.definitionId.begin(), page.definitionId.end());
        if (page.definitionProjectId != page.captureShown.projectId) text += L"（属于其它项目，不能用于当前采样）";
    } else {
        text += L"\r\n位置为手动填写。";
    }
    if (page.shown.active) text += L"\r\n断点页自己的监视还没有结束，请先点“结束并恢复”。";
    if (page.captureShown.entries.empty()) text += L"\r\n当前没有可操作的成员，请到“监控与事件”页查看监控状态。";
    if (page.captureInstanceOwned && page.captureShown.entries.empty()) {
        text += L"\r\n所选进程仍由当前采样的监控占用；点“返回监控采样”查看。在它结束之前不能另行附加。";
    }
    std::vector<Ui::FieldGroup> groups; // groups 用途：概要字段。
    Ui::FieldGroup state{L"状态", {}};
    state.fields.push_back({L"监控", page.captureShown.active ? L"当前采样：进行中" : L"当前采样：已结束或只能查看"});
    std::vector<Ui::FieldEntry> technical; // technical 用途：技术信息组字段。
    technical.push_back({L"采样编号", std::wstring(page.captureShown.sampleId.begin(), page.captureShown.sampleId.end())});
    if (!page.captureSelected) {
        text += L"\r\n请选择一个成员；选择和编辑位置不会执行任何操作。";
        state.fields.push_back({L"成员", L"未选择"});
    } else {
        const auto& entry = *page.captureSelected;
        const auto& control = entry.control;
        const wchar_t* memberState = native::OwnedExecutionGroup::Matches(control, control) ? L"已停下，可以操作" :
            native::OwnedExecutionGroup::MatchesPause(control, control) ? L"运行中，可以先暂停再设置断点" :
            CaptureMatches(control, control, CaptureControl::ExecutionAction::CancelStep) ? L"单步进行中（可以取消）" :
            L"当前不能操作";
        text += selectedIndex >= 0 ? L"\r\n\r\n所选成员：" : L"\r\n\r\n上次所选成员（已不能操作）：";
        text += DataWatchCaptureMemberText(entry) + L" · " + memberState;
        text += control.attached ? L"\r\n已附加" : L"\r\n未附加";
        text += control.clean ? L" · 已清理" : L" · 未清理";
        const std::string_view stage = control.stage ? control.stage : "";
        text += L"（阶段 " + std::wstring(stage.begin(), stage.end()) + L"，Win32 " + std::to_wstring(control.win32Error) + L"）";
        text += L"\r\n" + DataWatchCaptureTechnicalText(entry);
        text += DataWatchCaptureStopText(control);
        if (control.breakpoint) text += L"\r\n当前断点地址 " + Ui::FormatAddress(control.breakpoint->address);
        if (control.step) text += DataWatchCaptureStepText(*control.step);
        state.fields.push_back({L"成员", DataWatchCaptureMemberText(entry), std::to_wstring(control.pid)});
        state.fields.push_back({L"成员状态", memberState});
        if (control.breakpoint) state.fields.push_back({L"断点地址", Ui::FormatAddress(control.breakpoint->address)});
        if (const auto* request = CaptureState(page, entry); request && !request->completed) {
            text += L"\r\n所选成员有请求正在处理 · 修订 " + std::to_wstring(request->request.revision);
            state.fields.push_back({L"正在处理", DataWatchCaptureActionText(request->request.action)});
        }
        technical.push_back({L"成员会话", std::wstring(entry.owner.sessionId.begin(), entry.owner.sessionId.end())});
        technical.push_back({L"启动时间原值", Ui::FormatFileTimeRaw(control.processCreationTime)});
    }
    if (page.captureLastState) {
        state.fields.push_back({L"最近请求", std::wstring(DataWatchCaptureActionText(page.captureLastState->request.action)) +
            L" · " + CaptureStateText(*page.captureLastState)});
    }
    if (!page.message.empty()) state.fields.push_back({L"最近消息", page.message});
    groups.push_back(std::move(state));
    groups.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
    ApplySummary(page, std::move(groups));
    ApplyRecord(page, text + CaptureReceiptText(page));
    UpdateCaptureStatus(page);
    PublishToolbar(page);
    if (page.displayTimer && !page.shown.active) {
        ::KillTimer(page.hwnd, kDisplayTimer);
        page.displayTimer = false;
    }
}

// PrefillMemoryRange 目标刚停下且读取起点为空时，自动填入命中地址（或指令地址）和默认长度 256 字节。
void PrefillMemoryRange(Page& page) {
    const auto& result = page.shown;
    if (!result.displayedStop || result.displayedStop == page.prefilledStop) return;
    page.prefilledStop = result.displayedStop;
    if (!Ui::ReadControlText(page.memoryBase).empty()) return; // 用户已填的范围不覆盖。
    std::uint64_t base = 0; // base 用途：要填入的读取起点。
    DataWatchRegisters registers;
    if (result.lastHit && result.lastHit->execution && result.lastHit->address) {
        base = result.lastHit->address;
    } else if (DataWatchStopRegisters(result, registers)) {
        base = registers.rip;
    } else if (result.binding && result.binding->address) {
        base = result.binding->address;
    }
    if (!base) return;
    ::SetWindowTextW(page.memoryBase, Ui::FormatAddress(base).c_str());
    if (Ui::ReadControlText(page.memoryBytes).empty()) ::SetWindowTextW(page.memoryBytes, L"256");
    RefreshEchoes(page);
}

// StartHint 返回开始之前的提示：缺什么参数，或参数已就绪。
std::wstring StartHint(const Page& page) {
    const auto mode = DraftMode(page);
    if (mode == kNoMode) return L"先选择监视对象和触发方式";
    Ui::ProcessPickerSelection process;
    if (!CaptureMode(mode) && (DirectMode(mode) || ImageMode(mode)) && !Ui::GetProcessPickerSelection(page.processPicker, process)) {
        return L"选择要附加的进程";
    }
    Ui::ModulePickerSelection module;
    if (ImageMode(mode) && !Ui::GetModulePickerSelection(page.modulePicker, module)) return L"选择函数所在的模块";
    if ((mode == kSuspendedImageLaunch || CooperativeMode(mode)) && Ui::ReadControlText(page.path).empty()) {
        return mode == kSuspendedImageLaunch ? L"选择要启动的程序" : L"选择配合程序";
    }
    if (DirectMode(mode) && Ui::ReadControlText(page.privateAddress).empty()) return L"填写要监视的地址";
    return L"参数已填好，点“" + Ui::ReadControlText(page.start) + L"”开始";
}

void RefreshInner(Page& page) {
    page.shown = page.session.ReadStatus();
    const bool previousCaptureRoute = CaptureRoute(page);
    page.captureShown = page.session.ReadCaptureExecution(); // 与位置类型无关，只读当前采样发布的内存值。
    RefreshCaptureResults(page);
    page.captureInstanceOwned = false;
    const auto draftMode = DraftMode(page);
    if (!page.shown.active && !CaptureMode(draftMode) && (DirectMode(draftMode) || ImageMode(draftMode))) {
        Ui::ProcessPickerSelection selection;
        if (Ui::GetProcessPickerSelection(page.processPicker, selection) && selection.processId && selection.creationTime100ns) {
            const DWORD pid = selection.processId;
            const std::uint64_t creation = selection.creationTime100ns;
            page.captureInstanceOwned = page.session.HasCaptureOwner(pid, creation);
            const auto member = std::find_if(page.captureShown.entries.begin(), page.captureShown.entries.end(), [&](const auto& entry) {
                return entry.control.pid == pid && entry.control.processCreationTime == creation &&
                    entry.owner.sampleId == page.captureShown.sampleId;
            });
            if (page.captureInstanceOwned && page.captureShown.active && member != page.captureShown.entries.end()) {
                page.captureSelected = *member; // 只选择已发布的成员，不另建会话。
            } else if (page.captureInstanceOwned) {
                page.captureSelected.reset(); // 被占用但不在列表里时，不借用上一个目标的票据。
            }
        }
    }
    if (previousCaptureRoute != CaptureRoute(page)) {
        DescribeDraftMode(page);
        Layout(page);
    }
    if (UpdateProjectLine(page)) Layout(page);
    if (CaptureRoute(page)) {
        RefreshCapture(page);
        return;
    }
    const auto& result = page.shown;
    const auto focused = ::GetFocus();
    bool moveFocus = false; // moveFocus 用途：焦点所在控件被禁用时把焦点移走。
    const auto enable = [&](HWND control, bool value) {
        if (static_cast<bool>(::IsWindowEnabled(control)) != value) {
            if (!value && (focused == control || ::IsChild(control, focused))) moveFocus = true;
            ::EnableWindow(control, value);
        }
    };
    const bool idle = !page.retiring && !result.active;
    for (const auto control : {page.object, page.trigger, page.start, page.changeProject}) enable(control, idle);
    const auto kind = draftMode;
    const bool directDraft = DirectMode(kind);
    const bool imageDraft = ImageMode(kind);
    const bool executionDraft = ExecutionMode(kind); // 草稿不改变当前会话。
    const bool currentImageWrite = result.binding ? result.binding->imageWritePages : result.request.imageWritePages;
    const bool imageWriteMode = result.active ? currentImageWrite : kind == kImageWritePages;
    for (const auto control : {page.path, page.browse, page.exportName}) enable(control, idle && !directDraft);
    enable(page.processPicker, idle && (directDraft || imageDraft));
    enable(page.modulePicker, idle && imageDraft);
    enable(page.privateAddress, idle && directDraft);
    enable(page.privatePages, idle && (kind == kPrivatePageExecution || kind == kImageWritePages));
    const bool rangeReady = !currentImageWrite && !page.retiring && !page.preparingRange && result.active &&
        !result.continuing && result.state != LightDataWatchState::Closing &&
        result.displayedStop && result.displayedStop->group && !result.displayedStop->group->historical &&
        result.displayedStop->group->state == native::GroupState::HeldComplete && result.binding && result.binding->rangeBytes &&
        result.binding->state == native::NativeBreakpointState::Held && !result.binding->writeWatchBytes &&
        native::DataWatchHeldStop(*result.displayedStop);
    for (const auto control : {page.rangeBase, page.rangePages, page.addRange}) enable(control, rangeReady);
    std::wstring rangeSource; // rangeSource 用途：新范围草稿的来源说明。
    if (!imageWriteMode) {
        rangeSource = page.rangeOrigin ? L"草稿来自候选：" + FormatLightPrivateExecutionOrigin(*page.rangeOrigin)
            : std::wstring(L"手动填写；也可以在结果区“私有范围候选”里选择。");
        if (page.rangeOrigin && page.rangeOriginSession != result.sessionIdentity) {
            rangeSource += L"\r\n这份草稿属于之前的监视，不能提交；请重新选择候选或手动修改。";
        }
    }
    if (rangeSource != page.rangeSourceText) {
        page.rangeSourceText = std::move(rangeSource);
        ::SetWindowTextW(page.rangeSource, page.rangeSourceText.c_str());
        Layout(page);
    }
    enable(page.bytes, idle && !executionDraft && kind != kImageWritePages);
    enable(page.condition, !page.retiring && kind != kImageWritePages); // 保留条件文字，只在不支持的模式禁用。
    std::wstring pauseHint;
    const bool canPause = CanPause(page, pauseHint);
    enable(page.pause, canPause);
    const auto* writeObservation = result.displayedStop && result.displayedStop->breakpoint &&
        result.displayedStop->breakpoint->imageWritePages && result.displayedStop->breakpoint->imageWrite
        ? &*result.displayedStop->breakpoint->imageWrite : nullptr; // 资格完全来自监控会话发布的快照。
    const bool imageWriteBefore = writeObservation && !writeObservation->completed;
    const bool imageWriteAdvanceSupported = !imageWriteBefore || writeObservation->advanceSupported;
    const bool resumeReady = !page.retiring && result.displayedStop && !result.continuing && imageWriteAdvanceSupported;
    enable(page.resume, resumeReady);
    const bool followReady = !page.retiring && result.displayedStop && !result.continuing &&
        native::CanFollowDataWatchPrivateExecution(*result.displayedStop);
    enable(page.followExecution, followReady);
    const bool imageFollowReady = !page.retiring && result.active && !result.continuing &&
        result.state != LightDataWatchState::Closing && result.displayedStop &&
        LightDataWatchCanFollowImageExecution(*result.displayedStop); // 写入前及历史停点不能转换。
    std::uint64_t imageExecutionAddress = 0; // 只解析独立草稿，不拿写入页起点补空值。
    Ui::AddressParseOptions entryOptions;
    entryOptions.fieldName = L"执行入口";
    const bool imageExecutionAddressValid = Ui::ParseAddressText(Ui::ReadControlText(page.imageExecutionAddress),
        imageExecutionAddress, nullptr, entryOptions);
    enable(page.imageExecutionAddress, !page.retiring && !result.continuing && result.state != LightDataWatchState::Closing);
    enable(page.followImageExecution, imageFollowReady && imageExecutionAddressValid);
    const bool manualPause = result.displayedStop && result.stopReason == native::NativeStopReason::ManualPause;
    const bool stepBaseEnabled = !page.retiring && result.displayedStop && !result.continuing && !manualPause && imageWriteAdvanceSupported;
    enable(page.stepInto, stepBaseEnabled);
    enable(page.stepOver, stepBaseEnabled);
    enable(page.stepOut, stepBaseEnabled && !imageWriteBefore);
    const bool cancelReady = !page.retiring && result.displayedStep && !result.continuing &&
        native::OwnedExecutionGroup::MatchesStep(*result.displayedStep, *result.displayedStep); // 与实际提交共用完整票据。
    enable(page.cancelStep, cancelReady);
    const bool closeReady = !page.retiring && result.active && result.state != LightDataWatchState::Closing;
    enable(page.close, closeReady);
    const bool canArchive = !page.retiring && result.active && !result.continuing &&
        result.state != LightDataWatchState::Closing; // 保存和控制共用同一串行队列资格。
    const bool readReady = canArchive && result.displayedStop && result.displayedStop->group &&
        result.displayedStop->group->state == native::GroupState::HeldComplete;
    enable(page.readMemory, readReady);
    const bool saveMemoryReady = canArchive && !result.memoryProject.sampleId.empty() &&
        !result.memoryProject.archiveBlocked && result.memory && result.memory->snapshot &&
        result.memory->snapshot->round && !result.memory->snapshot->round->pages.empty();
    enable(page.saveMemory, saveMemoryReady);
    const bool saveExecutionReady = canArchive && !result.memoryProject.sampleId.empty() && !result.execution.blocked &&
        result.displayedStop && !manualPause && (native::NativeExecutionFromOwnedStop(*result.displayedStop).has_value() ||
            native::NativeImageWriteFromOwnedStop(*result.displayedStop).has_value());
    enable(page.saveExecution, saveExecutionReady);
    const bool apiReady = canArchive && !page.apiConfirming && result.nativeTarget.attached &&
        !result.memoryProject.projectDirectory.empty() && !result.memoryProject.sampleId.empty();
    enable(page.apiPicker, apiReady);
    enable(page.apiDuration, apiReady);
    enable(page.captureApi, apiReady || (result.apiCapturing && !page.retiring));
    ::SetWindowTextW(page.captureApi, result.apiCapturing ? L"停止 API 采集" : L"注入 Agent 并采集");
    DataWatchRegisters registers;
    const bool hasRegisters = !page.retiring && DataWatchStopRegisters(result, registers);
    enable(page.fillRip, hasRegisters);
    enable(page.fillRsp, hasRegisters);
    enable(page.memoryBase, !page.retiring);
    enable(page.memoryBytes, !page.retiring);
    enable(page.openSample, !page.retiring && !result.memoryProject.sampleId.empty() && page.workspace &&
        ::IsWindow(page.workspace->analysis));
    std::wstring apiTarget = L"调试目标：" + DataWatchProcessText(result.nativeTarget.pid, result.nativeTarget.creationFileTime);
    apiTarget += result.nativeTarget.attached ? L"，已附加" : L"，未附加";
    apiTarget += L"\r\n选择另一个进程，记录它的 API 调用；记录写入当前采样，调试会话不受影响。";
    if (apiTarget != page.apiTargetText) {
        page.apiTargetText = std::move(apiTarget);
        ::SetWindowTextW(page.apiTarget, page.apiTargetText.c_str());
        Layout(page); // 说明高度随文字变化，不查询目标。
    }
    if (moveFocus && !page.retiring && ::IsWindowVisible(page.hwnd)) {
        ::SetFocus(::IsWindowEnabled(page.close) ? page.close : page.receipt);
    }
    PrefillMemoryRange(page);

    // 动作按钮释义（含不可用原因）。
    const std::wstring stopReason = page.retiring ? L"正在关闭。" : !result.displayedStop ? L"目标没有停下。" :
        result.continuing ? L"上一个操作还没完成。" : !imageWriteAdvanceSupported ? L"这条指令不支持受控推进，请结束并恢复。" : L"";
    const std::wstring stepReason = manualPause ? std::wstring(L"手动暂停后不能单步。") : stopReason;
    SetActionTip(page, kSlotStart, TipWithReason(L"按当前参数开始监视；开始前会请你确认目标。", idle,
        page.retiring ? L"正在关闭。" : L"监视正在运行，先点“结束并恢复”。"));
    SetActionTip(page, kSlotClose, TipWithReason(L"移除断点、恢复内存保护并脱离进程；停下的线程会恢复运行。", closeReady, L"监视没有运行。"));
    SetActionTip(page, kSlotPause, pauseHint);
    SetActionTip(page, kSlotResume, TipWithReason(L"让已停下的目标继续运行。", resumeReady, stopReason));
    SetActionTip(page, kSlotStepInto, TipWithReason(L"执行一条指令后停下，遇到调用会进入函数。", stepBaseEnabled, stepReason));
    SetActionTip(page, kSlotStepOver, TipWithReason(L"执行完当前调用后停下。", stepBaseEnabled, stepReason));
    SetActionTip(page, kSlotStepOut, TipWithReason(L"执行到当前函数返回上一层后停下。", stepBaseEnabled && !imageWriteBefore,
        imageWriteBefore ? std::wstring(L"映像页写入之前不能单步跳出。") : stepReason));
    SetActionTip(page, kSlotCancelStep, TipWithReason(L"取消正在进行的单步。", cancelReady, L"没有进行中的单步。"));
    SetActionTip(page, kSlotFollow, TipWithReason(L"把当前写入断点改为同一地址的执行断点；目标保持停下。", followReady,
        L"只有停在私有内存写入时可用。"));
    SetActionTip(page, kSlotRead, TipWithReason(L"读取停下目标在“读取内存”范围内的数据，结果显示在完整记录里。", readReady,
        L"目标没有完整停下，或有操作尚未完成。"));
    SetActionTip(page, kSlotSaveMemory, TipWithReason(L"把刚读取的内存保存到项目。", saveMemoryReady,
        result.memoryProject.sampleId.empty() ? L"没有打开项目。" : result.memoryProject.archiveBlocked ? L"之前的保存失败，已停止保存。" :
        L"还没有读取到内存。"));
    SetActionTip(page, kSlotSaveExecution, TipWithReason(L"把当前停下的位置保存为停点证据。", saveExecutionReady,
        result.memoryProject.sampleId.empty() ? L"没有打开项目。" : manualPause ? L"手动暂停不是断点命中，不能保存为停点证据。" :
        L"当前停点不是执行命中或映像页写入。"));
    SetActionTip(page, kSlotShowToolbar, L"显示浮动控制条，切换页面时也能继续、单步或暂停。");
    // 状态行：最近消息优先，其次是会话状态或开始前缺少的参数。
    if (!page.message.empty()) {
        Ui::SetParameterStatus(page.status, page.messageKind, page.message);
    } else if (page.retiring) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Blocked, L"正在关闭行为分析，暂不能操作");
    } else if (result.active) {
        const bool busy = result.continuing || result.state == LightDataWatchState::Starting ||
            result.state == LightDataWatchState::Stepping || result.state == LightDataWatchState::Closing;
        Ui::SetParameterStatus(page.status, busy ? Ui::ParameterStatusKind::Running : Ui::ParameterStatusKind::Hint, DataWatchStateText(result));
    } else if (result.state == LightDataWatchState::Failed || result.state == LightDataWatchState::RecoveryRequired) {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Failure, DataWatchStateText(result) + L"，详情见完整记录");
    } else {
        Ui::SetParameterStatus(page.status, Ui::ParameterStatusKind::Hint, StartHint(page));
    }
    ApplySummary(page, BuildDataWatchSummaryGroups(result, page.message));
    ApplyRecord(page, BuildDataWatchRecordText(result) + CaptureReceiptText(page)); // 换模式或停采后，成员请求的结果仍保留。
    PublishToolbar(page);
    if (!result.active) {
        ::KillTimer(page.hwnd, kDisplayTimer);
        page.displayTimer = false;
    }
}

// Refresh 重读会话快照并刷新整页；进行中再次调用（如设置文字触发的 EN_CHANGE）直接返回。
void Refresh(Page& page) {
    if (page.refreshing) return;
    page.refreshing = true;
    RefreshInner(page);
    page.refreshing = false;
}

// Reject 校验失败时把对应参数滚入视口并聚焦，在状态行写出原因。
void Reject(Page& page, HWND control, std::wstring reason) {
    SetMessage(page, Ui::ParameterStatusKind::Failure, std::move(reason));
    page.parameters.Reveal(control);
    ::SetFocus(control);
    Refresh(page);
}

// ParseRva 解析模块内偏移（十六进制，非零，最大 0xFFFFFFFF）；失败时 error 返回中文原因。
bool ParseRva(HWND input, const wchar_t* fieldName, std::uint32_t& rva, std::wstring& error) {
    std::uint64_t value = 0;
    Ui::AddressParseOptions options;
    options.fieldName = fieldName;
    if (!Ui::ParseAddressText(Ui::ReadControlText(input), value, &error, options)) return false;
    if (value > 0xFFFFFFFFull) {
        error = std::wstring(fieldName) + L"不能超过 0xFFFFFFFF";
        return false;
    }
    rva = static_cast<std::uint32_t>(value);
    return true;
}

// ParseExportName 校验导出名（区分大小写，只接受可打印 ASCII）。
bool ParseExportName(HWND input, std::string& name) {
    const auto text = Ui::ReadControlText(input);
    if (text.empty() || !std::all_of(text.begin(), text.end(), [](wchar_t ch) { return ch >= 33 && ch <= 126; })) return false;
    name.clear();
    name.reserve(text.size());
    for (const wchar_t character : text) name.push_back(static_cast<char>(character)); // 已确认是可打印 ASCII。
    return true;
}

void ReadStopMemory(Page& page, bool dump = false); // 内存转储仍由本页冻结范围，不从总览的历史选区取值。

void SubmitCapture(Page& page, CaptureControl::ExecutionAction action) {
    const auto displayed = page.captureSelected; // 冻结点击前用户看到的成员，刷新不能换票。
    const auto mode = DraftMode(page);
    const auto definitionId = page.definitionId, projectId = page.definitionProjectId;
    Refresh(page);
    if (!CaptureRoute(page) || (action == CaptureControl::ExecutionAction::BindImage && !ImageMode(mode)) ||
        !displayed || !CaptureReady(page, action) || !page.captureSelected ||
        !SameCaptureMember(*displayed, *page.captureSelected) ||
        !CaptureMatches(displayed->control, page.captureSelected->control, action)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"所选成员或它的停下位置已变化，或已有请求正在处理；请核对后重试，位置草稿保留。");
        Refresh(page);
        return;
    }
    CaptureControl::ExecutionRequest request;
    request.displayed = *displayed;
    request.action = action;
    const bool bind = action == CaptureControl::ExecutionAction::BindImage;
    if (bind) {
        Ui::ModulePickerSelection module;
        std::wstring error;
        if (!Ui::ResolveModulePickerSelection(page.modulePicker, module, &error)) {
            Reject(page, page.modulePicker, error.empty() ? std::wstring(L"请选择函数所在的模块。") : error);
            return;
        }
        if (!module.pathKnown || module.modulePath.empty()) {
            Reject(page, page.modulePicker, L"读不到所选模块的完整路径，不能设置断点。");
            return;
        }
        request.modulePath = module.modulePath;
        if (RvaMode(mode)) {
            std::uint32_t rva = 0;
            if (!ParseRva(page.exportName, L"模块内偏移", rva, error)) {
                Reject(page, page.exportName, error);
                return;
            }
            request.rva = rva;
        } else if (!ParseExportName(page.exportName, request.exactExport)) {
            Reject(page, page.exportName, L"请输入导出函数名：区分大小写，只能包含英文字母、数字和符号。");
            return;
        }
        Ui::ConfirmActionRequest confirm;
        confirm.title = L"设置函数断点";
        confirm.heading = L"在当前采样的成员上设置函数断点？";
        confirm.targets = {{L"成员", DataWatchCaptureMemberText(*displayed)}, {L"模块", request.modulePath},
            {L"位置", request.rva ? L"模块内偏移 " + Ui::FormatAddress(*request.rva) : L"导出函数 " +
                std::wstring(request.exactExport.begin(), request.exactExport.end())}};
        confirm.consequence = L"函数被执行时该进程的线程会停下。";
        confirm.reversibility = L"设置后目标保持停下，需要手动继续；监控结束时断点一并移除。";
        if (!Ui::ConfirmAction(page.hwnd, confirm)) {
            SetMessage(page, Ui::ParameterStatusKind::Hint, L"已取消，没有设置断点。");
            Refresh(page);
            return;
        }
        Refresh(page); // 确认期间成员可能变化，再核对一次。
        if (!page.captureSelected || !SameCaptureMember(*displayed, *page.captureSelected) || !CaptureReady(page, action) ||
            !CaptureMatches(displayed->control, page.captureSelected->control, action)) {
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"确认期间所选成员已变化，没有设置断点；请核对后重试。");
            Refresh(page);
            return;
        }
    }
    const auto resultSource = page.captureShown.resultSource; // 点击时的结果源，不能从下一个采样读取本次结果。
    if (resultSource && page.session.SubmitCaptureExecution(request)) {
        const auto states = resultSource->ReadExecutionStates();
        const auto found = std::find_if(states.begin(), states.end(), [&](const auto& state) {
            return state.request.revision == request.revision && SameCaptureMember(state.request.displayed, request.displayed);
        });
        if (found != states.end()) {
            page.captureLastState = *found;
            page.captureResultSource = resultSource;
            page.captureRequestDefinitionId = bind ? definitionId : std::string{};
            page.captureRequestProjectId = bind ? projectId : std::string{};
            page.captureInterruptedState.reset();
            if (action == CaptureControl::ExecutionAction::CancelStep && request.displayed.control.step) {
                const auto original = std::find_if(states.begin(), states.end(), [&](const auto& state) {
                    return SameCaptureMember(state.request.displayed, request.displayed) &&
                        CaptureControl::IsExecutionStep(state.request.action) && state.step &&
                        state.step->request == request.displayed.control.step->request;
                });
                if (original != states.end()) page.captureInterruptedState = *original;
            }
        }
        SetMessage(page, Ui::ParameterStatusKind::Running, std::wstring(L"已提交：") + DataWatchCaptureActionText(action));
    } else {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"监控会话没有接受请求：成员已不能操作、正在结束，或已有请求正在处理。");
    }
    Refresh(page); // 只显示真实结果，不合成成功状态。
}

// ConfirmControl 显示控制动作的确认框；返回 true 表示用户确认。
bool ConfirmControl(Page& page, LightNativeControlAction action) {
    Ui::ConfirmActionRequest confirm;
    confirm.targets = {{L"进程", DataWatchProcessText(page.shown.pid, page.shown.creation)}};
    if (action == LightNativeControlAction::Pause) {
        confirm.title = L"暂停目标";
        confirm.heading = L"暂停已接入的目标进程？";
        confirm.consequence = L"目标进程中已接入的线程会停下，界面可能失去响应。";
        confirm.reversibility = L"可以用“继续”恢复运行；手动暂停后不能单步。";
    } else {
        confirm.title = L"结束并恢复";
        confirm.heading = L"结束监视并恢复目标？";
        confirm.consequence = L"移除断点、恢复内存保护并脱离进程，停下的线程会恢复运行。";
        confirm.reversibility = L"结束后需要重新开始才能继续监视。";
    }
    confirm.confirmText = confirm.title;
    return Ui::ConfirmAction(page.hwnd, confirm);
}

void SubmitControl(Page& page, LightNativeControlAction action) {
    if (CaptureRoute(page)) {
        switch (action) {
        case LightNativeControlAction::Continue: SubmitCapture(page, CaptureControl::ExecutionAction::Resume); break;
        case LightNativeControlAction::StepInto: SubmitCapture(page, CaptureControl::ExecutionAction::StepInto); break;
        case LightNativeControlAction::StepOverCall: SubmitCapture(page, CaptureControl::ExecutionAction::StepOver); break;
        case LightNativeControlAction::StepOut: SubmitCapture(page, CaptureControl::ExecutionAction::StepOut); break;
        case LightNativeControlAction::CancelStep: SubmitCapture(page, CaptureControl::ExecutionAction::CancelStep); break;
        default: break;
        }
        return;
    }
    const auto armed = page.shown.displayedSession;
    const auto stop = page.shown.displayedStop; // 先冻结用户看到的停点，再检查新发布的值。
    const auto step = page.shown.displayedStep; // 取消也冻结用户看到的完整票据。
    Refresh(page);
    if (page.retiring) return;
    const bool stoppedAction = action == LightNativeControlAction::Continue || action == LightNativeControlAction::StepInto ||
        action == LightNativeControlAction::StepOverCall || action == LightNativeControlAction::StepOut ||
        action == LightNativeControlAction::DumpMemory;
    if ((stoppedAction && (!stop || stop != page.shown.displayedStop)) ||
        (action == LightNativeControlAction::CancelStep && (!step || !page.shown.displayedStep ||
            !native::OwnedExecutionGroup::MatchesStep(*step, *page.shown.displayedStep)))) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"停下的位置或单步已更新，请核对后重试。");
        Refresh(page);
        return;
    }
    const auto* writeObservation = stop && stop->breakpoint && stop->breakpoint->imageWritePages && stop->breakpoint->imageWrite
        ? &*stop->breakpoint->imageWrite : nullptr; // 使用用户看到的快照，不查询目标现场。
    const bool imageWriteBefore = writeObservation && !writeObservation->completed;
    if (imageWriteBefore && !writeObservation->advanceSupported &&
        (action == LightNativeControlAction::Continue || action == LightNativeControlAction::StepInto ||
            action == LightNativeControlAction::StepOverCall || action == LightNativeControlAction::StepOut)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"这条指令不支持受控推进，目标保持停在写入之前；请点“结束并恢复”。");
        Refresh(page);
        return;
    }
    if (imageWriteBefore && action == LightNativeControlAction::StepOut) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"映像页写入之前不能单步跳出；可以继续、单步进入或单步越过。");
        Refresh(page);
        return;
    }
    bool accepted = true; // accepted 用途：会话是否接受本次请求。
    switch (action) {
    case LightNativeControlAction::Pause:
        if (!::IsWindowEnabled(page.pause)) return;
        if (!ConfirmControl(page, action)) return;
        accepted = page.session.Pause(armed); // 使用确认前用户看到的会话副本，会话自行核对是否仍有效。
        break;
    case LightNativeControlAction::DumpMemory:
        ReadStopMemory(page, true);
        return;
    case LightNativeControlAction::Continue:
        if (!::IsWindowEnabled(page.resume)) return;
        accepted = page.session.Continue(stop);
        break;
    case LightNativeControlAction::StepInto:
    case LightNativeControlAction::StepOverCall:
    case LightNativeControlAction::StepOut: {
        const HWND button = action == LightNativeControlAction::StepInto ? page.stepInto :
            action == LightNativeControlAction::StepOverCall ? page.stepOver : page.stepOut;
        if (!::IsWindowEnabled(button)) return;
        const auto mode = action == LightNativeControlAction::StepInto ? native::NativeStepMode::Into :
            action == LightNativeControlAction::StepOverCall ? native::NativeStepMode::OverCall : native::NativeStepMode::Out;
        accepted = page.session.Step(stop, mode);
        break;
    }
    case LightNativeControlAction::CancelStep:
        if (!::IsWindowEnabled(page.cancelStep) || !step) return;
        accepted = page.session.CancelStep(step);
        break;
    case LightNativeControlAction::Detach:
        if (!::IsWindowEnabled(page.close)) return;
        if (!ConfirmControl(page, action)) return;
        page.session.Close();
        break;
    default: return;
    }
    if (accepted) {
        ClearMessage(page);
    } else {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"会话、停下的位置或单步已更新，请查看当前状态后重试。");
    }
    Refresh(page);
}

// ConfirmStart 开始前确认目标、位置与后果；返回 true 表示用户确认。
bool ConfirmStart(Page& page, const LightDataWatchRequest& request, LRESULT mode, const Ui::ProcessPickerSelection& process) {
    Ui::ConfirmActionRequest confirm;
    const std::wstring saveTarget = request.projectDirectory.empty() ? std::wstring(L"不保存（没有打开项目）") : request.projectDirectory;
    if (mode == kSuspendedImageLaunch) {
        confirm.title = L"启动并停在入口";
        confirm.heading = L"启动 " + LeafName(request.executable) + L" 并停在入口？";
        confirm.targets = {{L"程序", request.executable}, {L"位置", DataWatchImageSiteText(request)}, {L"保存到", saveTarget}};
        confirm.consequence = L"程序以挂起方式启动，在入口处停下；入口之前运行的加载器代码不在监视范围内。";
        confirm.reversibility = L"点“结束并恢复”会脱离程序，程序继续运行。";
    } else if (CooperativeMode(mode)) {
        confirm.title = L"启动并监视";
        confirm.heading = L"启动配合程序 " + LeafName(request.executable) + L"？";
        confirm.targets = {{L"程序", request.executable}, {L"数据导出", std::wstring(request.exportName.begin(), request.exportName.end())},
            {L"保存到", saveTarget}};
        confirm.consequence = L"程序启动后，指定数据被访问时会停下。";
        confirm.reversibility = L"点“结束并恢复”会脱离程序。";
    } else {
        confirm.title = L"附加并监视";
        const auto identity = Ui::FormatProcessIdentity(process.imageName.empty() ? std::wstring(L"进程") : process.imageName,
            process.processId, process.creationTime100ns);
        confirm.heading = L"附加到 " + identity + L"？";
        confirm.targets = {{L"进程", identity}};
        if (!process.imagePath.empty()) confirm.targets.push_back({L"路径", process.imagePath});
        if (ImageMode(mode)) {
            confirm.targets.push_back({L"模块", request.executable});
            confirm.targets.push_back({L"位置", DataWatchImageSiteText(request)});
            confirm.consequence = L"调试器附加到该进程，在函数入口设置硬件断点；函数被执行时线程会停下。";
        } else {
            confirm.targets.push_back({mode == kImageWritePages || mode == kPrivatePageExecution ? L"范围起点" : L"地址",
                Ui::FormatAddress(request.privateAddress)});
            if (request.privateRangeBytes) {
                confirm.targets.push_back({L"范围", std::to_wstring(request.privateRangeBytes / 4096) + L" 页"});
            }
            confirm.consequence = mode == kPrivateWrite ? L"调试器附加到该进程，地址被写入时线程会停下。" :
                mode == kPrivatePageExecution ? L"调试器附加到该进程并临时去掉范围的执行权限，范围内代码执行时线程会停下。" :
                mode == kImageWritePages ? L"调试器附加到该进程并临时去掉映像页的写权限，写入之前线程会停下。" :
                L"调试器附加到该进程，地址被执行时线程会停下。";
        }
        if (!request.condition.empty()) confirm.targets.push_back({L"停下条件", request.condition});
        confirm.targets.push_back({L"保存到", saveTarget});
        confirm.reversibility = L"点“结束并恢复”会移除断点、恢复内存保护并脱离进程。";
    }
    confirm.confirmText = confirm.title;
    return Ui::ConfirmAction(page.hwnd, confirm);
}

void Start(Page& page) {
    if (CaptureRoute(page)) {
        SubmitCapture(page, CaptureControl::ExecutionAction::BindImage); // 必须在独立会话的参数校验之前分流。
        return;
    }
    Refresh(page); // 点击前重读当前采样的占用情况。
    if (CaptureRoute(page)) {
        SetMessage(page, Ui::ParameterStatusKind::Hint, L"这个进程已在当前采样的监控中，已切换为“当前采样的函数”；请核对成员后再点“设置函数断点”。");
        Refresh(page);
        return;
    }
    if (page.retiring || page.shown.active) return;
    const auto siteKind = DraftMode(page); // 点击时冻结模式。
    const bool direct = DirectMode(siteKind);
    const bool image = ImageMode(siteKind);
    const bool imageWritePages = siteKind == kImageWritePages;
    const bool execution = ExecutionMode(siteKind);
    if (siteKind == kNoMode) {
        Reject(page, page.object, L"请选择监视对象和触发方式。");
        return;
    }
    const auto width = ::SendMessageW(page.bytes, CB_GETCURSEL, 0, 0);
    if (!execution && !imageWritePages && (width < 0 || static_cast<std::size_t>(width) >= kWatchWidths.size())) {
        Reject(page, page.bytes, L"请选择写入宽度。");
        return;
    }
    LightDataWatchRequest request; // 只冻结本模式的输入，隐藏的草稿不混入。
    request.imageExecutionAttachment = image;
    request.imageWritePages = imageWritePages;
    request.suspendedImageLaunch = siteKind == kSuspendedImageLaunch;
    request.privateExecution = execution && !image && !request.suspendedImageLaunch;
    request.bytes = execution || imageWritePages ? 0 : kWatchWidths[static_cast<std::size_t>(width)];
    std::wstring error; // error 用途：校验失败的中文原因。
    if (siteKind == kPrivatePageExecution || imageWritePages) {
        std::uint64_t pages = 0; // 页数按十进制解析，乘以 4096 前确认不溢出。
        Ui::CountParseOptions options;
        options.fieldName = L"页数";
        options.maximum = UINT64_MAX / 4096;
        options.allowHexPrefix = false;
        if (!Ui::ParseDecimalCount(Ui::ReadControlText(page.privatePages), pages, &error, options)) {
            Reject(page, page.privatePages, error);
            return;
        }
        request.privateRangeBytes = pages * 4096;
    }
    // 项目：统一使用“项目”页当前打开的项目；没有项目时只监视不保存。
    if (HasProject(page)) {
        request.projectDirectory = page.workspace->catalog->manifestPath;
        request.openExistingProject = true;
    }
    Ui::ProcessPickerSelection process; // process 用途：已有进程模式锁定的进程（PID + 启动时间）。
    if (direct || image) {
        if (!Ui::ResolveProcessPickerSelection(page.processPicker, process, &error)) {
            Reject(page, page.processPicker, error.empty() ? std::wstring(L"请选择要附加的进程。") : error);
            return;
        }
        if (!process.creationTime100ns) {
            Reject(page, page.processPicker, L"读不到该进程的启动时间，无法锁定进程；请换一个进程或刷新列表。");
            return;
        }
        request.targetPid = static_cast<std::uint32_t>(process.processId);
        request.targetCreationFileTime = process.creationTime100ns;
    }
    if (direct) {
        Ui::AddressParseOptions options;
        options.fieldName = imageWritePages ? L"映像页起点" : siteKind == kPrivatePageExecution ? L"范围起点" : L"地址";
        if (!Ui::ParseAddressText(Ui::ReadControlText(page.privateAddress), request.privateAddress, &error, options)) {
            Reject(page, page.privateAddress, error);
            return;
        }
        if (request.privateRangeBytes && request.privateAddress % 4096 != 0) {
            Reject(page, page.privateAddress, std::wstring(options.fieldName) + L"必须按 4 KiB（0x1000）对齐，不会自动取整。");
            return;
        }
    }
    if (image) {
        Ui::ModulePickerSelection module;
        if (!Ui::ResolveModulePickerSelection(page.modulePicker, module, &error)) {
            Reject(page, page.modulePicker, error.empty() ? std::wstring(L"请选择函数所在的模块。") : error);
            return;
        }
        if (!module.pathKnown || module.modulePath.empty()) {
            Reject(page, page.modulePicker, L"读不到所选模块的完整路径，不能设置断点。");
            return;
        }
        request.executable = module.modulePath;
        if (!page.definitionId.empty() && !SamePath(page.definitionModule, module.modulePath)) {
            page.definitionId.clear(); // 换了模块就不再声称来自原断点定义。
            page.definitionProjectId.clear();
        }
        request.definitionId = page.definitionId;
        request.definitionProjectId = page.definitionProjectId;
    } else if (!direct) {
        request.executable = Ui::ReadControlText(page.path);
        if (request.executable.empty()) {
            Reject(page, page.browse, request.suspendedImageLaunch ? L"请选择要启动的程序。" : L"请选择配合程序。");
            return;
        }
    }
    if (!direct) {
        if (siteKind == kImageRvaExecution || (request.suspendedImageLaunch && !Ui::ReadControlText(page.exportName).empty())) {
            std::uint32_t rva = 0;
            if (!ParseRva(page.exportName, request.suspendedImageLaunch ? L"入口偏移" : L"模块内偏移", rva, error)) {
                Reject(page, page.exportName, error);
                return;
            }
            request.imageRva = rva;
        } else if (!request.suspendedImageLaunch && !ParseExportName(page.exportName, request.exportName)) {
            Reject(page, page.exportName, image ? L"请输入导出函数名：区分大小写，只能包含英文字母、数字和符号。"
                : L"请输入数据导出名：区分大小写，只能包含英文字母、数字和符号。");
            return;
        }
        request.indirect = !image && !imageWritePages && !request.suspendedImageLaunch && siteKind != kCooperativeData;
    }
    request.condition = imageWritePages ? std::wstring{} : Ui::ReadControlText(page.condition);
    auto prepared = native::PrepareDataWatchCondition(request.condition);
    if (prepared.diagnostic) {
        const std::string_view diagnostic(prepared.diagnostic);
        std::wstring reason = L"停下条件写法有误，请检查（" + std::wstring(diagnostic.begin(), diagnostic.end());
        if (const auto& at = prepared.location) reason += L"，第 " + std::to_wstring(at->offset) + L" 字节";
        Reject(page, page.condition, reason + L"）");
        return;
    }
    if (!ConfirmStart(page, request, siteKind, process)) {
        SetMessage(page, Ui::ParameterStatusKind::Hint, L"已取消，没有开始监视。");
        Refresh(page);
        return;
    }
    Refresh(page); // 确认期间可能开始关闭或被其它监控占用，再核对一次。
    if (page.retiring || page.shown.active || CaptureRoute(page)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"确认期间状态已变化，没有开始监视；请核对后重试。");
        Refresh(page);
        return;
    }
    if (!::SetTimer(page.hwnd, kDisplayTimer, kDisplayIntervalMs, nullptr)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"无法开始刷新状态，请重试。");
        Refresh(page);
        return;
    }
    page.displayTimer = true;
    ClearMessage(page);
    const DWORD startError = page.session.Start(std::move(request), std::move(prepared.predicate));
    if (startError) SetMessage(page, Ui::ParameterStatusKind::Failure, L"开始请求没有提交成功，请重试（Win32 " + std::to_wstring(startError) + L"）");
    Refresh(page);
}

void CaptureSessionApi(Page& page) {
    if (page.apiConfirming || !::IsWindowEnabled(page.captureApi)) return;
    if (page.shown.apiCapturing) {
        page.session.StopApi();
        SetMessage(page, Ui::ParameterStatusKind::Running, L"正在停止 API 采集，调试会话不受影响。");
        Refresh(page);
        return;
    }
    const auto confirmedSession = page.shown; // 确认前冻结会话、采样和真实目标。
    page.apiConfirming = true;
    Refresh(page);
    Ksword::BehaviorAnalysis::NativeBoundApiRequest request;
    std::wstring reason;
    const bool confirmed = CollectLightNativeSessionApiFromPicker(page.hwnd, page.apiPicker, page.apiDuration,
        confirmedSession.nativeTarget, confirmedSession.memoryProject.projectDirectory, request, reason);
    page.apiConfirming = false;
    if (confirmed) {
        if (!page.retiring && page.session.CaptureApi(confirmedSession, request)) {
            SetMessage(page, Ui::ParameterStatusKind::Running, L"正在注入 Agent 并采集 API。");
        } else {
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"确认期间会话、采样或目标已变化，或有操作正在进行；没有注入，请核对后重试。");
        }
    } else {
        SetMessage(page, reason.empty() ? Ui::ParameterStatusKind::Hint : Ui::ParameterStatusKind::Failure,
            reason.empty() ? std::wstring(L"已取消，没有注入。") : reason);
    }
    Refresh(page);
}

// 候选只是纯值选择，必须仍属于同一个执行范围监视；不读取项目或查询目标。
bool PrepareCandidateRange(Page& page, const LightPrivateExecutionCandidateSelection& selection) {
    if (page.preparingRange || !selection.page || selection.row >= selection.page->rows.size()) return false;
    const auto& fields = selection.page->rows[selection.row].origin.record.apiMemoryLifecycle; // 回调入口也核对原操作。
    if (!fields || (fields->operation != Ksword::Evidence::ApiMemoryOperation::Allocate &&
        fields->operation != Ksword::Evidence::ApiMemoryOperation::Protect)) {
        return false; // 释放和解除映射只保留历史请求，不能载入范围草稿。
    }
    private_execution::PrivateExecutionRangeDraft draft;
    if (!private_execution::PreparePrivateExecutionRangeDraft(selection.page->rows[selection.row], selection.address, selection.bytes, draft)) return false;
    const auto matches = [&] {
        const auto& state = page.shown;
        return !page.retiring && state.active && !state.continuing && state.state != LightDataWatchState::Closing &&
            state.state != LightDataWatchState::RecoveryRequired && selection.sessionIdentity && selection.sessionIdentity == state.sessionIdentity &&
            state.candidates && state.candidates->page == selection.page && state.nativeTarget.attached && state.binding &&
            state.binding->rangeBytes && !state.binding->writeWatchBytes &&
            state.projectId == draft.projectId && state.memoryProject.sampleId == draft.sampleId &&
            state.nativeTarget.pid == draft.targetPid && state.nativeTarget.creationFileTime == draft.targetCreationFileTime;
    };
    Refresh(page);
    if (!matches()) return false;
    const auto oldBase = Ui::ReadControlText(page.rangeBase);
    const auto oldPages = Ui::ReadControlText(page.rangePages); // 确认期间保留原草稿身份。
    const auto oldOrigin = page.rangeOrigin;
    page.preparingRange = true;
    Refresh(page);
    bool replace = oldBase.empty() && oldPages == L"1" && !oldOrigin;
    if (!replace) {
        Ui::ConfirmActionRequest confirm;
        confirm.title = L"替换范围草稿";
        confirm.heading = L"用所选候选替换“纳入新的执行范围”的起点和页数？";
        confirm.targets = {{L"起点", Ui::FormatAddress(draft.address)}, {L"页数", std::to_wstring(draft.bytes / 4096)}};
        confirm.consequence = L"只替换输入框里的内容，不会暂停、继续或纳入范围。";
        confirm.reversibility = L"可以手动改回原来的值。";
        confirm.confirmText = L"替换";
        confirm.risk = Ui::ConfirmRisk::Normal;
        replace = Ui::ConfirmAction(page.hwnd, confirm);
    }
    Refresh(page); // 确认期间可能已结束监视或更换会话。
    if (!replace || !matches() || oldBase != Ui::ReadControlText(page.rangeBase) ||
        oldPages != Ui::ReadControlText(page.rangePages) || oldOrigin != page.rangeOrigin) {
        page.preparingRange = false;
        Refresh(page);
        return false;
    }
    ::SetWindowTextW(page.rangeBase, Ui::FormatAddress(draft.address).c_str());
    ::SetWindowTextW(page.rangePages, std::to_wstring(draft.bytes / 4096).c_str());
    page.rangeOrigin = std::make_shared<const private_execution::PrivateExecutionRangeDraft>(std::move(draft));
    page.rangeOriginSession = selection.sessionIdentity;
    page.preparingRange = false;
    SetMessage(page, Ui::ParameterStatusKind::Success, L"已填入候选范围；确认无误后点“纳入执行范围”，目标保持停下。");
    Refresh(page);
    page.parameters.Reveal(page.rangeBase);
    return true;
}

// 在执行范围监视完整停下时纳入新范围；只校验草稿，分配、重叠和保护由监控会话核对。
void AddExecutionRange(Page& page) {
    if (page.preparingRange || !::IsWindowEnabled(page.addRange)) return;
    const auto stop = page.shown.displayedStop;
    std::uint64_t pages = 0; // 十进制页数。
    std::uint64_t base = 0; // 十六进制起点。
    std::wstring error;
    Ui::CountParseOptions countOptions;
    countOptions.fieldName = L"页数";
    countOptions.maximum = UINT64_MAX / 4096;
    countOptions.allowHexPrefix = false;
    if (!Ui::ParseDecimalCount(Ui::ReadControlText(page.rangePages), pages, &error, countOptions)) {
        Reject(page, page.rangePages, error);
        return;
    }
    Ui::AddressParseOptions addressOptions;
    addressOptions.fieldName = L"新范围起点";
    if (!Ui::ParseAddressText(Ui::ReadControlText(page.rangeBase), base, &error, addressOptions)) {
        Reject(page, page.rangeBase, error);
        return;
    }
    if (base % 4096 || base > UINT64_MAX - pages * 4096) {
        Reject(page, page.rangeBase, L"新范围起点必须按 4 KiB（0x1000）对齐，且起点加长度不能溢出；不会自动取整。");
        return;
    }
    if (page.rangeOrigin && page.rangeOriginSession != page.shown.sessionIdentity) {
        Reject(page, page.rangeBase, L"这份范围草稿属于之前的监视，请重新选择候选或手动修改后再纳入。");
        return;
    }
    Ui::ConfirmActionRequest confirm;
    confirm.title = L"纳入执行范围";
    confirm.heading = L"把这段内存加入执行监视？";
    confirm.targets = {{L"进程", DataWatchProcessText(page.shown.pid, page.shown.creation)},
        {L"起点", Ui::FormatAddress(base)}, {L"范围", std::to_wstring(pages) + L" 页（" + Ui::FormatCount(pages * 4096) + L" 字节）"}};
    confirm.consequence = L"临时去掉这段内存的执行权限，范围内的代码一执行就会停下；目标保持停下。";
    confirm.reversibility = L"结束监视时恢复原来的内存保护；纳入失败会自动还原新加的页。";
    if (!Ui::ConfirmAction(page.hwnd, confirm)) return;
    Refresh(page);
    if (page.shown.displayedStop != stop || !page.session.AddPrivateExecutionRange(stop, base, pages * 4096, page.rangeOrigin)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"只有执行范围监视完整停下时才能纳入，或有操作正在进行；请核对后重试。");
    } else {
        SetMessage(page, Ui::ParameterStatusKind::Running, L"正在纳入执行范围。");
    }
    Refresh(page);
}

// 把显示的停点映射为一次读取请求；实际读取仍由会话再次核对。
void ReadStopMemory(Page& page, bool dump) {
    const auto stop = page.shown.displayedStop; // 点击时冻结同一停点。
    if (!stop || !stop->responsibility || !stop->group) return;
    if (dump) {
        std::wstring reason;
        if (!CanDumpMemory(page, reason)) {
            SetMessage(page, Ui::ParameterStatusKind::Failure, reason);
            Refresh(page);
            return;
        }
    }
    std::wstring base, bytes, error;
    if (!ParseMemoryInputs(page, base, bytes, error)) {
        Reject(page, Ui::ReadControlText(page.memoryBase).empty() ? page.memoryBase : page.memoryBytes, error);
        return;
    }
    native::ProcessMemorySnapshotRequest request;
    LightMemoryInputRejection rejection;
    if (!PrepareStopMemory(stop, base, bytes, request, rejection)) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"不能读取：" + LightMemoryInputRejectionText(rejection));
    } else if (!(dump ? page.session.DumpMemory(stop, request.plan) : page.session.ReadMemory(stop, request.plan))) {
        SetMessage(page, Ui::ParameterStatusKind::Failure, L"停下的位置已更新，请核对后重试。");
    } else {
        SetMessage(page, Ui::ParameterStatusKind::Running, dump ? L"正在读取并保存内存。" : L"正在读取内存，结果显示在完整记录里。");
    }
    Refresh(page);
}

// OpenSample 在“监控与事件”页打开本次保存的采样。
void OpenSample(Page& page) {
    const auto& sampleId = page.shown.memoryProject.sampleId;
    if (sampleId.empty() || !page.workspace || !::IsWindow(page.workspace->analysis)) return;
    const auto catalog = page.workspace->catalog; // 项目页最近一次读取的目录。
    if (catalog) {
        for (const auto& choice : catalog->choices) {
            if (choice.request.sampleId == sampleId && (page.shown.projectId.empty() || choice.request.projectId == page.shown.projectId)) {
                ReplayBehaviorAnalysisProjectSample(page.workspace->analysis, choice.request);
                ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabMonitor);
                return;
            }
        }
    }
    SetMessage(page, Ui::ParameterStatusKind::Hint, L"项目目录里还没有这个采样：请在“项目”页重新读取项目后再打开。");
    Refresh(page);
}

// Browse 选择要启动的程序或配合程序。
void Browse(Page& page) {
    std::wstring path(32768, L'\0');
    const bool launch = DraftMode(page) == kSuspendedImageLaunch;
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = page.hwnd;
    dialog.lpstrFilter = L"程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0";
    dialog.lpstrTitle = launch ? L"选择要启动的程序" : L"选择配合程序";
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    if (::GetOpenFileNameW(&dialog)) {
        ::SetWindowTextW(page.path, path.c_str());
        ClearMessage(page);
    }
}

// NavigationOrder 返回键盘 Tab 顺序（复合控件以容器表示，焦点在其内部子控件上也能识别）。
std::vector<HWND> NavigationOrder(const Page& page) {
    return {page.object, page.trigger, page.advanced, page.captureMember, page.processPicker, page.modulePicker,
        page.path, page.browse, page.exportName, page.privateAddress, page.privatePages, page.bytes, page.condition,
        page.imageExecutionAddress, page.followImageExecution, page.rangeBase, page.rangePages, page.addRange,
        page.changeProject, page.memoryBase, page.memoryBytes, page.fillRip, page.fillRsp,
        page.apiFold, page.apiPicker, page.apiDuration, page.captureApi,
        page.start, page.close, page.pause, page.resume, page.stepInto, page.stepOver, page.stepOut, page.cancelStep,
        page.followExecution, page.returnCapture, page.readMemory, page.saveMemory, page.saveExecution, page.showToolbar,
        page.copyReceipt, page.exportReceipt, page.openSample, page.resultTabs, page.summary, page.receipt};
}

// FocusTarget 返回某个导航项实际接收焦点的窗口：复合控件取其内部第一个可停留的子控件。
HWND FocusTarget(HWND control) {
    if (const HWND inner = ::GetNextDlgTabItem(control, nullptr, FALSE); inner && ::IsChild(control, inner)) return inner;
    return control;
}

LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    const auto& page = *reinterpret_cast<Page*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const auto order = NavigationOrder(page);
        // index 用途：焦点所在导航项（焦点在复合控件内部时按所属容器识别）。
        int index = -1;
        for (std::size_t item = 0; item < order.size(); ++item) {
            if (order[item] == hwnd || (order[item] && ::IsChild(order[item], hwnd))) {
                index = static_cast<int>(item);
                break;
            }
        }
        const int count = static_cast<int>(order.size());
        const int direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        if (index < 0) index = direction > 0 ? -1 : count;
        for (int step = 0; step < count; ++step) {
            index = (index + direction + count) % count;
            const auto next = order[static_cast<std::size_t>(index)];
            if (next && ::IsWindowEnabled(next) && Shown(next)) {
                page.parameters.Reveal(next); // 键盘导航不会把焦点留在参数视口外。
                ::SetFocus(FocusTarget(next));
                break;
            }
        }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && (hwnd == page.browse || hwnd == page.start || hwnd == page.resume ||
        hwnd == page.close || hwnd == page.followExecution || hwnd == page.followImageExecution || hwnd == page.stepInto ||
        hwnd == page.stepOver || hwnd == page.stepOut || hwnd == page.cancelStep || hwnd == page.readMemory ||
        hwnd == page.saveMemory || hwnd == page.saveExecution || hwnd == page.copyReceipt || hwnd == page.exportReceipt ||
        hwnd == page.addRange || hwnd == page.captureApi || hwnd == page.pause || hwnd == page.returnCapture ||
        hwnd == page.changeProject || hwnd == page.fillRip || hwnd == page.fillRsp || hwnd == page.showToolbar || hwnd == page.openSample)) {
        if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || (wp == L'\r' && hwnd != page.receipt))) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// SubclassTree 给控件及其全部子控件安装键盘导航（复合控件的内部输入框也要能用 Tab 离开）。
BOOL CALLBACK SubclassChild(HWND child, LPARAM data) {
    ::SetWindowSubclass(child, Navigate, 1, static_cast<DWORD_PTR>(data));
    return TRUE;
}
bool SubclassTree(Page& page, HWND control) {
    if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) return false;
    ::EnumChildWindows(control, SubclassChild, reinterpret_cast<LPARAM>(&page));
    return true;
}

void SelectResultTab(Page& page, int index) {
    if (index == 2 && !page.candidates && !page.retiring) {
        LightPrivateExecutionCandidatesPort port;
        port.read = [&page] {
            LightPrivateExecutionCandidatesContext context;
            ::SendMessageW(page.hwnd, kCandidateContext, 0, reinterpret_cast<LPARAM>(&context));
            return context;
        };
        port.request = [&page](const std::shared_ptr<const std::uint8_t>& identity, const LightPrivateExecutionCandidatesRequest& request) {
            const CandidateReadCommand command{identity, request};
            return ::SendMessageW(page.hwnd, kReadCandidates, 0, reinterpret_cast<LPARAM>(&command)) != FALSE;
        };
        port.prepare = [&page](const LightPrivateExecutionCandidateSelection& selection) {
            if (!PrepareCandidateRange(page, selection)) return false;
            SelectResultTab(page, 0);
            page.parameters.Reveal(page.rangeBase);
            ::SetFocus(page.rangeBase);
            return true;
        };
        const RECT initial{0, 0, 1, 1};
        page.candidates = CreateLightPrivateExecutionCandidatesPane(page.hwnd, initial, std::move(port));
        if (!page.candidates) {
            SetMessage(page, Ui::ParameterStatusKind::Failure, L"私有范围候选区创建失败，请重试。");
            index = 0;
        } else {
            ::SetWindowPos(page.candidates, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }
    page.resultTab = index;
    if (static_cast<int>(::SendMessageW(page.resultTabs, TCM_GETCURSEL, 0, 0)) != index) {
        ::SendMessageW(page.resultTabs, TCM_SETCURSEL, static_cast<WPARAM>(index), 0);
    }
    Layout(page);
}

// SetStaticWrap 把 STATIC 改成左对齐自动换行（Ui::CreateText 默认样式不一定换行）。
void SetStaticWrap(HWND label) {
    const auto style = ::GetWindowLongPtrW(label, GWL_STYLE);
    ::SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
}

bool CreateControls(Page& page) {
    if (!page.parameters.Create(page.hwnd)) {
        return false; // 没有共享滚动区时不交付会溢出的参数堆叠。
    }
    const HWND body = page.parameters.Body(); // 参数控件的唯一父窗口。
    // —— 参数区 ——
    page.hint = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.objectLabel = Ui::CreateText(body, 0, L"监视对象", 0, 0, 1, 1);
    page.object = MakeCombo(body, kObject);
    page.triggerLabel = Ui::CreateText(body, 0, L"触发方式", 0, 0, 1, 1);
    page.trigger = MakeCombo(body, kTrigger);
    page.advanced = Ui::CreateParameterFoldSection(body, kAdvanced, L"高级",
        L"展开后，“监视对象”里会出现“配合程序”：用于导出了 KSwordBehaviorAnalysisDataWatchV1 的测试程序。", false);
    page.captureMemberLabel = Ui::CreateText(body, 0, L"采样成员", 0, 0, 1, 1);
    page.captureMember = MakeCombo(body, kCaptureMember);
    page.processLabel = Ui::CreateText(body, 0, L"进程", 0, 0, 1, 1);
    page.processPicker = Ui::CreateProcessPicker(body, kProcessPicker, 0, 0, 300, 0);
    page.moduleLabel = Ui::CreateText(body, 0, L"模块", 0, 0, 1, 1);
    page.modulePicker = Ui::CreateModulePicker(body, kModulePicker, 0, 0, 300, 0);
    page.pathLabel = Ui::CreateText(body, 0, L"程序", 0, 0, 1, 1);
    page.path = MakeEdit(body, kPath, ES_READONLY | ES_AUTOHSCROLL);
    page.browse = Ui::CreateButton(body, kBrowse, L"选择程序…", 0, 0, 1, 1);
    page.exportLabel = Ui::CreateText(body, 0, L"模块内偏移", 0, 0, 1, 1);
    page.exportName = MakeEdit(body, kExport, ES_AUTOHSCROLL);
    page.exportEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.addressLabel = Ui::CreateText(body, 0, L"地址", 0, 0, 1, 1);
    page.privateAddress = MakeEdit(body, kPrivateAddress, ES_AUTOHSCROLL);
    page.addressEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.pagesLabel = Ui::CreateText(body, 0, L"页数", 0, 0, 1, 1);
    page.privatePages = MakeEdit(body, kPrivatePages, ES_AUTOHSCROLL | ES_NUMBER);
    page.bytesLabel = Ui::CreateText(body, 0, L"写入宽度", 0, 0, 1, 1);
    page.bytes = MakeCombo(body, kBytes);
    page.conditionLabel = Ui::CreateText(body, 0, L"停下条件", 0, 0, 1, 1);
    page.condition = CreateRuleConditionInput(body, kCondition, Ksword::BehaviorAnalysis::Rules::RuleVariableContext::NativeStop);
    page.imageExecutionLabel = Ui::CreateText(body, 0, L"执行入口", 0, 0, 1, 1);
    page.imageExecutionAddress = MakeEdit(body, kImageExecutionAddress, ES_AUTOHSCROLL);
    page.imageExecutionEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.followImageExecution = Ui::CreateButton(body, kFollowImageExecution, L"改为执行断点", 0, 0, 1, 1);
    page.rangeTitle = Ui::CreateText(body, 0, L"纳入新的执行范围（目标停下时可用）", 0, 0, 1, 1);
    page.rangeSource = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.rangeBaseLabel = Ui::CreateText(body, 0, L"新范围起点", 0, 0, 1, 1);
    page.rangeBase = MakeEdit(body, kRangeBase, ES_AUTOHSCROLL);
    page.rangeBaseEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.rangePagesLabel = Ui::CreateText(body, 0, L"页数", 0, 0, 1, 1);
    page.rangePages = MakeEdit(body, kRangePages, ES_AUTOHSCROLL | ES_NUMBER);
    page.addRange = Ui::CreateButton(body, kAddRange, L"纳入执行范围", 0, 0, 1, 1);
    page.projectTitle = Ui::CreateText(body, 0, L"保存到项目", 0, 0, 1, 1);
    page.projectText = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.changeProject = Ui::CreateButton(body, kChangeProject, L"更换项目", 0, 0, 1, 1);
    page.memoryTitle = Ui::CreateText(body, 0, L"读取内存（目标停下时可用）", 0, 0, 1, 1);
    page.memoryBaseLabel = Ui::CreateText(body, 0, L"起点", 0, 0, 1, 1);
    page.memoryBase = MakeEdit(body, kMemoryBase, ES_AUTOHSCROLL);
    page.memoryBaseEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.memoryBytesLabel = Ui::CreateText(body, 0, L"长度", 0, 0, 1, 1);
    page.memoryBytes = MakeEdit(body, kMemoryBytes, ES_AUTOHSCROLL);
    page.memoryBytesEcho = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.fillRip = Ui::CreateButton(body, kFillRip, L"填入命中地址", 0, 0, 1, 1);
    page.fillRsp = Ui::CreateButton(body, kFillRsp, L"填入栈顶", 0, 0, 1, 1);
    page.apiFold = Ui::CreateParameterFoldSection(body, kApiFold, L"附加 API 采集", L"", false);
    page.apiTarget = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
    page.apiProcessLabel = Ui::CreateText(body, 0, L"来源进程", 0, 0, 1, 1);
    page.apiPicker = Ui::CreateProcessPicker(body, kApiPicker, 0, 0, 300, 0);
    page.apiDurationLabel = Ui::CreateText(body, 0, L"时长（秒）", 0, 0, 1, 1);
    page.apiDuration = MakeEdit(body, kApiDuration, ES_AUTOHSCROLL | ES_NUMBER);
    page.captureApi = Ui::CreateButton(body, kCaptureApi, L"注入 Agent 并采集", 0, 0, 1, 1);
    // —— 固定动作区 ——
    page.start = Ui::CreateButton(page.hwnd, kStart, L"附加并监视", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.close = Ui::CreateButton(page.hwnd, kClose, L"结束并恢复", 0, 0, 1, 1);
    page.pause = Ui::CreateButton(page.hwnd, kPause, L"暂停", 0, 0, 1, 1);
    page.resume = Ui::CreateButton(page.hwnd, kContinue, L"继续", 0, 0, 1, 1);
    page.stepInto = Ui::CreateButton(page.hwnd, kStepInto, L"单步进入", 0, 0, 1, 1);
    page.stepOver = Ui::CreateButton(page.hwnd, kStepOver, L"单步越过", 0, 0, 1, 1);
    page.stepOut = Ui::CreateButton(page.hwnd, kStepOut, L"单步跳出", 0, 0, 1, 1);
    page.cancelStep = Ui::CreateButton(page.hwnd, kCancelStep, L"取消单步", 0, 0, 1, 1);
    page.followExecution = Ui::CreateButton(page.hwnd, kFollowExecution, L"改为执行断点", 0, 0, 1, 1);
    page.returnCapture = Ui::CreateButton(page.hwnd, kReturnCapture, L"返回监控采样", 0, 0, 1, 1);
    page.readMemory = Ui::CreateButton(page.hwnd, kReadMemory, L"读取内存", 0, 0, 1, 1);
    page.saveMemory = Ui::CreateButton(page.hwnd, kSaveMemory, L"保存内存", 0, 0, 1, 1);
    page.saveExecution = Ui::CreateButton(page.hwnd, kSaveExecution, L"保存停点证据", 0, 0, 1, 1);
    page.showToolbar = Ui::CreateButton(page.hwnd, kShowToolbar, L"显示控制条", 0, 0, 1, 1);
    page.status = Ui::CreateParameterStatusLine(page.hwnd, kActionStatus);
    // —— 结果区 ——
    page.copyReceipt = Ui::CreateButton(page.hwnd, kCopyReceipt, L"复制记录", 0, 0, 1, 1);
    page.exportReceipt = Ui::CreateButton(page.hwnd, kExportReceipt, L"导出记录", 0, 0, 1, 1);
    page.openSample = Ui::CreateButton(page.hwnd, kOpenSample, L"查看采样", 0, 0, 1, 1);
    page.resultTabs = Ui::CreateTabControl(page.hwnd, kResultTabs, 0, 0, 1, 1);
    page.summary = Ui::CreateFieldListView(page.hwnd, kSummary, 0, 0, 1, 1);
    page.receipt = MakeEdit(page.hwnd, kReceipt, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL);
    for (const HWND control : {page.hint, page.objectLabel, page.object, page.triggerLabel, page.trigger, page.advanced,
        page.captureMemberLabel, page.captureMember, page.processLabel, page.processPicker, page.moduleLabel, page.modulePicker,
        page.pathLabel, page.path, page.browse, page.exportLabel, page.exportName, page.exportEcho, page.addressLabel,
        page.privateAddress, page.addressEcho, page.pagesLabel, page.privatePages, page.bytesLabel, page.bytes,
        page.conditionLabel, page.condition, page.imageExecutionLabel, page.imageExecutionAddress, page.imageExecutionEcho,
        page.followImageExecution, page.rangeTitle, page.rangeSource, page.rangeBaseLabel, page.rangeBase, page.rangeBaseEcho,
        page.rangePagesLabel, page.rangePages, page.addRange, page.projectTitle, page.projectText, page.changeProject,
        page.memoryTitle, page.memoryBaseLabel, page.memoryBase, page.memoryBaseEcho, page.memoryBytesLabel, page.memoryBytes,
        page.memoryBytesEcho, page.fillRip, page.fillRsp, page.apiFold, page.apiTarget, page.apiProcessLabel, page.apiPicker,
        page.apiDurationLabel, page.apiDuration, page.captureApi, page.start, page.close, page.pause, page.resume,
        page.stepInto, page.stepOver, page.stepOut, page.cancelStep, page.followExecution, page.returnCapture,
        page.readMemory, page.saveMemory, page.saveExecution, page.showToolbar, page.status, page.copyReceipt,
        page.exportReceipt, page.openSample, page.resultTabs, page.summary, page.receipt}) {
        if (!control) return false;
    }
    // 结果内容放在页签控件之上（页签控件只画标签与边框）。
    for (const HWND content : {page.summary, page.receipt}) {
        ::SetWindowPos(content, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
    if (!Ui::AddTabPages(page.resultTabs, {{L"概要"}, {L"完整记录"}, {L"私有范围候选"}})) return false;
    ::SendMessageW(page.resultTabs, TCM_SETCURSEL, 0, 0);
    Ui::SetFieldListEmptyText(page.summary, L"还没有开始监视");
    for (const HWND label : {page.hint, page.rangeTitle, page.rangeSource, page.projectText, page.apiTarget}) SetStaticWrap(label);
    // 监视对象与触发方式：默认“已有进程的函数 · 按模块内偏移”，不预选“启动程序”。
    FillObjects(page);
    SetDraftMode(page, kImageRvaExecution);
    for (const auto width : kWatchWidths) {
        const auto text = std::to_wstring(width) + L" 字节";
        if (::SendMessageW(page.bytes, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str())) < 0) return false;
    }
    ::SendMessageW(page.bytes, CB_SETCURSEL, 2, 0);
    ::SetWindowTextW(page.privatePages, L"1"); // 默认 1 页，可输入实际页数。
    ::SetWindowTextW(page.rangePages, L"1");
    ::SetWindowTextW(page.apiDuration, L"3"); // 默认记录 3 秒。
    ::SendMessageW(page.condition, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"可选，如 stop.tid != 0u64"));
    ::SendMessageW(page.exportName, EM_SETLIMITTEXT, 255, 0);
    ::SendMessageW(page.receipt, EM_SETLIMITTEXT, 0, 0); // 复制与导出保留完整记录，不受默认长度限制。
    ::SendMessageW(page.privateAddress, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十六进制，如 7FF6A1B20000"));
    ::SendMessageW(page.imageExecutionAddress, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十六进制代码地址"));
    ::SendMessageW(page.rangeBase, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十六进制，按 4 KiB 对齐"));
    ::SendMessageW(page.memoryBase, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十六进制；停下后自动填入"));
    ::SendMessageW(page.memoryBytes, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"十进制字节数，如 256"));
    ::SendMessageW(page.apiDuration, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"0 表示一直记录"));
    // 键盘导航：复合控件的内部子控件也要能用 Tab 离开。
    for (const HWND control : NavigationOrder(page)) {
        if (!SubclassTree(page, control)) return false;
    }
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) ::SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420)); // 释义由系统折行。
    AddTip(page, page.object, L"选择要监视的对象；不同对象要填的参数不同。");
    AddTip(page, page.trigger, L"选择在什么情况下停下。");
    AddTip(page, page.captureMember, L"选择当前采样里正在监控的进程；选择本身不执行任何操作。");
    AddTip(page, page.browse, L"选择要启动的程序文件。");
    AddTip(page, page.exportName, L"函数位置：模块内偏移（十六进制）或导出函数名（区分大小写）。");
    AddTip(page, page.privateAddress, L"要监视的内存地址，十六进制。");
    AddTip(page, page.privatePages, L"范围页数，十进制，每页 4 KiB。");
    AddTip(page, page.bytes, L"写入监视的宽度：1、2、4 或 8 字节。");
    AddTip(page, page.condition, L"条件为真时才停下，留空表示每次都停；写法见展开编辑器里的说明。");
    AddTip(page, page.imageExecutionAddress, L"写入完成后要改为执行断点的代码地址，十六进制。");
    AddTip(page, page.followImageExecution, L"把映像页写入断点改为上面地址的执行断点；目标保持停下。");
    AddTip(page, page.rangeBase, L"新范围的起点，十六进制，须按 4 KiB 对齐。");
    AddTip(page, page.rangePages, L"新范围的页数，十进制，每页 4 KiB。");
    AddTip(page, page.addRange, L"把新范围加入执行监视；开始前会请你确认，目标保持停下。");
    AddTip(page, page.changeProject, L"到“项目”页新建或打开项目。");
    AddTip(page, page.memoryBase, L"读取起点，十六进制；停下后会自动填入命中地址。");
    AddTip(page, page.memoryBytes, L"读取长度，十进制字节数。");
    AddTip(page, page.fillRip, L"填入当前停下位置的指令地址（RIP）。");
    AddTip(page, page.fillRsp, L"填入停下线程的栈顶地址（RSP）。");
    AddTip(page, page.apiDuration, L"记录时长（秒）；0 表示一直记录到手动停止。");
    AddTip(page, page.captureApi, L"向所选进程注入 Agent 记录 API 调用，写入当前采样；开始前会请你确认。");
    AddTip(page, page.copyReceipt, L"复制完整记录到剪贴板。");
    AddTip(page, page.exportReceipt, L"把完整记录保存为文本文件。");
    AddTip(page, page.openSample, L"在“监控与事件”页打开本次保存的采样。");
    Ui::AttachTextFindSupport(page.receipt);
    Ui::SetWindowFontRecursive(page.hwnd);
    DescribeDraftMode(page);
    UpdateProjectLine(page);
    Layout(page);
    Refresh(page);
    return true;
}

LRESULT CALLBACK PageProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto owned = std::make_unique<Page>();
        owned->hwnd = hwnd;
        // params 用途：创建参数（控制条端口与工作区共享引用），只在 WM_NCCREATE 期间有效。
        const auto* params = static_cast<const std::pair<std::shared_ptr<LightNativeControlPort>, std::shared_ptr<BehaviorAnalysisWorkspace>>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (params) {
            owned->controlPort = params->first;
            owned->workspace = params->second;
        }
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        return TRUE;
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case kCandidateContext: {
        auto* context = reinterpret_cast<LightPrivateExecutionCandidatesContext*>(lp);
        if (!context) return FALSE;
        const auto state = page->session.ReadStatus();
        context->sessionIdentity = state.sessionIdentity;
        context->active = state.active;
        context->busy = state.continuing || state.state == LightDataWatchState::Starting || state.state == LightDataWatchState::Closing ||
            state.state == LightDataWatchState::RecoveryRequired || page->preparingRange;
        context->retiring = page->retiring;
        context->nxBinding = state.binding && state.binding->rangeBytes && !state.binding->writeWatchBytes;
        context->target = state.nativeTarget;
        context->projectId = state.projectId;
        context->sampleId = state.memoryProject.sampleId;
        context->projectDirectory = state.memoryProject.projectDirectory;
        context->view = state.candidates;
        context->diagnostic = state.candidatesDiagnostic;
        // 已提交的 API 记录段数：取同一 writer 最新提交水位与最终回执中较大的值，候选页据此读取全部段。
        std::uint64_t committed = 0;
        if (state.apiCheckpoint) committed = (std::max)(committed, static_cast<std::uint64_t>(state.apiCheckpoint->ordinal));
        if (state.api) committed = (std::max)(committed, static_cast<std::uint64_t>(state.api->receipt.committedSegments));
        context->committedSegments = committed;
        return TRUE;
    }
    case kReadCandidates: {
        const auto* command = reinterpret_cast<const CandidateReadCommand*>(lp);
        return command && !page->retiring && !page->preparingRange &&
            page->session.ReadExecutionCandidates(command->sessionIdentity, command->request);
    }
    case kPrepareRangeDraft: {
        const auto* selection = reinterpret_cast<const LightPrivateExecutionCandidateSelection*>(lp);
        return selection && PrepareCandidateRange(*page, *selection);
    }
    case kPrepareImageDraft: {
        const auto* draft = reinterpret_cast<const LightImageExecutionDraft*>(lp);
        Refresh(*page);
        if (!draft || !draft->rva || draft->modulePath.size() < 4 || draft->modulePath[1] != L':' ||
            (draft->modulePath[2] != L'\\' && draft->modulePath[2] != L'/') ||
            draft->definitionId.empty() || draft->projectId.empty() || draft->projectPath.empty() || page->retiring || page->shown.active) return FALSE;
        if (!Ui::ReadControlText(page->exportName).empty() || !Ui::ReadControlText(page->privateAddress).empty() ||
            !Ui::ReadControlText(page->path).empty()) {
            Ui::ConfirmActionRequest confirm;
            confirm.title = L"载入断点定义";
            confirm.heading = L"用所选断点定义替换当前的位置草稿？";
            confirm.targets = {{L"模块", draft->modulePath}, {L"模块内偏移", Ui::FormatAddress(draft->rva)}};
            confirm.consequence = L"替换监视对象、模块和偏移；进程、停下条件和已有结果保留。";
            confirm.reversibility = L"只改输入框里的内容，不会附加进程。";
            confirm.confirmText = L"载入";
            confirm.risk = Ui::ConfirmRisk::Normal;
            if (!Ui::ConfirmAction(hwnd, confirm)) return FALSE;
        }
        Refresh(*page); // 确认期间可能开始关闭或更换会话，再核对一次。
        if (page->retiring || page->shown.active) return FALSE;
        page->preparingDefinition = true;
        SetDraftMode(*page, kImageRvaExecution);
        if (draft->processId) {
            // 载入时已选好进程：锁定该进程，模块选择器随后读取它的模块并按路径预选。
            Ui::SetProcessPickerPid(page->processPicker, draft->processId, draft->processCreationTime100ns, false);
        }
        Ui::SetModulePickerPreferredModule(page->modulePicker, draft->modulePath, false);
        ::SetWindowTextW(page->exportName, Ui::FormatAddress(draft->rva).c_str());
        page->definitionId = draft->definitionId;
        page->definitionProjectId = draft->projectId;
        page->definitionModule = draft->modulePath;
        page->preparingDefinition = false;
        SetMessage(*page, Ui::ParameterStatusKind::Success, draft->processId
            ? std::wstring(L"已载入断点定义和进程；核对后点“附加并监视”。")
            : std::wstring(L"已载入断点定义；选择要附加的进程后点“附加并监视”。"));
        DescribeDraftMode(*page);
        Layout(*page);
        Refresh(*page);
        return TRUE;
    }
    case kPrepareEvidenceDraft: {
        const auto* draft = reinterpret_cast<const Ksword::Evidence::NativeExecutionSiteDraft*>(lp);
        Refresh(*page);
        if (!draft || !draft->pid || !draft->creationFileTime || !draft->address || page->retiring || page->shown.active ||
            (draft->rangeBytes && (draft->address % 4096 || draft->rangeBytes % 4096))) return FALSE;
        // 历史来源只填入待执行草稿；点开始后才附加。
        Ui::ProcessPickerSelection locked;
        if (Ui::GetProcessPickerSelection(page->processPicker, locked) || !Ui::ReadControlText(page->privateAddress).empty() ||
            !Ui::ReadControlText(page->path).empty() || !Ui::ReadControlText(page->exportName).empty()) {
            Ui::ConfirmActionRequest confirm;
            confirm.title = L"载入断点草稿";
            confirm.heading = L"用所选记录的进程和地址替换当前草稿？";
            confirm.targets = {{L"进程", DataWatchProcessText(draft->pid, draft->creationFileTime)},
                {L"地址", Ui::FormatAddress(draft->address)}};
            confirm.consequence = L"只替换输入框里的内容；已有结果保留，点开始后才附加。";
            confirm.confirmText = L"载入";
            confirm.risk = Ui::ConfirmRisk::Normal;
            if (!Ui::ConfirmAction(hwnd, confirm)) return FALSE;
        }
        Refresh(*page);
        if (page->retiring || page->shown.active) return FALSE;
        page->preparingDefinition = true;
        page->definitionId.clear();
        page->definitionProjectId.clear();
        page->definitionModule.clear();
        SetDraftMode(*page, draft->rangeBytes ? kPrivatePageExecution : kPrivateExecution);
        Ui::SetProcessPickerPid(page->processPicker, draft->pid, draft->creationFileTime, false);
        ::SetWindowTextW(page->privateAddress, Ui::FormatAddress(draft->address).c_str());
        if (draft->rangeBytes) ::SetWindowTextW(page->privatePages, std::to_wstring(draft->rangeBytes / 4096).c_str());
        page->preparingDefinition = false;
        SetMessage(*page, Ui::ParameterStatusKind::Success, L"已载入停点记录（第 " + std::to_wstring(draft->nativeOrdinal) +
            L" 段）的进程和地址；核对条件后点“附加并监视”。");
        DescribeDraftMode(*page);
        Layout(*page);
        Refresh(*page);
        return TRUE;
    }
    case WM_CREATE:
        page->session.BindCapture(page->controlPort);
        if (!CreateControls(*page)) return -1;
        if (page->controlPort) {
            page->controlSource = std::make_shared<LightNativeControlSource>();
            page->controlSource->submit = [page](LightNativeControlAction action) { SubmitControl(*page, action); };
            page->controlPort->Bind(false, page->controlSource);
            PublishToolbar(*page);
            page->controlObserver = std::make_shared<std::function<void()>>([page] {
                if (page->publishingToolbar || page->captureRefreshPosted) return;
                page->captureRefreshPosted = true;
                if (!::PostMessageW(page->hwnd, kCaptureExecutionChanged, 0, 0)) page->captureRefreshPosted = false;
            });
            page->controlPort->Observe(page->controlObserver);
        }
        return 0;
    case kCaptureExecutionChanged:
        page->captureRefreshPosted = false;
        Refresh(*page); // 当前采样的变化同样影响已有进程草稿；不另加轮询。
        return 0;
    case kProjectChanged:
        if (UpdateProjectLine(*page)) Layout(*page);
        Refresh(*page);
        return 0;
    case WM_SIZE: Layout(*page); return 0;
    case WM_SHOWWINDOW:
        NotifyLightNativeToolbarPage(hwnd, wp != 0); // 只同步控制条显隐，不改变监视。
        if (wp) {
            Refresh(*page);
            if (page->shown.active && !page->displayTimer)
                page->displayTimer = ::SetTimer(hwnd, kDisplayTimer, kDisplayIntervalMs, nullptr) != 0;
        }
        break;
    case WM_TIMER:
        if (wp == kDisplayTimer) {
            Refresh(*page); // 页面隐藏时也更新控制条，不增加调试查询。
            return 0;
        }
        break;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp);
        if (notice && notice->hwndFrom == page->resultTabs && notice->code == TCN_SELCHANGE) {
            SelectResultTab(*page, static_cast<int>(::SendMessageW(page->resultTabs, TCM_GETCURSEL, 0, 0)));
            return 0;
        }
        break;
    }
    case WM_DRAWITEM: {
        const auto* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (item && item->CtlType == ODT_BUTTON) {
            Ui::DrawThemedButton(*item);
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        const auto dc = reinterpret_cast<HDC>(wp);
        auto& theme = Ui::AppTheme();
        const bool echo = child == page->exportEcho || child == page->addressEcho || child == page->imageExecutionEcho ||
            child == page->rangeBaseEcho || child == page->memoryBaseEcho || child == page->memoryBytesEcho;
        // 普通标签用正文色，回显与说明用次要色；只读编辑框（完整记录）不走透明背景。
        const bool muted = echo || child == page->hint || child == page->rangeSource || child == page->apiTarget;
        if (const auto brush = Ui::PaintLabelBackground(dc, child, theme.windowBrush(), muted ? theme.mutedTextColor : theme.textColor)) {
            return brush;
        }
        ::SetTextColor(dc, theme.textColor);
        ::SetBkColor(dc, theme.panelColor);
        return reinterpret_cast<LRESULT>(theme.panelBrush());
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        auto& theme = Ui::AppTheme();
        ::SetTextColor(reinterpret_cast<HDC>(wp), theme.textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), theme.panelColor);
        return reinterpret_cast<LRESULT>(theme.panelBrush());
    }
    case WM_COMMAND: {
        const int id = LOWORD(wp);
        const WORD code = HIWORD(wp);
        if (code == Ui::kParameterFoldToggled && (id == kAdvanced || id == kApiFold)) {
            if (id == kAdvanced) FillObjects(*page); // 展开“高级”后列出配合程序。
            Layout(*page);
            return 0;
        }
        if (id == kProcessPicker && code == Ui::kProcessPickerSelectionChanged) {
            ClearMessage(*page);
            BindModulePicker(*page);
            Refresh(*page); // 进程变化可能改变“是否已被当前采样占用”，不附加。
            return 0;
        }
        if ((id == kModulePicker && code == Ui::kModulePickerSelectionChanged) ||
            (id == kApiPicker && code == Ui::kProcessPickerSelectionChanged)) {
            Refresh(*page);
            return 0;
        }
        if ((id == kProcessPicker || id == kApiPicker) && code == Ui::kProcessPickerListChanged) return 0;
        if (id == kModulePicker && code == Ui::kModulePickerListChanged) return 0;
        if (id == kObject && code == CBN_SELCHANGE) {
            FillTriggers(*page, SelectedObject(*page), kNoMode);
            if (!RvaMode(DraftMode(*page))) {
                page->definitionId.clear(); // 改为其它位置类型后不再声称来自原定义。
                page->definitionProjectId.clear();
            }
            ClearMessage(*page);
            DescribeDraftMode(*page);
            Layout(*page);
            Refresh(*page);
            return 0;
        }
        if (id == kTrigger && code == CBN_SELCHANGE) {
            if (!RvaMode(DraftMode(*page))) {
                page->definitionId.clear();
                page->definitionProjectId.clear();
            }
            ClearMessage(*page);
            DescribeDraftMode(*page);
            Layout(*page);
            Refresh(*page);
            return 0;
        }
        if (id == kCaptureMember && code == CBN_SELCHANGE) {
            const auto selected = ::SendMessageW(page->captureMember, CB_GETCURSEL, 0, 0);
            if (selected >= 0 && static_cast<std::size_t>(selected) < page->captureShown.entries.size())
                page->captureSelected = page->captureShown.entries[static_cast<std::size_t>(selected)];
            else page->captureSelected.reset();
            ClearMessage(*page);
            BindModulePicker(*page);
            Refresh(*page); // 只复制该行的完整成员数据，绝不按 PID 附加。
            return 0;
        }
        if (code == EN_CHANGE) {
            if (id == kExport || id == kPrivateAddress || id == kImageExecutionAddress || id == kRangeBase ||
                id == kMemoryBase || id == kMemoryBytes) {
                RefreshEchoes(*page);
            }
            if (id == kExport && !page->preparingDefinition) {
                page->definitionId.clear(); // 手改位置后不再声称来自原定义。
                page->definitionProjectId.clear();
            }
            if (!page->preparingRange && (id == kRangeBase || id == kRangePages) && page->rangeOrigin && !page->refreshing) {
                SetMessage(*page, Ui::ParameterStatusKind::Hint, L"已手动修改范围草稿，不再关联原候选。");
                page->rangeOrigin.reset();
                page->rangeOriginSession.reset();
            } else if (!page->refreshing && !page->preparingDefinition) {
                ClearMessage(*page); // 用户开始编辑草稿，清掉旧的校验提示；已有结果保留。
            }
            Refresh(*page);
            return 0;
        }
        if (code == BN_CLICKED && !page->retiring) {
            switch (id) {
            case kCaptureApi: CaptureSessionApi(*page); return 0;
            case kPause: SubmitControl(*page, LightNativeControlAction::Pause); return 0;
            case kAddRange: AddExecutionRange(*page); return 0;
            case kBrowse:
                if (!page->shown.active) Browse(*page);
                Refresh(*page);
                return 0;
            case kStart: Start(*page); return 0;
            case kChangeProject:
                if (!ActivateBehaviorAnalysisTab(hwnd, kBehaviorAnalysisTabProject)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"无法切换到“项目”页，请手动点顶部的“项目”页签。");
                    Refresh(*page);
                }
                return 0;
            case kShowToolbar:
                if (!ShowLightNativeToolbar(hwnd)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"控制条暂时不能显示，请稍后重试。");
                    Refresh(*page);
                }
                return 0;
            case kFillRip:
            case kFillRsp: {
                DataWatchRegisters registers;
                if (DataWatchStopRegisters(page->shown, registers)) {
                    ::SetWindowTextW(page->memoryBase, Ui::FormatAddress(id == kFillRip ? registers.rip : registers.rsp).c_str());
                    if (Ui::ReadControlText(page->memoryBytes).empty()) ::SetWindowTextW(page->memoryBytes, L"256");
                }
                return 0;
            }
            case kOpenSample: OpenSample(*page); return 0;
            case kReturnCapture: {
                const auto projectId = page->captureShown.projectId, sampleId = page->captureShown.sampleId;
                if (CaptureRoute(*page) && (!page->controlPort || !page->controlPort->ReturnToCapture(projectId, sampleId))) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure,
                        L"现在回不到当前采样，请稍后重试或到“监控与事件”页查看；断点草稿保留。");
                }
                Refresh(*page); // 只切换显示，不提交任何控制请求。
                return 0;
            }
            case kCopyReceipt:
                if (!Ui::CopyTextToClipboard(hwnd, page->shownText, L"断点完整记录")) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"复制失败，请重试。");
                } else {
                    SetMessage(*page, Ui::ParameterStatusKind::Success, L"已复制完整记录。");
                }
                Refresh(*page);
                return 0;
            case kExportReceipt: {
                std::wstring error; // 用户取消不修改记录或参数。
                const auto saved = Ui::SaveUtf8TextFileWithDialog(hwnd, L"breakpoint-record.txt", L"导出断点记录",
                    L"文本文件 (*.txt)\0*.txt\0", L"txt", page->shownText, &error);
                if (saved == Ui::SaveTextFileResult::Failed) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"导出失败：" + error);
                } else if (saved == Ui::SaveTextFileResult::Saved) {
                    SetMessage(*page, Ui::ParameterStatusKind::Success, L"已导出完整记录。");
                }
                Refresh(*page);
                return 0;
            }
            case kReadMemory: ReadStopMemory(*page); return 0;
            case kSaveMemory:
                if (!page->session.SaveMemory(page->shown.memory)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"这次读取的内存不能保存，请查看完整记录里的保存结果。");
                } else {
                    SetMessage(*page, Ui::ParameterStatusKind::Running, L"正在保存内存；完成后可点“查看采样”。");
                }
                Refresh(*page);
                return 0;
            case kSaveExecution:
                if (!page->session.SaveExecution(page->shown.displayedStop)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"当前停点不能保存为停点证据。");
                } else {
                    SetMessage(*page, Ui::ParameterStatusKind::Running, L"正在保存停点证据；完成后可点“查看采样”。");
                }
                Refresh(*page);
                return 0;
            case kContinue: SubmitControl(*page, LightNativeControlAction::Continue); return 0;
            case kFollowImageExecution: {
                const auto stop = page->shown.displayedStop; // 点击时冻结完整停点。
                std::uint64_t address = 0; // 只从独立入口草稿取地址。
                std::wstring error;
                Ui::AddressParseOptions options;
                options.fieldName = L"执行入口";
                if (!Ui::ParseAddressText(Ui::ReadControlText(page->imageExecutionAddress), address, &error, options)) {
                    Reject(*page, page->imageExecutionAddress, error);
                    return 0;
                }
                Ui::ConfirmActionRequest confirm;
                confirm.title = L"改为执行断点";
                confirm.heading = L"把映像页写入断点改为执行断点？";
                confirm.targets = {{L"进程", DataWatchProcessText(page->shown.pid, page->shown.creation)}, {L"执行入口", Ui::FormatAddress(address)}};
                confirm.consequence = L"该地址被执行时线程会停下；目标保持停下，需要手动继续。";
                confirm.reversibility = L"转换失败会自动还原；之后可用“结束并恢复”移除断点。";
                if (!Ui::ConfirmAction(hwnd, confirm)) return 0;
                Refresh(*page);
                if (page->shown.displayedStop != stop || !page->session.FollowImageExecution(stop, address)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"当前停点不能转换（需要停在映像页写入完成之后），请核对后重试。");
                } else {
                    SetMessage(*page, Ui::ParameterStatusKind::Running, L"正在改为执行断点。");
                }
                Refresh(*page);
                return 0;
            }
            case kFollowExecution: {
                const auto stop = page->shown.displayedStop;
                Ui::ConfirmActionRequest confirm;
                confirm.title = L"改为执行断点";
                confirm.heading = L"把当前写入断点改为同一地址的执行断点？";
                confirm.targets = {{L"进程", DataWatchProcessText(page->shown.pid, page->shown.creation)}};
                if (page->shown.binding) confirm.targets.push_back({L"地址", Ui::FormatAddress(page->shown.binding->address)});
                confirm.consequence = L"该地址被执行时线程会停下；目标保持停下，需要手动继续。";
                confirm.reversibility = L"转换失败会自动还原；之后可用“结束并恢复”移除断点。";
                if (!Ui::ConfirmAction(hwnd, confirm)) return 0;
                Refresh(*page);
                if (page->shown.displayedStop != stop || !page->session.FollowPrivateExecution(stop)) {
                    SetMessage(*page, Ui::ParameterStatusKind::Failure, L"当前停点不能转换（需要停在私有内存写入处），请核对后重试。");
                } else {
                    SetMessage(*page, Ui::ParameterStatusKind::Running, L"正在改为执行断点。");
                }
                Refresh(*page);
                return 0;
            }
            case kClose: SubmitControl(*page, LightNativeControlAction::Detach); return 0;
            case kStepInto: SubmitControl(*page, LightNativeControlAction::StepInto); return 0;
            case kStepOver: SubmitControl(*page, LightNativeControlAction::StepOverCall); return 0;
            case kStepOut: SubmitControl(*page, LightNativeControlAction::StepOut); return 0;
            case kCancelStep: SubmitControl(*page, LightNativeControlAction::CancelStep); return 0;
            default: break;
            }
        }
        break;
    }
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        if (page->candidates) ::EnableWindow(page->candidates, FALSE);
        page->session.BeginRetirement();
        Refresh(*page);
        return 0;
    case Ui::kPollNativeRetirementMessage: return page->session.Ready() ? 0 : 1;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        if (page->candidates) ::EnableWindow(page->candidates, TRUE);
        page->session.CancelRetirement();
        Refresh(*page);
        return 0;
    case WM_DESTROY:
        page->controlObserver.reset(); // 端口只保留弱观察者，撤回后不再触达待销毁的页面。
        if (page->controlSource) {
            page->controlSource->submit = {};
            page->controlPort->Unbind(false, page->controlSource);
            page->controlSource.reset();
        }
        return 0;
    case WM_NCDESTROY:
        ::KillTimer(hwnd, kDisplayTimer);
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace

HWND CreateDataWatchPage(HWND parent, const RECT& bounds, const std::shared_ptr<LightNativeControlPort>& port,
    const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = PageProc;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = Ui::AppTheme().windowBrush();
    wc.lpszClassName = kPageClass;
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    // params 用途：传给 WM_NCCREATE 的创建参数；窗口创建完成前一直有效。
    std::pair<std::shared_ptr<LightNativeControlPort>, std::shared_ptr<BehaviorAnalysisWorkspace>> params{port, workspace};
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"断点", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, wc.hInstance, &params);
}

void NotifyDataWatchProjectChanged(HWND page) {
    wchar_t type[96]{};
    if (::IsWindow(page) && ::GetClassNameW(page, type, static_cast<int>(std::size(type))) && std::wcscmp(type, kPageClass) == 0) {
        ::SendMessageW(page, kProjectChanged, 0, 0);
    }
}

bool PrepareDataWatchImageExecutionDraft(HWND page, const LightImageExecutionDraft& draft) {
    wchar_t type[96]{};
    return ::IsWindow(page) && ::GetClassNameW(page, type, static_cast<int>(std::size(type))) &&
        std::wcscmp(type, kPageClass) == 0 && ::SendMessageW(page, kPrepareImageDraft, 0, reinterpret_cast<LPARAM>(&draft)) != FALSE;
}

bool PrepareDataWatchEvidenceDraft(HWND page, const Ksword::Evidence::NativeExecutionSiteDraft& draft) {
    wchar_t type[96]{};
    return ::IsWindow(page) && ::GetClassNameW(page, type, static_cast<int>(std::size(type))) &&
        std::wcscmp(type, kPageClass) == 0 && ::SendMessageW(page, kPrepareEvidenceDraft, 0, reinterpret_cast<LPARAM>(&draft)) != FALSE;
}

} // namespace Ksword::Features::BehaviorAnalysis
