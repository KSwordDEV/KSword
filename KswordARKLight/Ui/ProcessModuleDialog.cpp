#include "ProcessModuleDialog.h"

#include "Controls.h"
#include "Dpi.h"
#include "IconButton.h"
#include "ParameterSections.h"
#include "Theme.h"

#include <algorithm>

namespace Ksword::Ui {
namespace {

// kDialogClass 是对话框窗口类名。
constexpr wchar_t kDialogClass[] = L"KswordARKLight.ProcessModuleDialog";
// 子控件编号（IDOK / IDCANCEL 沿用系统编号，回车与 Esc 由 IsDialogMessage 映射过来）。
constexpr int kProcessLabelId = 10;
constexpr int kProcessPickerId = 11;
constexpr int kModuleLabelId = 12;
constexpr int kModulePickerId = 13;
constexpr int kStatusLineId = 14;
// 布局尺寸（DIP）。
constexpr int kClientWidthDips = 620;   // 客户区宽度。
constexpr int kMarginDips = 16;         // 四边留白。
constexpr int kLabelHeightDips = 20;    // 字段标签高度。
constexpr int kLabelGapDips = 4;        // 标签与选择控件间距。
constexpr int kSectionGapDips = 12;     // 两个字段之间的间距。
constexpr int kButtonWidthDips = 96;    // 按钮宽度。
constexpr int kButtonHeightDips = 28;   // 按钮高度。
constexpr int kButtonGapDips = 8;       // 按钮间距。

// DialogState 是一次对话框的全部状态，放在 ShowProcessModuleDialog 的栈上，窗口只借用指针。
struct DialogState {
    HWND hwnd = nullptr;                                // 对话框窗口。
    HWND processLabel = nullptr;                        // “进程”标签。
    HWND processPicker = nullptr;                       // 选进程控件。
    HWND moduleLabel = nullptr;                         // “模块”标签。
    HWND modulePicker = nullptr;                        // 选模块控件。
    HWND statusLine = nullptr;                          // 底部状态行（缺什么、出错原因）。
    HWND okButton = nullptr;                            // 确认按钮。
    HWND cancelButton = nullptr;                        // 取消按钮。
    HWND tooltip = nullptr;                             // 按钮悬停提示。
    const ProcessModuleDialogOptions* options = nullptr; // 调用方选项（对话框期间有效）。
    DWORD moduleProcessId = 0;                          // 选模块控件当前对应的进程 PID。
    std::uint64_t moduleProcessCreation = 0;            // 选模块控件当前对应的进程创建时间。
    ProcessModuleChoice result;                         // 确认时的结果。
    bool finished = false;                              // 是否结束模态循环。
    bool accepted = false;                              // 是否确认。
};

// StateFromWindow 取出对话框状态。
DialogState* StateFromWindow(HWND hwnd)
{
    return hwnd ? reinterpret_cast<DialogState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA)) : nullptr;
}

// LayoutDialog 摆放全部子控件；arrange=false 时只计算客户区所需高度。返回客户区高度。
int LayoutDialog(DialogState& state, const bool arrange)
{
    RECT client{}; // 对话框客户区。
    ::GetClientRect(state.hwnd, &client);
    const int margin = Scale(kMarginDips);                                         // 四边留白。
    const int width = (std::max)(Scale(200), static_cast<int>(client.right) - margin * 2); // 内容宽度。
    const int labelHeight = Scale(kLabelHeightDips);                               // 标签高度。
    const int processHeight = ProcessPickerPreferredHeight(state.processPicker);   // 选进程控件高度。
    const int moduleHeight = ModulePickerPreferredHeight(state.modulePicker);      // 选模块控件高度。
    const int buttonWidth = Scale(kButtonWidthDips);                               // 按钮宽度。
    const int buttonHeight = Scale(kButtonHeightDips);                             // 按钮高度。
    const int buttonGap = Scale(kButtonGapDips);                                   // 按钮间距。

    int y = margin; // 自上而下的游标。
    if (arrange) {
        ::MoveWindow(state.processLabel, margin, y, width, labelHeight, TRUE);
    }
    y += labelHeight + Scale(kLabelGapDips);
    if (arrange) {
        ::MoveWindow(state.processPicker, margin, y, width, processHeight, TRUE);
    }
    y += processHeight + Scale(kSectionGapDips);
    if (arrange) {
        ::MoveWindow(state.moduleLabel, margin, y, width, labelHeight, TRUE);
    }
    y += labelHeight + Scale(kLabelGapDips);
    if (arrange) {
        ::MoveWindow(state.modulePicker, margin, y, width, moduleHeight, TRUE);
    }
    y += moduleHeight + Scale(kSectionGapDips);

    // 底栏：左侧状态行，右侧“确认 / 取消”。
    if (arrange) {
        const int cancelLeft = margin + width - buttonWidth;     // 取消按钮左端。
        const int okLeft = cancelLeft - buttonGap - buttonWidth; // 确认按钮左端。
        ::MoveWindow(state.cancelButton, cancelLeft, y, buttonWidth, buttonHeight, TRUE);
        ::MoveWindow(state.okButton, okLeft, y, buttonWidth, buttonHeight, TRUE);
        ::MoveWindow(state.statusLine, margin, y + (buttonHeight - Scale(22)) / 2,
            (std::max)(1, okLeft - buttonGap - margin), Scale(22), TRUE);
    }
    y += buttonHeight + margin;
    return y;
}

// SyncModuleProcess 让选模块控件跟随当前锁定的进程；进程未变时不重新读取。
void SyncModuleProcess(DialogState& state)
{
    ProcessPickerSelection process; // 当前锁定的进程。
    const bool locked = GetProcessPickerSelection(state.processPicker, process);
    const DWORD processId = locked ? process.processId : 0U;                    // 目标 PID。
    const std::uint64_t creation = locked ? process.creationTime100ns : 0U;     // 目标创建时间。
    if (processId == state.moduleProcessId && creation == state.moduleProcessCreation) {
        return;
    }
    state.moduleProcessId = processId;
    state.moduleProcessCreation = creation;
    SetModulePickerProcess(state.modulePicker, processId, creation);
    SetParameterStatus(state.statusLine, ParameterStatusKind::Hint,
        locked ? L"正在读取该进程的模块，读到后选择一个模块" : L"先选择进程，再选择模块");
}

// TryAccept 处理“确认”：解析进程与模块，任何一步不完整都在状态行说明并把焦点放回对应控件。
void TryAccept(DialogState& state)
{
    ProcessPickerSelection process; // 解析出的进程。
    std::wstring error;             // 解析失败原因。
    if (!ResolveProcessPickerSelection(state.processPicker, process, &error)) {
        SetParameterStatus(state.statusLine, ParameterStatusKind::Failure, error);
        ::SetFocus(state.processPicker);
        return;
    }
    // 输入纯 PID 后直接确认时，选模块控件还没对应这个进程：先切过去读取，让用户选模块。
    if (process.processId != state.moduleProcessId || process.creationTime100ns != state.moduleProcessCreation) {
        SyncModuleProcess(state);
        ::SetFocus(state.modulePicker);
        return;
    }
    ModulePickerSelection module; // 解析出的模块。
    if (!ResolveModulePickerSelection(state.modulePicker, module, &error)) {
        SetParameterStatus(state.statusLine, ParameterStatusKind::Failure, error);
        ::SetFocus(state.modulePicker);
        return;
    }
    state.result.process = process;
    state.result.module = module;
    state.accepted = true;
    state.finished = true;
}

// CreateChildren 在 WM_CREATE 中创建子控件并应用预填。返回是否创建成功。
bool CreateChildren(DialogState& state)
{
    const ProcessModuleDialogOptions& options = *state.options; // 调用方选项。
    state.tooltip = CreateToolTipHost(state.hwnd);
    state.processLabel = CreateText(state.hwnd, kProcessLabelId, L"进程", 0, 0, 1, 1);
    state.moduleLabel = CreateText(state.hwnd, kModuleLabelId, L"模块", 0, 0, 1, 1);
    state.processPicker = CreateProcessPicker(state.hwnd, kProcessPickerId, 0, 0, Scale(300), 0);
    state.modulePicker = CreateModulePicker(state.hwnd, kModulePickerId, 0, 0, Scale(300), 0);
    state.statusLine = CreateParameterStatusLine(state.hwnd, kStatusLineId);
    state.okButton = CreateButton(state.hwnd, IDOK, options.confirmText.empty() ? std::wstring(L"选择") : options.confirmText,
        0, 0, 1, 1, ButtonRole::Primary);
    state.cancelButton = CreateButton(state.hwnd, IDCANCEL, L"取消", 0, 0, 1, 1);
    if (!state.processPicker || !state.modulePicker || !state.statusLine || !state.okButton || !state.cancelButton) {
        return false;
    }
    SetToolTipText(state.tooltip, state.okButton, L"使用选中的进程和模块");
    SetToolTipText(state.tooltip, state.cancelButton, L"关闭窗口，不做选择");
    SetParameterStatus(state.statusLine, ParameterStatusKind::Hint, L"先选择进程，再选择模块");

    // 预填：先设预选模块，再设进程；进程锁定后通过通知联动选模块控件。
    if (!options.preferredModule.empty()) {
        SetModulePickerPreferredModule(state.modulePicker, options.preferredModule);
    }
    if (options.initialProcessId != 0U) {
        SetProcessPickerPid(state.processPicker, options.initialProcessId, options.initialProcessCreationTime100ns, true);
    }
    return true;
}

// DialogProc 是对话框窗口过程。
LRESULT CALLBACK DialogProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    DialogState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        // 状态归 ShowProcessModuleDialog 的栈所有，窗口只保存指针。
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        auto* owner = create ? static_cast<DialogState*>(create->lpCreateParams) : nullptr;
        if (!owner || !owner->options) {
            return FALSE;
        }
        owner->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owner));
        break;
    }
    case WM_CREATE:
        return state && CreateChildren(*state) ? 0 : -1;
    case WM_SIZE:
        if (state && state->okButton) {
            LayoutDialog(*state, true);
        }
        return 0;
    case WM_COMMAND:
        if (!state) {
            break;
        }
        switch (LOWORD(wParam)) {
        case kProcessPickerId:
            if (HIWORD(wParam) == kProcessPickerSelectionChanged) {
                SyncModuleProcess(*state);
            }
            return 0;
        case kModulePickerId:
            if (HIWORD(wParam) == kModulePickerSelectionChanged) {
                ModulePickerSelection module; // 当前锁定的模块。
                if (GetModulePickerSelection(state->modulePicker, module)) {
                    SetParameterStatus(state->statusLine, ParameterStatusKind::Hint, L"已选择 " + module.moduleName);
                }
            }
            return 0;
        case IDOK:
            if (HIWORD(wParam) == BN_CLICKED) {
                TryAccept(*state);
            }
            return 0;
        case IDCANCEL:
            if (HIWORD(wParam) == BN_CLICKED) {
                state->finished = true;
            }
            return 0;
        default:
            break;
        }
        break;
    case WM_CLOSE:
        // 关闭按钮与 Alt+F4 都按取消处理；窗口由模态循环结束后统一销毁。
        if (state) {
            state->finished = true;
        }
        return 0;
    case WM_DRAWITEM:
        // 确认按钮是主动作样式（自绘），由共享绘制函数负责。
        if (lParam != 0) {
            DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lParam));
            return TRUE;
        }
        break;
    case WM_CTLCOLORSTATIC: {
        const LRESULT brush = PaintLabelBackground(reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam),
            AppTheme().windowBrush(), AppTheme().textColor);
        if (brush != 0) {
            return brush;
        }
        break;
    }
    case WM_DESTROY:
        if (state && state->tooltip) {
            ::DestroyWindow(state->tooltip);
            state->tooltip = nullptr;
        }
        break;
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wParam, lParam);
}

// EnsureDialogClass 注册对话框窗口类（只注册一次）。
bool EnsureDialogClass()
{
    static bool registered = false; // 是否已注册成功。
    if (registered) {
        return true;
    }
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = DialogProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = AppTheme().windowBrush();
    windowClass.lpszClassName = kDialogClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

bool ShowProcessModuleDialog(HWND owner, ProcessModuleChoice& choice, const ProcessModuleDialogOptions& options)
{
    if (!EnsureDialogClass()) {
        return false;
    }
    HWND root = owner ? ::GetAncestor(owner, GA_ROOT) : nullptr; // 对话框期间禁用的顶层窗口。
    DialogState state;                                           // 本次对话框状态（栈上）。
    state.options = &options;

    // 初始位置：所属窗口中央（没有所属窗口时用工作区中央）；高度创建后按实际控件重算。
    const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;          // 固定大小的对话框样式。
    const DWORD exStyle = WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT; // 模态边框，Tab 可进入复合控件。
    RECT anchor{};                                                   // 居中参照矩形。
    if (!root || !::GetWindowRect(root, &anchor)) {
        ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &anchor, 0);
    }
    RECT frame{ 0, 0, Scale(kClientWidthDips), Scale(300) }; // 初始客户区，用于换算窗口外框。
    ::AdjustWindowRectEx(&frame, style, FALSE, exStyle);
    const int frameWidth = static_cast<int>(frame.right - frame.left);
    const int frameHeight = static_cast<int>(frame.bottom - frame.top);
    const int left = static_cast<int>(anchor.left + (anchor.right - anchor.left - frameWidth) / 2);
    const int top = static_cast<int>(anchor.top + (anchor.bottom - anchor.top - frameHeight) / 2);
    const std::wstring title = options.title.empty() ? std::wstring(L"选择进程和模块") : options.title;
    HWND hwnd = ::CreateWindowExW(exStyle, kDialogClass, title.c_str(), style,
        left, top, frameWidth, frameHeight, root, nullptr, ::GetModuleHandleW(nullptr), &state);
    if (!hwnd) {
        return false;
    }

    // 按控件实际高度调整窗口大小，保持水平居中位置不变。
    RECT exact{ 0, 0, Scale(kClientWidthDips), LayoutDialog(state, false) }; // 精确客户区。
    ::AdjustWindowRectEx(&exact, style, FALSE, exStyle);
    ::SetWindowPos(hwnd, nullptr, 0, 0, exact.right - exact.left, exact.bottom - exact.top,
        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    LayoutDialog(state, true);

    // 模态：禁用所属顶层窗口，跑自己的消息循环；IsDialogMessage 提供 Tab / 回车 / Esc。
    const bool rootEnabled = root && ::IsWindowEnabled(root);
    if (rootEnabled) {
        ::EnableWindow(root, FALSE);
    }
    ::ShowWindow(hwnd, SW_SHOW);
    ::SetFocus(state.processPicker);
    MSG message{};          // 当前消息。
    int getResult = 1;      // GetMessageW 返回值；0 表示收到 WM_QUIT。
    while (!state.finished && (getResult = static_cast<int>(::GetMessageW(&message, nullptr, 0, 0))) > 0) {
        if (!::IsDialogMessageW(hwnd, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }

    // 先恢复所属窗口再销毁对话框，激活状态回到所属窗口而不是别的程序。
    if (rootEnabled) {
        ::EnableWindow(root, TRUE);
        ::SetActiveWindow(root);
    }
    if (::IsWindow(hwnd)) {
        ::DestroyWindow(hwnd);
    }
    // 模态期间收到退出消息时重新投递，让主消息循环正常结束。
    if (getResult == 0) {
        ::PostQuitMessage(static_cast<int>(message.wParam));
    }
    if (state.accepted) {
        choice = state.result;
    }
    return state.accepted;
}

} // namespace Ksword::Ui
