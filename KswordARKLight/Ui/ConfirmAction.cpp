#include "ConfirmAction.h"

#include <commctrl.h>

namespace Ksword::Ui {
namespace {

// kConfirmButtonId / kCancelButtonId 是任务对话框里两个自定义按钮的编号。
// 编号从 0x4001 起，避开 IDOK/IDCANCEL 等系统编号，取消、Esc、关闭都不会被误当成确认。
constexpr int kConfirmButtonId = 0x4001;
constexpr int kCancelButtonId = 0x4002;

// TaskDialogIndirectFn 是 comctl32 v6 导出的 TaskDialogIndirect 函数类型。
using TaskDialogIndirectFn = HRESULT(WINAPI*)(const TASKDIALOGCONFIG*, int*, int*, BOOL*);

// ResolveTaskDialogIndirect 动态取得 TaskDialogIndirect。
// 不静态导入：万一清单没生效加载了 comctl32 v5，静态导入会让整个程序无法启动；
// 动态取不到时调用方退回 MessageBoxW。返回函数指针或 nullptr。
TaskDialogIndirectFn ResolveTaskDialogIndirect()
{
    HMODULE comctl = ::GetModuleHandleW(L"comctl32.dll"); // 已由 InitCommonControlsEx 加载的通用控件库。
    if (!comctl) {
        return nullptr;
    }
    return reinterpret_cast<TaskDialogIndirectFn>(
        reinterpret_cast<void*>(::GetProcAddress(comctl, "TaskDialogIndirect")));
}

// ConfirmCallbackContext 传给任务对话框回调的上下文。
struct ConfirmCallbackContext {
    bool requireVerification = false; // 是否要求先勾选复选框才能点主按钮。
};

// ConfirmCallback 处理任务对话框通知：需要勾选确认时，创建后先禁用主按钮，勾选后再启用。
// 入参为 TaskDialog 标准回调参数；refData 指向 ConfirmCallbackContext；始终返回 S_OK。
HRESULT CALLBACK ConfirmCallback(HWND dialog, UINT notification, WPARAM wParam, LPARAM, LONG_PTR refData)
{
    const auto* context = reinterpret_cast<const ConfirmCallbackContext*>(refData);
    if (!context || !context->requireVerification) {
        return S_OK;
    }
    if (notification == TDN_CREATED) {
        ::SendMessageW(dialog, TDM_ENABLE_BUTTON, kConfirmButtonId, FALSE);
    } else if (notification == TDN_VERIFICATION_CLICKED) {
        // wParam 非 0 表示复选框已勾选。
        ::SendMessageW(dialog, TDM_ENABLE_BUTTON, kConfirmButtonId, wParam != 0 ? TRUE : FALSE);
    }
    return S_OK;
}

// ResolveHeading 返回主说明：调用方没写时用“标题？”。
std::wstring ResolveHeading(const ConfirmActionRequest& request)
{
    if (!request.heading.empty()) {
        return request.heading;
    }
    return request.title.empty() ? std::wstring(L"确认操作？") : request.title + L"？";
}

// ResolveConfirmText 返回主按钮文字：调用方没写时用标题（动作名），都没有时写“继续”。
std::wstring ResolveConfirmText(const ConfirmActionRequest& request)
{
    if (!request.confirmText.empty()) {
        return request.confirmText;
    }
    return request.title.empty() ? std::wstring(L"继续") : request.title;
}

// ConfirmWithMessageBox 是 TaskDialog 不可用时的退路：是/否 消息框，默认按钮在“否”。
// 入参：所属顶层窗口与请求；返回是否点了“是”。
bool ConfirmWithMessageBox(HWND root, const ConfirmActionRequest& request)
{
    std::wstring text = ResolveHeading(request); // 消息框正文：主说明 + 正文 + 提问。
    const std::wstring body = BuildConfirmActionText(request);
    if (!body.empty()) {
        text += L"\n\n" + body;
    }
    if (!request.verificationText.empty()) {
        text += L"\n\n" + request.verificationText;
    }
    text += L"\n\n要" + ResolveConfirmText(request) + L"吗？";

    UINT flags = MB_YESNO | (request.risk == ConfirmRisk::High ? MB_ICONWARNING : MB_ICONINFORMATION); // 按风险选择图标。
    if (request.defaultToCancel) {
        flags |= MB_DEFBUTTON2;
    }
    const std::wstring caption = request.title.empty() ? std::wstring(L"确认操作") : request.title;
    return ::MessageBoxW(root, text.c_str(), caption.c_str(), flags) == IDYES;
}

} // namespace

std::wstring BuildConfirmActionText(const ConfirmActionRequest& request)
{
    std::wstring text; // 拼好的正文。
    // 第一段：目标，每行“类别：值”。
    for (const ConfirmTarget& target : request.targets) {
        if (target.value.empty() && target.label.empty()) {
            continue;
        }
        if (!text.empty()) {
            text += L"\n";
        }
        text += target.label.empty() ? target.value : target.label + L"：" + target.value;
    }
    // 第二段：会发生什么 + 能否撤销，两句各占一行，与目标段空一行分开。
    std::wstring effect = request.consequence; // 后果段落。
    if (!request.reversibility.empty()) {
        effect += effect.empty() ? request.reversibility : L"\n" + request.reversibility;
    }
    if (!effect.empty()) {
        text += text.empty() ? effect : L"\n\n" + effect;
    }
    return text;
}

bool ConfirmAction(HWND owner, const ConfirmActionRequest& request)
{
    // 确认框挂在顶层窗口上，避免以子窗口为父时出现位置偏移或被遮挡。
    HWND root = owner ? ::GetAncestor(owner, GA_ROOT) : nullptr;
    if (!root) {
        root = owner;
    }
    const TaskDialogIndirectFn taskDialogIndirect = ResolveTaskDialogIndirect();
    if (!taskDialogIndirect) {
        return ConfirmWithMessageBox(root, request);
    }

    // 以下字符串在 TaskDialogIndirect 返回前必须一直有效，因此保存在局部变量里。
    const std::wstring windowTitle = request.title.empty() ? std::wstring(L"确认操作") : request.title; // 标题栏文字。
    const std::wstring heading = ResolveHeading(request);         // 主说明。
    const std::wstring content = BuildConfirmActionText(request); // 正文。
    const std::wstring confirmText = ResolveConfirmText(request); // 主按钮文字。
    const std::wstring cancelText = request.cancelText.empty() ? std::wstring(L"取消") : request.cancelText; // 取消按钮文字。

    // 按钮顺序：动作在前、取消在后，符合 Windows 习惯。
    const TASKDIALOG_BUTTON buttons[] = {
        { kConfirmButtonId, confirmText.c_str() },
        { kCancelButtonId, cancelText.c_str() }
    };
    ConfirmCallbackContext context;                                  // 回调上下文。
    context.requireVerification = !request.verificationText.empty();

    TASKDIALOGCONFIG config{};                                       // 任务对话框配置。
    config.cbSize = sizeof(config);
    config.hwndParent = root;
    config.hInstance = ::GetModuleHandleW(nullptr);
    // 允许 Esc / Alt+F4 / 关闭按钮取消；对话框相对所属窗口居中。
    config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
    config.pszWindowTitle = windowTitle.c_str();
    config.pszMainIcon = request.risk == ConfirmRisk::High ? TD_WARNING_ICON : TD_INFORMATION_ICON;
    config.pszMainInstruction = heading.c_str();
    config.pszContent = content.empty() ? nullptr : content.c_str();
    config.cButtons = static_cast<UINT>(sizeof(buttons) / sizeof(buttons[0]));
    config.pButtons = buttons;
    config.nDefaultButton = request.defaultToCancel ? kCancelButtonId : kConfirmButtonId;
    config.pszVerificationText = context.requireVerification ? request.verificationText.c_str() : nullptr;
    config.pfCallback = ConfirmCallback;
    config.lpCallbackData = reinterpret_cast<LONG_PTR>(&context);

    int pressed = 0;            // 用户按下的按钮编号。
    BOOL verified = FALSE;      // 复选框最终是否勾选。
    const HRESULT result = taskDialogIndirect(&config, &pressed, nullptr, &verified);
    if (FAILED(result)) {
        // 任务对话框创建失败（极少见）时仍给用户一次确认机会，而不是静默放行或静默拒绝。
        return ConfirmWithMessageBox(root, request);
    }
    if (pressed != kConfirmButtonId) {
        return false;
    }
    // 要求勾选时再核对一次，防止回调未生效时绕过。
    return !context.requireVerification || verified != FALSE;
}

} // namespace Ksword::Ui
