#include "BreakpointDefinitionDialog.h"

#include "ModuleExportDialog.h"
#include "RuleConditionInput.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/IconButton.h"
#include "../../Ui/ParameterSections.h"
#include "../../Ui/ProcessModuleDialog.h"
#include "../../Ui/Theme.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <algorithm>
#include <commctrl.h>
#include <optional>
#include <string>
#include <variant>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

using Ui::Scale;
namespace Project = Ksword::BehaviorAnalysis;

constexpr wchar_t kDialogClass[] = L"KswordLight.BreakpointDefinitionDialog";
constexpr int kClientWidthDips = 520; // 客户区宽度（DIP）。
// 子控件编号；保存和取消沿用 IDOK / IDCANCEL，回车与 Esc 由 IsDialogMessage 映射过来。
enum : int { kModule = 1101, kPickModule, kKind, kLocation, kEnabled, kCondition, kStatus, kPickExport };

// DialogState 是一次对话框的全部状态，归 ShowBreakpointDefinitionDialog 的栈所有。
struct DialogState {
    HWND hwnd = nullptr; // 对话框窗口。
    const BreakpointDefinitionDialogOptions* options = nullptr; // 调用方选项。
    Project::BreakpointDefinition initial; // 进入时的定义（保留编号、修订、散列与 PDB 信息）。
    Project::BreakpointDefinition result; // 校验通过的结果。
    HWND tooltip = nullptr; // 悬停释义宿主。
    HWND projectLabel = nullptr; // 定义所属项目说明。
    HWND moduleLabel = nullptr, module = nullptr, pickModule = nullptr; // 模块文件名与“从进程选择”。
    HWND kindLabel = nullptr, kind = nullptr; // 定位方式。
    HWND locationLabel = nullptr, location = nullptr, locationEcho = nullptr; // 位置与十六进制回显。
    HWND pickExport = nullptr; // “选导出函数”：列出模块导出函数并填入偏移。
    Ui::ProcessModuleChoice pickedModule; // 最近一次从进程选中的模块（含完整路径），供列导出函数复用。
    bool hasPickedModule = false; // pickedModule 是否有效。
    HWND enabled = nullptr; // 启用这条定义。
    HWND conditionLabel = nullptr, condition = nullptr; // 停下条件。
    HWND note = nullptr; // 保存后的效果说明。
    HWND status = nullptr; // 状态行：缺什么或错在哪里。
    HWND okButton = nullptr, cancelButton = nullptr;
    bool finished = false; // 对话框结束（确认或取消）。
    bool accepted = false; // 用户确认且内容有效。
};

DialogState* StateFromWindow(HWND hwnd) {
    return reinterpret_cast<DialogState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
}

// Trim 去掉首尾空格（模块和位置；条件原文不裁剪）。
std::wstring Trim(const std::wstring& value) {
    const auto first = value.find_first_not_of(L' ');
    return first == std::wstring::npos ? L"" : value.substr(first, value.find_last_not_of(L' ') - first + 1);
}

// Utf8 严格把 UTF-16 转成 UTF-8；有损坏的代理对时返回空值。
std::optional<std::string> Utf8(const std::wstring& value) {
    if (value.empty()) return std::string{};
    const int length = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (length <= 0) return std::nullopt;
    std::string bytes(static_cast<std::size_t>(length), '\0');
    ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        bytes.data(), length, nullptr, nullptr);
    return bytes;
}

// OffsetMode 判断当前是否“模块内偏移”定位方式。
bool OffsetMode(const DialogState& state) {
    return ::SendMessageW(state.kind, CB_GETCURSEL, 0, 0) == 0;
}

// UpdateLocation 按定位方式更新位置标签、提示文字和回显。
void UpdateLocation(const DialogState& state) {
    const bool offset = OffsetMode(state);
    ::SetWindowTextW(state.locationLabel, offset ? L"模块内偏移" : L"符号名");
    ::SendMessageW(state.location, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(
        offset ? L"十六进制，如 1A2B0" : L"区分大小写，如 kernel32!CreateFileW"));
    if (offset) {
        Ui::AddressParseOptions options;
        options.fieldName = L"模块内偏移";
        options.allowZero = true;
        Ui::UpdateAddressEcho(state.location, state.locationEcho, options);
    } else {
        ::SetWindowTextW(state.locationEcho, L"");
    }
}

// TextHeight 测量静态文字在给定宽度下的自然高度。
int TextHeight(HWND label, int width) {
    const auto text = Ui::ReadControlText(label);
    const HDC dc = ::GetDC(label);
    if (!dc) return Scale(40);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0};
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, prior);
    ::ReleaseDC(label, dc);
    return (std::max)(Scale(20), static_cast<int>(bounds.bottom));
}

// LayoutDialog 摆放全部控件（arrange=false 只计算高度），返回客户区高度。
int LayoutDialog(DialogState& state, bool arrange) {
    const int edge = Scale(16), gap = Scale(8), row = Scale(28), label = Scale(96);
    const int width = Scale(kClientWidthDips) - 2 * edge;
    int y = edge; // y 用途：下一行的上边。
    const auto place = [&](HWND child, int x, int top, int w, int h) {
        if (arrange) ::MoveWindow(child, x, top, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    const int projectHeight = TextHeight(state.projectLabel, width);
    place(state.projectLabel, edge, y, width, projectHeight);
    y += projectHeight + gap * 2;
    const int pickWidth = Scale(120);
    place(state.moduleLabel, edge, y + Scale(5), label - Scale(4), Scale(22));
    place(state.module, edge + label, y, width - label - gap - pickWidth, row);
    place(state.pickModule, edge + width - pickWidth, y, pickWidth, row);
    y += row + gap;
    place(state.kindLabel, edge, y + Scale(5), label - Scale(4), Scale(22));
    place(state.kind, edge + label, y, width - label, Scale(200));
    y += row + gap;
    place(state.locationLabel, edge, y + Scale(5), label - Scale(4), Scale(22));
    place(state.location, edge + label, y, width - label - gap - pickWidth, row);
    place(state.pickExport, edge + width - pickWidth, y, pickWidth, row); // 与“从进程选择…”同宽、右对齐。
    y += row;
    place(state.locationEcho, edge + label, y, width - label, Scale(20));
    y += Scale(20) + gap;
    place(state.enabled, edge + label, y, width - label, row);
    y += row + gap;
    place(state.conditionLabel, edge, y + Scale(5), label - Scale(4), Scale(22));
    place(state.condition, edge + label, y, width - label, row);
    y += row + gap;
    const int noteHeight = TextHeight(state.note, width);
    place(state.note, edge, y, width, noteHeight);
    y += noteHeight + gap;
    place(state.status, edge, y, width, row);
    y += row + gap * 2;
    const int buttonWidth = Scale(96);
    place(state.cancelButton, edge + width - buttonWidth, y, buttonWidth, row);
    place(state.okButton, edge + width - 2 * buttonWidth - gap, y, buttonWidth, row);
    y += row + edge;
    return y;
}

// Reject 在状态行写出原因并聚焦出错的输入框。
void Reject(DialogState& state, HWND control, const std::wstring& reason) {
    Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Failure, reason);
    ::SetFocus(control);
}

// TryAccept 校验表单并生成定义；有效时结束对话框。
void TryAccept(DialogState& state) {
    auto row = state.initial; // 从原定义开始，保留编号、修订与附加信息。
    const auto moduleText = Trim(Ui::ReadControlText(state.module));
    const auto locationText = Trim(Ui::ReadControlText(state.location));
    const auto module = Utf8(moduleText); // 模块是文件名，不是本机路径。
    const auto condition = Utf8(Ui::ReadControlText(state.condition)); // 条件保留完整原文与换行。
    if (!module || module->empty()) {
        Reject(state, state.module, L"请填写模块文件名，例如 kernel32.dll；也可以点“从进程选择”。");
        return;
    }
    if (moduleText.find_first_of(L"\\/") != std::wstring::npos) {
        Reject(state, state.module, L"模块只填文件名（例如 kernel32.dll），不要带文件夹路径。");
        return;
    }
    if (!condition || condition->size() > 8192) {
        Reject(state, state.condition, L"停下条件太长或包含无效字符；最多 8192 字节。");
        return;
    }
    // 换了模块就不能沿用旧模块的映像散列和 PDB 信息。
    const bool sameModule = module->size() == state.initial.module.name.size() &&
        std::equal(module->begin(), module->end(), state.initial.module.name.begin(), [](char left, char right) {
            const auto fold = [](char ch) { return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A')) : ch; };
            return fold(left) == fold(right);
        });
    if (!sameModule) row.module.imageSha256.reset();
    row.module.name = *module;
    if (OffsetMode(state)) {
        std::uint64_t value = 0;
        std::wstring error;
        Ui::AddressParseOptions options;
        options.fieldName = L"模块内偏移";
        options.allowZero = true;
        if (!Ui::ParseAddressText(locationText, value, &error, options)) {
            Reject(state, state.location, error);
            return;
        }
        if (value > 0xFFFFFFFFull) {
            Reject(state, state.location, L"模块内偏移不能超过 0xFFFFFFFF。");
            return;
        }
        row.location = Project::BreakpointRva{static_cast<std::uint32_t>(value)};
    } else {
        const auto symbol = Utf8(locationText);
        if (!symbol || symbol->empty()) {
            Reject(state, state.location, L"请填写符号名（区分大小写）。");
            return;
        }
        const auto* original = sameModule ? std::get_if<Project::BreakpointSymbol>(&state.initial.location) : nullptr;
        row.location = Project::BreakpointSymbol{*symbol, original ? original->pdb : std::nullopt};
    }
    row.enabled = ::SendMessageW(state.enabled, BM_GETCHECK, 0, 0) == BST_CHECKED;
    row.condition = condition->empty() ? std::nullopt : std::optional(Project::BreakpointCondition{*condition});
    state.result = std::move(row);
    state.accepted = true;
    state.finished = true;
}

// PickModule 打开“选择进程和模块”，把所选模块的文件名填进模块框。
void PickModule(DialogState& state) {
    Ui::ProcessModuleDialogOptions options;
    options.title = L"选择断点所在模块";
    options.confirmText = L"使用此模块";
    options.preferredModule = Trim(Ui::ReadControlText(state.module));
    Ui::ProcessModuleChoice choice;
    if (!Ui::ShowProcessModuleDialog(state.hwnd, choice, options)) return;
    ::SetWindowTextW(state.module, choice.module.moduleName.c_str());
    state.pickedModule = choice; // 记住完整路径，“选导出函数…”可直接列出它的导出。
    state.hasPickedModule = true;
    Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Hint,
        L"已选择 " + choice.module.moduleName + L"；接着填写模块内偏移或符号名。");
}

// PickExport 列出模块的导出函数，选中后切到“模块内偏移”并填入它的偏移。
// 模块框里的名称与最近一次从进程选中的模块相同时直接复用；否则先打开“选择进程和模块”。
void PickExport(DialogState& state) {
    const auto moduleText = Trim(Ui::ReadControlText(state.module)); // 当前模块框文字。
    const bool reuse = state.hasPickedModule && !moduleText.empty() &&
        ::CompareStringOrdinal(moduleText.c_str(), -1, state.pickedModule.module.moduleName.c_str(), -1, TRUE) == CSTR_EQUAL;
    if (!reuse) {
        Ui::ProcessModuleDialogOptions options;
        options.title = L"选择导出函数所在模块";
        options.confirmText = L"列出导出函数";
        options.preferredModule = moduleText;
        Ui::ProcessModuleChoice choice;
        if (!Ui::ShowProcessModuleDialog(state.hwnd, choice, options)) return;
        state.pickedModule = choice;
        state.hasPickedModule = true;
        ::SetWindowTextW(state.module, choice.module.moduleName.c_str());
    }
    const auto& module = state.pickedModule.module; // 要列出导出函数的模块。
    if (!module.pathKnown || module.modulePath.empty()) {
        Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Failure,
            L"读不到 " + module.moduleName + L" 的文件路径，无法列出导出函数；可以手动填写模块内偏移。");
        return;
    }
    ModuleExportDialogRequest request; // 列导出函数的请求（值）。
    const std::uint64_t creation = state.pickedModule.process.creationTime100ns; // 0 表示读不到创建时间。
    request.processId = creation != 0U ? state.pickedModule.process.processId : 0U; // 读不到创建时间时只解析文件。
    request.processCreationTime100ns = creation;
    request.moduleName = module.moduleName;
    request.modulePath = module.modulePath;
    request.moduleBase = module.baseAddress;
    request.moduleSize = module.sizeKnown ? module.imageSize : 0U;
    request.preferredExport = OffsetMode(state) ? Trim(Ui::ReadControlText(state.location)) : std::wstring();
    ModuleExportDialogChoice exportChoice; // 用户选中的导出函数。
    if (!ShowModuleExportDialog(state.hwnd, request, exportChoice)) return;
    ::SendMessageW(state.kind, CB_SETCURSEL, 0, 0); // 导出函数按模块内偏移保存。
    ::SetWindowTextW(state.location, Ui::FormatAddress(exportChoice.rva).c_str());
    UpdateLocation(state);
    const std::wstring exportName = exportChoice.name.empty()
        ? L"序号 " + std::to_wstring(exportChoice.ordinal) : exportChoice.name; // 状态行里的导出名。
    Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Hint,
        L"已填入 " + exportName + L" 的模块内偏移 " + Ui::FormatAddress(exportChoice.rva) + L"。");
}

// LoadInitial 把进入时的定义填进表单。
void LoadInitial(DialogState& state) {
    const auto& row = state.initial;
    ::SetWindowTextW(state.module, ks::r3::process::Utf8ToWide(row.module.name).c_str());
    const auto* rva = std::get_if<Project::BreakpointRva>(&row.location);
    std::wstring location; // location 用途：位置文字（偏移用十六进制）。
    if (rva) {
        location = row.module.name.empty() && rva->rva == 0 ? std::wstring{} : Ui::FormatAddress(rva->rva);
    } else {
        location = ks::r3::process::Utf8ToWide(std::get<Project::BreakpointSymbol>(row.location).symbol);
    }
    ::SendMessageW(state.kind, CB_SETCURSEL, static_cast<WPARAM>(rva ? 0 : 1), 0);
    ::SetWindowTextW(state.location, location.c_str());
    ::SendMessageW(state.enabled, BM_SETCHECK, row.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    ::SetWindowTextW(state.condition, row.condition ? ks::r3::process::Utf8ToWide(row.condition->source).c_str() : L"");
    UpdateLocation(state);
}

bool CreateChildren(DialogState& state) {
    const auto& options = *state.options;
    state.tooltip = Ui::CreateToolTipHost(state.hwnd);
    state.projectLabel = Ui::CreateText(state.hwnd, 0, L"所属项目：" + (options.projectText.empty() ? std::wstring(L"未知") : options.projectText), 0, 0, 1, 1);
    state.moduleLabel = Ui::CreateText(state.hwnd, 0, L"模块文件名", 0, 0, 1, 1);
    state.module = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 1, 1, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kModule)), ::GetModuleHandleW(nullptr), nullptr);
    state.pickModule = Ui::CreateButton(state.hwnd, kPickModule, L"从进程选择…", 0, 0, 1, 1);
    state.kindLabel = Ui::CreateText(state.hwnd, 0, L"定位方式", 0, 0, 1, 1);
    state.kind = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
        0, 0, 1, 1, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kKind)), ::GetModuleHandleW(nullptr), nullptr);
    state.locationLabel = Ui::CreateText(state.hwnd, 0, L"模块内偏移", 0, 0, 1, 1);
    state.location = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 1, 1, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLocation)), ::GetModuleHandleW(nullptr), nullptr);
    state.pickExport = Ui::CreateButton(state.hwnd, kPickExport, L"选导出函数…", 0, 0, 1, 1);
    state.locationEcho = Ui::CreateText(state.hwnd, 0, L"", 0, 0, 1, 1);
    state.enabled = ::CreateWindowExW(0, WC_BUTTONW, L"启用这条定义", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 1, 1, state.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEnabled)), ::GetModuleHandleW(nullptr), nullptr);
    state.conditionLabel = Ui::CreateText(state.hwnd, 0, L"停下条件", 0, 0, 1, 1);
    state.condition = CreateRuleConditionInput(state.hwnd, kCondition, Project::Rules::RuleVariableContext::NativeStop);
    state.note = Ui::CreateText(state.hwnd, 0, L"保存只更新项目里的定义，不会附加进程；要使用它，请在列表里选中后点“载入到断点”。", 0, 0, 1, 1);
    state.status = Ui::CreateParameterStatusLine(state.hwnd, kStatus);
    state.okButton = Ui::CreateButton(state.hwnd, IDOK, L"保存定义", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    state.cancelButton = Ui::CreateButton(state.hwnd, IDCANCEL, L"取消", 0, 0, 1, 1);
    for (const HWND control : {state.projectLabel, state.moduleLabel, state.module, state.pickModule, state.kindLabel, state.kind,
        state.locationLabel, state.location, state.pickExport, state.locationEcho, state.enabled, state.conditionLabel, state.condition,
        state.note, state.status, state.okButton, state.cancelButton}) {
        if (!control) return false;
    }
    for (const HWND label : {state.projectLabel, state.note}) {
        const auto style = ::GetWindowLongPtrW(label, GWL_STYLE);
        ::SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    ::SendMessageW(state.kind, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"模块内偏移"));
    ::SendMessageW(state.kind, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"符号名（需要调试符号）"));
    ::SendMessageW(state.module, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"例如 kernel32.dll"));
    ::SendMessageW(state.condition, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"可选；留空表示每次都停"));
    Ui::SetToolTipText(state.tooltip, state.pickModule, L"从正在运行的进程里选择模块，自动填入文件名。");
    Ui::SetToolTipText(state.tooltip, state.pickExport, L"列出模块的导出函数，选中后填入它的模块内偏移。");
    Ui::SetToolTipText(state.tooltip, state.kind, L"模块内偏移最常用；符号名目前只保存，不能载入到断点。");
    Ui::SetToolTipText(state.tooltip, state.enabled, L"不启用的定义会保留，但不能载入到断点。");
    Ui::SetToolTipText(state.tooltip, state.condition, L"条件为真时才停下；写法见展开编辑器里的说明。");
    Ui::SetToolTipText(state.tooltip, state.okButton, L"把这条定义保存到项目；不会附加进程。");
    Ui::SetToolTipText(state.tooltip, state.cancelButton, L"关闭窗口，不保存。");
    LoadInitial(state);
    if (!state.options->correction.empty()) {
        Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Failure, state.options->correction);
    } else {
        Ui::SetParameterStatus(state.status, Ui::ParameterStatusKind::Hint, L"填写模块和位置后点“保存定义”。");
    }
    Ui::SetWindowFontRecursive(state.hwnd);
    return true;
}

LRESULT CALLBACK DialogProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    DialogState* state = StateFromWindow(hwnd);
    switch (message) {
    case WM_NCCREATE: {
        // 状态归 ShowBreakpointDefinitionDialog 的栈所有，窗口只保存指针。
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lp);
        auto* owner = create ? static_cast<DialogState*>(create->lpCreateParams) : nullptr;
        if (!owner || !owner->options) return FALSE;
        owner->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owner));
        break;
    }
    case WM_CREATE:
        return state && CreateChildren(*state) ? 0 : -1;
    case WM_COMMAND:
        if (!state) break;
        switch (LOWORD(wp)) {
        case kKind:
            if (HIWORD(wp) == CBN_SELCHANGE) UpdateLocation(*state);
            return 0;
        case kLocation:
            if (HIWORD(wp) == EN_CHANGE) UpdateLocation(*state);
            return 0;
        case kPickModule:
            if (HIWORD(wp) == BN_CLICKED) PickModule(*state);
            return 0;
        case kPickExport:
            if (HIWORD(wp) == BN_CLICKED) PickExport(*state);
            return 0;
        case IDOK:
            if (HIWORD(wp) == BN_CLICKED) TryAccept(*state);
            return 0;
        case IDCANCEL:
            if (HIWORD(wp) == BN_CLICKED) state->finished = true;
            return 0;
        default:
            break;
        }
        break;
    case WM_CLOSE:
        // 关闭按钮与 Alt+F4 都按取消处理；窗口由模态循环结束后统一销毁。
        if (state) state->finished = true;
        return 0;
    case WM_DRAWITEM:
        if (lp != 0) {
            Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
            return TRUE;
        }
        break;
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        const bool muted = state && (child == state->locationEcho || child == state->note || child == state->projectLabel);
        const LRESULT brush = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), child, Ui::AppTheme().windowBrush(),
            muted ? Ui::AppTheme().mutedTextColor : Ui::AppTheme().textColor);
        if (brush != 0) return brush;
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
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

bool EnsureDialogClass() {
    static bool registered = false; // 是否已注册成功。
    if (registered) return true;
    WNDCLASSW windowClass{};
    windowClass.lpfnWndProc = DialogProc;
    windowClass.hInstance = ::GetModuleHandleW(nullptr);
    windowClass.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = Ui::AppTheme().windowBrush();
    windowClass.lpszClassName = kDialogClass;
    registered = ::RegisterClassW(&windowClass) != 0 || ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    return registered;
}

} // namespace

bool ShowBreakpointDefinitionDialog(HWND owner, Project::BreakpointDefinition& definition,
    const BreakpointDefinitionDialogOptions& options) {
    if (!EnsureDialogClass()) return false;
    HWND root = owner ? ::GetAncestor(owner, GA_ROOT) : nullptr; // 对话框期间禁用的顶层窗口。
    DialogState state; // 本次对话框状态（栈上）。
    state.options = &options;
    state.initial = definition;
    const DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU; // 固定大小的对话框样式。
    const DWORD exStyle = WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT; // 模态边框，Tab 可进入复合控件。
    RECT anchor{}; // 居中参照矩形。
    if (!root || !::GetWindowRect(root, &anchor)) ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &anchor, 0);
    RECT frame{0, 0, Scale(kClientWidthDips), Scale(420)}; // 初始客户区，用于换算外框。
    ::AdjustWindowRectEx(&frame, style, FALSE, exStyle);
    const int frameWidth = static_cast<int>(frame.right - frame.left);
    const int frameHeight = static_cast<int>(frame.bottom - frame.top);
    const int left = static_cast<int>(anchor.left + (anchor.right - anchor.left - frameWidth) / 2);
    const int top = static_cast<int>(anchor.top + (anchor.bottom - anchor.top - frameHeight) / 2);
    const std::wstring title = options.title.empty() ? std::wstring(L"断点定义") : options.title;
    HWND hwnd = ::CreateWindowExW(exStyle, kDialogClass, title.c_str(), style,
        left, top, frameWidth, frameHeight, root, nullptr, ::GetModuleHandleW(nullptr), &state);
    if (!hwnd) return false;
    // 按控件实际高度调整窗口大小。
    RECT exact{0, 0, Scale(kClientWidthDips), LayoutDialog(state, false)};
    ::AdjustWindowRectEx(&exact, style, FALSE, exStyle);
    ::SetWindowPos(hwnd, nullptr, 0, 0, exact.right - exact.left, exact.bottom - exact.top,
        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    LayoutDialog(state, true);
    // 模态：禁用所属顶层窗口，跑自己的消息循环；IsDialogMessage 提供 Tab / 回车 / Esc。
    const bool rootEnabled = root && ::IsWindowEnabled(root);
    if (rootEnabled) ::EnableWindow(root, FALSE);
    ::ShowWindow(hwnd, SW_SHOW);
    ::SetFocus(state.module);
    MSG message{}; // 当前消息。
    int getResult = 1; // GetMessageW 返回值；0 表示收到 WM_QUIT。
    while (!state.finished && (getResult = static_cast<int>(::GetMessageW(&message, nullptr, 0, 0))) > 0) {
        if (!::IsDialogMessageW(hwnd, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }
    // 先恢复所属窗口再销毁对话框，激活状态回到所属窗口。
    if (rootEnabled) {
        ::EnableWindow(root, TRUE);
        ::SetActiveWindow(root);
    }
    if (::IsWindow(hwnd)) ::DestroyWindow(hwnd);
    // 模态期间收到退出消息时重新投递，让主消息循环正常结束。
    if (getResult == 0) ::PostQuitMessage(static_cast<int>(message.wParam));
    if (state.accepted) definition = state.result;
    return state.accepted;
}

} // namespace Ksword::Features::BehaviorAnalysis
