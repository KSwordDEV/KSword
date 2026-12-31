#include "ApiMonitorLightPageState.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"

#include <array>
#include <cwchar>
#include <algorithm>

namespace Ksword::Features::Monitor::api_light {
namespace {
using Rule = std::array<std::wstring, 7>; // 原INI七字段，旧六字段规则的第七项留空。
constexpr wchar_t kClass[] = L"KswordLight.ApiFakeRules"; // 规则草稿编辑器，不拥有Agent。
enum : int { kRules = 59601, kAdd, kRemove, kSave, kCancel, kFirstField };
constexpr std::array titles{L"模块", L"API导出名", L"返回模板", L"返回值", L"错误类型", L"错误码", L"x86栈清理字节"};

struct Editor {
    HWND hwnd = nullptr; // 独立编辑窗口。
    Ui::ParameterWorkspace workspace; // 自然高度参数正文由共享组件滚动。
    HWND list = nullptr, status = nullptr, tooltip = nullptr; // 原规则列表、错误提示及动作释义。
    std::array<HWND, 7> labels{}, fields{}; // 同一原规则的七个字段。
    std::array<HWND, 4> actions{}; // 添加/替换、删除、应用和取消。
    std::vector<Rule> rules; // 当前编辑副本，取消不改变原输入。
    std::wstring result; // 确认后才序列化的原格式。
    bool accepted = false; // 应用动作成功，不由关闭窗口推断。
};

// 只拆原INI的列表与管道字段，不匹配API、不执行伪返回。
bool Parse(const std::wstring& text, std::vector<Rule>& rules) {
    std::size_t start = 0; // 当前原列表项目起点。
    while (start < text.size()) {
        const auto end = text.find_first_of(L";,\r\n", start);
        const auto token = ks::winapi_monitor::cliTrim(text.substr(start, end - start));
        start = end == std::wstring::npos ? text.size() : end + 1;
        if (token.empty()) continue;
        Rule rule; // 未提供的x86字段保持为空，不猜测签名。
        std::size_t field = 0, position = 0;
        while (field < rule.size()) {
            const auto separator = token.find(L'|', position);
            rule[field++] = ks::winapi_monitor::cliTrim(token.substr(position, separator - position));
            if (separator == std::wstring::npos) break;
            position = separator + 1;
            if (field == rule.size()) return false;
        }
        if (field < 6) return false;
        rules.push_back(std::move(rule));
    }
    return true;
}

// 对齐Qt原字段约束；检查序列化可用性，实际伪返回仍由已有Agent解释。
bool Validate(const Rule& rule) {
    std::wstring text;
    for (std::size_t field = 0; field < rule.size(); ++field) {
        if ((field < 6 && rule[field].empty()) || rule[field].find_first_of(L"|;,\r\n") != std::wstring::npos) return false;
        if (field) text += L'|';
        text += rule[field];
    }
    try {
        ValidateLightApiFakeRules(text); // 原INI入口和字段编辑器使用同一约束。
        return true;
    } catch (...) { return false; }
}

// 列表显示同一份完整草稿，选择只回填字段，不立即应用到Agent。
void Rebuild(Editor& editor) {
    ::SendMessageW(editor.list, LB_RESETCONTENT, 0, 0);
    for (const auto& rule : editor.rules) {
        const auto title = rule[0] + L"!" + rule[1] + L" → " + rule[2] + L" " + rule[3];
        ::SendMessageW(editor.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(title.c_str()));
    }
}

// 参数正文独立滚动，固定动作始终可见；输入editor，直接更新窗口布局。
void Layout(Editor& editor) {
    RECT bounds{}; // 实际客户区与DPI统一使用Light现有度量。
    ::GetClientRect(editor.hwnd, &bounds);
    const int edge = Ui::Scale(6), gap = Ui::Scale(8), row = Ui::Scale(28);
    const int width = (std::max)(1, static_cast<int>(bounds.right) - edge * 2);
    const int actionHeight = Ui::LayoutParameterActions(editor.actions, 0, 0, width, Ui::Scale(116), row, gap, false);
    const int content = (std::max)(1, static_cast<int>(bounds.bottom) - edge * 2 - row - actionHeight - gap * 2);
    const int bodyWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL));
    ::MoveWindow(editor.list, 0, 0, bodyWidth, Ui::Scale(150), TRUE);
    const int label = (std::min)(Ui::Scale(150), bodyWidth / 2); // 窄窗仍留输入宽度。
    for (std::size_t field = 0; field < editor.fields.size(); ++field) {
        const int top = Ui::Scale(158) + static_cast<int>(field) * (row + gap);
        ::MoveWindow(editor.labels[field], 0, top, label, row, TRUE);
        ::MoveWindow(editor.fields[field], label, top, (std::max)(1, bodyWidth - label),
            field == 2 || field == 4 ? Ui::Scale(260) : row, TRUE);
    }
    editor.workspace.Layout(edge, edge, width, content, Ui::Scale(158) + 7 * (row + gap));
    ::MoveWindow(editor.status, edge, edge + content + gap, width, row, TRUE);
    Ui::LayoutParameterActions(editor.actions, edge, edge + content + row + gap * 2, width, Ui::Scale(116), row, gap);
}

// 独立原生编辑器消息；数据只进出原INI规则串，无磁盘或采集副作用。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* editor = reinterpret_cast<Editor*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        editor = static_cast<Editor*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        editor->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(editor));
    }
    if (!editor) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        if (!editor->workspace.Create(hwnd)) return -1;
        const auto body = editor->workspace.Body(); // 控件放入唯一参数正文。
        editor->list = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | LBS_NOTIFY | WS_VSCROLL,
            0, 0, 1, 1, body, reinterpret_cast<HMENU>(kRules), ::GetModuleHandleW(nullptr), nullptr);
        for (std::size_t field = 0; field < titles.size(); ++field) {
            editor->labels[field] = Ui::CreateText(body, 0, titles[field], 0, 0, 1, 1);
            const bool choice = field == 2 || field == 4; // 原模板与错误类型使用可编辑下拉，保留导入的原token。
            editor->fields[field] = ::CreateWindowExW(choice ? 0 : WS_EX_CLIENTEDGE, choice ? L"COMBOBOX" : L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (choice ? CBS_DROPDOWN : ES_AUTOHSCROLL), 0, 0, 1, 1,
                body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kFirstField + field)), ::GetModuleHandleW(nullptr), nullptr);
        }
        for (const auto* token : {L"scalar", L"bool", L"handle", L"dword", L"ntstatus", L"hresult", L"lstatus", L"socket"})
            ::SendMessageW(editor->fields[2], CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(token));
        for (const auto* token : {L"none", L"win32", L"wsa"})
            ::SendMessageW(editor->fields[4], CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(token));
        ::SetWindowTextW(editor->fields[2], L"scalar");
        ::SetWindowTextW(editor->fields[3], L"0");
        ::SetWindowTextW(editor->fields[4], L"none");
        ::SetWindowTextW(editor->fields[5], L"0");
        constexpr std::array actionTitles{L"添加／替换规则", L"删除所选规则", L"应用草稿", L"取消"};
        constexpr std::array actionIds{kAdd, kRemove, kSave, kCancel};
        editor->tooltip = ::CreateWindowExW(0, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
            0, 0, 0, 0, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        for (std::size_t index = 0; index < editor->actions.size(); ++index) {
            editor->actions[index] = Ui::CreateButton(hwnd, actionIds[index], actionTitles[index], 0, 0, 1, 1,
                index == 2 ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default);
            TOOLINFOW tip{sizeof(tip)}; // 悬停说明使用静态文字，不引入图标资源。
            tip.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tip.hwnd = hwnd;
            tip.uId = reinterpret_cast<UINT_PTR>(editor->actions[index]);
            tip.lpszText = const_cast<wchar_t*>(L"仅编辑下一次采集的原Fake Success规则；应用不修改正在运行的Agent。");
            ::SendMessageW(editor->tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tip));
        }
        editor->status = Ui::CreateText(hwnd, 0, L"原规则只伪造标量返回，不写out参数。x86未知导出须填写栈字节。", 0, 0, 1, 1);
        Ui::SetWindowFontRecursive(hwnd);
        Rebuild(*editor);
        Layout(*editor);
        return 0;
    }
    case WM_SIZE:
        if (editor->status) Layout(*editor);
        return 0;
    case WM_COMMAND: {
        const auto command = LOWORD(wp); // 只按稳定控件ID分派。
        const auto selected = ::SendMessageW(editor->list, LB_GETCURSEL, 0, 0);
        if (command == kRules && HIWORD(wp) == LBN_SELCHANGE && selected >= 0 && static_cast<std::size_t>(selected) < editor->rules.size()) {
            for (std::size_t field = 0; field < editor->fields.size(); ++field)
                ::SetWindowTextW(editor->fields[field], editor->rules[static_cast<std::size_t>(selected)][field].c_str());
        } else if (command == kAdd) {
            Rule rule; // 按当前字段冻结新草稿，不从表格可视文字解析身份。
            for (std::size_t field = 0; field < rule.size(); ++field) rule[field] = ks::winapi_monitor::cliTrim(Text(editor->fields[field]));
            if (!Validate(rule)) {
                ::SetWindowTextW(editor->status, L"字段无效：填写完整六字段；错误码≤0xFFFFFFFF，x86栈字节为0到65532的4倍数。");
                return 0;
            }
            const auto found = std::find_if(editor->rules.begin(), editor->rules.end(), [&](const Rule& item) {
                const auto original = ks::winapi_monitor::cliModuleIdentity(item[0]); // 模块身份不区分大小写，与Agent一致。
                const auto replacement = ks::winapi_monitor::cliModuleIdentity(rule[0]);
                return _wcsicmp(original.c_str(), replacement.c_str()) == 0 && _wcsicmp(item[1].c_str(), rule[1].c_str()) == 0;
            });
            if (found == editor->rules.end()) editor->rules.push_back(std::move(rule));
            else *found = std::move(rule); // 同一module!api明确替换，不生成冲突的第二条。
            Rebuild(*editor);
        } else if (command == kRemove && selected >= 0 && static_cast<std::size_t>(selected) < editor->rules.size()) {
            editor->rules.erase(editor->rules.begin() + selected);
            Rebuild(*editor);
        } else if (command == kSave) {
            std::wstring result; // 完整检查后才替换原输入，取消或失败保留旧串。
            for (const auto& rule : editor->rules) {
                if (!Validate(rule)) {
                    ::SetWindowTextW(editor->status, L"存在无效原规则，请选中修正或删除后再应用。");
                    return 0;
                }
                if (!result.empty()) result += L";;";
                for (std::size_t field = 0; field < rule.size(); ++field) {
                    if (field) result += L'|';
                    result += rule[field];
                }
            }
            if (result.size() > 16000) {
                ::SetWindowTextW(editor->status, L"规则超过原INI单值16000字符上限，请减少规则。");
                return 0;
            }
            try {
                ValidateLightApiFakeRules(result);
            } catch (...) {
                ::SetWindowTextW(editor->status, L"存在重复或无效规则，请修改后再应用。");
                return 0;
            }
            editor->result = std::move(result);
            editor->accepted = true;
            ::DestroyWindow(hwnd);
        } else if (command == kCancel) ::DestroyWindow(hwnd);
        return 0;
    }
    case WM_DRAWITEM:
        Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().windowColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().windowBrush());
    case WM_ERASEBKGND: {
        RECT bounds{}; // 独立窗口显式不透明，不继承父级特殊底色。
        ::GetClientRect(hwnd, &bounds);
        ::FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return TRUE;
    }
    case WM_NCDESTROY:
        if (editor->tooltip) ::DestroyWindow(editor->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

bool EditFakeRules(HWND owner, std::wstring& text) {
    Editor editor; // 调用期间保留编辑副本，结果只在明确应用时写回。
    if (!Parse(text, editor.rules)) return false;
    WNDCLASSW type{}; // 复用Light现有字体、控件和参数布局。
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    const auto root = ::GetAncestor(owner, GA_ROOT); // 只在原生模态编辑期间禁用原工作台。
    MONITORINFO monitor{sizeof(monitor)};
    ::GetMonitorInfoW(::MonitorFromWindow(root, MONITOR_DEFAULTTONEAREST), &monitor);
    const int width = (std::min)(Ui::Scale(660), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
    const int height = (std::min)(Ui::Scale(680), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
    const auto window = ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"Fake Success 规则", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        monitor.rcWork.left + (monitor.rcWork.right - monitor.rcWork.left - width) / 2,
        monitor.rcWork.top + (monitor.rcWork.bottom - monitor.rcWork.top - height) / 2,
        width, height, root, nullptr, type.hInstance, &editor);
    if (!window) return false;
    const bool wasEnabled = ::IsWindowEnabled(root) != FALSE; // 恢复原状态，不擅自启用已禁用宿主。
    if (wasEnabled) ::EnableWindow(root, FALSE);
    ::ShowWindow(window, SW_SHOW);
    MSG message{}; // 原生模态消息循环仍派发后台回投，不阻塞采集清退。
    while (::IsWindow(window)) {
        const auto received = ::GetMessageW(&message, nullptr, 0, 0);
        if (received <= 0) {
            if (!received) ::PostQuitMessage(static_cast<int>(message.wParam));
            ::DestroyWindow(window);
            break;
        }
        if (!::IsDialogMessageW(window, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }
    if (wasEnabled && ::IsWindow(root)) ::EnableWindow(root, TRUE);
    if (editor.accepted) text = std::move(editor.result);
    return editor.accepted;
}

} // namespace Ksword::Features::Monitor::api_light
