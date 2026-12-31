#include "ApiMonitorLightPageState.h"
#include "../../Core/PathUtils.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/TextFindSupport.h"

#include <array>
#include <algorithm>
#include <commctrl.h>

namespace Ksword::Features::Monitor::api_light {
namespace {
using Ui::Scale;

// 原业务键的中文标签；传入原INI键，返回用途文字，无额外序列化格式。
std::wstring OptionTitle(const std::wstring& key) {
    static const std::map<std::wstring, std::wstring> titles{
        {L"enable_file", L"文件"}, {L"enable_registry", L"注册表"}, {L"enable_network", L"网络"},
        {L"enable_process", L"进程"}, {L"enable_memory", L"内存"}, {L"enable_thread", L"线程"},
        {L"enable_service", L"服务"}, {L"enable_security", L"安全"}, {L"enable_crypto", L"加密"},
        {L"enable_com", L"COM"}, {L"enable_window", L"窗口"}, {L"enable_gui", L"GUI"},
        {L"enable_loader", L"模块加载"}, {L"enable_clipboard", L"剪贴板"},
        {L"auto_inject_child", L"自动注入子进程"}, {L"capture_call_stack", L"强类型调用栈"},
        {L"enable_raw_fallback", L"Raw 兜底"}, {L"raw_use_default_denylist", L"Raw 默认排除"},
        {L"raw_modules", L"Raw 模块"}, {L"raw_denylist", L"Raw 额外排除"},
        {L"fake_success_enabled", L"Fake Success"}, {L"fake_success_raw_fallback", L"Fake Raw 兜底"},
        {L"fake_success_rules", L"Fake Success 原规则"}, {L"detail_limit", L"详情字符上限"},
        {L"clipboard_read_action", L"剪贴板读取策略"}, {L"clipboard_write_action", L"剪贴板写入策略"},
        {L"clipboard_enum_action", L"剪贴板枚举策略"}};
    const auto found = titles.find(key); // 未知原键仍保留身份而不丢弃数据。
    return found == titles.end() ? key : found->second;
}

// 单行原生输入：不引入Qt编辑器；Light使用既有Win32文本及搜索支持。
HWND Edit(HWND parent, int id, const std::wstring& text) {
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text.c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 1, 1, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}
}

std::wstring Text(HWND control) {
    std::wstring result(static_cast<std::size_t>(::GetWindowTextLengthW(control)) + 1, L'\0'); // 完整草稿缓冲。
    result.resize(static_cast<std::size_t>(::GetWindowTextW(control, result.data(), static_cast<int>(result.size()))));
    return result;
}

void Tip(Page& page, HWND control, const wchar_t* text) {
    TOOLINFOW info{sizeof(info)}; // 提示持有静态文字，无窗口外对象指针。
    info.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    info.hwnd = page.hwnd;
    info.uId = reinterpret_cast<UINT_PTR>(control);
    info.lpszText = const_cast<wchar_t*>(text);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&info));
}

bool CreateControls(Page& page) {
    if (!page.parameters.Create(page.hwnd)) return false;
    const auto body = page.parameters.Body(); // 全部采集参数留在唯一滚动正文。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, page.hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    page.pidLabel = Ui::CreateText(body, 0, L"目标 PID", 0, 0, 1, 1);
    page.durationLabel = Ui::CreateText(body, 0, L"采集毫秒", 0, 0, 1, 1);
    page.agentLabel = Ui::CreateText(body, 0, L"Agent 路径", 0, 0, 1, 1);
    page.pid = Edit(body, kPid, L"");
    page.duration = Edit(body, kDuration, L"120000");
    page.agent = Edit(body, kAgent, Core::JoinPath(Core::ModuleDirectory(), L"APIMonitor_x64.dll"));
    page.r0 = ::CreateWindowExW(0, L"BUTTON", L"使用 R0 注入", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(kR0), ::GetModuleHandleW(nullptr), nullptr);
    Tip(page, page.r0, L"显式使用既有自有驱动注入；失败直接报告，不自动切换方式。");
    Tip(page, page.pid, L"填写另一个用户进程的PID。开始时冻结实例，装载产品Agent并安装所选Hook。");
    Tip(page, page.duration, L"普通监控采集100到120000毫秒；停止按钮可提前结束并排空清退。");
    Tip(page, page.agent, L"选择产品Agent路径；32位目标填写APIMonitor_x86.dll，不会静默替换Agent。");

    // 所有原INI业务键均可查看、导入、编辑和导出；编辑只是下一次采集草稿。
    int optionId = kOptionBase; // 唯一原生控件ID，只用于消息定位。
    for (const auto& [key, value] : LightApiDefaultOptions()) {
        OptionControl option; // 当前原业务字段的表单投影。
        option.key = key;
        option.boolean = value == L"0" || value == L"1";
        option.label = Ui::CreateText(body, 0, OptionTitle(key), 0, 0, 1, 1);
        if (option.boolean) {
            option.input = ::CreateWindowExW(0, L"BUTTON", L"启用", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(optionId++)), ::GetModuleHandleW(nullptr), nullptr);
            ::SendMessageW(option.input, BM_SETCHECK, value == L"1" ? BST_CHECKED : BST_UNCHECKED, 0);
        } else if (key.starts_with(L"clipboard_") && key.ends_with(L"_action")) {
            option.input = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWN,
                0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(optionId++)), ::GetModuleHandleW(nullptr), nullptr);
            for (const auto* token : {L"allow", L"block", L"log_only"})
                ::SendMessageW(option.input, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(token));
            ::SetWindowTextW(option.input, value.c_str()); // 可编辑下拉保留导入文件中的原token。
        } else option.input = Edit(body, optionId++, value);
        const bool clipboardChoice = key.starts_with(L"clipboard_") && key.ends_with(L"_action"); // 原生下拉编辑框使用自身的文本长度消息。
        if (!option.boolean) ::SendMessageW(option.input, clipboardChoice ? CB_LIMITTEXT : EM_SETLIMITTEXT, 16000, 0);
        Tip(page, option.input, L"原monitor INI业务选项；应用于下一次开始，修改不会改变已有结果来源。分类选择不代表所有API均已实际Hook，请查看API覆盖。");
        page.options.push_back(std::move(option));
    }
    page.fakeRules = Ui::CreateButton(body, kEditFakeRules, L"编辑规则…", 0, 0, 1, 1);
    Tip(page, page.fakeRules, L"按模块、API、返回模板、返回值、错误类型/值及x86栈字节编辑原Fake Success规则，应用到下一轮采集草稿。");
    for (const auto& [id, title] : std::vector<std::pair<int, const wchar_t*>>{
        {kStart, L"开始采集"}, {kStop, L"停止清退"}, {kClear, L"清空窗口"},
        {kImportOptions, L"导入选项"}, {kExportOptions, L"导出选项"}, {kExportEvents, L"导出结果"}}) {
        const auto button = Ui::CreateButton(page.hwnd, id, title, 0, 0, 1, 1,
            id == kStart ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default);
        page.actions.push_back(button);
    }
    Tip(page, page.actions[0], L"冻结当前PID、Agent、注入方式和业务选项，调用共享API Monitor采集器。");
    Tip(page, page.actions[1], L"请求原采集器停止并排空；清退返回前不允许启动第二轮。");
    Tip(page, page.actions[2], L"仅清空本页保留的事件窗口，不停止采集或清空覆盖快照。");
    Tip(page, page.actions[3], L"导入原monitor INI业务选项；不导入PID、管道、会话或停止标记。");
    Tip(page, page.actions[4], L"将当前选项草稿导出为原monitor INI格式。");
    Tip(page, page.actions[5], L"导出当前结果视角及筛选范围的全部列，使用请求时冻结的数据。");
    page.search = Edit(page.hwnd, kSearch, L"");
    Tip(page, page.search, L"仅筛选当前保留事件；前置拒收与后置隐藏请在API筛选页配置。");
    page.view = ::CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(kView), ::GetModuleHandleW(nullptr), nullptr);
    for (auto* title : {L"API 事件", L"API 覆盖"}) {
        TCITEMW tab{}; // 明确事件/覆盖属于同轮采集的互补结果。
        tab.mask = TCIF_TEXT;
        tab.pszText = const_cast<wchar_t*>(title);
        TabCtrl_InsertItem(page.view, TabCtrl_GetItemCount(page.view), &tab);
    }
    if (!page.list.create(page.hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS)) return false;
    page.detail = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"选择结果查看原字段与来源。",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(kDetail), ::GetModuleHandleW(nullptr), nullptr);
    Ui::AttachTextFindSupport(page.detail); // Light无Qt组件，复用既有可搜索文本外壳。
    for (const auto& [id, title] : std::vector<std::pair<int, const wchar_t*>>{
        {kA, L"A"}, {kB, L"B"}, {kCopyDetail, L"复制详情"}, {kFindDetail, L"查找详情"}}) {
        const auto button = Ui::CreateButton(page.hwnd, id, title, 0, 0, 1, 1,
            id == kA || id == kB ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default);
        page.detailActions.push_back(button);
        Tip(page, button, id == kA ? L"概览列组" : id == kB ? L"诊断列组" : id == kCopyDetail ? L"复制当前完整详情文档。" : L"在详情全文中查找。");
    }
    page.status = Ui::CreateText(page.hwnd, kStatus, L"未开始；参数修改保留为待执行草稿。", 0, 0, 1, 1);
    Ui::SetWindowFontRecursive(page.hwnd);
    SetColumns(page);
    return true;
}

void Layout(Page& page) {
    RECT bounds{}; // 当前客户区，布局不更改采集状态。
    ::GetClientRect(page.hwnd, &bounds);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28); // 页根只计一次留白。
    const int width = (std::max)(1L, bounds.right - edge * 2);
    const int parameterWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL)); // 共享正文视口的实际可用宽度。
    const bool columns = parameterWidth >= Scale(760); // 宽窗双列表单，窄窗单列滚动。
    const int fieldWidth = columns ? (parameterWidth - gap) / 2 : parameterWidth;
    const int labelWidth = (std::min)(Scale(168), fieldWidth / 2);
    int y = 0; // 参数自然高度画布游标。
    const auto field = [&](HWND label, HWND input, int column, int top) {
        const int x = column * (fieldWidth + gap); // 当前表单列的实际左边界。
        ::MoveWindow(label, x, top, labelWidth, row, TRUE);
        ::MoveWindow(input, x + labelWidth, top, (std::max)(1, fieldWidth - labelWidth), row, TRUE);
    };
    field(page.pidLabel, page.pid, 0, y);
    if (!columns) y += row + gap;
    field(page.durationLabel, page.duration, columns ? 1 : 0, y);
    y += row + gap;
    ::MoveWindow(page.agentLabel, 0, y, labelWidth, row, TRUE);
    ::MoveWindow(page.agent, labelWidth, y, (std::max)(1, parameterWidth - labelWidth), row, TRUE);
    y += row + gap;
    ::MoveWindow(page.r0, 0, y, parameterWidth, row, TRUE);
    y += row + gap;
    for (std::size_t index = 0; index < page.options.size(); ++index) {
        const auto& option = page.options[index]; // 自然行高，不让字段平均吞掉余高。
        const int column = columns ? static_cast<int>(index % 2) : 0;
        field(option.label, option.input, column, y);
        if (option.key == L"fake_success_rules") {
            const int buttonWidth = (std::min)(Scale(100), fieldWidth - labelWidth);
            const int x = column * (fieldWidth + gap) + labelWidth;
            ::MoveWindow(option.input, x, y, (std::max)(1, fieldWidth - labelWidth - buttonWidth - gap), row, TRUE);
            ::MoveWindow(page.fakeRules, column * (fieldWidth + gap) + fieldWidth - buttonWidth, y, buttonWidth, row, TRUE);
        }
        if (option.key.starts_with(L"clipboard_") && option.key.ends_with(L"_action")) {
            ::MoveWindow(option.input, column * (fieldWidth + gap) + labelWidth, y,
                (std::max)(1, fieldWidth - labelWidth), Scale(200), TRUE);
        }
        if (!columns || column == 1 || index + 1 == page.options.size()) y += row + gap;
    }
    const int parameterHeight = (std::min)(Scale(196), (std::max)(Scale(56), static_cast<int>(bounds.bottom) / 3));
    page.parameters.Layout(edge, edge, width, parameterHeight, y);
    int top = edge + parameterHeight + gap; // 固定动作不随参数正文滚动。
    top += Ui::LayoutParameterActions(page.actions, edge, top, width, Scale(100), row, gap) + gap;
    ::MoveWindow(page.search, edge, top, width, row, TRUE);
    top += row + gap;
    ::MoveWindow(page.view, edge, top, width, row, TRUE);
    top += row + Scale(6);
    const int segmentWidth = (std::min)(Scale(40), width / 2); // A/B紧贴成组，放在表格前方。
    ::MoveWindow(page.detailActions[0], edge, top, segmentWidth, row, TRUE);
    ::MoveWindow(page.detailActions[1], edge + segmentWidth, top, segmentWidth, row, TRUE);
    top += row + gap;
    const std::array detailActions{page.detailActions[2], page.detailActions[3]}; // 详情动作仍留在详情区。
    const int toolbarHeight = Ui::LayoutParameterActions(detailActions, edge, 0, width, Scale(88), row, gap, false);
    const int statusY = (std::max)(top, static_cast<int>(bounds.bottom) - edge - row);
    const int detailHeight = (std::min)(Scale(130), (std::max)(0, (statusY - top - toolbarHeight - gap) / 3));
    const int toolbarY = (std::max)(top + Scale(24), statusY - gap - detailHeight - toolbarHeight - gap);
    ::MoveWindow(page.list.hwnd(), edge, top, width, (std::max)(1, toolbarY - top - gap), TRUE);
    Ui::LayoutParameterActions(detailActions, edge, toolbarY, width, Scale(88), row, gap);
    ::MoveWindow(page.detail, edge, toolbarY + toolbarHeight + gap, width, detailHeight, TRUE);
    ::MoveWindow(page.status, edge, statusY, width, row, TRUE);
}

} // namespace Ksword::Features::Monitor::api_light
