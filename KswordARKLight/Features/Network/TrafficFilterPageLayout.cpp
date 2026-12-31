#include "TrafficFilterPageState.h"
#include "../../Ui/Dpi.h"

namespace Ksword::Features::Network::traffic_filter_page {
using namespace traffic_ui;
using Ui::Scale;

// 参数页复用 Light ParameterWorkspace；不是 Qt 宿主，故使用已有原生输入适配。
bool CreateControls(Page& page)
{
    if (!page.workspace.Create(page.hwnd)) return false;
    const auto body = page.workspace.Body(); // 唯一规则滚动区，顶部组导航和动作不随正文滚动。
    page.groups = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kGroups)), GetModuleHandleW(nullptr), nullptr);
    page.add = Ui::CreateButton(page.hwnd, kAdd, L"新增组", 0, 0, 1, 1);
    page.remove = Ui::CreateButton(page.hwnd, kRemove, L"删除组", 0, 0, 1, 1);
    page.enabled = CreateWindowExW(0, L"BUTTON", L"启用组", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEnabled)), GetModuleHandleW(nullptr), nullptr);
    page.processLabel = Ui::CreateText(body, 0, L"进程（每行 PID，可附进程名）", 0, 0, 1, 1);
    SetWindowLongPtrW(page.processLabel, GWL_STYLE, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX);
    page.processes = Edit(body, kProcesses, true);
    constexpr std::array titles{L"本地地址（IPv4/IPv6、CIDR、IPv4 范围）", L"远程地址（同上）",
        L"本地端口（数值或范围）", L"远程端口（数值或范围）", L"包长（字节，数值或范围）"};
    for (std::size_t index = 0; index < titles.size(); ++index) {
        page.labels[index] = Ui::CreateText(body, 0, titles[index], 0, 0, 1, 1);
        SetWindowLongPtrW(page.labels[index], GWL_STYLE, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX);
        page.fields[index] = Edit(body, kFieldFirst + static_cast<int>(index), true);
    }
    page.apply = Ui::CreateButton(page.hwnd, kApply, L"应用", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.importFile = Ui::CreateButton(page.hwnd, kImport, L"导入…", 0, 0, 1, 1);
    page.exportFile = Ui::CreateButton(page.hwnd, kExport, L"导出…", 0, 0, 1, 1);
    page.save = Ui::CreateButton(page.hwnd, kSave, L"保存默认", 0, 0, 1, 1);
    page.details = Ui::CreateButton(page.hwnd, kDetails, L"说明…", 0, 0, 1, 1);
    page.status = Ui::CreateText(page.hwnd, 0, L"尚未应用；编辑草稿不会自动改变事件范围。", 0, 0, 1, 1);
    SetWindowLongPtrW(page.status, GWL_STYLE, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_ENDELLIPSIS | SS_NOPREFIX);
    page.tooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, page.hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    Tip(page.tooltip, page.hwnd, page.groups, L"切换当前编辑的规则组，保留其它组草稿。");
    Tip(page.tooltip, page.hwnd, page.add, L"添加一个空规则组，显式应用后生效。");
    Tip(page.tooltip, page.hwnd, page.remove, L"删除当前组草稿，已应用规则保持到下次应用。");
    Tip(page.tooltip, page.hwnd, page.enabled, L"启用当前规则组；禁用组保留配置但不参与筛选，全部为空或禁用时显示全部。");
    Tip(page.tooltip, body, page.processes, L"每行一个 PID 和可选进程显示名称；名称是元数据，匹配按 PID。");
    for (const auto input : page.fields) Tip(page.tooltip, body, input, L"每行一项，或用逗号、分号、空白分隔；空字段不限制。范围两端包含在内。");
    Tip(page.tooltip, page.hwnd, page.apply, L"验证全部启用组，全部成功后才替换当前活动规则。");
    Tip(page.tooltip, page.hwnd, page.importFile, L"导入 Qt 原 wireshark.cfg v1 配置为草稿，应用后生效。");
    Tip(page.tooltip, page.hwnd, page.exportFile, L"将全部规则组草稿导出为 Qt 可读的 cfg/json，不改当前活动规则。");
    Tip(page.tooltip, page.hwnd, page.save, L"保存至正式程序目录 config/wireshark.cfg；保存与应用分开。");
    Tip(page.tooltip, page.hwnd, page.details, L"查看规则组合、草稿与导入导出说明，以及当前完整状态或校验错误。");
    Tip(page.tooltip, page.hwnd, page.status, L"当前应用或校验状态；文字未显示完整时，点击“说明”查看全文。");
    Ui::SetWindowFontRecursive(page.hwnd);
    // 工具行之后进入规则正文；只调整原控件Tab顺序，不重建编辑器或丢弃草稿。
    SetWindowPos(GetParent(body), HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    Layout(page);
    return page.processes && page.fields.back() && page.apply;
}

// 说明按需展开为原生详情；读取原状态全文，不因工具行省略显示而丢失校验原因。
void ShowDetails(const Page& page)
{
    const auto message = L"当前状态：\r\n" + Text(page.status) +
        L"\r\n\r\n组内不同字段 AND，同一字段多项 OR，组间 OR。空字段不限制；全部为空或禁用时显示全部。"
        L"\r\n\r\n修改形成草稿，“应用”验证全部规则组，全部成功后才替换当前活动规则；失败保留原活动规则。"
        L"\r\n\r\n导入/导出兼容 Qt config/wireshark.cfg；导入只形成草稿，导出保留全部组。“保存默认”只保存配置，与应用分开。";
    MessageBoxW(page.hwnd, message.c_str(), L"流量筛选规则说明", MB_OK | MB_ICONINFORMATION);
}

// 顶部动作和必要组范围宽窗同排，窄窗按共享规则换行；其余空间全部交给规则正文。
void Layout(Page& page)
{
    RECT bounds{}; // 只由页根提供一次等宽外边距。
    GetClientRect(page.hwnd, &bounds);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28); // 与 Light 参数页一致。
    const int width = (std::max)(1, static_cast<int>(bounds.right) - edge * 2);
    const std::array actions{page.groups, page.add, page.remove, page.enabled,
        page.apply, page.importFile, page.exportFile, page.save, page.details}; // 同一工具行，不另占组动作行。
    const int actionsHeight = Ui::LayoutParameterActions(actions, edge, edge, width, Scale(84), row, gap);
    RECT groupBounds{}; // 组合框弹出高度独立于工具行高度，保留全部规则组可选择。
    GetWindowRect(page.groups, &groupBounds);
    MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&groupBounds), 2);
    MoveWindow(page.groups, groupBounds.left, groupBounds.top,
        groupBounds.right - groupBounds.left, Scale(200), TRUE);
    SendMessageW(page.groups, CB_SETDROPPEDWIDTH, Scale(200), 0);
    RECT lastAction{}; // 只读取工具行末控件，不扫描控件树或维护第二套换行算法。
    GetWindowRect(page.details, &lastAction);
    MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&lastAction), 2);
    const bool inlineStatus = edge + width - lastAction.right - gap >= Scale(Ui::kMinStatusLabelWidth);
    const int statusLeft = inlineStatus ? lastAction.right + gap : edge;
    const int statusTop = inlineStatus ? lastAction.top : edge + actionsHeight + gap;
    const int bodyTop = (std::max)(edge + actionsHeight, statusTop + row) + gap;
    const int bodyHeight = (std::max)(1, static_cast<int>(bounds.bottom) - edge - bodyTop);
    const int bodyWidth = (std::max)(1, width - GetSystemMetrics(SM_CXVSCROLL)); // 唯一纵向滚动条预留。
    const auto move = [](HWND control, int x, int y, int w, int h) {
        MoveWindow(control, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    const bool columns = bodyWidth >= Scale(660); // 窄窗禁止横向溢出。
    const int fieldWidth = columns ? (bodyWidth - gap) / 2 : bodyWidth;
    const int fieldRows = columns ? 3 : 6; // 六类原规则字段，不减少编辑能力。
    const int fieldHeight = (std::max)(Scale(108), (bodyHeight - (fieldRows - 1) * gap) / fieldRows);
    std::array<int, 6> labelHeights{}; // 每个规则行使用本行最高标签，窄窗长文字自然换行。
    labelHeights.fill(Scale(24));
    if (const HDC dc = GetDC(page.hwnd)) {
        const auto previousFont = SelectObject(dc, Ui::SystemUIFont()); // 测量与实际控件共用字体。
        for (std::size_t field = 0; field < 6; ++field) {
            const auto label = field == 0 ? page.processLabel : page.labels[field - 1];
            const auto text = Text(label); // 只读固定六个标签，不触碰规则草稿或枚举业务数据。
            RECT measured{0, 0, fieldWidth, 0}; // 可用宽度与规则输入一致。
            DrawTextW(dc, text.c_str(), -1, &measured, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            auto& height = labelHeights[columns ? field / 2 : field]; // 同排标签的自然高度。
            height = (std::max)(height, static_cast<int>(measured.bottom) + Scale(4));
        }
        if (previousFont) SelectObject(dc, previousFont);
        ReleaseDC(page.hwnd, dc);
    }
    int contentHeight = 0; // 只累计实际规则行，不为折叠说明或底部动作预留空白。
    for (std::size_t field = 0; field < 6; ++field) {
        const auto label = field == 0 ? page.processLabel : page.labels[field - 1]; // 原六类业务字段。
        const auto input = field == 0 ? page.processes : page.fields[field - 1];
        const int x = columns ? static_cast<int>(field % 2) * (fieldWidth + gap) : 0;
        const int labelHeight = labelHeights[columns ? field / 2 : field]; // 长标签不侵占最小规则编辑高度。
        const int currentHeight = (std::max)(fieldHeight, labelHeight + Scale(84));
        move(label, x, contentHeight, fieldWidth, labelHeight);
        move(input, x, contentHeight + labelHeight, fieldWidth, currentHeight - labelHeight);
        if (!columns || field % 2 == 1) contentHeight += currentHeight + gap;
    }
    page.workspace.Layout(edge, bodyTop, width, bodyHeight, contentHeight - gap);
    move(page.status, statusLeft, statusTop, edge + width - statusLeft, row);
}
} // namespace Ksword::Features::Network::traffic_filter_page
