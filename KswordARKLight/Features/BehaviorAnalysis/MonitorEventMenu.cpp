#include "MonitorEventMenu.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include <algorithm>
#include <array>
#include <memory>

namespace Ksword::Features::BehaviorAnalysis {

MonitorEventAction ShowMonitorEventMenu(HWND owner, POINT point, const EvidenceRecord& record,
    const Ui::VirtualListRow& row, int column, bool canEdit, bool canExportNetwork) {
    std::vector<Ui::PopupMenuItem> items{{11, L"查看详细信息…"}, {1, L"复制单元格"}, {2, L"复制整行"}};
    // 共享菜单外壳负责不透明底色及各状态文字，详情对只读历史和正在保存筛选规则时仍然可用。
    if (!record.apiName.empty() && !record.apiModule.empty()) {
        items.push_back({3, L"后置隐藏函数", false, canEdit});
        items.push_back({4, L"后置隐藏模块", false, canEdit});
        items.push_back({5, L"前置拒收函数", false, canEdit});
        items.push_back({6, L"前置拒收模块", false, canEdit});
    }
    if (record.etw) {
        // 身份来自冻结原行；动作回到独立ETW页的原屏蔽入口。
        items.push_back({7, L"屏蔽此 Provider", false, canEdit});
        items.push_back({8, L"屏蔽此 Provider 的事件 ID", false, canEdit});
    }
    if (record.network && record.lane == RawEvidenceLane::NetworkTraffic)
    {
        // 单条原记录独立于规则编辑；零坐标不允许降级成最新段或首批预览。
        const bool available = canExportNetwork && record.segmentOrdinal && record.sequence; // 本次冻结行的导出资格。
        items.push_back({9, L"导出此网络记录为 PCAP…", false, available});
        items.push_back({10, L"导出此网络记录为 JSONL…", false, available});
    }
    const auto selected = Ui::ShowPopupMenuForCommand(owner, point, items); // 原生菜单运行期间只持有值副本。
    if (selected == 1 && column >= 0 && static_cast<std::size_t>(column) < row.cells.size()) {
        Ui::CopyTextToClipboard(owner, row.cells[static_cast<std::size_t>(column)], L"事件单元格");
    } else if (selected == 2) {
        std::wstring text; // 同一原行全部字段，不从筛选后的相邻行拼接。
        Ui::AppendTsvRow(text, row.cells, row.cells.size());
        Ui::CopyTextToClipboard(owner, text, L"事件整行");
    }
    switch (selected) {
    case 3: return MonitorEventAction::HideFunction;
    case 4: return MonitorEventAction::HideModule;
    case 5: return MonitorEventAction::RejectFunction;
    case 6: return MonitorEventAction::RejectModule;
    case 7: return MonitorEventAction::HideEtwProvider;
    case 8: return MonitorEventAction::HideEtwEvent;
    case 9: return MonitorEventAction::ExportNetworkPcap;
    case 10: return MonitorEventAction::ExportNetworkJsonLines;
    case 11: return MonitorEventAction::Details;
    default: return MonitorEventAction::None;
    }
}

namespace {
constexpr wchar_t kDetailClass[] = L"KswordLight.BehaviorAnalysis.EventDetails";
enum : int { kFind = 1, kCopy, kExport, kClose };

struct EventDetailWindow {
    std::wstring text; // 唯一冻结文档，显示、搜索、复制和导出使用同一份正文。
    HWND edit = nullptr; // Light无Qt依赖，复用原生文本及TextFindSupport外壳。
    bool ownedByWindow = false; // CreateWindow失败时仍由调用者释放状态，避免双删或创建前泄漏。
    std::array<HWND, 4> actions{}; // 固定自然高度底栏，不随正文滚动。
};

// 原生详情窗口只消费冻结字符串；输入窗口消息，输出标准Win32结果，不读取采集owner或活体对象。
LRESULT CALLBACK EventDetailProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* state = reinterpret_cast<EventDetailWindow*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE)
    {
        state = static_cast<EventDetailWindow*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message)
    {
    case WM_CREATE:
    {
        state->edit = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", nullptr,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            0, 0, 0, 0, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        if (!state->edit) return -1;
        // 原生EDIT默认长度限制不能截断规则来源、调用栈或ETW字段；先扩限再装入唯一正文。
        ::SendMessageW(state->edit, EM_SETLIMITTEXT, 0x7ffffffe, 0);
        ::SetWindowTextW(state->edit, state->text.c_str());
        state->actions = {Ui::CreateButton(hwnd, kFind, L"查找…", 0, 0, 0, 0),
            Ui::CreateButton(hwnd, kCopy, L"复制全部", 0, 0, 0, 0),
            Ui::CreateButton(hwnd, kExport, L"导出…", 0, 0, 0, 0),
            Ui::CreateButton(hwnd, kClose, L"关闭", 0, 0, 0, 0)};
        if (std::any_of(state->actions.begin(), state->actions.end(), [](HWND button) { return !button; })) return -1;
        Ui::AttachTextFindSupport(state->edit); // 原生文本统一查找，不引入Qt或第三方编辑器依赖。
        const HWND tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
            0, 0, 0, 0, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        constexpr const wchar_t* tips[]{L"在冻结文档中查找（Ctrl+F）", L"复制本窗口的完整冻结文档", L"导出本窗口的完整冻结文档", L"关闭此详情，不改变事件选择"};
        for (std::size_t index = 0; tooltip && index < state->actions.size(); ++index)
        {
            TOOLINFOW tool{sizeof(tool)};
            tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tool.hwnd = hwnd;
            tool.uId = reinterpret_cast<UINT_PTR>(state->actions[index]);
            tool.lpszText = const_cast<wchar_t*>(tips[index]);
            ::SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
        }
        Ui::SetWindowFontRecursive(hwnd);
        return 0;
    }
    case WM_SIZE:
    {
        RECT client{};
        ::GetClientRect(hwnd, &client);
        const int edge = Ui::Scale(6); // 只有页根负责四边等宽留白。
        const int inner = (std::max)(1, static_cast<int>(client.right) - edge * 2);
        const int actionsHeight = Ui::LayoutParameterActions(state->actions, edge, 0, inner,
            Ui::Scale(96), Ui::Scale(28), Ui::Scale(8), false);
        const int actionsY = (std::max)(edge, static_cast<int>(client.bottom) - edge - actionsHeight);
        ::MoveWindow(state->edit, edge, edge, inner, (std::max)(0, actionsY - edge * 2), TRUE);
        Ui::LayoutParameterActions(state->actions, edge, actionsY, inner, Ui::Scale(96), Ui::Scale(28), Ui::Scale(8));
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == kFind) Ui::OpenTextFindSupport(state->edit);
        else if (LOWORD(wp) == kCopy) Ui::CopyTextToClipboard(hwnd, state->text, L"事件详细信息");
        else if (LOWORD(wp) == kExport)
        {
            const auto document = state->text; // 保存对话框有消息泵；父页关闭后仍由本次栈值持有原文。
            std::wstring error; // 导出失败不覆盖被冻结的证据正文。
            const auto saved = Ui::SaveUtf8TextFileWithDialog(hwnd, L"BehaviorAnalysis-event.txt", L"导出事件详细信息",
                L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0", L"txt", document, &error);
            if (saved == Ui::SaveTextFileResult::Failed && ::IsWindow(hwnd))
            {
                ::MessageBoxW(hwnd, error.c_str(), L"导出失败", MB_OK | MB_ICONERROR);
            }
        }
        else if (LOWORD(wp) == kClose) ::DestroyWindow(hwnd);
        return 0;
    case WM_ERASEBKGND:
    {
        RECT client{};
        ::GetClientRect(hwnd, &client);
        ::FillRect(reinterpret_cast<HDC>(wp), &client, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush()); // 独立不透明文本底，不继承父页透明背景。
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if (state->ownedByWindow) delete state;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

bool ShowMonitorEventDetails(HWND owner, std::wstring title, std::wstring text)
{
    WNDCLASSW cls{}; // 复用Light原生窗口生命周期和共享文本/底栏组件，不创建第二份业务模型。
    cls.lpfnWndProc = EventDetailProc;
    cls.hInstance = ::GetModuleHandleW(nullptr);
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = kDetailClass;
    if (!::RegisterClassW(&cls) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    MONITORINFO monitor{sizeof(monitor)};
    if (!::GetMonitorInfoW(::MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor)) return false;
    const int width = (std::min)(Ui::Scale(820), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
    const int height = (std::min)(Ui::Scale(580), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
    auto state = std::make_unique<EventDetailWindow>();
    state->text = std::move(text);
    // 创建过程仍由unique_ptr持有；成功后才移交窗口，CreateWindow前置失败同样自动清理。
    const HWND window = ::CreateWindowExW(WS_EX_CONTROLPARENT, kDetailClass, title.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        monitor.rcWork.left + (monitor.rcWork.right - monitor.rcWork.left - width) / 2,
        monitor.rcWork.top + (monitor.rcWork.bottom - monitor.rcWork.top - height) / 2,
        width, height, owner, nullptr, cls.hInstance, state.get());
    if (!window) return false;
    state->ownedByWindow = true;
    state.release();
    ::ShowWindow(window, SW_SHOWNORMAL);
    return true;
}

} // namespace Ksword::Features::BehaviorAnalysis
