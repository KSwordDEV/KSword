#include "TrafficFilterPageState.h"
#include "../../Ui/Dpi.h"
#include <sstream>

namespace Ksword::Features::Network::traffic_filter_page {
using namespace traffic_ui;
namespace {
constexpr wchar_t kClass[] = L"KswordARKLight.TrafficFilterPage"; // 弹窗和普通页同一工厂类。

// 显式应用所有组；只有全部有效才替换活动规则，失败不改变当前事件范围。
void Apply(Page& page)
{
    if (!Store(page)) return;
    std::vector<ks::r3::monitor::TrafficFilterGroup> active; // 请求时冻结的完整投影。
    for (std::size_t index = 0; index < page.settings->drafts.size(); ++index) {
        ks::r3::monitor::TrafficFilterGroup group; // 不在前端另写规则解释。
        std::string error; // 编译器返回原字段/条目。
        if (!ks::r3::monitor::CompileTrafficFilter(page.settings->drafts[index], group, error)) {
            const auto text = L"规则组 " + std::to_wstring(index + 1) + L"：" + Wide(error);
            SetWindowTextW(page.status, text.c_str());
            return;
        }
        if (group.enabled && group.hasAnyCondition()) active.push_back(std::move(group));
    }
    page.settings->active = std::move(active);
    ++page.settings->revision;
    SetWindowTextW(page.status, L"规则已应用。组内不同字段 AND，组间 OR；全部为空或禁用时显示全部。");
}

// 页根只负责控件与异步回投；采集、BehaviorAnalysis 与顶层导航均由宿主负责。
LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<Page*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA)); // 根唯一状态。
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<CREATESTRUCTW*>(lp); // 同步工厂初始化参数。
        page = new Page;
        page->hwnd = hwnd;
        page->settings = *static_cast<std::shared_ptr<TrafficFilterSettings>*>(create->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        page->io = std::make_unique<Ui::AsyncSnapshotTask<IoResult>>(hwnd, kIoCompleted);
        if (!CreateControls(*page)) return -1;
        Load(*page);
        if (!page->settings->revision) LoadDefault(*page);
        return 0;
    case WM_SIZE:
        if (page->status) Layout(*page);
        return 0;
    case kIoCompleted:
        page->io->consume(hwnd, wp, lp);
        return 0;
    case WM_COMMAND: {
        const auto command = LOWORD(wp); // 固定控件 ID，不比较按钮文案。
        if (command == kGroups && HIWORD(wp) == CBN_SELCHANGE) {
            const int selected = static_cast<int>(SendMessageW(page->groups, CB_GETCURSEL, 0, 0)); // 新草稿目标。
            if (Store(*page)) {
                page->selected = selected;
                Load(*page);
            } else SendMessageW(page->groups, CB_SETCURSEL, page->selected, 0);
        } else if (command == kAdd && Store(*page)) {
            page->settings->drafts.emplace_back();
            page->selected = static_cast<int>(page->settings->drafts.size() - 1);
            Load(*page);
        } else if (command == kRemove) {
            auto& drafts = page->settings->drafts; // 删除只影响草稿，应用后才生效。
            drafts.erase(drafts.begin() + page->selected);
            if (drafts.empty()) drafts.emplace_back();
            page->selected = (std::min)(page->selected, static_cast<int>(drafts.size() - 1));
            Load(*page);
        } else if (command == kApply) Apply(*page);
        else if (command == kImport) FileOperation(*page, true);
        else if (command == kExport) FileOperation(*page, false);
        else if (command == kSave) FileOperation(*page, false, true);
        else if (command == kDetails) ShowDetails(*page);
        return 0;
    }
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        Store(*page);
        return page->io->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return page->io->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        return 0;
    case WM_DRAWITEM:
        Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        return PaintText(wp);
    case WM_ERASEBKGND: {
        RECT bounds{}; // 不透明页根，禁止继承透明背景。
        GetClientRect(hwnd, &bounds);
        FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return TRUE;
    }
    case WM_NCDESTROY:
        if (page->io) page->io->cancel();
        if (page->tooltip) DestroyWindow(page->tooltip);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return DefWindowProcW(hwnd, message, wp, lp);
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

// 输入列表只分词与结构化 PID；所有网络条件合法性均由共享编译器决定。
bool Store(Page& page)
{
    ks::r3::monitor::TrafficFilterDraft draft; // 当前控件的待提交值。
    draft.enabled = SendMessageW(page.enabled, BM_GETCHECK, 0, 0) == BST_CHECKED;
    std::wistringstream lines(Text(page.processes)); // 每行 PID 与可选名称。
    std::wstring line; // 当前过程行，名称允许空格。
    while (std::getline(lines, line)) {
        if (line.find_first_not_of(L" \t\r") == std::wstring::npos) continue;
        std::wistringstream input(line); // 十进制 PID 后可带原配置的进程显示名。
        std::uint64_t pid = 0; // 转换前保留溢出判断。
        if (!(input >> pid) || !pid || pid > UINT32_MAX ||
            (input.peek() != WEOF && input.peek() != L' ' && input.peek() != L'\t' && input.peek() != L'\r')) {
            SetWindowTextW(page.status, L"进程项无效：每行填写 PID，可在空格后填写进程名。");
            return false;
        }
        std::wstring name; // 非匹配条件，导入导出保留。
        std::getline(input >> std::ws, name);
        if (!name.empty() && name.back() == L'\r') name.pop_back();
        draft.processes.push_back({static_cast<std::uint32_t>(pid), Utf8(name)});
    }
    for (std::size_t index = 0; index < draft.fields.size(); ++index) {
        auto text = Utf8(Text(page.fields[index])); // 沿 Qt 的逗号/分号/空白分词。
        for (auto& ch : text) if (ch == ',' || ch == ';') ch = ' ';
        std::istringstream tokens(text); // 不解释地址、范围或表达式。
        std::string token; // 原文本条件。
        while (tokens >> token) draft.fields[index].push_back(std::move(token));
    }
    page.settings->drafts[static_cast<std::size_t>(page.selected)] = std::move(draft);
    return true;
}

// 组导航与正文同步载入；保留显示名称和禁用组内容。
void Load(Page& page)
{
    SendMessageW(page.groups, CB_RESETCONTENT, 0, 0);
    for (std::size_t index = 0; index < page.settings->drafts.size(); ++index) {
        const auto title = L"规则组 " + std::to_wstring(index + 1); // 原组顺序。
        SendMessageW(page.groups, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(title.c_str()));
    }
    SendMessageW(page.groups, CB_SETCURSEL, page.selected, 0);
    const auto& draft = page.settings->drafts[static_cast<std::size_t>(page.selected)]; // 正文身份。
    SendMessageW(page.enabled, BM_SETCHECK, draft.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    std::wstring processes; // 完整 PID/name 列表，不丢导入名称。
    for (const auto& process : draft.processes) processes += std::to_wstring(process.pid) + L" " + Wide(process.name) + L"\r\n";
    SetWindowTextW(page.processes, processes.c_str());
    for (std::size_t index = 0; index < draft.fields.size(); ++index) {
        std::wstring text; // 每条原条件独立成行。
        for (const auto& token : draft.fields[index]) text += Wide(token) + L"\r\n";
        SetWindowTextW(page.fields[index], text.c_str());
    }
}
} // namespace Ksword::Features::Network::traffic_filter_page

namespace Ksword::Features::Network {
// 工厂只建立控件：多个宿主复用相同设置和实现，不创建采集或第二规则引擎。
HWND CreateTrafficFilterPage(HWND parent, const RECT& bounds, std::shared_ptr<TrafficFilterSettings> settings)
{
    if (!settings) return nullptr;
    if (settings->drafts.empty()) settings->drafts.emplace_back();
    WNDCLASSW type{}; // 幂等登记原生页类。
    type.lpfnWndProc = traffic_filter_page::WindowProc;
    type.hInstance = GetModuleHandleW(nullptr);
    type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = traffic_filter_page::kClass;
    if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return CreateWindowExW(WS_EX_CONTROLPARENT, type.lpszClassName, L"流量筛选器", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, &settings);
}
} // namespace Ksword::Features::Network
