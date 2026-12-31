#include "ApiMonitorLightPage.h"
#include "ApiMonitorLightConfig.h"
#include "MonitorFilterWindow.h"
#include "../../Core/PathUtils.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <commctrl.h>
#include <array>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>

namespace Ksword::Features::Monitor {
namespace {

using Identity = std::pair<std::wstring, std::wstring>;
using Identities = std::set<Identity, ks::winapi_monitor::CliApiLess>;
using Ui::Scale;
constexpr wchar_t kClass[] = L"KswordLight.ApiMonitorFilters"; // 本页窗口类，无业务会话。
constexpr UINT kCompleted = WM_APP + 1101; // 原异步任务的值回调消息。
enum : int { kImport = 59101, kExport, kReload, kSearch, kList, kModule, kFunction,
    kPre, kPost, kApply, kPreAll, kPreInvert, kPostAll, kPostInvert, kStatus };

// 仅包含目录和后台状态，不包含页面指针；任务结束后一次发布。
struct FilterResult {
    Identities catalog; // 同一份API定义及已保存规则身份。
    std::shared_ptr<const LightApiFilterSnapshot> snapshot; // 本结果所属规则版本。
    std::vector<Ui::VirtualListRow> rows; // 后台格式化的搜索结果。
    std::wstring message; // 成功或失败的实际原因。
};

// 配置页只编辑规则，不启动Agent；列表是主区域，底部保留自然高度的编辑草稿。
struct FilterPage {
    HWND hwnd = nullptr; // 规则页真实父窗口。
    HWND search = nullptr, module = nullptr, function = nullptr; // 搜索词与待提交身份。
    HWND pre = nullptr, post = nullptr, status = nullptr, tooltip = nullptr; // 前后置草稿及状态。
    std::vector<HWND> actions; // 顶部固定工具行。
    std::vector<HWND> labels; // 模块/函数草稿的显式标签。
    HWND apply = nullptr; // 显式提交按钮，不因选择变化保存。
    Ui::VirtualListView list; // 原生虚拟表，操作条模式None。
    std::shared_ptr<LightApiFilterStore> store = ApiMonitorLightFilters(); // 共用规则唯一来源。
    std::unique_ptr<Ui::AsyncSnapshotTask<FilterResult>> task; // 单个磁盘/投影槽。
    std::shared_ptr<const LightApiFilterSnapshot> shown; // 已展示规则的修订基线。
    Identities catalog; // 正式定义与已保存身份组成的目录。
    bool retiring = false; // 主窗口关闭期间禁止修改。
    bool applyingProjection = false; // 发布目录不触发选择回填，保留用户正在编辑的字段草稿。
};

// 读取原生输入框全文；用于冻结草稿，不在后台调用窗口。
std::wstring Text(HWND control) {
    std::wstring text(static_cast<std::size_t>(::GetWindowTextLengthW(control)) + 1, L'\0');
    text.resize(static_cast<std::size_t>(::GetWindowTextW(control, text.data(), static_cast<int>(text.size()))));
    return text;
}

// 将原CliEventFilter状态展示为接收/拒收或显示/隐藏，不在前端重新实现匹配。
bool Rejected(const ks::winapi_monitor::CliEventFilter& filter, const Identity& identity) {
    if (identity.second.empty()) return filter.modules.contains(identity.first);
    // 长导出名不经过固定协议缓冲区截断；集合语义与原excludes完全相同。
    return filter.functions.contains(identity) ||
        (filter.modules.contains(identity.first) && !filter.allowedFunctions.contains(identity));
}

// 目录沿原api_monitor_definitions.json读取模块和导出；不解析或求值任何新规则。
Identities LoadCatalog() {
    Identities identities; // 去重规则沿用Windows模块比较及精确导出名。
    const auto path = Core::JoinPath(Core::ModuleDirectory(), L"profiles\\api_monitor_definitions.json");
    std::ifstream file(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    if (!file) return identities;
    const auto size = file.tellg(); // 复用主程序16MiB定义目录上限。
    if (size <= 0 || size > 16 * 1024 * 1024) return identities;
    std::string bytes(static_cast<std::size_t>(size), '\0');
    file.seekg(0);
    if (!file.read(bytes.data(), static_cast<std::streamsize>(bytes.size()))) return identities;
    Ksword::Evidence::JsonLimits limits; // 原目录只投影名称，不建立另一规则引擎。
    limits.maxTotalBytes = 16 * 1024 * 1024;
    const auto parsed = Ksword::Evidence::ParseJson(bytes, limits);
    if (!parsed.ok()) return identities;
    const auto insert = [&](const Ksword::Evidence::JsonValue* moduleValue, const Ksword::Evidence::JsonValue* functionValue) {
        std::string module, function; // 原UTF-8目录字段，缺失不造身份。
        if (!moduleValue || !functionValue || !moduleValue->tryGetString(module) || !functionValue->tryGetString(function)) return;
        if (module.empty() || function.empty()) return;
        identities.emplace(ks::winapi_monitor::cliModuleIdentity(ks::r3::process::Utf8ToWide(module)),
            ks::r3::process::Utf8ToWide(function));
    };
    if (const auto* entries = parsed.value.find("apis"); entries && entries->asArray())
        for (const auto& entry : *entries->asArray()) insert(entry.find("module"), entry.find("export"));
    if (const auto* references = parsed.value.find("reference_signatures"))
        if (const auto* entries = references->find("entries"); entries && entries->asArray())
            for (const auto& entry : *entries->asArray())
                if (const auto* fields = entry.asArray(); fields && fields->size() == 6) insert(&(*fields)[0], &(*fields)[1]);
    return identities;
}

// 按当前规则快照投影已知模块/函数，文字筛选使用已有VirtualListView实现。
FilterResult Project(const std::shared_ptr<LightApiFilterStore>& store, Identities identities,
    const std::wstring& query, std::wstring message) {
    FilterResult result; // 整体值快照用于异步回交。
    result.snapshot = store->Read();
    for (const auto* filter : {&result.snapshot->rules.pre, &result.snapshot->rules.post}) {
        for (const auto& module : filter->modules) identities.emplace(module, L"");
        identities.insert(filter->functions.begin(), filter->functions.end());
        identities.insert(filter->allowedFunctions.begin(), filter->allowedFunctions.end());
    }
    const auto functions = identities; // 模块行与函数行共用原身份，不按可视行号修改。
    for (const auto& identity : functions) identities.emplace(identity.first, L"");
    for (const auto& identity : identities) {
        Ui::VirtualListRow row; // 后台生成原生表行，UI只交换快照。
        row.stableKey = identity.first + L"\x1f" + identity.second;
        row.cells = {identity.first, identity.second.empty() ? L"（整个模块）" : identity.second,
            Rejected(result.snapshot->rules.pre, identity) ? L"拒收" : L"接收",
            Rejected(result.snapshot->rules.post, identity) ? L"隐藏" : L"显示"};
        result.rows.push_back(std::move(row));
    }
    const auto visible = Ui::VirtualListView::FilterRowIndexes(result.rows, query); // 原有文本筛选。
    std::vector<Ui::VirtualListRow> selected; // 仅保留匹配目录行，业务规则未改变。
    selected.reserve(visible.size());
    for (const auto index : visible) selected.push_back(std::move(result.rows[index]));
    result.rows = std::move(selected);
    result.catalog = std::move(identities);
    result.message = std::move(message);
    return result;
}

// 单个在途任务串行执行导入/编辑/导出；未完成的写入不被搜索请求替换。
void Request(FilterPage& page, std::function<std::wstring()> operation = {}, bool reload = false) {
    if (page.retiring || page.task->running()) return;
    const auto store = page.store; // worker只捕获值和存储，不访问页面。
    auto catalog = page.catalog; // 正式目录只需首次读取。
    const auto query = Text(page.search); // 请求时冻结搜索词。
    for (const auto control : page.actions) ::EnableWindow(control, FALSE);
    ::EnableWindow(page.apply, FALSE);
    page.task->request([store, catalog = std::move(catalog), query, operation = std::move(operation), reload]() mutable {
        store->Load(reload);
        const auto message = operation ? operation() : std::wstring{}; // 写入结果和投影同版本交回。
        if (reload) catalog = LoadCatalog();
        const auto diagnostic = message.empty() && catalog.empty() ?
            L"API定义目录不可用；可导入原配置或在下方填写模块/函数规则。" : message;
        return Project(store, std::move(catalog), query, diagnostic);
    }, [&page, query](std::uint64_t, std::optional<FilterResult>&& result, std::exception_ptr error) {
        for (const auto control : page.actions) ::EnableWindow(control, !page.retiring);
        ::EnableWindow(page.apply, !page.retiring);
        if (error || !result) {
            std::wstring message = L"配置操作失败，请重试；原列表和草稿保留。";
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& detail) {
                    message += ks::r3::process::Utf8ToWide(detail.what());
                } catch (...) {}
            }
            ::SetWindowTextW(page.status, message.c_str());
            return;
        }
        page.catalog = std::move(result->catalog);
        page.shown = std::move(result->snapshot);
        page.applyingProjection = true;
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        page.list.setRows(std::move(result->rows));
        page.applyingProjection = false;
        ::PostMessageW(::GetAncestor(page.hwnd, GA_ROOT), kMonitorFiltersChangedMessage, 0, 0);
        ::EnableWindow(page.apply, page.shown->valid && !page.retiring);
        const auto message = !result->message.empty() ? result->message : !page.shown->valid ?
            L"配置读取失败：" + page.shown->diagnostic : L"前置拒收不保留事件；后置隐藏可恢复已保留事件。规则已保存。";
        ::SetWindowTextW(page.status, message.c_str());
        if (Text(page.search) != query) Request(page); // 搜索在写操作结束后合并处理。
    });
}

// 从可视索引取得完整模块/函数身份；筛选或排序不改变其来源。
std::optional<Identity> Selection(const FilterPage& page) {
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED);
    if (selected < 0 || static_cast<std::size_t>(selected) >= page.list.visibleIndexes().size()) return {};
    const auto& row = page.list.rows()[page.list.visibleIndexes()[static_cast<std::size_t>(selected)]];
    const auto split = row.stableKey.find(L'\x1f'); // 原稳定键中的分隔符。
    return Identity{row.stableKey.substr(0, split), row.stableKey.substr(split + 1)};
}

// 编辑草稿选择不保存；只有应用或前后置批量动作才提交到原配置存储。
void Selected(FilterPage& page) {
    if (page.applyingProjection) return;
    const auto identity = Selection(page); // 冻结当前选择后更新草稿。
    if (!identity || !page.shown) return;
    ::SetWindowTextW(page.module, identity->first.c_str());
    ::SetWindowTextW(page.function, identity->second.c_str());
    ::SendMessageW(page.pre, BM_SETCHECK, Rejected(page.shown->rules.pre, *identity) ? BST_CHECKED : BST_UNCHECKED, 0);
    ::SendMessageW(page.post, BM_SETCHECK, Rejected(page.shown->rules.post, *identity) ? BST_CHECKED : BST_UNCHECKED, 0);
}

// 输入当前规则页，以共享工具行合并原动作和搜索，目录表使用剩余高度；只调整几何，无返回值。
void Layout(FilterPage& page) {
    RECT area{}; // 当前页实际客户区。
    ::GetClientRect(page.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28); // 共用Light间距指标。
    const int width = (std::max)(1L, area.right - edge * 2); // 扣除页根两侧相同留白后的宽度。
    auto toolbar = page.actions; // 只为布局组合原控件，异步任务仍沿原actions集合管理可用状态。
    toolbar.push_back(page.search);
    // 只由共享入口决定工具行换行，目录表从最后一行之后开始。
    const int top = edge + Ui::LayoutParameterActions(
        toolbar, edge, edge, width, Scale(104), row, gap) + gap; // 目录表起点。
    RECT searchBounds{}; // 搜索位于工具行最后，吸收末行余量，不再无条件独占第二行。
    ::GetWindowRect(page.search, &searchBounds);
    ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&searchBounds), 2);
    ::MoveWindow(page.search, searchBounds.left, searchBounds.top,
        (std::max)(1, edge + width - static_cast<int>(searchBounds.left)), row, TRUE);
    const bool narrow = width < Scale(620); // 模块/函数草稿在窄窗改为两行。
    const std::array editActions{page.pre, page.post, page.apply}; // 草稿只有显式应用才保存。
    const int editHeight = Ui::LayoutParameterActions(
        editActions, 0, 0, width, Scale(108), row, gap, false); // 原提交动作高度。
    const int draftHeight = (narrow ? 2 : 1) * (row + gap) + editHeight + gap; // 模块/函数和前后置草稿保留独立职责。
    const int bottom = (std::max)(top + row,
        static_cast<int>(area.bottom) - edge - row - gap - draftHeight); // 固定草稿区起点。
    ::MoveWindow(page.list.hwnd(), edge, top, width, (std::max)(1, bottom - top - gap), TRUE);
    const int half = narrow ? width : (width - gap) / 2; // 两列自然宽，不拉伸字段高度。
    ::MoveWindow(page.labels[0], edge, bottom, Scale(48), row, TRUE);
    ::MoveWindow(page.module, edge + Scale(52), bottom, (std::max)(1, half - Scale(52)), row, TRUE);
    const int functionY = narrow ? bottom + row + gap : bottom; // 窄窗函数草稿移到模块下一行。
    const int functionX = narrow ? edge : edge + half + gap; // 宽窗函数草稿位于右列。
    ::MoveWindow(page.labels[1], functionX, functionY, Scale(48), row, TRUE);
    ::MoveWindow(page.function, functionX + Scale(52), functionY, (std::max)(1, half - Scale(52)), row, TRUE);
    Ui::LayoutParameterActions(editActions, edge, functionY + row + gap, width, Scale(108), row, gap);
    ::MoveWindow(page.status, edge, area.bottom - edge - row, width, row, TRUE);
}

// 为全部文字动作增加语义提示；不引入图标资源或新皮肤。
void Tip(FilterPage& page, HWND control, const wchar_t* text) {
    TOOLINFOW info{sizeof(info)}; // tooltip文本使用进程静态字面量。
    info.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    info.hwnd = page.hwnd;
    info.uId = reinterpret_cast<UINT_PTR>(control);
    info.lpszText = const_cast<wchar_t*>(text);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&info));
}

// 原生页消息分发；所有文件/目录操作交同一个AsyncSnapshotTask后台执行。
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<FilterPage*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = new FilterPage;
        page->hwnd = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        for (const auto& [id, title] : std::vector<std::pair<int, const wchar_t*>>{
            {kImport, L"导入配置"}, {kExport, L"导出配置"}, {kReload, L"重新载入"},
            {kPreAll, L"前置全选显示"}, {kPreInvert, L"前置反选显示"}, {kPostAll, L"后置全选显示"}, {kPostInvert, L"后置反选显示"}})
            page->actions.push_back(Ui::CreateButton(hwnd, id, title, 0, 0, 1, 1));
        const auto edit = [&](int id, const wchar_t* text) { // 单行输入保持原生输入语义。
            return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                0, 0, 1, 1, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
        };
        page->search = edit(kSearch, L"");
        ::SendMessageW(page->search, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"搜索模块/函数"));
        page->module = edit(kModule, L"");
        page->function = edit(kFunction, L"");
        page->labels = {Ui::CreateText(hwnd, 0, L"模块", 0, 0, 1, 1), Ui::CreateText(hwnd, 0, L"函数", 0, 0, 1, 1)};
        const auto check = [&](int id, const wchar_t* title) { // 勾选等同原UI的拒收/隐藏意图。
            return ::CreateWindowExW(0, L"BUTTON", title, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                0, 0, 1, 1, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
        };
        page->pre = check(kPre, L"前置拒收");
        page->post = check(kPost, L"后置隐藏");
        page->apply = Ui::CreateButton(hwnd, kApply, L"应用规则", 0, 0, 1, 1);
        page->status = Ui::CreateText(hwnd, kStatus, L"正在读取配置…", 0, 0, 1, 1);
        if (!page->list.create(hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS) ||
            !page->list.addColumns({{0, 180, LVCFMT_LEFT, L"模块"}, {1, 280, LVCFMT_LEFT, L"函数"},
                {2, 90, LVCFMT_LEFT, L"前置"}, {3, 90, LVCFMT_LEFT, L"后置"}})) return -1;
        page->tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
            0, 0, 0, 0, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        for (const auto action : page->actions)
            Tip(*page, action, L"复用主程序筛选规则。导入导出保持原cfg/json格式；批量操作仅作用于当前搜索结果。");
        Tip(*page, page->search,
            L"搜索已读取目录中的模块或函数；批量前后置动作仅作用于当前搜索结果，不修改待应用的模块/函数草稿。");
        Tip(*page, page->apply, L"保存模块或函数的前置拒收/后置隐藏。函数名留空表示整个模块；模块已拒收时仍可单独接收某函数。");
        Tip(*page, page->pre, L"收到后丢弃，不保留到本页事件窗口；不会停止目标Hook。");
        Tip(*page, page->post, L"事件继续保留，只隐藏列表；移除规则后可恢复窗口中仍保留的事件。");
        Ui::SetWindowFontRecursive(hwnd);
        page->task = std::make_unique<Ui::AsyncSnapshotTask<FilterResult>>(hwnd, kCompleted);
        Request(*page, {}, true);
        Layout(*page);
        return 0;
    }
    case kCompleted: page->task->consume(hwnd, wp, lp); return 0;
    case WM_SIZE:
        if (page->status) Layout(*page);
        return 0;
    case WM_COMMAND: {
        const auto id = LOWORD(wp); // 当前原生控件动作。
        if (id == kSearch && HIWORD(wp) == EN_CHANGE && page->task) { Request(*page); return 0; }
        if (HIWORD(wp) != BN_CLICKED || page->retiring || page->task->running()) break;
        if (id == kReload) Request(*page, {}, true);
        else if (id == kImport || id == kExport) {
            const auto expected = reinterpret_cast<LONG_PTR>(page); // 原生选择器返回时不能使用已销毁的配置草稿。
            const auto path = ChooseLightApiConfig(hwnd, id == kExport, true); // UI只选择路径。
            if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return 0;
            if (path.empty()) return 0;
            const auto store = page->store;
            const auto revision = page->shown ? page->shown->revision : 0;
            Request(*page, [store, path, revision, id] {
                return id == kImport ? store->Import(path, revision) : store->Export(path);
            });
        } else if (page->shown && (id == kApply || (id >= kPreAll && id <= kPostInvert))) {
            auto rules = page->shown->rules; // 完整草稿基于已显示的真实修订。
            const auto revision = page->shown->revision;
            const auto store = page->store;
            if (id == kApply) {
                const Identity identity{Text(page->module), Text(page->function)};
                const bool pre = ::SendMessageW(page->pre, BM_GETCHECK, 0, 0) == BST_CHECKED;
                const bool post = ::SendMessageW(page->post, BM_GETCHECK, 0, 0) == BST_CHECKED;
                Request(*page, [store, rules = std::move(rules), revision, identity, pre, post]() mutable {
                    EditLightApiFilterRule(rules, identity.first, identity.second, true, pre);
                    EditLightApiFilterRule(rules, identity.first, identity.second, false, post);
                    return store->Save(std::move(rules), revision);
                });
            } else {
                std::vector<Identity> targets; // 请求时冻结全部可视函数，避免模块先翻转影响下一函数。
                for (const auto& row : page->list.rows()) {
                    const auto split = row.stableKey.find(L'\x1f');
                    if (split + 1 < row.stableKey.size()) targets.emplace_back(row.stableKey.substr(0, split), row.stableKey.substr(split + 1));
                }
                const bool pre = id == kPreAll || id == kPreInvert;
                const bool invert = id == kPreInvert || id == kPostInvert;
                const bool all = Text(page->search).empty() && !invert;
                Request(*page, [store, rules = std::move(rules), revision, targets = std::move(targets), pre, invert, all]() mutable {
                    if (all) (pre ? rules.pre : rules.post) = {}; // 无搜索的全选沿原入口清空该侧排除。
                    else for (const auto& identity : targets) {
                        const bool blocked = Rejected(pre ? rules.pre : rules.post, identity);
                        EditLightApiFilterRule(rules, identity.first, identity.second, pre, invert ? !blocked : false);
                    }
                    return store->Save(std::move(rules), revision);
                });
            }
        }
        return 0;
    }
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp); // 原虚拟表通知。
        LRESULT result = 0;
        if (page->list.handleNotify(*notice, result)) return result;
        if (notice->hwndFrom == page->list.hwnd() && notice->code == LVN_ITEMCHANGED) Selected(*page);
        break;
    }
    case Ui::kBeginNativeRetirementMessage: page->retiring = true; return 0;
    case Ui::kPollNativeRetirementMessage: return page->task->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage: page->retiring = false; return 0;
    case WM_ERASEBKGND: {
        RECT area{}; // 规则页显式不透明底色。
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case WM_DRAWITEM:
        if (const auto* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp)) Ui::DrawThemedButton(*item);
        return TRUE;
    case WM_NCDESTROY:
        page->task.reset();
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

HWND CreateApiMonitorLightFilterPage(HWND parent, const RECT& bounds) {
    WNDCLASSW type{}; // 惰性创建真实配置页，不创建任何捕获worker。
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"API Monitor筛选", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, nullptr);
}

} // namespace Ksword::Features::Monitor
