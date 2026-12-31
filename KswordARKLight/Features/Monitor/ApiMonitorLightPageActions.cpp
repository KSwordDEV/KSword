#include "ApiMonitorLightPageState.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/TextFindSupport.h"

#include <array>
#include <algorithm>
#include <cerrno>
#include <cwchar>
#include <windowsx.h>

namespace Ksword::Features::Monitor::api_light {
namespace {

// 两类结果都只显示互补精简列；完整信息仍由同一行文档和导出提供。
std::vector<Ui::ListViewColumn> Columns(bool coverage) {
    if (coverage) return {{0, 80, LVCFMT_LEFT, L"PID"}, {1, 170, LVCFMT_LEFT, L"模块"},
        {2, 240, LVCFMT_LEFT, L"函数"}, {3, 90, LVCFMT_LEFT, L"Hook 类型"},
        {4, 100, LVCFMT_LEFT, L"覆盖状态"}, {5, 360, LVCFMT_LEFT, L"安装详情"},
        {6, 140, LVCFMT_LEFT, L"快照状态"}};
    return {{0, 180, LVCFMT_LEFT, L"原时间戳100ns"}, {1, 80, LVCFMT_LEFT, L"PID"},
        {2, 80, LVCFMT_LEFT, L"TID"}, {3, 160, LVCFMT_LEFT, L"模块"},
        {4, 240, LVCFMT_LEFT, L"函数"}, {5, 100, LVCFMT_LEFT, L"原状态码"},
        {6, 420, LVCFMT_LEFT, L"原详情"}};
}

// 只序列化请求时冻结的可见行和全部字段，供后台文件任务使用。
std::wstring Document(const std::vector<Ui::ListViewColumn>& columns,
    const std::vector<Ui::VirtualListRow>& rows, const std::vector<std::size_t>& visible) {
    std::wstring text; // TSV完整文档，使用项目共享字段清洗规则。
    std::vector<std::wstring> titles;
    for (const auto& column : columns) titles.push_back(column.title);
    Ui::AppendTsvRow(text, titles, titles.size());
    for (const auto index : visible) {
        if (index < rows.size()) Ui::AppendTsvRow(text, rows[index].cells, titles.size());
    }
    return text;
}

// 页内文件操作不允许替换在途写入；操作结束只更改自身结果及明确的选项导入。
void FileOperation(Page& page, Ui::AsyncSnapshotTask<FileResult>::Work work, bool importing = false) {
    if (page.retiring || page.files->running()) return;
    if (importing) {
        for (const auto& option : page.options) ::EnableWindow(option.input, FALSE); // 载入期间不接受会被回投覆盖的新草稿。
        ::EnableWindow(page.fakeRules, FALSE);
    }
    page.files->request(std::move(work), [&page, importing](std::uint64_t, std::optional<FileResult>&& result, std::exception_ptr error) {
        if (importing) {
            for (const auto& option : page.options) ::EnableWindow(option.input, !page.retiring);
            ::EnableWindow(page.fakeRules, !page.retiring);
        }
        if (error || !result) {
            ::SetWindowTextW(page.status, L"文件操作失败；选项草稿和监控结果保留。");
            return;
        }
        if (result->imported) {
            for (const auto& option : page.options) {
                const auto found = result->options.find(option.key); // 只修改已有业务字段。
                if (found == result->options.end()) continue;
                if (option.boolean) ::SendMessageW(option.input, BM_SETCHECK, found->second == L"1" ? BST_CHECKED : BST_UNCHECKED, 0);
                else ::SetWindowTextW(option.input, found->second.c_str());
            }
        }
        ::SetWindowTextW(page.status, result->message.c_str());
    });
}

// UI只冻结原业务选项，控制器会生成自己的PID/pipe/session，禁止从INI借用身份。
std::map<std::wstring, std::wstring> Options(const Page& page) {
    std::map<std::wstring, std::wstring> result; // 完整待执行草稿。
    for (const auto& option : page.options) result[option.key] = option.boolean ?
        (::SendMessageW(option.input, BM_GETCHECK, 0, 0) == BST_CHECKED ? L"1" : L"0") : Text(option.input);
    return result;
}

// 整数草稿完整解析，拒绝空值、尾随垃圾和超出原采集器范围。
bool Number(HWND control, DWORD minimum, DWORD maximum, DWORD& result) {
    const auto text = Text(control); // 请求时捕获完整输入，不接受隐式负号。
    if (text.empty() || text.find_first_not_of(L"0123456789") != std::wstring::npos) return false;
    wchar_t* end = nullptr; // 原数值转换结束位置。
    errno = 0;
    const auto value = std::wcstoull(text.c_str(), &end, 10);
    if (errno || !end || *end || value < minimum || value > maximum) return false;
    result = static_cast<DWORD>(value);
    return true;
}
}

void SetColumns(Page& page) {
    Ui::ClearListViewColumns(page.list.hwnd());
    const auto columns = Columns(page.coverage); // 当前真实结果类型。
    page.list.addColumns(columns);
    const std::array eventA{0, 1, 3, 4}; // 概览保留时间、对象、模块及函数。
    const std::array eventB{1, 2, 4, 5, 6}; // 诊断侧保留线程、结果和详情。
    const std::array coverageA{0, 1, 2, 4}; // 实际覆盖概览。
    const std::array coverageB{0, 2, 3, 5, 6}; // Hook安装诊断及快照完整性。
    for (const auto& column : columns) {
        bool show = false; // A/B是互补列表，B不包含A的全部列。
        if (page.coverage) show = page.preset == 0 ? std::ranges::find(coverageA, column.index) != coverageA.end() : std::ranges::find(coverageB, column.index) != coverageB.end();
        else show = page.preset == 0 ? std::ranges::find(eventA, column.index) != eventA.end() : std::ranges::find(eventB, column.index) != eventB.end();
        ListView_SetColumnWidth(page.list.hwnd(), column.index, show ? Ui::Scale(column.width) : 0);
    }
    ::SetWindowTextW(page.detailActions[0], page.preset == 0 ? L"A ·" : L"A");
    ::SetWindowTextW(page.detailActions[1], page.preset == 1 ? L"B ·" : L"B");
    for (int index = 0; index < 2; ++index) {
        const auto button = page.detailActions[static_cast<std::size_t>(index)]; // 原owner-draw按钮保留主题绘制。
        ::SetWindowLongPtrW(button, GWLP_USERDATA, static_cast<LONG_PTR>(page.preset == index ? Ui::ButtonRole::Primary : Ui::ButtonRole::Default));
        ::InvalidateRect(button, nullptr, TRUE);
    }
}

void Refresh(Page& page) {
    const auto next = page.session.Read(); // 不执行系统查询，只消费原worker发布值。
    if (next && next != page.shown) {
        std::wstring selection; // 以同一原包稳定键恢复选择，不沿用列表位置。
        const auto selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED);
        if (selected >= 0 && static_cast<std::size_t>(selected) < page.list.visibleIndexes().size()) {
            const auto index = page.list.visibleIndexes()[static_cast<std::size_t>(selected)];
            if (index < page.list.rows().size()) selection = page.list.rows()[index].stableKey;
        }
        page.applyingProjection = true;
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        page.shown = next;
        page.list.setSharedRows(page.coverage ? next->coverage : next->events);
        page.list.setVisibleIndexes(page.coverage ? next->coverageVisible : next->visible);
        bool restored = false; // 淘汰或隐藏的原选择不自动指向另一事件，旧详情继续保留其来源。
        for (std::size_t position = 0; !selection.empty() && position < page.list.visibleIndexes().size(); ++position) {
            const auto index = page.list.visibleIndexes()[position];
            if (page.list.rows()[index].stableKey != selection) continue;
            ListView_SetItemState(page.list.hwnd(), static_cast<int>(position), LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            restored = true;
            break;
        }
        page.applyingProjection = false;
        ::SetWindowTextW(page.status, next->status.c_str());
        if (restored) SelectDetail(page);
        else if (selection.empty() && !next->active && !next->diagnostics.empty()) ::SetWindowTextW(page.detail, next->diagnostics.c_str());
    }
    const bool busy = page.session.Busy(); // 清退和显示投影完成前不覆盖结果。
    ::EnableWindow(page.actions[0], !busy && !page.files->running() && !page.retiring);
    ::EnableWindow(page.actions[1], page.session.Active() && !page.retiring);
    ::EnableWindow(page.actions[2], page.shown && !page.retiring);
    for (std::size_t index = 3; index < page.actions.size(); ++index)
        ::EnableWindow(page.actions[index], !page.files->running() && !page.retiring);
    const auto filters = ApiMonitorLightFilters()->Read(); // 原共享规则变更后触发一次显示刷新。
    if (filters->revision != page.filterRevision) {
        page.filterRevision = filters->revision;
        page.session.RequestProjection(Text(page.search));
    }
}

void SelectDetail(Page& page) {
    if (page.applyingProjection) return;
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED);
    if (!page.shown || selected < 0 || static_cast<std::size_t>(selected) >= page.list.visibleIndexes().size()) return;
    const auto index = page.list.visibleIndexes()[static_cast<std::size_t>(selected)]; // 原有界窗口的真实行索引。
    const auto& row = page.list.rows()[index];
    const auto columns = Columns(page.coverage);
    std::wstring detail = L"来源：" + row.stableKey + L"\r\n"; // 选中结果保持原会话/序号身份。
    for (std::size_t field = 0; field < columns.size() && field < row.cells.size(); ++field)
        detail += columns[field].title + L"：" + row.cells[field] + L"\r\n";
    if (!page.coverage && index < page.shown->packets.size()) {
        const auto& packet = page.shown->packets[index]; // 同快照原始协议字段，不查询现场对象。
        detail += L"session：" + std::to_wstring(packet.sessionIdentity) + L"\r\noperation：" + std::to_wstring(packet.operationId) +
            L"\r\ncategory：" + std::to_wstring(packet.category) + L"\r\neventKind：" + std::to_wstring(packet.eventKind) +
            L"\r\nresultKind：" + std::to_wstring(packet.resultKind) + L"\r\napiId：" + std::to_wstring(packet.apiId) +
            L"\r\nhookAddress/returnBits：" + std::to_wstring(packet.hookAddress) + L"\r\n";
    }
    ::SetWindowTextW(page.detail, detail.c_str());
}

void Command(Page& page, int id, int code) {
    if (id == kSearch && code == EN_CHANGE) {
        page.session.RequestProjection(Text(page.search));
        return;
    }
    if (code != BN_CLICKED || page.retiring) return;
    if (id == kEditFakeRules) {
        const auto owner = page.hwnd; // 模态期间页面可能由正常退出协议销毁，返回前核对真实实例。
        const auto expected = reinterpret_cast<LONG_PTR>(&page);
        for (const auto& option : page.options) {
            if (option.key != L"fake_success_rules") continue;
            auto rules = Text(option.input); // 编辑副本；取消不替换原业务草稿。
            try {
                ValidateLightApiFakeRules(rules);
            } catch (...) {
                ::SetWindowTextW(page.status, L"原Fake Success规则无效，请先修正六/七字段、整数或重复身份后再打开编辑器。");
                return;
            }
            const auto input = option.input;
            const bool accepted = EditFakeRules(owner, rules);
            if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
            if (accepted) ::SetWindowTextW(input, rules.c_str());
            break;
        }
    } else if (id == kStart) {
        ks::winapi_monitor::CaptureRequest request; // 本次显式操作冻结全部参数。
        if (!Number(page.pid, 5, MAXDWORD, request.pid) || request.pid == ::GetCurrentProcessId() ||
            !Number(page.duration, 100, 120000, request.durationMs) || Text(page.agent).empty()) {
            ::SetWindowTextW(page.status, L"请填写其它用户进程PID、100到120000毫秒及产品Agent路径。");
            return;
        }
        request.agentPath = Text(page.agent);
        request.useR0Injection = ::SendMessageW(page.r0, BM_GETCHECK, 0, 0) == BST_CHECKED;
        request.options = Options(page);
        request.autoChildren = request.options[L"auto_inject_child"] == L"1";
        request.options.erase(L"auto_inject_child"); // 子进程由原控制字段处理，不作为任意INI选项传入。
        const auto error = page.session.Start(std::move(request));
        if (error) ::SetWindowTextW(page.status, (L"采集未启动，Win32=" + std::to_wstring(error)).c_str());
        else {
            page.session.RequestProjection(Text(page.search));
            ::SetWindowTextW(page.status, L"正在核验目标、发布配置并启动Agent；修改参数只影响下一轮。");
        }
    } else if (id == kStop) {
        page.session.Stop();
        ::SetWindowTextW(page.status, L"已请求停止，等待原采集器排空和清退。");
    } else if (id == kClear) page.session.RequestProjection(Text(page.search), true);
    else if (id == kA || id == kB) {
        page.preset = id == kA ? 0 : 1;
        SetColumns(page);
    } else if (id == kCopyDetail) Ui::CopyTextToClipboard(page.hwnd, Text(page.detail), L"API Monitor详情");
    else if (id == kFindDetail) Ui::OpenTextFindSupport(page.detail);
    else if (id == kImportOptions || id == kExportOptions) {
        if (page.files->running()) return;
        const auto owner = page.hwnd; // 文件选择器会派发消息，返回时确认页面仍是同一实例。
        const auto expected = reinterpret_cast<LONG_PTR>(&page);
        const auto path = ChooseLightApiConfig(owner, id == kExportOptions, false);
        if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
        if (path.empty()) return;
        const auto options = Options(page); // 文件选择完成后冻结草稿。
        FileOperation(page, [path, options, id] {
            FileResult result;
            if (id == kImportOptions) {
                result.options = ImportLightApiOptions(path);
                result.imported = true;
                result.message = L"已载入原INI业务选项；开始采集时才执行。";
            } else {
                result.message = ExportLightApiOptions(path, options);
                if (result.message.empty()) result.message = L"已导出原monitor INI业务选项。";
            }
            return result;
        }, id == kImportOptions);
    } else if (id == kExportEvents && page.shown && !page.files->running()) {
        const auto rows = page.coverage ? page.shown->coverage : page.shown->events; // 失败诊断不能作为可导出的空结果。
        if (!rows) {
            ::SetWindowTextW(page.status, L"当前没有可导出的结果，请先开始采集。");
            return;
        }
        const auto visible = page.list.visibleIndexes(); // 与行快照同时冻结，选择器期间不混入下一批索引。
        const auto columns = Columns(page.coverage);
        const auto owner = page.hwnd;
        const auto expected = reinterpret_cast<LONG_PTR>(&page); // 返回后不借用已销毁或复用的页面。
        Ui::TextExportDestination destination; // UI只选择导出目的地。
        const auto chosen = Ui::ChooseTextExportDestination(owner, L"api-monitor.tsv", L"导出当前筛选结果",
            L"TSV (*.tsv)\0*.tsv\0", L"tsv", destination);
        if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
        if (chosen != Ui::SaveTextFileResult::Saved) return;
        FileOperation(page, [destination, rows, visible, columns] {
            FileResult result; // 真实序列化及落盘放入同一文件worker。
            std::wstring error;
            const auto saved = Ui::WriteUtf8TextToDestination(destination, Document(columns, *rows, visible), L"API Monitor结果", L"tsv", &error);
            result.message = saved == Ui::SaveTextFileResult::Saved ? L"已导出 " + std::to_wstring(visible.size()) + L" 行当前筛选结果的全部列。" : error;
            return result;
        });
    }
    Refresh(page);
}

void ContextMenu(Page& page, POINT point) {
    const auto owner = page.hwnd; // 原生菜单包含嵌套消息循环，关闭后必须验证业务页面身份。
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    const auto header = ListView_GetHeader(page.list.hwnd()); // 表头逐列显隐不冒充结果行菜单。
    RECT headerBounds{};
    ::GetWindowRect(header, &headerBounds);
    if (::PtInRect(&headerBounds, point)) {
        std::vector<Ui::PopupMenuItem> menu; // 系统原生菜单使用项目既有不透明主题入口。
        const auto columns = Columns(page.coverage);
        for (const auto& column : columns) menu.push_back({static_cast<UINT>(100 + column.index), column.title, false, true,
            ListView_GetColumnWidth(page.list.hwnd(), column.index) != 0});
        const auto chosen = Ui::ShowPopupMenuForCommand(page.hwnd, point, menu);
        if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
        if (chosen >= 100 && chosen < 100 + columns.size()) {
            const auto index = static_cast<int>(chosen - 100); // 明确原列索引。
            ListView_SetColumnWidth(page.list.hwnd(), index, ListView_GetColumnWidth(page.list.hwnd(), index) ? 0 : Ui::Scale(columns[index].width));
            page.preset = -1;
            ::SetWindowTextW(page.detailActions[0], L"A");
            ::SetWindowTextW(page.detailActions[1], L"B");
            for (std::size_t button = 0; button < 2; ++button) {
                ::SetWindowLongPtrW(page.detailActions[button], GWLP_USERDATA, static_cast<LONG_PTR>(Ui::ButtonRole::Default));
                ::InvalidateRect(page.detailActions[button], nullptr, TRUE);
            }
        }
        return;
    }
    POINT local = point; // 右键位置冻结为实际单元格，不借用旧选择。
    ::ScreenToClient(page.list.hwnd(), &local);
    LVHITTESTINFO hit{};
    hit.pt = local;
    const int selected = ListView_SubItemHitTest(page.list.hwnd(), &hit);
    if (selected < 0 || static_cast<std::size_t>(selected) >= page.list.visibleIndexes().size()) return;
    const auto index = page.list.visibleIndexes()[static_cast<std::size_t>(selected)];
    const auto row = page.list.rows()[index]; // 菜单开启前冻结行，不持有异步缓存引用。
    std::vector<Ui::PopupMenuItem> menu{{1, L"复制单元格"}, {2, L"复制整行"}};
    if (!page.coverage) {
        const bool canEdit = !page.retiring && !page.files->running(); // 在途保存或退出期间不接收另一配置写入。
        menu.push_back({3, L"后置隐藏函数", false, canEdit});
        menu.push_back({4, L"后置隐藏模块", false, canEdit});
        menu.push_back({5, L"前置拒收函数", false, canEdit});
        menu.push_back({6, L"前置拒收模块", false, canEdit});
    }
    const auto chosen = Ui::ShowPopupMenuForCommand(page.hwnd, point, menu);
    if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
    if (chosen == 1 && hit.iSubItem >= 0 && static_cast<std::size_t>(hit.iSubItem) < row.cells.size())
        Ui::CopyTextToClipboard(page.hwnd, row.cells[static_cast<std::size_t>(hit.iSubItem)], L"API Monitor单元格");
    else if (chosen == 2) {
        std::wstring text;
        Ui::AppendTsvRow(text, row.cells, row.cells.size());
        Ui::CopyTextToClipboard(page.hwnd, text, L"API Monitor整行");
    } else if (chosen >= 3 && chosen <= 6 && row.cells.size() > 4 && !page.retiring && !page.files->running()) {
        const auto store = ApiMonitorLightFilters();
        const auto snapshot = store->Read(); // 基于菜单动作时最新共享规则，不覆盖旧修订。
        FileOperation(page, [store, snapshot, row, chosen] {
            auto rules = snapshot->rules; // 原模块/函数编辑入口。
            EditLightApiFilterRule(rules, row.cells[3], chosen == 4 || chosen == 6 ? L"" : row.cells[4], chosen >= 5, true);
            FileResult result;
            result.message = store->Save(std::move(rules), snapshot->revision);
            if (result.message.empty()) result.message = L"规则已保存到原API筛选配置。";
            return result;
        });
    }
}

} // namespace Ksword::Features::Monitor::api_light
