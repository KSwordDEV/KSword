// 进程集合页的业务模块：页面窗口过程、动作提交、刷新投影与状态行。
// 原生集合与 owner 只存在于会话工作线程；页面只提交按值冻结的请求。

#include "ProcessGroupPage.h"

#include "LightProcessGroupSession.h"
#include "ProcessGroupPageState.h"

#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/Theme.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <memory>
#include <string>
#include <vector>
#include <windowsx.h>

namespace Ksword::Features::BehaviorAnalysis {
namespace process_group_page {

constexpr wchar_t kPageClass[] = L"KswordARKLight.BehaviorAnalysisProcessGroup"; // 页根窗口类名。
constexpr UINT_PTR kDisplayTimer = 1; // 显示刷新计时器。
constexpr UINT kDisplayIntervalMs = 250; // 显示刷新间隔（只复制本地快照）。
constexpr wchar_t kNotAccepted[] = L"后台正在处理上一个操作，请稍候再试"; // 会话未受理时的提示。

std::vector<int> SelectedRows(HWND listView)
{
    // 多选与单选都按真实选中集合读取。
    std::vector<int> rows; // 选中行号。
    for (int row = ListView_GetNextItem(listView, -1, LVNI_SELECTED); row >= 0;
        row = ListView_GetNextItem(listView, row, LVNI_SELECTED)) {
        rows.push_back(row);
    }
    return rows;
}

namespace {

// 把字段分组拼成一份完整文本：复制、导出与“内容是否变化”判断共用。
// 调用：GroupsText(groups)；返回“【组】\n名称\t值”格式文本。
std::wstring GroupsText(const std::vector<Ui::FieldGroup>& groups)
{
    std::wstring text; // 输出文本。
    for (const auto& group : groups) {
        if (!group.title.empty()) text += L"【" + group.title + L"】\r\n";
        for (const auto& field : group.fields) {
            text += field.name + L"\t" + (field.copyValue.empty() ? field.value : field.copyValue) + L"\r\n";
        }
        text += L"\r\n";
    }
    return text;
}

// 把本页状态发布给浮动控制条：动作可用性与作用范围。
// 调用：PublishToolbar(page)；只发布，不提交原生动作。
void PublishToolbar(Page& page)
{
    if (!page.controlPort || !page.controlSource) return;
    LightNativeControlState state; // 发布给控制条的状态。
    const std::array controls{page.pauseAll, page.pauseSelected, page.continueAll, page.continueSelected, page.recover, page.close};
    const auto begin = static_cast<std::size_t>(LightNativeControlAction::PauseAll);
    for (std::size_t index = 0; index < controls.size(); ++index) {
        state.enabled[begin + index] = !page.retiring && ::IsWindowEnabled(controls[index]);
    }

    // 作用范围：成员数、已选数，以及每个成员的统一写法。
    const auto selected = SelectedRows(page.members);
    state.scope = L"进程集合 · 成员 " + std::to_wstring(page.shown.result.members.size()) +
        L" · 已选 " + std::to_wstring(selected.size());
    if (!page.configured) state.scope += L" · 尚未启动集合";
    for (const auto& member : page.shown.result.members) {
        state.scope += L"\r\n" + MemberIdentityText(page, member.target);
        for (const int row : selected) {
            if (row >= 0 && static_cast<std::size_t>(row) < page.rowTargets.size() &&
                page.rowTargets[static_cast<std::size_t>(row)] == member.target) {
                state.scope += L" · 已选";
                break;
            }
        }
    }
    page.controlPort->Publish(page.controlSource, std::move(state));
}

// 计算状态行：先报失败与进行中，再报下一步需要什么。
// 调用：UpdateStatusLine(page, ...)；只写状态行，不改控件可用性。
void UpdateStatusLine(Page& page, bool authorized, const std::vector<int>& selected)
{
    using Kind = Ui::ParameterStatusKind;
    Kind kind = Kind::Hint; // 状态类别。
    std::wstring text; // 状态文字。
    if (page.retiring) {
        kind = Kind::Blocked;
        text = L"页面正在关闭，集合动作已停用";
    } else if (page.sessionError != ERROR_SUCCESS) {
        kind = Kind::Blocked;
        text = L"后台会话未启动，请点页顶的“重试”";
    } else if (!page.inputError.empty()) {
        kind = Kind::Failure;
        text = page.inputError;
    } else if (page.shown.failed) {
        kind = Kind::Failure;
        text = page.shown.diagnostic.empty() ? std::wstring(L"后台操作失败，最近结果见下方详情") : page.shown.diagnostic;
    } else if (page.shown.busy || page.configuring) {
        kind = Kind::Running;
        text = page.configuring ? L"正在启动集合…" : L"正在处理…";
    } else if (!page.configured) {
        if (page.draft.empty()) {
            text = L"选择进程后点“加入集合”";
        } else if (!authorized) {
            kind = Kind::Blocked;
            text = L"勾选授权后才能启动集合";
        } else {
            text = L"点“启动集合”核对这些进程";
        }
    } else if (page.shown.closedClean) {
        text = L"集合已结束；点“准备新集合”重新选择进程";
    } else if (page.shown.closing) {
        kind = Kind::Blocked;
        text = L"集合尚未完全结束：可再次点“结束集合”或“恢复继续”";
    } else if (selected.empty()) {
        text = L"选择成员后可暂停所选、继续所选或读取内存";
    } else if (!::IsWindowEnabled(page.readMemory) && selected.size() == 1) {
        text = L"所选进程停下后才能读取内存";
    } else if (selected.size() > 1) {
        text = L"读取内存需要只选一个成员";
    } else {
        kind = Kind::Success;
        text = L"可以读取所选进程的内存";
    }
    Ui::SetParameterStatus(page.statusLine, kind, text);
}

// 把详情字段写入字段视图；内容不变时不重写，避免打断阅读与折叠状态。
// 调用：RefreshDetails(page)；无返回值。
void RefreshDetails(Page& page)
{
    auto groups = BuildDetailGroups(page); // 新的字段分组。
    const auto text = GroupsText(groups); // 判断变化与复制导出共用。
    if (text != page.detailText) {
        page.detailText = text;
        Ui::SetFieldListGroups(page.details, std::move(groups));
    }
}

} // namespace

void UpdateControls(Page& page)
{
    // 当前资格：后台状态、选中行与授权。
    const auto& result = page.shown.result;
    const auto selected = SelectedRows(page.members);
    const bool started = page.sessionError == ERROR_SUCCESS; // 后台会话是否已启动。
    const bool busy = page.shown.busy;
    const bool retiring = page.retiring;
    const bool editable = started && !page.configured && !page.configuring; // 启动后不替换集合身份。
    const bool authorized = ::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) == BST_CHECKED;
    std::size_t held = 0; // 已停下成员数。
    for (const auto& member : result.members) {
        if (member.stop) ++held;
    }
    const auto enable = [](HWND control, bool value) {
        if (::IsWindowEnabled(control) != static_cast<BOOL>(value)) ::EnableWindow(control, value);
    };

    // 草稿与参数：只在启动集合前可编辑。
    enable(page.picker, !retiring && editable);
    enable(page.addButton, !retiring && editable);
    enable(page.removeButton, !retiring && editable && !selected.empty());
    enable(page.authorized, !retiring && editable);
    enable(page.projectDirectory, !retiring && editable);
    enable(page.browseProject, !retiring && editable);
    enable(page.configureButton, !retiring && editable && !busy && !page.draft.empty() && authorized);

    // 控制组：后台状态未知或正在收尾时只保留恢复、刷新与结束。
    const bool ready = started && !retiring && !busy && page.configured && !page.shown.failed &&
        !page.shown.closing && !page.shown.closedClean;
    enable(page.pauseAll, ready && !result.members.empty());
    enable(page.pauseSelected, ready && !result.members.empty() && !selected.empty());
    enable(page.continueAll, ready && !result.members.empty() && held == result.members.size());
    enable(page.continueSelected, ready && !selected.empty() && std::all_of(selected.begin(), selected.end(), [&](int row) {
        return row >= 0 && static_cast<std::size_t>(row) < result.members.size() &&
            result.members[static_cast<std::size_t>(row)].stop.has_value();
    }));
    enable(page.refresh, started && !retiring && !busy && page.configured);
    const auto ticket = ::SendMessageW(page.history, CB_GETCURSEL, 0, 0); // 当前选中的操作记录。
    enable(page.recover, started && !retiring && !busy && page.configured && !page.shown.closedClean &&
        ticket >= 0 && static_cast<std::size_t>(ticket) < page.shown.history.size() &&
        page.shown.history[static_cast<std::size_t>(ticket)].action == group_native::ProcessGroupAction::Continue);
    enable(page.close, started && !retiring && !busy && page.configured && !page.shown.closedClean);
    enable(page.newCollection, started && !retiring && !busy && page.configured && page.shown.closedClean);

    // 证据组：读取只允许一个完整停下的成员；保存取最近一次读取，与当前选择无关。
    enable(page.readMemory, ready && selected.size() == 1 && [&] {
        const int row = selected.front();
        if (row < 0 || static_cast<std::size_t>(row) >= result.members.size()) return false;
        const auto& member = result.members[static_cast<std::size_t>(row)];
        return member.stop && member.control && member.control->group &&
            member.control->group->state == group_native::GroupState::HeldComplete;
    }());
    const auto& memory = page.shown.memory;
    enable(page.saveMemory, ready && !page.shown.memoryProject.sampleId.empty() &&
        !page.shown.memoryProject.archiveBlocked && memory && memory->snapshot && memory->snapshot->round &&
        !memory->snapshot->round->pages.empty());
    enable(page.copyDetails, !page.detailText.empty());
    enable(page.exportDetails, !page.detailText.empty());
    UpdateStatusLine(page, authorized, selected);
    PublishToolbar(page); // 选择变化同样发布，但从不提交原生控制或查询。
}

void Refresh(Page& page)
{
    // 只复制会话快照；会话未启动时保持默认空快照。
    if (page.sessionError == ERROR_SUCCESS) {
        page.shown = page.session.ReadStatus();
    }
    if (page.configuring && !page.shown.busy && (page.shown.failed ||
        page.shown.completedCommand == LightProcessGroupCommand::Configure)) {
        page.configuring = false; // 启动被拒也解开等待态，原身份须结束后再新建才替换。
    }
    if (page.shownRevision != page.shown.revision) {
        page.rebuilding = true; // 禁止程序更新列表时的同步通知读取半份行身份。
        RebuildMembers(page);
        RebuildHistory(page);
        page.rebuilding = false;
        page.shownRevision = page.shown.revision;
    }

    // 摘要与详情只在内容变化时重写。
    const auto summary = BuildSummaryText(page);
    if (summary != page.summaryText) {
        page.summaryText = summary;
        ::SetWindowTextW(page.summary, summary.c_str());
    }
    RefreshDetails(page);
    UpdateControls(page);
    if (!::IsWindowVisible(page.hwnd) && !page.shown.busy && (!page.configured || page.shown.closedClean)) {
        ::KillTimer(page.hwnd, kDisplayTimer); // 隐藏页结束后停止显示刷新，不遗留空闲轮询。
    }
}

namespace {

// 提交一个请求；未受理时在状态行说明原因。调用：Submit(page, request)；返回是否受理。
bool Submit(Page& page, LightProcessGroupRequest request)
{
    if (page.sessionError != ERROR_SUCCESS || !page.session.Submit(std::move(request))) {
        page.inputError = page.sessionError != ERROR_SUCCESS ? L"后台会话未启动，请点页顶的“重试”" : kNotAccepted;
        return false;
    }
    page.inputError.clear();
    return true;
}

// 加入草稿：从选进程控件取得 PID + 启动时间与名称路径；同一 PID 只加入一次。
void AddTarget(Page& page)
{
    Ui::ProcessPickerSelection selection; // 选中的进程。
    std::wstring error; // 解析失败原因。
    if (!Ui::ResolveProcessPickerSelection(page.picker, selection, &error)) {
        page.inputError = error.empty() ? std::wstring(L"请先选择一个进程") : error;
        page.parameters.Reveal(page.picker);
        ::SetFocus(page.picker);
        Refresh(page);
        return;
    }
    if (selection.creationTime100ns == 0) {
        page.inputError = L"读不到该进程的启动时间，无法锁定，请换一个进程";
        Refresh(page);
        return;
    }
    group_native::ProcessGroupTarget target; // 冻结的身份。
    target.pid = selection.processId;
    target.creationFileTime = selection.creationTime100ns;
    const auto duplicate = std::any_of(page.draft.begin(), page.draft.end(),
        [&](const group_native::ProcessGroupTarget& item) { return item.pid == target.pid; });
    if (duplicate) {
        page.inputError = L"该进程已在草稿中（PID " + std::to_wstring(target.pid) + L"）";
        Refresh(page);
        return;
    }

    // 记下名称与路径，成员表、确认框与详情都用它。
    page.draft.push_back(target);
    if (!FindLabel(page, target)) {
        page.labels.push_back({target, selection.imageName, selection.imagePath});
    }
    page.shownRevision = UINT64_MAX; // 草稿变化只刷新本地列表，不触发原生查询。
    page.inputError.clear();
    Refresh(page);
}

// 移除所选草稿；只在启动集合前生效。
void RemoveTarget(Page& page)
{
    const auto selected = SelectedRows(page.members);
    if (page.configured || selected.empty()) return;
    std::vector<group_native::ProcessGroupTarget> kept; // 保留的草稿。
    for (std::size_t index = 0; index < page.draft.size(); ++index) {
        const bool drop = std::any_of(selected.begin(), selected.end(),
            [&](int row) { return row == static_cast<int>(index); });
        if (!drop) kept.push_back(page.draft[index]);
    }
    page.draft = std::move(kept);
    page.shownRevision = UINT64_MAX;
    page.inputError.clear();
    Refresh(page);
}

// 启动集合：确认后冻结成员身份、授权与新项目文件夹；只核对身份，不暂停。
void ConfigureCollection(Page& page)
{
    if (page.configured || page.configuring || page.draft.empty()) return;
    if (::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) != BST_CHECKED) {
        page.inputError = L"请先勾选授权";
        ::SetFocus(page.authorized);
        Refresh(page);
        return;
    }
    if (!ConfirmConfigure(page)) return;
    LightProcessGroupRequest request; // 按值冻结的启动请求。
    request.command = LightProcessGroupCommand::Configure;
    request.targets = page.draft;
    request.authorized = true;
    request.newProjectDirectory = Ui::ReadControlText(page.projectDirectory); // worker 不借用控件。
    if (Submit(page, std::move(request))) {
        page.configuring = true;
        page.configured = true; // 提交即冻结草稿，被拒也不偷偷重新开放编辑。
        page.shownRevision = UINT64_MAX;
    }
    Refresh(page);
}

// 暂停：范围是全部成员或所选成员，身份在点击时冻结。
void PauseMembers(Page& page, const std::vector<group_native::ProcessGroupTarget>& targets)
{
    if (!page.configured || targets.empty()) return;
    LightProcessGroupRequest request; // 暂停请求。
    request.command = LightProcessGroupCommand::Pause;
    request.requestId = page.session.NextRequestId();
    request.targets = targets;
    Submit(page, std::move(request));
    Refresh(page);
}

// 继续：复制每个目标当前的完整断点令牌，缺一则整批不提交。
void ContinueMembers(Page& page, bool selectedOnly)
{
    if (!page.configured) return;
    const auto& members = page.shown.result.members;
    const auto rows = selectedOnly ? SelectedRows(page.members) : std::vector<int>();
    const std::size_t count = selectedOnly ? rows.size() : members.size();
    std::vector<group_native::ProcessGroupStop> stops; // 点击时复制的完整令牌。
    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t member = selectedOnly ? static_cast<std::size_t>(rows[index]) : index;
        if (member >= members.size() || !members[member].stop) {
            page.inputError = L"仍有成员没有停下，本次继续未提交";
            Refresh(page);
            return;
        }
        stops.push_back(*members[member].stop);
    }
    if (stops.empty()) return;
    LightProcessGroupRequest request; // 继续请求。
    request.command = LightProcessGroupCommand::Continue;
    request.requestId = page.session.NextRequestId();
    request.stops = std::move(stops);
    Submit(page, std::move(request));
    Refresh(page);
}

// 恢复继续：按所选“继续”记录的原编号再次提交。
void RecoverTicket(Page& page)
{
    const auto ticket = ::SendMessageW(page.history, CB_GETCURSEL, 0, 0);
    const auto& history = page.shown.history;
    if (ticket < 0 || static_cast<std::size_t>(ticket) >= history.size()) return;
    const auto& operation = history[static_cast<std::size_t>(ticket)];
    if (operation.action != group_native::ProcessGroupAction::Continue) {
        page.inputError = L"只能按“继续”记录恢复继续";
        Refresh(page);
        return;
    }
    LightProcessGroupRequest request; // 恢复请求。
    request.command = LightProcessGroupCommand::Recover;
    request.requestId = operation.requestId;
    Submit(page, std::move(request));
    Refresh(page);
}

// 结束集合：未确认结束时同一 owner 继续存活。
void CloseCollection(Page& page)
{
    if (!page.configured) return;
    page.session.Close();
    page.inputError.clear();
    Refresh(page);
}

// 冻结所选行对应的身份。调用：SelectionTargets(page)；返回所选成员身份。
std::vector<group_native::ProcessGroupTarget> SelectionTargets(const Page& page)
{
    std::vector<group_native::ProcessGroupTarget> targets; // 所选身份。
    for (const int row : SelectedRows(page.members)) {
        if (row >= 0 && static_cast<std::size_t>(row) < page.rowTargets.size()) {
            targets.push_back(page.rowTargets[static_cast<std::size_t>(row)]);
        }
    }
    return targets;
}

// 只读刷新：请求一次真实状态，不产生新的原生副作用。
void QueryMembers(Page& page)
{
    LightProcessGroupRequest request; // 刷新请求。
    request.command = LightProcessGroupCommand::Query;
    Submit(page, std::move(request));
    Refresh(page);
}

// 读取或保存内存：范围、完整令牌与原读取结果均在点击时冻结。
void MemoryAction(Page& page, bool save)
{
    LightProcessGroupRequest request; // 同会话唯一入队槽，不创建第二个控制器。
    if (save) {
        request.command = LightProcessGroupCommand::SaveMemory;
        request.memoryToSave = page.shown.memory;
    } else {
        const auto rows = SelectedRows(page.members); // 只允许一个停下的成员。
        if (rows.size() != 1 || rows.front() < 0 ||
            static_cast<std::size_t>(rows.front()) >= page.rowTargets.size()) return;

        // 先按“地址十六进制、长度十进制”解析，失败时聚焦出错的输入框。
        std::uint64_t base = 0; // 读取起点。
        std::uint64_t bytes = 0; // 读取长度。
        std::wstring error; // 中文错误。
        Ui::AddressParseOptions baseOptions; // 起点不允许为 0。
        baseOptions.fieldName = L"读取起点";
        Ui::CountParseOptions bytesOptions; // 长度至少 1 字节。
        bytesOptions.fieldName = L"读取长度";
        if (!Ui::ParseAddressText(Ui::ReadControlText(page.memoryBase), base, &error, baseOptions)) {
            page.inputError = error;
            page.parameters.Reveal(page.memoryBase);
            ::SetFocus(page.memoryBase);
            Refresh(page);
            return;
        }
        if (!Ui::ParseDecimalCount(Ui::ReadControlText(page.memoryBytes), bytes, &error, bytesOptions)) {
            page.inputError = error;
            page.parameters.Reveal(page.memoryBytes);
            ::SetFocus(page.memoryBytes);
            Refresh(page);
            return;
        }

        // 每次读取生成独立编号；共用解析器再核对一次停点与范围。
        std::string trackingEpoch; // 本次读取编号。
        if (!Ksword::BehaviorAnalysis::ProjectStorage::NewId(trackingEpoch)) {
            page.inputError = L"无法生成本次读取编号，读取未提交，请重试";
            Refresh(page);
            return;
        }
        group_native::ProcessMemorySnapshotRequest capture; // 纯值请求。
        LightMemoryInputRejection rejection; // 解析失败原因。
        if (!PrepareHeldMemoryRequest(page.shown.result, page.rowTargets[static_cast<std::size_t>(rows.front())],
            trackingEpoch, Ui::FormatAddress(base), std::to_wstring(bytes), capture, rejection)) {
            page.inputError = L"读取内存未提交：" + LightMemoryInputRejectionText(rejection);
            Refresh(page);
            return;
        }
        request.command = LightProcessGroupCommand::ReadMemory;
        request.memory = std::move(capture);
    }
    Submit(page, std::move(request));
    Refresh(page);
}

// 准备新集合：只开放下一轮草稿，不改旧采样与内存结果。
void NewCollection(Page& page)
{
    if (!page.shown.closedClean || page.shown.busy) return;
    page.configured = false;
    page.configuring = false;
    page.draft.clear();
    page.inputError.clear();
    page.shownRevision = UINT64_MAX;
    ::SendMessageW(page.authorized, BM_SETCHECK, BST_UNCHECKED, 0); // 新集合必须再次授权。
    Refresh(page);
}

// 启动后台会话；失败时在页顶消息条给出原因与“重试”。
// 调用：StartSession(page)；无返回值，结果写入 page.sessionError。
void StartSession(Page& page)
{
    page.sessionError = page.session.Start();
    if (page.sessionError == ERROR_SUCCESS) {
        Ui::HideMessageBar(page.messageBar);
        page.inputError.clear();
        return;
    }
    Ui::MessageBarContent message; // 失败原因 + 重试。
    message.level = Ui::MessageLevel::Error;
    message.text = L"进程集合后台会话未启动，暂时无法使用；可点“重试”（错误 " +
        std::to_wstring(page.sessionError) + L"）";
    message.actionCommandId = kRetrySession;
    message.actionText = L"重试";
    message.closable = false;
    Ui::ShowMessageBar(page.messageBar, message);
}

} // namespace

// 动作统一入口：页面按钮与浮动控制条都走这里；冻结范围后确认，确认期间范围变化则不提交。
void SubmitControl(Page& page, LightNativeControlAction action)
{
    // 冻结本次作用的身份、完整令牌与操作记录。
    const bool selectedOnly = action == LightNativeControlAction::PauseSelected ||
        action == LightNativeControlAction::ContinueSelected;
    const auto selected = selectedOnly ? SelectionTargets(page) : std::vector<group_native::ProcessGroupTarget>{};
    const auto targets = page.rowTargets; // 全集也冻结精确身份，不能在刷新后换成新集合。
    const auto frozenStops = [&] {
        std::vector<group_native::ProcessGroupStop> stops;
        for (const auto& member : page.shown.result.members) {
            if (selectedOnly && std::find(selected.begin(), selected.end(), member.target) == selected.end()) continue;
            if (member.stop) stops.push_back(*member.stop);
        }
        return stops;
    };
    const bool continuing = action == LightNativeControlAction::ContinueAll || action == LightNativeControlAction::ContinueSelected;
    const auto stops = continuing ? frozenStops() : std::vector<group_native::ProcessGroupStop>{};
    const auto currentTicket = [&]() -> std::string {
        const auto row = ::SendMessageW(page.history, CB_GETCURSEL, 0, 0);
        return row >= 0 && static_cast<std::size_t>(row) < page.shown.history.size()
            ? page.shown.history[static_cast<std::size_t>(row)].requestId : std::string{};
    };
    const auto ticket = action == LightNativeControlAction::Recover ? currentTicket() : std::string{};

    // 确认框列出本次作用的全部成员；取消则什么都不做。
    if (!ConfirmControl(page, action, selectedOnly ? selected : targets)) return;

    // 确认期间后台可能已更新；范围变化时不提交，避免把请求改成另一批成员。
    Refresh(page);
    if (page.retiring) return;
    if (targets != page.rowTargets || (selectedOnly && selected != SelectionTargets(page)) ||
        (continuing && stops != frozenStops()) ||
        (action == LightNativeControlAction::Recover && (ticket.empty() || ticket != currentTicket()))) {
        page.inputError = L"成员或操作记录在确认期间已变化，请重新确认后再执行";
        Refresh(page);
        return;
    }
    switch (action) {
    case LightNativeControlAction::PauseAll:
        if (::IsWindowEnabled(page.pauseAll)) PauseMembers(page, targets);
        break;
    case LightNativeControlAction::PauseSelected:
        if (::IsWindowEnabled(page.pauseSelected)) PauseMembers(page, selected);
        break;
    case LightNativeControlAction::ContinueAll:
        if (::IsWindowEnabled(page.continueAll)) ContinueMembers(page, false);
        break;
    case LightNativeControlAction::ContinueSelected:
        if (::IsWindowEnabled(page.continueSelected)) ContinueMembers(page, true);
        break;
    case LightNativeControlAction::Recover:
        if (::IsWindowEnabled(page.recover)) RecoverTicket(page);
        break;
    case LightNativeControlAction::CloseGroup:
        if (::IsWindowEnabled(page.close)) CloseCollection(page);
        break;
    default:
        break;
    }
}

// 明确键盘遍历顺序；参数焦点由共享正文揭示，列表保留自身箭头语义。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    auto& page = *reinterpret_cast<Page*>(data); // 子控件随页根销毁，不把引用交给后台。
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const std::array order{page.picker, page.addButton, page.removeButton, page.authorized,
            page.projectDirectory, page.browseProject, page.memoryBase, page.memoryBytes,
            page.configureButton, page.refresh, page.newCollection, page.close, page.pauseAll, page.pauseSelected,
            page.continueAll, page.continueSelected, page.recover, page.readMemory, page.saveMemory,
            page.members, page.history, page.copyDetails, page.exportDetails}; // 不依赖跨父级的原生 Z 序。
        int index = static_cast<int>(std::find(order.begin(), order.end(), hwnd) - order.begin());
        const int direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1; // Shift+Tab 反向。
        const int count = static_cast<int>(order.size());
        for (int step = 0; step < count; ++step) {
            index = (index + direction + count) % count;
            const HWND next = order[static_cast<std::size_t>(index)];
            if (::IsWindowEnabled(next) && ::IsWindowVisible(next)) {
                page.parameters.Reveal(next);
                ::SetFocus(next);
                break;
            }
        }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN) {
        wchar_t type[24]{}; // 只把按钮上的回车转成点击，不吞列表或编辑框输入。
        ::GetClassNameW(hwnd, type, 24);
        if (::lstrcmpiW(type, L"BUTTON") == 0 && !(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) {
            ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
    }
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

namespace {

// WM_COMMAND 处理：输入回显、选进程通知、按钮动作。
// 调用：HandleCommand(page, wp)；返回 true 表示已处理。
bool HandleCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp); // 控件编号。
    const int code = HIWORD(wp); // 通知码。
    if (id == kMemoryBase && code == EN_CHANGE) {
        Ui::AddressParseOptions options; // 起点回显。
        options.fieldName = L"读取起点";
        Ui::UpdateAddressEcho(page.memoryBase, page.memoryBaseEcho, options);
        return true;
    }
    if (id == kMemoryBytes && code == EN_CHANGE) {
        Ui::CountParseOptions options; // 长度回显。
        options.fieldName = L"读取长度";
        Ui::UpdateCountEcho(page.memoryBytes, page.memoryBytesEcho, options);
        return true;
    }
    if (id == kPicker && (code == Ui::kProcessPickerSelectionChanged || code == Ui::kProcessPickerListChanged)) {
        UpdateControls(page);
        return true;
    }
    if (id == kHelp && code == Ui::kParameterFoldToggled) {
        Layout(page);
        return true;
    }
    if (id == kMessageBar && code == Ui::kMessageBarVisibilityChanged) {
        Layout(page);
        return true;
    }
    if (id == kAuthorized && code == BN_CLICKED) {
        UpdateControls(page); // 勾选只影响按钮可用性，不提交原生动作。
        return true;
    }
    if (id == kHistory && code == CBN_SELCHANGE) {
        Refresh(page); // 选择记录只更新详情显示。
        return true;
    }
    if (code != BN_CLICKED || page.retiring) {
        return false;
    }

    // 按钮动作：高影响动作在 SubmitControl / ConfigureCollection 内确认。
    switch (id) {
    case kRetrySession:
        StartSession(page);
        Refresh(page);
        return true;
    case kAdd: AddTarget(page); return true;
    case kRemove: RemoveTarget(page); return true;
    case kBrowseProject: BrowseProjectFolder(page); return true;
    case kConfigure: ConfigureCollection(page); return true;
    case kPauseAll: SubmitControl(page, LightNativeControlAction::PauseAll); return true;
    case kPauseSelected: SubmitControl(page, LightNativeControlAction::PauseSelected); return true;
    case kContinueAll: SubmitControl(page, LightNativeControlAction::ContinueAll); return true;
    case kContinueSelected: SubmitControl(page, LightNativeControlAction::ContinueSelected); return true;
    case kRefresh: QueryMembers(page); return true;
    case kRecover: SubmitControl(page, LightNativeControlAction::Recover); return true;
    case kClose: SubmitControl(page, LightNativeControlAction::CloseGroup); return true;
    case kNewCollection: NewCollection(page); return true;
    case kReadMemory: MemoryAction(page, false); return true;
    case kSaveMemory: MemoryAction(page, true); return true;
    case kCopyDetails:
        if (!Ui::CopyTextToClipboard(page.hwnd, page.detailText, L"进程集合详情")) {
            page.inputError = L"复制失败，剪贴板可能被其它程序占用，请重试";
            Refresh(page);
        }
        return true;
    case kExportDetails: {
        std::wstring error; // 导出失败原因。
        const auto saved = Ui::SaveUtf8TextFileWithDialog(page.hwnd, L"process-group-details.txt",
            L"导出进程集合详情", L"文本文件 (*.txt)\0*.txt\0", L"txt", page.detailText, &error);
        if (saved == Ui::SaveTextFileResult::Failed) {
            page.inputError = L"导出失败：" + error;
            Refresh(page);
        }
        return true;
    }
    default:
        return false;
    }
}

LRESULT CALLBACK PageProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto owned = std::make_unique<Page>(); // 页面状态随窗口销毁。
        owned->hwnd = hwnd;
        const auto* port = static_cast<const std::shared_ptr<LightNativeControlPort>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (port) owned->controlPort = *port;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(owned.release()));
        return TRUE;
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        // 先建控件；后台会话启动失败时页内显示原因与“重试”，不让整页创建失败。
        if (!CreateControls(*page)) return -1;
        StartSession(*page);
        if (page->controlPort) {
            page->controlSource = std::make_shared<LightNativeControlSource>();
            page->controlSource->submit = [page](LightNativeControlAction action) { SubmitControl(*page, action); };
            page->controlPort->Bind(true, page->controlSource);
        }
        Ui::UpdateCountEcho(page->memoryBytes, page->memoryBytesEcho);
        Refresh(*page);
        Layout(*page);
        return 0;
    case WM_SIZE:
        Layout(*page);
        return 0;
    case WM_SHOWWINDOW:
        if (wp) {
            Refresh(*page);
            ::SetTimer(hwnd, kDisplayTimer, kDisplayIntervalMs, nullptr);
        } else if (!page->controlPort || !page->configured || page->shown.closedClean) {
            ::KillTimer(hwnd, kDisplayTimer); // 只停隐藏页的显示刷新，后台继续维护真实责任。
        }
        break;
    case WM_TIMER:
        if (wp == kDisplayTimer) {
            Refresh(*page); // 只复制本地快照，为控制条同步资格。
            return 0;
        }
        break;
    case WM_DRAWITEM:
        if (wp == kConfigure || wp == kClose) {
            Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
            return TRUE;
        }
        break;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        const auto dc = reinterpret_cast<HDC>(wp);
        auto& theme = Ui::AppTheme();
        if (const auto brush = Ui::PaintLabelBackground(dc, reinterpret_cast<HWND>(lp), theme.windowBrush(), theme.textColor)) {
            return brush;
        }
        ::SetTextColor(dc, theme.textColor);
        ::SetBkColor(dc, theme.panelColor);
        return reinterpret_cast<LRESULT>(theme.panelBrush());
    }
    case WM_COMMAND:
        if (HandleCommand(*page, wp)) return 0;
        break;
    case WM_CONTEXTMENU:
        if (reinterpret_cast<HWND>(wp) == page->members) {
            POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 屏幕坐标；键盘触发时为 -1。
            if (point.x == -1 && point.y == -1) {
                RECT rect{};
                ::GetWindowRect(page->members, &rect);
                point = {rect.left + Ui::Scale(24), rect.top + Ui::Scale(24)};
            }
            ShowMemberMenu(*page, point);
            return 0;
        }
        break;
    case WM_NOTIFY: {
        const auto* header = reinterpret_cast<const NMHDR*>(lp);
        if (header->idFrom == kMembers && header->code == LVN_ITEMCHANGED && !page->rebuilding) {
            RefreshDetails(*page);
            UpdateControls(*page);
            return 0;
        }
        break;
    }
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        page->session.BeginRetirement();
        Refresh(*page);
        return 0;
    case Ui::kPollNativeRetirementMessage:
        return page->session.Ready() ? 0 : 1; // 原生责任未结清时不允许页面消失。
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        page->session.CancelRetirement();
        Refresh(*page);
        return 0;
    case WM_DESTROY:
        if (page->controlSource) {
            page->controlSource->submit = {};
            page->controlPort->Unbind(true, page->controlSource);
            page->controlSource.reset();
        }
        return 0;
    case WM_NCDESTROY:
        ::KillTimer(hwnd, kDisplayTimer);
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        break;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace
} // namespace process_group_page

HWND CreateProcessGroupPage(HWND parent, const RECT& bounds)
{
    return CreateProcessGroupPage(parent, bounds, {});
}

HWND CreateProcessGroupPage(HWND parent, const RECT& bounds, const std::shared_ptr<LightNativeControlPort>& port)
{
    using namespace process_group_page; // 工厂只绑定自有业务页，不向外暴露内部状态。
    WNDCLASSW wc{};
    wc.lpfnWndProc = PageProc;
    wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = Ui::AppTheme().windowBrush();
    wc.lpszClassName = kPageClass;
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"进程集合",
        WS_CHILD | WS_CLIPCHILDREN, bounds.left, bounds.top,
        bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr,
        wc.hInstance, const_cast<std::shared_ptr<LightNativeControlPort>*>(&port));
}

} // namespace Ksword::Features::BehaviorAnalysis
