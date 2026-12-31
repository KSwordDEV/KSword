#include "ExecutionGroupPageState.h"
#include "NativeSessionApiFields.h"
#include "ApiTransferPresentation.h"
#include "NativeExecutionPresentation.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/TimeFormat.h"
#include <algorithm>
#include <cwchar>

namespace Ksword::Features::BehaviorAnalysis::execution_group_page {
// 输入原成员回执，复用集合资格并限制未支持指令的写前推进；写后仍交原owner控制。
bool CanContinue(const execution_native::ExecutionGroupMember& member)
{
    const auto& binding = member.control.breakpoint; // 只读同一冻结回执的写事务，不能借用旧显示状态。
    return execution_native::OwnedExecutionGroup::CanContinueMember(member) &&
        !(binding && binding->imageWritePages && binding->imageWrite &&
            !binding->imageWrite->completed && !binding->imageWrite->advanceSupported);
}

// 输入原成员和指定步进模式，输出界面提交资格；写前仅允许已解码指令步入／步过。
bool CanStep(const execution_native::ExecutionGroupMember& member, execution_native::NativeStepMode mode)
{
    const auto& state = member.control; // 原事件身份由Matches验证，主动暂停不借用执行步进资格。
    const auto& binding = state.breakpoint; // 映像写阶段来自同一原owner绑定。
    return execution_native::OwnedExecutionGroup::Matches(state, state) && CanContinue(member) &&
        state.stopReason != execution_native::NativeStopReason::ManualPause &&
        !(binding && binding->imageWritePages && binding->imageWrite && !binding->imageWrite->completed &&
            mode == execution_native::NativeStepMode::Out);
}

namespace {
// 成员表全部列：A 组 = 进程名/PID/站点/状态，B 组 = 进程名/PID/映像路径/最近操作，其余列只能从表头右键勾选。
constexpr std::array<const wchar_t*, 11> kTitles{L"进程名", L"PID", L"站点", L"状态", L"映像路径",
    L"最近操作", L"启动时间", L"收尾确认", L"停止组", L"事件序号", L"系统错误码"};
constexpr std::array<bool, 11> kPresetA{true, true, true, true, false, false, false, false, false, false, false}; // A 组列。
constexpr std::array<bool, 11> kPresetB{true, true, false, false, true, true, false, false, false, false, false}; // B 组列。

std::wstring Hex(std::uint64_t value)
{
    wchar_t buffer[24]{};
    swprintf_s(buffer, L"0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

struct BatchEligibility {
    bool validPause = true;
    bool validContinue = true;
    bool needsPause = false;
    bool needsContinue = false;

    void Include(const execution_native::ExecutionGroupMember& member)
    {
        using Group = execution_native::OwnedExecutionGroup;
        validPause = Group::CanPauseMember(member) && validPause;
        validContinue = CanContinue(member) && validContinue;
        needsPause = needsPause || Group::MatchesPause(member.control, member.control);
        needsContinue = needsContinue || Group::Matches(member.control, member.control);
    }

    bool Pause() const { return validPause && needsPause; }
    bool Continue() const { return validContinue && needsContinue; }
};

// 一个成员本次操作的结论：先写结果短词，内部分类与阶段放括号里。
// 调用：OutcomeText(outcome)；返回如“已停下（already-held）”“完成”“失败（阶段，错误 5）”。
std::wstring OutcomeText(const execution_native::ExecutionGroupOutcome& outcome)
{
    const std::string_view disposition = outcome.disposition ? outcome.disposition : ""; // 内部分类。
    if (disposition == "already-held") return L"本来已停下，未重复暂停（already-held）";
    if (disposition == "already-running") return L"本来在运行，未重复继续（already-running）";
    if (!outcome.actionAttempted) return L"未执行（" + Widen(disposition) + L"）";
    const std::wstring stage = Widen(outcome.control.stage ? outcome.control.stage : ""); // 内部阶段。
    if (outcome.control.win32Error == 0) return stage.empty() ? std::wstring(L"完成") : L"完成（" + stage + L"）";
    return L"失败（" + stage + L"，错误 " + std::to_wstring(outcome.control.win32Error) + L"）";
}

// 成员在最近一次操作中的结论；没有操作时写“尚无操作”。
std::wstring MemberOutcomeText(const execution_native::ExecutionGroupResult& result,
    const execution_native::ExecutionGroupMember& member)
{
    if (!result.operation) return L"尚无操作";
    const auto& operation = *result.operation;
    const auto found = std::find_if(operation.outcomes.begin(), operation.outcomes.end(), [&](const auto& outcome) {
        return outcome.pid == member.site.pid && outcome.creationFileTime == member.site.creationFileTime;
    });
    if (found != operation.outcomes.end()) return OutcomeText(*found);
    return operation.admitted ? L"本次未作用于此成员" : L"整批核对未通过，未执行";
}

// 成员状态短词：等待模块、已停下（断点/主动暂停/单步）、运行中或内部阶段。
// 调用：MemberStateText(member)；返回给用户看的短词。
std::wstring MemberStateText(const execution_native::ExecutionGroupMember& member)
{
    const auto& state = member.control;
    if (state.breakpoint && state.breakpoint->waitingForModule) return L"等待模块加载";
    if (execution_native::OwnedExecutionGroup::Matches(state, state)) {
        return state.stopReason == execution_native::NativeStopReason::ManualPause ? L"已停下（主动暂停）" :
            state.stopReason == execution_native::NativeStopReason::NativeStep ? L"已停下（单步）" : L"已停下（断点命中）";
    }
    if (state.step && state.step->state == execution_native::NativeStepState::Running) return L"单步中";
    if (state.clean && !state.attached) return L"已结束";
    if (state.attached) return L"运行中";
    return L"未附加（" + Widen(state.stage ? state.stage : "") + L"）";
}

// 成员表一行的全部 11 列文字（按 kTitles 顺序）。
// 调用：Cells(page, result, member)；会查询并缓存进程名与路径。
std::array<std::wstring, 11> Cells(Page& page, const execution_native::ExecutionGroupResult& result,
    const execution_native::ExecutionGroupMember& member)
{
    const auto& state = member.control;
    const auto& label = ResolveProcessLabel(page, member.site.pid, member.site.creationFileTime); // 名称与路径。
    return {label.name.empty() ? std::wstring(L"未知进程") : label.name, std::to_wstring(member.site.pid),
        SiteText(member.site), MemberStateText(member),
        label.path.empty() ? std::wstring(L"未读到路径") : label.path, MemberOutcomeText(result, member),
        Ui::FormatFileTimeLocal(member.site.creationFileTime), state.clean ? L"已收尾" : L"未收尾",
        state.group ? Widen(state.group->groupId) : L"无",
        state.responsibility ? std::to_wstring(state.responsibility->event.serial) : L"无",
        std::to_wstring(state.win32Error)};
}

// 草稿行（尚未启动）的 11 列文字；状态写“未启动”。
// 调用：DraftCells(page, site)；会查询并缓存进程名与路径。
std::array<std::wstring, 11> DraftCells(Page& page, const execution_native::ExecutionGroupSite& site)
{
    const auto& label = ResolveProcessLabel(page, site.pid, site.creationFileTime); // 名称与路径。
    return {label.name.empty() ? std::wstring(L"未知进程") : label.name, std::to_wstring(site.pid), SiteText(site),
        L"未启动（下一轮）", label.path.empty() ? std::wstring(L"未读到路径") : label.path, L"尚无操作",
        Ui::FormatFileTimeLocal(site.creationFileTime), L"", L"", L"", L""};
}

void NativeText(std::wstring& text, const execution_native::NativeControlResult& state)
{
    text += L"\r\n原生阶段=" + Widen(state.stage ? state.stage : "") + L"  status=" + std::to_wstring(static_cast<int>(state.status)) +
        L"  Win32=" + std::to_wstring(state.win32Error) + L"  attached=" + std::to_wstring(state.attached) + L"  clean=" + std::to_wstring(state.clean);
    text += L"\r\nPID=" + std::to_wstring(state.pid) + L" creation=" + std::to_wstring(state.processCreationTime) +
        L" processInstance=" + Widen(state.processInstanceId);
    text += state.stopReason == execution_native::NativeStopReason::ManualPause ? L"\r\n停止原因=主动暂停（跳过命中条件，可继续，不可步进）" :
        state.stopReason == execution_native::NativeStopReason::NativeStep ? L"\r\n停止原因=原生步进" :
        state.stopReason == execution_native::NativeStopReason::Breakpoint ? L"\r\n停止原因=断点命中" : L"\r\n停止原因=无";
    if (state.responsibility) {
        const auto& stop = *state.responsibility;
        text += L"\r\nstopId=" + Widen(stop.stopId) + L" groupId=" + Widen(stop.groupId) +
            L" event=" + Widen(stop.event.backendInstanceId) + L"/" + std::to_wstring(stop.event.serial) +
            L" eventState=" + std::to_wstring(static_cast<int>(stop.state)) + L" origin=" + Widen(stop.actualEventThread.threadId);
    }
    if (state.group) {
        const auto& group = *state.group;
        text += L"\r\nsample=" + Widen(group.sampleId) + L" session=" + Widen(group.sessionId) + L" epoch=" + Widen(group.epoch) +
            L"\r\nstateRevision=" + std::to_wstring(group.stateRevision) + L" membershipRevision=" + std::to_wstring(group.membershipRevision) +
            L" membershipSHA256=" + Widen(group.membershipSha256) + L" historical=" + std::to_wstring(group.historical);
        for (const auto& member : group.members)
            text += L"\r\n  thread=" + Widen(member.threadId) + L" state=" + std::to_wstring(static_cast<int>(member.state)) +
                L" evidence=" + std::to_wstring(static_cast<int>(member.evidence)) + L" stop=" + (member.stopId ? Widen(*member.stopId) : L"无");
    }
    if (state.pending) {
        const auto& pending = *state.pending;
        text += L"\r\npending event=" + Widen(pending.event.backendInstanceId) + L"/" + std::to_wstring(pending.event.serial) +
            L" pid=" + std::to_wstring(pending.pid) + L" tid=" + std::to_wstring(pending.tid) +
            L" code=" + std::to_wstring(pending.eventCode) + L" indeterminate=" + std::to_wstring(pending.continuationIndeterminate);
    }
    for (const auto& thread : state.frozenThreads)
        text += L"\r\n冻结线程=" + Widen(thread.identity.threadId) + L" process=" + Widen(thread.identity.processInstanceId) +
            L" TID=" + std::to_wstring(thread.tid) + L" creation=" + std::to_wstring(thread.creationTime);
    if (state.breakpoint) {
        const auto& binding = *state.breakpoint;
        if (binding.imageWritePages)
        {
            text += L"\r\n绑定用途=映像页写";
            if (binding.imageWrite)
            {
                const auto& write = *binding.imageWrite; // 写前／写后字节只来自原owner快照，不重读目标。
                text += L"\r\n[映像写事务]";
                text += write.completed ? L" 写后字节已读取" : L" 写入之前";
                text += L"\r\nsequence=" + std::to_wstring(write.sequence) + L" instruction=" + Hex(write.instructionAddress) +
                    L" fault=" + Hex(write.faultAddress) + L" writeAddress=" + Hex(write.writeAddress);
                text += L"\r\nTID=" + std::to_wstring(write.tid) + L" creation=" + std::to_wstring(write.threadCreation) +
                    L" advanceSupported=" + std::to_wstring(write.advanceSupported) + L" decodeError=" + std::to_wstring(write.decodeError);
                const auto bytes = [](const std::vector<std::uint8_t>& values) // 输入冻结字节，输出原顺序十六进制文本。
                {
                    std::wstring result; // 空字节保持未取得，不用写前数据补充写后值。
                    for (const auto value : values)
                    {
                        wchar_t item[4]{}; // 每个实际字节固定两位，空格仅用于分隔。
                        swprintf_s(item, L"%02X", static_cast<unsigned>(value));
                        if (!result.empty()) result += L" ";
                        result += item;
                    }
                    return result.empty() ? std::wstring(L"尚未取得") : result;
                };
                text += L"\r\n写前字节=" + bytes(write.before);
                text += L"\r\n写后字节=" + (write.completed ? bytes(write.after) : std::wstring(L"尚未取得"));
            }
        }
        text += binding.waitingForModule ? L"\r\n等待模块加载；设点成功前没有执行覆盖。" : L""; // 与原实际绑定字段共用详情文档。
        text += L"\r\n实际绑定 request=" + Widen(binding.requestId) + L" state=" + std::to_wstring(static_cast<int>(binding.state)) +
            L" stage=" + Widen(binding.stage ? binding.stage : "") + L" Win32=" + std::to_wstring(binding.win32Error) +
            L"\r\nmoduleBase=" + Hex(binding.moduleBase) + L" address=" + Hex(binding.address) + L" RVA=" + Hex(binding.rva) +
            L" rangeBytes=" + std::to_wstring(binding.rangeBytes) + L" enrolledThreads=" + std::to_wstring(binding.enrolledThreads);
        // 实际散列只取原生control的成功核验值，不以用户输入或磁盘路径查询替代。
        text += L"\r\n实际装载文件 SHA256=" + (binding.imageSha256 ? Widen(*binding.imageSha256) : L"无实际测量值");
        std::uint64_t totalRangeBytes = 0;
        bool totalValid = true; // 汇总只在uint64可表示时显示，不能因解除页数额度而回绕。
        if (!binding.imageWritePages)
        {
            for (const auto& range : binding.executionRanges)
            {
                text += L"\r\n成功NX范围 base=" + Hex(range.base) + L" bytes=" + std::to_wstring(range.bytes) +
                    L" pages=" + std::to_wstring(range.bytes / 4096) + L" allocationBase=" + Hex(range.allocationBase);
                if (range.bytes > UINT64_MAX - totalRangeBytes)
                {
                    totalValid = false;
                }
                else
                {
                    totalRangeBytes += range.bytes;
                }
            }
            if (!binding.executionRanges.empty())
            {
                text += L"\r\n已纳入范围合计=" + (totalValid ? std::to_wstring(totalRangeBytes) + L" 字节 / " +
                    std::to_wstring(totalRangeBytes / 4096) + L" 页" : std::wstring(L"不可用")); // 与CLI/Qt相同，汇总实际成功目录。
            }
        }
    }
    if (state.executionRange) {
        const auto& range = *state.executionRange;
        const auto& stop = range.request.stop;
        text += L"\r\n追加NX范围回执 stage=" + Widen(range.stage ? range.stage : "") +
            L" Win32=" + std::to_wstring(range.win32Error) + L" added=" + std::to_wstring(range.added) +
            L" rollbackComplete=" + std::to_wstring(range.rollbackComplete) +
            L"\r\n请求范围 address=" + Hex(range.request.address) + L" bytes=" + std::to_wstring(range.request.bytes) +
            L"\r\n范围事务 request=" + Widen(stop.requestId) + L" group=" + Widen(stop.groupId) + L" stop=" + Widen(stop.stopId) +
            L"\r\n原事件=" + Widen(stop.event.backendInstanceId) + L"/" + std::to_wstring(stop.event.serial) +
            L" 请求状态修订=" + std::to_wstring(stop.expectedStateRevision) + L" 核验状态修订=" + std::to_wstring(range.stateRevision) +
            L"\r\n原owner sample=" + Widen(stop.owner.sampleId) + L" session=" + Widen(stop.owner.sessionId) +
            L" epoch=" + Widen(stop.owner.epoch) + L" backend=" + Widen(stop.owner.backendInstanceId);
    }
    if (state.breakpointHit) text += L"\r\n真实命中地址=" + Hex(state.breakpointHit->address);
    if (state.armedPause) {
        const auto& pause = *state.armedPause;
        text += L"\r\n主动暂停 request=" + Widen(pause.request.requestId) + L" state=" + std::to_wstring(static_cast<int>(pause.state)) +
            L" stage=" + Widen(pause.stage ? pause.stage : "") + L" Win32=" + std::to_wstring(pause.win32Error) +
            L" group=" + (pause.groupId ? Widen(*pause.groupId) : L"尚无停点组");
    }
    if (state.step) {
        const auto& step = *state.step;
        text += L"\r\n步进 stage=" + Widen(step.stage ? step.stage : "") + L" Win32=" + std::to_wstring(step.win32Error) +
            L" state=" + std::to_wstring(static_cast<int>(step.state)) + L" restored=" + std::to_wstring(step.resourcesRestored) +
            L"\r\nstep request=" + Widen(step.request.release.requestId) + L" backend=" + Widen(step.request.release.owner.backendInstanceId) +
            L" event=" + std::to_wstring(step.request.release.event.serial) + L" thread=" + Widen(step.request.thread.threadId) +
            L" startIP=" + Hex(step.startIp) + L" startSP=" + Hex(step.startSp);
    }
    if (state.registers) {
        // 成员详情直接消费共用冻结字段目录；不再只投影三个寄存器。
        for (const auto& field : execution_native::NativeStopRegisterFields) {
            std::wstring label(field.name, field.name + std::char_traits<char>::length(field.name));
            for (auto& character : label) {
                if (character >= L'a' && character <= L'z') character -= L'a' - L'A';
            }
            text += L"\r\n" + label + L"=" + Hex((*state.registers).*(field.value));
        }
    }
    text += NativeStopStackDetails(state.stack); // 原集合成员及每笔动作回执均显示各自快照，不按当前选区重查目标。
    if (state.releaseRequestId) text += L"\r\ncontinue request=" + Widen(*state.releaseRequestId);
    if (state.firstRecoveryFailure) text += L"\r\n首次未决恢复=" + Widen(state.firstRecoveryFailure->stage ? state.firstRecoveryFailure->stage : "") +
        L" Win32=" + std::to_wstring(state.firstRecoveryFailure->win32Error);
}
}

std::wstring InputText(HWND control)
{
    const int length = ::GetWindowTextLengthW(control);
    std::wstring value(static_cast<std::size_t>(length) + 1, L'\0');
    const int read = ::GetWindowTextW(control, value.data(), length + 1);
    value.resize(static_cast<std::size_t>((std::max)(0, read)));
    return value;
}

std::wstring Widen(std::string_view text)
{
    if (text.empty()) return {};
    const int count = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!count) return L"[无效UTF-8]";
    std::wstring value(count, L'\0');
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), value.data(), count);
    return value;
}

// 输入冻结站点，返回列表和草稿选择器的紧凑文本；期望散列不是原生测量结果。
std::wstring SiteText(const execution_native::ExecutionGroupSite& site)
{
    if (site.imageWritePages)
    {
        return L"映像页写 " + Hex(site.address) + L" · " + std::to_wstring(site.rangeBytes) + L" 字节"; // 列表不能把写范围标成执行。
    }
    if (site.address) return L"私有地址 " + Hex(site.address) + (site.rangeBytes ? L" · 执行范围 " + std::to_wstring(site.rangeBytes) + L" 字节" : L" · 单地址");
    // 模块站点只显示文件名 + 偏移或导出名；完整路径在“映像路径”列与详情里。
    const auto slash = site.modulePath.find_last_of(L"\\/"); // 文件名起点。
    const std::wstring file = slash == std::wstring::npos ? site.modulePath : site.modulePath.substr(slash + 1);
    auto text = file + (site.rva ? L" + " + Hex(*site.rva) : L" ! " + Widen(site.exactExport));
    if (site.imageSha256)
    {
        text += L" · 限定散列 " + Widen(site.imageSha256->substr(0, 12)) + L"…"; // 列表简写，完整值在技术信息。
    }
    return text;
}

std::wstring GroupStateText(execution_native::ExecutionGroupState state)
{
    using State = execution_native::ExecutionGroupState;
    switch (state) {
    case State::Idle: return L"未启动";
    case State::Active: return L"运行中";
    case State::HeldPartial: return L"部分成员已停下";
    case State::HeldComplete: return L"全部成员已停下";
    case State::PartialFailure: return L"部分成员失败，其余仍在运行";
    case State::RecoveryRequired: return L"需要恢复后才能结束";
    case State::Closing: return L"正在收尾";
    case State::Closed: return L"已结束";
    }
    return L"未知状态";
}

std::vector<int> SelectedRows(const Page& page)
{
    // 只返回成员行；成员行在前、草稿行在后，下标不超过成员数。
    std::vector<int> rows; // 所选成员行号。
    for (int row = ListView_GetNextItem(page.members, -1, LVNI_SELECTED); row >= 0;
        row = ListView_GetNextItem(page.members, row, LVNI_SELECTED))
        if (static_cast<std::size_t>(row) < page.shown.result.members.size()) rows.push_back(row);
    return rows;
}

std::vector<std::size_t> SelectedDraftRows(const Page& page)
{
    // 草稿行排在成员行之后；返回它们在 page.sites 中的下标。
    std::vector<std::size_t> drafts; // 所选草稿下标。
    const std::size_t memberCount = page.shown.result.members.size(); // 成员行数。
    for (int row = ListView_GetNextItem(page.members, -1, LVNI_SELECTED); row >= 0;
        row = ListView_GetNextItem(page.members, row, LVNI_SELECTED)) {
        const auto index = static_cast<std::size_t>(row);
        if (index >= memberCount && index - memberCount < page.sites.size()) drafts.push_back(index - memberCount);
    }
    return drafts;
}

void RebuildColumns(Page& page)
{
    // 按 visibleColumns 重建表头；行内容在下次 Refresh 时重填。
    Ui::ScopedListViewRedrawLock lock(page.members);
    Ui::ClearListViewColumns(page.members);
    page.columns.clear();
    page.displayedRows.clear();
    for (std::size_t i = 0; i < page.visibleColumns.size(); ++i) {
        if (!page.visibleColumns[i]) continue;
        const int width = i == 2 || i == 4 ? 260 : i == 1 ? 64 : i == 5 ? 200 : 130; // 站点与路径更宽。
        Ui::AddListViewColumn(page.members, {static_cast<int>(page.columns.size()), Ui::Scale(width),
            i == 1 ? LVCFMT_RIGHT : LVCFMT_LEFT, kTitles[i]});
        page.columns.push_back(static_cast<int>(i));
    }
}

void ApplyColumnPreset(Page& page, ColumnPreset preset)
{
    // A/B 预设直接替换可见列；自定义只记状态，按钮都不着色。
    page.preset_ = preset;
    if (preset == ColumnPreset::A) page.visibleColumns = kPresetA;
    if (preset == ColumnPreset::B) page.visibleColumns = kPresetB;
    ::InvalidateRect(page.columnA, nullptr, TRUE);
    ::InvalidateRect(page.columnB, nullptr, TRUE);
    RebuildColumns(page);
}

void HeaderMenu(Page& page, POINT point)
{
    // 表头右键逐列勾选；进程名列固定显示。
    std::vector<Ui::PopupMenuItem> items; // 每列一项。
    for (std::size_t i = 0; i < kTitles.size(); ++i)
        items.push_back(Ui::MakeMenuItem(static_cast<UINT>(59000 + i), kTitles[i], i != 0, L"始终显示"));
    for (std::size_t i = 0; i < kTitles.size(); ++i) items[i].checked = page.visibleColumns[i];
    const auto selected = Ui::ShowPopupMenuForCommand(page.hwnd, point, items);
    if (selected > 59000 && selected < 59000 + kTitles.size()) {
        const auto index = selected - 59000;
        page.visibleColumns[index] = !page.visibleColumns[index];
        page.preset_ = page.visibleColumns == kPresetA ? ColumnPreset::A :
            page.visibleColumns == kPresetB ? ColumnPreset::B : ColumnPreset::Custom;
        ::InvalidateRect(page.columnA, nullptr, TRUE);
        ::InvalidateRect(page.columnB, nullptr, TRUE);
        RebuildColumns(page);
        Refresh(page);
    }
}

void RefreshText(Page& page)
{
    // 技术信息正文：集合身份、归档、联停、API 与内存读取的完整字段；摘要在字段视图里。
    const auto& result = page.shown.result;
    std::wstring text = L"执行组 ID=" + Widen(result.collectionId) + L"\r\n刷新于 " +
        Ui::FormatFileTimeLocal(page.shown.observedFileTime) + L"（各成员分别读取，不是同一时刻）\r\n状态=" +
        GroupStateText(result.state) + L"  已收尾=" + (result.clean ? L"是" : L"否");
    if (page.shown.archive.configured || !page.shown.archive.setup)
    {
        // 规范 JSON 同时供 CLI 与 Qt 字段文档使用；Light 复制/导出只消费这一份完整正文。
        const auto archive = Ksword::BehaviorAnalysis::DescribeExecutionGroupArchive(page.shown.archive);
        text += L"\r\n\r\n[保存记录]\r\n" + Widen(Ksword::Evidence::WriteJson(archive));
    }
    text += L"\r\n命中后暂停其他成员=" + std::wstring(result.holdPeersOnHit ? L"已启用" : L"未启用");
    if (result.peerHold)
    {
        const auto& hold = *result.peerHold; // 原触发者与每项初始暂停结果；当前是否停下仍读成员状态。
        text += L"\r\n\r\n[最近一次命中联停]\r\n触发成员后端=" + Widen(hold.triggerOwner.backendInstanceId) +
            L"\r\n触发事件=" + Widen(hold.triggerEvent.backendInstanceId) + L"/" + std::to_wstring(hold.triggerEvent.serial);
        for (const auto& outcome : hold.outcomes)
        {
            text += L"\r\n成员=" + ProcessIdentityText(page, outcome.pid, outcome.creationFileTime) +
                L" 分类=" + Widen(outcome.disposition) + L" 实际调用=" + (outcome.actionAttempted ? L"是" : L"否");
            NativeText(text, outcome.control); // 保留每项原生错误与暂停责任，不以第一项代表全集。
        }
    }
    if (page.shown.archive.api)
    {
        text += FormatLightNativeSessionApi(*page.shown.archive.api); // 沿用现有来源/覆盖/归档字段。
        text += L"\r\nAPI 目标成员后端=" + Widen(page.shown.archive.apiOwner.backendInstanceId);
        text += L"\r\n[API 采集前的成员状态]";
        NativeText(text, page.shown.archive.apiBefore);
        text += L"\r\n[API 采集后的成员状态]";
        NativeText(text, page.shown.archive.apiAfter); // 后置读取缺失保持空值，不以旧状态冒充。
    }
    if (page.shown.archive.memory.capture || page.shown.archive.memory.receipt)
    {
        text += L"\r\n[内存读取与保存]\r\n" + Widen(Ksword::Evidence::WriteJson(
            Ksword::BehaviorAnalysis::DescribeExecutionGroupMemory(page.shown.archive.memory)));
    }
    if (page.shown.apiStartup)
    {
        text += FormatLightNativeSessionApiProgress(*page.shown.apiStartup);
    }
    if (page.shown.apiCheckpoint && page.shown.apiRules)
    {
        text += FormatLightNativeSessionApiCheckpoint(*page.shown.apiCheckpoint, *page.shown.apiRules);
    }

    // 显示方式：0 = 摘要（字段视图）、1 = 所选成员技术信息、2 = 最近操作结果。
    const auto mode = ::SendMessageW(page.textMode, CB_GETCURSEL, 0, 0);
    if (mode != 2) {
        // 所选草稿：保存的站点与证据来源，编辑表单不会改写这里。
        for (const auto draftIndex : SelectedDraftRows(page))
        {
            const auto& site = page.sites[draftIndex];
            text += L"\r\n\r\n草稿 " + ProcessIdentityText(page, site.pid, site.creationFileTime) +
                L"\r\n站点=" + SiteText(site) +
                L"\r\n限定映像 SHA256=" + (site.imageSha256 ? Widen(*site.imageSha256) : L"未指定");
            text += L"\r\n断点定义 ID=" + Widen(site.definitionId);
            for (const auto& origin : page.evidenceDrafts)
            {
                if (site.pid == origin.pid && site.creationFileTime == origin.creationFileTime &&
                    !site.imageWritePages && site.address == origin.address && site.rangeBytes == origin.rangeBytes)
                {
                    text += L"\r\n[草稿来源]\r\n项目 ID=" + Widen(origin.projectId) +
                        L"\r\n采样 ID=" + Widen(origin.sampleId) + L"\r\n采样数据段=" + std::to_wstring(origin.nativeOrdinal) +
                        L"\r\nSHA256=" + Widen(origin.nativeSha256);
                }
            }
        }
        if (page.shown.apiTransfers)
        {
            text += ApiTransferProgress(*page.shown.apiTransfers);
        }

        // 所选成员：冻结站点、条件统计与完整原生字段。
        const auto selected = SelectedRows(page);
        if (selected.empty() && SelectedDraftRows(page).empty()) text += L"\r\n选择成员查看完整字段。";
        for (const auto index : selected) {
            const auto& member = result.members[static_cast<std::size_t>(index)];
            text += L"\r\n\r\n成员 " + ProcessIdentityText(page, member.site.pid, member.site.creationFileTime) +
                L"\r\n站点=" + SiteText(member.site) + L"\r\n命中条件=" + member.site.conditionSource +
                L"\r\n后端 采样=" + Widen(member.owner.sampleId) + L" 会话=" + Widen(member.owner.sessionId) +
                L" 代次=" + Widen(member.owner.epoch) + L" 实例=" + Widen(member.owner.backendInstanceId) +
                L"\r\n首次附加已受理=" + (member.attachAccepted ? L"是" : L"否") + L" 条件 真/假/未知=" +
                std::to_wstring(member.condition.trueCount) + L"/" + std::to_wstring(member.condition.falseCount) + L"/" +
                std::to_wstring(member.condition.unknownCount);
            text += L"\r\n最近操作=" + MemberOutcomeText(result, member);
            text += L"\r\n限定映像 SHA256=" + (member.site.imageSha256 ? Widen(*member.site.imageSha256) : L"未指定");
            text += L"\r\n已核对断点定义 ID=" + Widen(member.site.definitionId);
            if (member.condition.last) {
                const auto& last = *member.condition.last; // 条件统计独立于最近控制动作。
                text += L"\r\n最近条件 事件=" + std::to_wstring(last.event.serial) + L" 停止组=" + Widen(last.groupId) +
                    L" 修订=" + std::to_wstring(last.stateRevision) + L" 释放错误=" + std::to_wstring(last.releaseError);
                text += last.evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::True ? L"\r\n最近条件结论：真" :
                    last.evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::False ? L"\r\n最近条件结论：假" :
                    L"\r\n最近条件结论：未知";
                if (last.evaluation.fault != Ksword::BehaviorAnalysis::Rules::EvaluationFault::None) {
                    text += L"\r\n条件求值故障=" + Widen(Ksword::BehaviorAnalysis::Rules::EvaluationFaultId(last.evaluation.fault));
                }
                // 三值与释放分别显示；未知保留，自动继续成功和未确认不能互相替代。
                if (last.failureStage) {
                    text += L"\r\n自动继续未确认=" + Widen(last.failureStage) + L" 错误 " + std::to_wstring(last.releaseError);
                } else if (last.release == execution_native::ReleaseResult::Continued) {
                    text += L"\r\n已自动继续";
                }
            }
            NativeText(text, member.control);
        }
    } else if (result.operation) {
        // 最近一次操作：每个成员的结果与当时状态。
        const auto& operation = *result.operation;
        text += L"\r\n\r\n最近操作（刷新不会替换）动作码=" + std::to_wstring(static_cast<int>(operation.action)) +
            L" 已受理=" + (operation.admitted ? L"是" : L"否") + L"\r\n阶段=" + Widen(operation.stage ? operation.stage : "") +
            L" 错误 " + std::to_wstring(operation.win32Error) + L"\r\n操作时间 " + Ui::FormatFileTimeLocal(page.shown.operationFileTime);
        for (const auto& outcome : operation.outcomes) {
            text += L"\r\n\r\n成员 " + ProcessIdentityText(page, outcome.pid, outcome.creationFileTime) +
                L"\r\n结果=" + OutcomeText(outcome);
            if (!outcome.actionAttempted)
                text += L"\r\n以下为当时读取的状态；本成员没有执行新的暂停或继续。";
            NativeText(text, outcome.control);
        }
    } else text += L"\r\n尚无操作结果。";

    // 内容变化时才重写，保留选区与滚动位置。
    if (text != page.document) {
        DWORD selectionStart = 0, selectionEnd = 0;
        ::SendMessageW(page.text, EM_GETSEL, reinterpret_cast<WPARAM>(&selectionStart), reinterpret_cast<LPARAM>(&selectionEnd));
        const auto firstLine = ::SendMessageW(page.text, EM_GETFIRSTVISIBLELINE, 0, 0);
        page.document = std::move(text);
        ::SetWindowTextW(page.text, page.document.c_str());
        ::SendMessageW(page.text, EM_SETSEL, selectionStart, selectionEnd);
        ::SendMessageW(page.text, EM_LINESCROLL, 0, firstLine - ::SendMessageW(page.text, EM_GETFIRSTVISIBLELINE, 0, 0));
    }
    RefreshSummary(page);
}

void Refresh(Page& page)
{
    // 记下所选与焦点行的身份（成员与草稿分开），重建后按身份恢复。
    const auto selected = SelectedRows(page);
    const auto selectedDrafts = SelectedDraftRows(page);
    std::vector<std::pair<std::uint32_t, std::uint64_t>> identities; // 所选成员身份。
    for (const auto row : selected) {
        const auto& site = page.shown.result.members[static_cast<std::size_t>(row)].site;
        identities.emplace_back(site.pid, site.creationFileTime);
    }
    std::vector<std::pair<std::uint32_t, std::uint64_t>> draftIdentities; // 所选草稿身份。
    for (const auto index : selectedDrafts) {
        draftIdentities.emplace_back(page.sites[index].pid, page.sites[index].creationFileTime);
    }
    page.shown = page.session.ReadStatus(); // 只复制 worker 快照，不查询系统或原生 owner。

    // 成员行在前、草稿行（未启动）在后。
    std::vector<std::vector<std::wstring>> nextRows; // 新的表格行。
    for (const auto& member : page.shown.result.members) {
        const auto cells = Cells(page, page.shown.result, member);
        std::vector<std::wstring> visible;
        for (const auto column : page.columns) visible.push_back(cells[static_cast<std::size_t>(column)]);
        nextRows.push_back(std::move(visible));
    }
    for (const auto& site : page.sites) {
        const auto cells = DraftCells(page, site);
        std::vector<std::wstring> visible;
        for (const auto column : page.columns) visible.push_back(cells[static_cast<std::size_t>(column)]);
        nextRows.push_back(std::move(visible));
    }
    if (nextRows != page.displayedRows) {
        page.publishing = true;
        Ui::ScopedListViewRedrawLock lock(page.members);
        Ui::ClearListViewRows(page.members);
        int row = 0;
        for (const auto& member : page.shown.result.members) {
            Ui::InsertListViewTextRow(page.members, nextRows[static_cast<std::size_t>(row)]);
            if (std::find(identities.begin(), identities.end(), std::pair{member.site.pid, member.site.creationFileTime}) != identities.end())
                ListView_SetItemState(page.members, row, LVIS_SELECTED, LVIS_SELECTED);
            ++row;
        }
        for (const auto& site : page.sites) {
            Ui::InsertListViewTextRow(page.members, nextRows[static_cast<std::size_t>(row)]);
            if (std::find(draftIdentities.begin(), draftIdentities.end(), std::pair{site.pid, site.creationFileTime}) != draftIdentities.end())
                ListView_SetItemState(page.members, row, LVIS_SELECTED, LVIS_SELECTED);
            ++row;
        }
        page.displayedRows = std::move(nextRows);
        page.publishing = false;
    }

    // 停下后预填读取起点：只在读取起点为空、单选成员且有命中地址时填写一次。
    const auto rows = SelectedRows(page);
    const auto* state = rows.size() == 1 ? &page.shown.result.members[static_cast<std::size_t>(rows.front())].control : nullptr;
    if (state && state->breakpointHit && InputText(page.memoryInputs[0]).empty()) {
        ::SetWindowTextW(page.memoryInputs[0], Ui::FormatAddress(state->breakpointHit->address).c_str());
    }

    // 资格：后台状态、所选成员、授权与保存位置。
    const bool ready = page.shown.active && !page.shown.busy && !page.retiring;
    const bool controls = ready && !page.shown.closing;
    const bool authorized = ::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool autoSave = ::SendMessageW(page.autoSaveExecution, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool openProject = ::SendMessageW(page.openProject, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool archiveReady = !(autoSave || openProject) || !InputText(page.projectDirectory).empty();
    BatchEligibility all, subset;
    for (const auto& member : page.shown.result.members) all.Include(member);
    for (const auto row : rows) subset.Include(page.shown.result.members[static_cast<std::size_t>(row)]);
    ::EnableWindow(page.start, controls && page.shown.canStart && archiveReady && !page.sites.empty() && authorized);
    ::EnableWindow(page.appendMembers, controls && execution_native::OwnedExecutionGroup::CanAppendMembers(page.shown.result) && authorized);
    ::EnableWindow(page.projectDirectory, controls && page.shown.canStart); // 运行中不跟随路径草稿变化。
    ::EnableWindow(page.openProject, controls && page.shown.canStart);
    ::EnableWindow(page.useProject, controls && page.shown.canStart);
    ::EnableWindow(page.holdPeersOnHit, controls && page.shown.canStart); // 运行中只显示启动时锁定的策略。
    ::EnableWindow(page.autoSaveExecution, controls && page.shown.canStart);
    ::EnableWindow(page.query, !page.retiring && (!page.shown.active || (ready && !page.shown.canStart)));
    const auto queryTitle = page.shown.active ? L"刷新状态" : L"重试后台会话";
    if (InputText(page.query) != queryTitle) ::SetWindowTextW(page.query, queryTitle);
    ::EnableWindow(page.continueAll, controls && all.Continue());
    ::EnableWindow(page.continueSelected, controls && subset.Continue());
    ::EnableWindow(page.pauseAll, controls && all.Pause());
    ::EnableWindow(page.pauseSelected, controls && subset.Pause());
    ::EnableWindow(page.addRange, controls && state && ::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) != 1 &&
        execution_native::OwnedExecutionGroup::CanAddRangeMember(page.shown.result.members[static_cast<std::size_t>(rows.front())]));
    const auto* member = state ? &page.shown.result.members[static_cast<std::size_t>(rows.front())] : nullptr; // 唯一所选成员。
    ::EnableWindow(page.stepInto, controls && member && CanStep(*member, execution_native::NativeStepMode::Into));
    ::EnableWindow(page.stepOver, controls && member && CanStep(*member, execution_native::NativeStepMode::OverCall));
    ::EnableWindow(page.stepOut, controls && member && CanStep(*member, execution_native::NativeStepMode::Out));
    ::EnableWindow(page.cancelStep, controls && state && state->step && state->step->state == execution_native::NativeStepState::Running);
    ::EnableWindow(page.saveExecution, controls && state && page.shown.archive.writerHeld &&
        (execution_native::NativeExecutionFromOwnedStop(*state).has_value() ||
            execution_native::NativeImageWriteFromOwnedStop(*state).has_value())); // 两种记录独立保存。
    const bool apiAllowed = controls && state && page.shown.archive.writerHeld && state->attached;
    ::EnableWindow(page.captureApi, apiAllowed || (page.shown.apiCapturing && !page.retiring && !page.shown.closing));
    const auto apiTitle = page.shown.apiCapturing ? L"停止采集 API" : L"采集 API";
    if (InputText(page.captureApi) != apiTitle) ::SetWindowTextW(page.captureApi, apiTitle);
    ::EnableWindow(page.readMemory, controls && state && execution_native::OwnedExecutionGroup::Matches(*state, *state));
    for (const auto input : page.memoryInputs) ::EnableWindow(input, controls);
    const auto& memory = page.shown.archive.memory; // 保存取最近一次读取，与当前选择无关。
    ::EnableWindow(page.saveMemory, controls && page.shown.archive.writerHeld && !memory.appendBlocked &&
        memory.capture && memory.capture->snapshot && memory.capture->snapshot->round &&
        !memory.capture->snapshot->round->pages.empty());
    ::EnableWindow(page.apiPicker, apiAllowed);
    ::EnableWindow(page.apiInputs[2], apiAllowed);
    ::EnableWindow(page.close, page.shown.active && !page.shown.closedClean);
    ::EnableWindow(page.remove, !SelectedDraftRows(page).empty());
    ::EnableWindow(page.loadDraft, SelectedDraftRows(page).size() == 1);
    UpdateStatusLine(page);
    RefreshText(page);
    if (page.errorControl) {
        page.parameters.Reveal(page.errorControl); // 校验失败后聚焦出错的输入框。
        ::SetFocus(page.errorControl);
        page.errorControl = nullptr;
    }
}
}
