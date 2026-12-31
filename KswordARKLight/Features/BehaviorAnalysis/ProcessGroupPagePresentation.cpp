// 进程集合页的呈现模块：状态短词、成员表行、操作记录下拉、摘要与字段视图分组。
// 只读取页面已发布的快照，不提交原生动作，也不访问目标进程。

#include "ProcessGroupPageState.h"

#include "../../Ui/ListViewUtil.h"
#include "../../Ui/TimeFormat.h"

#include <algorithm>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis::process_group_page {

// 集合状态短词：直接取组层汇总，不用首行成员状态代表全组。
// 调用：GroupStateText(result.state)；返回静态中文短词。
const wchar_t* GroupStateText(group_native::ProcessGroupState state)
{
    switch (state) {
    case group_native::ProcessGroupState::Idle: return L"尚未启动集合";
    case group_native::ProcessGroupState::Ready: return L"集合已就绪，进程仍在运行";
    case group_native::ProcessGroupState::Active: return L"已提交，等待各成员结果";
    case group_native::ProcessGroupState::HeldPartial: return L"部分成员已停下";
    case group_native::ProcessGroupState::HeldComplete: return L"全部成员已停下";
    case group_native::ProcessGroupState::Closing: return L"正在收尾";
    case group_native::ProcessGroupState::Closed: return L"集合已结束";
    case group_native::ProcessGroupState::RecoveryRequired: return L"需要恢复继续";
    }
    return L"状态未知";
}

// 成员状态短词：每个成员用自己的结果，不用首行代表全组。
// 调用：MemberStateText(member.control->status)；返回静态中文短词。
const wchar_t* MemberStateText(group_native::NativeControlStatus status)
{
    switch (status) {
    case group_native::NativeControlStatus::Idle: return L"尚未附加";
    case group_native::NativeControlStatus::Accepted: return L"已提交，等待停下";
    case group_native::NativeControlStatus::Held: return L"已停下";
    case group_native::NativeControlStatus::Released: return L"已继续，等待脱离";
    case group_native::NativeControlStatus::Detached: return L"已脱离";
    case group_native::NativeControlStatus::Ended: return L"进程已退出";
    case group_native::NativeControlStatus::ClosePending: return L"正在收尾";
    case group_native::NativeControlStatus::Closed: return L"已结束";
    case group_native::NativeControlStatus::Rejected: return L"操作被拒绝";
    case group_native::NativeControlStatus::RecoveryRequired: return L"需要恢复继续";
    }
    return L"状态未知";
}

// 操作记录动作名。恢复继续使用原继续记录，暂停与继续各自生成新记录。
// 调用：ActionText(operation.action)；返回静态中文短词。
const wchar_t* ActionText(group_native::ProcessGroupAction action)
{
    switch (action) {
    case group_native::ProcessGroupAction::Pause: return L"暂停";
    case group_native::ProcessGroupAction::Continue: return L"继续";
    case group_native::ProcessGroupAction::Recover: return L"恢复继续";
    }
    return L"未知操作";
}

// 把 ASCII 诊断标识转成宽字符串，原样保留底层阶段名。
// 调用：Widen(stage)；入参 text：ASCII 文本；返回逐字节扩展的宽字符串。
std::wstring Widen(std::string_view text)
{
    std::wstring wide; // 输出文本。
    wide.reserve(text.size());
    for (const char character : text) {
        wide.push_back(static_cast<wchar_t>(static_cast<unsigned char>(character)));
    }
    return wide;
}

// 按 PID + 启动时间查找草稿时记下的名称与路径。
// 调用：FindLabel(page, target)；返回缓存项指针，找不到为 nullptr。
const ProcessLabel* FindLabel(const Page& page, const group_native::ProcessGroupTarget& target)
{
    const auto found = std::find_if(page.labels.begin(), page.labels.end(),
        [&](const ProcessLabel& item) { return item.target == target; });
    return found == page.labels.end() ? nullptr : &*found;
}

// 统一的进程写法“名称 (PID) · 启动于 …”。
// 调用：MemberIdentityText(page, target)；名称未知时写“未知进程”。
std::wstring MemberIdentityText(const Page& page, const group_native::ProcessGroupTarget& target)
{
    const auto* label = FindLabel(page, target); // 草稿加入时缓存的名称。
    const std::wstring name = label && !label->name.empty() ? label->name : std::wstring(L"未知进程");
    return Ui::FormatProcessIdentity(name, target.pid, target.creationFileTime);
}

namespace {

// 成员表一行：进程名 / PID / 状态 / 收尾确认 / 路径。
// 调用：MemberRow(page, target, state, clean)；返回五列文字。
std::vector<std::wstring> MemberRow(const Page& page, const group_native::ProcessGroupTarget& target,
    const std::wstring& state, const std::wstring& clean)
{
    const auto* label = FindLabel(page, target); // 名称与路径缓存。
    const std::wstring name = label && !label->name.empty() ? label->name : std::wstring(L"未知进程");
    const std::wstring path = label && !label->path.empty() ? label->path : std::wstring(L"未读到路径");
    return {name, std::to_wstring(target.pid), state, clean, path};
}

// 结果诊断：错误码为 0 时写“完成”，否则写“失败（阶段，错误 N）”。
// 调用：OutcomeText(stage, win32)；返回一句给用户看的结论。
std::wstring OutcomeText(const char* stage, std::uint32_t win32Error)
{
    const std::wstring stageText = Widen(stage ? stage : ""); // 内部阶段名，放括号里。
    if (win32Error == 0) {
        return stageText.empty() ? std::wstring(L"完成") : L"完成（" + stageText + L"）";
    }
    return L"失败（" + stageText + L"，错误 " + std::to_wstring(win32Error) + L"）";
}

// 汇总真实成员状态：已停下、失败与已脱离分别统计，不用首行代表全组。
struct MemberSummary {
    std::size_t total = 0; // 成员总数。
    std::size_t held = 0; // 已停下（持有当前断点令牌）的成员数。
    std::size_t failed = 0; // 结果报错或被拒绝的成员数。
    std::size_t detached = 0; // 已脱离、已退出或已结束的成员数。
};

// 逐成员统计。调用：Summarize(result)；返回计数。
MemberSummary Summarize(const group_native::ProcessGroupResult& result)
{
    MemberSummary summary; // 输出计数。
    for (const auto& member : result.members) {
        ++summary.total;
        if (member.stop) ++summary.held;
        if (member.control && (member.control->win32Error != 0 ||
            member.control->status == group_native::NativeControlStatus::Rejected ||
            member.control->status == group_native::NativeControlStatus::RecoveryRequired)) {
            ++summary.failed;
        }
        if (member.control && (member.control->status == group_native::NativeControlStatus::Detached ||
            member.control->status == group_native::NativeControlStatus::Ended ||
            member.control->status == group_native::NativeControlStatus::Closed)) {
            ++summary.detached;
        }
    }
    return summary;
}

} // namespace

void RebuildMembers(Page& page)
{
    // 先记下当前选中的真实身份，重建后按身份恢复，刷新不会丢掉用户的操作范围。
    const auto selected = SelectedRows(page.members);
    std::vector<group_native::ProcessGroupTarget> selectedTargets; // 重建前选中的身份。
    for (const int row : selected) {
        if (row >= 0 && static_cast<std::size_t>(row) < page.rowTargets.size()) {
            selectedTargets.push_back(page.rowTargets[static_cast<std::size_t>(row)]);
        }
    }

    // 已启动集合显示真实成员结果；否则显示草稿，状态写“尚未启动集合”。
    std::vector<std::vector<std::wstring>> rows; // 新的成员表行。
    std::vector<group_native::ProcessGroupTarget> targets; // 每行绑定的身份。
    const auto& result = page.shown.result;
    if (page.configured && !page.configuring && !result.members.empty()) {
        for (const auto& member : result.members) {
            const std::wstring state = member.control ? MemberStateText(member.control->status) : L"尚未暂停";
            rows.push_back(MemberRow(page, member.target, state, member.clean ? L"已收尾" : L"未收尾"));
            targets.push_back(member.target);
        }
    } else {
        for (const auto& draft : page.draft) {
            rows.push_back(MemberRow(page, draft, page.configured ? L"正在启动集合" : L"尚未启动集合", L""));
            targets.push_back(draft);
        }
    }
    Ui::ReplaceListViewRowsCapped(page.members, rows);
    page.rowTargets = std::move(targets);

    // 按身份恢复选中项。
    for (std::size_t index = 0; index < page.rowTargets.size(); ++index) {
        const auto& target = page.rowTargets[index];
        const bool kept = std::any_of(selectedTargets.begin(), selectedTargets.end(),
            [&](const group_native::ProcessGroupTarget& item) { return item == target; });
        if (kept) {
            ListView_SetItemState(page.members, static_cast<int>(index), LVIS_SELECTED | LVIS_FOCUSED,
                LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
}

void RebuildHistory(Page& page)
{
    // 记下当前选择的文字；选择本身不产生任何原生动作。
    const auto old = ::SendMessageW(page.history, CB_GETCURSEL, 0, 0); // 不能把消息常量当作索引。
    std::wstring keep; // 当前选中项文字。
    if (old >= 0) {
        const auto length = ::SendMessageW(page.history, CB_GETLBTEXTLEN, static_cast<WPARAM>(old), 0);
        if (length >= 0) {
            keep.resize(static_cast<std::size_t>(length) + 1);
            ::SendMessageW(page.history, CB_GETLBTEXT, static_cast<WPARAM>(old), reinterpret_cast<LPARAM>(keep.data()));
            keep.resize(static_cast<std::size_t>(length));
        }
    }

    // 每条记录写“第 N 次 · 动作 · 成员数”，内部编号放在详情的技术信息里。
    ::SendMessageW(page.history, CB_RESETCONTENT, 0, 0);
    std::size_t ordinal = 0; // 第几次操作。
    for (const auto& operation : page.shown.history) {
        ++ordinal;
        const std::wstring label = L"第 " + std::to_wstring(ordinal) + L" 次 · " + ActionText(operation.action) +
            L" · " + std::to_wstring(operation.outcomes.size()) + L" 个成员";
        ::SendMessageW(page.history, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
    }

    // 恢复原选择；没有选择时默认选中最近一条。
    if (!keep.empty()) {
        const auto index = ::SendMessageW(page.history, CB_FINDSTRINGEXACT, static_cast<WPARAM>(-1),
            reinterpret_cast<LPARAM>(keep.c_str()));
        if (index >= 0) ::SendMessageW(page.history, CB_SETCURSEL, static_cast<WPARAM>(index), 0);
    }
    if (::SendMessageW(page.history, CB_GETCURSEL, 0, 0) < 0 && !page.shown.history.empty()) {
        ::SendMessageW(page.history, CB_SETCURSEL, static_cast<WPARAM>(page.shown.history.size() - 1), 0);
    }
}

std::wstring BuildSummaryText(const Page& page)
{
    // 会话未启动或尚未配置时只给一句结论。
    if (page.sessionError != ERROR_SUCCESS) {
        return L"后台会话未启动，集合不可用";
    }
    if (!page.configured) {
        return page.draft.empty() ? std::wstring(L"尚未启动集合") :
            L"尚未启动集合 · 草稿 " + std::to_wstring(page.draft.size()) + L" 个进程";
    }

    // 已配置：先写集合状态，再写各类计数与最近刷新时间。
    const auto& result = page.shown.result;
    const auto summary = Summarize(result);
    std::wstring text = GroupStateText(result.state);
    text += L" · 成员 " + std::to_wstring(summary.total);
    text += L" · 已停下 " + std::to_wstring(summary.held);
    if (summary.failed) text += L" · 失败 " + std::to_wstring(summary.failed);
    if (summary.detached) text += L" · 已脱离 " + std::to_wstring(summary.detached);
    if (page.shown.observedFileTime) text += L" · 刷新于 " + Ui::FormatFileTimeLocal(page.shown.observedFileTime);
    if (page.shown.closing && !page.shown.closedClean) {
        text += L"\r\n集合尚未完全结束：可再次点“结束集合”，或用“恢复继续”恢复。";
    }
    return text;
}

std::vector<Ui::FieldEntry> ParseFieldLines(const std::wstring& text)
{
    // 每行“字段: 值”拆成一项；没有冒号的行作为小标题（值为空）。
    std::vector<Ui::FieldEntry> fields; // 输出字段。
    std::size_t start = 0; // 当前行起点。
    while (start < text.size()) {
        const auto end = text.find(L'\n', start); // 行尾。
        std::wstring line = text.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
        start = end == std::wstring::npos ? text.size() : end + 1;
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (line.empty()) continue;
        const auto colon = line.find(L": "); // 只按第一个“: ”拆分，值里可再含冒号。
        Ui::FieldEntry entry; // 本行字段。
        if (colon == std::wstring::npos) {
            entry.name = line;
        } else {
            entry.name = line.substr(0, colon);
            entry.value = line.substr(colon + 2);
        }
        fields.push_back(std::move(entry));
    }
    return fields;
}

namespace {

// 打开进程详情的跳转请求；字段视图右键菜单显示“打开进程详情”。
// 调用：ProcessNavigation(target)；返回 NavigationRequest。
Ksword::Core::NavigationRequest ProcessNavigation(const group_native::ProcessGroupTarget& target)
{
    Ksword::Core::NavigationRequest request; // 跳转目标：进程详情。
    request.target = Ksword::Core::NavigationTarget::ProcessDetails;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = target.pid;
    request.entity.creationTime100ns = target.creationFileTime;
    return request;
}

// “进程”字段：显示统一写法，复制原值，带打开详情的跳转。
// 调用：ProcessField(page, target)；返回字段项。
Ui::FieldEntry ProcessField(const Page& page, const group_native::ProcessGroupTarget& target)
{
    Ui::FieldEntry field{L"进程", MemberIdentityText(page, target)}; // 进程统一写法。
    field.navigation = ProcessNavigation(target);
    field.navigationText = L"打开进程详情";
    return field;
}

// 所选成员分组与对应的技术信息字段。
// 调用：AppendMemberGroups(page, member, groups, technical)；无返回值。
void AppendMemberGroups(const Page& page, const group_native::ProcessGroupMember& member,
    std::vector<Ui::FieldGroup>& groups, std::vector<Ui::FieldEntry>& technical)
{
    // 主分组：先给状态结论，再给路径与计数。
    const auto* label = FindLabel(page, member.target);
    Ui::FieldGroup group{L"所选成员", {}}; // 主分组。
    group.fields.push_back(ProcessField(page, member.target));
    group.fields.push_back({L"状态", member.control ? MemberStateText(member.control->status) : L"尚未暂停"});
    group.fields.push_back({L"断点", member.stop ? L"已停下，可继续" : L"没有停在断点上"});
    group.fields.push_back({L"收尾确认", member.clean ? L"已收尾" : L"未收尾"});
    group.fields.push_back({L"映像路径", label && !label->path.empty() ? label->path : L"未读到路径"});
    if (member.control) {
        group.fields.push_back({L"已暂停线程", std::to_wstring(member.control->frozenThreads.size())});
    }
    groups.push_back(std::move(group));

    // 技术信息：启动时间原值、诊断阶段、断点与事件编号。
    technical.push_back({L"进程启动时间原值", Ui::FormatFileTimeRaw(member.target.creationFileTime)});
    if (member.control) {
        technical.push_back({L"已附加", member.control->attached ? L"是" : L"否"});
        technical.push_back({L"诊断阶段", Widen(member.control->stage)});
        technical.push_back({L"系统错误码", std::to_wstring(member.control->win32Error)});
        if (member.control->pending) {
            technical.push_back({L"待处理事件序号", std::to_wstring(member.control->pending->event.serial)});
            technical.push_back({L"操作记录持有", member.control->pending->ledgerOwned ? L"是" : L"否"});
        }
    }
    if (member.stop) {
        technical.push_back({L"停止组 ID", Widen(member.stop->groupId)});
        technical.push_back({L"断点 ID", Widen(member.stop->stopId)});
        technical.push_back({L"后端实例 ID", Widen(member.stop->event.backendInstanceId)});
        technical.push_back({L"事件序号", std::to_wstring(member.stop->event.serial)});
        technical.push_back({L"状态修订", std::to_wstring(member.stop->stateRevision)});
    }
}

// 所选操作记录分组：动作、受理结果与每个成员的结果。
// 调用：AppendHistoryGroup(page, groups)；未选择记录时不追加。
void AppendHistoryGroup(const Page& page, std::vector<Ui::FieldGroup>& groups)
{
    const auto ticket = ::SendMessageW(page.history, CB_GETCURSEL, 0, 0); // 当前选中的操作记录。
    const auto& history = page.shown.history;
    if (ticket < 0 || static_cast<std::size_t>(ticket) >= history.size()) {
        return;
    }
    const auto& operation = history[static_cast<std::size_t>(ticket)];
    Ui::FieldGroup group{L"所选操作记录", {}, true, false}; // 可折叠分组。
    group.fields.push_back({L"操作", ActionText(operation.action)});
    group.fields.push_back({L"受理结果", OutcomeText(operation.stage, operation.win32Error)});
    group.fields.push_back({L"记录编号", Widen(operation.requestId)});
    group.fields.push_back({L"操作记录结果码", std::to_wstring(static_cast<int>(operation.ledgerResult))});
    for (const auto& outcome : operation.outcomes) {
        group.fields.push_back({MemberIdentityText(page, outcome.target),
            OutcomeText(outcome.control.stage, outcome.control.win32Error)});
    }
    groups.push_back(std::move(group));
}

} // namespace

std::vector<Ui::FieldGroup> BuildDetailGroups(const Page& page)
{
    std::vector<Ui::FieldGroup> groups; // 输出分组。
    std::vector<Ui::FieldEntry> technical; // 技术信息（默认折叠）。

    // 所选行：已启动集合时取真实成员结果，否则取草稿。
    const auto selected = SelectedRows(page.members);
    const bool showingDraft = !page.configured || page.configuring || page.shown.result.members.empty();
    if (!selected.empty()) {
        const auto row = static_cast<std::size_t>(selected.front());
        if (showingDraft && row < page.draft.size()) {
            const auto& draft = page.draft[row];
            const auto* label = FindLabel(page, draft);
            Ui::FieldGroup group{L"所选进程", {}}; // 草稿只显示身份，没有控制结果。
            group.fields.push_back(ProcessField(page, draft));
            group.fields.push_back({L"状态", page.configured ? L"正在启动集合" : L"尚未启动集合"});
            group.fields.push_back({L"映像路径", label && !label->path.empty() ? label->path : L"未读到路径"});
            groups.push_back(std::move(group));
            technical.push_back({L"进程启动时间原值", Ui::FormatFileTimeRaw(draft.creationFileTime)});
        } else if (!showingDraft && row < page.shown.result.members.size()) {
            AppendMemberGroups(page, page.shown.result.members[row], groups, technical);
        }
    }

    // 操作记录与最近一次操作的结果。
    AppendHistoryGroup(page, groups);
    if (page.shown.lastCommandResult) {
        const auto& last = *page.shown.lastCommandResult; // 自动刷新不会覆盖原操作的结果。
        Ui::FieldGroup group{L"最近操作", {}, true, false};
        group.fields.push_back({L"结果", OutcomeText(last.stage, last.win32Error)});
        if (last.operation) {
            group.fields.push_back({L"原记录受理", OutcomeText(last.operation->stage, last.operation->win32Error)});
            technical.push_back({L"原记录编号", Widen(last.operation->requestId)});
        }
        technical.push_back({L"最近操作结果码", std::to_wstring(static_cast<int>(last.ledgerResult))});
        groups.push_back(std::move(group));
    }

    // 内存读取与保存记录：沿用共用格式化文本，逐行拆成字段。
    if (page.shown.memory) {
        groups.push_back({L"内存读取", ParseFieldLines(FormatLightProcessGroupMemory(*page.shown.memory)), true, false});
    }
    const auto archive = ParseFieldLines(FormatLightProcessGroupMemoryArchive(page.shown.memoryProject));
    if (!archive.empty()) {
        groups.push_back({L"保存记录", archive, true, false});
    }

    // 技术信息只在有内容时追加，默认折叠。
    if (!technical.empty()) {
        groups.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
    }
    return groups;
}

} // namespace Ksword::Features::BehaviorAnalysis::process_group_page
