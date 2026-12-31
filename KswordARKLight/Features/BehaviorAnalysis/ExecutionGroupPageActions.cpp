// 执行组页的动作模块：进程名缓存、高影响动作确认、行右键菜单、模块选择与散列读取、
// 当前项目与断点定义下拉、摘要字段视图与动作栏状态行。
// 只组织界面与按值请求，不直接调用原生控制。

#include "ExecutionGroupPageState.h"

#include "BehaviorAnalysisPage.h"
#include "LightProcessGroupMemory.h"
#include "ProjectReplay.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/FieldListView.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/ProcessModuleDialog.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TimeFormat.h"
#include "../../Ui/WorkspaceHost.h"
#include "../../../shared/usermode/backend/file/FileAnalysis.h"

#include <algorithm>
#include <commdlg.h>
#include <cwchar>
#include <cwctype>
#include <iterator>
#include <optional>
#include <variant>

namespace Ksword::Features::BehaviorAnalysis::execution_group_page {
namespace {

// 只读查询进程名与路径；启动时间不一致（PID 已被复用）时返回空名称。
// 调用：QueryProcessLabel(pid, creation)；返回缓存项。
ProcessLabel QueryProcessLabel(std::uint32_t pid, std::uint64_t creation)
{
    ProcessLabel label{pid, creation, {}, {}}; // 输出项。
    const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return label;
    }
    FILETIME created{}, exited{}, kernel{}, user{}; // 进程时间，只核对启动时间。
    const bool sameInstance = ::GetProcessTimes(process, &created, &exited, &kernel, &user) &&
        (creation == 0 || Ui::FileTimeValue(created) == creation);
    if (sameInstance) {
        wchar_t path[MAX_PATH * 4]{}; // 完整映像路径。
        DWORD length = static_cast<DWORD>(std::size(path));
        if (::QueryFullProcessImageNameW(process, 0, path, &length)) {
            label.path.assign(path, length);
            const auto slash = label.path.find_last_of(L'\\');
            label.name = slash == std::wstring::npos ? label.path : label.path.substr(slash + 1);
        }
    }
    ::CloseHandle(process);
    return label;
}

// 目标列表：进程统一写法 + 站点。调用：SiteTargets(page, sites)；返回确认框目标行。
std::vector<Ui::ConfirmTarget> SiteTargets(Page& page, const std::vector<execution_native::ExecutionGroupSite>& sites)
{
    std::vector<Ui::ConfirmTarget> rows; // 确认框目标行。
    for (const auto& site : sites) {
        rows.push_back({L"进程", ProcessIdentityText(page, site.pid, site.creationFileTime) + L" · " + SiteText(site)});
    }
    return rows;
}

// 成员列表：进程统一写法。调用：SessionTargets(page, sessions)；返回确认框目标行。
std::vector<Ui::ConfirmTarget> SessionTargets(Page& page, const std::vector<execution_native::ExecutionGroupSessionEntry>& sessions)
{
    std::vector<Ui::ConfirmTarget> rows; // 确认框目标行。
    for (const auto& entry : sessions) {
        rows.push_back({L"进程", ProcessIdentityText(page, entry.control.pid, entry.control.processCreationTime)});
    }
    return rows;
}

// 项目清单路径所在文件夹。调用：ManifestFolder(path)；返回去掉文件名后的路径。
std::wstring ManifestFolder(const std::wstring& manifestPath)
{
    const auto slash = manifestPath.find_last_of(L"\\/");
    return slash == std::wstring::npos ? manifestPath : manifestPath.substr(0, slash);
}

// 当前项目目录（来自工作区目录读取结果）；没有打开项目时为空。
std::wstring CurrentProjectFolder(const Page& page)
{
    if (!page.workspace || !page.workspace->catalog || !page.workspace->catalog->diagnostic.empty()) {
        return {};
    }
    return ManifestFolder(page.workspace->catalog->manifestPath);
}

// 拼接字段分组为文本，用于判断内容是否变化。调用：GroupsKey(groups)。
std::wstring GroupsKey(const std::vector<Ui::FieldGroup>& groups)
{
    std::wstring key; // 判断变化用的文本。
    for (const auto& group : groups) {
        key += group.title + L"\n";
        for (const auto& field : group.fields) key += field.name + L"\t" + field.value + L"\n";
    }
    return key;
}

// “进程”字段：显示统一写法并带打开详情的跳转。
Ui::FieldEntry ProcessField(Page& page, std::uint32_t pid, std::uint64_t creation)
{
    Ui::FieldEntry field{L"进程", ProcessIdentityText(page, pid, creation)}; // 进程统一写法。
    Ksword::Core::NavigationRequest request; // 打开进程详情。
    request.target = Ksword::Core::NavigationTarget::ProcessDetails;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = pid;
    request.entity.creationTime100ns = creation;
    field.navigation = request;
    field.navigationText = L"打开进程详情";
    return field;
}

} // namespace

const ProcessLabel& ResolveProcessLabel(Page& page, std::uint32_t pid, std::uint64_t creation)
{
    // 先查缓存；没有时只读查询一次并记下（查不到也记下，避免每次刷新重复查询）。
    const auto found = std::find_if(page.processLabels.begin(), page.processLabels.end(),
        [&](const ProcessLabel& item) { return item.pid == pid && item.creation == creation; });
    if (found != page.processLabels.end()) {
        return *found;
    }
    page.processLabels.push_back(QueryProcessLabel(pid, creation));
    return page.processLabels.back();
}

std::wstring ProcessIdentityText(Page& page, std::uint32_t pid, std::uint64_t creation)
{
    const auto& label = ResolveProcessLabel(page, pid, creation); // 名称缓存。
    return Ui::FormatProcessIdentity(label.name.empty() ? std::wstring(L"未知进程") : label.name, pid, creation);
}

bool ConfirmCommand(Page& page, int id, const LightExecutionGroupRequest& request)
{
    // 按动作给出标题、目标、后果与能否撤销；其余动作不确认。
    Ui::ConfirmActionRequest confirm; // 确认内容。
    switch (id) {
    case kStart:
        confirm.title = L"启动执行组";
        confirm.heading = L"启动包含 " + std::to_wstring(request.sites.size()) + L" 个进程的执行组？";
        confirm.targets = SiteTargets(page, request.sites);
        confirm.consequence = L"会附加到这些进程并设置执行断点，命中时进程会停下。";
        if (request.holdPeersOnHit) confirm.consequence += L"某个成员命中后，其他成员也会被暂停。";
        confirm.reversibility = L"可以用“结束执行组”移除断点并释放这些进程。";
        break;
    case kAppendMembers:
        confirm.title = L"追加成员";
        confirm.heading = L"把进程追加到当前执行组？";
        confirm.targets = SiteTargets(page, request.sites);
        confirm.consequence = L"会附加到该进程并设置执行断点，结果保存到当前采样；已有成员不受影响。";
        confirm.reversibility = L"追加后只能随整个执行组一起结束。";
        break;
    case kPauseAll:
    case kPauseSelected:
        confirm.title = id == kPauseAll ? L"暂停全部" : L"暂停所选";
        confirm.heading = L"暂停 " + std::to_wstring(request.sessions.size()) + L" 个成员？";
        confirm.targets = SessionTargets(page, request.sessions);
        confirm.consequence = L"这些进程会停下，窗口和服务可能失去响应；各成员分别停下，不保证同一时刻。";
        confirm.reversibility = L"可以用“继续全部”或“继续所选”恢复。";
        confirm.confirmText = L"暂停进程";
        break;
    case kContinueAll:
        confirm.title = L"继续全部";
        confirm.heading = L"让 " + std::to_wstring(request.sessions.size()) + L" 个成员继续运行？";
        confirm.targets = SessionTargets(page, request.sessions);
        confirm.consequence = L"已停下的成员会继续运行，当前断点现场随之结束。";
        confirm.reversibility = L"继续后可再次暂停，但现场无法回到这一刻。";
        confirm.confirmText = L"继续运行";
        confirm.risk = Ui::ConfirmRisk::Normal;
        break;
    case kClose: {
        confirm.title = L"结束执行组";
        confirm.heading = L"结束包含 " + std::to_wstring(page.shown.result.members.size()) + L" 个成员的执行组？";
        for (const auto& member : page.shown.result.members) {
            confirm.targets.push_back({L"进程", ProcessIdentityText(page, member.site.pid, member.site.creationFileTime)});
        }
        confirm.consequence = L"会移除断点、释放对这些进程的控制；已停下的成员会继续运行。";
        confirm.reversibility = L"结束后不能恢复，需要重新启动执行组。";
        break;
    }
    case kAddRange:
        confirm.title = L"追加执行范围";
        confirm.heading = L"给所选成员追加一段执行监视范围？";
        if (!request.stops.empty()) {
            confirm.targets.push_back({L"进程", ProcessIdentityText(page, request.stops.front().pid,
                request.stops.front().processCreationTime)});
        }
        confirm.targets.push_back({L"范围", Ui::FormatAddress(request.address) + L" 起 " + Ui::FormatCount(request.bytes) + L" 字节"});
        confirm.consequence = L"这段内存会被设为不可执行，进程执行到其中时会停下；进程保持当前状态。";
        confirm.reversibility = L"范围随执行组结束一起移除。";
        break;
    default:
        return true;
    }
    return Ui::ConfirmAction(page.hwnd, confirm);
}

void ShowRowMenu(Page& page, POINT screenPoint)
{
    // 成员行与草稿行各有菜单；不可用项写出原因。
    const auto members = SelectedRows(page);
    const auto drafts = SelectedDraftRows(page);
    std::uint32_t pid = 0; // 右键行的进程。
    std::uint64_t creation = 0; // 右键行的启动时间。
    std::wstring modulePath; // 模块站点的路径。
    std::optional<std::uint64_t> hitAddress; // 命中地址（若有）。
    if (!members.empty()) {
        const auto& member = page.shown.result.members[static_cast<std::size_t>(members.front())];
        pid = member.site.pid;
        creation = member.site.creationFileTime;
        modulePath = member.site.modulePath;
        if (member.control.breakpointHit) hitAddress = member.control.breakpointHit->address;
    } else if (!drafts.empty()) {
        const auto& site = page.sites[drafts.front()];
        pid = site.pid;
        creation = site.creationFileTime;
        modulePath = site.modulePath;
    } else {
        return;
    }
    const ProcessLabel label = ResolveProcessLabel(page, pid, creation); // 复制一份，后续查询不影响它。
    const std::wstring locatePath = !modulePath.empty() ? modulePath : label.path; // 优先定位模块文件。

    // 菜单项：查看 → 定位 → 草稿 → 复制。
    std::vector<Ui::PopupMenuItem> items; // 菜单项。
    Ui::PopupMenuItem separator; // 分隔线。
    separator.separator = true;
    items.push_back(Ui::MakeMenuItem(kMenuOpenProcess, L"打开进程详情", true));
    items.push_back(Ui::MakeMenuItem(kMenuNetwork, L"查看网络连接", true));
    items.push_back(Ui::MakeMenuItem(kMenuLocateModule, modulePath.empty() ? L"在文件页定位映像" : L"在文件页定位模块",
        !locatePath.empty(), L"未读到路径"));
    if (!members.empty()) {
        items.push_back(Ui::MakeMenuItem(kMenuOpenMemory, L"在内存页打开命中地址", hitAddress.has_value(), L"该成员没有命中地址"));
        items.push_back(Ui::MakeMenuItem(kMenuUseHitAddress, L"命中地址填入读取起点", hitAddress.has_value(), L"该成员没有命中地址"));
    } else {
        items.push_back(separator);
        items.push_back(Ui::MakeMenuItem(kMenuLoadDraft, L"载入到表单", drafts.size() == 1, L"只能载入一个草稿"));
        items.push_back(Ui::MakeMenuItem(kMenuRemoveDraft, L"移除草稿", true));
    }
    items.push_back(separator);
    items.push_back(Ui::MakeMenuItem(kMenuCopyPid, L"复制 PID", true));
    items.push_back(Ui::MakeMenuItem(kMenuCopyAddress, L"复制命中地址", hitAddress.has_value(), L"没有命中地址"));

    // 执行所选命令；跳转被拒绝时写进状态行。
    bool navigated = true; // 跳转是否被接受。
    switch (Ui::ShowPopupMenuForCommand(page.hwnd, screenPoint, items)) {
    case kMenuOpenProcess: navigated = Ui::RequestOpenProcessDetails(page.hwnd, pid, creation); break;
    case kMenuNetwork: navigated = Ui::RequestOpenNetworkConnections(page.hwnd, pid); break;
    case kMenuLocateModule: navigated = Ui::RequestLocateFile(page.hwnd, locatePath); break;
    case kMenuOpenMemory: navigated = hitAddress && Ui::RequestOpenProcessMemory(page.hwnd, pid, *hitAddress); break;
    case kMenuUseHitAddress:
        if (hitAddress) ::SetWindowTextW(page.memoryInputs[0], Ui::FormatAddress(*hitAddress).c_str());
        break;
    case kMenuLoadDraft: Command(page, kLoadDraft); return;
    case kMenuRemoveDraft: Command(page, kRemove); return;
    case kMenuCopyPid: Ui::CopyTextToClipboard(page.hwnd, std::to_wstring(pid), L"执行组 PID"); break;
    case kMenuCopyAddress:
        if (hitAddress) Ui::CopyTextToClipboard(page.hwnd, Ui::FormatAddress(*hitAddress), L"执行组命中地址");
        break;
    default: break;
    }
    if (!navigated) {
        page.error = L"无法打开：该进程可能已退出（PID " + std::to_wstring(pid) + L"）";
        Refresh(page);
    }
}

void BrowseModuleFile(Page& page)
{
    // 系统文件选择器选模块文件；只改表单草稿。
    wchar_t path[32768]{}; // 所选路径。
    const std::wstring current = InputText(page.inputs[Module]); // 当前填写，作为初始路径。
    wcsncpy_s(path, current.c_str(), _TRUNCATE); // 过长时截断，只作为对话框初始路径。
    OPENFILENAMEW dialog{sizeof(dialog)}; // 系统文件选择器。
    dialog.hwndOwner = page.hwnd;
    dialog.lpstrFilter = L"模块文件 (*.dll;*.exe;*.sys)\0*.dll;*.exe;*.sys\0所有文件 (*.*)\0*.*\0\0";
    dialog.lpstrFile = path;
    dialog.nMaxFile = static_cast<DWORD>(std::size(path));
    dialog.lpstrTitle = L"选择模块文件";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (::GetOpenFileNameW(&dialog)) {
        ::SetWindowTextW(page.inputs[Module], path);
        ::SetWindowTextW(page.inputs[ImageSha256], L""); // 换了模块，旧散列不再适用。
    }
}

void ChooseModuleFromProcess(Page& page)
{
    // 选进程 + 选模块对话框；预填当前进程与模块名。
    Ui::ProcessModuleDialogOptions options; // 对话框选项。
    options.title = L"从进程模块中选择";
    options.confirmText = L"使用此模块";
    Ui::ProcessPickerSelection current; // 当前选中的进程。
    if (Ui::GetProcessPickerSelection(page.picker, current)) {
        options.initialProcessId = current.processId;
        options.initialProcessCreationTime100ns = current.creationTime100ns;
    }
    options.preferredModule = InputText(page.inputs[Module]);
    Ui::ProcessModuleChoice choice; // 用户选择。
    if (!Ui::ShowProcessModuleDialog(page.hwnd, choice, options)) {
        return;
    }
    if (!choice.module.pathKnown) {
        page.error = L"读不到该模块的路径，请改用“选择文件”";
        Refresh(page);
        return;
    }
    Ui::SetProcessPickerPid(page.picker, choice.process.processId, choice.process.creationTime100ns, true);
    page.processLabels.push_back({choice.process.processId, choice.process.creationTime100ns,
        choice.process.imageName, choice.process.imagePath});
    ::SetWindowTextW(page.inputs[Module], choice.module.modulePath.c_str());
    ::SetWindowTextW(page.inputs[Address], L""); // 模块站点与私有地址互斥。
    ::SetWindowTextW(page.inputs[ImageSha256], L"");
    Layout(page);
}

void ReadModuleHash(Page& page)
{
    // 后台计算所填模块文件的 SHA-256，完成后填进“限定映像散列”。
    const std::wstring path = InputText(page.inputs[Module]); // 点击时冻结的路径。
    if (path.empty()) {
        page.error = L"请先填写或选择模块文件";
        page.errorControl = page.inputs[Module];
        Refresh(page);
        return;
    }
    if (!page.hashTask || page.hashTask->running()) {
        return;
    }
    ::EnableWindow(page.readHash, FALSE);
    page.error.clear();
    page.hashTask->request([path]() {
        std::wstring error; // 读取失败原因。
        std::wstring digest = ks::r3::file::ComputeSha256(path, &error);
        if (digest.empty()) {
            return L"!" + (error.empty() ? std::wstring(L"读取文件失败") : error);
        }
        std::transform(digest.begin(), digest.end(), digest.begin(),
            [](wchar_t character) { return static_cast<wchar_t>(std::towlower(character)); });
        return digest;
    }, [&page, path](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr failure) {
        ::EnableWindow(page.readHash, TRUE);
        if (failure || !result || (!result->empty() && result->front() == L'!')) {
            page.error = L"读取模块散列失败：" + (result && !result->empty() ? result->substr(1) : std::wstring(L"后台任务异常"));
        } else if (InputText(page.inputs[Module]) == path) {
            ::SetWindowTextW(page.inputs[ImageSha256], result->c_str()); // 期间换了模块就不填。
        }
        Refresh(page);
    });
}

void UseCurrentProject(Page& page)
{
    // 有当前项目：填入项目文件夹并勾选“打开已有项目”；没有：打开项目选择。
    const std::wstring folder = CurrentProjectFolder(page);
    if (!folder.empty()) {
        ::SetWindowTextW(page.projectDirectory, folder.c_str());
        ::SendMessageW(page.openProject, BM_SETCHECK, BST_CHECKED, 0);
        Refresh(page);
        return;
    }
    if (page.workspace && ::IsWindow(page.workspace->analysis)) {
        ChooseBehaviorAnalysisProject(page.workspace->analysis, false);
    } else if (page.workspace && page.workspace->host) {
        Ui::ActivateWorkspaceHostTab(page.workspace->host, 1); // 项目页签 ID 为 1。
    }
}

void RefreshProjectChoices(Page& page)
{
    // 项目目录换了才重填：按钮文字、断点定义下拉与空白项目文件夹。
    const auto* catalog = page.workspace ? page.workspace->catalog.get() : nullptr;
    if (page.catalogShown && catalog == page.shownCatalog) {
        return;
    }
    page.catalogShown = true;
    page.shownCatalog = catalog;
    const std::wstring folder = CurrentProjectFolder(page);
    ::SetWindowTextW(page.useProject, folder.empty() ? L"打开项目…" : L"使用当前项目");

    // 断点定义：只列模块 + 偏移的定义；第 0 项为“不使用”。
    const std::string keep = SelectedDefinitionId(page); // 尽量保留原选择。
    ::SendMessageW(page.inputs[DefinitionId], CB_RESETCONTENT, 0, 0);
    page.definitionIds.assign(1, std::string{});
    ::SendMessageW(page.inputs[DefinitionId], CB_ADDSTRING, 0,
        reinterpret_cast<LPARAM>(folder.empty() ? L"不使用（打开项目后可选）" : L"不使用断点定义"));
    if (catalog && catalog->breakpointDefinitions) {
        for (const auto& definition : *catalog->breakpointDefinitions) {
            const auto* rva = std::get_if<Ksword::BehaviorAnalysis::BreakpointRva>(&definition.location);
            if (!rva) continue;
            const std::wstring text = Widen(definition.module.name) + L" + " + Ui::FormatAddress(rva->rva) +
                (definition.enabled ? L"" : L"（已停用）");
            ::SendMessageW(page.inputs[DefinitionId], CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
            page.definitionIds.push_back(definition.breakpointDefinitionId);
        }
    }
    const auto found = std::find(page.definitionIds.begin(), page.definitionIds.end(), keep);
    ::SendMessageW(page.inputs[DefinitionId], CB_SETCURSEL,
        found == page.definitionIds.end() ? 0 : static_cast<WPARAM>(found - page.definitionIds.begin()), 0);

    // 项目文件夹为空且有当前项目时预填，并勾选“打开已有项目”（新建采样）。
    if (!folder.empty() && InputText(page.projectDirectory).empty() && page.shown.canStart) {
        ::SetWindowTextW(page.projectDirectory, folder.c_str());
        ::SendMessageW(page.openProject, BM_SETCHECK, BST_CHECKED, 0);
    }
}

std::string SelectedDefinitionId(const Page& page)
{
    const auto index = ::SendMessageW(page.inputs[DefinitionId], CB_GETCURSEL, 0, 0); // 当前选择。
    if (index < 0 || static_cast<std::size_t>(index) >= page.definitionIds.size()) {
        return {};
    }
    return page.definitionIds[static_cast<std::size_t>(index)];
}

void RefreshSummary(Page& page)
{
    // 摘要：所选成员或草稿的结论在前，执行组整体状态在后。
    std::vector<Ui::FieldGroup> groups; // 字段分组。
    const auto members = SelectedRows(page);
    const auto drafts = SelectedDraftRows(page);
    if (members.size() == 1) {
        const auto& member = page.shown.result.members[static_cast<std::size_t>(members.front())];
        const auto& state = member.control;
        const auto& label = ResolveProcessLabel(page, member.site.pid, member.site.creationFileTime);
        const std::wstring path = label.path.empty() ? std::wstring(L"未读到路径") : label.path; // 先复制，避免缓存扩容。
        Ui::FieldGroup group{L"所选成员", {}};
        group.fields.push_back(ProcessField(page, member.site.pid, member.site.creationFileTime));
        group.fields.push_back({L"站点", SiteText(member.site)});
        group.fields.push_back({L"状态", execution_native::OwnedExecutionGroup::Matches(state, state) ? L"已停下" :
            state.attached ? L"运行中" : L"未附加"});
        if (state.breakpointHit) {
            group.fields.push_back({L"命中地址", Ui::FormatAddress(state.breakpointHit->address)});
        }
        group.fields.push_back({L"停下原因", state.stopReason == execution_native::NativeStopReason::ManualPause ? L"主动暂停" :
            state.stopReason == execution_native::NativeStopReason::NativeStep ? L"单步" :
            state.stopReason == execution_native::NativeStopReason::Breakpoint ? L"断点命中" : L"无"});
        group.fields.push_back({L"命中条件", member.site.conditionSource.empty() ? std::wstring(L"无（每次命中都停下）") : member.site.conditionSource});
        group.fields.push_back({L"条件结果", L"真 " + std::to_wstring(member.condition.trueCount) + L" · 假 " +
            std::to_wstring(member.condition.falseCount) + L" · 未知 " + std::to_wstring(member.condition.unknownCount)});
        group.fields.push_back({L"映像路径", path});
        groups.push_back(std::move(group));
    } else if (members.size() > 1) {
        groups.push_back({L"所选成员", {{L"已选", std::to_wstring(members.size()) + L" 个成员"}}});
    } else if (!drafts.empty()) {
        const auto& site = page.sites[drafts.front()];
        Ui::FieldGroup group{L"所选草稿", {}};
        group.fields.push_back(ProcessField(page, site.pid, site.creationFileTime));
        group.fields.push_back({L"站点", SiteText(site)});
        group.fields.push_back({L"状态", L"未启动（下一轮启动时生效）"});
        group.fields.push_back({L"命中条件", site.conditionSource.empty() ? std::wstring(L"无") : site.conditionSource});
        group.fields.push_back({L"限定映像散列", site.imageSha256 ? Widen(*site.imageSha256) : std::wstring(L"未指定")});
        groups.push_back(std::move(group));
    }

    // 执行组整体：状态、成员与草稿数、联停策略与保存位置。
    Ui::FieldGroup overall{L"执行组", {}};
    overall.fields.push_back({L"状态", GroupStateText(page.shown.result.state)});
    overall.fields.push_back({L"成员", std::to_wstring(page.shown.result.members.size())});
    overall.fields.push_back({L"草稿（未启动）", std::to_wstring(page.sites.size())});
    overall.fields.push_back({L"命中后暂停其他成员", page.shown.result.holdPeersOnHit ? L"已启用" : L"未启用"});
    overall.fields.push_back({L"保存", page.shown.archive.writerHeld ? L"正在保存到项目" :
        page.shown.archive.configured ? L"已配置项目" : L"不保存（只控制）"});
    groups.push_back(std::move(overall));

    const auto key = GroupsKey(groups); // 内容不变时不重写字段视图。
    if (key != page.summaryText) {
        page.summaryText = key;
        Ui::SetFieldListGroups(page.details, std::move(groups));
    }
}

void UpdateStatusLine(Page& page)
{
    // 优先级：关闭中 → 会话 → 最近失败 → 保存失败 → 进行中 → 收尾 → 下一步提示。
    using Kind = Ui::ParameterStatusKind;
    Kind kind = Kind::Hint; // 状态类别。
    std::wstring text; // 状态文字。
    const auto& archive = page.shown.archive;
    const bool authorized = ::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool needsFolder = (::SendMessageW(page.autoSaveExecution, BM_GETCHECK, 0, 0) == BST_CHECKED ||
        ::SendMessageW(page.openProject, BM_GETCHECK, 0, 0) == BST_CHECKED) && InputText(page.projectDirectory).empty();
    if (page.retiring) {
        kind = Kind::Blocked;
        text = L"页面正在关闭，执行组动作已停用";
    } else if (!page.shown.active) {
        kind = Kind::Blocked;
        text = L"后台会话未启动，可点“重试后台会话”" + (page.shown.diagnostic.empty() ? std::wstring() : L"：" + page.shown.diagnostic);
    } else if (!page.error.empty()) {
        kind = Kind::Failure;
        text = page.error;
    } else if (!page.shown.diagnostic.empty()) {
        kind = Kind::Failure;
        text = page.shown.diagnostic;
    } else if (!archive.setup) {
        kind = Kind::Failure;
        text = L"保存设置失败：" + LightProjectResultText(archive.setup);
    } else if (archive.saved && !archive.saved->status) {
        kind = Kind::Failure;
        text = L"保存失败：" + LightProjectResultText(archive.saved->status);
    } else if (archive.memberSetup && !*archive.memberSetup) {
        kind = Kind::Failure;
        text = L"追加成员失败：" + LightProjectResultText(*archive.memberSetup);
    } else if (archive.autoSaveStopped) {
        kind = Kind::Failure;
        text = L"自动保存已停止：" + LightProjectResultText(archive.automaticStatus);
    } else if (page.shown.busy) {
        kind = Kind::Running;
        text = L"正在处理…";
    } else if (page.shown.closing) {
        kind = Kind::Blocked;
        text = L"执行组尚未完全结束，可再次点“结束执行组”";
    } else if (page.shown.canStart) {
        if (page.sites.empty()) {
            text = L"选择进程并填写站点后点“加入草稿”";
        } else if (!authorized) {
            kind = Kind::Blocked;
            text = L"勾选授权后才能启动执行组";
        } else if (needsFolder) {
            kind = Kind::Blocked;
            text = L"打开已有项目或自动保存需要填写项目文件夹";
        } else {
            text = L"点“启动执行组”开始";
        }
    } else if (SelectedRows(page).empty()) {
        text = L"选择成员后可暂停、继续、单步或读取内存";
    } else {
        text = L"单步、读取内存与保存需要只选一个已停下的成员";
    }
    Ui::SetParameterStatus(page.statusLine, kind, text);
}

} // namespace Ksword::Features::BehaviorAnalysis::execution_group_page
