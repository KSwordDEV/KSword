// 行为规则页的命令：读取、应用、恢复默认、放弃修改、选择/导出规则文件、支持清单、编辑条件，
// 以及接收后台事务结果。写文件前一律用共享确认框说明目标、后果与能否撤销；
// 文件读写都在唯一的后台槽里执行，界面线程只冻结请求值。

#include "BehaviorRulesPageState.h"
#include "RuleConditionInput.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/RuleVariableCatalog.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/ConfirmAction.h"

#include <commdlg.h>

#include <algorithm>
#include <cstdint>
#include <cwchar>
#include <filesystem>
#include <optional>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis::behavior_rules {
namespace {

using ks::r3::process::Utf8ToWide;

// 页面在模态窗口（确认框、文件选择、条件编辑器）返回后是否仍是同一个页面。
// 调用：PageAlive(hwnd, identity)；identity 为进入模态前记下的页面指针值。
bool PageAlive(HWND hwnd, LONG_PTR identity)
{
    return ::IsWindow(hwnd) && ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) == identity;
}

// 程序写入草稿（不算用户修改）。调用：SetDraftText(page, text)。
void SetDraftText(RulesPage& page, const std::wstring& text)
{
    page.settingDraft = true;
    ::SetWindowTextW(page.editor, text.c_str());
    page.settingDraft = false;
}

// 返回当前选中行的行键；没有选中返回空。
std::wstring SelectedKey(const RulesPage& page)
{
    const auto* entry = SelectedRule(page);
    return entry ? entry->key : std::wstring();
}

// 提交一次后台文件事务；完成后由 ReceiveRules 发布结果。
// 调用：RequestRules(page, work, loading)；loading=true 时规则表为空期间显示读取中遮罩。
void RequestRules(RulesPage& page, Ui::AsyncSnapshotTask<RuleCatalog>::Work work, bool loading)
{
    if (page.retiring || !page.task || page.task->running()) {
        return;
    }
    page.loading = loading;
    page.task->request(std::move(work), [&page](std::uint64_t, std::optional<RuleCatalog>&& result, std::exception_ptr error) {
        ReceiveRules(page, std::move(result), error);
    });
    if (!page.task->running()) {
        page.loading = false;
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"后台操作没有开始，请稍后重试；草稿已保留。");
    }
    UpdateRulesSummary(page);
    UpdateRulesOverlay(page);
    UpdateRuleControls(page);
}

// 原生 JSON 文件选择框；返回绝对路径，取消返回空。
// 调用：ChooseRuleFile(owner, save, title)；save=true 为另存对话框。
std::optional<std::wstring> ChooseRuleFile(HWND owner, bool save, const wchar_t* title)
{
    std::wstring path(32768, L'\0'); // 长路径缓冲。
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(owner, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrTitle = title;
    dialog.lpstrFilter = L"规则文件 (*.json)\0*.json\0所有文件\0*.*\0";
    dialog.lpstrDefExt = L"json";
    dialog.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT |
        (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    if (!(save ? ::GetSaveFileNameW(&dialog) : ::GetOpenFileNameW(&dialog))) {
        return std::nullopt;
    }
    path.resize(std::wcslen(path.c_str()));
    return path;
}

// 清除所有未应用修改的标记（草稿已与规则文件一致）。
void ClearPendingMarks(RulesPage& page)
{
    page.draftDirty = false;
    page.rawEdited = false;
    page.pendingEdits.clear();
    ++page.editRevision;
}

// 发布完成后统一刷新表格、摘要、遮罩、详情与按钮。
void RefreshAfterChange(RulesPage& page, const std::wstring& selectKey)
{
    ReinstallRuleRows(page, selectKey);
    UpdateRulesSummary(page);
    UpdateRulesOverlay(page);
    UpdateRuleDetails(page, true);
    UpdateRuleControls(page);
}

} // namespace

std::wstring RuleEditorText(HWND editor)
{
    const int length = ::GetWindowTextLengthW(editor); // 当前文字长度，不截断长 JSON。
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const int copied = ::GetWindowTextW(editor, text.data(), length + 1);
    text.resize(static_cast<std::size_t>((std::max)(0, copied)));
    return text;
}

void ReloadRules(RulesPage& page, bool includeSourceRules)
{
    // 冻结路径值交给后台；读取不会通知正在进行的监控重新加载规则。
    const std::wstring profile = page.profilePath;
    const std::wstring support = page.supportPath;
    RequestRules(page, [profile, support, includeSourceRules] {
        return LoadRuleCatalog(profile, support, includeSourceRules);
    }, true);
}

void ApplyRules(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running() || !page.draftDirty) {
        return;
    }
    std::string bytes; // 本次应用冻结的草稿（UTF-8）。
    if (!DraftUtf8(RuleEditorText(page.editor), bytes)) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"草稿为空、含无法保存的字符或超过 4 MiB，没有应用；请修改后重试。");
        return;
    }
    if (!page.baselineKnown) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"规则文件当前无法读取，不能确认是否被其它程序修改；请先重新读取。",
            kReload, L"重新读取");
        return;
    }
    // 确认：写明覆盖哪个文件、何时生效、能否撤销。
    Ui::ConfirmActionRequest request;
    request.title = L"应用规则修改";
    request.heading = L"用草稿覆盖规则文件？";
    request.targets = {{L"规则文件", page.profilePath}};
    if (!page.pendingEdits.empty() && !page.rawEdited) {
        request.targets.push_back({L"修改的规则", std::to_wstring(page.pendingEdits.size()) + L" 条"});
    }
    request.consequence = L"规则文件会被草稿替换。之后开始的监控使用新规则，正在进行的监控不受影响。";
    request.reversibility = L"覆盖后不能撤销；需要保留当前规则时，请先用“更多 → 导出当前规则”另存一份。";
    if (page.defaultExists) {
        request.reversibility += L"也可以用“恢复默认”回到出厂规则。";
    } else if (page.baselineExists) {
        request.reversibility += L"第一次应用时，当前规则会另存为出厂默认副本。";
    }
    request.confirmText = L"应用修改";
    request.risk = Ui::ConfirmRisk::High;
    const HWND hwnd = page.hwnd;                              // 确认框是模态的，返回后先核对页面。
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    if (!Ui::ConfirmAction(hwnd, request) || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    ApplyRequest apply; // 全部为值的冻结请求。
    apply.path = page.profilePath;
    apply.supportPath = page.supportPath;
    apply.defaultPath = page.defaultPath;
    apply.baseline = page.baseline;
    apply.baselineExists = page.baselineExists;
    apply.bytes = std::move(bytes);
    apply.restoring = false;
    RequestRules(page, [apply] { return ApplyRuleDraft(apply); }, false);
}

void RequestRestoreDefault(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running() || !page.defaultExists) {
        return;
    }
    if (!page.baselineKnown) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"规则文件当前无法读取，不能确认是否被其它程序修改；请先重新读取。",
            kReload, L"重新读取");
        return;
    }
    Ui::ConfirmActionRequest request;
    request.title = L"恢复默认规则";
    request.heading = L"用出厂默认规则覆盖规则文件？";
    request.targets = {{L"规则文件", page.profilePath}, {L"出厂默认", page.defaultPath}};
    request.consequence = L"当前规则（包括已应用的修改）会被出厂默认规则替换，之后开始的监控使用默认规则。";
    if (page.draftDirty) {
        request.consequence += L"未应用的草稿也会丢弃。";
    }
    request.reversibility = L"覆盖后不能撤销；需要保留当前规则时，请先用“更多 → 导出当前规则”另存一份。";
    request.confirmText = L"恢复默认";
    request.risk = Ui::ConfirmRisk::High;
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    if (!Ui::ConfirmAction(hwnd, request) || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    ApplyRequest restore; // 恢复默认：读取默认副本后走同一应用流程。
    restore.path = page.profilePath;
    restore.supportPath = page.supportPath;
    restore.defaultPath = page.defaultPath;
    restore.baseline = page.baseline;
    restore.baselineExists = page.baselineExists;
    restore.restoring = true;
    RequestRules(page, [restore] { return RestoreDefaultRules(restore); }, false);
}

void DiscardRuleDraft(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running() || !page.draftDirty) {
        return;
    }
    Ui::ConfirmActionRequest request;
    request.title = L"放弃修改";
    request.heading = L"放弃草稿中未应用的修改？";
    request.targets = {{L"规则文件", page.profilePath}};
    request.consequence = L"草稿恢复为规则文件中的内容，规则文件本身不受影响。";
    request.reversibility = L"放弃后无法找回这些修改。";
    request.confirmText = L"放弃修改";
    request.risk = Ui::ConfirmRisk::Normal;
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    if (!Ui::ConfirmAction(hwnd, request) || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    const std::wstring selected = SelectedKey(page);
    SetDraftText(page, page.baselineExists ? Utf8ToWide(page.baseline) : std::wstring());
    ClearPendingMarks(page);
    RefreshAfterChange(page, selected);
    ShowRulesMessage(page, Ui::MessageLevel::Info, L"已放弃未应用的修改。");
}

void ChooseRulesFile(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running()) {
        return;
    }
    const HWND hwnd = page.hwnd; // 文件选择框会泵消息，返回后先核对页面。
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    const auto chosen = ChooseRuleFile(hwnd, false, L"选择规则文件");
    if (!chosen || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    // 后台用正式加载器检查所选文件；能读到就载入草稿，应用后写回规则文件位置。
    const std::wstring file = *chosen;
    const std::wstring support = page.supportPath;
    RequestRules(page, [file, support] {
        auto result = LoadRuleCatalog(file, support, false);
        result.operation = RuleCatalog::Operation::Import;
        result.replaceDraft = result.captured;
        result.failed = !result.valid;
        if (result.valid) {
            result.message = L"已把 " + file + L" 载入草稿，点“应用修改”后写入规则文件；规则表仍显示当前规则文件。";
        } else if (result.captured) {
            result.message = L"所选文件有错误，已载入草稿并打开原文，可以修改后再应用：" + result.loadAdvice;
        } else {
            result.message = L"无法读取所选文件：" + result.loadProblem + L"。" + result.loadAdvice;
        }
        return result;
    }, false);
}

void ExportRules(RulesPage& page, bool draft)
{
    if (page.retiring || !page.task || page.task->running()) {
        return;
    }
    std::string draftBytes; // 导出草稿时冻结的草稿内容。
    if (draft && !DraftUtf8(RuleEditorText(page.editor), draftBytes)) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"草稿为空或含无法保存的字符，没有导出。");
        return;
    }
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    const auto chosen = ChooseRuleFile(hwnd, true, draft ? L"导出草稿" : L"导出当前规则");
    if (!chosen || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    // 导出位置不能是规则文件本身（含硬链接、符号链接），写入规则文件只能走“应用修改”。
    const auto destination = std::filesystem::path(*chosen).lexically_normal();
    const auto actual = std::filesystem::path(page.profilePath).lexically_normal();
    std::error_code aliasError;
    if (::_wcsicmp(destination.c_str(), actual.c_str()) == 0 || std::filesystem::equivalent(destination, actual, aliasError)) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"导出位置不能是规则文件本身，请另选位置；写入规则文件请用“应用修改”。");
        return;
    }
    const std::wstring sourceFile = draft ? std::wstring() : page.profilePath; // 导出当前规则时在后台重新读取文件。
    const std::wstring target = *chosen;
    RequestRules(page, [sourceFile, payload = std::move(draftBytes), target, draft] {
        return ExportRuleBytes(sourceFile, payload, target, draft);
    }, false);
}

void ChooseSupportCatalog(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running()) {
        return;
    }
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    const auto chosen = ChooseRuleFile(hwnd, false, L"选择支持清单（sandbox-rule-support.json）");
    if (!chosen || !PageAlive(hwnd, identity) || page.retiring || page.task->running()) {
        return;
    }
    page.supportPath = *chosen;
    ReloadRules(page, false);
}

void EditSelectedRuleCondition(RulesPage& page)
{
    if (page.retiring || !page.task || page.task->running() || page.rawView) {
        return;
    }
    const auto* entry = SelectedRule(page);
    if (!entry) {
        ShowRulesMessage(page, Ui::MessageLevel::Info, L"先在规则表中选中一条规则。");
        return;
    }
    if (!entry->editable) {
        ShowRulesMessage(page, Ui::MessageLevel::Info, entry->lockedReason);
        return;
    }
    // 在草稿原文里找到这条规则的条件字符串（草稿可能已含之前的修改）。
    const std::wstring snapshot = RuleEditorText(page.editor); // 编辑前的草稿，编辑后用来确认草稿没被改动。
    PredicateLocation location;
    std::wstring problem; // 找不到条件的原因。
    if (!FindRulePredicate(snapshot, entry->list, entry->ruleId, location, &problem)) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, problem, kToggleRaw, L"查看原文");
        return;
    }
    const std::wstring key = entry->key;    // 条目可能在模态期间被替换，先复制行键。
    const std::wstring original = location.decoded;
    std::wstring source = original;          // 条件编辑器里的草稿。
    std::wstring correction;                 // 上一次“保留修改”没通过的原因，带回编辑器。
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    // 条件编辑器是模态窗口；只有“保留修改”才写回草稿，规则文件要等“应用修改”。
    while (EditRuleConditionText(hwnd, source, Ksword::BehaviorAnalysis::Rules::RuleVariableContext::ApiObservation, correction)) {
        if (!PageAlive(hwnd, identity)) {
            return;
        }
        if (source == original) {
            return; // 没有改动，保留原 JSON 转义写法。
        }
        if (page.retiring || page.task->running() || RuleEditorText(page.editor) != snapshot) {
            ShowRulesMessage(page, Ui::MessageLevel::Warning, L"编辑期间草稿发生了变化，这次修改没有写入草稿，请重新编辑。");
            return;
        }
        std::string encoded; // 新条件的 UTF-8。
        if (!source.empty() && !DraftUtf8(source, encoded)) {
            correction = L"条件含无法保存的字符，请修改后再点“保留修改”，或点“取消”。";
            continue;
        }
        const std::wstring replacement = Utf8ToWide(Ksword::Evidence::WriteJson(Ksword::Evidence::JsonValue::makeString(std::move(encoded))));
        if (snapshot.size() - (location.end - location.begin) + replacement.size() > kProfileBytes) {
            correction = L"修改后规则文件会超过 4 MiB 上限，请缩短条件后再保留。";
            continue;
        }
        // 只替换这一条条件字符串，不重排整份规则文件。
        ::SendMessageW(page.editor, EM_SETSEL, static_cast<WPARAM>(location.begin), static_cast<LPARAM>(location.end));
        ::SendMessageW(page.editor, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(replacement.c_str()));
        page.draftDirty = true;
        page.pendingEdits[key] = source;
        ++page.editRevision;
        RefreshAfterChange(page, key);
        ShowRulesMessage(page, Ui::MessageLevel::Info, L"条件已修改，点“应用修改”后写入规则文件。");
        return;
    }
}

void HandleRuleEditorChange(RulesPage& page)
{
    if (page.settingDraft) {
        return;
    }
    page.draftDirty = true;
    if (page.rawView) {
        page.rawEdited = true; // 原文直接修改，规则表无法逐条标注。
    }
    UpdateRuleControls(page);
}

void ReceiveRules(RulesPage& page, std::optional<RuleCatalog>&& result, std::exception_ptr error)
{
    page.loading = false;
    if (error || !result) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, L"规则文件操作失败，规则文件和草稿都没有改动。");
        UpdateRulesSummary(page);
        UpdateRulesOverlay(page);
        UpdateRuleControls(page);
        return;
    }
    RuleCatalog& catalog = *result; // 本次事务结果。
    const std::wstring selected = SelectedKey(page);

    // 导入：只替换草稿，规则表仍显示规则文件。
    if (catalog.operation == RuleCatalog::Operation::Import) {
        if (catalog.replaceDraft) {
            SetDraftText(page, catalog.draft);
            page.draftDirty = true;
            page.rawEdited = true;
            page.pendingEdits.clear();
            ++page.editRevision;
            if (!catalog.valid) {
                SetRawView(page, true); // 文件有错误：打开原文方便修改。
            }
        }
        ShowRulesMessage(page, catalog.failed ? (catalog.replaceDraft ? Ui::MessageLevel::Warning : Ui::MessageLevel::Error) :
            Ui::MessageLevel::Info, catalog.message);
        RefreshAfterChange(page, selected);
        return;
    }
    // 导出：只报告结果。
    if (catalog.operation == RuleCatalog::Operation::Export) {
        ShowRulesMessage(page, catalog.failed ? Ui::MessageLevel::Error : Ui::MessageLevel::Success, catalog.message);
        UpdateRuleControls(page);
        return;
    }
    // 应用 / 恢复没有写入：规则文件与草稿保持原样。
    const bool writing = catalog.operation == RuleCatalog::Operation::Apply || catalog.operation == RuleCatalog::Operation::Restore;
    if (writing && !catalog.applied) {
        ShowRulesMessage(page, Ui::MessageLevel::Error, catalog.message);
        UpdateRuleControls(page);
        return;
    }

    // 读取，或应用/恢复后的重新读取：发布规则文件的当前状态。
    page.defaultExists = catalog.defaultExists;
    page.baselineExists = catalog.fileExists;
    page.baselineKnown = catalog.captured || !catalog.fileExists;
    if (catalog.captured) {
        page.baseline = catalog.bytes;
    } else if (!catalog.fileExists) {
        page.baseline.clear();
    }
    if (catalog.applied || !page.draftDirty) {
        // 规则文件已更新或草稿没有修改：草稿跟随规则文件。
        SetDraftText(page, catalog.captured ? catalog.draft : std::wstring());
        ClearPendingMarks(page);
    }
    if (catalog.sourceLoaded) {
        page.sourceEntries = std::move(catalog.sourceEntries);
        page.sourceNote = catalog.sourceNote;
    }
    page.loadProblem = catalog.loadProblem;
    page.loadAdvice = catalog.loadAdvice;
    page.parseError = catalog.parseError;
    if (catalog.valid) {
        page.rulesValid = true;
        page.usesSupportCatalog = catalog.usesSupportCatalog;
        page.fileSummary = catalog.summary;
        page.entries = std::move(catalog.entries);
        page.entries.insert(page.entries.end(), page.sourceEntries.begin(), page.sourceEntries.end());
        Ui::MessageLevel level = Ui::MessageLevel::Info; // 上一次读取失败的消息在读取成功后收起。
        if (!catalog.applied && Ui::GetMessageBarLevel(page.messageBar, level) && level == Ui::MessageLevel::Error) {
            Ui::HideMessageBar(page.messageBar);
        }
    } else if (!page.entries.empty()) {
        // 保留上一次成功的规则表，用消息条说明这次读取失败。
        ShowRulesMessage(page, Ui::MessageLevel::Error, catalog.loadProblem + L"：" + catalog.loadAdvice,
            kChooseRulesFile, L"选择规则文件");
    } else {
        page.rulesValid = false;
    }
    if (catalog.applied) {
        ShowRulesMessage(page, catalog.failed ? Ui::MessageLevel::Warning : Ui::MessageLevel::Success, catalog.message);
    }
    RefreshAfterChange(page, selected);

    // ShowBehaviorAnalysisRule 在读取期间发来的定位请求。
    if (!page.pendingShowRule.empty()) {
        const std::string ruleId = page.pendingShowRule;
        page.pendingShowRule.clear();
        if (!SelectRuleById(page, ruleId)) {
            ShowRulesMessage(page, Ui::MessageLevel::Info, L"规则库中没有规则 " + Utf8ToWide(ruleId) + L"。");
        }
    }
}

} // namespace Ksword::Features::BehaviorAnalysis::behavior_rules
