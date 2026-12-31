#include "BehaviorAnalysisPage.h"
#include "ProjectReplay.h"
#include "ArchivedMemoryPayloadWindow.h"
#include "RuleConditionInput.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/DetailLayoutHost.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"
#include "../../Ui/WorkspaceHost.h"
#include "../../Ui/ExportUtil.h"
#include "../../Core/PathUtils.h"
#include "../Monitor/MonitorFeature.h"

#include <commdlg.h>
#include <filesystem>
#include <fstream>
#include <cwchar>

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

using Ui::Scale;
using ks::r3::process::Utf8ToWide;
namespace Rules = Ksword::BehaviorAnalysis::Rules;
constexpr wchar_t kClass[] = L"KswordLight.BehaviorAnalysisWorkspacePage";
constexpr UINT kProjectChanged = WM_APP + 1011, kRulesLoaded = WM_APP + 1012;
constexpr UINT kNotesLoaded = WM_APP + 1013;
enum : int { kNew = 58801, kOpen, kReplay, kCapture, kReload, kList, kDetails, kStatus,
    kEditRules, kImportRules, kExportRules, kApplyRules, kSupportCatalog, kRuleEditor, kExportDraft, kEditCondition,
    kNoteLabel, kNoteEditor, kSaveNote, kDiscardNote, kReadNotes, kEditNote, kOpenApiMonitor, kMemoryPayload, kSampleDetails };
constexpr std::size_t kProfileBytes = 4 * 1024 * 1024; // 含完整原规则组时沿正式加载器的大小上限。
namespace Project = Ksword::BehaviorAnalysis;

struct NoteDraft {
    std::shared_ptr<const ProjectReplayCatalog> catalog; // 首次编辑冻结的原项目/真实修订。
    ProjectReplayRequest target;
    std::string baseline;
    std::wstring text;
};

struct ProjectNotes {
    std::shared_ptr<const ProjectReplayCatalog> catalog;
    std::vector<Project::SampleInfo> samples;
    std::vector<Project::SampleNote> notes;
    std::wstring problem;
    bool saved = false;
};

// 输入同一提示的中英原文，按当前界面语言返回显示文本；不改变项目数据。
const wchar_t* NoteText(const wchar_t* zh, const wchar_t* en) {
    return PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? zh : en;
}

struct RuleCatalog {
    enum class Operation { Read, Import, Apply, Export }; // 原异步槽的文件事务类型，不表示运行采样规则改变。
    Operation operation = Operation::Read; // 完成时按事务类型决定是否发布目录。
    std::vector<Ui::VirtualListRow> rows; // 当前正式规则及未支持条目的显示行。
    std::vector<std::wstring> documents; // 与行一一对应的原字段详情。
    std::wstring diagnostic; // 配置身份、范围统计及真实失败原因。
    std::wstring path; // 本次读取或应用的真实配置路径。
    std::string bytes; // 原文件原字节，导出与并发覆盖检查使用此值。
    std::wstring draft; // 导入或打开的可编辑草稿，失败也保留。
    bool valid = false; // 正式数据库是否完整加载成功。
    bool captured = false; // 是否读到了前后一致的完整文件，空文件也有明确基线。
    bool replaceDraft = false; // 仅显式打开或导入才替换编辑器。
    bool applied = false; // 只有验证及原子替换成功后置位。
};

struct WorkspacePage {
    HWND hwnd = nullptr;
    HWND create = nullptr, open = nullptr, replay = nullptr, capture = nullptr, reload = nullptr, apiMonitor = nullptr;
    HWND memoryPayload = nullptr; // 已有采样工具区，只冻结所选行的归档身份。
    HWND sampleDetails = nullptr;
    std::unique_ptr<Ui::DetailLayoutHost> detailHost; // 原生共享宿主只接管布局，仍使用本页唯一详情文档。
    HWND details = nullptr, status = nullptr, tooltip = nullptr;
    HWND editRules = nullptr, importRules = nullptr, exportRules = nullptr, applyRules = nullptr; // 原格式JSON管理动作。
    HWND supportCatalog = nullptr, editor = nullptr; // 正式JSON草稿复用Light文本查找/替换控件。
    HWND exportDraft = nullptr; // 失败草稿也可另存，不冒充当前有效配置。
    HWND editCondition = nullptr; // 只编辑JSON草稿中用户完整选择的条件字符串。
    bool editing = false, draftDirty = false, settingDraft = false; // 编辑状态与已加载目录分离。
    std::wstring supportPath; // 用户选择的原支持目录，空值时寻找随附目录。
    std::wstring profilePath; // 唯一实际使用路径，不能由导入文件名改写。
    std::string baseline; // 最近显式读取或成功应用的原配置，用于拒绝静默覆盖外部编辑。
    Ui::VirtualListView list;
    std::shared_ptr<BehaviorAnalysisWorkspace> workspace;
    std::shared_ptr<const ProjectReplayCatalog> shownCatalog;
    std::unique_ptr<Ui::AsyncSnapshotTask<RuleCatalog>> task;
    HWND noteLabel = nullptr, noteEditor = nullptr, saveNote = nullptr, discardNote = nullptr, readNotes = nullptr, editNote = nullptr;
    std::unique_ptr<Ui::AsyncSnapshotTask<ProjectNotes>> noteTask; // 同一个槽串行读备注/显式保存。
    std::optional<ProjectNotes> projectNotes;
    std::optional<NoteDraft> noteDraft;
    std::shared_ptr<const ProjectReplayCatalog> requestedNotes;
    bool settingNote = false;
    bool noteSaveFailed = false; // 保存失败后原按钮提供重试，草稿与首次编辑基准保持不变。
    std::wstring noteStatus;
    std::optional<RuleCatalog> rules;
    std::wstring shownDetails;
    bool rulesPage = false;
    bool retiring = false;
};

// 输入明确路径和大小预算，输出完整原字节；不在UI线程读文件。
bool ReadRuleBytes(const std::filesystem::path& path, std::size_t limit, std::string& bytes) {
    bytes.clear();
    std::ifstream input(path, std::ios::binary); // 当前文件句柄，避免通过格式化导出改变原内容。
    if (!input) return false;
    bytes.assign(limit + 1, '\0');
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (input.bad() || !input.eof() || static_cast<std::size_t>(input.gcount()) > limit) {
        bytes.clear(); // 超限或部分读取不能变成可应用的导入草稿。
        return false;
    }
    bytes.resize(static_cast<std::size_t>(input.gcount()));
    return true;
}

// 从既有JSON元数据取显示文本；缺失字段保持空，不补造支持状态。
std::string JsonText(const Ksword::Evidence::JsonValue& object, std::string_view key) {
    std::string text; // 输出字段原值。
    const auto* value = object.find(key);
    if (value) value->tryGetString(text);
    return text;
}

// 只翻译正式目录已有原因码，未知码保留原文；不在UI中重新判定条件是否支持。
std::wstring SupportReasons(const Ksword::Evidence::JsonValue& entry) {
    const auto* value = entry.find("reasons"); // 原支持目录的一条或多条拒绝原因。
    const auto* reasons = value ? value->asArray() : nullptr;
    if (!reasons || reasons->empty()) return L"未提供原因";
    std::wstring output; // 多原因保持原顺序，详情仍提供完整原始JSON。
    for (const auto& item : *reasons) {
        std::string code; // 单条原原因码，不能由字符串内容推断新的支持状态。
        if (!item.tryGetString(code)) continue;
        if (!output.empty()) output += L"；";
        if (code == "no-supported-event-source") output += L"未接入所需事件来源";
        else if (code == "source-missing-event-type") output += L"来源未声明事件类型";
        else if (code == "no-definite-match-in-current-api-domain") output += L"当前API输入域无法确定匹配";
        else if (code == "target-expression-budget") output += L"转换后的表达式超过预算";
        else if (code.starts_with("unsupported-condition:")) output += L"未支持的条件";
        else if (code.starts_with("invalid-condition:")) output += L"来源条件格式无效";
        else if (code.starts_with("unmapped-source-field:")) output += L"来源字段尚无映射";
        else if (code.starts_with("unsupported-pattern:")) output += L"未支持的匹配模式";
        else { output += Utf8ToWide(code); continue; }
        output += L"（" + Utf8ToWide(code) + L"）";
    }
    return output.empty() ? L"原因格式无效；请查看原始条目" : output;
}

// 读取正式支持目录，只做来源与范围展示，不把原始条件交给另一规则解释器。
void AppendSupportCatalog(RuleCatalog& result, const Rules::ApiPresetDatabase& database, std::filesystem::path path) {
    if (path.empty()) {
        auto directory = std::filesystem::path(result.path).parent_path(); // 先找发布profiles，再找仓库随附文档。
        for (unsigned level = 0; level < 6 && !directory.empty(); ++level) {
            for (const auto& relative : {std::filesystem::path(L"sandbox-rule-support.json"),
                std::filesystem::path(L"docs/behavior-analysis-planning/sandbox-rule-support.json")}) {
                std::error_code error; // 目录探测失败不替代正式加载错误。
                const auto candidate = directory / relative;
                if (std::filesystem::is_regular_file(candidate, error)) { path = candidate; break; }
            }
            if (!path.empty()) break;
            const auto parent = directory.parent_path();
            if (parent == directory) break;
            directory = parent;
        }
    }
    std::string bytes; // 支持目录原字节与配置原字节独立。
    if (path.empty() || !ReadRuleBytes(path, 8 * 1024 * 1024, bytes)) {
        result.diagnostic += L"\r\n支持目录未载入；未支持数量未知。请选择现有 sandbox-rule-support.json。";
        return;
    }
    const auto parsed = Ksword::Evidence::ParseJson(bytes); // 使用原无损JSON读端，不执行目录条件。
    const auto* rulesValue = parsed.ok() ? parsed.value.find("rules") : nullptr;
    const auto* entries = rulesValue ? rulesValue->asArray() : nullptr;
    const auto sourceId = JsonText(parsed.value, "sourceId");
    const auto sourceVersion = JsonText(parsed.value, "sourceVersion");
    const auto sourceHash = JsonText(parsed.value, "sourceFileSha256");
    const bool matched = !database.sandboxRules.empty() && std::all_of(database.sandboxRules.begin(), database.sandboxRules.end(),
        [&](const auto& rule) { return rule.description.sourceId == sourceId &&
            rule.description.sourceVersion == sourceVersion && rule.description.sourceFileSha256 == sourceHash; });
    if (!entries || entries->size() > 4096 || !matched) {
        result.diagnostic += L"\r\n支持目录无效或与当前配置来源不匹配，未发布其支持结论。";
        return;
    }
    std::size_t unsupported = 0; // 只统计目录逐项声明的unsupported，不硬编码595。
    for (const auto& entry : *entries) {
        if (JsonText(entry, "status") != "unsupported") continue;
        const auto id = JsonText(entry, "sourceRuleId"); // 原来源ID与原始条件在详情中完整保留。
        const auto reason = SupportReasons(entry); // 中文解释与原始原因码并列，不隐藏缺失范围。
        Ui::VirtualListRow row;
        row.stableKey = Utf8ToWide(sourceId + "/unsupported/" + id);
        row.cells = {Utf8ToWide(id), reason}; // 原支持状态保留在详情，不再占用来源状态列。
        result.rows.push_back(std::move(row));
        result.documents.push_back(L"未支持：本条不在正式已准备规则中求值。\r\n" +
            Utf8ToWide(Ksword::Evidence::WriteJson(entry, 2)));
        ++unsupported;
    }
    result.diagnostic += L"\r\n未支持 " + std::to_wstring(unsupported) + L" 条 · 支持目录 " + path.wstring() +
        L"\r\n系统ETW、Security、PowerShell等来源不能由Agent生命周期事件代替。";
}

// 规则页只消费正式数据库；配置、摘要和目录必须来自相同原字节。
RuleCatalog LoadRuleCatalog(const std::wstring& path, const std::wstring& supportPath) {
    RuleCatalog result;
    result.path = path;
    if (!ReadRuleBytes(path, kProfileBytes, result.bytes)) {
        result.diagnostic = L"规则配置无法读取或超过正式大小上限：" + path;
        return result;
    }
    const auto database = Rules::ParseApiPresetDatabase(result.bytes); // 目录、编辑原文和应用基线来自这一次实际读取。
    result.captured = true;
    result.draft = Utf8ToWide(result.bytes);
    if (!database.error.empty())
    {
        result.diagnostic = L"规则库读取失败：" + Utf8ToWide(database.error);
        return result;
    }
    result.valid = true;
    const auto append = [&](const std::vector<Rules::ApiPresetDefinition>& definitions, const wchar_t* kind) {
        for (const auto& definition : definitions)
        {
            const auto& behavior = definition.description;
            const auto& summary = behavior.summaryZh.empty() ? behavior.summary : behavior.summaryZh;
            Ui::VirtualListRow row;
            row.stableKey = std::wstring(kind) + L"/" + Utf8ToWide(behavior.sourceId + "/" + behavior.ruleId);
            row.cells = {Utf8ToWide(behavior.ruleId), Utf8ToWide(summary)}; // 目录仅展示标识与行为说明。
            result.rows.push_back(std::move(row));
            const auto document = Ksword::Evidence::JsonValue::makeObject({
                {"behavior", Rules::ApiPresetBehaviorDocument(behavior)},
                {"predicate", Ksword::Evidence::JsonValue::makeString(definition.predicate)},
                {"presetSet", Ksword::Evidence::JsonValue::makeString(database.presetSet)},
                {"sourceSha256", Ksword::Evidence::JsonValue::makeString(database.sourceSha256)}});
            result.documents.push_back(L"已支持范围以predicate和source.scope为准；source.unsupportedEventTypes仍未支持。\r\n" +
                Utf8ToWide(Ksword::Evidence::WriteJson(document, 2)));
        }
    };
    append(database.profiles[0], L"汇总分类");
    append(database.profiles[1], L"细分类别");
    append(database.behaviorRules, L"自有行为");
    append(database.sandboxRules, L"API分支已转换");
    result.diagnostic = L"配置：" + path + L"\r\n版本 " + Utf8ToWide(database.presetSet) + L" · SHA256 " +
        Utf8ToWide(database.sourceSha256) + L"\r\n分类 " + std::to_wstring(database.profiles[0].size() + database.profiles[1].size()) +
        L" · 自有行为 " + std::to_wstring(database.behaviorRules.size()) + L" · API分支 " + std::to_wstring(database.sandboxRules.size());
    if (database.sandboxOriginalRules)
    {
        const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 新来源文案按当前线程语言显示，原规则双语原值均保留。
        for (const auto& prepared : *database.sandboxOriginalRules)
        {
            const auto& identity = prepared->identity(); // 同一个后端准备结果，不执行另一套UI解释器。
            const auto text = Rules::SandboxOriginalDisplayText(database, identity); // 原生目录沿用同一冻结产品文案。
            const auto& title = chinese && !text.titleZh.empty() ? text.titleZh : text.title; // 当前语言名称。
            const auto& summary = chinese && !text.summaryZh.empty() ? text.summaryZh : text.summary; // 当前语言说明。
            Ui::VirtualListRow row;
            row.stableKey = L"sandbox-original/" + Utf8ToWide(identity.id);
            row.cells = {Utf8ToWide(identity.id), Utf8ToWide(title) + L" · " + Utf8ToWide(summary)};
            // 准备诊断继续进入下方同条详情，不用常驻状态列重复规则库加载状态。
            result.rows.push_back(std::move(row));
            Ksword::Evidence::JsonArray diagnostics; // 原诊断逐条保留条件、模式原因及字节坐标。
            for (const auto& diagnostic : prepared->diagnostics())
            {
                using V = Ksword::Evidence::JsonValue;
                diagnostics.push_back(V::makeObject({{"code", V::makeString(diagnostic.code)},
                    {"condition", V::makeString(diagnostic.condition)}, {"detail", V::makeString(diagnostic.detail)},
                    {"byteOffset", V::makeUInt(diagnostic.byteOffset)}}));
            }
            using V = Ksword::Evidence::JsonValue;
            const auto document = V::makeObject({{"source", database.sandboxOriginalSource},
                {"title", V::makeString(text.title)}, {"titleZh", V::makeString(text.titleZh)},
                {"summary", V::makeString(text.summary)}, {"summaryZh", V::makeString(text.summaryZh)},
                {"originalRule", prepared->originalRule()}, {"preparationDiagnostics", V::makeArray(std::move(diagnostics))},
                {"scope", V::makeString("single-event/ksword-observed-v1")}});
            result.documents.push_back(std::wstring(chinese
                ? L"单事件原字段；条件准备成功不代表所需输入已采集，缺失仍为 Unknown。\r\n"
                : L"Original fields from one event; prepared conditions do not prove required inputs were collected. Missing inputs remain Unknown.\r\n") +
                Utf8ToWide(Ksword::Evidence::WriteJson(document, 2)));
        }
        result.diagnostic += (chinese ? L"\r\n原规则已装载：" : L"\r\nOriginal rules loaded: ") +
            std::to_wstring(database.sandboxOriginalRules->size()) + (chinese
                ? L"；逐条范围和准备诊断见详情，不表示全部规则已有可用输入。"
                : L". See each rule's scope and preparation diagnostics; loading does not mean all required inputs are available.");
    }
    else
    {
        AppendSupportCatalog(result, database, supportPath); // 旧配置继续展示其原有转换支持资料。
    }
    return result;
}

std::optional<std::size_t> SelectedIndex(const WorkspacePage& page) {
    const int selected = ListView_GetNextItem(page.list.hwnd(), -1, LVNI_SELECTED);
    const auto& visible = page.list.visibleIndexes();
    return selected >= 0 && static_cast<std::size_t>(selected) < visible.size() ?
        std::optional{visible[static_cast<std::size_t>(selected)]} : std::nullopt;
}

std::wstring EditorText(HWND editor);
void RefreshProject(WorkspacePage& page);
void RequestNotes(WorkspacePage& page, bool save);
void UpdateSelection(WorkspacePage& page);

// 正式备注只接受LF；一个CRLF视作一次换行，单CR也归一为LF，空行与尾部换行均保留。
std::wstring NoteLineFeeds(std::wstring_view text) {
    std::wstring normalized;
    normalized.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == L'\r') {
            if (index + 1 < text.size() && text[index + 1] == L'\n') ++index;
            normalized += L'\n';
        }
        else normalized += text[index];
    }
    return normalized;
}

// 仅显示值使用原生CRLF，不改变并发比较的原备注字节，也不在重载时叠加CR。
std::wstring NoteEditorText(std::string_view notes) {
    const auto text = NoteLineFeeds(Utf8ToWide(std::string(notes)));
    std::wstring display;
    display.reserve(text.size());
    for (const auto value : text) {
        if (value == L'\n') display += L'\r';
        display += value;
    }
    return display;
}

// 所有备注入口共用已发布目录和表行键，排序后的显示行号不能成为保存身份。
const ProjectReplayRequest* NoteRequest(const WorkspacePage& page, std::size_t index) {
    if (!page.shownCatalog || index >= page.shownCatalog->choices.size() || index >= page.list.rows().size()) return nullptr;
    const auto& request = page.shownCatalog->choices[index].request;
    if (request.manifestPath != page.shownCatalog->manifestPath || request.projectId != page.shownCatalog->projectId ||
        !Project::ProjectStorage::IsUuid(request.sampleId) || !Project::ProjectStorage::IsUuid(request.projectId) ||
        page.list.rows()[index].stableKey != Utf8ToWide(request.projectId + "/" + request.sampleId)) return nullptr;
    return &request;
}

// 输入页面选区，返回同一已读取目录的备注；未加载或身份不匹配返回空指针。
const Project::SampleNote* SelectedNote(const WorkspacePage& page) {
    const auto index = SelectedIndex(page);
    const auto* request = index ? NoteRequest(page, *index) : nullptr;
    if (!request || !page.projectNotes || page.projectNotes->catalog != page.shownCatalog) return nullptr;
    const auto& notes = page.projectNotes->notes;
    const auto found = std::find_if(notes.begin(), notes.end(), [&](const auto& note) { return note.sampleId == request->sampleId; });
    return found == notes.end() ? nullptr : &*found;
}

// 输入页面状态，更新草稿归属和动作资格；不保存、不替换仍在编辑的文字。
void UpdateNoteControls(WorkspacePage& page) {
    const bool idle = !page.retiring && page.noteTask && !page.noteTask->running();
    const auto* note = SelectedNote(page);
    // 有草稿时编辑器始终属于冻结对象，新选择/新项目不能覆盖该原文。
    page.settingNote = true;
    if (!page.noteDraft) ::SetWindowTextW(page.noteEditor, note ? NoteEditorText(note->notes).c_str() : L"");
    page.settingNote = false;
    const auto label = page.noteDraft ?
        std::wstring(NoteText(L"未保存备注 · ", L"Unsaved notes · ")) + page.noteDraft->catalog->manifestPath + L" · " +
            Utf8ToWide(page.noteDraft->target.sampleId) :
        note ? std::wstring(NoteText(L"所选采样备注 · ", L"Notes for selected sample · ")) + Utf8ToWide(note->sampleId) :
        std::wstring(NoteText(L"选择采样并读取备注后编辑", L"Select a sample and load its notes to edit"));
    ::SetWindowTextW(page.noteLabel, label.c_str());
    ::SendMessageW(page.noteEditor, EM_SETREADONLY, !(idle && (note || page.noteDraft)), 0);
    ::EnableWindow(page.editNote, idle && (note || page.noteDraft) && !page.workspace->catalogBusy);
    // 保存已冻结的原项目，不受其它项目目录正在刷新影响。
    ::EnableWindow(page.saveNote, idle && page.noteDraft.has_value());
    ::SetWindowTextW(page.saveNote, page.noteSaveFailed ? NoteText(L"重试保存备注", L"Retry saving notes") : NoteText(L"保存备注", L"Save notes"));
    ::EnableWindow(page.discardNote, idle && page.noteDraft.has_value());
    ::EnableWindow(page.readNotes, idle && page.shownCatalog && !page.noteDraft && !page.workspace->catalogBusy);
}

// 备注编辑按钮进入原页内编辑器，无模态窗口或同步磁盘访问；采样行双击独立查看记录。
void EditNote(WorkspacePage& page, std::optional<std::size_t> index) {
    if (page.retiring || page.workspace->catalogBusy || !page.noteTask || page.noteTask->running()) return;
    if (!page.noteDraft) {
        const auto* request = index ? NoteRequest(page, *index) : nullptr;
        if (!request || !page.projectNotes || page.projectNotes->catalog != page.shownCatalog) return;
        const auto& notes = page.projectNotes->notes;
        const auto found = std::find_if(notes.begin(), notes.end(), [&](const auto& note) { return note.sampleId == request->sampleId; });
        if (found == notes.end()) return;
        page.noteDraft = NoteDraft{page.shownCatalog, *request, found->notes, NoteEditorText(found->notes)};
        page.noteSaveFailed = false;
        page.settingNote = true;
        ::SetWindowTextW(page.noteEditor, page.noteDraft->text.c_str());
        page.settingNote = false;
    }
    // 切换选区后仍编辑冻结草稿，只有保存或放弃才释放原对象。
    page.noteStatus = NoteText(L"正在编辑原备注草稿；保存或放弃后再编辑其它采样。",
        L"Editing the original notes draft; save or discard before editing another sample.");
    UpdateNoteControls(page);
    ::SetWindowTextW(page.status, page.noteStatus.c_str());
    ::SetFocus(page.noteEditor);
}

// 时间来自原SampleInfo FILETIME，UUID只作行键与真实操作身份，绝不从显示列反推。
std::wstring SampleTime(std::uint64_t ticks) {
    const FILETIME time{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
    SYSTEMTIME utc{};
    if (!::FileTimeToSystemTime(&time, &utc)) return L"?";
    wchar_t text[64]{};
    swprintf_s(text, L"%04u-%02u-%02u %02u:%02u:%02u UTC", utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute, utc.wSecond);
    return text;
}

// 输入已发布目录和备注快照，输出三列投影；表格操作条为None，动作均在本页明确呈现。
void PresentProjectRows(WorkspacePage& page) {
    std::vector<Ui::VirtualListRow> rows;
    const auto catalog = page.shownCatalog;
    if (catalog) for (std::size_t index = 0; index < catalog->choices.size(); ++index) {
        const auto& request = catalog->choices[index].request;
        std::wstring time = L"…", notes = L"…"; // 未读成功不能冒充空备注。
        if (page.projectNotes && page.projectNotes->catalog == catalog) {
            const auto& data = *page.projectNotes;
            const auto sample = std::find_if(data.samples.begin(), data.samples.end(), [&](const auto& item) { return item.sampleId == request.sampleId; });
            const auto note = std::find_if(data.notes.begin(), data.notes.end(), [&](const auto& item) { return item.sampleId == request.sampleId; });
            if (sample != data.samples.end()) time = SampleTime(sample->createdUtc);
            if (note != data.notes.end()) notes = Utf8ToWide(note->notes);
        }
        rows.push_back({Utf8ToWide(request.projectId + "/" + request.sampleId), {std::to_wstring(index + 1), time, notes}});
    }
    page.list.setRows(std::move(rows));
}

// 原项目文档API持有唯一写租约；每次请求冻结所有身份，后台不访问窗口或当前选择。
ProjectNotes ReadOrSaveNotes(std::shared_ptr<const ProjectReplayCatalog> catalog, std::optional<NoteDraft> edit) {
    ProjectNotes result;
    result.catalog = std::move(catalog);
    Project::ProjectDocument document;
    auto status = document.Open(result.catalog->manifestPath, edit ? Project::ProjectAccess::ReadWrite : Project::ProjectAccess::ReadOnly);
    if (status && (document.Info()->projectId != result.catalog->projectId || document.Info()->revisionId != result.catalog->revisionId)) {
        result.problem = L"项目身份或修订已变化，请重新打开项目；草稿保留。 / Project identity or revision changed; reopen the project. Draft retained.";
        return result;
    }
    if (status && edit) {
        // EDIT回传CRLF，正式IsText只接受LF/Tab。不能将原生换行作为非法控制字符交给写端。
        const auto text = NoteLineFeeds(edit->text);
        std::string bytes;
        const int size = text.empty() ? 0 : ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (!text.empty() && size <= 0) { result.problem = L"文本编码无效，草稿保留。 / Invalid text encoding; draft retained."; return result; }
        bytes.resize(static_cast<std::size_t>(size));
        if (size && ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), bytes.data(), size, nullptr, nullptr) != size) {
            result.problem = L"文本编码失败，草稿保留。 / Text encoding failed; draft retained.";
            return result;
        }
        status = document.SaveSampleNotes(edit->target.sampleId, edit->target.descriptionHash, bytes, edit->baseline);
        result.saved = static_cast<bool>(status);
        if (status) {
            status = document.ListSampleNotes(result.notes); // 同一项目句柄核对保存后的正式正文，空备注可省略目录项。
            if (status) {
                const auto found = std::find_if(result.notes.begin(), result.notes.end(), [&](const auto& note) { return note.sampleId == edit->target.sampleId; });
                const auto actual = found == result.notes.end() ? std::string_view{} : std::string_view(found->notes);
                if (actual != bytes) result.problem = L"保存后备注回读不一致，请重新读取。 / Saved notes readback differs; reload notes.";
            }
        }
    }
    else if (status) status = document.ListSampleNotes(result.notes);
    while (status && result.samples.size() < document.Info()->sampleCount) {
        std::vector<Project::SampleInfo> batch;
        status = document.ListSamples(result.samples.size(), Project::kProjectCatalogPageSize, batch);
        if (status && batch.empty()) { result.problem = L"采样目录不完整，请重新读取备注。 / Incomplete sample catalog; reload notes."; break; }
        for (auto& sample : batch) result.samples.push_back(std::move(sample));
    }
    if (!status) {
        if (status.error == Project::ProjectError::WriterBusy)
            result.problem = L"项目正在采集或被其它写入占用，请稍后重试。 / Project writer busy; retry after capture or the other writer finishes. ";
        else if (status.error == Project::ProjectError::StaleRevision)
            result.problem = L"备注或采样已更新，请放弃草稿并重新读取。 / Notes or sample changed; discard the draft and reload. ";
        else if (status.error == Project::ProjectError::InvalidArgument)
            result.problem = L"备注格式无效或超过64 KiB，请修改后重试。 / Invalid notes or over 64 KiB; edit and retry. ";
        result.problem += Utf8ToWide(std::string(Project::ProjectErrorName(status.error)) + "/" + status.detail) +
            L" (Win32 " + std::to_wstring(status.nativeError) + L")";
    }
    if (!result.problem.empty()) { result.samples.clear(); result.notes.clear(); }
    else for (const auto& sample : result.samples) {
        // 原API省略空备注；仅全读成功后将缺项投影为空，允许旧项目首次编辑。
        if (std::none_of(result.notes.begin(), result.notes.end(), [&](const auto& note) { return note.sampleId == sample.sampleId; }))
            result.notes.push_back({sample.sampleId, {}});
    }
    return result;
}

// 输入页面与显式保存标志，在唯一备注worker提交冻结值；回到UI后仅成功结果更新缓存。
void RequestNotes(WorkspacePage& page, bool save) {
    if (page.retiring || !page.noteTask) return;
    const auto showStatus = [&page] {
        UpdateSelection(page); // 完整原因保留在可滚动详情，底栏显示同一事务状态。
        ::SetWindowTextW(page.status, page.noteStatus.c_str());
    };
    if (page.noteTask->running() || (!save && page.workspace->catalogBusy)) {
        page.noteStatus = NoteText(L"备注或项目仍在读取，请完成后重试；原草稿保留。", L"Notes or project loading is still in progress; retry when finished. Draft retained.");
        showStatus();
        return;
    }
    if (save && !page.noteDraft) return;
    const auto catalog = save ? page.noteDraft->catalog : page.shownCatalog;
    if (!catalog) return;
    if (save)
    {
        // 多行EDIT的WM_SETTEXT不保证发送EN_CHANGE；点击保存必须冻结眼前的真实正文。
        // 只替换原草稿文字，项目、采样、描述散列和并发写入基准仍沿首次编辑时的身份。
        page.noteDraft->text = EditorText(page.noteEditor);
    }
    const auto draft = save ? page.noteDraft : std::optional<NoteDraft>{};
    const auto target = catalog->manifestPath + (draft ? L" · " + Utf8ToWide(draft->target.sampleId) : L"");
    page.noteStatus = std::wstring(save ? NoteText(L"正在保存备注 · ", L"Saving notes · ") : NoteText(L"正在读取备注 · ", L"Loading notes · ")) + target;
    page.noteTask->request([catalog, draft] { return ReadOrSaveNotes(catalog, draft); },
        [&page, save, target](std::uint64_t, std::optional<ProjectNotes>&& result, std::exception_ptr error) {
            if (save) page.noteSaveFailed = !result || !result->saved;
            if (error || !result) page.noteStatus = NoteText(L"备注操作失败，原草稿保留。", L"Notes operation failed; draft retained.");
            else {
                if (result->saved) page.noteDraft.reset(); // 只有原子保存成功才清草稿。
                page.noteStatus = result->problem.empty() ?
                    (result->saved ? NoteText(L"备注已保存。", L"Notes saved.") : NoteText(L"备注已读取。", L"Notes loaded.")) :
                    std::wstring(result->saved ? NoteText(L"备注保存成功，但回读失败：", L"Notes saved, but reload failed: ") :
                        NoteText(L"备注操作失败，草稿保留：", L"Notes operation failed; draft retained: ")) + result->problem;
                if (result->problem.empty() && result->catalog == page.shownCatalog) {
                    page.projectNotes = std::move(*result);
                    PresentProjectRows(page);
                }
                else if (result->saved && !result->problem.empty()) {
                    // 写入已成功，旧基线不再有效；回读失败后必须重新读取，不能再次编辑旧备注。
                    if (page.projectNotes && page.projectNotes->catalog == result->catalog) {
                        page.projectNotes.reset();
                        PresentProjectRows(page);
                    }
                    page.noteStatus += NoteText(L"；请点击“重新读取备注”后继续编辑。", L"; reload notes before editing again.");
                }
            }
            page.noteStatus += L"\r\n" + target; // 结果明确属于原事务，不随当前选区或项目切换。
        });
    if (page.noteTask->running()) page.requestedNotes = catalog;
    else {
        if (save) page.noteSaveFailed = true;
        page.noteStatus = std::wstring(NoteText(L"备注操作未受理，原草稿保留；请稍后重试。", L"Notes operation was not accepted; draft retained. Retry later.")) + L"\r\n" + target;
    }
    showStatus();
}

void UpdateSelection(WorkspacePage& page) {
    const auto selected = SelectedIndex(page);
    std::wstring text;
    bool detailsAvailable = false;
    if (page.rulesPage)
    {
        const bool hasSelectedRule = selected && page.rules && *selected < page.rules->documents.size(); // 草稿页仍可保留原规则详情。
        if (hasSelectedRule) text = page.rules->documents[*selected];
        else text = page.rules ? page.rules->diagnostic : L"正在读取规则库…";
        if (page.editing) text = L"正式JSON草稿 · " + page.profilePath +
            L"\r\n编辑或导入仅改变草稿。点击“验证并应用”后才替换实际配置，影响后续显式加载；已冻结采样身份保持原值。\r\n" +
            (page.draftDirty ? L"草稿尚未应用；失败后仍保留。" : L"草稿与最近读取或应用的配置一致。") +
            L"\r\n" + (page.rules ? page.rules->diagnostic : L"尚未成功载入正式配置。") +
            (hasSelectedRule ? L"\r\n" + text : std::wstring{}); // 未选规则时只展示一次实际配置身份与加载状态。
    }
    else
    {
        const auto catalog = page.shownCatalog;
        if (catalog)
        {
            text = L"项目：" + catalog->manifestPath;
            if (selected && *selected < catalog->choices.size())
            {
                const auto& sample = catalog->choices[*selected];
                text += L"\r\n采样：" + Utf8ToWide(sample.request.sampleId) + L"\r\n" + Utf8ToWide(sample.title);
                text += std::wstring(NoteText(L"\r\n项目 ID：", L"\r\nProject ID: ")) + Utf8ToWide(sample.request.projectId) +
                    NoteText(L"\r\n采样描述 SHA-256：", L"\r\nDescription SHA-256: ") + Utf8ToWide(sample.request.descriptionHash) +
                    NoteText(L"\r\n项目修订：", L"\r\nProject revision: ") + Utf8ToWide(catalog->revisionId);
            }
        }
        else text = L"创建或打开项目后，选择采样查看行为事件。";
        const bool available = catalog && selected && *selected < catalog->choices.size() && !page.workspace->catalogBusy && !page.retiring;
        ::EnableWindow(page.replay, available);
        ::EnableWindow(page.memoryPayload, available);
        detailsAvailable = catalog && selected && *selected < catalog->choices.size() && !page.retiring;
        ::EnableWindow(page.sampleDetails, detailsAvailable);
        UpdateNoteControls(page);
    }
    if (!page.rulesPage && !page.workspace->projectStatus.empty()) text += L"\r\n\r\n" + page.workspace->projectStatus;
    if (!page.rulesPage && page.noteDraft) text += L"\r\n\r\n" +
        std::wstring(NoteText(L"备注草稿所属项目：", L"Notes draft project: ")) + page.noteDraft->catalog->manifestPath +
        L"\r\n" + Utf8ToWide(page.noteDraft->target.sampleId) + L"\r\n" + page.noteDraft->text;
    if (!page.rulesPage && !page.noteStatus.empty()) text += L"\r\n" + page.noteStatus;
    if (page.shownDetails != text)
    {
        page.shownDetails = std::move(text);
        ::SetWindowTextW(page.details, page.shownDetails.c_str());
    }
    if (page.detailHost) page.detailHost->setSelectionAvailable(detailsAvailable); // 先提交原文，再呈现同一选择的详情。
}

// 项目表只反映已发布目录；备注读取交共享worker，刷新失败保留原目录、选择与草稿。
void RefreshProject(WorkspacePage& page) {
    if (!page.workspace || page.rulesPage) return;
    const auto catalog = page.workspace->catalog;
    if (page.shownCatalog != catalog)
    {
        std::string selectedId;
        if (const auto selected = SelectedIndex(page); selected && page.shownCatalog && catalog &&
            page.shownCatalog->projectId == catalog->projectId && *selected < page.shownCatalog->choices.size())
            selectedId = page.shownCatalog->choices[*selected].request.sampleId;
        page.shownCatalog = catalog;
        PresentProjectRows(page);
        if (catalog && !selectedId.empty())
        {
            for (std::size_t index = 0; index < catalog->choices.size(); ++index)
                if (catalog->choices[index].request.sampleId == selectedId)
                    ListView_SetItemState(page.list.hwnd(), static_cast<int>(index), LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    const bool enabled = !page.workspace->catalogBusy && !page.retiring;
    ::EnableWindow(page.create, enabled);
    ::EnableWindow(page.open, enabled);
    ::EnableWindow(page.capture, enabled && catalog != nullptr);
    const auto status = page.workspace->catalogBusy ? L"正在读取项目…" :
        catalog ? L"采样 " + std::to_wstring(catalog->choices.size()) : L"尚未打开项目";
    ::SetWindowTextW(page.status, page.noteStatus.empty() ? status.c_str() : page.noteStatus.c_str());
    if (catalog && !page.noteDraft && page.requestedNotes != catalog && page.noteTask && !page.noteTask->running()) RequestNotes(page, false);
    UpdateSelection(page);
}

void Layout(WorkspacePage& page) {
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int width = (std::max)(1L, area.right - 2 * edge);
    const std::array projectActions{page.open, page.create, page.replay, page.sampleDetails, page.capture, page.apiMonitor, page.memoryPayload};
    const std::array ruleActions{page.reload, page.editRules, page.importRules, page.exportRules,
        page.exportDraft, page.applyRules, page.supportCatalog, page.editCondition};
    const int actions = page.rulesPage ? Ui::LayoutParameterActions(ruleActions, edge, edge, width, Scale(152), row, gap) :
        Ui::LayoutParameterActions(projectActions, edge, edge, width, Scale(132), row, gap);
    const int top = edge + actions + gap;
    const std::array noteActions{page.editNote, page.saveNote, page.discardNote, page.readNotes};
    const int noteActionsHeight = page.rulesPage ? 0 : Ui::LayoutParameterActions(noteActions, edge, 0, width, Scale(132), row, gap, false);
    const int noteHeight = page.rulesPage ? 0 : row + gap + Scale(56) + gap + noteActionsHeight + gap;
    const int available = (std::max)(1, static_cast<int>(area.bottom) - top - 2 * gap - row - edge - noteHeight);
    if (page.rulesPage) {
        const int details = (std::min)(Scale(160), available / 3);
        ::MoveWindow(page.list.hwnd(), edge, top, width, (std::max)(1, available - details), TRUE);
        ::MoveWindow(page.editor, edge, top, width, (std::max)(1, available - details), TRUE);
        ::ShowWindow(page.editor, page.editing ? SW_SHOW : SW_HIDE);
        ::ShowWindow(page.list.hwnd(), page.editing ? SW_HIDE : SW_SHOW);
        ::MoveWindow(page.details, edge, top + available - details + gap, width, (std::max)(1, details), TRUE);
    }
    else if (page.detailHost) page.detailHost->layout({edge, top, edge + width, top + available});
    if (!page.rulesPage) {
        const int noteTop = top + available + gap + gap;
        ::MoveWindow(page.noteLabel, edge, noteTop, width, row, TRUE);
        ::MoveWindow(page.noteEditor, edge, noteTop + row + gap, width, Scale(56), TRUE);
        Ui::LayoutParameterActions(noteActions, edge, noteTop + row + gap + Scale(56) + gap, width, Scale(132), row, gap);
    }
    ::MoveWindow(page.status, edge, static_cast<int>(area.bottom) - edge - row, width, row, TRUE);
}

// 所有文件动作共用单个原异步槽；编辑器在事务中冻结，失败不丢草稿。
void UpdateRuleControls(WorkspacePage& page) {
    const bool idle = !page.retiring && page.task && !page.task->running(); // 只判断原槽，不创建轮询所有者。
    for (const auto control : {page.reload, page.importRules, page.supportCatalog, page.editor})
        ::EnableWindow(control, idle);
    ::SendMessageW(page.editor, EM_SETREADONLY, !idle, 0); // 查找/替换浮窗也不得在文件事务中改写冻结草稿。
    ::EnableWindow(page.editRules, idle);
    ::EnableWindow(page.exportRules, idle);
    ::EnableWindow(page.exportDraft, idle && page.editor && ::GetWindowTextLengthW(page.editor) > 0);
    ::EnableWindow(page.applyRules, idle && page.draftDirty);
    ::EnableWindow(page.editCondition, idle && page.editing);
}

// 复制UTF-16草稿；不读取当前规则文件，不进行隐式应用。
std::wstring EditorText(HWND editor) {
    const int length = ::GetWindowTextLengthW(editor); // 当前编辑器文字长度，不截断长JSON。
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    ::GetWindowTextW(editor, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(length));
    return text;
}

// 使用严格UTF-8编码，非法UTF-16和超限草稿原样留在编辑器。
bool DraftUtf8(const std::wstring& text, std::string& bytes) {
    if (text.empty() || text.size() > kProfileBytes) return false;
    const int length = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        nullptr, 0, nullptr, nullptr); // 输出预算与正式加载器一致。
    if (length <= 0 || static_cast<std::size_t>(length) > kProfileBytes) return false;
    bytes.resize(static_cast<std::size_t>(length));
    return ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        bytes.data(), length, nullptr, nullptr) == length;
}

// 只解码选中的JSON字符串；回写仍是单个字符串，不格式化整份配置，不应用规则。
void EditSelectedCondition(WorkspacePage& page) {
    if (page.retiring || !page.editing || page.task->running()) return;
    const auto snapshot = EditorText(page.editor);
    DWORD begin = 0, end = 0;
    ::SendMessageW(page.editor, EM_GETSEL, reinterpret_cast<WPARAM>(&begin), reinterpret_cast<LPARAM>(&end));
    std::string selected;
    if (begin >= end || end > snapshot.size() || snapshot[begin] != L'"' || snapshot[end - 1] != L'"' ||
        !DraftUtf8(snapshot.substr(begin, end - begin), selected)) {
        ::SetWindowTextW(page.status, PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
            L"请在JSON草稿中完整选择条件字符串（包括两端引号），再展开编辑。" :
            L"Select a complete condition string in the JSON draft, including quotes, then open the editor.");
        return;
    }
    const auto parsed = Ksword::Evidence::ParseJson(selected);
    std::string decoded;
    if (!parsed.ok() || !parsed.value.tryGetString(decoded) || decoded.find('\0') != std::string::npos) {
        ::SetWindowTextW(page.status, PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
            L"选区不是可编辑的JSON字符串；原草稿保留。" : L"The selection is not an editable JSON string; the draft is unchanged.");
        return;
    }
    const auto original = Utf8ToWide(decoded);
    auto source = original;
    const HWND hwnd = page.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    std::wstring correction;
    // API规则按真实ApiObservation目录提供辅助；停点草稿在另两入口使用NativeStop目录。
    while (EditRuleConditionText(hwnd, source, Rules::RuleVariableContext::ApiObservation, correction)) {
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != identity) return;
        if (source == original) return; // 未编辑时也保留原JSON转义形式。
        if (page.retiring || page.task->running() || EditorText(page.editor) != snapshot) return;
        std::string encoded;
        if (!source.empty() && !DraftUtf8(source, encoded)) {
            correction = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
                L"条件无法编码为UTF-8或超出4 MiB；本次编辑保留，请修改或取消。" :
                L"The condition is not valid UTF-8 or exceeds 4 MiB. Edits are retained; correct them or cancel.";
            continue; // 超限草稿带回展开窗口，供修改或明确取消。
        }
        const auto json = Ksword::Evidence::WriteJson(Ksword::Evidence::JsonValue::makeString(std::move(encoded)));
        const auto replacement = Utf8ToWide(json);
        if (snapshot.size() - (end - begin) + replacement.size() > kProfileBytes) {
            correction = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
                L"条件转义后超出JSON草稿大小上限；请缩减展开草稿后保留。" :
                L"The escaped condition exceeds the JSON draft size limit; shorten it before keeping the draft.";
            continue;
        }
        ::SendMessageW(page.editor, EM_SETSEL, begin, end);
        ::SendMessageW(page.editor, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(replacement.c_str()));
        ::SetFocus(page.editor); // 原EN_CHANGE负责草稿脏状态，仍须显式“验证并应用”。
        return;
    }
}

// 发布目录和文件事务结果；导入验证只影响草稿，不伪造已应用目录。
void ReceiveRules(WorkspacePage& page, std::optional<RuleCatalog>&& result, std::exception_ptr error) {
    if (error || !result) {
        ::SetWindowTextW(page.status, L"规则文件操作失败，原配置和草稿保留。");
        return;
    }
    const bool importing = result->operation == RuleCatalog::Operation::Import; // 未应用导入不能替换有效目录。
    if (result->replaceDraft) {
        page.settingDraft = true;
        ::SetWindowTextW(page.editor, result->draft.c_str());
        page.settingDraft = false;
        page.draftDirty = importing;
    }
    if (importing || result->operation == RuleCatalog::Operation::Export ||
        (result->operation == RuleCatalog::Operation::Apply && !result->applied)) {
        if (importing && result->replaceDraft) page.editing = true;
        ::SetWindowTextW(page.editRules, page.editing ? L"返回规则目录" : L"打开配置编辑");
        ::SetWindowTextW(page.status, result->diagnostic.c_str());
        UpdateSelection(page);
        page.shownDetails = result->diagnostic + L"\r\n\r\n" + page.shownDetails;
        ::SetWindowTextW(page.details, page.shownDetails.c_str());
        Layout(page);
        return;
    }
    if (!result->valid) {
        if (result->captured) page.baseline = result->bytes;
        if (!page.draftDirty && result->captured) {
            page.settingDraft = true;
            ::SetWindowTextW(page.editor, result->draft.c_str());
            page.settingDraft = false;
        }
        ::SetWindowTextW(page.status, result->applied ? L"配置已写入，但重新读取失败；草稿保留，请重新读取当前配置。" :
            L"正式规则读取失败；保留已发布目录及草稿。");
        page.shownDetails = result->diagnostic;
        ::SetWindowTextW(page.details, page.shownDetails.c_str());
        return;
    }
    page.baseline = result->bytes; // 显式刷新确认新的文件基线；未应用草稿仍独立保留。
    if (result->applied || !page.draftDirty) {
        page.draftDirty = false;
        page.settingDraft = true;
        ::SetWindowTextW(page.editor, result->draft.c_str());
        page.settingDraft = false;
    }
    std::wstring selectedKey; // 刷新按规则稳定ID恢复选择，不沿用旧行号。
    if (const auto selected = SelectedIndex(page); selected && *selected < page.list.rows().size())
        selectedKey = page.list.rows()[*selected].stableKey;
    page.rules = std::move(*result);
    page.list.setRows(std::move(page.rules->rows));
    if (!selectedKey.empty()) {
        for (std::size_t index = 0; index < page.list.rows().size(); ++index) {
            if (page.list.rows()[index].stableKey == selectedKey) {
                ListView_SetItemState(page.list.hwnd(), static_cast<int>(index), LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                break;
            }
        }
    }
    const std::wstring status = page.rules->applied ? L"验证并应用成功；后续显式加载使用新配置，已冻结采样保持原规则身份。" :
        page.draftDirty ? L"当前配置目录已刷新；未应用草稿保留。" : L"正式规则及支持范围已读取；选择条目查看详情。";
    ::SetWindowTextW(page.status, (status + L" · 目录共 " + std::to_wstring(page.list.rowCount()) + L" 项").c_str());
    UpdateSelection(page);
}

// 统一提交文件操作，完成后由原消息消费入口恢复按钮资格。
void RequestRules(WorkspacePage& page, Ui::AsyncSnapshotTask<RuleCatalog>::Work work) {
    if (page.retiring || page.task->running()) return;
    ::SetWindowTextW(page.status, L"正在处理规则文件…");
    page.task->request(std::move(work), [&page](std::uint64_t, std::optional<RuleCatalog>&& result, std::exception_ptr error) {
        ReceiveRules(page, std::move(result), error);
    });
    UpdateRuleControls(page);
    if (!page.task->running()) ::SetWindowTextW(page.status, L"后台操作未接收，请稍后重试；草稿保留。");
}

// 显式刷新只更新目录和干净草稿，绝不通知活动采样重新加载规则。
void ReloadRules(WorkspacePage& page) {
    RequestRules(page, [path = page.profilePath, support = page.supportPath] { return LoadRuleCatalog(path, support); });
}

// 原格式文件写入：同目录暂存、正式加载器验证、核对旧字节后替换；失败只清理本次暂存。
RuleCatalog ApplyRuleDraft(const std::wstring& path, const std::wstring& support,
    const std::string& baseline, const std::string& bytes) {
    RuleCatalog result; // 默认失败结果不发布目录或覆盖编辑草稿。
    result.operation = RuleCatalog::Operation::Apply;
    {
        const auto database = Rules::ParseApiPresetDatabase(bytes); // 无效草稿先返回诊断，无需创建任何暂存文件。
        if (!database.error.empty()) {
            result.diagnostic = L"草稿验证失败：" + Utf8ToWide(database.error) + L"；原配置未改，草稿保留。";
            return result;
        }
    }
    // 验证库到此释放；后续重新读取实际配置时不同时保留两套完整AST与规则说明。
    const auto pending = path + L".light-rules-pending"; // 固定、明确、仅本次拥有的配置暂存路径。
    HANDLE file = ::CreateFileW(pending.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        result.diagnostic = L"无法创建规则暂存文件，原配置与草稿保留 · Win32 " + std::to_wstring(::GetLastError());
        return result;
    }
    struct PendingCleanup {
        const std::wstring& path; // 只引用本次CREATE_NEW成功后取得的相邻暂存文件。
        ~PendingCleanup() { ::DeleteFileW(path.c_str()); } // 异常及验证失败也精确清理本次暂存。
    } cleanup{pending};
    DWORD written = 0; // 必须写完整UTF-8字节并刷盘，不能将半份配置应用。
    const bool saved = ::WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && ::FlushFileBuffers(file);
    DWORD failure = saved ? ERROR_SUCCESS : ::GetLastError();
    if (!saved && !failure) failure = ERROR_WRITE_FAULT;
    if (!::CloseHandle(file) && !failure) failure = ::GetLastError();
    if (!failure) {
        std::string staged, current; // 写后回读确认等于已解析字节；基线比较保留外部改动保护。
        if (!ReadRuleBytes(pending, kProfileBytes, staged) || staged != bytes)
        {
            result.diagnostic = L"暂存内容发生变化，未应用。";
        }
        else if (!ReadRuleBytes(path, kProfileBytes, current) || current != baseline)
        {
            result.diagnostic = L"当前配置已被其它入口修改，未覆盖。请重新读取并核对当前配置后再次应用；草稿保留。";
        }
        else if (!::MoveFileExW(pending.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            failure = ::GetLastError();
        }
        else
        {
            result.applied = true; // 文件已替换，后续读取失败也必须如实区分保存结果。
            try {
                result = LoadRuleCatalog(path, support); // 成功后只更新此目录，采样已有数据库保持冻结。
            } catch (...) {
                result.diagnostic = L"配置已写入，但目录重新读取失败；请重新读取当前配置。";
            }
            result.operation = RuleCatalog::Operation::Apply;
            result.applied = true;
            return result;
        }
    }
    if (failure) result.diagnostic = L"规则配置保存失败，原配置与草稿保留 · Win32 " + std::to_wstring(failure);
    return result;
}

// 文件选择复用Win32原生JSON选择器；返回绝对路径，取消不改变任何草稿。
std::optional<std::wstring> ChooseRuleFile(HWND owner, bool save, const wchar_t* title) {
    std::wstring path(32768, L'\0'); // 原生长路径选择缓冲。
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(owner, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrTitle = title;
    dialog.lpstrFilter = L"正式JSON文件 (*.json)\0*.json\0所有文件\0*.*\0";
    dialog.lpstrDefExt = L"json";
    dialog.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT |
        (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    if (!(save ? ::GetSaveFileNameW(&dialog) : ::GetOpenFileNameW(&dialog))) return {};
    path.resize(std::wcslen(path.c_str()));
    return path;
}

// 管理动作只处理此页的草稿及实际配置文件，不接触Qt、后台采样或第二规则引擎。
void RuleCommand(WorkspacePage& page, int command) {
    if (page.retiring || page.task->running()) return;
    if (command == kEditRules) {
        page.editing = !page.editing;
        ::SetWindowTextW(page.editRules, page.editing ? L"返回规则目录" : L"打开配置编辑");
        UpdateRuleControls(page);
        UpdateSelection(page);
        Layout(page);
        ::SetFocus(page.editing ? page.editor : page.list.hwnd());
        return;
    }
    if (command == kApplyRules) {
        std::string bytes; // 本次显式应用冻结的草稿，不在worker回读控件。
        if (!DraftUtf8(EditorText(page.editor), bytes)) {
            ::SetWindowTextW(page.status, L"草稿为空、编码无效或超过1 MiB，未应用；请修改后重试。");
            return;
        }
        RequestRules(page, [path = page.profilePath, support = page.supportPath, baseline = page.baseline, bytes = std::move(bytes)] {
            return ApplyRuleDraft(path, support, baseline, bytes);
        });
        return;
    }
    const HWND hwnd = page.hwnd; // 原生选择器会泵消息，返回后先核对页面所有者。
    const auto identity = reinterpret_cast<LONG_PTR>(&page);
    const bool exporting = command == kExportRules || command == kExportDraft;
    const auto path = ChooseRuleFile(hwnd, exporting, command == kSupportCatalog ? L"选择正式沙箱支持目录" :
        command == kImportRules ? L"导入同格式规则JSON到草稿" : L"导出规则JSON");
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != identity || !path || page.retiring || page.task->running()) return;
    if (command == kSupportCatalog) {
        page.supportPath = *path;
        ReloadRules(page);
    }
    else if (command == kImportRules) {
        RequestRules(page, [path = *path, support = page.supportPath] {
            auto result = LoadRuleCatalog(path, support); // 原正式加载器验证导入原字节，失败草稿仍可修复。
            result.operation = RuleCatalog::Operation::Import;
            result.replaceDraft = !result.bytes.empty();
            result.diagnostic = (result.valid ? L"导入验证通过，尚未应用：" : L"导入未通过，草稿保留供修复：") + result.diagnostic;
            return result;
        });
    }
    else if (exporting) {
        std::string draft; // 草稿导出允许无效JSON，文件名与状态明确标识未应用。
        if (command == kExportDraft && !DraftUtf8(EditorText(page.editor), draft)) {
            ::SetWindowTextW(page.status, L"草稿无法编码或超限，未导出。");
            return;
        }
        const auto destination = std::filesystem::path(*path).lexically_normal();
        const auto actual = std::filesystem::path(page.profilePath).lexically_normal();
        std::error_code aliasError; // 同文件硬链接及符号链接不能从导出绕过应用验证。
        if (::_wcsicmp(destination.c_str(), actual.c_str()) == 0 || std::filesystem::equivalent(destination, actual, aliasError)) {
            ::SetWindowTextW(page.status, L"导出不能覆盖实际规则配置，请另选路径；应用配置使用“验证并应用”。");
            return;
        }
        RequestRules(page, [source = page.profilePath, destination = *path, draft = std::move(draft), command] {
            RuleCatalog result; // 导出原格式字节，不把目录文档误当规则配置。
            result.operation = RuleCatalog::Operation::Export;
            std::string bytes = draft;
            if (command == kExportRules && !ReadRuleBytes(source, kProfileBytes, bytes)) {
                result.diagnostic = L"实际规则配置读取失败，未导出。";
                return result;
            }
            Ui::TextExportDestination selected; // 原共享导出器写JSON原字节，不添加BOM或格式化。
            if (destination.size() >= selected.path.size()) {
                result.diagnostic = L"所选路径超过共享导出器长度上限，请改用较短路径。";
                return result;
            }
            std::copy(destination.begin(), destination.end(), selected.path.begin());
            std::wstring failure; // 共享导出器返回真实写入失败原因。
            const std::vector<std::uint8_t> payload(bytes.begin(), bytes.end());
            if (Ui::WriteBinaryToDestination(selected, payload, L"", L"", &failure, L"json") != Ui::SaveTextFileResult::Saved) {
                result.diagnostic = failure;
                return result;
            }
            result.diagnostic = (command == kExportDraft ? L"已导出未应用草稿：" : L"已导出当前配置原字节：") + destination;
            return result;
        });
    }
}

// 输入页面及可选真实命中行，打开该采样原记录；按钮/回车使用当前选区，双击使用命中行。
void ReplaySelection(WorkspacePage& page, std::optional<std::size_t> activated = std::nullopt) {
    const auto selected = activated ? activated : SelectedIndex(page); // 不把显示下标或旧选择当采样身份。
    const auto catalog = page.shownCatalog;
    if (page.retiring || page.workspace->catalogBusy || !catalog || !selected || *selected >= catalog->choices.size()) return;
    const auto request = catalog->choices[*selected].request;
    ReplayBehaviorAnalysisProjectSample(page.workspace->analysis, request);
    Ui::ActivateWorkspaceHostTab(page.workspace->host, 2);
}

// 原生文字按钮保留完整动作说明，不添加图标资源或图标适配层。
void AddTip(WorkspacePage& page, HWND control, const wchar_t* description) {
    if (!page.tooltip || !control) return;
    TOOLINFOW tip{sizeof(tip)};
    tip.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tip.hwnd = page.hwnd;
    tip.uId = reinterpret_cast<UINT_PTR>(control);
    tip.lpszText = const_cast<wchar_t*>(description);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tip));
}

LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    const auto& page = *reinterpret_cast<WorkspacePage*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB && !(::GetKeyState(VK_CONTROL) & 0x8000))
    {
        const auto root = ::IsChild(page.hwnd, hwnd) ? page.hwnd : ::GetAncestor(hwnd, GA_ROOT);
        const auto next = ::GetNextDlgTabItem(root, hwnd, (::GetKeyState(VK_SHIFT) & 0x8000) != 0);
        if (next) ::SetFocus(next);
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && hwnd != page.details && hwnd != page.editor && hwnd != page.noteEditor)
    {
        if (!(lp & (1LL << 30)))
        {
            if (hwnd == page.list.hwnd() && !page.rulesPage) ::SendMessageW(page.hwnd, WM_COMMAND, MAKEWPARAM(kReplay, BN_CLICKED), 0);
            else if (hwnd != page.list.hwnd() && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        }
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || (wp == L'\r' && hwnd != page.details && hwnd != page.editor && hwnd != page.noteEditor))) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<WorkspacePage*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE)
    {
        const auto* input = static_cast<const WorkspacePage*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        auto owned = std::make_unique<WorkspacePage>();
        owned->hwnd = hwnd;
        owned->workspace = input->workspace;
        owned->rulesPage = input->rulesPage;
        page = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message)
    {
    case WM_CREATE:
        if (page->rulesPage)
        {
            page->reload = Ui::CreateButton(hwnd, kReload, L"重新读取当前配置", 0, 0, 1, 1);
            page->editRules = Ui::CreateButton(hwnd, kEditRules, L"打开配置编辑", 0, 0, 1, 1);
            page->importRules = Ui::CreateButton(hwnd, kImportRules, L"导入JSON到草稿", 0, 0, 1, 1);
            page->exportRules = Ui::CreateButton(hwnd, kExportRules, L"导出当前配置", 0, 0, 1, 1);
            page->exportDraft = Ui::CreateButton(hwnd, kExportDraft, L"导出未应用草稿", 0, 0, 1, 1);
            page->applyRules = Ui::CreateButton(hwnd, kApplyRules, L"验证并应用", 0, 0, 1, 1, Ui::ButtonRole::Primary);
            page->supportCatalog = Ui::CreateButton(hwnd, kSupportCatalog, L"选择支持目录", 0, 0, 1, 1);
            page->editCondition = Ui::CreateButton(hwnd, kEditCondition,
                PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? L"编辑所选条件…" : L"Edit selected condition…", 0, 0, 1, 1);
            page->editor = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP |
                ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN, 0, 0, 1, 1, hwnd,
                reinterpret_cast<HMENU>(kRuleEditor), ::GetModuleHandleW(nullptr), nullptr);
            ::SendMessageW(page->editor, EM_SETLIMITTEXT, kProfileBytes, 0);
            Ui::AttachTextFindSupport(page->editor); // Light内置查找/替换保留完整JSON编辑语义。
            const auto directory = Core::ModuleDirectory(); // 与无参LoadApiPresetDatabase使用同一exe目录。
            if (!directory.empty()) page->profilePath = (std::filesystem::path(directory) / Rules::ApiPresetProfilePath).wstring();
        }
        else
        {
            page->open = Ui::CreateButton(hwnd, kOpen, L"打开现有项目", 0, 0, 1, 1);
            page->create = Ui::CreateButton(hwnd, kNew, L"创建新项目", 0, 0, 1, 1, Ui::ButtonRole::Primary);
            page->replay = Ui::CreateButton(hwnd, kReplay, L"查看所选采样", 0, 0, 1, 1);
            page->sampleDetails = Ui::CreateButton(hwnd, kSampleDetails, NoteText(L"采样详情", L"Sample details"), 0, 0, 1, 1);
            page->capture = Ui::CreateButton(hwnd, kCapture, L"设置新采样", 0, 0, 1, 1);
            page->apiMonitor = Ui::CreateButton(hwnd, kOpenApiMonitor,
                NoteText(L"独立 API Monitor", L"Standalone API Monitor"), 0, 0, 1, 1);
            page->memoryPayload = Ui::CreateButton(hwnd, kMemoryPayload, NoteText(L"内存载荷…", L"Memory payload…"), 0, 0, 1, 1);
            page->noteLabel = Ui::CreateText(hwnd, kNoteLabel, NoteText(L"所选采样备注", L"Notes for selected sample"), 0, 0, 1, 1);
            ::SetWindowLongPtrW(page->noteLabel, GWL_STYLE, ::GetWindowLongPtrW(page->noteLabel, GWL_STYLE) | SS_PATHELLIPSIS);
            page->noteEditor = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN, 0, 0, 1, 1, hwnd,
                reinterpret_cast<HMENU>(kNoteEditor), ::GetModuleHandleW(nullptr), nullptr);
            ::SendMessageW(page->noteEditor, EM_SETLIMITTEXT, 64 * 1024, 0); // 字节预算由原ProjectDocument验证。
            page->editNote = Ui::CreateButton(hwnd, kEditNote, NoteText(L"编辑备注", L"Edit notes"), 0, 0, 1, 1);
            page->saveNote = Ui::CreateButton(hwnd, kSaveNote, NoteText(L"保存备注", L"Save notes"), 0, 0, 1, 1, Ui::ButtonRole::Primary);
            page->discardNote = Ui::CreateButton(hwnd, kDiscardNote, NoteText(L"放弃备注草稿", L"Discard notes draft"), 0, 0, 1, 1);
            page->readNotes = Ui::CreateButton(hwnd, kReadNotes, NoteText(L"重新读取备注", L"Reload notes"), 0, 0, 1, 1);
        }
        if (!page->list.create(hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER)) return -1;
        if (!page->list.addColumns(page->rulesPage ? std::vector<Ui::ListViewColumn>{
            {0, 300, LVCFMT_LEFT, L"规则 ID"}, {1, 600, LVCFMT_LEFT, L"行为说明／未支持原因"}} :
            std::vector<Ui::ListViewColumn>{{0, 64, LVCFMT_RIGHT, NoteText(L"序号", L"No.")}, {1, 220, LVCFMT_LEFT, NoteText(L"时间", L"Time")},
                {2, 420, LVCFMT_LEFT, NoteText(L"备注", L"Notes")}})) return -1;
        page->details = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
            ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 0, 0, 1, 1, hwnd,
            reinterpret_cast<HMENU>(kDetails), ::GetModuleHandleW(nullptr), nullptr);
        page->status = Ui::CreateText(hwnd, kStatus, L"", 0, 0, 1, 1);
        if (!page->details || !page->status || (page->rulesPage ? !page->reload || !page->editRules || !page->importRules ||
            !page->exportRules || !page->exportDraft || !page->applyRules || !page->supportCatalog || !page->editCondition || !page->editor || page->profilePath.empty() :
            !page->open || !page->create || !page->replay || !page->sampleDetails || !page->capture || !page->apiMonitor || !page->memoryPayload || !page->noteLabel || !page->noteEditor ||
            !page->editNote || !page->saveNote || !page->discardNote || !page->readNotes)) return -1;
        ::SendMessageW(page->details, EM_SETLIMITTEXT, 0, 0);
        for (const auto control : {page->open, page->create, page->replay, page->sampleDetails, page->capture, page->apiMonitor, page->memoryPayload, page->reload, page->editRules,
            page->importRules, page->exportRules, page->exportDraft, page->applyRules, page->supportCatalog, page->editCondition,
            page->editor, page->list.hwnd(), page->details, page->noteEditor, page->editNote, page->saveNote, page->discardNote, page->readNotes})
            if (control && !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(page))) return -1;
        page->tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
            CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        if (page->tooltip) ::SendMessageW(page->tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(480));
        AddTip(*page, page->open, L"选择已有 project.ksaproj，读取同一项目的已提交采样和断点定义。");
        AddTip(*page, page->create, L"选择尚不存在的新项目目录；项目创建成功后才更新采样列表。");
        AddTip(*page, page->replay, L"按所选采样的项目、采样 ID 和描述散列读取原归档，转到行为分析页。");
        AddTip(*page, page->sampleDetails, NoteText(
            L"按“窗口 → 详细信息位置”显示当前所选采样详情。双击或 Enter 查看记录；原生列表的行内方案使用右侧，窄窗改为下方。",
            L"Show the selected sample using Window → Detail position. Double-click or Enter views records. Native lists use the right pane for Inline, or below in narrow windows."));
        AddTip(*page, page->capture, L"打开行为分析的采集参数；核对来源和目标后点击开始采集，当前动作不会启动采集。");
        AddTip(*page, page->memoryPayload, NoteText(L"打开所选采样的内存载荷工具。指定段号后读取归档原字节，缺页时仅导出完整子范围；不创建采集。",
            L"Open memory payload tools for the selected sample. Read archived bytes at an explicit ordinal; export only complete ranges. This does not start capture."));
        AddTip(*page, page->apiMonitor, NoteText(
            L"打开监控工作区既有的独立 API Monitor 页面。它使用自己的采集会话，不属于当前 BehaviorAnalysis 项目采样；不会启动采集或改动当前项目、筛选配置。",
            L"Open the existing standalone API Monitor page. It uses its own capture session and is not part of the current BehaviorAnalysis sample. This does not start capture or change the project or filter settings."));
        AddTip(*page, page->noteEditor, NoteText(L"编辑只形成草稿；保存写回首次编辑的原项目和采样。切换选择保留该草稿，放弃后才载入新选择。",
            L"Edits stay in a draft for the original project and sample. Changing selection retains it; discard to load the new selection."));
        AddTip(*page, page->editNote, NoteText(L"选择采样后编辑备注；按钮可用Tab键聚焦并按回车。已有草稿时返回原草稿；双击采样行查看采样记录。",
            L"Select a sample to edit its notes. Tab to this button and press Enter. An existing draft keeps its original sample; double-click a sample row to view its records."));
        AddTip(*page, page->saveNote, NoteText(L"显式保存原对象备注；写入繁忙或冲突时保留草稿，可重试或放弃后重新读取。",
            L"Save notes for the original sample. Busy or conflicting writes retain the draft; retry or discard and reload."));
        AddTip(*page, page->discardNote, NoteText(L"放弃原对象未保存的备注草稿，载入当前所选采样已保存的备注。",
            L"Discard the unsaved draft and load saved notes for the current selection."));
        AddTip(*page, page->readNotes, NoteText(L"重新读取当前项目已保存的时间与备注；不会保存或覆盖草稿。",
            L"Reload saved sample times and notes for this project; this does not save a draft."));
        AddTip(*page, page->reload, L"重新读取正式规则库，保留每条规则的双语说明和来源；不修改运行中的采样规则。");
        AddTip(*page, page->editRules, L"打开实际使用路径的正式JSON草稿；Ctrl+F查找、Ctrl+H替换。返回目录保留草稿。");
        AddTip(*page, page->importRules, L"导入同格式JSON，仅替换编辑草稿。原正式加载器验证失败时保留内容供修改，不覆盖当前配置。");
        AddTip(*page, page->exportRules, L"导出实际使用路径的当前JSON原字节，不格式化、不改变运行采样的规则身份。");
        AddTip(*page, page->exportDraft, L"另存当前未应用草稿；验证失败的内容也保留，导出不等于应用。");
        AddTip(*page, page->applyRules, L"冻结草稿，经正式规则加载器验证后替换实际配置。外部文件变化时拒绝覆盖；不热重载已冻结采样。");
        AddTip(*page, page->supportCatalog, L"选择现有sandbox-rule-support.json，核对来源版本及SHA256后展示未支持条目、事件范围和原因。");
        AddTip(*page, page->editCondition, PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ?
            L"完整选择JSON中的条件字符串（包括引号），展开多行输入、API来源变量补全及定义。保留后仅替换该字符串，仍需验证并应用。" :
            L"Select the full JSON condition string, including quotes, for multiline editing, API variable completion and definitions. Keeping it updates only that string; validate and apply separately.");
        Ui::AttachTextFindSupport(page->details);
        Ui::SetWindowFontRecursive(hwnd);
        if (page->rulesPage)
        {
            page->task = std::make_unique<Ui::AsyncSnapshotTask<RuleCatalog>>(hwnd, kRulesLoaded);
            ReloadRules(*page);
        }
        else {
            page->detailHost = std::make_unique<Ui::DetailLayoutHost>();
            if (!page->detailHost->create(hwnd, page->list.hwnd(), page->details, NoteText(L"采样详情", L"Sample details"))) return -1;
            page->noteTask = std::make_unique<Ui::AsyncSnapshotTask<ProjectNotes>>(hwnd, kNotesLoaded);
            RefreshProject(*page);
        }
        Layout(*page);
        return 0;
    case kProjectChanged: RefreshProject(*page); return 0;
    case kRulesLoaded:
        page->task->consume(hwnd, wp, lp);
        UpdateRuleControls(*page);
        return 0;
    case kNotesLoaded:
        page->noteTask->consume(hwnd, wp, lp);
        UpdateSelection(*page); // 完成回投不再自动提交另一目录读取，避免覆盖保存失败原因和原草稿状态。
        ::SetWindowTextW(page->status, page->noteStatus.c_str());
        return 0;
    case WM_SIZE: Layout(*page); return 0;
    case WM_SHOWWINDOW:
        if (page->detailHost) page->detailHost->setPageVisible(wp != 0);
        break;
    case WM_COMMAND:
        if (!page->rulesPage && LOWORD(wp) == kNoteEditor && HIWORD(wp) == EN_CHANGE && !page->settingNote) {
            if (!page->noteDraft) {
                const auto* note = SelectedNote(*page);
                const auto index = SelectedIndex(*page);
                if (!note || !index) return 0;
                page->noteDraft = NoteDraft{page->shownCatalog, page->shownCatalog->choices[*index].request, note->notes, {}};
            }
            page->noteDraft->text = EditorText(page->noteEditor);
            page->noteStatus = NoteText(L"备注草稿未保存；保存或放弃后再编辑其它采样。", L"Unsaved notes; save or discard before editing another sample.");
            UpdateNoteControls(*page);
            ::SetWindowTextW(page->status, page->noteStatus.c_str());
            return 0;
        }
        if (page->rulesPage && LOWORD(wp) == kRuleEditor && HIWORD(wp) == EN_CHANGE && !page->settingDraft) {
            const bool wasDirty = page->draftDirty; // 只在首次编辑时改状态文案，不逐键重建规则详情。
            page->draftDirty = true;
            if (!wasDirty) {
                ::SetWindowTextW(page->status, L"JSON草稿已修改，尚未应用；请验证并应用或导出草稿。");
                UpdateSelection(*page);
            }
            UpdateRuleControls(*page);
            return 0;
        }
        if (HIWORD(wp) != BN_CLICKED || page->retiring) break;
        if (LOWORD(wp) == kReload) ReloadRules(*page);
        else if (!page->rulesPage && LOWORD(wp) == kSampleDetails) {
            UpdateSelection(*page); // 同步原文与真实选区，不启动另一采样或借用当前PID。
            if (page->detailHost && !page->detailHost->showDetails()) ::SetWindowTextW(page->status,
                NoteText(L"无法显示采样详情；请确认所选采样后重试。", L"Could not show sample details; check the selection and retry."));
        }
        else if (!page->rulesPage && LOWORD(wp) == kMemoryPayload) {
            const auto index = SelectedIndex(*page);
            if (const auto* selected = index ? NoteRequest(*page, *index) : nullptr; selected && !page->workspace->catalogBusy) {
                const auto sample = *selected;
                if (!ShowArchivedMemoryPayloadWindow(hwnd, sample)) ::SetWindowTextW(page->status,
                    NoteText(L"无法打开内存载荷工具；采样和草稿保留。", L"Could not open memory payload tools; sample and draft retained."));
            }
        }
        else if (!page->rulesPage && LOWORD(wp) == kEditNote) EditNote(*page, SelectedIndex(*page));
        else if (!page->rulesPage && LOWORD(wp) == kSaveNote) RequestNotes(*page, true);
        else if (!page->rulesPage && LOWORD(wp) == kDiscardNote && !page->noteTask->running()) {
            page->noteDraft.reset();
            page->noteSaveFailed = false;
            page->noteStatus.clear();
            RefreshProject(*page);
        }
        else if (!page->rulesPage && LOWORD(wp) == kReadNotes && !page->noteDraft) RequestNotes(*page, false);
        else if (!page->rulesPage && LOWORD(wp) == kOpenApiMonitor) {
            if (!Monitor::ActivateApiMonitorFromBehaviorAnalysis(page->hwnd)) {
                ::SetWindowTextW(page->status, NoteText(L"无法定位此行为分析所属的监控工作区；项目、采样和备注草稿均保留。",
                    L"Could not locate this BehaviorAnalysis monitor workspace; the project, sample, and notes draft are unchanged."));
            }
        }
        else if (page->rulesPage && LOWORD(wp) == kEditCondition) EditSelectedCondition(*page);
        else if (page->rulesPage && LOWORD(wp) >= kEditRules && LOWORD(wp) <= kExportDraft) RuleCommand(*page, LOWORD(wp));
        else if (LOWORD(wp) == kOpen || LOWORD(wp) == kNew)
            ChooseBehaviorAnalysisProject(page->workspace->analysis, LOWORD(wp) == kNew);
        else if (LOWORD(wp) == kReplay) ReplaySelection(*page);
        else if (LOWORD(wp) == kCapture)
        {
            PrepareBehaviorAnalysisCapture(page->workspace->analysis);
            Ui::ActivateWorkspaceHostTab(page->workspace->host, 2);
        }
        return 0;
    case WM_NOTIFY: {
        const auto* notice = reinterpret_cast<const NMHDR*>(lp);
        LRESULT result = 0;
        if (page->list.handleNotify(*notice, result)) return result;
        if (notice->hwndFrom == page->list.hwnd())
        {
            if (notice->code == LVN_ITEMCHANGED) UpdateSelection(*page);
            if (!page->rulesPage && notice->code == NM_DBLCLK)
            {
                const auto& activated = *reinterpret_cast<const NMITEMACTIVATE*>(lp); // 所有列双击均查看命中采样的记录。
                const auto& visible = page->list.visibleIndexes(); // 显示行先映射回同一已发布目录的真实UUID行。
                if (activated.iItem < 0 || static_cast<std::size_t>(activated.iItem) >= visible.size()) return 0;
                ReplaySelection(*page, visible[static_cast<std::size_t>(activated.iItem)]);
                return 0; // 备注编辑保留独立按钮，不让双击执行另一项动作。
            }
        }
        break;
    }
    case WM_DRAWITEM:
        if (wp == kNew || wp == kApplyRules || wp == kSaveNote) { Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp)); return TRUE; }
        break;
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        if (reinterpret_cast<HWND>(lp) == page->details || reinterpret_cast<HWND>(lp) == page->editor || reinterpret_cast<HWND>(lp) == page->noteEditor)
        {
            ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
            ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
            return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
        }
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        if (page->detailHost) page->detailHost->setPageVisible(false);
        if (page->rulesPage) UpdateRuleControls(*page);
        else UpdateNoteControls(*page);
        return (page->task && page->task->running()) || (page->noteTask && page->noteTask->running()) ? 1 : 0;
    case Ui::kPollNativeRetirementMessage: return (page->task && page->task->running()) || (page->noteTask && page->noteTask->running()) ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        if (page->detailHost) page->detailHost->setPageVisible(::IsWindowVisible(hwnd) != FALSE);
        if (!page->rulesPage) RefreshProject(*page);
        else UpdateRuleControls(*page);
        return 0;
    case WM_DESTROY:
        page->detailHost.reset(); // 先退独立宿主，再让原页面销毁唯一编辑器，避免残留浮窗。
        break;
    case WM_NCDESTROY:
        page->task.reset();
        page->noteTask.reset();
        if (page->tooltip) ::DestroyWindow(page->tooltip);
        if (page->workspace && page->workspace->project == hwnd) page->workspace->project = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

HWND CreatePage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace, bool rules) {
    WNDCLASSW type{};
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    WorkspacePage input;
    input.workspace = std::move(workspace);
    input.rulesPage = rules;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, rules ? L"行为规则" : L"项目", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent, nullptr, type.hInstance, &input);
}
}

HWND CreateBehaviorAnalysisProjectPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace) {
    return CreatePage(parent, bounds, std::move(workspace), false);
}

HWND CreateBehaviorAnalysisRulesPage(HWND parent, const RECT& bounds) {
    return CreatePage(parent, bounds, {}, true);
}

void RefreshBehaviorAnalysisProjectPage(const std::shared_ptr<BehaviorAnalysisWorkspace>& workspace) {
    if (workspace && ::IsWindow(workspace->project)) ::SendMessageW(workspace->project, kProjectChanged, 0, 0);
}

} // namespace Ksword::Features::BehaviorAnalysis
