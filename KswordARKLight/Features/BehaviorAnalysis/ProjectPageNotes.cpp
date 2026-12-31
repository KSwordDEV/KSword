// 行为分析“项目”页的采样备注：读取、编辑、保存与状态呈现。
// 所有磁盘访问都在唯一的备注后台槽里完成；界面线程只冻结请求值、发布结果。

#include "ProjectPageState.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/TimeFormat.h"

#include <algorithm>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis::project_page {
namespace {

using ks::r3::process::Utf8ToWide;

// 把编辑框文字里的 CRLF / 单独 CR 统一成 LF（项目只接受 LF），空行与结尾换行保留。
// 调用：NoteLineFeeds(text)；入参为编辑框文字；返回 LF 文本。
std::wstring NoteLineFeeds(std::wstring_view text)
{
    std::wstring normalized; // 归一化后的文字。
    normalized.reserve(text.size());
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == L'\r') {
            // 一个 CRLF 只算一次换行。
            if (index + 1 < text.size() && text[index + 1] == L'\n') {
                ++index;
            }
            normalized += L'\n';
        } else {
            normalized += text[index];
        }
    }
    return normalized;
}

// 返回采样在目录里的序号文字“采样 N”；找不到时返回“采样”。
// 调用：SampleOrdinalText(catalog, sampleId)；入参为目录与采样 ID。
std::wstring SampleOrdinalText(const ProjectReplayCatalog& catalog, const std::string& sampleId)
{
    for (std::size_t index = 0; index < catalog.choices.size(); ++index) {
        if (catalog.choices[index].request.sampleId == sampleId) {
            return L"采样 " + std::to_wstring(index + 1);
        }
    }
    return L"采样";
}

// 把项目文档返回的错误码翻译成用户文案，内部码与系统错误码放在末尾括号里。
// 调用：DescribeNoteError(status)；入参为失败的 ProjectResult；返回一行中文。
std::wstring DescribeNoteError(const Project::ProjectResult& status)
{
    std::wstring text; // 用户能理解的原因与建议。
    if (status.error == Project::ProjectError::WriterBusy) {
        text = L"项目正在监控或被其它程序写入，请稍后重试";
    } else if (status.error == Project::ProjectError::StaleRevision) {
        text = L"备注或采样已在别处更新，请放弃修改后重新读取";
    } else if (status.error == Project::ProjectError::InvalidArgument) {
        text = L"备注格式无效或超过 64 KiB，请修改后重试";
    } else if (status.error == Project::ProjectError::NotFound) {
        text = L"找不到项目文件，请确认项目文件夹仍然存在";
    } else {
        text = L"读取或保存备注失败，请稍后重试";
    }
    // technical 用途：内部错误名、阶段与系统错误码，只放在末尾括号里。
    std::wstring technical = Utf8ToWide(std::string(Project::ProjectErrorName(status.error)) + "/" +
        std::string(status.detail ? status.detail : ""));
    if (status.nativeError != 0) {
        technical += L"，错误 " + std::to_wstring(status.nativeError);
    }
    return text + L"（" + technical + L"）";
}

// 后台读取或保存备注。所有身份在请求时冻结，后台不访问窗口或当前选择。
// 调用：在备注后台槽里执行 ReadOrSaveNotes(catalog, draft)；draft 为空表示只读取。
// 返回：本次读到的采样目录与备注，失败时 problem 非空且列表为空。
ProjectNotes ReadOrSaveNotes(std::shared_ptr<const ProjectReplayCatalog> catalog, std::optional<NoteDraft> edit)
{
    ProjectNotes result;
    result.catalog = std::move(catalog);
    Project::ProjectDocument document; // 项目文档 API，保存时持有唯一写租约。
    auto status = document.Open(result.catalog->manifestPath, edit ? Project::ProjectAccess::ReadWrite : Project::ProjectAccess::ReadOnly);
    if (status && (document.Info()->projectId != result.catalog->projectId || document.Info()->revisionId != result.catalog->revisionId)) {
        result.problem = L"项目已被修改或替换，请重新打开项目；备注修改已保留";
        return result;
    }
    if (status && edit) {
        // 编辑框给的是 CRLF，项目只接受 LF/Tab，先归一化再编码成 UTF-8。
        const auto text = NoteLineFeeds(edit->text);
        std::string bytes; // 写入项目的 UTF-8 正文。
        const int size = text.empty() ? 0 : ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
            static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (!text.empty() && size <= 0) {
            result.problem = L"备注含无法保存的字符，修改已保留";
            return result;
        }
        bytes.resize(static_cast<std::size_t>(size));
        if (size != 0 && ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
            bytes.data(), size, nullptr, nullptr) != size) {
            result.problem = L"备注含无法保存的字符，修改已保留";
            return result;
        }
        status = document.SaveSampleNotes(edit->target.sampleId, edit->target.descriptionHash, bytes, edit->baseline);
        result.saved = static_cast<bool>(status);
        if (status) {
            // 用同一项目句柄重新读出保存后的正文核对；空备注可能不出现在目录里。
            status = document.ListSampleNotes(result.notes);
            if (status) {
                const auto found = std::find_if(result.notes.begin(), result.notes.end(),
                    [&](const auto& note) { return note.sampleId == edit->target.sampleId; });
                const auto actual = found == result.notes.end() ? std::string_view{} : std::string_view(found->notes);
                if (actual != bytes) {
                    result.problem = L"保存后读出的备注与修改不一致，请重新读取";
                }
            }
        }
    } else if (status) {
        status = document.ListSampleNotes(result.notes);
    }
    // 分页读完整个采样目录（含创建时间）。
    while (status && result.samples.size() < document.Info()->sampleCount) {
        std::vector<Project::SampleInfo> batch; // 一页采样。
        status = document.ListSamples(result.samples.size(), Project::kProjectCatalogPageSize, batch);
        if (status && batch.empty()) {
            result.problem = L"采样目录不完整，请重新读取备注";
            break;
        }
        for (auto& sample : batch) {
            result.samples.push_back(std::move(sample));
        }
    }
    if (!status) {
        result.problem = DescribeNoteError(status);
    }
    if (!result.problem.empty()) {
        result.samples.clear();
        result.notes.clear();
    } else {
        // 项目接口省略空备注；只有全部读成功后才把缺项补成空备注，旧项目也能首次编辑。
        for (const auto& sample : result.samples) {
            const bool present = std::any_of(result.notes.begin(), result.notes.end(),
                [&](const auto& note) { return note.sampleId == sample.sampleId; });
            if (!present) {
                result.notes.push_back({sample.sampleId, {}});
            }
        }
    }
    return result;
}

} // namespace

std::wstring EditorText(HWND editor)
{
    const int length = ::GetWindowTextLengthW(editor); // 当前文字长度，不截断长文本。
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const int copied = ::GetWindowTextW(editor, text.data(), length + 1);
    text.resize(static_cast<std::size_t>((std::max)(0, copied)));
    return text;
}

std::wstring NoteEditorText(std::string_view notes)
{
    // 项目里的 LF 转成编辑框需要的 CRLF；只影响显示，不改变并发比较用的原文。
    const auto text = NoteLineFeeds(Utf8ToWide(std::string(notes)));
    std::wstring display; // 编辑框显示文字。
    display.reserve(text.size());
    for (const auto value : text) {
        if (value == L'\n') {
            display += L'\r';
        }
        display += value;
    }
    return display;
}

const ProjectReplayRequest* NoteRequest(const ProjectPage& page, std::size_t index)
{
    // 所有备注入口共用已发布目录和表格行键；显示行号不能作为保存身份。
    if (!page.shownCatalog || index >= page.shownCatalog->choices.size() || index >= page.list.rows().size()) {
        return nullptr;
    }
    const auto& request = page.shownCatalog->choices[index].request;
    if (request.manifestPath != page.shownCatalog->manifestPath || request.projectId != page.shownCatalog->projectId ||
        !Project::ProjectStorage::IsUuid(request.sampleId) || !Project::ProjectStorage::IsUuid(request.projectId) ||
        page.list.rows()[index].stableKey != Utf8ToWide(request.projectId + "/" + request.sampleId)) {
        return nullptr;
    }
    return &request;
}

const Project::SampleNote* SelectedNote(const ProjectPage& page)
{
    const auto index = SelectedIndex(page);
    const auto* request = index ? NoteRequest(page, *index) : nullptr;
    if (!request || !page.projectNotes || page.projectNotes->catalog != page.shownCatalog) {
        return nullptr;
    }
    const auto& notes = page.projectNotes->notes;
    const auto found = std::find_if(notes.begin(), notes.end(), [&](const auto& note) { return note.sampleId == request->sampleId; });
    return found == notes.end() ? nullptr : &*found;
}

const Project::SampleInfo* FindSampleInfo(const ProjectPage& page, const std::string& sampleId)
{
    if (!page.projectNotes || page.projectNotes->catalog != page.shownCatalog) {
        return nullptr;
    }
    const auto& samples = page.projectNotes->samples;
    const auto found = std::find_if(samples.begin(), samples.end(), [&](const auto& sample) { return sample.sampleId == sampleId; });
    return found == samples.end() ? nullptr : &*found;
}

void SetNoteStatus(ProjectPage& page, Ui::ParameterStatusKind kind, const std::wstring& text)
{
    page.noteStatusKind = kind;
    page.noteStatus = text;
    Ui::SetParameterStatus(page.noteStatusLine, kind, text);
}

bool CanEditNote(const ProjectPage& page, std::wstring* reason)
{
    // 逐项判断，第一条不满足的条件作为灰显原因。
    const auto fail = [reason](const wchar_t* text) {
        if (reason) {
            *reason = text;
        }
        return false;
    };
    if (page.retiring) {
        return fail(L"页面正在关闭");
    }
    if (page.workspace && page.workspace->catalogBusy) {
        return fail(L"正在读取项目");
    }
    if (!page.noteTask || page.noteTask->running()) {
        return fail(L"备注正在读取或保存");
    }
    if (page.noteDraft) {
        return true; // 有草稿时始终可以回到草稿继续编辑。
    }
    if (!SelectedIndex(page)) {
        return fail(L"未选中采样");
    }
    if (!SelectedNote(page)) {
        return fail(L"备注尚未读取");
    }
    return true;
}

void UpdateNoteControls(ProjectPage& page)
{
    const bool idle = !page.retiring && page.noteTask && !page.noteTask->running(); // 备注后台槽空闲。
    const auto* note = SelectedNote(page);
    // 有草稿时编辑框始终属于草稿所属采样，切换选择或刷新项目都不覆盖草稿。
    page.settingNote = true;
    if (!page.noteDraft) {
        ::SetWindowTextW(page.noteEditor, note ? NoteEditorText(note->notes).c_str() : L"");
    }
    page.settingNote = false;

    // label 用途：备注区标题右侧说明，写明备注属于哪个采样。
    std::wstring label;
    if (page.noteDraft) {
        label = L"有未保存的修改 · " + SampleOrdinalText(*page.noteDraft->catalog, page.noteDraft->target.sampleId);
        if (!page.shownCatalog || page.noteDraft->catalog->manifestPath != page.shownCatalog->manifestPath) {
            label += L" · " + page.noteDraft->catalog->manifestPath; // 草稿属于另一个项目时写出项目路径。
        }
    } else if (note && page.shownCatalog) {
        label = SampleOrdinalText(*page.shownCatalog, note->sampleId);
        if (const auto* sample = FindSampleInfo(page, note->sampleId)) {
            label += L" · " + Ui::FormatFileTimeLocal(sample->createdUtc);
        }
    } else {
        label = L"选择一个采样后可以查看和编辑备注";
    }
    ::SetWindowTextW(page.noteLabel, label.c_str());

    // 动作可用性：编辑框只读与“编辑备注”按钮同一判断。
    const bool editable = CanEditNote(page, nullptr);
    ::SendMessageW(page.noteEditor, EM_SETREADONLY, !(idle && (note || page.noteDraft)), 0);
    ::EnableWindow(page.editNote, editable);
    ::EnableWindow(page.saveNote, idle && page.noteDraft.has_value());
    ::SetWindowTextW(page.saveNote, page.noteSaveFailed ? L"重试保存" : L"保存备注");
    ::EnableWindow(page.discardNote, idle && page.noteDraft.has_value());
    const bool busy = page.workspace && page.workspace->catalogBusy; // 项目目录正在刷新。
    ::EnableWindow(page.readNotes, idle && page.shownCatalog && !page.noteDraft && !busy);

    // 状态行：有最近操作结果时显示结果，否则显示当前不可用原因。
    if (!page.noteStatus.empty()) {
        Ui::SetParameterStatus(page.noteStatusLine, page.noteStatusKind, page.noteStatus);
    } else if (!page.shownCatalog) {
        Ui::SetParameterStatus(page.noteStatusLine, Ui::ParameterStatusKind::Blocked, L"需要先打开项目");
    } else if (!page.noteDraft && !SelectedIndex(page)) {
        Ui::SetParameterStatus(page.noteStatusLine, Ui::ParameterStatusKind::Blocked, L"选择一个采样后可以编辑备注");
    } else {
        Ui::SetParameterStatus(page.noteStatusLine, Ui::ParameterStatusKind::Hint, L"");
    }
}

void EditNote(ProjectPage& page, std::optional<std::size_t> index)
{
    if (!CanEditNote(page, nullptr)) {
        return;
    }
    if (!page.noteDraft) {
        // 首次编辑：冻结项目、采样与已保存原文，之后切换选择仍编辑这份草稿。
        const auto* request = index ? NoteRequest(page, *index) : nullptr;
        if (!request || !page.projectNotes || page.projectNotes->catalog != page.shownCatalog) {
            return;
        }
        const auto& notes = page.projectNotes->notes;
        const auto found = std::find_if(notes.begin(), notes.end(), [&](const auto& note) { return note.sampleId == request->sampleId; });
        if (found == notes.end()) {
            return;
        }
        page.noteDraft = NoteDraft{page.shownCatalog, *request, found->notes, NoteEditorText(found->notes)};
        page.noteSaveFailed = false;
        page.settingNote = true;
        ::SetWindowTextW(page.noteEditor, page.noteDraft->text.c_str());
        page.settingNote = false;
    }
    SetNoteStatus(page, Ui::ParameterStatusKind::Hint, L"正在编辑备注；保存或放弃后才能编辑其它采样的备注。");
    UpdateNoteControls(page);
    ::SetFocus(page.noteEditor);
}

void HandleNoteEditorChange(ProjectPage& page)
{
    if (page.settingNote) {
        return;
    }
    if (!page.noteDraft) {
        // 用户直接在框里打字：按当前选中采样建立草稿。
        const auto* note = SelectedNote(page);
        const auto index = SelectedIndex(page);
        if (!note || !index || !page.shownCatalog || *index >= page.shownCatalog->choices.size()) {
            return;
        }
        page.noteDraft = NoteDraft{page.shownCatalog, page.shownCatalog->choices[*index].request, note->notes, {}};
    }
    page.noteDraft->text = EditorText(page.noteEditor);
    SetNoteStatus(page, Ui::ParameterStatusKind::Hint, L"备注有未保存的修改；保存或放弃后才能编辑其它采样的备注。");
    UpdateNoteControls(page);
}

void DiscardNoteDraft(ProjectPage& page)
{
    if (!page.noteTask || page.noteTask->running()) {
        return;
    }
    page.noteDraft.reset();
    page.noteSaveFailed = false;
    SetNoteStatus(page, Ui::ParameterStatusKind::Hint, L"");
    RefreshProject(page);
}

void RequestNotes(ProjectPage& page, bool save)
{
    if (page.retiring || !page.noteTask) {
        return;
    }
    const bool busy = page.workspace && page.workspace->catalogBusy; // 项目目录正在刷新。
    if (page.noteTask->running() || (!save && busy)) {
        SetNoteStatus(page, Ui::ParameterStatusKind::Blocked, L"备注或项目还在读取，完成后再试；修改已保留。");
        UpdateNoteControls(page);
        return;
    }
    if (save && !page.noteDraft) {
        return;
    }
    const auto catalog = save ? page.noteDraft->catalog : page.shownCatalog; // 本次操作冻结的项目目录。
    if (!catalog) {
        return;
    }
    if (save) {
        // 多行编辑框的 WM_SETTEXT 不一定发 EN_CHANGE；保存时冻结眼前的真实正文。
        // 项目、采样、描述散列与并发基准仍沿用首次编辑时的身份。
        page.noteDraft->text = EditorText(page.noteEditor);
    }
    const auto draft = save ? page.noteDraft : std::optional<NoteDraft>{}; // 交给后台的草稿值。
    const bool userRead = !save && page.noteReadByUser; // 用户点“重新读取备注”时才报告读取完成。
    page.noteReadByUser = false;
    SetNoteStatus(page, Ui::ParameterStatusKind::Running, save ? L"正在保存备注…" : L"正在读取备注…");
    page.noteTask->request([catalog, draft] { return ReadOrSaveNotes(catalog, draft); },
        [&page, save, userRead](std::uint64_t, std::optional<ProjectNotes>&& result, std::exception_ptr error) {
            if (save) {
                page.noteSaveFailed = !result || !result->saved;
            }
            if (error || !result) {
                SetNoteStatus(page, Ui::ParameterStatusKind::Failure, L"备注操作失败，修改已保留。");
                PresentProjectRows(page);
                return;
            }
            if (result->saved) {
                page.noteDraft.reset(); // 只有保存成功才清掉草稿。
            }
            if (result->problem.empty()) {
                if (result->saved) {
                    SetNoteStatus(page, Ui::ParameterStatusKind::Success, L"备注已保存。");
                } else if (userRead) {
                    SetNoteStatus(page, Ui::ParameterStatusKind::Success, L"备注已重新读取。");
                } else {
                    SetNoteStatus(page, Ui::ParameterStatusKind::Hint, L"");
                }
            } else if (result->saved) {
                SetNoteStatus(page, Ui::ParameterStatusKind::Failure,
                    L"备注已保存，但重新读取失败：" + result->problem + L"。请点“重新读取备注”后再编辑。");
            } else {
                SetNoteStatus(page, Ui::ParameterStatusKind::Failure, L"备注操作失败，修改已保留：" + result->problem);
            }
            if (result->problem.empty() && result->catalog == page.shownCatalog) {
                page.projectNotes = std::move(*result);
            } else if (result->saved && !result->problem.empty() && page.projectNotes &&
                page.projectNotes->catalog == result->catalog) {
                // 已写入但没能核对：旧基准失效，必须重新读取后才能再编辑。
                page.projectNotes.reset();
            }
            PresentProjectRows(page);
        });
    if (page.noteTask->running()) {
        page.requestedNotes = catalog;
    } else {
        if (save) {
            page.noteSaveFailed = true;
        }
        SetNoteStatus(page, Ui::ParameterStatusKind::Failure, L"备注操作没有开始，修改已保留；请稍后重试。");
    }
    PresentProjectRows(page);
    UpdateSelection(page);
}

} // namespace Ksword::Features::BehaviorAnalysis::project_page
