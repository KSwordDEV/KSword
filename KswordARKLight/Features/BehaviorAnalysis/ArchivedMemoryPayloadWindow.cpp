#include "ArchivedMemoryPayloadWindow.h"
#include "BehaviorAnalysisButtonTips.h" // 灰显按钮的原因提示（登记在父窗口上，灰显时才出现）。
#include "ReplayStatusText.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/MemorySnapshotReader.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/IconButton.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

// 内存载荷导出窗口：读取一次采样里保存的内存段（只读采样数据，不访问运行中的进程），
// 可选只导出其中一部分（起始地址一律十六进制，长度一律十进制），再把原始字节保存为文件。
// 段号从已有段列表里选择；段列表在窗口打开后于后台读取。

namespace Ksword::Features::BehaviorAnalysis {
namespace {
namespace Project = Ksword::BehaviorAnalysis;
using Range = ks::cli::behavior_analysis::memory::Range;
using ks::r3::process::Utf8ToWide;
using Ui::Scale;

constexpr wchar_t kClass[] = L"KswordLight.ArchivedMemoryPayload"; // 窗口类名。
constexpr UINT kComplete = WM_APP + 1126;     // 读取/导出完成通知。
constexpr UINT kListComplete = WM_APP + 1127; // 段列表读取完成通知。
constexpr std::uint64_t kMaxSegments = 4096;  // 段号上限，与旧版输入范围一致。
enum : int { kOrdinal = 59260, kBase, kLength, kRead, kExport, kCopy, kDetails, kStatus, kBaseEcho, kLengthEcho };

// 一次读取请求：冻结的采样身份、段号与可选子范围。
struct ReadRequest {
    ProjectReplayRequest sample; // 冻结的采样身份。
    std::uint64_t ordinal = 1;   // 要读取的内存段号。
    std::optional<Range> range;  // 只导出一部分时的子范围；空表示整段。
};
// 一次成功读取的结果：导出只使用这里的字节。
struct Payload {
    ReadRequest request;             // 产生本结果的请求。
    Range range;                     // 实际选取的范围。
    std::vector<std::uint8_t> bytes; // 可导出的原始字节。
    std::wstring details;            // 详情正文（结论 + 技术信息）。
};
// 后台任务的完成值：读取结果或失败说明。
struct Completion {
    std::shared_ptr<const Payload> payload; // 成功时的结果。
    std::wstring diagnostic;                // 状态行文字（失败原因或导出结果）。
};
// 段列表中的一项。
struct SegmentChoice {
    std::uint64_t ordinal = 0;          // 段号（从 1 开始）。
    Range range;                        // 该段保存的地址范围。
    std::uint64_t capturedBytes = 0;    // 实际保存的字节数。
    std::uint64_t unavailablePages = 0; // 读取时不可用的页数。
};
// 段列表读取结果。
struct SegmentList {
    std::vector<SegmentChoice> segments; // 已确认的段，按段号排列。
    std::wstring problem;                // 读取中途出错时的原因；正常读到末尾时为空。
};
// CreateWindowEx 传给窗口的初始参数。
struct CreateArgs {
    ProjectReplayRequest sample;            // 冻结的采样身份。
    ArchivedMemoryPayloadPrefill prefill;   // 预填参数。
};
// 窗口状态。
struct Window {
    HWND hwnd = nullptr, hint = nullptr, identity = nullptr;                    // 窗口与说明文字。
    HWND ordinalLabel = nullptr, baseLabel = nullptr, lengthLabel = nullptr;   // 参数标签。
    HWND ordinal = nullptr, base = nullptr, length = nullptr;                  // 段下拉框与两个输入框。
    HWND baseEcho = nullptr, lengthEcho = nullptr;                             // 输入回显（“= 0x…”“= 4,096 字节”）。
    HWND read = nullptr, save = nullptr, copy = nullptr, details = nullptr;    // 动作按钮与详情。
    HWND status = nullptr, tooltip = nullptr;                                  // 状态行与悬停提示。
    Ui::ParameterWorkspace parameters;                                         // 参数正文滚动区。
    ProjectReplayRequest sample;                                               // 冻结的采样身份。
    ArchivedMemoryPayloadPrefill prefill;                                      // 打开时的预填参数。
    std::vector<SegmentChoice> segments;                                       // 当前段列表。
    bool segmentsLoaded = false;                                               // 段列表是否已读取完成。
    bool segmentListFailed = false;                                            // 段列表读取出错且一段也没列出。
    bool exporting = false;                                                    // 当前后台任务是导出（否则是读取）。
    DisabledButtonTips disabledTips;                                           // 读取、导出、复制三个按钮灰显时的原因提示。
    std::shared_ptr<const Payload> result; // 显示结果与后来修改的参数草稿分别持有身份。
    std::unique_ptr<Ui::AsyncSnapshotTask<Completion>> task;                   // 读取/导出任务。
    std::unique_ptr<Ui::AsyncSnapshotTask<SegmentList>> listTask;              // 段列表任务。
    Ui::ParameterStatusKind statusKind = Ui::ParameterStatusKind::Hint;        // 状态行种类。
    std::wstring statusText;                                                   // 状态行文字。
    std::wstring shownDetails; // 同一正文用于查看、搜索和复制，失败请求也保留完整诊断。
    bool choosing = false, retiring = false;                                   // 保存对话框打开中 / 窗口正在退出。
};

// 把项目读取错误写成“原因：建议（内部码）”。调用：Issue(status)。
std::wstring Issue(const Project::ProjectResult& result)
{
    return FormatReplayDiagnostic(DescribeReplayDiagnostic(
        std::string(Project::ProjectErrorName(result.error)) + "/" + result.detail, 0, result.nativeError));
}

// 地址范围写成“从 0x… 起 N 字节”。调用：RangeText(snapshot.range)。
std::wstring RangeText(const Range& range)
{
    return L"从 " + Ui::FormatAddress(range.base) + L" 起，" + Ui::FormatCount(range.length) + L" 字节";
}

// 技术信息里的采样身份：项目路径、项目与采样 ID、描述摘要。
std::wstring TechnicalScope(const ProjectReplayRequest& sample)
{
    return L"项目：" + sample.manifestPath + L"\r\n项目 ID：" + Utf8ToWide(sample.projectId) +
        L"\r\n采样 ID：" + Utf8ToWide(sample.sampleId) + L"\r\n采样描述 SHA-256：" + Utf8ToWide(sample.descriptionHash);
}

// 读取方式的界面写法。调用：BackendText(snapshot.readBackend)。
std::wstring BackendText(const std::optional<std::string>& backend)
{
    if (!backend) return L"未知（旧版本采样）";
    if (*backend == "r3") return L"用户态读取";
    if (*backend == "r0-verified") return L"驱动读取（已确认）";
    return Utf8ToWide(*backend);
}

// 打开项目并核对采样身份（项目 ID、描述摘要），与旧版读取入口的检查完全相同。
// 调用：auto status = OpenSample(sample, root, document)；root 必须在后续读取期间保持存活。
Project::ProjectResult OpenSample(const ProjectReplayRequest& sample, Project::ProjectStorage::Directory& root,
    Project::ProjectDocument& document)
{
    const std::filesystem::path manifest(sample.manifestPath); // 用户选择的项目清单。
    auto status = manifest.is_absolute() && IsProjectReplayManifest(sample.manifestPath) ?
        Project::ProjectStorage::OpenRoot(manifest.parent_path().wstring(), false, false, root) :
        Project::ProjectStorage::Failure(Project::ProjectError::InvalidArgument, "memoryPayloadManifest");
    if (status) status = document.Open(sample.manifestPath, Project::ProjectAccess::ReadOnly);
    Project::SampleRecord record; // 目录里的采样记录。
    if (status && document.Info()->projectId != sample.projectId)
        status = Project::ProjectStorage::Failure(Project::ProjectError::Corrupt, "memoryPayloadProjectIdentity");
    if (status) status = document.ReadSample(sample.sampleId, record);
    if (status && record.info.descriptionHash != sample.descriptionHash)
        status = Project::ProjectStorage::Failure(Project::ProjectError::Corrupt, "memoryPayloadDescriptionHash");
    return status;
}

// 后台列出采样里的内存段：按段号依次确认，读到不存在的段即结束；中途出错时保留已确认的段。
// 调用：listTask->request([sample] { return ListSegments(sample); }, ...)。
SegmentList ListSegments(const ProjectReplayRequest& sample)
{
    SegmentList list; // 返回的段列表。
    Project::ProjectStorage::Directory root; // 固定项目根，读取期间保持。
    Project::ProjectDocument document;      // 只读打开的项目。
    auto status = OpenSample(sample, root, document);
    if (!status) {
        list.problem = Issue(status);
        return list;
    }
    std::optional<std::uint64_t> previous = 0; // 上一段的末序号，供下一段核对连续性。
    for (std::uint64_t ordinal = 1; ordinal <= kMaxSegments; ++ordinal) {
        Project::ArchivedMemorySnapshot snapshot; // 当前段内容，只取摘要。
        status = Project::ReadMemorySnapshot(document, sample.sampleId, ordinal, previous, snapshot);
        if (!status) {
            // 找不到下一段是正常结束；其它错误记下原因，前面已确认的段仍可选。
            if (status.error != Project::ProjectError::NotFound) {
                list.problem = L"第 " + std::to_wstring(ordinal) + L" 段：" + Issue(status);
            }
            break;
        }
        list.segments.push_back({ordinal, snapshot.range, snapshot.capturedBytes, snapshot.unavailablePages});
        previous = snapshot.boundary.lastSequence;
    }
    return list;
}

// 单次后台读取：只打开一个项目，按与 CLI 相同的前序链读到指定段为止，再选取范围。
Completion Read(const ReadRequest& request)
{
    Project::ProjectStorage::Directory root; // 固定原清单祖先句柄，与既有回放入口一致。
    Project::ProjectDocument document;      // 只读打开的项目。
    auto status = OpenSample(request.sample, root, document);
    Project::ArchivedMemorySnapshot snapshot; // 目标段内容。
    std::optional<std::uint64_t> previous = 0; // 前一段末序号。
    std::uint64_t ordinal = 1; // 当前读取到的段号；失败时即失败段。
    for (; status && ordinal <= request.ordinal; ++ordinal) {
        status = Project::ReadMemorySnapshot(document, request.sample.sampleId, ordinal, previous, snapshot);
        if (!status) break;
        previous = snapshot.boundary.lastSequence;
    }
    if (!status) {
        // 失败：详情里写原因与位置，状态行显示同一原因。
        const auto reason = Issue(status); // 失败原因与建议。
        return {{}, L"读取第 " + std::to_wstring(request.ordinal) + L" 段失败（出错位置：第 " + std::to_wstring(ordinal) +
            L" 段）：" + reason + L"\r\n\r\n技术信息\r\n" + TechnicalScope(request.sample)};
    }

    // 选取范围：只拼接完全覆盖的子范围，不填补缺页。
    auto payload = std::make_shared<Payload>(); // 本次读取结果。
    payload->request = request;
    payload->range = request.range.value_or(snapshot.range);
    std::string selected; // 选取的原始字节。
    status = Project::SelectMemorySnapshotBytes(snapshot, payload->range, selected);
    if (status) payload->bytes.assign(selected.begin(), selected.end());

    // 结论：段、范围、保存情况、可导出字节与选取结果。
    auto& text = payload->details; // 详情正文。
    text = L"内存段：第 " + std::to_wstring(request.ordinal) + L" 段" +
        L"\r\n该段范围：" + RangeText(snapshot.range) +
        L"\r\n所选范围：" + RangeText(payload->range) +
        L"\r\n已保存：" + Ui::FormatCount(snapshot.capturedBytes) + L" 字节" +
        (snapshot.unavailablePages ? L"，读取时有 " + std::to_wstring(snapshot.unavailablePages) + L" 页不可用" : std::wstring()) +
        L"\r\n读取方式：" + BackendText(snapshot.readBackend) +
        L"\r\n可导出：" + Ui::FormatCount(payload->bytes.size()) + L" 字节" +
        L"\r\n选取结果：" + (status ? std::wstring(L"完整") : Issue(status));
    // 预览只显示前 64 字节，导出始终使用完整、已确认的原字节。
    text += L"\r\n前 64 字节（十六进制）：";
    constexpr wchar_t digits[] = L"0123456789ABCDEF";
    for (std::size_t index = 0; index < (std::min)(payload->bytes.size(), std::size_t{64}); ++index) {
        text += index % 16 == 0 ? L"\r\n" : L" ";
        text += digits[payload->bytes[index] >> 4];
        text += digits[payload->bytes[index] & 15];
    }

    // 技术信息：采样身份、摘要、序号上限、计划与结束记录原文、逐页元数据。
    text += L"\r\n\r\n技术信息\r\n" + TechnicalScope(request.sample) +
        L"\r\n采样数据 SHA-256：" + Utf8ToWide(snapshot.sha256) +
        L"\r\n已确认序号上限：" + std::to_wstring(snapshot.boundary.lastSequence) +
        L"\r\n计划原文：\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(snapshot.plan)) +
        L"\r\n结束记录原文：\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(snapshot.end));
    for (const auto& page : snapshot.pages) {
        text += L"\r\n\r\n页 " + Ui::FormatAddress(page.range.base) + L" · " + std::to_wstring(page.range.length) +
            L" 字节 · 可用 " + std::to_wstring(page.bytes.size()) + L" 字节 · 序号 " + std::to_wstring(page.sequence) +
            L" · 偏移 " + std::to_wstring(page.offset) + L"\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(page.metadata));
    }
    return {std::move(payload), status ? L"" : L"所选范围无法完整导出：" + Issue(status)};
}

// 更新状态行种类与文字（真正写入在 Refresh 中）。
void SetStatus(Window& window, Ui::ParameterStatusKind kind, std::wstring text)
{
    window.statusKind = kind;
    window.statusText = std::move(text);
}

// 任务是否空闲：没有读取、导出、段列表任务，也没有打开保存对话框。
bool Idle(const Window& window)
{
    return !window.retiring && !window.choosing && window.task && !window.task->running() &&
        window.listTask && !window.listTask->running();
}

// 返回“读取”“导出”共用的忙碌原因；窗口空闲时返回空串。
// 调用：BusyReason(window)。入参：窗口状态。返回：一句灰显原因（先说正在做什么，再说何时可用）。
std::wstring BusyReason(const Window& window)
{
    if (window.retiring) {
        return L"窗口正在关闭";
    }
    if (window.choosing) {
        return L"正在选择保存位置，关闭保存对话框后可用";
    }
    if (!window.task || !window.listTask) {
        return L"窗口还没有准备好";
    }
    if (window.listTask->running()) {
        return L"正在读取内存段列表，读完后可用";
    }
    if (window.task->running()) {
        return window.exporting ? L"正在导出，完成后可用" : L"正在读取，完成后可用";
    }
    return {};
}

// 返回“读取”按钮灰显的原因；可以读取时返回空串。
// 调用：ReadReason(window)。原因依次为：忙碌、段列表读取失败、采样没有内存段。
std::wstring ReadReason(const Window& window)
{
    auto busy = BusyReason(window); // 正在进行的其它操作。
    if (!busy.empty()) {
        return busy;
    }
    if (window.segments.empty()) {
        return window.segmentListFailed ? L"内存段列表读取失败，关闭窗口后重新打开再试"
            : L"该采样没有保存内存内容，没有可读取的内存段";
    }
    return {};
}

// 返回“导出”按钮灰显的原因；可以导出时返回空串。
// 调用：ExportReason(window)。原因依次为：忙碌、还没有读取结果、结果里没有字节。
std::wstring ExportReason(const Window& window)
{
    auto busy = BusyReason(window); // 正在进行的其它操作。
    if (!busy.empty()) {
        return busy;
    }
    if (!window.result) {
        return L"还没有读取结果，先选择内存段并点击“读取”";
    }
    if (window.result->bytes.empty()) {
        return L"上次读取没有可导出的字节";
    }
    return {};
}

// 按当前状态更新按钮可用性、灰显原因与状态行。
void Refresh(Window& window)
{
    const bool idle = Idle(window); // 是否可以开始新操作。
    ::EnableWindow(window.read, idle && !window.segments.empty());
    ::EnableWindow(window.save, idle && window.result && !window.result->bytes.empty());
    ::EnableWindow(window.copy, !window.shownDetails.empty());
    // 灰显原因只在按钮灰显时出现；按钮可用时挂在按钮上的普通释义照常显示。
    window.disabledTips.SetReason(window.read, ReadReason(window));
    window.disabledTips.SetReason(window.save, ExportReason(window));
    window.disabledTips.SetReason(window.copy, window.shownDetails.empty() ? std::wstring(L"还没有详情，读取后可以复制") : std::wstring());
    Ui::SetParameterStatus(window.status, window.statusKind, window.statusText);
}

// 读取控件文字在给定宽度下的自然高度。调用：TextHeight(label, width, minimum)。
int TextHeight(HWND control, int available, int minimumHeight)
{
    RECT textBounds{0, 0, available, 0}; // DT_CALCRECT 的输出。
    const auto dc = ::GetDC(control);
    int height = minimumHeight; // 返回的高度。
    if (dc) {
        const auto previous = ::SelectObject(dc, Ui::SystemUIFont());
        const auto text = Ui::ReadControlText(control);
        ::DrawTextW(dc, text.c_str(), static_cast<int>(text.size()), &textBounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        ::SelectObject(dc, previous);
        ::ReleaseDC(control, dc);
        height = (std::max)(height, static_cast<int>(textBounds.bottom));
    }
    return height;
}

// 参数正文单独滚动，表单按自然高度排布；动作与状态固定，详情占剩余高度。
void Layout(Window& window)
{
    RECT bounds{};
    ::GetClientRect(window.hwnd, &bounds);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28), echoHeight = Scale(20);
    const int width = (std::max)(1, static_cast<int>(bounds.right) - 2 * edge);
    const int padding = Scale(16), formWidth = (std::max)(1, width - 2 * padding - Scale(18));
    int y = padding; // 参数正文当前纵坐标。

    // 说明与采样身份：自然高度换行。
    for (const HWND label : {window.hint, window.identity}) {
        const int height = TextHeight(label, formWidth, row);
        ::MoveWindow(label, padding, y, formWidth, height, TRUE);
        y += height + gap;
    }

    // 内存段下拉框：宽度有上限；下拉框高度包含展开列表。
    const int comboWidth = (std::min)(formWidth, Scale(520));
    const int ordinalCaption = TextHeight(window.ordinalLabel, comboWidth, row);
    ::MoveWindow(window.ordinalLabel, padding, y, comboWidth, ordinalCaption, TRUE);
    y += ordinalCaption + gap;
    ::MoveWindow(window.ordinal, padding, y, comboWidth, row + Scale(240), TRUE);
    y += row + 2 * gap;

    // 起始地址与长度：宽窗两列，窄窗上下排列；输入框下方是回显。
    const int columns = formWidth >= Scale(620) ? 2 : 1;
    const int fieldWidth = (std::min)(Scale(360), (formWidth - (columns - 1) * gap) / columns);
    const std::array captions{window.baseLabel, window.lengthLabel};
    const std::array inputs{window.base, window.length};
    const std::array echoes{window.baseEcho, window.lengthEcho};
    for (std::size_t index = 0; index < inputs.size();) {
        const std::size_t count = (std::min)(static_cast<std::size_t>(columns), inputs.size() - index);
        int captionHeight = row; // 同一行标签取最高者。
        for (std::size_t column = 0; column < count; ++column)
            captionHeight = (std::max)(captionHeight, TextHeight(captions[index + column], fieldWidth, row));
        for (std::size_t column = 0; column < count; ++column) {
            const int x = padding + static_cast<int>(column) * (fieldWidth + gap);
            ::MoveWindow(captions[index + column], x, y, fieldWidth, captionHeight, TRUE);
            ::MoveWindow(inputs[index + column], x, y + captionHeight + gap, fieldWidth, row, TRUE);
            ::MoveWindow(echoes[index + column], x, y + captionHeight + gap + row + Scale(2), fieldWidth, echoHeight, TRUE);
        }
        y += captionHeight + gap + row + Scale(2) + echoHeight + gap;
        index += count;
    }
    const int contentHeight = y + padding; // 参数正文自然高度。

    // 固定动作与状态行；参数区不超过可用高度的一半。
    const std::array actions{window.read, window.save, window.copy};
    const int actionHeight = Ui::LayoutParameterActionsWithStatus(actions, window.status, edge, 0, width, Scale(140), row, gap, false);
    const int parameterHeight = (std::min)(contentHeight,
        (std::max)(1, (static_cast<int>(bounds.bottom) - actionHeight - Scale(96)) / 2));
    window.parameters.Layout(edge, edge, width, parameterHeight, contentHeight);
    const int actionTop = edge + parameterHeight + gap;
    Ui::LayoutParameterActionsWithStatus(actions, window.status, edge, actionTop, width, Scale(140), row, gap);
    const int detailTop = actionTop + actionHeight + gap;
    const int detailHeight = (std::max)(1, static_cast<int>(bounds.bottom) - detailTop - edge);
    ::MoveWindow(window.details, edge, detailTop, width, detailHeight, TRUE);
    window.disabledTips.Refresh(); // 按钮移动后，灰显原因提示的矩形跟着更新。
}

// 当前选中的段；没有选择时返回空。
const SegmentChoice* SelectedSegment(const Window& window)
{
    const auto selection = ::SendMessageW(window.ordinal, CB_GETCURSEL, 0, 0); // 下拉框选中项。
    if (selection == CB_ERR) return nullptr;
    const auto index = static_cast<std::size_t>(::SendMessageW(window.ordinal, CB_GETITEMDATA, static_cast<WPARAM>(selection), 0));
    return index < window.segments.size() ? &window.segments[index] : nullptr;
}

// 起始地址框为空时显示所选段的起点作为提示。
void UpdateBaseCue(Window& window)
{
    const auto* segment = SelectedSegment(window); // 当前选中段。
    const std::wstring cue = segment ? L"留空导出整段（从 " + Ui::FormatAddress(segment->range.base) + L" 起）"
        : std::wstring(L"留空导出整段"); // 输入框占位文字。
    ::SendMessageW(window.base, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue.c_str()));
    ::SendMessageW(window.length, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"留空导出整段"));
}

// 段列表读取完成：填充下拉框，按预填段号或第一段选中；没有段时禁用并写明原因。
void PopulateSegments(Window& window, SegmentList list)
{
    window.segments = std::move(list.segments);
    window.segmentsLoaded = true;
    window.segmentListFailed = window.segments.empty() && !list.problem.empty(); // 供“读取”灰显原因区分失败与真没有段。
    ::SendMessageW(window.ordinal, CB_RESETCONTENT, 0, 0);
    if (window.segments.empty()) {
        ::SendMessageW(window.ordinal, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"没有可导出的内存段"));
        ::SendMessageW(window.ordinal, CB_SETCURSEL, 0, 0);
        ::EnableWindow(window.ordinal, FALSE);
        SetStatus(window, list.problem.empty() ? Ui::ParameterStatusKind::Blocked : Ui::ParameterStatusKind::Failure,
            list.problem.empty() ? std::wstring(L"该采样没有可导出的内存载荷") : L"读取内存段列表失败：" + list.problem);
        UpdateBaseCue(window);
        return;
    }
    // 逐项写“第 N 段 · 起点 · 大小”，缺页与无内容另加说明。
    int selection = 0; // 默认选中第一段。
    for (std::size_t index = 0; index < window.segments.size(); ++index) {
        const auto& segment = window.segments[index]; // 当前段摘要。
        std::wstring text = L"第 " + std::to_wstring(segment.ordinal) + L" 段 · " + Ui::FormatAddress(segment.range.base) +
            L" 起 · " + Ui::FormatReadableSize(segment.range.length); // 下拉项文字。
        if (segment.unavailablePages) text += L" · 缺 " + std::to_wstring(segment.unavailablePages) + L" 页";
        if (!segment.capturedBytes) text += L" · 没有保存内容";
        const auto item = ::SendMessageW(window.ordinal, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        if (item >= 0) ::SendMessageW(window.ordinal, CB_SETITEMDATA, static_cast<WPARAM>(item), static_cast<LPARAM>(index));
        if (window.prefill.ordinal && *window.prefill.ordinal == segment.ordinal) selection = static_cast<int>(index);
    }
    ::SendMessageW(window.ordinal, CB_SETCURSEL, static_cast<WPARAM>(selection), 0);
    ::EnableWindow(window.ordinal, TRUE);
    UpdateBaseCue(window);
    if (!list.problem.empty()) {
        SetStatus(window, Ui::ParameterStatusKind::Failure,
            L"只列出了前 " + std::to_wstring(window.segments.size()) + L" 段：" + list.problem);
    } else {
        SetStatus(window, Ui::ParameterStatusKind::Hint, L"选择内存段后点击“读取”；只导出一部分时填写起始地址和长度");
    }
}

// 开始读取：校验段选择、地址与长度（地址十六进制、长度十进制），通过后交给后台。
void StartRead(Window& window)
{
    if (!Idle(window)) return;
    const auto* segment = SelectedSegment(window); // 所选内存段。
    if (!segment) {
        SetStatus(window, Ui::ParameterStatusKind::Blocked,
            window.segments.empty() ? L"该采样没有可导出的内存载荷" : L"请先选择内存段");
        Refresh(window);
        return;
    }
    ReadRequest request{window.sample, segment->ordinal, std::nullopt}; // 本次读取请求。
    const auto baseText = Ui::ReadControlText(window.base), lengthText = Ui::ReadControlText(window.length);
    const auto blank = [](const std::wstring& text) {
        return text.find_first_not_of(L" \t") == std::wstring::npos;
    }; // 只含空白视为未填写。
    if (blank(baseText) != blank(lengthText)) {
        SetStatus(window, Ui::ParameterStatusKind::Blocked, L"起始地址和长度需要同时填写，或都留空导出整段");
        Refresh(window);
        return;
    }
    if (!blank(baseText)) {
        // 地址一律十六进制（0x 可省），长度一律十进制。
        Range range;
        std::wstring error; // 解析失败的中文原因。
        Ui::AddressParseOptions addressOptions;
        addressOptions.fieldName = L"起始地址";
        Ui::CountParseOptions countOptions;
        countOptions.fieldName = L"长度";
        if (!Ui::ParseAddressText(baseText, range.base, &error, addressOptions) ||
            !Ui::ParseDecimalCount(lengthText, range.length, &error, countOptions)) {
            SetStatus(window, Ui::ParameterStatusKind::Blocked, error);
            Refresh(window);
            return;
        }
        // 范围必须落在所选段内，且不能越过地址上限。
        const auto segmentEnd = segment->range.base + segment->range.length; // 所选段的结束地址（不含）。
        if (range.base > (std::numeric_limits<std::uint64_t>::max)() - range.length ||
            range.base < segment->range.base || range.base + range.length > segmentEnd) {
            SetStatus(window, Ui::ParameterStatusKind::Blocked, L"范围超出所选内存段（" + RangeText(segment->range) + L"）");
            Refresh(window);
            return;
        }
        request.range = range;
    }

    // 后台读取；完成前已显示的结果与导出保持不变。
    SetStatus(window, Ui::ParameterStatusKind::Running,
        L"正在读取第 " + std::to_wstring(request.ordinal) + L" 段…（已显示的结果保留）");
    window.exporting = false; // 本次后台任务是读取，灰显原因写“正在读取”。
    window.task->request([request] { return Read(request); },
        [&window](std::uint64_t, std::optional<Completion>&& result, std::exception_ptr exception) {
            if (exception || !result) {
                SetStatus(window, Ui::ParameterStatusKind::Failure, L"读取时发生意外错误；已显示的结果保留，可以重试");
            } else if (!result->payload || result->payload->bytes.empty()) {
                // 失败：详情显示本次原因，并附上仍可导出的上次结果。
                SetStatus(window, Ui::ParameterStatusKind::Failure,
                    result->diagnostic.empty() ? std::wstring(L"所选范围没有可导出的字节") : result->diagnostic.substr(0, result->diagnostic.find(L"\r\n")));
                window.shownDetails = (result->payload ? result->payload->details : result->diagnostic) +
                    (window.result ? L"\r\n\r\n上次读取的结果（导出仍使用它）：\r\n" + window.result->details : std::wstring());
                ::SetWindowTextW(window.details, window.shownDetails.c_str());
            } else {
                window.result = std::move(result->payload);
                window.shownDetails = window.result->details;
                ::SetWindowTextW(window.details, window.shownDetails.c_str());
                SetStatus(window, result->diagnostic.empty() ? Ui::ParameterStatusKind::Success : Ui::ParameterStatusKind::Failure,
                    result->diagnostic.empty() ? L"已读取第 " + std::to_wstring(window.result->request.ordinal) + L" 段，可导出 " +
                        Ui::FormatCount(window.result->bytes.size()) + L" 字节" : result->diagnostic);
            }
            Refresh(window);
        });
    Refresh(window);
}

// 导出：保存对话框只选目标，后台只写冻结结果；取消不清空旧结果和参数草稿。
void Export(Window& window)
{
    const auto payload = window.result; // 冻结的导出来源。
    if (!Idle(window) || !payload || payload->bytes.empty()) return;
    Ui::TextExportDestination destination; // 用户选择的保存位置。
    std::wstring error; // 对话框失败原因。
    const HWND hwnd = window.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&window); // 对话框返回后核对窗口仍是同一个。
    window.choosing = true;
    Refresh(window);
    const auto suggested = L"memory-segment-" + std::to_wstring(payload->request.ordinal) + L".bin"; // 建议文件名。
    const auto chosen = Ui::ChooseTextExportDestination(window.hwnd, suggested.c_str(), L"导出内存内容",
        L"原始字节 (*.bin)\0*.bin\0所有文件 (*.*)\0*.*\0", L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != identity) return;
    window.choosing = false;
    if (chosen != Ui::SaveTextFileResult::Saved || window.retiring) {
        if (chosen == Ui::SaveTextFileResult::Failed) SetStatus(window, Ui::ParameterStatusKind::Failure, L"无法选择保存位置：" + error);
        Refresh(window);
        return;
    }
    SetStatus(window, Ui::ParameterStatusKind::Running, L"正在导出…");
    window.exporting = true; // 本次后台任务是导出，灰显原因写“正在导出”。
    window.task->request([payload, destination] {
        Completion result; // 导出结果文字。
        const auto saved = Ui::WriteBinaryToDestination(destination, payload->bytes,
            L"raw-memory / " + Utf8ToWide(payload->request.sample.sampleId) + L" / " + std::to_wstring(payload->request.ordinal),
            payload->details, &result.diagnostic);
        if (saved == Ui::SaveTextFileResult::Saved) {
            result.diagnostic = L"已导出 " + Ui::FormatCount(payload->bytes.size()) + L" 字节：" + std::wstring(destination.path.data());
        } else {
            result.diagnostic = L"导出失败：" + result.diagnostic;
        }
        return result;
    }, [&window](std::uint64_t, std::optional<Completion>&& result, std::exception_ptr exception) {
        if (exception || !result) {
            SetStatus(window, Ui::ParameterStatusKind::Failure, L"导出时发生意外错误；读取结果保留，可以重试");
        } else {
            const bool ok = result->diagnostic.starts_with(L"已导出"); // 成功文字以“已导出”开头。
            SetStatus(window, ok ? Ui::ParameterStatusKind::Success : Ui::ParameterStatusKind::Failure, result->diagnostic);
        }
        Refresh(window);
    });
    Refresh(window);
}

// 键盘：Tab 在参数、动作与详情间循环；回车在输入框里触发读取（下拉框展开时交给下拉框）。
LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data)
{
    auto& window = *reinterpret_cast<Window*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const std::array order{window.ordinal, window.base, window.length, window.read, window.save, window.copy, window.details};
        const int count = static_cast<int>(order.size()), direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        int index = static_cast<int>(std::find(order.begin(), order.end(), hwnd) - order.begin());
        for (int step = 0; step < count; ++step) {
            index = (index + direction + count) % count;
            if (::IsWindowEnabled(order[static_cast<std::size_t>(index)])) {
                window.parameters.Reveal(order[static_cast<std::size_t>(index)]);
                ::SetFocus(order[static_cast<std::size_t>(index)]);
                break;
            }
        }
        return 0;
    }
    const bool comboOpen = hwnd == window.ordinal && ::SendMessageW(hwnd, CB_GETDROPPEDSTATE, 0, 0); // 下拉列表是否展开。
    if (message == WM_KEYDOWN && wp == VK_RETURN && hwnd != window.details && !comboOpen) {
        if (!(lp & (1LL << 30))) {
            if (hwnd == window.read || hwnd == window.save || hwnd == window.copy) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            else ::SendMessageW(window.hwnd, WM_COMMAND, MAKEWPARAM(kRead, BN_CLICKED), 0);
        }
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || (wp == L'\r' && hwnd != window.details && !comboOpen))) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// 输入框工厂：参数正文里的单行编辑框。
HWND CreateInput(HWND body, int id)
{
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 创建全部控件、悬停提示与后台任务，并开始读取段列表。
bool Create(Window& window)
{
    if (!window.parameters.Create(window.hwnd)) return false;
    const auto body = window.parameters.Body(); // 参数控件的父窗口。
    window.hint = Ui::CreateText(body, 0, L"读取该采样保存的内存内容并导出为原始字节文件；只读采样数据，不访问正在运行的进程。"
        L"只导出一部分时填写起始地址和长度，范围必须在所选内存段内且没有缺页。", 0, 0, 1, 1);
    window.identity = Ui::CreateText(body, 0, L"项目：" + window.sample.manifestPath + L"\r\n采样 ID：" +
        Utf8ToWide(window.sample.sampleId), 0, 0, 1, 1);
    window.ordinalLabel = Ui::CreateText(body, 0, L"内存段", 0, 0, 1, 1);
    window.baseLabel = Ui::CreateText(body, 0, L"起始地址（十六进制，可省略 0x）", 0, 0, 1, 1);
    window.lengthLabel = Ui::CreateText(body, 0, L"长度（字节，十进制）", 0, 0, 1, 1);

    // 段下拉框：列表读取完成前禁用并显示读取中。
    window.ordinal = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
        0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kOrdinal)), ::GetModuleHandleW(nullptr), nullptr);
    if (window.ordinal) {
        ::SendMessageW(window.ordinal, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"正在读取内存段列表…"));
        ::SendMessageW(window.ordinal, CB_SETCURSEL, 0, 0);
        ::EnableWindow(window.ordinal, FALSE);
    }
    window.base = CreateInput(body, kBase);
    window.length = CreateInput(body, kLength);
    window.baseEcho = Ui::CreateText(body, kBaseEcho, L"", 0, 0, 1, 1);
    window.lengthEcho = Ui::CreateText(body, kLengthEcho, L"", 0, 0, 1, 1);

    // 动作按钮与状态行。
    window.read = Ui::CreateButton(window.hwnd, kRead, L"读取", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    window.save = Ui::CreateButton(window.hwnd, kExport, L"导出…", 0, 0, 1, 1);
    window.copy = Ui::CreateButton(window.hwnd, kCopy, L"复制详情", 0, 0, 1, 1);
    window.status = Ui::CreateParameterStatusLine(window.hwnd, kStatus);
    window.details = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"尚未读取。", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
        ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
        0, 0, 1, 1, window.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kDetails)), ::GetModuleHandleW(nullptr), nullptr);
    for (auto control : {window.hint, window.identity, window.ordinalLabel, window.baseLabel, window.lengthLabel,
             window.baseEcho, window.lengthEcho}) {
        if (!control) return false;
        ::SetWindowLongPtrW(control, GWL_STYLE, (::GetWindowLongPtrW(control, GWL_STYLE) & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    for (auto control : {window.ordinal, window.base, window.length, window.read, window.save, window.copy, window.details})
        if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&window))) return false;
    if (!window.status) return false;

    // 悬停提示：一句话说明做什么与前提。
    window.tooltip = Ui::CreateToolTipHost(window.hwnd);
    Ui::SetToolTipText(window.tooltip, window.read, L"读取所选内存段的保存内容；只读采样数据，不访问运行中的进程");
    Ui::SetToolTipText(window.tooltip, window.save, L"把上次读取的内容保存为原始字节文件");
    Ui::SetToolTipText(window.tooltip, window.copy, L"复制下方完整详情到剪贴板");
    Ui::SetToolTipText(window.tooltip, window.ordinal, L"选择要读取的内存段");
    Ui::SetToolTipText(window.tooltip, window.base, L"十六进制地址，可省略 0x；需与长度同时填写");
    Ui::SetToolTipText(window.tooltip, window.length, L"十进制字节数；需与起始地址同时填写");
    // 灰显原因提示：灰显的按钮收不到鼠标消息，原因提示登记在窗口上，由 Refresh 按状态更新。
    static_cast<void>(window.disabledTips.Create(window.hwnd));

    // 预填参数：地址以 0x 十六进制、长度以十进制写入，并立即显示回显。
    if (window.prefill.base) ::SetWindowTextW(window.base, Ui::FormatAddress(*window.prefill.base).c_str());
    if (window.prefill.length) ::SetWindowTextW(window.length, std::to_wstring(*window.prefill.length).c_str());

    window.task = std::make_unique<Ui::AsyncSnapshotTask<Completion>>(window.hwnd, kComplete);
    window.listTask = std::make_unique<Ui::AsyncSnapshotTask<SegmentList>>(window.hwnd, kListComplete);
    ::SendMessageW(window.details, EM_SETLIMITTEXT, 0, 0);
    Ui::AttachTextFindSupport(window.details);
    Ui::SetWindowFontRecursive(window.hwnd);

    // 后台读取段列表，完成后填充下拉框。
    SetStatus(window, Ui::ParameterStatusKind::Running, L"正在读取内存段列表…");
    const auto sample = window.sample; // 冻结的采样身份副本，交给后台。
    window.listTask->request([sample] { return ListSegments(sample); },
        [&window](std::uint64_t, std::optional<SegmentList>&& list, std::exception_ptr exception) {
            if (exception || !list) {
                SegmentList failed; // 意外错误时的空列表。
                failed.problem = L"读取时发生意外错误，请关闭窗口后重试";
                PopulateSegments(window, std::move(failed));
            } else {
                PopulateSegments(window, std::move(*list));
            }
            Refresh(window);
        });
    Ui::UpdateAddressEcho(window.base, window.baseEcho, {false, true, L"起始地址"});
    Ui::UpdateCountEcho(window.length, window.lengthEcho, {1, (std::numeric_limits<std::uint64_t>::max)(), L"长度", true});
    Refresh(window);
    Layout(window);
    return true;
}

LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* window = reinterpret_cast<Window*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto& args = *static_cast<const CreateArgs*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams); // 初始参数。
        auto state = std::make_unique<Window>();
        state->hwnd = hwnd;
        state->sample = args.sample;
        state->prefill = args.prefill;
        window = state.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(window));
    }
    if (!window) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: return Create(*window) ? 0 : -1;
    case WM_SIZE: Layout(*window); return 0;
    case kComplete: window->task->consume(hwnd, wp, lp); Refresh(*window); return 0;
    case kListComplete: window->listTask->consume(hwnd, wp, lp); Refresh(*window); return 0;
    case WM_COMMAND:
        // 参数草稿变化：更新回显，并提示结果仍属于上次读取。
        if (HIWORD(wp) == EN_CHANGE && (LOWORD(wp) == kBase || LOWORD(wp) == kLength) && window->task) {
            if (LOWORD(wp) == kBase) Ui::UpdateAddressEcho(window->base, window->baseEcho, {false, true, L"起始地址"});
            else Ui::UpdateCountEcho(window->length, window->lengthEcho, {1, (std::numeric_limits<std::uint64_t>::max)(), L"长度", true});
            if (window->result) SetStatus(*window, Ui::ParameterStatusKind::Hint, L"参数已修改，点击“读取”后生效；当前结果与导出仍对应上次读取");
            Refresh(*window);
            return 0;
        }
        if (HIWORD(wp) == CBN_SELCHANGE && LOWORD(wp) == kOrdinal && window->task) {
            UpdateBaseCue(*window);
            if (window->result) SetStatus(*window, Ui::ParameterStatusKind::Hint, L"已选择其它内存段，点击“读取”后生效；当前结果与导出仍对应上次读取");
            Refresh(*window);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !window->retiring) {
            if (LOWORD(wp) == kRead) StartRead(*window);
            else if (LOWORD(wp) == kExport) Export(*window);
            else if (LOWORD(wp) == kCopy && !window->shownDetails.empty()) {
                const bool copied = Ui::CopyTextToClipboard(hwnd, window->shownDetails, L"raw-memory"); // 复制是否成功。
                SetStatus(*window, copied ? Ui::ParameterStatusKind::Success : Ui::ParameterStatusKind::Failure,
                    copied ? L"已复制详情" : L"复制失败，请重试");
                Refresh(*window);
            }
            return 0;
        }
        break;
    case Ui::kBeginNativeRetirementMessage: window->retiring = true; Refresh(*window); return 0;
    case Ui::kPollNativeRetirementMessage:
        return window->choosing || (window->task && window->task->running()) ||
            (window->listTask && window->listTask->running()) ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage: window->retiring = false; Refresh(*window); return 0;
    case WM_CLOSE: if (!window->choosing) ::DestroyWindow(hwnd); return 0;
    case WM_DRAWITEM: Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE;
    case WM_CTLCOLORSTATIC:
        if (const auto brush = Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp), Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor)) return brush;
        [[fallthrough]];
    case WM_CTLCOLOREDIT:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
    case WM_ERASEBKGND: {
        RECT bounds{};
        ::GetClientRect(hwnd, &bounds);
        ::FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_DESTROY:
        if (window->tooltip) {
            ::DestroyWindow(window->tooltip); // 提示窗口按顶层窗口归属，需要手动销毁。
            window->tooltip = nullptr;
        }
        window->disabledTips.Destroy(); // 灰显原因提示窗口同样按顶层窗口归属，一并销毁。
        break;
    case WM_NCDESTROY:
        if (window->task) window->task->cancel();
        if (window->listTask) window->listTask->cancel();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete window;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

// 注册窗口类并在所属监视器工作区创建窗口；args 在 CreateWindowEx 返回前被复制进窗口状态。
bool ShowWindowWithArgs(HWND owner, const CreateArgs& args)
{
    const auto& sample = args.sample; // 冻结的采样身份。
    if (sample.manifestPath.empty() || sample.projectId.empty() || sample.sampleId.empty() || sample.descriptionHash.empty()) return false;
    WNDCLASSW type{};
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    MONITORINFO monitor{sizeof(monitor)};
    if (!::GetMonitorInfoW(::MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor)) return false;
    const int width = (std::min)(Scale(880), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
    const int height = (std::min)(Scale(740), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"内存载荷导出", WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
        monitor.rcWork.left, monitor.rcWork.top, width, height, ::GetAncestor(owner, GA_ROOT), nullptr, type.hInstance,
        const_cast<CreateArgs*>(&args)) != nullptr;
}
}

bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample)
{
    return ShowWindowWithArgs(owner, CreateArgs{sample, {}});
}

bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample,
    const ArchivedMemoryPayloadPrefill& prefill)
{
    return ShowWindowWithArgs(owner, CreateArgs{sample, prefill});
}
}
