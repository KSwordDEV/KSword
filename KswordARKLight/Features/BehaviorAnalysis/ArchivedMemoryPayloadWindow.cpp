#include "ArchivedMemoryPayloadWindow.h"
#include "../Memory/DriverMemoryModel.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/MemorySnapshotReader.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <cwchar>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
namespace Project = Ksword::BehaviorAnalysis;
using Range = ks::cli::behavior_analysis::memory::Range;
using ks::r3::process::Utf8ToWide;
using Ui::Scale;
constexpr wchar_t kClass[] = L"KswordLight.ArchivedMemoryPayload";
constexpr UINT kComplete = WM_APP + 1126;
enum : int { kOrdinal = 59260, kBase, kLength, kRead, kExport, kCopy, kDetails };

struct ReadRequest {
    ProjectReplayRequest sample;
    std::uint64_t ordinal = 1;
    std::optional<Range> range;
};
struct Payload {
    ReadRequest request;
    Range range;
    std::vector<std::uint8_t> bytes;
    std::wstring details;
};
struct Completion {
    std::shared_ptr<const Payload> payload;
    std::wstring diagnostic;
};
struct Window {
    HWND hwnd = nullptr, hint = nullptr, identity = nullptr;
    HWND ordinalLabel = nullptr, baseLabel = nullptr, lengthLabel = nullptr;
    HWND ordinal = nullptr, base = nullptr, length = nullptr;
    HWND read = nullptr, save = nullptr, copy = nullptr, details = nullptr, status = nullptr;
    Ui::ParameterWorkspace parameters;
    ProjectReplayRequest sample;
    std::shared_ptr<const Payload> result; // 显示结果与后来修改的参数草稿分别持有身份。
    std::unique_ptr<Ui::AsyncSnapshotTask<Completion>> task;
    std::wstring diagnostic;
    std::wstring shownDetails; // 同一正文用于查看、搜索和复制，失败请求也保留完整诊断。
    bool choosing = false, retiring = false;
};

// 复用Light的原生双语入口，不引入Qt语言包或独立翻译框架。
const wchar_t* Text(const wchar_t* zh, const wchar_t* en) {
    return PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? zh : en;
}
std::wstring Input(HWND control) {
    const auto count = ::GetWindowTextLengthW(control);
    std::wstring text(static_cast<std::size_t>(count) + 1, L'\0');
    text.resize(static_cast<std::size_t>(::GetWindowTextW(control, text.data(), count + 1)));
    return text;
}
std::wstring Hex(std::uint64_t value) {
    wchar_t text[24]{};
    swprintf_s(text, L"0x%llX", static_cast<unsigned long long>(value));
    return text;
}
std::wstring Scope(const ProjectReplayRequest& sample) {
    return sample.manifestPath + L"\r\nProject / sample: " + Utf8ToWide(sample.projectId) + L" / " +
        Utf8ToWide(sample.sampleId) + L"\r\nDescription SHA-256: " + Utf8ToWide(sample.descriptionHash);
}
std::wstring Issue(const Project::ProjectResult& result) {
    return Utf8ToWide(std::string(Project::ProjectErrorName(result.error)) + "/" + result.detail) +
        L" · Win32 " + std::to_wstring(result.nativeError);
}

// 单次后台请求只打开一个ProjectDocument，按CLI相同前序链读到指定ordinal即止。
Completion Read(const ReadRequest& request) {
    const std::filesystem::path manifest(request.sample.manifestPath);
    Project::ProjectStorage::Directory root; // 固定原清单祖先句柄，与既有回放入口一致。
    Project::ProjectDocument document;
    auto status = manifest.is_absolute() && IsProjectReplayManifest(request.sample.manifestPath) ?
        Project::ProjectStorage::OpenRoot(manifest.parent_path().wstring(), false, false, root) :
        Project::ProjectStorage::Failure(Project::ProjectError::InvalidArgument, "memoryPayloadManifest");
    if (status) status = document.Open(request.sample.manifestPath, Project::ProjectAccess::ReadOnly);
    Project::SampleRecord sample;
    if (status && document.Info()->projectId != request.sample.projectId)
        status = Project::ProjectStorage::Failure(Project::ProjectError::Corrupt, "memoryPayloadProjectIdentity");
    if (status) status = document.ReadSample(request.sample.sampleId, sample);
    if (status && sample.info.descriptionHash != request.sample.descriptionHash)
        status = Project::ProjectStorage::Failure(Project::ProjectError::Corrupt, "memoryPayloadDescriptionHash");
    Project::ArchivedMemorySnapshot snapshot;
    std::optional<std::uint64_t> previous = 0;
    std::uint64_t ordinal = 1;
    for (; status && ordinal <= request.ordinal; ++ordinal) {
        status = Project::ReadMemorySnapshot(document, request.sample.sampleId, ordinal, previous, snapshot);
        if (!status) break;
        previous = snapshot.boundary.lastSequence;
    }
    if (!status) return {{}, Scope(request.sample) + L"\r\nRequested ordinal: " + std::to_wstring(request.ordinal) +
        L" · Failed ordinal: " + std::to_wstring(ordinal) + L"\r\n" + Issue(status)};

    auto payload = std::make_shared<Payload>();
    payload->request = request;
    payload->range = request.range.value_or(snapshot.range);
    std::string selected;
    status = Project::SelectMemorySnapshotBytes(snapshot, payload->range, selected);
    if (status) payload->bytes.assign(selected.begin(), selected.end());
    payload->details = Scope(request.sample) + L"\r\nraw-memory ordinal: " + std::to_wstring(request.ordinal) +
        L"\r\nArchived range: " + Hex(snapshot.range.base) + L" · Bytes: " + std::to_wstring(snapshot.range.length) +
        L"\r\nSelected range: " + Hex(payload->range.base) + L" · Bytes: " + std::to_wstring(payload->range.length) +
        L"\r\nCaptured bytes: " + std::to_wstring(snapshot.capturedBytes) +
        L" · Unavailable pages: " + std::to_wstring(snapshot.unavailablePages) +
        L"\r\nSource SHA-256: " + Utf8ToWide(snapshot.sha256) +
        // 本文档显示原计划来源，缺失字段的旧档保持unknown；不改变草稿或读取当前PID。
        L"\r\nreadBackend: " + Utf8ToWide(snapshot.readBackend.value_or("unknown")) +
        L"\r\nVerified sequence end: " + std::to_wstring(snapshot.boundary.lastSequence) +
        L"\r\nExportable bytes: " + std::to_wstring(payload->bytes.size()) +
        L"\r\nSelection: " + (status ? std::wstring(L"complete") : Issue(status));
    // 预览仅显示头64字节，导出始终使用完整、已核验的原字节。
    payload->details += L"\r\nFirst 64 bytes (hex):";
    constexpr wchar_t digits[] = L"0123456789ABCDEF";
    for (std::size_t index = 0; index < (std::min)(payload->bytes.size(), std::size_t{64}); ++index) {
        payload->details += index % 16 == 0 ? L"\r\n" : L" ";
        payload->details += digits[payload->bytes[index] >> 4];
        payload->details += digits[payload->bytes[index] & 15];
    }
    payload->details += L"\r\n\r\nArchived plan:\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(snapshot.plan)) +
        L"\r\n\r\nArchived end:\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(snapshot.end));
    for (const auto& page : snapshot.pages) {
        payload->details += L"\r\n\r\nPage " + Hex(page.range.base) + L" · Bytes: " +
            std::to_wstring(page.range.length) + L" · Available bytes: " + std::to_wstring(page.bytes.size()) +
            L" · Sequence: " + std::to_wstring(page.sequence) + L" · Offset: " + std::to_wstring(page.offset) +
            L"\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(page.metadata));
    }
    return {std::move(payload), status ? L"" : Issue(status)};
}

// 参数正文单独滚动，短表单按自然高度排布；固定动作、状态和完整详情各自占位。
void Layout(Window& window) {
    RECT bounds{};
    ::GetClientRect(window.hwnd, &bounds);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int width = (std::max)(1, static_cast<int>(bounds.right) - 2 * edge);
    const int padding = Scale(16), formWidth = (std::max)(1, width - 2 * padding - Scale(18));
    int y = padding;
    const auto textHeight = [&](HWND control, int available, int minimumHeight) {
        RECT textBounds{0, 0, available, 0};
        const auto dc = ::GetDC(control);
        int height = minimumHeight;
        if (dc) {
            const auto previous = ::SelectObject(dc, Ui::SystemUIFont());
            const auto text = Input(control);
            ::DrawTextW(dc, text.c_str(), static_cast<int>(text.size()), &textBounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            ::SelectObject(dc, previous);
            ::ReleaseDC(control, dc);
            height = (std::max)(height, static_cast<int>(textBounds.bottom));
        }
        return height;
    };
    const auto label = [&](HWND control, int minimumHeight) {
        const int height = textHeight(control, formWidth, minimumHeight);
        ::MoveWindow(control, padding, y, formWidth, height, TRUE);
        y += height + gap;
    };
    label(window.hint, row);
    label(window.identity, row);
    const std::array captions{window.ordinalLabel, window.baseLabel, window.lengthLabel};
    const std::array inputs{window.ordinal, window.base, window.length};
    const int columns = formWidth >= Scale(620) ? 2 : 1;
    const int fieldWidth = (std::min)(Scale(360), (formWidth - (columns - 1) * gap) / columns);
    for (int index = 0; index < static_cast<int>(inputs.size());) {
        int captionHeight = row;
        const int count = index == 0 ? 1 : (std::min)(columns, static_cast<int>(inputs.size()) - index);
        for (int column = 0; column < count; ++column)
            captionHeight = (std::max)(captionHeight, textHeight(captions[index + column], fieldWidth, row));
        for (int column = 0; column < count; ++column) {
            const int x = padding + column * (fieldWidth + gap);
            ::MoveWindow(captions[index + column], x, y, fieldWidth, captionHeight, TRUE);
            ::MoveWindow(inputs[index + column], x, y + captionHeight + gap, fieldWidth, row, TRUE);
        }
        y += captionHeight + row + 2 * gap;
        index += count;
    }
    const int contentHeight = y + padding;
    const std::array actions{window.read, window.save, window.copy};
    const int actionHeight = Ui::LayoutParameterActions(actions, edge, 0, width, Scale(168), row, gap, false);
    const int parameterHeight = (std::min)(contentHeight, (std::max)(1, (static_cast<int>(bounds.bottom) - actionHeight - Scale(96)) / 2));
    window.parameters.Layout(edge, edge, width, parameterHeight, contentHeight);
    const int actionTop = edge + parameterHeight + gap;
    Ui::LayoutParameterActions(actions, edge, actionTop, width, Scale(168), row, gap);
    const int detailTop = actionTop + actionHeight + gap;
    const int statusHeight = Scale(64);
    const int detailHeight = (std::max)(1, static_cast<int>(bounds.bottom) - detailTop - statusHeight - gap - edge);
    ::MoveWindow(window.details, edge, detailTop, width, detailHeight, TRUE);
    ::MoveWindow(window.status, edge, detailTop + detailHeight + gap, width, statusHeight, TRUE);
}
void Refresh(Window& window) {
    const bool idle = !window.retiring && !window.choosing && window.task && !window.task->running();
    ::EnableWindow(window.read, idle);
    ::EnableWindow(window.save, idle && window.result && !window.result->bytes.empty());
    ::EnableWindow(window.copy, !window.shownDetails.empty());
    ::SetWindowTextW(window.status, window.diagnostic.c_str());
}
void StartRead(Window& window) {
    if (window.retiring || window.choosing || window.task->running()) return;
    ReadRequest request{window.sample};
    std::wstring error;
    const auto base = Input(window.base), length = Input(window.length);
    if (!Memory::ParseUnsignedInteger(Input(window.ordinal), 4096, Text(L"段号", L"Ordinal"), request.ordinal, error) || !request.ordinal) {
        window.diagnostic = error.empty() ? Text(L"请输入1..4096段号。", L"Enter an ordinal from 1 to 4096.") : error;
        Refresh(window);
        return;
    }
    if (!base.empty() || !length.empty()) {
        Range range;
        if (!Memory::ParseUnsignedInteger(base, (std::numeric_limits<std::uint64_t>::max)(), Text(L"子范围地址", L"Subrange address"), range.base, error) ||
            !Memory::ParseUnsignedInteger(length, (std::numeric_limits<std::uint64_t>::max)(), Text(L"子范围字节数", L"Subrange bytes"), range.length, error) ||
            !range.base || !range.length || range.base > UINT64_MAX - range.length) {
            window.diagnostic = error.empty() ? Text(L"请同时填写非零地址和字节数，范围不能溢出。", L"Enter a nonzero address and byte count without overflow.") : error;
            Refresh(window);
            return;
        }
        request.range = range;
    }
    window.diagnostic = Text(L"正在核验前序并读取内存载荷；已显示结果保留。", L"Verifying predecessors and reading memory payload; displayed result retained.");
    window.task->request([request] { return Read(request); },
        [&window](std::uint64_t, std::optional<Completion>&& result, std::exception_ptr exception) {
            if (exception || !result) window.diagnostic = Text(L"读取异常；旧结果保留，可重试。", L"Read failed; previous result retained. Retry the read.");
            else if (!result->payload || result->payload->bytes.empty()) {
                window.diagnostic = Text(L"本次读取失败；已读取结果仍保留，可重试。", L"This read failed; the previous loaded result is retained. Retry.");
                window.shownDetails = (result->payload ? result->payload->details : result->diagnostic) +
                    (window.result ? std::wstring(Text(L"\r\n\r\n保留的上次完整载荷（导出来源）：\r\n", L"\r\n\r\nPrevious complete payload retained for export:\r\n")) + window.result->details : L"");
                ::SetWindowTextW(window.details, window.shownDetails.c_str());
            }
            else {
                window.result = std::move(result->payload);
                window.shownDetails = window.result->details;
                ::SetWindowTextW(window.details, window.shownDetails.c_str());
                window.diagnostic = result->diagnostic.empty() ? Text(L"内存载荷已读取，导出使用本次完整范围。", L"Memory payload loaded. Export uses this complete range.") : result->diagnostic;
            }
            Refresh(window);
        });
    Refresh(window);
}

// 保存对话框只选目标，worker仅写冻结结果；取消不清空旧结果和参数草稿。
void Export(Window& window) {
    const auto payload = window.result;
    if (window.retiring || window.choosing || window.task->running() || !payload || payload->bytes.empty()) return;
    Ui::TextExportDestination destination;
    std::wstring error;
    const HWND hwnd = window.hwnd;
    const auto identity = reinterpret_cast<LONG_PTR>(&window);
    window.choosing = true;
    Refresh(window);
    const auto chosen = Ui::ChooseTextExportDestination(window.hwnd, L"memory-payload.bin", Text(L"导出内存载荷", L"Export memory payload"),
        L"Raw bytes (*.bin)\0*.bin\0All files (*.*)\0*.*\0", L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != identity) return;
    window.choosing = false;
    if (chosen != Ui::SaveTextFileResult::Saved || window.retiring) {
        if (chosen == Ui::SaveTextFileResult::Failed) window.diagnostic = std::move(error);
        Refresh(window);
        return;
    }
    window.diagnostic = Text(L"正在导出本次内存载荷…", L"Exporting the loaded memory payload…");
    window.task->request([payload, destination] {
        Completion result;
        const auto saved = Ui::WriteBinaryToDestination(destination, payload->bytes,
            L"raw-memory / " + Utf8ToWide(payload->request.sample.sampleId) + L" / " + std::to_wstring(payload->request.ordinal),
            payload->details, &result.diagnostic);
        if (saved == Ui::SaveTextFileResult::Saved) result.diagnostic = L"Exported raw bytes: " + std::wstring(destination.path.data());
        return result;
    }, [&window](std::uint64_t, std::optional<Completion>&& result, std::exception_ptr exception) {
        window.diagnostic = exception || !result ? Text(L"导出失败；原结果保留，可重试。", L"Export failed; loaded result retained. Retry export.") : result->diagnostic;
        Refresh(window);
    });
    Refresh(window);
}

LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto& window = *reinterpret_cast<Window*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const std::array order{window.ordinal, window.base, window.length, window.read, window.save, window.copy, window.details};
        const int count = static_cast<int>(order.size()), direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        int index = static_cast<int>(std::find(order.begin(), order.end(), hwnd) - order.begin());
        for (int step = 0; step < count; ++step) {
            index = (index + direction + count) % count;
            if (::IsWindowEnabled(order[index])) { window.parameters.Reveal(order[index]); ::SetFocus(order[index]); break; }
        }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_RETURN && hwnd != window.details) {
        if (!(lp & (1LL << 30))) {
            if (hwnd == window.read || hwnd == window.save || hwnd == window.copy) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            else ::SendMessageW(window.hwnd, WM_COMMAND, MAKEWPARAM(kRead, BN_CLICKED), 0);
        }
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || (wp == L'\r' && hwnd != window.details))) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}
bool Create(Window& window) {
    if (!window.parameters.Create(window.hwnd)) return false;
    const auto body = window.parameters.Body();
    window.hint = Ui::CreateText(body, 0, Text(L"内存载荷：读取本采样已归档的原字节。段号从1连续核验至指定段；子范围两项留空读取整段，存在缺页时只允许导出完整子范围。", L"Memory payload: archived bytes from this sample. Verify segments 1 through the chosen ordinal. Leave both subrange fields empty for the whole range; gaps require a fully available subrange."), 0, 0, 1, 1);
    window.identity = Ui::CreateText(body, 0, Scope(window.sample), 0, 0, 1, 1);
    window.ordinalLabel = Ui::CreateText(body, 0, Text(L"raw-memory段号（1..4096）", L"raw-memory ordinal (1..4096)"), 0, 0, 1, 1);
    window.baseLabel = Ui::CreateText(body, 0, Text(L"可选子范围绝对地址（十进制或0x）", L"Optional absolute subrange address (decimal or 0x)"), 0, 0, 1, 1);
    window.lengthLabel = Ui::CreateText(body, 0, Text(L"可选子范围字节数（十进制或0x）", L"Optional subrange byte count (decimal or 0x)"), 0, 0, 1, 1);
    const auto input = [&](int id, const wchar_t* text) {
        return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
    };
    window.ordinal = input(kOrdinal, L"1");
    window.base = input(kBase, L"");
    window.length = input(kLength, L"");
    window.read = Ui::CreateButton(window.hwnd, kRead, Text(L"读取 / 重试", L"Read / retry"), 0, 0, 1, 1, Ui::ButtonRole::Primary);
    window.save = Ui::CreateButton(window.hwnd, kExport, Text(L"导出已读取载荷…", L"Export loaded payload…"), 0, 0, 1, 1);
    window.copy = Ui::CreateButton(window.hwnd, kCopy, Text(L"复制完整详情", L"Copy full details"), 0, 0, 1, 1);
    window.details = ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", Text(L"尚未读取内存载荷。", L"Memory payload has not been read."), WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
        0, 0, 1, 1, window.hwnd, reinterpret_cast<HMENU>(kDetails), ::GetModuleHandleW(nullptr), nullptr);
    window.status = Ui::CreateText(window.hwnd, 0, Text(L"设置段号与可选子范围，然后点击读取。", L"Set an ordinal and optional subrange, then read."), 0, 0, 1, 1);
    for (auto control : {window.hint, window.identity, window.ordinalLabel, window.baseLabel, window.lengthLabel, window.status}) {
        if (!control) return false;
        ::SetWindowLongPtrW(control, GWL_STYLE, (::GetWindowLongPtrW(control, GWL_STYLE) & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    for (auto control : {window.ordinal, window.base, window.length, window.read, window.save, window.copy, window.details})
        if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&window))) return false;
    window.task = std::make_unique<Ui::AsyncSnapshotTask<Completion>>(window.hwnd, kComplete);
    ::SendMessageW(window.details, EM_SETLIMITTEXT, 0, 0);
    Ui::AttachTextFindSupport(window.details);
    Ui::SetWindowFontRecursive(window.hwnd);
    window.diagnostic = Input(window.status);
    Refresh(window);
    Layout(window);
    return true;
}
LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* window = reinterpret_cast<Window*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto state = std::make_unique<Window>();
        state->hwnd = hwnd;
        state->sample = *static_cast<ProjectReplayRequest*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        window = state.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(window));
    }
    if (!window) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: return Create(*window) ? 0 : -1;
    case WM_SIZE: Layout(*window); return 0;
    case kComplete: window->task->consume(hwnd, wp, lp); Refresh(*window); return 0;
    case WM_COMMAND:
        if (HIWORD(wp) == EN_CHANGE && (LOWORD(wp) == kOrdinal || LOWORD(wp) == kBase || LOWORD(wp) == kLength) && window->task) {
            window->diagnostic = Text(L"参数草稿已修改；已显示结果及导出仍属于上次读取。", L"Draft changed; displayed result and export still belong to the previous read.");
            Refresh(*window);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !window->retiring) {
            if (LOWORD(wp) == kRead) StartRead(*window);
            else if (LOWORD(wp) == kExport) Export(*window);
            else if (LOWORD(wp) == kCopy && !window->shownDetails.empty()) {
                window->diagnostic = Ui::CopyTextToClipboard(hwnd, window->shownDetails, L"raw-memory") ?
                    Text(L"已复制完整载荷详情。", L"Full payload details copied.") : Text(L"复制失败，可重试。", L"Copy failed. Retry.");
                Refresh(*window);
            }
            return 0;
        }
        break;
    case Ui::kBeginNativeRetirementMessage: window->retiring = true; Refresh(*window); return 0;
    case Ui::kPollNativeRetirementMessage: return window->choosing || (window->task && window->task->running()) ? 1 : 0;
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
        RECT bounds{}; ::GetClientRect(hwnd, &bounds);
        ::FillRect(reinterpret_cast<HDC>(wp), &bounds, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY:
        if (window->task) window->task->cancel();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete window;
        return 0;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample) {
    if (sample.manifestPath.empty() || sample.projectId.empty() || sample.sampleId.empty() || sample.descriptionHash.empty()) return false;
    WNDCLASSW type{};
    type.lpfnWndProc = Proc; type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); type.hbrBackground = Ui::AppTheme().windowBrush(); type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    MONITORINFO monitor{sizeof(monitor)};
    if (!::GetMonitorInfoW(::MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor)) return false;
    const int width = (std::min)(Scale(880), static_cast<int>(monitor.rcWork.right - monitor.rcWork.left));
    const int height = (std::min)(Scale(740), static_cast<int>(monitor.rcWork.bottom - monitor.rcWork.top));
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, Text(L"内存载荷", L"Memory payload"), WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
        monitor.rcWork.left, monitor.rcWork.top, width, height, ::GetAncestor(owner, GA_ROOT), nullptr, type.hInstance,
        const_cast<ProjectReplayRequest*>(&sample)) != nullptr;
}
}
