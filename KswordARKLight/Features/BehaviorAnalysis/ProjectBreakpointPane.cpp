#include "ProjectBreakpointPane.h"
#include "BehaviorAnalysisNavigation.h"
#include "BreakpointDefinitionDialog.h"
#include "LightNativeControlToolbar.h"
#include "RuleConditionInput.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeStopCondition.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/IconButton.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/ParameterSections.h"
#include "../../Ui/ProcessModuleDialog.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <algorithm>
#include <array>
#include <commctrl.h>
#include <cwchar>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
constexpr wchar_t kClass[] = L"KswordLight.ProjectBreakpointPane";
constexpr UINT kCatalog = WM_APP + 974;
constexpr UINT kDefinitionComplete = WM_APP + 975;
// 控件 ID：定义列表、工具按钮、遮罩、状态行与“载入到断点”。
enum : int { kList = 58701, kPrepare, kNew, kEdit, kReload, kOverlay, kStatus, kOpenProject };
using Ui::Scale;
namespace Project = Ksword::BehaviorAnalysis;

// 单次后台请求的结果；项目文档及写入权只在工作函数栈中存活。
struct DefinitionResult {
    Project::ProjectResult status;
    std::wstring diagnostic; // 停下条件写法有误时的位置说明，避免把语法错误当成读写失败。
    ProjectReplayCatalog catalog; // 实际读回的修订与定义，不携带旧采样配置。
    std::string selectedId; // 新定义由存储层分配后的稳定 ID。
};

struct Pane {
    HWND hwnd = nullptr, content = nullptr; // 本面板与右侧实时断点页。
    HWND title = nullptr; // “断点定义”标题。
    HWND newButton = nullptr, editButton = nullptr, reloadButton = nullptr; // 新建、编辑、重新读取。
    Ui::VirtualListView definitions; // 定义列表（模块 / 位置 / 状态 / 条件）。
    HWND overlay = nullptr; // 列表遮罩：没有项目、读取中、没有定义。
    HWND status = nullptr; // 状态行：选中定义能否载入、最近一次保存或读取的结果。
    HWND prepareButton = nullptr; // 载入到断点。
    HWND tooltip = nullptr; // 悬停释义宿主。
    ProjectReplayCatalog catalog; // 当前显示的项目定义。
    std::optional<ProjectReplayCatalog> pending; // 正在读写或载入时到达的新目录，结束后再替换。
    std::optional<Project::BreakpointDefinition> retryDraft; // 保存失败的草稿，下次编辑时带回。
    std::wstring retryReason; // 保存失败的原因，下次编辑时显示在编辑窗口里。
    std::unique_ptr<Ui::AsyncSnapshotTask<DefinitionResult>> task; // 唯一按需异步槽，串行读写，不常驻写入。
    std::wstring feedback; // 最近一次操作的结果或错误。
    Ui::ParameterStatusKind feedbackKind = Ui::ParameterStatusKind::Hint;
    std::string selectedId; // 当前选中定义的稳定 ID（刷新目录后按 ID 恢复选择）。
    std::wstring overlayKey; // 当前遮罩状态签名，状态不变时不重设。
    std::function<bool(const LightImageExecutionDraft&)> prepare;
    std::function<HWND(HWND, const RECT&)> createEditor;
    bool preparing = false; // 正在选择进程和模块并载入。
    bool retiring = false;
};

// Wide 把 UTF-8 文本转成宽字符（模块名、符号、条件原文）。
std::wstring Wide(const std::string& text) {
    return ks::r3::process::Utf8ToWide(text);
}

// SetFeedback 记录最近一次操作的结果。
void SetFeedback(Pane& pane, Ui::ParameterStatusKind kind, std::wstring text) {
    pane.feedback = std::move(text);
    pane.feedbackKind = kind;
}

// 目录只保留本页需要的身份与定义；不复制整个采样清单，不改变回放选区。
ProjectReplayCatalog DefinitionsOnly(const ProjectReplayCatalog& source) {
    ProjectReplayCatalog result;
    result.manifestPath = source.manifestPath;
    result.projectId = source.projectId;
    result.revisionId = source.revisionId;
    result.breakpointDefinitions = source.breakpointDefinitions;
    result.recoveredPrevious = source.recoveredPrevious;
    return result;
}

// SelectedIndex 返回列表当前选中的定义下标；没有选择返回 -1。
int SelectedIndex(const Pane& pane) {
    const HWND list = pane.definitions.hwnd();
    if (!list) return -1;
    const int visible = ListView_GetNextItem(list, -1, LVNI_SELECTED);
    const auto& indexes = pane.definitions.visibleIndexes();
    if (visible < 0 || static_cast<std::size_t>(visible) >= indexes.size()) return -1;
    const auto& rows = pane.definitions.rows();
    const auto backing = indexes[static_cast<std::size_t>(visible)];
    return backing < rows.size() ? static_cast<int>(rows[backing].itemData) : -1;
}

const Project::BreakpointDefinition* Selected(const Pane& pane) {
    const int index = SelectedIndex(pane);
    return pane.catalog.breakpointDefinitions && index >= 0 && static_cast<std::size_t>(index) < pane.catalog.breakpointDefinitions->size()
        ? &(*pane.catalog.breakpointDefinitions)[static_cast<std::size_t>(index)] : nullptr;
}

// LocationText 返回定义位置的显示文字：“偏移 0x1A2B0”或“符号 kernel32!CreateFileW”。
std::wstring LocationText(const Project::BreakpointDefinition& row) {
    if (const auto* rva = std::get_if<Project::BreakpointRva>(&row.location)) return L"偏移 " + Ui::FormatAddress(rva->rva);
    return L"符号 " + Wide(std::get<Project::BreakpointSymbol>(row.location).symbol);
}

// LoadCatalog 发布已读回的目录并按稳定 ID 恢复选择；列表不承担实时目标切换。
void LoadCatalog(Pane& pane, ProjectReplayCatalog catalog, const std::string& selectedId) {
    pane.catalog = std::move(catalog);
    std::vector<Ui::VirtualListRow> rows; // rows 用途：列表行（itemData 保存定义下标）。
    int selected = -1; // selected 用途：要恢复选择的行。
    if (pane.catalog.breakpointDefinitions) {
        for (std::size_t index = 0; index < pane.catalog.breakpointDefinitions->size(); ++index) {
            const auto& row = (*pane.catalog.breakpointDefinitions)[index];
            Ui::VirtualListRow item;
            item.stableKey = Wide(row.breakpointDefinitionId);
            item.cells = {Wide(row.module.name), LocationText(row), row.enabled ? L"启用" : L"已禁用",
                row.condition ? Wide(row.condition->source) : std::wstring(L"—")};
            item.itemData = static_cast<LPARAM>(index);
            if (!row.enabled) item.textColor = Ui::AppTheme().mutedTextColor;
            if (!selectedId.empty() && row.breakpointDefinitionId == selectedId) selected = static_cast<int>(index);
            rows.push_back(std::move(item));
        }
    }
    if (selected < 0 && !rows.empty()) selected = 0;
    pane.definitions.setRows(std::move(rows));
    if (const HWND list = pane.definitions.hwnd(); list && selected >= 0) {
        ListView_SetItemState(list, selected, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(list, selected, FALSE);
    }
    const auto* row = Selected(pane);
    pane.selectedId = row ? row->breakpointDefinitionId : std::string{};
}

// ProjectErrorText 把项目读写失败映射成“发生了什么 + 能做什么”，内部码放在末尾括号里。
std::wstring ProjectErrorText(const DefinitionResult& result) {
    const auto& status = result.status;
    const wchar_t* reason = L"项目操作失败，请重试";
    switch (status.error) {
    case Project::ProjectError::WriterBusy: reason = L"项目正被其它操作写入（例如正在监控），请结束后再保存"; break;
    case Project::ProjectError::StaleRevision: reason = L"项目已被其它操作修改，请先点“重新读取”再编辑"; break;
    case Project::ProjectError::InvalidArgument:
        reason = result.diagnostic.empty() ? L"定义内容无效，请检查模块和位置" : L"停下条件写法有误，请检查";
        break;
    case Project::ProjectError::NotFound: reason = L"找不到项目文件，请到“项目”页重新打开"; break;
    case Project::ProjectError::ReadOnly: reason = L"项目是只读的，不能保存"; break;
    case Project::ProjectError::Corrupt: reason = L"项目文件已损坏，不能读取定义"; break;
    case Project::ProjectError::LimitExceeded: reason = L"定义的数量或长度超过上限"; break;
    case Project::ProjectError::IoError: reason = L"读写项目文件失败，请检查磁盘和权限后重试"; break;
    case Project::ProjectError::UnsafePath: reason = L"项目路径不安全，已拒绝"; break;
    case Project::ProjectError::RecoveryRequired: reason = L"项目需要恢复，请到“项目”页重新打开"; break;
    default: break;
    }
    std::wstring text = reason;
    text += L"（" + Wide(Project::ProjectErrorName(status.error)) + L"/" + Wide(status.detail);
    if (status.nativeError) text += L"，Win32 " + std::to_wstring(status.nativeError);
    if (!result.diagnostic.empty()) text += L"，" + result.diagnostic;
    return text + L"）";
}

// 冻结的项目路径、编号、修订与完整定义列表只在本次后台工作里使用，界面线程不读写文件。
DefinitionResult ReadOrSaveDefinitions(const ProjectReplayCatalog& baseline,
    const std::optional<Project::BreakpointDefinition>& edit, const std::string& selectedId) {
    DefinitionResult result;
    Project::ProjectDocument document; // 唯一项目写入权，函数返回即释放。
    result.status = document.Open(baseline.manifestPath,
        edit ? Project::ProjectAccess::ReadWrite : Project::ProjectAccess::ReadOnly);
    if (!result.status) return result;
    const auto* info = document.Info(); // 持有写入权时读回真实项目，不能只相信目录缓存。
    if (!info || info->projectId != baseline.projectId || (edit && info->revisionId != baseline.revisionId)) {
        result.status = {Project::ProjectError::StaleRevision, 0, "definitionProjectIdentity"};
        return result;
    }
    if (edit) {
        auto settings = info->settings; // 保留最新标题和说明，只改变定义集合。
        auto definitions = settings.breakpointDefinitions.value_or(std::vector<Project::BreakpointDefinition>{});
        if (edit->breakpointDefinitionId.empty()) {
            definitions.push_back(*edit); // 新定义保持空编号、修订 0，由写入器分配。
        } else {
            const auto found = std::find_if(definitions.begin(), definitions.end(), [&](const auto& row) {
                return row.breakpointDefinitionId == edit->breakpointDefinitionId && row.definitionRevision == edit->definitionRevision;
            });
            if (found == definitions.end()) {
                result.status = {Project::ProjectError::StaleRevision, 0, "definitionRevision"};
                return result;
            }
            *found = *edit; // 编辑带原编号及逐项修订，其余定义原样保留。
        }
        if (edit->condition) {
            const auto prepared = ks::cli::behavior_analysis::control::PrepareNativeStopCondition(edit->condition->source,
                Project::Rules::Phase::Observation, "predicate-expr-v3");
            if (prepared.error != Project::Rules::ExpressionError::None) {
                // 使用同一个条件准备器的诊断；位置按 UTF-8 字节计。
                result.status = {Project::ProjectError::InvalidArgument, 0, "definitionCondition"};
                result.diagnostic = L"第 " + std::to_wstring(prepared.location.line) + L" 行第 " +
                    std::to_wstring(prepared.location.byteColumn) + L" 字节：" +
                    Wide(std::string(Project::Rules::ExpressionErrorId(prepared.error)));
                return result;
            }
        }
        settings.breakpointDefinitions = std::move(definitions);
        result.status = document.Save(settings, baseline.revisionId);
        if (!result.status) return result; // 写入忙、修订过期等不改变界面草稿。
        info = document.Info(); // 保存成功后的规范编号与修订，不自行预测。
    }
    result.catalog.manifestPath = baseline.manifestPath;
    result.catalog.projectId = info->projectId;
    result.catalog.revisionId = info->revisionId;
    result.catalog.recoveredPrevious = info->recoveredPrevious;
    result.catalog.breakpointDefinitions = info->settings.breakpointDefinitions;
    if (info->settings.breakpointDefinitions) {
        for (const auto& row : *info->settings.breakpointDefinitions) {
            if (edit && ((!edit->breakpointDefinitionId.empty() && row.breakpointDefinitionId == edit->breakpointDefinitionId) ||
                (edit->breakpointDefinitionId.empty() && row.module == edit->module && row.location == edit->location &&
                    row.enabled == edit->enabled && row.condition == edit->condition))) result.selectedId = row.breakpointDefinitionId;
            if (!edit && row.breakpointDefinitionId == selectedId) result.selectedId = selectedId; // 重读按稳定编号认领原选择。
        }
    }
    return result;
}

// Unsupported 返回所选定义不能载入到断点的原因；可以载入时返回空串。
std::wstring Unsupported(const Project::BreakpointDefinition* row) {
    if (!row) return L"先在列表里选择一条定义。";
    if (row->breakpointDefinitionId.empty()) return L"这条定义还没有保存，不能载入。";
    if (!row->enabled) return L"这条定义已禁用；编辑并勾选“启用这条定义”后才能载入。";
    const auto* rva = std::get_if<Project::BreakpointRva>(&row->location);
    if (!rva) return L"按符号名定位的定义暂时不能载入到断点，请改用模块内偏移。";
    if (!rva->rva) return L"模块内偏移为 0 的定义不能载入到断点。";
    return {};
}

// Idle 判断面板当前是否空闲（没有在读写、载入或关闭）。
bool Idle(const Pane& pane) {
    return !pane.preparing && !pane.retiring && pane.task && !pane.task->running();
}

// UpdateOverlay 按项目与读取状态显示列表遮罩。
void UpdateOverlay(Pane& pane) {
    const bool empty = pane.definitions.rowCount() == 0;
    std::wstring key; // key 用途：遮罩状态签名。
    if (pane.catalog.projectId.empty() && !pane.pending) {
        key = L"no-project";
        if (key != pane.overlayKey) {
            Ui::OverlayEmptyState state;
            state.message = L"还没有打开项目";
            state.detail = L"断点定义保存在项目里；打开或新建项目后可以管理定义。也可以直接在右侧设置断点。";
            state.actions = {{kOpenProject, L"打开项目", L"到“项目”页新建或打开项目"}};
            Ui::ShowLoadingOverlayEmptyState(pane.overlay, state);
        }
    } else if (empty && pane.task && pane.task->running()) {
        key = L"loading";
        if (key != pane.overlayKey) Ui::SetLoadingOverlay(pane.overlay, true, L"正在读取断点定义…");
    } else if (empty) {
        key = L"empty";
        if (key != pane.overlayKey) {
            Ui::OverlayEmptyState state;
            state.message = L"项目里还没有断点定义";
            state.detail = L"点“新建定义”保存常用的断点位置，以后可以一键载入。";
            state.actions = {{kNew, L"新建定义", L"新建一条断点定义"}};
            Ui::ShowLoadingOverlayEmptyState(pane.overlay, state);
        }
    } else {
        key = L"hidden";
        if (key != pane.overlayKey) Ui::SetLoadingOverlay(pane.overlay, false);
    }
    pane.overlayKey = std::move(key);
}

void Refresh(Pane& pane) {
    const auto* row = Selected(pane);
    const auto unavailable = Unsupported(row);
    const bool idle = Idle(pane);
    const bool ready = idle && !pane.catalog.projectId.empty();
    const bool conflict = pane.pending && pane.pending->manifestPath == pane.catalog.manifestPath &&
        pane.pending->projectId == pane.catalog.projectId;
    ::EnableWindow(pane.prepareButton, ready && !conflict && unavailable.empty());
    ::EnableWindow(pane.newButton, ready && !conflict);
    ::EnableWindow(pane.editButton, ready && !conflict && row != nullptr);
    ::EnableWindow(pane.reloadButton, idle && (!pane.catalog.projectId.empty() || pane.pending));
    // 状态行：最近结果优先，其次是进行中、没有项目、目录待更新、选中定义能否载入。
    if (!pane.feedback.empty()) {
        Ui::SetParameterStatus(pane.status, pane.feedbackKind, pane.feedback);
    } else if (!idle && !pane.retiring && !pane.preparing) {
        Ui::SetParameterStatus(pane.status, Ui::ParameterStatusKind::Running, L"正在读取或保存断点定义…");
    } else if (pane.catalog.projectId.empty()) {
        Ui::SetParameterStatus(pane.status, Ui::ParameterStatusKind::Blocked, L"还没有打开项目");
    } else if (conflict) {
        Ui::SetParameterStatus(pane.status, Ui::ParameterStatusKind::Hint, L"项目里的定义已更新，点“重新读取”查看");
    } else if (!unavailable.empty()) {
        Ui::SetParameterStatus(pane.status, row ? Ui::ParameterStatusKind::Blocked : Ui::ParameterStatusKind::Hint, unavailable);
    } else {
        Ui::SetParameterStatus(pane.status, Ui::ParameterStatusKind::Hint, L"可以载入到右侧断点页：" + LocationText(*row));
    }
    UpdateOverlay(pane);
}

// ButtonWidth 按按钮文字测量宽度。
int ButtonWidth(HWND button) {
    const auto text = Ui::ReadControlText(button);
    const HDC dc = ::GetDC(button);
    if (!dc) return Scale(88);
    const auto prior = ::SelectObject(dc, Ui::SystemUIFont());
    SIZE extent{}; // extent 用途：文字像素尺寸。
    ::GetTextExtentPoint32W(dc, text.c_str(), static_cast<int>(text.size()), &extent);
    ::SelectObject(dc, prior);
    ::ReleaseDC(button, dc);
    return (std::max)(Scale(64), static_cast<int>(extent.cx) + Scale(24));
}

// 宽窗：左侧定义列表、右侧实时断点页（唯一参数区）；窄窗：定义列表在上，断点页在下。
void Layout(Pane& pane) {
    if (!pane.content || !pane.definitions.hwnd()) return;
    RECT area{};
    ::GetClientRect(pane.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int clientWidth = (std::max)(1, static_cast<int>(area.right));
    const int clientHeight = (std::max)(1, static_cast<int>(area.bottom));
    const bool columns = clientWidth >= Scale(1000);
    const int leftWidth = columns ? (std::min)(Scale(340), clientWidth * 3 / 10) : clientWidth - 2 * edge;
    const auto place = [](HWND child, int x, int y, int w, int h) {
        ::MoveWindow(child, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    int y = edge; // y 用途：左侧下一行的上边。
    place(pane.title, edge, y, leftWidth, Scale(22));
    y += Scale(22) + gap / 2;
    int x = edge; // x 用途：工具行下一个按钮的左边。
    for (const HWND button : {pane.newButton, pane.editButton}) {
        const int width = ButtonWidth(button);
        place(button, x, y, width, row);
        x += width + gap;
    }
    place(pane.reloadButton, edge + leftWidth - row, y, row, row);
    y += row + gap;
    const int footer = row + gap + row; // 状态行与“载入到断点”。
    const int listHeight = columns
        ? (std::max)(Scale(80), clientHeight - y - footer - gap - edge)
        : (std::max)(Scale(120), clientHeight / 4);
    place(pane.definitions.hwnd(), edge, y, leftWidth, listHeight);
    place(pane.overlay, edge, y, leftWidth, listHeight);
    y += listHeight + gap;
    place(pane.status, edge, y, leftWidth, row);
    y += row + gap;
    place(pane.prepareButton, edge, y, (std::min)(ButtonWidth(pane.prepareButton), leftWidth), row);
    y += row + edge;
    if (columns) {
        // 断点页自带 6 像素页边距，这里不再重复留白。
        place(pane.content, edge + leftWidth, 0, clientWidth - edge - leftWidth, clientHeight);
    } else {
        place(pane.content, 0, y, clientWidth, clientHeight - y);
    }
}

// RequestDefinitions 用唯一异步槽保存（edit 非空）或重新读取定义；不在界面线程读写项目文件。
void RequestDefinitions(Pane& pane, std::optional<Project::BreakpointDefinition> edit) {
    if (!Idle(pane)) return;
    const bool save = edit.has_value();
    auto baseline = save || !pane.pending ? pane.catalog : *pane.pending;
    if (baseline.projectId.empty()) return;
    if (!save && pane.retryDraft) {
        Ui::ConfirmActionRequest confirm;
        confirm.title = L"重新读取定义";
        confirm.heading = L"放弃上次没有保存成功的定义修改？";
        confirm.consequence = L"重新读取会丢掉那份修改，列表显示项目里实际保存的定义。";
        confirm.reversibility = L"放弃后无法找回这份修改。";
        confirm.confirmText = L"重新读取";
        confirm.risk = Ui::ConfirmRisk::Normal;
        if (!Ui::ConfirmAction(pane.hwnd, confirm)) return;
        pane.retryDraft.reset();
        pane.retryReason.clear();
    }
    const auto selectedId = pane.selectedId; // 异步回调不读取后来的选择。
    pane.feedback.clear();
    pane.task->request([baseline, edit, selectedId] { return ReadOrSaveDefinitions(baseline, edit, selectedId); },
        [&pane, save, baseline, edit](std::uint64_t, std::optional<DefinitionResult>&& result, std::exception_ptr error) {
            if (error || !result) {
                SetFeedback(pane, Ui::ParameterStatusKind::Failure, save ? L"保存定义时出错；修改已保留，可以重新编辑后再保存。"
                    : L"读取定义时出错，请重试。");
                if (save) pane.retryDraft = edit;
            } else if (!result->status) {
                const auto reason = ProjectErrorText(*result);
                SetFeedback(pane, Ui::ParameterStatusKind::Failure, (save ? L"没有保存：" : L"没有读取：") + reason);
                if (save) {
                    pane.retryDraft = edit; // 下次点“编辑定义”或“新建定义”时带回这份修改。
                    pane.retryReason = reason;
                }
            } else {
                // 只发布本次读写的真实结果，不改变实时草稿、采样或项目页的选择。
                if (pane.pending && pane.pending->manifestPath == baseline.manifestPath && pane.pending->projectId == baseline.projectId &&
                    (pane.pending->revisionId == baseline.revisionId || pane.pending->revisionId == result->catalog.revisionId))
                    pane.pending.reset();
                LoadCatalog(pane, std::move(result->catalog), result->selectedId);
                if (save) {
                    pane.retryDraft.reset();
                    pane.retryReason.clear();
                }
                SetFeedback(pane, Ui::ParameterStatusKind::Success, save ? L"已保存断点定义。" : L"已重新读取断点定义。");
            }
            Refresh(pane);
            Layout(pane);
        });
    Refresh(pane);
}

// EditDefinition 打开编辑窗口：create=true 新建，否则编辑选中的定义；上次保存失败的修改会带回。
void EditDefinition(Pane& pane, bool create) {
    if (!Idle(pane) || pane.catalog.projectId.empty()) return;
    const auto* selected = Selected(pane);
    if (!create && !selected) return;
    Project::BreakpointDefinition definition = create ? Project::BreakpointDefinition{} : *selected;
    BreakpointDefinitionDialogOptions options;
    options.title = create ? L"新建断点定义" : L"编辑断点定义";
    options.projectText = pane.catalog.manifestPath;
    // 上次保存失败的草稿属于同一条定义（或同为新建）时带回，并显示失败原因。
    if (pane.retryDraft && pane.retryDraft->breakpointDefinitionId == definition.breakpointDefinitionId) {
        definition = *pane.retryDraft;
        options.correction = pane.retryReason;
    }
    const auto projectId = pane.catalog.projectId; // 编辑期间冻结项目身份。
    const auto revisionId = pane.catalog.revisionId;
    if (!ShowBreakpointDefinitionDialog(pane.hwnd, definition, options)) return;
    if (pane.retiring || pane.catalog.projectId != projectId || pane.catalog.revisionId != revisionId) {
        pane.retryDraft = definition; // 项目在编辑期间变了：保留修改，提示重新读取。
        pane.retryReason = L"编辑期间项目已更新，请重新读取后再保存。";
        SetFeedback(pane, Ui::ParameterStatusKind::Failure, L"没有保存：编辑期间项目已更新；修改已保留，重新读取后再编辑保存。");
        Refresh(pane);
        return;
    }
    RequestDefinitions(pane, std::move(definition));
}

// Prepare 选择要附加的进程和模块，把所选定义载入右侧断点页；点“附加并监视”后才设置断点。
void Prepare(Pane& pane) {
    const auto* selected = Selected(pane);
    if (!Idle(pane) || !::IsWindowEnabled(pane.prepareButton) || !Unsupported(selected).empty() || !pane.prepare) return;
    const auto row = *selected; // 选择期间项目可能更新，冻结所选定义。
    const auto projectId = pane.catalog.projectId, revisionId = pane.catalog.revisionId;
    const auto projectPath = pane.catalog.manifestPath; // 选择期间冻结项目路径。
    const auto moduleName = Wide(row.module.name);
    Ui::ProcessModuleDialogOptions options;
    options.title = L"选择要附加的进程和模块";
    options.confirmText = L"载入到断点";
    options.preferredModule = moduleName;
    Ui::ProcessModuleChoice choice;
    pane.preparing = true;
    Refresh(pane);
    if (Ui::ShowProcessModuleDialog(pane.hwnd, choice, options)) {
        if (pane.retiring || pane.pending || pane.catalog.projectId != projectId || pane.catalog.revisionId != revisionId ||
            pane.catalog.manifestPath != projectPath) {
            SetFeedback(pane, Ui::ParameterStatusKind::Failure, L"选择期间项目已变化或正在关闭，请重新选择定义。");
        } else if (!choice.module.pathKnown || choice.module.modulePath.empty()) {
            SetFeedback(pane, Ui::ParameterStatusKind::Failure, L"读不到所选模块的完整路径，没有载入。");
        } else if (moduleName.empty() || ::CompareStringOrdinal(choice.module.moduleName.c_str(), -1, moduleName.c_str(), -1, TRUE) != CSTR_EQUAL) {
            SetFeedback(pane, Ui::ParameterStatusKind::Failure, L"所选模块（" + choice.module.moduleName + L"）和定义里的模块（" +
                moduleName + L"）不是同一个文件，没有载入。");
        } else {
            LightImageExecutionDraft draft;
            draft.modulePath = choice.module.modulePath;
            draft.rva = std::get<Project::BreakpointRva>(row.location).rva;
            draft.definitionId = row.breakpointDefinitionId;
            draft.projectPath = projectPath;
            draft.projectId = projectId;
            draft.processId = static_cast<std::uint32_t>(choice.process.processId);
            draft.processCreationTime100ns = choice.process.creationTime100ns;
            if (pane.prepare(draft)) {
                SetFeedback(pane, Ui::ParameterStatusKind::Success, L"已载入到右侧断点页；核对后点“附加并监视”。");
            } else {
                SetFeedback(pane, Ui::ParameterStatusKind::Failure, L"没有载入：断点页正在监视、你取消了替换，或页面不可用；先结束监视再试。");
            }
        }
    }
    pane.preparing = false;
    Refresh(pane);
}

LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* pane = reinterpret_cast<Pane*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        auto owned = std::make_unique<Pane>();
        owned->hwnd = hwnd;
        owned->createEditor = *static_cast<std::function<HWND(HWND, const RECT&)>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        pane = owned.release();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(pane));
    }
    if (!pane) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        pane->task = std::make_unique<Ui::AsyncSnapshotTask<DefinitionResult>>(hwnd, kDefinitionComplete);
        pane->tooltip = Ui::CreateToolTipHost(hwnd);
        pane->title = Ui::CreateText(hwnd, 0, L"断点定义", 0, 0, 1, 1);
        pane->newButton = Ui::CreateButton(hwnd, kNew, L"新建定义", 0, 0, 1, 1);
        pane->editButton = Ui::CreateButton(hwnd, kEdit, L"编辑定义", 0, 0, 1, 1);
        pane->reloadButton = Ui::CreateIconButton(hwnd, kReload, Ui::kGlyphRefresh, L"重新读取项目里的定义；读取成功才替换列表。",
            pane->tooltip, 0, 0, 1, 1);
        if (!pane->definitions.create(hwnd, kList, 0, 0, 1, 1, LVS_SINGLESEL | LVS_SHOWSELALWAYS) ||
            !pane->definitions.addColumns({{0, 120, LVCFMT_LEFT, L"模块"}, {1, 120, LVCFMT_LEFT, L"位置"},
                {2, 64, LVCFMT_LEFT, L"状态"}, {3, 160, LVCFMT_LEFT, L"停下条件"}})) return -1;
        pane->overlay = Ui::CreateLoadingOverlay(hwnd, kOverlay, RECT{0, 0, 1, 1});
        pane->status = Ui::CreateParameterStatusLine(hwnd, kStatus);
        pane->prepareButton = Ui::CreateButton(hwnd, kPrepare, L"载入到断点", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        for (const HWND control : {pane->title, pane->newButton, pane->editButton, pane->reloadButton, pane->overlay,
            pane->status, pane->prepareButton}) {
            if (!control) return -1;
        }
        ::SetWindowPos(pane->overlay, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); // 遮罩盖在列表之上。
        Ui::SetToolTipText(pane->tooltip, pane->newButton, L"新建一条断点定义并保存到项目；不会附加进程。");
        Ui::SetToolTipText(pane->tooltip, pane->editButton, L"修改选中的定义并保存到项目；不会改变正在进行的监视。");
        Ui::SetToolTipText(pane->tooltip, pane->prepareButton, L"选择进程和模块，把选中的定义填入右侧断点页；点“附加并监视”后才设置断点。");
        const RECT initial{0, 0, 1, 1};
        pane->content = pane->createEditor ? pane->createEditor(hwnd, initial) : nullptr;
        if (!pane->content) return -1;
        pane->prepare = [pane](const LightImageExecutionDraft& draft) {
            return PrepareDataWatchImageExecutionDraft(pane->content, draft);
        };
        ::ShowWindow(pane->content, SW_SHOWNA);
        Ui::SetWindowFontRecursive(hwnd);
        LoadCatalog(*pane, ProjectReplayCatalog{}, {});
        Refresh(*pane);
        Layout(*pane);
        return 0;
    }
    case kCatalog: {
        const auto incoming = DefinitionsOnly(*reinterpret_cast<const ProjectReplayCatalog*>(lp));
        const bool unchanged = incoming.manifestPath == pane->catalog.manifestPath && incoming.projectId == pane->catalog.projectId &&
            incoming.revisionId == pane->catalog.revisionId && incoming.breakpointDefinitions == pane->catalog.breakpointDefinitions;
        if (!unchanged) {
            // 正在读写或载入时先保留新目录，结束后用“重新读取”替换，避免改掉正在用的定义。
            if (pane->preparing || (pane->task && pane->task->running())) {
                pane->pending = incoming;
            } else {
                if (incoming.projectId != pane->catalog.projectId) {
                    pane->retryDraft.reset(); // 换了项目，旧项目的未保存修改不再适用。
                    pane->retryReason.clear();
                }
                pane->feedback.clear();
                pane->pending.reset();
                LoadCatalog(*pane, incoming, pane->selectedId);
            }
        }
        NotifyDataWatchProjectChanged(pane->content); // 右侧断点页的“保存到项目”跟随当前项目。
        Refresh(*pane);
        Layout(*pane);
        return 0;
    }
    case WM_SIZE: Layout(*pane); return 0;
    case kDefinitionComplete:
        if (pane->task) pane->task->consume(hwnd, wp, lp);
        return 0;
    case WM_NOTIFY: {
        const auto* header = reinterpret_cast<const NMHDR*>(lp);
        if (!header || header->hwndFrom != pane->definitions.hwnd()) break;
        if (header->code == LVN_ITEMCHANGED) {
            const auto* row = Selected(*pane);
            const auto id = row ? row->breakpointDefinitionId : std::string{};
            if (id != pane->selectedId) {
                pane->selectedId = id;
                pane->feedback.clear(); // 换了选择，旧结果不再相关。
            }
            Refresh(*pane);
            return 0;
        }
        if (header->code == NM_DBLCLK) {
            EditDefinition(*pane, false);
            return 0;
        }
        LRESULT result = 0;
        if (pane->definitions.handleNotify(*header, result)) return result;
        break;
    }
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED && !pane->retiring) {
            switch (LOWORD(wp)) {
            case kNew: EditDefinition(*pane, true); return 0;
            case kEdit: EditDefinition(*pane, false); return 0;
            case kReload: RequestDefinitions(*pane, std::nullopt); return 0;
            case kPrepare: Prepare(*pane); return 0;
            case kOpenProject:
                if (!ActivateBehaviorAnalysisTab(hwnd, kBehaviorAnalysisTabProject)) {
                    SetFeedback(*pane, Ui::ParameterStatusKind::Failure, L"无法切换到“项目”页，请手动点顶部的“项目”页签。");
                    Refresh(*pane);
                }
                return 0;
            default: break;
            }
        }
        break;
    case kFocusLightNativeToolbar:
        // 键盘焦点从右侧断点页回到左侧时落在列表或“载入到断点”。
        ::SetFocus(wp && ::IsWindowEnabled(pane->prepareButton) ? pane->prepareButton : pane->definitions.hwnd());
        return 1;
    case Ui::kBeginNativeRetirementMessage:
        pane->retiring = true;
        Refresh(*pane);
        return pane->task && pane->task->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage: return pane->task && pane->task->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage: pane->retiring = false; Refresh(*pane); return 0;
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC: return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp), Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case WM_CTLCOLORLISTBOX:
    case WM_CTLCOLOREDIT:
        ::SetTextColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().textColor);
        ::SetBkColor(reinterpret_cast<HDC>(wp), Ui::AppTheme().panelColor);
        return reinterpret_cast<LRESULT>(Ui::AppTheme().panelBrush());
    case WM_DRAWITEM: {
        const auto* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (item && item->CtlType == ODT_BUTTON) {
            Ui::DrawThemedButton(*item);
            return TRUE;
        }
        break;
    }
    case WM_DESTROY:
        if (pane->tooltip) {
            ::DestroyWindow(pane->tooltip);
            pane->tooltip = nullptr;
        }
        break;
    case WM_NCDESTROY:
        if (pane->task) pane->task->cancel();
        pane->definitions.detach();
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete pane;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}
}

void PublishProjectBreakpointCatalog(HWND source, const ProjectReplayCatalog& catalog) {
    if (!catalog.diagnostic.empty()) return;
    for (HWND host = ::GetParent(source); host; host = ::GetParent(host)) {
        wchar_t type[96]{};
        ::GetClassNameW(host, type, static_cast<int>(std::size(type)));
        if (std::wcscmp(type, kClass) == 0) {
            ::SendMessageW(host, kCatalog, 0, reinterpret_cast<LPARAM>(&catalog));
            return;
        }
    }
}

void SetProjectBreakpointCatalog(HWND pane, const ProjectReplayCatalog& catalog) {
    if (::IsWindow(pane) && catalog.diagnostic.empty()) {
        ::SendMessageW(pane, kCatalog, 0, reinterpret_cast<LPARAM>(&catalog));
    }
}

HWND ProjectBreakpointEditor(HWND pane) {
    wchar_t type[96]{};
    if (!::GetClassNameW(pane, type, static_cast<int>(std::size(type))) || std::wcscmp(type, kClass) != 0) return nullptr;
    const auto* state = reinterpret_cast<const Pane*>(::GetWindowLongPtrW(pane, GWLP_USERDATA));
    return state ? state->content : nullptr;
}

HWND CreateProjectBreakpointPane(HWND parent, const RECT& bounds, std::function<HWND(HWND, const RECT&)> createEditor) {
    WNDCLASSW type{};
    type.lpfnWndProc = Proc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"断点", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, type.hInstance, &createEditor);
}
}
