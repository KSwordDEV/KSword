#include "ProjectBreakpointPane.h"
#include "LightNativeControlToolbar.h"
#include "RuleConditionInput.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeStopCondition.h"
#include "../../Ui/Controls.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/Theme.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <commctrl.h>
#include <commdlg.h>
#include <cwchar>
#include <iterator>
#include <memory>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
constexpr wchar_t kClass[] = L"KswordLight.ProjectBreakpointPane";
constexpr UINT kCatalog = WM_APP + 974;
constexpr int kChoice = 58701, kPrepare = 58702;
// 定义编辑沿当前面板的稳定控件身份，不占用实时断点页的动作ID。
enum : int { kModule = 58703, kKind, kLocation, kEnabled, kCondition, kNew, kSave, kDiscard, kReload };
constexpr UINT kDefinitionComplete = WM_APP + 975;
using Ui::Scale;
namespace Project = Ksword::BehaviorAnalysis;

// 单次后台请求的结果；文档及写租约只在工作函数栈中存活。
struct DefinitionResult {
    Project::ProjectResult status;
    std::wstring diagnostic; // 原条件准备器诊断ID，避免将语法失败误记为IO失败。
    ProjectReplayCatalog catalog; // 实际回读修订与定义，不携带旧sample配置。
    std::string selectedId; // 新定义由原存储层分配后的稳定ID。
};

struct Pane {
    HWND hwnd = nullptr, content = nullptr, title = nullptr, choice = nullptr, reason = nullptr, prepareButton = nullptr;
    Ui::ParameterWorkspace parameters;
    ProjectReplayCatalog catalog;
    std::optional<ProjectReplayCatalog> pending; // 换项目/外部修订期间保留原草稿归属。
    std::optional<Project::BreakpointDefinition> draft; // 首次选定的ID/rev及附加映像/PDB资料。
    HWND moduleLabel = nullptr, module = nullptr, kindLabel = nullptr, kind = nullptr;
    HWND locationLabel = nullptr, location = nullptr, enabled = nullptr, conditionLabel = nullptr, condition = nullptr;
    HWND newButton = nullptr, saveButton = nullptr, discardButton = nullptr, reloadButton = nullptr;
    std::unique_ptr<Ui::AsyncSnapshotTask<DefinitionResult>> task; // 唯一按需异步槽，串行读/写，不常驻writer。
    std::wstring feedback; // 原操作失败原文，编辑不会丢失实际项目身份。
    bool setting = false, dirty = false; // 回投不算用户编辑，dirty草稿不随选区替换。
    int selectedIndex = -1; // 草稿绑定的已保存行，-1代表新增。
    std::function<bool(const LightImageExecutionDraft&)> prepare;
    std::function<HWND(HWND, const RECT&)> createEditor;
    HWND tooltip = nullptr;
    bool preparing = false;
    bool retiring = false;
};

// 输入两种原生文案，返回当前UI语言；不引入主程序语言包或另一份表达式目录。
const wchar_t* Label(const wchar_t* zh, const wchar_t* en) {
    return PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? zh : en;
}

// 回读控件完整原文；条件壳的WM_GETTEXT返回多行源码而非预览文字。
std::wstring Text(HWND control) {
    std::wstring value(static_cast<std::size_t>(::GetWindowTextLengthW(control)) + 1, L'\0');
    const int length = ::GetWindowTextW(control, value.data(), static_cast<int>(value.size()));
    value.resize(static_cast<std::size_t>((std::max)(0, length)));
    return value;
}

// 仅模块/位置裁去ASCII空格，与Qt定义表单一致；条件原文绝不裁剪。
std::wstring Trim(std::wstring value) {
    const auto first = value.find_first_not_of(L' ');
    return first == value.npos ? L"" : value.substr(first, value.find_last_not_of(L' ') - first + 1);
}

// 严格UTF-16转UTF-8，拒绝损坏代理对；输出仍由原ProjectDocument执行格式校验。
std::optional<std::string> Utf8(const std::wstring& value) {
    if (value.empty()) return std::string{};
    const int length = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (length <= 0) return std::nullopt;
    std::string bytes(static_cast<std::size_t>(length), '\0');
    ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
        bytes.data(), length, nullptr, nullptr);
    return bytes;
}

// 目录只保留此页必要身份/定义；不复制整个采样清单，不改变原回放选区。
ProjectReplayCatalog DefinitionsOnly(const ProjectReplayCatalog& source) {
    ProjectReplayCatalog result;
    result.manifestPath = source.manifestPath;
    result.projectId = source.projectId;
    result.revisionId = source.revisionId;
    result.breakpointDefinitions = source.breakpointDefinitions;
    result.recoveredPrevious = source.recoveredPrevious;
    return result;
}

const Ksword::BehaviorAnalysis::BreakpointDefinition* Selected(const Pane& pane) {
    const auto index = ::SendMessageW(pane.choice, CB_GETCURSEL, 0, 0);
    return pane.catalog.breakpointDefinitions && index >= 0 && static_cast<std::size_t>(index) < pane.catalog.breakpointDefinitions->size()
        ? &(*pane.catalog.breakpointDefinitions)[static_cast<std::size_t>(index)] : nullptr;
}

// 从原选区载入纯离线表单；不会准备实时参数，也不覆盖另一份未保存草稿。
void LoadForm(Pane& pane, const Project::BreakpointDefinition* row) {
    pane.setting = true;
    pane.draft = row ? std::optional(*row) : std::nullopt;
    ::SetWindowTextW(pane.module, row ? ks::r3::process::Utf8ToWide(row->module.name).c_str() : L"");
    const auto* rva = row ? std::get_if<Project::BreakpointRva>(&row->location) : nullptr;
    std::wstring location;
    if (rva) {
        wchar_t hex[16]{}; // 仅投影RVA，保存后仍用原整数格式。
        swprintf_s(hex, L"0x%X", rva->rva);
        location = hex;
    } else if (row) {
        location = ks::r3::process::Utf8ToWide(std::get<Project::BreakpointSymbol>(row->location).symbol);
    }
    ::SendMessageW(pane.kind, CB_SETCURSEL, row && !rva ? 1 : 0, 0);
    ::SetWindowTextW(pane.location, location.c_str());
    ::SendMessageW(pane.enabled, BM_SETCHECK, !row || row->enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    ::SetWindowTextW(pane.condition, row && row->condition ? ks::r3::process::Utf8ToWide(row->condition->source).c_str() : L"");
    pane.dirty = false;
    pane.setting = false;
}

// 发布已核验目录到本面板，以稳定ID恢复选区；列表不承担实时目标切换。
void LoadCatalog(Pane& pane, ProjectReplayCatalog catalog, const std::string& selectedId = {}) {
    pane.catalog = std::move(catalog);
    ::SendMessageW(pane.choice, CB_RESETCONTENT, 0, 0);
    pane.selectedIndex = -1;
    if (pane.catalog.breakpointDefinitions) {
        for (const auto& row : *pane.catalog.breakpointDefinitions) {
            const auto label = ks::r3::process::Utf8ToWide(row.module.name + " · " + row.breakpointDefinitionId) +
                L" · rev " + std::to_wstring(row.definitionRevision);
            const auto index = ::SendMessageW(pane.choice, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
            if (index < 0) {
                ::SendMessageW(pane.choice, CB_RESETCONTENT, 0, 0);
                pane.feedback = Label(L"定义列表显示失败，请重新读取。", L"Cannot display definitions; reload.");
                LoadForm(pane, nullptr);
                return;
            }
            if (row.breakpointDefinitionId == selectedId) pane.selectedIndex = static_cast<int>(index);
        }
        if (pane.selectedIndex < 0 && !pane.catalog.breakpointDefinitions->empty()) pane.selectedIndex = 0;
    }
    ::SendMessageW(pane.choice, CB_SETCURSEL, pane.selectedIndex, 0);
    LoadForm(pane, Selected(pane));
}

// 冻结的项目路径/UUID/修订及完整定义列表只在本次worker内使用，UI线程不落盘。
DefinitionResult ReadOrSaveDefinitions(const ProjectReplayCatalog& baseline,
    const std::optional<Project::BreakpointDefinition>& edit, int selectedIndex) {
    DefinitionResult result;
    Project::ProjectDocument document; // 唯一原项目writer租约，函数返回即释放。
    result.status = document.Open(baseline.manifestPath,
        edit ? Project::ProjectAccess::ReadWrite : Project::ProjectAccess::ReadOnly);
    if (!result.status) return result;
    const auto* info = document.Info(); // 持租约回读真实项目，不能只相信目录缓存。
    if (!info || info->projectId != baseline.projectId || (edit && info->revisionId != baseline.revisionId)) {
        result.status = {Project::ProjectError::StaleRevision, 0, "definitionProjectIdentity"};
        return result;
    }
    if (edit) {
        auto settings = info->settings; // 保留最新标题/说明，只改变定义集合。
        auto definitions = settings.breakpointDefinitions.value_or(std::vector<Project::BreakpointDefinition>{});
        if (edit->breakpointDefinitionId.empty()) {
            definitions.push_back(*edit); // 新项保持空ID/rev0，由原写入器分配。
        } else {
            const auto found = std::find_if(definitions.begin(), definitions.end(), [&](const auto& row) {
                return row.breakpointDefinitionId == edit->breakpointDefinitionId && row.definitionRevision == edit->definitionRevision;
            });
            if (found == definitions.end()) {
                result.status = {Project::ProjectError::StaleRevision, 0, "definitionRevision"};
                return result;
            }
            *found = *edit; // 编辑带原稳定ID及逐项revision，其余定义原值保留。
        }
        if (edit->condition) {
            const auto prepared = ks::cli::behavior_analysis::control::PrepareNativeStopCondition(edit->condition->source,
                Project::Rules::Phase::Observation, "predicate-expr-v3");
            if (prepared.error != Project::Rules::ExpressionError::None) {
                // 使用原准备器诊断，不自写表达式或在保存时绑定目标。
                result.status = {Project::ProjectError::InvalidArgument, 0, "definitionCondition"};
                result.diagnostic = ks::r3::process::Utf8ToWide(std::string(Project::Rules::ExpressionErrorId(prepared.error)));
                // 保存与实时准备共同采用UTF-8位置，保留原文，不用UTF-16字符数重算错误列。
                result.diagnostic += L" @" + std::to_wstring(prepared.location.line) + L":" +
                    std::to_wstring(prepared.location.byteColumn) + L" (+" + std::to_wstring(prepared.location.offset) + L")";
                return result;
            }
        }
        settings.breakpointDefinitions = std::move(definitions);
        result.status = document.Save(settings, baseline.revisionId);
        if (!result.status) return result; // WriterBusy/StaleRevision等不改变UI草稿。
        info = document.Info(); // 原Save成功发布后给出的规范ID/revision，不自行预测。
    }
    result.catalog.manifestPath = baseline.manifestPath;
    result.catalog.projectId = info->projectId;
    result.catalog.revisionId = info->revisionId;
    result.catalog.recoveredPrevious = info->recoveredPrevious;
    result.catalog.breakpointDefinitions = info->settings.breakpointDefinitions;
    if (info->settings.breakpointDefinitions) {
        const auto& rows = *info->settings.breakpointDefinitions;
        for (const auto& row : rows) {
            if (edit && ((!edit->breakpointDefinitionId.empty() && row.breakpointDefinitionId == edit->breakpointDefinitionId) ||
                (edit->breakpointDefinitionId.empty() && row.module == edit->module && row.location == edit->location &&
                    row.enabled == edit->enabled && row.condition == edit->condition))) result.selectedId = row.breakpointDefinitionId;
        }
        if (!edit && baseline.breakpointDefinitions && selectedIndex >= 0 &&
            static_cast<std::size_t>(selectedIndex) < baseline.breakpointDefinitions->size()) {
            // 重读按稳定ID认领原项；外部重新排序不能悄悄换成同一行号的另一条定义。
            const auto& id = (*baseline.breakpointDefinitions)[static_cast<std::size_t>(selectedIndex)].breakpointDefinitionId;
            if (std::any_of(rows.begin(), rows.end(), [&](const auto& row) { return row.breakpointDefinitionId == id; })) result.selectedId = id;
        }
    }
    return result;
}

// 从表单构造一个定义，保留合法原位置/PDB/映像约束；输出失败时不修改任何原草稿。
std::optional<Project::BreakpointDefinition> FormDefinition(Pane& pane) {
    auto row = pane.draft.value_or(Project::BreakpointDefinition{});
    const auto module = Utf8(Trim(Text(pane.module))); // 模块是文件名，不是本机文件路径。
    const auto location = Utf8(Trim(Text(pane.location)));
    const auto condition = Utf8(Text(pane.condition)); // 条件保留完整UTF-8与换行。
    if (!module || module->empty() || !location || location->empty() || !condition || condition->size() > 8192) {
        pane.feedback = Label(L"模块/位置或条件无效；条件最多8192 UTF-8字节。草稿保留。",
            L"Invalid module/location or condition (maximum 8192 UTF-8 bytes). Draft retained.");
        return std::nullopt;
    }
    const bool sameModule = pane.draft && module->size() == row.module.name.size() &&
        std::equal(module->begin(), module->end(), row.module.name.begin(), [](char left, char right) {
            const auto fold = [](char ch) { return ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch; };
            return fold(left) == fold(right);
        });
    if (!sameModule) row.module.imageSha256.reset(); // 新模块不能沿用旧映像固定散列。
    row.module.name = *module;
    if (::SendMessageW(pane.kind, CB_GETCURSEL, 0, 0) == 0) {
        std::string_view hex = *location;
        if (hex.starts_with("0x") || hex.starts_with("0X")) hex.remove_prefix(2);
        std::uint32_t rva = 0; // RVA 0可持久保存，但不支持原实时载入入口。
        const auto parsed = std::from_chars(hex.data(), hex.data() + hex.size(), rva, 16);
        if (hex.empty() || hex.size() > 8 || parsed.ec != std::errc{} || parsed.ptr != hex.data() + hex.size()) {
            pane.feedback = Label(L"RVA须为1至8位十六进制，可带0x前缀。", L"RVA requires 1 to 8 hexadecimal digits; 0x is optional.");
            return std::nullopt;
        }
        row.location = Project::BreakpointRva{rva};
    } else {
        const auto* original = sameModule ? std::get_if<Project::BreakpointSymbol>(&row.location) : nullptr;
        row.location = Project::BreakpointSymbol{*location, original ? original->pdb : std::nullopt};
    }
    row.enabled = ::SendMessageW(pane.enabled, BM_GETCHECK, 0, 0) == BST_CHECKED;
    row.condition = condition->empty() ? std::nullopt : std::optional(Project::BreakpointCondition{*condition});
    return row;
}

std::wstring Unsupported(const Ksword::BehaviorAnalysis::BreakpointDefinition* row) {
    if (!row) return Label(L"打开项目后新建定义，或选择已保存定义编辑；保存不会自动设置断点。",
        L"Open a project to create or edit definitions. Saving does not automatically set breakpoints.");
    if (row->breakpointDefinitionId.empty()) return L"所选定义没有已保存的稳定ID，不能载入。";
    if (!row->enabled) return Label(L"所选定义已禁用；可在本页启用并显式保存。", L"Definition disabled; enable it here and save explicitly.");
    const auto* rva = std::get_if<Ksword::BehaviorAnalysis::BreakpointRva>(&row->location);
    if (!rva) return L"符号/PDB位置暂不支持实时载入；调试符号不会当成PE导出名。";
    if (!rva->rva) return L"仅支持非零32位RVA定义；RVA 0不能载入。";
    return {};
}

void Refresh(Pane& pane) {
    const auto* row = Selected(pane);
    const auto unavailable = Unsupported(row);
    const bool idle = !pane.preparing && !pane.retiring && pane.task && !pane.task->running();
    const bool ready = idle && !pane.catalog.projectId.empty();
    const bool conflict = pane.pending && pane.pending->manifestPath == pane.catalog.manifestPath &&
        pane.pending->projectId == pane.catalog.projectId;
    ::EnableWindow(pane.prepareButton, ready && !pane.dirty && !conflict && unavailable.empty());
    for (const HWND field : {pane.module, pane.kind, pane.location, pane.enabled, pane.condition})
        ::EnableWindow(field, ready);
    ::EnableWindow(pane.choice, ready && !pane.dirty);
    ::EnableWindow(pane.newButton, ready && !pane.dirty);
    ::EnableWindow(pane.saveButton, ready && pane.dirty && !conflict);
    ::EnableWindow(pane.discardButton, idle && pane.dirty);
    ::EnableWindow(pane.reloadButton, idle && (!pane.catalog.projectId.empty() || pane.pending));
    ::SetWindowTextW(pane.locationLabel, ::SendMessageW(pane.kind, CB_GETCURSEL, 0, 0) == 1 ?
        Label(L"精确符号", L"Exact symbol") : Label(L"十六进制RVA", L"Hexadecimal RVA"));
    std::wstring text = unavailable.empty()
        ? L"选择目标中已加载的同名模块文件后载入原页；PID、创建时间和条件保留，用户点开始才附加。" : unavailable;
    if (row && row->module.imageSha256)
    {
        text += L"\r\n开始时从本轮sample冻结定义读取imageSha256，由原生准入核对CREATE_PROCESS/LOAD_DLL调试事件中的真实映像文件SHA-256，通过后才武装。文件散列核对不证明内存页未被修改。";
        text += L"\r\n定义imageSha256：" + std::wstring(row->module.imageSha256->begin(), row->module.imageSha256->end());
    }
    if (row) text += L"\r\n定义ID：" + std::wstring(row->breakpointDefinitionId.begin(), row->breakpointDefinitionId.end());
    if (row) {
        const auto* symbol = std::get_if<Project::BreakpointSymbol>(&row->location);
        if (symbol && symbol->pdb) text += L"\r\nPDB GUID/age: " + ks::r3::process::Utf8ToWide(symbol->pdb->guid) +
            L" / " + std::to_wstring(symbol->pdb->age); // 原合法位置附加身份完整可见，编辑同模块时保留。
    }
    if (row && row->condition)
    {
        text += L"\r\n冻结定义条件：" + ks::r3::process::Utf8ToWide(row->condition->source); // 真正Start从本轮sample重读并准备。
    }
    if (!pane.catalog.projectId.empty()) text += L"\r\n" + std::wstring(Label(L"定义所属项目：", L"Definition project: ")) +
        pane.catalog.manifestPath + L"\r\n" + ks::r3::process::Utf8ToWide(pane.catalog.projectId + " / " + pane.catalog.revisionId);
    if (pane.draft) text += L"\r\nID/rev: " + ks::r3::process::Utf8ToWide(pane.draft->breakpointDefinitionId) +
        L" / " + std::to_wstring(pane.draft->definitionRevision);
    if (pane.dirty) text += L"\r\n" + std::wstring(Label(L"当前为未保存定义草稿；保存不改变冻结采样或活动目标。",
        L"Unsaved definition draft; saving leaves frozen samples and active targets intact."));
    if (pane.pending) text += L"\r\n" + std::wstring(Label(L"有新目录待载入；原草稿归属保持。重新读取：", L"Updated catalog pending; draft ownership retained. Reload: ")) +
        pane.pending->manifestPath;
    if (!idle && !pane.retiring && !pane.preparing) text += L"\r\n" + std::wstring(Label(L"正在读取或保存定义…", L"Reading or saving definitions…"));
    if (!pane.feedback.empty()) text += L"\r\n" + pane.feedback;
    ::SetWindowTextW(pane.reason, text.c_str());
}

int TextHeight(HWND label, int width) {
    std::wstring text(static_cast<std::size_t>(::GetWindowTextLengthW(label)) + 1, L'\0');
    ::GetWindowTextW(label, text.data(), static_cast<int>(text.size()));
    const auto dc = ::GetDC(label);
    if (!dc) return Scale(56);
    const auto previous = ::SelectObject(dc, Ui::SystemUIFont());
    RECT bounds{0, 0, width, 0};
    ::DrawTextW(dc, text.c_str(), -1, &bounds, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, previous);
    ::ReleaseDC(label, dc);
    return (std::max)(Scale(24), static_cast<int>(bounds.bottom));
}

// 已保存定义只占自然高度，实时断点编辑器保留主体空间；不再嵌套工程与采集页。
void Layout(Pane& pane) {
    if (!pane.content) return;
    RECT area{};
    ::GetClientRect(pane.hwnd, &area);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28);
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const int bodyWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL));
    const int titleHeight = TextHeight(pane.title, bodyWidth), reasonHeight = TextHeight(pane.reason, bodyWidth);
    // 所有字段自然高度排列，窄窗转单列；只有原parameters正文承担滚动。
    int y = titleHeight + gap + row + gap;
    ::MoveWindow(pane.title, 0, 0, bodyWidth, titleHeight, TRUE);
    ::MoveWindow(pane.choice, 0, titleHeight + gap, bodyWidth, Scale(240), TRUE);
    const bool columns = bodyWidth >= Scale(640);
    const int fieldWidth = columns ? (bodyWidth - gap) / 2 : bodyWidth;
    const auto field = [&](HWND label, HWND input, int x, int top) {
        ::MoveWindow(label, x, top, fieldWidth, Scale(24), TRUE);
        ::MoveWindow(input, x, top + Scale(24), fieldWidth, input == pane.kind ? Scale(180) : row, TRUE);
    };
    field(pane.moduleLabel, pane.module, 0, y);
    field(pane.kindLabel, pane.kind, columns ? fieldWidth + gap : 0, columns ? y : y + Scale(60));
    y += columns ? Scale(60) : Scale(120);
    field(pane.locationLabel, pane.location, 0, y);
    ::MoveWindow(pane.enabled, columns ? fieldWidth + gap : 0, y + (columns ? Scale(24) : Scale(60)), fieldWidth, row, TRUE);
    y += columns ? Scale(60) : Scale(96);
    const int conditionHeight = TextHeight(pane.conditionLabel, bodyWidth); // 长中文/英文说明可自然换行。
    ::MoveWindow(pane.conditionLabel, 0, y, bodyWidth, conditionHeight, TRUE);
    ::MoveWindow(pane.condition, 0, y + conditionHeight, bodyWidth, row, TRUE);
    y += conditionHeight + row + gap;
    ::MoveWindow(pane.reason, 0, y, bodyWidth, reasonHeight, TRUE);
    const int naturalHeight = y + reasonHeight;
    // 先测固定动作栏，再为下方实时编辑器预留独立高度；动作从不叠盖结果区。
    const std::array actions{pane.newButton, pane.saveButton, pane.discardButton, pane.reloadButton, pane.prepareButton};
    const int actionHeight = Ui::LayoutParameterActions(actions, 0, 0, width, Scale(156), row, gap, false);
    const int available = (std::max)(1, static_cast<int>(area.bottom) - 2 * edge - actionHeight - 2 * gap);
    const int viewport = (std::max)(1, (std::min)(naturalHeight, available / 2));
    pane.parameters.Layout(edge, edge, width, viewport, naturalHeight);
    Ui::LayoutParameterActions(actions, edge, edge + viewport + gap, width, Scale(156), row, gap);
    const int top = edge + viewport + gap + actionHeight + gap;
    ::MoveWindow(pane.content, 0, top, area.right, (std::max)(1, static_cast<int>(area.bottom) - top), TRUE);
}

// 显式保存/重新读取共用单个按需异步槽；无新常驻线程，不在UI准备表达式或读项目文件。
void RequestDefinitions(Pane& pane, bool save) {
    if (pane.retiring || pane.preparing || !pane.task || pane.task->running()) return;
    if (save && (!pane.dirty || !::IsWindowEnabled(pane.saveButton))) return;
    auto baseline = save || !pane.pending ? pane.catalog : *pane.pending;
    if (baseline.projectId.empty()) return;
    std::optional<Project::BreakpointDefinition> edit;
    if (save) {
        edit = FormDefinition(pane);
        if (!edit) {
            Refresh(pane);
            Layout(pane);
            return;
        }
    } else if (pane.dirty && ::MessageBoxW(pane.hwnd,
        Label(L"重新读取成功后将放弃本页定义草稿。继续？", L"Discard this definition draft only after a successful reload?"),
        Label(L"重新读取定义", L"Reload definitions"), MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    const int selectedIndex = pane.selectedIndex; // 异步回调不读取后来选区。
    pane.feedback.clear();
    pane.task->request([baseline, edit, selectedIndex] { return ReadOrSaveDefinitions(baseline, edit, selectedIndex); },
        [&pane, save, baseline](std::uint64_t, std::optional<DefinitionResult>&& result, std::exception_ptr error) {
            if (error || !result) pane.feedback = Label(L"定义操作失败；原草稿及项目归属保留。", L"Definition operation failed; draft and project retained.");
            else if (!result->status) {
                pane.feedback = Label(L"未保存/载入；草稿保留：", L"Not saved/loaded; draft retained: ");
                pane.feedback += ks::r3::process::Utf8ToWide(std::string(Project::ProjectErrorName(result->status.error)) +
                    "/" + result->status.detail) + L" (Win32 " + std::to_wstring(result->status.nativeError) + L")";
                if (!result->diagnostic.empty()) pane.feedback += L" · " + result->diagnostic;
                if (result->status.error == Project::ProjectError::StaleRevision)
                    pane.feedback += Label(L"；请重新读取真实修订后编辑。", L"; reload the current revision before editing.");
            } else {
                // 只回投原Save/Read的真实回执，不更新实时草稿、sample或项目页的旧选择。
                if (pane.pending && pane.pending->manifestPath == baseline.manifestPath && pane.pending->projectId == baseline.projectId &&
                    (pane.pending->revisionId == baseline.revisionId || pane.pending->revisionId == result->catalog.revisionId))
                    pane.pending.reset();
                LoadCatalog(pane, std::move(result->catalog), result->selectedId);
                pane.feedback = save ? Label(L"项目断点定义已保存，ID/revision已回读。", L"Project definitions saved; IDs/revision read back.") :
                    Label(L"项目断点定义已重新读取。", L"Project definitions reloaded.");
            }
            Refresh(pane);
            Layout(pane);
        });
    Refresh(pane);
    Layout(pane);
}

void Prepare(Pane& pane) {
    const auto* selected = Selected(pane);
    if (pane.preparing || pane.retiring || pane.dirty || !::IsWindowEnabled(pane.prepareButton) ||
        !Unsupported(selected).empty() || !pane.prepare) return;
    const auto row = *selected; // 文件选择的模态消息期间原项目可更新；冻结所选定义值。
    const auto projectId = pane.catalog.projectId, revisionId = pane.catalog.revisionId;
    const auto projectPath = pane.catalog.manifestPath; // 模态选择期间冻结原项目路径，不借用后来目录。
    const auto module = ks::r3::process::Utf8ToWide(row.module.name);
    std::wstring path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = pane.hwnd;
    dialog.lpstrFilter = L"模块 (*.dll;*.exe)\0*.dll;*.exe\0所有文件 (*.*)\0*.*\0";
    dialog.lpstrTitle = L"选择目标中已加载的同名模块";
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    pane.preparing = true;
    ::EnableWindow(pane.prepareButton, FALSE);
    if (::GetOpenFileNameW(&dialog)) {
        path.resize(std::wcslen(path.c_str()));
        const auto slash = path.find_last_of(L"\\/");
        const auto name = slash == std::wstring::npos ? path : path.substr(slash + 1);
        if (pane.retiring || pane.pending || pane.catalog.projectId != projectId || pane.catalog.revisionId != revisionId || pane.catalog.manifestPath != projectPath) {
            ::MessageBoxW(pane.hwnd, L"选择模块期间原项目已变化或正在清退，请重新选择定义。", L"项目已变化", MB_OK | MB_ICONINFORMATION);
        } else if (module.empty() || ::CompareStringOrdinal(name.c_str(), -1, module.c_str(), -1, TRUE) != CSTR_EQUAL) {
            ::MessageBoxW(pane.hwnd, L"所选文件名必须与已保存定义的模块名一致。未载入草稿。", L"模块名不匹配", MB_OK | MB_ICONINFORMATION);
        } else {
            const LightImageExecutionDraft draft{path, std::get<Ksword::BehaviorAnalysis::BreakpointRva>(row.location).rva,
                row.breakpointDefinitionId, projectPath, projectId};
            if (!pane.prepare(draft)) ::MessageBoxW(pane.hwnd,
                L"未载入草稿：原会话仍活跃、用户取消替换，或目标页面不可用。请在原页核对并清退后重试。",
                L"实时模块断点", MB_OK | MB_ICONINFORMATION);
        }
    }
    pane.preparing = false;
    Refresh(pane);
    Layout(pane);
}

LRESULT CALLBACK Navigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto& pane = *reinterpret_cast<Pane*>(data);
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const bool reverse = (::GetKeyState(VK_SHIFT) & 0x8000) != 0;
        const std::array controls{pane.choice, pane.module, pane.kind, pane.location, pane.enabled, pane.condition,
            pane.newButton, pane.saveButton, pane.discardButton, pane.reloadButton, pane.prepareButton};
        const auto found = std::find(controls.begin(), controls.end(), hwnd);
        int index = static_cast<int>(found - controls.begin()); // 原字段序列包括固定动作区，跳过禁用动作。
        for (std::size_t step = 0; step < controls.size(); ++step) {
            index += reverse ? -1 : 1;
            if (index < 0 || index >= static_cast<int>(controls.size())) {
                if (const HWND next = ::GetNextDlgTabItem(pane.content, nullptr, reverse)) ::SetFocus(next);
                break;
            }
            if (::IsWindowEnabled(controls[static_cast<std::size_t>(index)])) {
                ::SetFocus(controls[static_cast<std::size_t>(index)]);
                break;
            }
        }
        pane.parameters.Reveal(::GetFocus());
        return 0;
    }
    if (message == WM_SETFOCUS) pane.parameters.Reveal(hwnd);
    if (message == WM_KEYDOWN && wp == VK_RETURN && (hwnd == pane.prepareButton || hwnd == pane.newButton ||
        hwnd == pane.saveButton || hwnd == pane.discardButton || hwnd == pane.reloadButton)) {
        if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || wp == L'\r')) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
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
        if (!pane->parameters.Create(hwnd)) return -1;
        pane->task = std::make_unique<Ui::AsyncSnapshotTask<DefinitionResult>>(hwnd, kDefinitionComplete);
        const HWND body = pane->parameters.Body(); // 全部离线参数共用原内部滚动画布。
        pane->title = Ui::CreateText(body, 0, Label(L"项目断点定义", L"Project breakpoint definitions"), 0, 0, 1, 1);
        pane->choice = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
            0, 0, 1, 1, pane->parameters.Body(), reinterpret_cast<HMENU>(kChoice), ::GetModuleHandleW(nullptr), nullptr);
        pane->reason = Ui::CreateText(pane->parameters.Body(), 0, L"", 0, 0, 1, 1);
        pane->moduleLabel = Ui::CreateText(body, 0, Label(L"模块文件名", L"Module filename"), 0, 0, 1, 1);
        pane->kindLabel = Ui::CreateText(body, 0, Label(L"定位方式", L"Location kind"), 0, 0, 1, 1);
        pane->locationLabel = Ui::CreateText(body, 0, L"", 0, 0, 1, 1);
        pane->conditionLabel = Ui::CreateText(body, 0, Label(L"原生停点条件（留空为无条件，8192 UTF-8字节）",
            L"Native stop condition (empty: unconditional; 8192 UTF-8 bytes)"), 0, 0, 1, 1);
        // 普通字段沿Light原生输入表面；条件只创建既有基本/展开控件。
        const auto input = [body](int id) {
            return ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_EDITW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
        };
        pane->module = input(kModule);
        pane->location = input(kLocation);
        pane->kind = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
            0, 0, 1, 1, body, reinterpret_cast<HMENU>(kKind), ::GetModuleHandleW(nullptr), nullptr);
        ::SendMessageW(pane->kind, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"RVA"));
        ::SendMessageW(pane->kind, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Label(L"精确符号 / PDB", L"Exact symbol / PDB")));
        pane->enabled = ::CreateWindowExW(0, WC_BUTTONW, Label(L"启用定义", L"Enable definition"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 1, 1, body,
            reinterpret_cast<HMENU>(kEnabled), ::GetModuleHandleW(nullptr), nullptr);
        pane->condition = CreateRuleConditionInput(body, kCondition, Project::Rules::RuleVariableContext::NativeStop);
        pane->newButton = Ui::CreateButton(hwnd, kNew, Label(L"新建定义", L"New definition"), 0, 0, 1, 1);
        pane->saveButton = Ui::CreateButton(hwnd, kSave, Label(L"保存定义", L"Save definition"), 0, 0, 1, 1, Ui::ButtonRole::Primary);
        pane->discardButton = Ui::CreateButton(hwnd, kDiscard, Label(L"放弃修改", L"Discard changes"), 0, 0, 1, 1);
        pane->reloadButton = Ui::CreateButton(hwnd, kReload, Label(L"重新读取", L"Reload"), 0, 0, 1, 1);
        pane->prepareButton = Ui::CreateButton(hwnd, kPrepare, Label(L"载入实时草稿", L"Prepare live draft"), 0, 0, 1, 1);
        for (const HWND control : {pane->title, pane->choice, pane->reason, pane->moduleLabel, pane->kindLabel,
            pane->locationLabel, pane->conditionLabel, pane->module, pane->location, pane->kind, pane->enabled, pane->condition,
            pane->newButton, pane->saveButton, pane->discardButton, pane->reloadButton, pane->prepareButton})
            if (!control) return -1;
        for (const HWND label : {pane->reason, pane->title}) {
            const auto style = ::GetWindowLongPtrW(label, GWL_STYLE);
            ::SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
        }
        for (const auto control : {pane->choice, pane->module, pane->kind, pane->location, pane->enabled, pane->condition,
            pane->newButton, pane->saveButton, pane->discardButton, pane->reloadButton, pane->prepareButton})
            if (!::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(pane))) return -1;
        pane->tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
            CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
        if (pane->tooltip) {
            ::SendMessageW(pane->tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(480));
            TOOLINFOW tip{sizeof(tip)};
            tip.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tip.hwnd = hwnd;
            const std::array<std::pair<HWND, const wchar_t*>, 6> tips{{
                {pane->newButton, Label(L"建立空ID、修订0的离线定义草稿。", L"Create an offline definition draft with empty ID and revision 0.")},
                {pane->saveButton, Label(L"保存到显示的项目；失败保留草稿，不改变活动目标。", L"Save to the displayed project; retain draft on failure; leave active targets intact.")},
                {pane->discardButton, Label(L"放弃本页修改并恢复最近已读取定义。", L"Discard this form and restore the last loaded definition.")},
                {pane->reloadButton, Label(L"重新读取实际项目修订；成功后才替换表单。", L"Reload the actual project revision; replace the form only on success.")},
                {pane->prepareButton, Label(L"将所选已保存定义载入下方实时草稿；点击开始才设置断点。", L"Load the saved definition into the live draft below; Start explicitly to set a breakpoint.")},
                {pane->enabled, Label(L"只保存离线定义的enabled状态。", L"Save only the offline definition's enabled state.")}
            }};
            for (const auto& [control, text] : tips) {
                tip.uId = reinterpret_cast<UINT_PTR>(control);
                tip.lpszText = const_cast<wchar_t*>(text);
                ::SendMessageW(pane->tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tip));
            }
        }
        const RECT initial{0, 0, 1, 1};
        pane->content = pane->createEditor ? pane->createEditor(hwnd, initial) : nullptr;
        if (!pane->content) return -1;
        pane->prepare = [pane](const LightImageExecutionDraft& draft) {
            return PrepareDataWatchImageExecutionDraft(pane->content, draft);
        };
        ::ShowWindow(pane->content, SW_SHOWNA);
        Ui::SetWindowFontRecursive(hwnd);
        LoadForm(*pane, nullptr);
        Refresh(*pane);
        Layout(*pane);
        return 0;
    }
    case kCatalog: {
        const auto incoming = DefinitionsOnly(*reinterpret_cast<const ProjectReplayCatalog*>(lp));
        std::string selectedId;
        if (const auto* previous = Selected(*pane); previous && pane->catalog.projectId == incoming.projectId)
            selectedId = previous->breakpointDefinitionId;
        const bool unchanged = incoming.manifestPath == pane->catalog.manifestPath && incoming.projectId == pane->catalog.projectId &&
            incoming.revisionId == pane->catalog.revisionId && incoming.breakpointDefinitions == pane->catalog.breakpointDefinitions;
        if (!unchanged) {
            // 真实项目变化时保留原表单和修订；显式保存/放弃/重读决定后续动作。
            if (pane->dirty || pane->preparing || (pane->task && pane->task->running())) pane->pending = incoming;
            else {
                pane->feedback.clear();
                pane->pending.reset();
                LoadCatalog(*pane, incoming, selectedId);
            }
        }
        Refresh(*pane);
        Layout(*pane);
        return 0;
    }
    case WM_SIZE: Layout(*pane); return 0;
    case kDefinitionComplete:
        if (pane->task) pane->task->consume(hwnd, wp, lp);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == kChoice && HIWORD(wp) == CBN_SELCHANGE) {
            if (pane->dirty) ::SendMessageW(pane->choice, CB_SETCURSEL, pane->selectedIndex, 0);
            else {
                pane->selectedIndex = static_cast<int>(::SendMessageW(pane->choice, CB_GETCURSEL, 0, 0));
                pane->feedback.clear();
                LoadForm(*pane, Selected(*pane));
            }
            Refresh(*pane);
            Layout(*pane);
            return 0;
        }
        if (!pane->setting && ((HIWORD(wp) == EN_CHANGE && (LOWORD(wp) == kModule || LOWORD(wp) == kLocation || LOWORD(wp) == kCondition)) ||
            (HIWORD(wp) == CBN_SELCHANGE && LOWORD(wp) == kKind) || (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == kEnabled))) {
            pane->dirty = true;
            pane->feedback.clear();
            Refresh(*pane);
            Layout(*pane);
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !pane->retiring && pane->task && !pane->task->running()) {
            if (LOWORD(wp) == kSave) {
                RequestDefinitions(*pane, true);
                return 0;
            }
            if (LOWORD(wp) == kReload) {
                RequestDefinitions(*pane, false);
                return 0;
            }
            if (LOWORD(wp) == kNew && !pane->dirty && !pane->catalog.projectId.empty()) {
                LoadForm(*pane, nullptr);
                pane->selectedIndex = -1;
                ::SendMessageW(pane->choice, CB_SETCURSEL, -1, 0);
                pane->dirty = true;
                pane->feedback.clear();
                Refresh(*pane);
                Layout(*pane);
                pane->parameters.Reveal(pane->module);
                ::SetFocus(pane->module);
                return 0;
            }
            if (LOWORD(wp) == kDiscard) {
                pane->feedback.clear();
                LoadCatalog(*pane, pane->catalog, pane->draft ? pane->draft->breakpointDefinitionId : std::string{});
                Refresh(*pane);
                Layout(*pane);
                return 0;
            }
        }
        if (LOWORD(wp) == kPrepare && HIWORD(wp) == BN_CLICKED) { Prepare(*pane); return 0; }
        break;
    case kFocusLightNativeToolbar:
        if (wp) {
            const HWND entry = ::IsWindowEnabled(pane->prepareButton) ? pane->prepareButton :
                (::IsWindowEnabled(pane->choice) ? pane->choice : pane->module);
            pane->parameters.Reveal(entry);
            ::SetFocus(entry);
            return 1;
        }
        pane->parameters.Reveal(pane->dirty ? pane->module : pane->choice);
        ::SetFocus(pane->dirty ? pane->module : pane->choice);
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
    case WM_DRAWITEM:
        if (lp) Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_NCDESTROY:
        if (pane->task) pane->task->cancel();
        if (pane->tooltip) ::DestroyWindow(pane->tooltip);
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
    if (::IsWindow(pane) && catalog.diagnostic.empty())
    {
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
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"断点编辑", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, type.hInstance, &createEditor);
}
}
