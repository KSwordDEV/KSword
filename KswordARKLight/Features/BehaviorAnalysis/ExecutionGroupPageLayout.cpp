// 执行组页的布局模块：创建共享控件与悬停提示，按客户区排布参数正文、三组固定动作与结果区。
// 不执行业务查询，也不提交原生动作。

#include "ExecutionGroupPageState.h"
#include "RuleConditionInput.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/FieldListView.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/ProcessPicker.h"
#include "../../Ui/TextFindSupport.h"
#include <algorithm>

namespace Ksword::Features::BehaviorAnalysis::execution_group_page {
namespace {
using Ui::Scale;

// 创建编辑框。调用：Edit(parent, id, style)；返回新控件。
HWND Edit(HWND parent, int id, DWORD style = ES_AUTOHSCROLL)
{
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 创建只能从列表选择的下拉框。调用：Combo(parent, id)；返回新控件。
HWND Combo(HWND parent, int id)
{
    return ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
        CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 1, 1, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 创建可折行的静态文字。调用：Text(parent, text)；返回静态控件。
HWND Text(HWND parent, const wchar_t* text)
{
    const HWND label = Ui::CreateText(parent, 0, text, 0, 0, 1, 1); // 共享静态文字。
    if (label) {
        const auto style = ::GetWindowLongPtrW(label, GWL_STYLE); // 只替换静态类型，允许折行。
        ::SetWindowLongPtrW(label, GWL_STYLE, (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT);
    }
    return label;
}

// 创建可折行复选框。调用：Check(parent, id, text)；返回复选框。
HWND Check(HWND parent, int id, const wchar_t* text)
{
    return ::CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX | BS_MULTILINE,
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

// 按当前字体量出文字在给定宽度下的自然高度。调用：TextHeight(control, width)。
int TextHeight(HWND control, int width)
{
    const auto text = InputText(control);
    RECT rect{0, 0, width, 0};
    const auto dc = ::GetDC(control);
    if (!dc) return Scale(20);
    const auto old = ::SelectObject(dc, Ui::SystemUIFont());
    ::DrawTextW(dc, text.c_str(), -1, &rect, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    ::SelectObject(dc, old);
    ::ReleaseDC(control, dc);
    return (std::max)(Scale(20), static_cast<int>(rect.bottom));
}

// 向本页 tooltip 登记一条静态悬停说明。调用：Tip(page, control, text)。
void Tip(const Page& page, HWND control, const wchar_t* text)
{
    if (!page.tooltip || !control) return;
    TOOLINFOW tool{sizeof(tool)};
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = page.hwnd;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    tool.lpszText = const_cast<wchar_t*>(text);
    ::SendMessageW(page.tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// 移动控件，宽高至少 1 像素。
void Move(HWND child, int x, int y, int w, int h)
{
    ::MoveWindow(child, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
}

// 只在文字变化时更新标签。调用：SetText(control, text)。
void SetText(HWND control, const wchar_t* text)
{
    if (InputText(control) != text) ::SetWindowTextW(control, text);
}
} // namespace

void Layout(Page& page)
{
    RECT rect{};
    ::GetClientRect(page.hwnd, &rect);
    const int edge = Scale(6), gap = Scale(8), row = Scale(28); // 外边距、间距、行高。
    const int width = (std::max)(1, static_cast<int>(rect.right) - 2 * edge);
    const bool wide = width >= Scale(1000); // 宽窗参数与结果并排。
    const int parametersWidth = wide ? Scale(380) : width;
    const int bodyWidth = (std::max)(1, parametersWidth - ::GetSystemMetrics(SM_CXVSCROLL));

    // 固定动作三组各一行：会话 / 控制 / 证据（状态行跟在证据组右侧）。
    const std::array session{page.start, page.appendMembers, page.query, page.close};
    const std::array control{page.pauseAll, page.pauseSelected, page.continueAll, page.continueSelected,
        page.stepInto, page.stepOver, page.stepOut, page.cancelStep, page.addRange};
    const std::array evidence{page.saveExecution, page.captureApi, page.readMemory, page.saveMemory};
    const int sessionHeight = Ui::LayoutParameterActions(session, edge, 0, width, Scale(104), row, gap, false);
    const int controlHeight = Ui::LayoutParameterActions(control, edge, 0, width, Scale(96), row, gap, false);
    const int evidenceHeight = Ui::LayoutParameterActionsWithStatus(evidence, page.statusLine, edge, 0, width,
        Scale(104), row, gap, false);
    const int actionsHeight = sessionHeight + controlHeight + evidenceHeight + 2 * gap;
    const int contentHeight = (std::max)(1, static_cast<int>(rect.bottom) - 2 * edge - actionsHeight - gap);
    const int parameterHeight = wide ? contentHeight : (std::max)(1, contentHeight * 2 / 5);

    // 按断点类型切换标签文字与可见字段；隐藏字段保留各自草稿。
    const bool imageWrite = ::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) == 1;
    SetText(page.labels[Address], imageWrite ? L"映像页起点（十六进制）" : L"私有地址（十六进制，与模块二选一）");
    SetText(page.labels[Range], imageWrite ? L"写入监视长度（字节，4 KB 的整数倍）" : L"范围长度（字节，0 表示单地址）");
    SetText(page.rangeHint, imageWrite ? L"映像页写入监视不支持“追加执行范围”。" :
        L"“追加执行范围”使用上面的地址和长度，作用于右侧所选的已停下成员。");
    const bool image = !imageWrite && InputText(page.inputs[Address]).empty(); // 执行模式下是否为模块站点。

    // 参数正文：说明 → 类型 → 进程 → 站点字段 → 草稿动作 → 保存 → API → 内存 → 授权。
    int y = 0;
    const auto place = [&](HWND child, int extent) {
        Move(child, 0, y, bodyWidth, extent);
        y += extent;
    };
    const int helpHeight = Ui::ParameterFoldSectionHeight(page.help, bodyWidth);
    place(page.help, helpHeight);
    y += gap;
    place(page.hint, TextHeight(page.hint, bodyWidth));
    y += gap;
    place(page.siteModeLabel, TextHeight(page.siteModeLabel, bodyWidth));
    Move(page.siteMode, 0, y, (std::min)(bodyWidth, Scale(320)), Scale(160));
    y += row + gap;
    place(page.pickerLabel, TextHeight(page.pickerLabel, bodyWidth));
    const int pickerHeight = Ui::ProcessPickerPreferredHeight(page.picker);
    Move(page.picker, 0, y, (std::min)(bodyWidth, Scale(520)), pickerHeight);
    y += pickerHeight + gap;
    for (std::size_t i = 0; i < FieldCount; ++i) {
        bool visible = true; // 当前模式下是否显示该字段。
        if (i == Module || i == Rva || i == Export || i == Condition) visible = !imageWrite;
        if (i == ImageSha256) visible = image;
        if (i == DefinitionId) visible = image && InputText(page.inputs[Export]).empty();
        ::ShowWindow(page.labels[i], visible ? SW_SHOW : SW_HIDE);
        ::ShowWindow(page.inputs[i], visible ? SW_SHOW : SW_HIDE);
        if (i == Module) {
            ::ShowWindow(page.moduleBrowse, visible ? SW_SHOW : SW_HIDE);
            ::ShowWindow(page.moduleFromProcess, visible ? SW_SHOW : SW_HIDE);
        }
        if (i == ImageSha256) ::ShowWindow(page.readHash, visible ? SW_SHOW : SW_HIDE);
        if (!visible) continue;
        place(page.labels[i], TextHeight(page.labels[i], bodyWidth));
        Move(page.inputs[i], 0, y, bodyWidth, i == DefinitionId ? Scale(220) : row);
        y += row;
        if (i == Module) {
            // 模块：选择文件 / 从进程模块选。
            const std::array helpers{page.moduleBrowse, page.moduleFromProcess};
            y += gap / 2;
            y += Ui::LayoutParameterActions(helpers, 0, y, bodyWidth, Scale(120), row, gap);
        }
        if (i == ImageSha256) {
            y += gap / 2;
            Move(page.readHash, 0, y, (std::min)(bodyWidth, Scale(160)), row);
            y += row;
        }
        if (i == Address) place(page.addressEcho, TextHeight(page.addressEcho, bodyWidth));
        if (i == Range) {
            place(page.rangeEcho, TextHeight(page.rangeEcho, bodyWidth));
            place(page.rangeHint, TextHeight(page.rangeHint, bodyWidth));
        }
        y += gap;
    }
    const std::array draftActions{page.add, page.remove, page.loadDraft};
    y += Ui::LayoutParameterActions(draftActions, 0, y, bodyWidth, Scale(104), row, gap) + 2 * gap;

    // 保存：项目文件夹 + 使用当前项目；三个启动时锁定的选项。
    place(page.projectLabel, TextHeight(page.projectLabel, bodyWidth));
    const int useWidth = Scale(112); // “使用当前项目”按钮宽度。
    Move(page.projectDirectory, 0, y, (std::max)(1, bodyWidth - useWidth - gap), row);
    Move(page.useProject, bodyWidth - useWidth, y, useWidth, row);
    y += row + gap;
    for (const auto box : {page.openProject, page.autoSaveExecution, page.holdPeersOnHit}) {
        place(box, TextHeight(box, bodyWidth - Scale(24)) + Scale(6));
        y += gap / 2;
    }
    y += 2 * gap;

    // API 来源：选进程 + 时长；PID 与启动时间输入隐藏，由选进程填写。
    place(page.apiPickerLabel, TextHeight(page.apiPickerLabel, bodyWidth));
    const int apiPickerHeight = Ui::ProcessPickerPreferredHeight(page.apiPicker);
    Move(page.apiPicker, 0, y, (std::min)(bodyWidth, Scale(520)), apiPickerHeight);
    y += apiPickerHeight + gap;
    place(page.apiLabels[2], TextHeight(page.apiLabels[2], bodyWidth));
    Move(page.apiInputs[2], 0, y, (std::min)(bodyWidth, Scale(200)), row);
    y += row + 2 * gap;

    // 内存读取范围：输入框下方回显。
    for (std::size_t index = 0; index < page.memoryInputs.size(); ++index) {
        place(page.memoryLabels[index], TextHeight(page.memoryLabels[index], bodyWidth));
        Move(page.memoryInputs[index], 0, y, (std::min)(bodyWidth, Scale(320)), row);
        y += row;
        place(page.memoryEchoes[index], TextHeight(page.memoryEchoes[index], bodyWidth));
        y += gap;
    }
    y += gap;
    place(page.authorized, TextHeight(page.authorized, bodyWidth - Scale(24)) + Scale(8));
    y += gap;
    page.parameters.Layout(edge, edge, parametersWidth, parameterHeight, y);

    // 固定动作三行。
    int actionY = edge + contentHeight + gap;
    Ui::LayoutParameterActions(session, edge, actionY, width, Scale(104), row, gap);
    actionY += sessionHeight + gap;
    Ui::LayoutParameterActions(control, edge, actionY, width, Scale(96), row, gap);
    actionY += controlHeight + gap;
    Ui::LayoutParameterActionsWithStatus(evidence, page.statusLine, edge, actionY, width, Scale(104), row, gap);

    // 结果区：工具行（A/B 紧贴、显示方式、复制、导出）→ 成员表 → 摘要或技术信息。
    const int x = wide ? edge + parametersWidth + gap : edge;
    const int top = wide ? edge : edge + parameterHeight + gap;
    const int resultWidth = wide ? width - parametersWidth - gap : width;
    const int resultHeight = wide ? contentHeight : contentHeight - parameterHeight - gap;
    const int segment = Scale(32); // A/B 按钮宽度，两者紧贴。
    Move(page.columnA, x, top, segment, row);
    Move(page.columnB, x + segment, top, segment, row);
    const int toolWidth = Scale(88); // 复制 / 导出按钮宽度。
    const int modeX = x + 2 * segment + gap; // 显示方式下拉起点。
    const int modeWidth = (std::max)(1, (std::min)(Scale(160), resultWidth - 2 * segment - 2 * toolWidth - 3 * gap));
    Move(page.textMode, modeX, top, modeWidth, Scale(160));
    Move(page.copy, x + resultWidth - 2 * toolWidth - gap, top, toolWidth, row);
    Move(page.exportText, x + resultWidth - toolWidth, top, toolWidth, row);
    const int listTop = top + row + gap;
    const int available = (std::max)(2, top + resultHeight - listTop - gap);
    const int listHeight = (std::max)(1, available * 2 / 5); // 成员表 40%，下方详情 60%。
    Move(page.members, x, listTop, resultWidth, listHeight);
    const int detailTop = listTop + listHeight + gap;
    const bool summary = ::SendMessageW(page.textMode, CB_GETCURSEL, 0, 0) == 0; // 摘要用字段视图，其余用正文。
    ::ShowWindow(page.details, summary ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.text, summary ? SW_HIDE : SW_SHOW);
    Move(summary ? page.details : page.text, x, detailTop, resultWidth, top + resultHeight - detailTop);
}

bool CreateControls(Page& page)
{
    if (!page.parameters.Create(page.hwnd)) return false;
    const auto body = page.parameters.Body();

    // 说明与断点类型。
    page.help = Ui::CreateParameterFoldSection(body, kHelp, L"说明",
        L"执行断点：每个进程一个站点，可填模块文件 + 偏移或导出名，也可填私有地址（可带范围）。"
        L"映像页写入监视：监视 4 KB 对齐的映像页首次被写入，写入前后各停下一次；只支持初始可写的映像页。"
        L"各成员分别附加和停下，不保证同一时刻。", false); // copy-lint: long-form
    page.hint = Text(body, L"每个进程设置一个断点；加入草稿后勾选授权并启动执行组。");
    page.siteModeLabel = Text(body, L"断点类型");
    page.siteMode = Combo(body, kSiteMode);
    for (const auto title : {L"执行断点（模块或私有地址）", L"映像页写入监视"}) {
        ::SendMessageW(page.siteMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(title));
    }
    ::SendMessageW(page.siteMode, CB_SETCURSEL, 0, 0);
    page.pickerLabel = Text(body, L"断点所在进程");
    page.picker = Ui::CreateProcessPicker(body, kPid, 0, 0, 1, 0);

    // 站点字段：模块 / 偏移 / 导出 / 地址 / 长度 / 条件 / 限定散列 / 断点定义。
    constexpr std::array<const wchar_t*, FieldCount> names{L"模块文件（完整路径）", L"模块内偏移（十六进制，与导出名二选一）",
        L"导出函数名（区分大小写）", L"私有地址（十六进制，与模块二选一）", L"范围长度（字节，0 表示单地址）",
        L"命中条件（可空，启动时锁定）", L"限定映像 SHA-256（可选）", L"断点定义（可选，仅模块偏移）"};
    constexpr std::array<int, FieldCount> ids{kModule, kRva, kExport, kAddress, kRange, kCondition, kImageSha256, kDefinitionId};
    for (std::size_t i = 0; i < FieldCount; ++i) {
        page.labels[i] = Text(body, names[i]);
        if (i == Condition) {
            page.inputs[i] = CreateRuleConditionInput(body, ids[i], Ksword::BehaviorAnalysis::Rules::RuleVariableContext::NativeStop);
        } else if (i == DefinitionId) {
            page.inputs[i] = Combo(body, ids[i]);
        } else {
            page.inputs[i] = Edit(body, ids[i]);
        }
        const int limit = i == Module ? 32767 : i == Condition ? 16384 : i == Export ? 4096 : i == ImageSha256 ? 128 : 40;
        if (i != DefinitionId) ::SendMessageW(page.inputs[i], EM_SETLIMITTEXT, limit, 0); // 超长输入保留为非法值。
    }
    page.moduleBrowse = Ui::CreateButton(body, kModuleBrowse, L"选择文件…", 0, 0, 1, 1);
    page.moduleFromProcess = Ui::CreateButton(body, kModuleFromProcess, L"从进程模块选…", 0, 0, 1, 1);
    page.readHash = Ui::CreateButton(body, kReadHash, L"读取模块散列", 0, 0, 1, 1);
    page.addressEcho = Text(body, L"");
    page.rangeEcho = Text(body, L"");
    page.rangeHint = Text(body, L"");
    page.add = Ui::CreateButton(body, kAdd, L"加入草稿", 0, 0, 1, 1);
    page.remove = Ui::CreateButton(body, kRemove, L"移除草稿", 0, 0, 1, 1);
    page.loadDraft = Ui::CreateButton(body, kLoadDraft, L"载入到表单", 0, 0, 1, 1);

    // 保存位置与启动时锁定的选项。
    page.projectLabel = Text(body, L"保存到项目文件夹（留空只控制，不保存）");
    page.projectDirectory = Edit(body, kProjectDirectory);
    ::SendMessageW(page.projectDirectory, EM_SETLIMITTEXT, 32767, 0);
    page.useProject = Ui::CreateButton(body, kUseProject, L"使用当前项目", 0, 0, 1, 1);
    page.openProject = Check(body, kOpenProject, L"这是已有项目（新建一次采样）");
    page.autoSaveExecution = Check(body, kAutoSaveExecution, L"命中后自动保存命中记录");
    page.holdPeersOnHit = Check(body, kHoldPeersOnHit, L"某个成员命中后暂停其他成员");

    // API 来源：选进程（隐藏的 PID/启动时间输入由它填写）+ 时长。
    page.apiPickerLabel = Text(body, L"API 采集来源进程（执行组以外）");
    page.apiPicker = Ui::CreateProcessPicker(body, kApiPicker, 0, 0, 1, 0);
    const std::array<const wchar_t*, 3> apiTitles{L"", L"", L"API 采集时长（毫秒，0 表示一直采集）"};
    const std::array<int, 3> apiIds{kApiPid, kApiCreation, kApiDuration};
    for (std::size_t index = 0; index < page.apiInputs.size(); ++index) {
        page.apiLabels[index] = Text(body, apiTitles[index]);
        page.apiInputs[index] = Edit(body, apiIds[index]);
        ::SendMessageW(page.apiInputs[index], EM_SETLIMITTEXT, index == 1 ? 20 : 10, 0);
    }
    for (std::size_t index = 0; index < 2; ++index) {
        ::ShowWindow(page.apiLabels[index], SW_HIDE); // PID 与启动时间由选进程控件填写，不显示。
        ::ShowWindow(page.apiInputs[index], SW_HIDE);
    }
    ::SetWindowTextW(page.apiInputs[2], L"3000");

    // 内存读取范围与回显。
    const std::array<const wchar_t*, 2> memoryTitles{L"读取起点（十六进制）", L"读取长度（字节，最多 256 KB）"};
    const std::array<int, 2> memoryIds{kMemoryAddress, kMemoryBytes};
    for (std::size_t index = 0; index < page.memoryInputs.size(); ++index) {
        page.memoryLabels[index] = Text(body, memoryTitles[index]);
        page.memoryInputs[index] = Edit(body, memoryIds[index]);
        page.memoryEchoes[index] = Text(body, L"");
        ::SendMessageW(page.memoryInputs[index], EM_SETLIMITTEXT, 40, 0);
    }
    ::SetWindowTextW(page.memoryInputs[1], L"4096");
    page.authorized = Check(body, kAuthorized, L"我已获得对这些进程的明确授权");

    // 固定动作：会话组 / 控制组 / 证据组 + 状态行。
    page.start = Ui::CreateButton(page.hwnd, kStart, L"启动执行组", 0, 0, 1, 1, Ui::ButtonRole::Primary);
    page.appendMembers = Ui::CreateButton(page.hwnd, kAppendMembers, L"追加成员", 0, 0, 1, 1);
    page.query = Ui::CreateButton(page.hwnd, kQuery, L"刷新状态", 0, 0, 1, 1);
    page.close = Ui::CreateButton(page.hwnd, kClose, L"结束执行组", 0, 0, 1, 1, Ui::ButtonRole::Danger);
    page.pauseAll = Ui::CreateButton(page.hwnd, kPauseAll, L"暂停全部", 0, 0, 1, 1);
    page.pauseSelected = Ui::CreateButton(page.hwnd, kPauseSelected, L"暂停所选", 0, 0, 1, 1);
    page.continueAll = Ui::CreateButton(page.hwnd, kContinueAll, L"继续全部", 0, 0, 1, 1);
    page.continueSelected = Ui::CreateButton(page.hwnd, kContinueSelected, L"继续所选", 0, 0, 1, 1);
    page.stepInto = Ui::CreateButton(page.hwnd, kStepInto, L"单步进入", 0, 0, 1, 1);
    page.stepOver = Ui::CreateButton(page.hwnd, kStepOver, L"单步跳过", 0, 0, 1, 1);
    page.stepOut = Ui::CreateButton(page.hwnd, kStepOut, L"执行到返回", 0, 0, 1, 1);
    page.cancelStep = Ui::CreateButton(page.hwnd, kCancelStep, L"停止单步", 0, 0, 1, 1);
    page.addRange = Ui::CreateButton(page.hwnd, kAddRange, L"追加执行范围", 0, 0, 1, 1);
    page.saveExecution = Ui::CreateButton(page.hwnd, kSaveExecution, L"保存命中记录", 0, 0, 1, 1);
    page.captureApi = Ui::CreateButton(page.hwnd, kCaptureApi, L"采集 API", 0, 0, 1, 1);
    page.readMemory = Ui::CreateButton(page.hwnd, kReadMemory, L"读取内存", 0, 0, 1, 1);
    page.saveMemory = Ui::CreateButton(page.hwnd, kSaveMemory, L"保存快照", 0, 0, 1, 1);
    page.statusLine = Ui::CreateParameterStatusLine(page.hwnd, kStatusLine);

    // 结果区：A/B 列组（自绘，当前预设用主题色）、显示方式、复制导出、成员表、摘要与技术信息。
    page.columnA = ::CreateWindowExW(0, L"BUTTON", L"A", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kColumnA)), ::GetModuleHandleW(nullptr), nullptr);
    page.columnB = ::CreateWindowExW(0, L"BUTTON", L"B", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 1, 1, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kColumnB)), ::GetModuleHandleW(nullptr), nullptr);
    page.textMode = Combo(page.hwnd, kTextMode);
    for (const auto title : {L"摘要", L"技术信息", L"最近操作"})
        ::SendMessageW(page.textMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(title));
    ::SendMessageW(page.textMode, CB_SETCURSEL, 0, 0);
    page.copy = Ui::CreateButton(page.hwnd, kCopy, L"复制正文", 0, 0, 1, 1);
    page.exportText = Ui::CreateButton(page.hwnd, kExportText, L"导出正文", 0, 0, 1, 1);
    page.members = Ui::CreateReportListView(page.hwnd, kMembers, 0, 0, 1, 1);
    ::SetWindowLongPtrW(page.members, GWL_STYLE, ::GetWindowLongPtrW(page.members, GWL_STYLE) & ~static_cast<LONG_PTR>(LVS_SINGLESEL));
    page.details = Ui::CreateFieldListView(page.hwnd, kDetails, 0, 0, 1, 1);
    Ui::SetFieldListEmptyText(page.details, L"选择成员或草稿查看摘要");
    page.text = Edit(page.hwnd, kText, ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL);
    ::SendMessageW(page.text, EM_SETLIMITTEXT, 0, 0);
    Ui::AttachTextFindSupport(page.text);

    // 键盘导航子类化；任何控件创建失败都撤回本页。
    std::vector<HWND> controls(page.inputs.begin(), page.inputs.end());
    controls.push_back(page.apiInputs[2]);
    controls.insert(controls.end(), page.memoryInputs.begin(), page.memoryInputs.end());
    for (const auto control : {page.siteMode, page.picker, page.moduleBrowse, page.moduleFromProcess, page.readHash,
        page.add, page.remove, page.loadDraft, page.projectDirectory, page.useProject, page.openProject,
        page.holdPeersOnHit, page.autoSaveExecution, page.apiPicker, page.authorized,
        page.start, page.appendMembers, page.query, page.close, page.pauseAll, page.pauseSelected, page.continueAll,
        page.continueSelected, page.stepInto, page.stepOver, page.stepOut, page.cancelStep, page.addRange,
        page.saveExecution, page.captureApi, page.readMemory, page.saveMemory,
        page.columnA, page.columnB, page.textMode, page.copy, page.exportText, page.members, page.text}) controls.push_back(control);
    for (const auto control : controls)
        if (!control || !::SetWindowSubclass(control, Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) return false;
    if (!::SetWindowSubclass(ListView_GetHeader(page.members), Navigate, 1, reinterpret_cast<DWORD_PTR>(&page))) return false;
    for (const auto label : page.labels) if (!label) return false;
    for (const auto label : page.memoryLabels) if (!label) return false;
    for (const auto required : {page.help, page.hint, page.siteModeLabel, page.pickerLabel, page.addressEcho, page.rangeEcho,
        page.rangeHint, page.projectLabel, page.apiPickerLabel, page.apiLabels[2], page.memoryEchoes[0], page.memoryEchoes[1],
        page.statusLine, page.details}) {
        if (!required) return false;
    }

    // 悬停提示：一句话写“做什么 + 后果或前提”。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (page.tooltip) ::SendMessageW(page.tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    Tip(page, page.siteMode, L"执行断点在代码执行到站点时停下；映像页写入监视在映像页被写入前后停下。");
    Tip(page, page.moduleBrowse, L"从磁盘选择模块文件；模块尚未加载时会等它首次加载。");
    Tip(page, page.moduleFromProcess, L"从所选进程已加载的模块中选择，同时锁定该进程。");
    Tip(page, page.readHash, L"读取模块文件的 SHA-256 填入上方；只有装载的文件与之相同才设断点。");
    Tip(page, page.inputs[Rva], L"十六进制偏移，0x 可省略；需要是指令起点。");
    Tip(page, page.inputs[Address], L"十六进制地址，0x 可省略；带范围时须 4 KB 对齐。");
    Tip(page, page.inputs[Range], L"十进制字节数；非 0 时须为 4 KB 的整数倍。");
    Tip(page, page.inputs[Condition], L"只作用于本成员；条件为假时自动继续，未知时保持停下。");
    Tip(page, page.inputs[DefinitionId], L"选择项目里已保存的断点定义，启动前核对模块与偏移一致。");
    Tip(page, page.add, L"把当前表单加入下一轮草稿；不影响正在运行的成员。");
    Tip(page, page.remove, L"移除成员表里选中的草稿行。");
    Tip(page, page.loadDraft, L"把选中草稿的参数载回表单，便于修改后重新加入。");
    Tip(page, page.useProject, L"填入当前打开的项目；没有打开项目时打开项目选择。");
    Tip(page, page.openProject, L"勾选表示文件夹里已有项目，启动时在其中新建一次采样。");
    Tip(page, page.autoSaveExecution, L"启动时锁定；命中后自动保存，第一次失败后停止自动保存。");
    Tip(page, page.holdPeersOnHit, L"启动时锁定；某个成员命中并停下后，请求暂停其他成员。");
    Tip(page, page.memoryInputs[0], L"十六进制地址；单选的成员停下后会自动填入命中地址。");
    Tip(page, page.memoryInputs[1], L"十进制字节数，最多 262,144 字节。");
    Tip(page, page.start, L"附加到草稿中的进程并设置断点；部分失败时保留成功的成员。");
    Tip(page, page.appendMembers, L"把当前表单的进程追加到正在运行的执行组，沿用同一采样。");
    Tip(page, page.query, L"重新读取各成员状态；不会暂停或继续进程。");
    Tip(page, page.close, L"移除断点并释放全部成员；未完成时可再次点击重试。");
    Tip(page, page.pauseAll, L"暂停全部成员；已停下的成员不重复暂停。");
    Tip(page, page.pauseSelected, L"只暂停成员表里选中的成员。");
    Tip(page, page.continueAll, L"让全部已停下的成员继续运行。");
    Tip(page, page.continueSelected, L"只让选中且已停下的成员继续运行。");
    Tip(page, page.stepInto, L"所选成员执行一条指令，遇到调用时进入。主动暂停时不可用。");
    Tip(page, page.stepOver, L"所选成员执行一条指令，遇到调用时整体执行完。");
    Tip(page, page.stepOut, L"所选成员运行到当前函数返回；映像页写入前不可用。");
    Tip(page, page.cancelStep, L"停止所选成员正在进行的单步。");
    Tip(page, page.addRange, L"把上方地址与长度追加为所选已停下成员的执行监视范围。");
    Tip(page, page.saveExecution, L"把所选成员这次命中的记录保存到项目；不会让成员继续。");
    Tip(page, page.captureApi, L"在同一采样中采集所选来源进程的 API 调用；再次点击停止。");
    Tip(page, page.readMemory, L"读取所选已停下成员的这段内存；不会让成员继续。");
    Tip(page, page.saveMemory, L"把最近一次读取结果保存到项目；保存失败后停止继续保存。");
    Tip(page, page.columnA, L"A 列组：进程名、PID、站点、状态。");
    Tip(page, page.columnB, L"B 列组：进程名、PID、映像路径、最近操作。");
    Tip(page, page.textMode, L"摘要显示结论；技术信息显示所选成员全部字段；最近操作显示每个成员的结果。");
    Tip(page, page.copy, L"复制技术信息全文。");
    Tip(page, page.exportText, L"把技术信息全文导出为文本文件。");
    Ui::SetWindowFontRecursive(page.hwnd);
    RebuildColumns(page);
    Layout(page);
    return true;
}
}
