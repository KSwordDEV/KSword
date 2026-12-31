// 执行组页的命令模块：读取并校验表单、维护草稿、提交按值冻结的请求。
// 校验失败时写中文原因并记下出错的输入框，刷新后聚焦；不访问目标进程或模块文件。

#include "ExecutionGroupPageState.h"
#include "NativeSessionApiFields.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeBreakpointImageIdentity.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/ProcessPicker.h"
#include <algorithm>
#include <cwchar>
#include <limits>

namespace Ksword::Features::BehaviorAnalysis::execution_group_page {
namespace {

// 记录一次校验失败：原因写进状态行，出错的输入框在刷新后获得焦点。
// 调用：Reject(page, control, text)；返回 false，便于 `return Reject(...)`。
bool Reject(Page& page, HWND control, const std::wstring& text)
{
    page.error = text;
    page.errorControl = control;
    return false;
}

// 十六进制地址输入；空文本按 optional 处理。调用：Address(page, control, name, value, optional, allowZero)。
bool AddressField(Page& page, HWND control, const wchar_t* name, std::uint64_t& value, bool optional, bool allowZero = false)
{
    const std::wstring text = Ui::ReadControlText(control); // 点击时冻结的输入。
    value = 0;
    if (text.empty()) {
        return optional ? true : Reject(page, control, L"请填写" + std::wstring(name));
    }
    Ui::AddressParseOptions options; // 地址一律十六进制。
    options.fieldName = name;
    options.allowZero = allowZero;
    std::wstring error; // 中文错误。
    return Ui::ParseAddressText(text, value, &error, options) ? true : Reject(page, control, error);
}

// 十进制字节数输入；空文本按 0 处理（若允许）。调用：CountField(page, control, name, value, minimum, maximum)。
bool CountField(Page& page, HWND control, const wchar_t* name, std::uint64_t& value,
    std::uint64_t minimum, std::uint64_t maximum = (std::numeric_limits<std::uint64_t>::max)())
{
    const std::wstring text = Ui::ReadControlText(control); // 点击时冻结的输入。
    value = 0;
    if (text.empty() && minimum == 0) {
        return true;
    }
    Ui::CountParseOptions options; // 数量一律十进制。
    options.fieldName = name;
    options.minimum = minimum;
    options.maximum = maximum;
    std::wstring error; // 中文错误。
    return Ui::ParseDecimalCount(text, value, &error, options) ? true : Reject(page, control, error);
}

// 把纯 ASCII 文本转成窄字符串；含非 ASCII 字符时返回 false。
bool AsciiText(const std::wstring& text, std::string& out)
{
    out.clear();
    for (const auto character : text) {
        if (character > 127) return false;
        out.push_back(static_cast<char>(character));
    }
    return true;
}

// 读取当前表单为一个冻结站点；失败时页面保留原因，不访问目标或模块文件。
// 调用：Site(page, site)；返回是否成功。
bool Site(Page& page, execution_native::ExecutionGroupSite& site)
{
    // 进程：从选进程控件取得 PID + 启动时间。
    Ui::ProcessPickerSelection process; // 所选进程。
    std::wstring pickerError; // 选进程失败原因。
    if (!Ui::ResolveProcessPickerSelection(page.picker, process, &pickerError) || process.creationTime100ns == 0) {
        return Reject(page, page.picker, pickerError.empty() ? std::wstring(L"请先选择断点所在进程") : pickerError);
    }
    site.pid = process.processId;
    site.creationFileTime = process.creationTime100ns;
    if (std::none_of(page.processLabels.begin(), page.processLabels.end(), [&](const ProcessLabel& item) {
        return item.pid == site.pid && item.creation == site.creationFileTime; })) {
        page.processLabels.push_back({site.pid, site.creationFileTime, process.imageName, process.imagePath});
    }

    // 模块与导出名：映像页写入监视不读取这些隐藏字段。
    site.imageWritePages = ::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) == 1;
    site.modulePath = site.imageWritePages ? std::wstring() : InputText(page.inputs[Module]);
    const auto exportName = site.imageWritePages ? std::wstring() : InputText(page.inputs[Export]);
    if (!exportName.empty()) {
        const int bytes = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, exportName.data(),
            static_cast<int>(exportName.size()), nullptr, 0, nullptr, nullptr);
        if (!bytes || bytes > 4096) return Reject(page, page.inputs[Export], L"导出函数名过长或含无效字符（最多 4096 字节）");
        site.exactExport.resize(static_cast<std::size_t>(bytes));
        ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, exportName.data(), static_cast<int>(exportName.size()),
            site.exactExport.data(), bytes, nullptr, nullptr);
    }

    // 偏移、地址与长度：地址一律十六进制，长度一律十进制。
    const bool hasRva = !site.imageWritePages && !InputText(page.inputs[Rva]).empty();
    if (hasRva) {
        std::uint64_t rva = 0; // 模块内偏移。
        if (!AddressField(page, page.inputs[Rva], L"模块内偏移", rva, false)) return false;
        if (rva > UINT32_MAX) return Reject(page, page.inputs[Rva], L"模块内偏移超出 32 位范围");
        site.rva = static_cast<std::uint32_t>(rva);
    }
    if (!AddressField(page, page.inputs[Address], site.imageWritePages ? L"映像页起点" : L"私有地址", site.address,
        !site.imageWritePages)) return false;
    if (!CountField(page, page.inputs[Range], site.imageWritePages ? L"写入监视长度" : L"范围长度", site.rangeBytes,
        site.imageWritePages ? 1 : 0)) return false;
    if (site.address && site.rangeBytes && (site.address % 4096 || site.rangeBytes % 4096 ||
        site.address > UINT64_MAX - site.rangeBytes)) {
        return Reject(page, page.inputs[Range], L"带范围时起点和长度都须是 4 KB（0x1000）的整数倍，且不能超出地址空间");
    }

    // 模块站点与私有地址二选一；模块站点需要完整路径和偏移或导出名之一。
    if (site.address) {
        if (!site.modulePath.empty() || hasRva || !exportName.empty()) {
            return Reject(page, page.inputs[Address], L"私有地址与模块文件只能填一个；要用私有地址请清空模块、偏移和导出名");
        }
    } else if (!site.imageWritePages) {
        const auto& path = site.modulePath;
        if (path.size() <= 3 || !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
            path[1] != L':' || path[2] != L'\\' || path.find_first_of(L"\"\r\n") != std::wstring::npos) {
            return Reject(page, page.inputs[Module], L"请填写模块文件的完整路径（如 C:\\Windows\\System32\\ntdll.dll），或改填私有地址");
        }
        if (site.rangeBytes) return Reject(page, page.inputs[Range], L"模块站点不能填范围长度");
        if (hasRva == !site.exactExport.empty()) {
            return Reject(page, page.inputs[Rva], L"模块内偏移和导出函数名需要填且只填一个");
        }
    }

    // 断点定义与限定散列：只对模块站点生效。
    if (!site.address && !site.imageWritePages) {
        if (site.rva) {
            site.definitionId = SelectedDefinitionId(page);
            if (!site.definitionId.empty() && !Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(site.definitionId)) {
                return Reject(page, page.inputs[DefinitionId], L"断点定义编号无效，请重新选择");
            }
        }
        const auto expected = InputText(page.inputs[ImageSha256]); // 保留原文，不自动去空白或转小写。
        if (!expected.empty()) {
            std::string hash; // 只接受完整 ASCII 原文。
            if (!AsciiText(expected, hash) || !execution_native::ValidNativeImageSha256(hash)) {
                return Reject(page, page.inputs[ImageSha256], L"限定映像散列须为 64 位小写十六进制，可点“读取模块散列”自动填写");
            }
            site.imageSha256 = hash; // 只传约束，由后台核对实际装载的文件。
        }
    }

    // 命中条件：映像页写入监视不发送条件；编译失败给出位置。
    site.conditionSource = site.imageWritePages ? std::wstring() : InputText(page.inputs[Condition]);
    const auto prepared = execution_native::PrepareDataWatchCondition(site.conditionSource);
    if (prepared.diagnostic) {
        std::wstring text = L"命中条件有误：" + Widen(prepared.diagnostic); // 条件错误与位置。
        if (prepared.location) {
            const auto& location = *prepared.location;
            text += L"（第 " + std::to_wstring(location.line) + L" 行，第 " + std::to_wstring(location.byteColumn) + L" 字节）";
        }
        return Reject(page, page.inputs[Condition], text);
    }
    site.condition = prepared.predicate;
    return true;
}

// 把所选草稿的全部参数载回表单（含期望散列与断点定义）；不改变已启动的执行组。
void LoadDraft(Page& page)
{
    const auto drafts = SelectedDraftRows(page);
    if (drafts.size() != 1) return;
    const auto& site = page.sites[drafts.front()];
    ::SendMessageW(page.siteMode, CB_SETCURSEL, site.imageWritePages ? 1 : 0, 0);
    Ui::SetProcessPickerPid(page.picker, site.pid, site.creationFileTime, true);
    ::SetWindowTextW(page.inputs[Module], site.modulePath.c_str());
    ::SetWindowTextW(page.inputs[Rva], site.rva ? Ui::FormatAddress(*site.rva).c_str() : L"");
    ::SetWindowTextW(page.inputs[Export], Widen(site.exactExport).c_str());
    ::SetWindowTextW(page.inputs[Address], site.address ? Ui::FormatAddress(site.address).c_str() : L"");
    ::SetWindowTextW(page.inputs[Range], site.rangeBytes ? std::to_wstring(site.rangeBytes).c_str() : L"");
    if (!site.imageWritePages) ::SetWindowTextW(page.inputs[Condition], site.conditionSource.c_str());
    if (!site.address) ::SetWindowTextW(page.inputs[ImageSha256], site.imageSha256 ? Widen(*site.imageSha256).c_str() : L"");
    const auto found = std::find(page.definitionIds.begin(), page.definitionIds.end(), site.definitionId);
    ::SendMessageW(page.inputs[DefinitionId], CB_SETCURSEL,
        found == page.definitionIds.end() ? 0 : static_cast<WPARAM>(found - page.definitionIds.begin()), 0);
    Layout(page); // 地址与模块决定字段显隐。
}

// 用 API 来源选进程控件填写隐藏的 PID / 启动时间输入，供共用确认流程读取。
// 调用：FillApiSource(page)；返回是否已选定来源。
bool FillApiSource(Page& page)
{
    Ui::ProcessPickerSelection source; // API 来源进程。
    std::wstring error; // 选进程失败原因。
    if (!Ui::ResolveProcessPickerSelection(page.apiPicker, source, &error)) {
        return Reject(page, page.apiPicker, error.empty() ? std::wstring(L"请先选择 API 采集来源进程") : error);
    }
    ::SetWindowTextW(page.apiInputs[0], std::to_wstring(source.processId).c_str());
    ::SetWindowTextW(page.apiInputs[1], std::to_wstring(source.creationTime100ns).c_str());
    return true;
}

// 冻结成员集合（全部或所选）为请求；步进只取所选成员的完整停点。
void FreezeMembers(Page& page, int id, LightExecutionGroupRequest& request, bool& submit)
{
    const auto rows = SelectedRows(page);
    request.all = id == kContinueAll || id == kPauseAll;
    const bool groupAction = id == kPauseAll || id == kPauseSelected || id == kContinueAll || id == kContinueSelected;
    const auto freeze = [&](const execution_native::ExecutionGroupMember& member) {
        if (groupAction) request.sessions.push_back({member.owner, member.control});
        else request.stops.push_back(member.control); // 步进只使用所选成员的完整停点。
    };
    if (request.all) {
        for (const auto& member : page.shown.result.members) freeze(member); // 全集原样提交，由后台逐个核对。
    } else {
        for (const auto row : rows) freeze(page.shown.result.members[static_cast<std::size_t>(row)]);
    }
    if (groupAction ? request.sessions.empty() : request.stops.empty()) {
        page.error = L"没有可操作的成员，请先在成员表里选择";
        submit = false;
    }
    if (id == kPauseAll || id == kPauseSelected) request.command = LightExecutionGroupCommand::Pause;
    else if (id == kContinueAll || id == kContinueSelected) request.command = LightExecutionGroupCommand::Continue;
    else {
        if (request.stops.size() != 1) {
            page.error = L"单步和停止单步需要只选一个成员";
            submit = false;
        }
        request.command = id == kCancelStep ? LightExecutionGroupCommand::CancelStep : LightExecutionGroupCommand::Step;
        request.stepMode = id == kStepOut ? execution_native::NativeStepMode::Out :
            id == kStepOver ? execution_native::NativeStepMode::OverCall : execution_native::NativeStepMode::Into;
    }

    // 显示后状态仍可能改变；提交前按冻结成员再次核对映像写入前的推进限制。
    const auto controlRows = request.all ? std::vector<int>() : rows;
    for (const auto row : controlRows) {
        const auto& member = page.shown.result.members[static_cast<std::size_t>(row)];
        if (((id == kContinueAll || id == kContinueSelected) && !CanContinue(member)) ||
            ((id == kStepInto || id == kStepOver || id == kStepOut) && !CanStep(member, request.stepMode))) {
            page.error = L"所选成员停在映像页写入前，当前指令不支持这样推进；写入前也不能执行到返回";
            submit = false;
        }
    }
    if (id == kContinueAll && std::any_of(page.shown.result.members.begin(), page.shown.result.members.end(),
        [](const auto& member) { return !CanContinue(member); })) {
        page.error = L"有成员停在映像页写入前且当前指令不支持继续，未提交“继续全部”";
        submit = false;
    }
}

} // namespace

void RefreshDraft(Page& page)
{
    page.displayedRows.clear(); // 草稿已并入成员表；下次刷新整表重建。
}

void Command(Page& page, int id)
{
    page.error.clear();
    if (id == kCaptureApi && page.shown.apiCapturing) {
        page.session.StopApi();
        return;
    }
    if (id == kAppendMembers) {
        // 追加当前表单的进程到正在运行的执行组；确认后按值提交。
        execution_native::ExecutionGroupSite site;
        if (page.retiring || page.shown.busy || page.shown.closing ||
            !execution_native::OwnedExecutionGroup::CanAppendMembers(page.shown.result) ||
            ::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) != BST_CHECKED) {
            page.error = L"当前不能追加成员：需要勾选授权、执行组仍在运行且未满";
        } else if (Site(page, site)) {
            LightExecutionGroupRequest request; // 不使用当前成员行号或草稿作为新目标。
            request.command = LightExecutionGroupCommand::AppendMembers;
            request.sites.push_back(std::move(site));
            request.authorized = true;
            request.collectionId = page.shown.result.collectionId;
            if (ConfirmCommand(page, id, request) && !page.session.Submit(std::move(request))) {
                page.error = L"后台未受理追加请求，请刷新后重试";
            }
        }
    } else if (id == kAdd) {
        execution_native::ExecutionGroupSite site;
        if (Site(page, site)) {
            if (std::any_of(page.sites.begin(), page.sites.end(), [&](const auto& prior) { return prior.pid == site.pid; })) {
                page.error = L"每个进程只能有一个草稿；请先移除原草稿";
            } else {
                page.sites.push_back(std::move(site));
                RefreshDraft(page);
            }
        }
    } else if (id == kRemove) {
        auto drafts = SelectedDraftRows(page); // 从后往前删，下标不失效。
        std::sort(drafts.rbegin(), drafts.rend());
        for (const auto index : drafts) page.sites.erase(page.sites.begin() + static_cast<std::ptrdiff_t>(index));
        RefreshDraft(page);
    } else if (id == kLoadDraft) {
        LoadDraft(page);
    } else if (id == kClose) {
        if (ConfirmCommand(page, id, {})) page.session.Close();
    } else if (id == kCopy) {
        if (!Ui::CopyTextToClipboard(page.hwnd, page.document, L"执行组技术信息")) page.error = L"复制失败，剪贴板可能被占用，请重试";
    } else if (id == kExportText) {
        std::wstring error;
        const auto document = page.document; // 文件选择器期间计时器可能刷新，导出点击时的正文。
        const auto result = Ui::SaveUtf8TextFileWithDialog(page.hwnd, L"execution-group.txt", L"导出执行组技术信息",
            L"文本文件 (*.txt)\0*.txt\0", L"txt", document, &error);
        if (result == Ui::SaveTextFileResult::Failed) page.error = L"导出失败：" + error;
    } else if (id == kQuery && !page.shown.active) {
        const auto error = page.session.StartWorker();
        if (error) page.error = L"后台会话仍未启动，请稍后重试（错误 " + std::to_wstring(error) + L"）";
    } else {
        LightExecutionGroupRequest request;
        bool submit = true;
        if (id == kStart) {
            request.command = LightExecutionGroupCommand::Start;
            request.sites = page.sites; // 冻结全部身份、站点、条件与编译谓词。
            request.authorized = ::SendMessageW(page.authorized, BM_GETCHECK, 0, 0) == BST_CHECKED;
            request.projectDirectory = InputText(page.projectDirectory);
            request.openExistingProject = ::SendMessageW(page.openProject, BM_GETCHECK, 0, 0) == BST_CHECKED;
            request.holdPeersOnHit = ::SendMessageW(page.holdPeersOnHit, BM_GETCHECK, 0, 0) == BST_CHECKED;
            request.autoSaveExecution = ::SendMessageW(page.autoSaveExecution, BM_GETCHECK, 0, 0) == BST_CHECKED;
            if (request.sites.empty()) {
                submit = Reject(page, page.picker, L"请先把至少一个站点加入草稿");
            } else if (!request.authorized) {
                submit = Reject(page, page.authorized, L"请先勾选授权");
            } else if ((request.autoSaveExecution || request.openExistingProject) && request.projectDirectory.empty()) {
                submit = Reject(page, page.projectDirectory, L"自动保存或打开已有项目需要填写项目文件夹");
            }
        } else if (id == kReadMemory) {
            request.command = LightExecutionGroupCommand::ReadMemory;
            const auto rows = SelectedRows(page); // 只绑定点击时唯一的已停下成员。
            if (rows.size() != 1 || !execution_native::OwnedExecutionGroup::Matches(
                page.shown.result.members[static_cast<std::size_t>(rows.front())].control,
                page.shown.result.members[static_cast<std::size_t>(rows.front())].control)) {
                page.error = L"读取内存需要只选一个已停下的成员";
                submit = false;
            } else if (!AddressField(page, page.memoryInputs[0], L"读取起点", request.address, false) ||
                !CountField(page, page.memoryInputs[1], L"读取长度", request.bytes, 1, 256 * 1024) ||
                request.address > UINT64_MAX - request.bytes) {
                if (page.error.empty()) Reject(page, page.memoryInputs[1], L"读取范围超出地址空间，请缩小长度");
                submit = false;
            } else {
                const auto& member = page.shown.result.members[static_cast<std::size_t>(rows.front())];
                request.sessions.push_back({member.owner, member.control});
            }
        } else if (id == kSaveMemory) {
            request.command = LightExecutionGroupCommand::SaveMemory;
            request.memorySource = page.shown.archive.memory.capture; // 保存来源与当前行分离。
        } else if (id == kCaptureApi) {
            request.command = LightExecutionGroupCommand::CaptureApi;
            const auto rows = SelectedRows(page); // 确认前固定成员，模态返回后不按新选区换目标。
            if (rows.size() != 1 || !page.shown.archive.writerHeld) {
                page.error = L"采集 API 需要配置保存项目并只选一个仍附加的成员";
                submit = false;
            } else if (!FillApiSource(page)) {
                submit = false;
            } else {
                const auto member = page.shown.result.members[static_cast<std::size_t>(rows.front())];
                const auto collection = page.shown.result.collectionId; // 执行组变化后不提交旧确认。
                request.sessions.push_back({member.owner, member.control});
                submit = CollectLightNativeSessionApi(page.hwnd, page.apiInputs[0], page.apiInputs[1], page.apiInputs[2],
                    {member.control.pid, member.control.processCreationTime, member.control.attached}, request.api, page.error);
                if (submit && collection != page.shown.result.collectionId) {
                    page.error = L"确认期间执行组已变化，请重新选择来源和成员";
                    submit = false;
                }
            }
        } else if (id == kSaveExecution) {
            request.command = LightExecutionGroupCommand::SaveExecution;
            const auto rows = SelectedRows(page);
            if (rows.size() != 1 || !page.shown.archive.writerHeld) {
                page.error = L"保存命中记录需要配置保存项目并只选一个已停下的成员";
                submit = false;
            } else {
                const auto& member = page.shown.result.members[static_cast<std::size_t>(rows.front())];
                if (!execution_native::NativeExecutionFromOwnedStop(member.control) &&
                    !execution_native::NativeImageWriteFromOwnedStop(member.control)) {
                    page.error = L"该成员这次停下没有可保存的命中记录；主动暂停不产生记录";
                    submit = false;
                } else {
                    request.sessions.push_back({member.owner, member.control});
                }
            }
        } else if (id == kAddRange) {
            request.command = LightExecutionGroupCommand::AddRange;
            const auto rows = SelectedRows(page);
            if (::SendMessageW(page.siteMode, CB_GETCURSEL, 0, 0) == 1 || rows.size() != 1 ||
                !execution_native::OwnedExecutionGroup::CanAddRangeMember(page.shown.result.members[static_cast<std::size_t>(rows.front())])) {
                page.error = L"追加执行范围需要只选一个已停下的执行断点成员";
                submit = false;
            } else {
                request.stops.push_back(page.shown.result.members[static_cast<std::size_t>(rows.front())].control);
                if (!AddressField(page, page.inputs[Address], L"范围起点", request.address, false) ||
                    !CountField(page, page.inputs[Range], L"范围长度", request.bytes, 1)) {
                    submit = false;
                } else if (request.address % 4096 || request.bytes % 4096 || request.address > UINT64_MAX - request.bytes) {
                    submit = Reject(page, page.inputs[Range], L"执行范围的起点和长度都须是 4 KB（0x1000）的整数倍");
                }
            }
        } else if (id == kQuery) {
            request.command = LightExecutionGroupCommand::Query;
        } else {
            FreezeMembers(page, id, request, submit);
        }

        // 高影响动作在提交前确认；取消时什么都不做。
        if (submit && !ConfirmCommand(page, id, request)) submit = false;
        if (submit && !page.session.Submit(std::move(request))) page.error = L"后台正在处理上一个操作或正在收尾，草稿与结果已保留，请稍候重试";
    }
    Refresh(page);
}
}
