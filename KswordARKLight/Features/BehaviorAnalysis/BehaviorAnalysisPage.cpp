// 行为分析“监控与事件”页的主流程：读取与发布采样、实时监控、起点表单、节点菜单与窗口过程。
// 页面状态与跨文件声明在 BehaviorAnalysisPageCore.h；筛选区、详情区、关系图入口、视图入口与灰显原因
// 分别在 BehaviorAnalysisEventFilters / EventDetails / Relations / ViewSwitch / ActionReasons 中实现。
#include "BehaviorAnalysisPageCore.h"
#include "BehaviorAnalysisEventFilters.h"
#include "BehaviorAnalysisEventDetails.h"
#include "BehaviorAnalysisRelations.h"
#include "BehaviorAnalysisViewSwitch.h"
#include "BehaviorAnalysisActionReasons.h"
#include "BehaviorAnalysisPage.h"
#include "ExecutionGroupPage.h"
#include "DataWatchPage.h"
#include "../../Ui/WorkspaceHost.h"
#include "LightNativeControlToolbar.h"
#include "ApiTransferPresentation.h"
#include "ApiTransferCandidateTree.h"
#include "RelationshipCanvas.h"
#include "NativeExecutionPresentation.h"
#include "../Monitor/MonitorFilterWindow.h"
#include "../Monitor/MonitorFeature.h"
#include "../Monitor/ApiMonitorLightConfig.h"
#include "../Network/TrafficFilterSettingsShared.h"
#include "../Memory/DriverMemoryClient.h"
#include "../ProcessDetail/ProcessDetailPage.h"
#include "../../../shared/usermode/backend/process/ThreadActions.h"
#include "MonitorFilterProjection.h"
#include "MonitorEventMenu.h"

#include "EvidenceTimeline.h"
#include "NativeLiveSession.h"
#include "NetworkReplayPresentation.h"
#include "ProjectReplay.h"
#include "ProjectBreakpointPane.h"
#include "ArchivedMemoryPayloadWindow.h"
#include "StoredEvidence.h"
#include "RecordedProcessNames.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/AsyncShellIconLoader.h"
#include "../../Ui/Controls.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/TextFindSupport.h"
#include "../../Ui/Theme.h"
#include "../../Ui/VirtualListView.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/ConfirmAction.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/TimeFormat.h"
#include "../../Ui/LoadingOverlay.h"
#include "../../Ui/AddressInput.h"
#include "BehaviorAnalysisNavigation.h"
#include "ProjectFailureText.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/usermode/backend/process/ProcessEnumerator.h"
#include "../../../shared/usermode/backend/process/ProcessNavigationIdentity.h"
#include <cwctype>
#include <cwchar>

#include <commdlg.h>
#include <objbase.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <iterator>
#include <limits>
#include <map>
#include <string_view>
#include <utility>
#include <variant>

// 原匿名命名空间改为具名命名空间 AnalysisPage，拆分出的各文件共用同一套页面状态与函数。
namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {

using ApiFamilyGroups = std::map<std::wstring, std::vector<std::size_t>>; // API 类别 → 该类别的原行下标。
// 规则分析已取消固定行数上限；显示窗口大小不再约束规则输入的完整范围。

// 三路均来自原活动快照；页面不为探测更新而读取目录或重新解析JSON全文。
ReplayPrefixWatermarks PublishedReplayPrefixes(const NativeLiveSnapshot& live)
{
    return {live.capture.verifiedSegments, live.api ? live.api->etwPublishedOrdinal : 0,
        live.api ? live.api->networkPublishedOrdinal : 0, live.api ? live.api->filePublishedOrdinal : 0};
}

bool SameLiveReplaySample(const ProjectReplayRequest& request, const NativeLiveSnapshot& live)
{
    return live.api && request.manifestPath == live.api->manifestPath &&
        request.projectId == live.capture.projectId && request.sampleId == live.capture.sampleId &&
        request.descriptionHash == live.api->sampleDescriptionHash;
}

RawCoordinate CoordinateOf(const EvidenceRecord& row) {
    return {row.lane, row.segmentOrdinal, row.sequence, row.blockOrdinal, row.offset};
}

std::wstring RawLocation(const EvidenceRecord& row) {
    const auto directory = row.lane == RawEvidenceLane::NetworkTraffic ? L"raw-network/" :
        row.lane == RawEvidenceLane::MixedEtw ? L"raw-etw/" : L"raw/";
    return directory + std::to_wstring(row.segmentOrdinal) + L" #" + std::to_wstring(row.sequence);
}

// 在页内消息条显示最近一次操作的结果（lg1-3），不再把结果追加到详情末尾。
// 调用：ReportResult(page, Ui::MessageLevel::Error, L"打开项目失败：…", kMessageRetryOpen, L"重试")。
// 入参 level：结果级别；text：一行结果文字（空串忽略）；actionId/actionText：可选动作按钮（0 表示不显示，默认值写在头文件声明里）。
// 规则：失败消息正在显示时，普通“进行中/提示”不覆盖它（失败 > 进行中 > 完成）；同一条文字重复报告不重复弹出。
// 返回：无。
void ReportResult(Page& page, Ui::MessageLevel level, const std::wstring& text, int actionId,
    const std::wstring& actionText)
{
    if (!page.messageBar || text.empty()) return;
    Ui::MessageLevel shownLevel = Ui::MessageLevel::Info; // 当前正在显示的级别。
    const bool shown = Ui::GetMessageBarLevel(page.messageBar, shownLevel);
    // 已有失败消息时，进行中的提示不覆盖它。
    if (shown && shownLevel == Ui::MessageLevel::Error && level == Ui::MessageLevel::Info) return;
    Ui::MessageBarContent content; // 本次要显示的消息条内容。
    content.level = level;
    content.text = text;
    content.actionCommandId = actionId;
    content.actionText = actionText;
    Ui::ShowMessageBar(page.messageBar, content);
}

// 进程/线程的一行显示文字（“PID 1234 · 启动于 …”），定义在节点菜单附近。
std::wstring TargetIdentityText(std::uint32_t pid, std::uint64_t creation);

// 把“读取失败/操作失败”之类的状态串按关键词映射到消息条级别。
// 调用：ResultLevelOf(L"导出失败：…")；入参 text：状态文字；返回：Error/Warning/Success/Info。
Ui::MessageLevel ResultLevelOf(const std::wstring& text)
{
    // 关键词按“失败 > 注意 > 完成”的顺序判断。
    if (text.find(L"失败") != std::wstring::npos || text.find(L"无法") != std::wstring::npos ||
        text.find(L"错误") != std::wstring::npos || text.find(L"不能") != std::wstring::npos ||
        text.find(L"找不到") != std::wstring::npos) return Ui::MessageLevel::Error;
    if (text.find(L"未接收") != std::wstring::npos || text.find(L"请") == 0) return Ui::MessageLevel::Warning;
    if (text.find(L"已导出") != std::wstring::npos || text.find(L"已保存") != std::wstring::npos ||
        text.find(L"完成") != std::wstring::npos) return Ui::MessageLevel::Success;
    return Ui::MessageLevel::Info;
}

const Snapshot* DisplayedArchive(const Page& page) {
    const auto* archive = page.samplePreview ? page.samplePreview.get() : page.snapshot.get();
    if (page.currentApiView && (*page.currentApiView != page.live.Generation() || !archive || !archive->sample ||
        !SameLiveReplaySample(*archive->sample, page.liveStatus))) return nullptr;
    return archive;
}

// 返回当前/最近采样只取现有controller回执；活动但尚无sample身份时也允许进入等待视图。
bool HasCurrentApiSession(const Page& page) {
    const auto& status = page.liveStatus;
    return status.api && page.project && status.api->manifestPath == page.project->manifestPath &&
        (status.capture.projectId.empty() ? status.active : status.capture.projectId == page.project->projectId) &&
        (status.active || (!status.capture.sampleId.empty() && !status.api->sampleDescriptionHash.empty()));
}

// 点击时冻结实际显示采样；实时设置页只使用原controller已发布的完整身份。
std::optional<ProjectReplayRequest> PayloadSample(const Page& page) {
    if (!page.liveView) {
        const auto* archive = DisplayedArchive(page);
        return archive ? archive->sample : std::nullopt;
    }
    const auto& live = page.liveStatus;
    if (!HasCurrentApiSession(page) || live.capture.projectId.empty() || live.capture.sampleId.empty() ||
        !live.api || live.api->sampleDescriptionHash.empty()) return std::nullopt;
    return ProjectReplayRequest{live.api->manifestPath, live.capture.projectId, live.capture.sampleId, live.api->sampleDescriptionHash};
}

bool ApiMode(const Page& page) { return ::SendMessageW(page.liveApi, BM_GETCHECK, 0, 0) == BST_CHECKED; }
bool CooperativeMode(const Page& page) { return ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0) == 1; }

// 只解释当前草稿选择；已有结果始终读取本次 worker 回执上的来源标记。
bool AttachmentMode(const Page& page) {
    const auto source = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    return source == 2 || source == 5 || source == 6;
}

// 两种活管道都不使用外部文件/session；准入确认仍由各自模式独立处理。
// 第四来源创建本次自有EXE；结果实例只由后台创建句柄发布。
bool LaunchApiMode(const Page& page) {
    const auto source = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    return source == 3 || source == 4;
}

// 只有明确选择第五项PowerShell起点时才将命令作为脚本提交。
bool PowerShellLaunchMode(const Page& page) {
    return ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0) == 4;
}

// 冻结原生编辑控件中的完整文本，不修剪用户的命令行空格。
std::wstring WindowText(HWND control) {
    const int length = ::GetWindowTextLengthW(control);
    if (length <= 0) return {};
    std::wstring value(static_cast<std::size_t>(length) + 1, L'\0');
    value.resize(static_cast<std::size_t>(::GetWindowTextW(control, value.data(), length + 1)));
    return value;
}

bool ReadApiDuration(HWND input, DWORD& milliseconds)
{
    const auto text = WindowText(input); // 可编辑整秒草稿；预设与自定义走同一无损解析。
    if (text == L"一直监控") { milliseconds = 0; return true; } // 与时长下拉框第一项文字一致。
    if (text.empty() || text.size() > 7 || (text.size() > 1 && text.front() == L'0')) return false;
    std::uint64_t seconds = 0;
    for (const auto character : text) {
        if (character < L'0' || character > L'9') return false;
        seconds = seconds * 10 + static_cast<unsigned>(character - L'0');
    }
    if (seconds > MAXDWORD / 1000) return false;
    milliseconds = static_cast<DWORD>(seconds * 1000);
    return true;
}

bool LiveApiMode(const Page& page) {
    return CooperativeMode(page) || AttachmentMode(page) || LaunchApiMode(page);
}

const SegmentEvidence* DisplayedEvidence(const Page& page) {
    if (page.liveView) return !ApiMode(page) && page.liveProjection ? &page.liveProjection->evidence : nullptr;
    const auto* archive = DisplayedArchive(page);
    return archive ? &archive->evidence : nullptr;
}

bool Checked(HWND button) { return ::SendMessageW(button, BM_GETCHECK, 0, 0) == BST_CHECKED; }

// 从三枚来源复选框判定当前是否为仅语义视图；不读取采集设置或类别开关。
bool SemanticEventsOnly(const Page& page)
{
    return !Checked(page.apiOnly) && !Checked(page.etwOnly) && !Checked(page.networkOnly);
}

// 输入显示快照下标，返回itemData绑定的原行；语义行和普通行不会各自成为取证对象。
std::optional<std::size_t> EventRecordIndex(const Page& page, std::size_t displayIndex)
{
    const auto* evidence = DisplayedEvidence(page);
    if (!evidence || displayIndex >= page.list.rows().size())
    {
        return std::nullopt;
    }
    const auto index = page.list.rows()[displayIndex].itemData; // 发布时固定的原行下标。
    if (index < 0 || static_cast<std::size_t>(index) >= evidence->rows.size())
    {
        return std::nullopt;
    }
    return static_cast<std::size_t>(index);
}

// 可见性与计数始终使用去重原行，不能用显示行下标推断原包是否仍在窗口内。
bool EventRecordVisible(const Page& page, std::size_t record)
{
    return std::find(page.visibleRecords.begin(), page.visibleRecords.end(), record) != page.visibleRecords.end();
}

bool ActiveApiArchive(const Page& page) {
    const auto* archive = DisplayedArchive(page);
    return page.workspace && !page.liveView && page.liveStatus.active &&
        ((archive && archive->sample && SameLiveReplaySample(*archive->sample, page.liveStatus)) ||
            (page.currentApiView == page.live.Generation() && HasCurrentApiSession(page)));
}

// 显式实时页沿本轮owner操作；历史结果页只接受已有完整sample helper核验的同采样归档前缀。
bool DisplayedApiSession(const Page& page) {
    const auto* archive = DisplayedArchive(page); // 点击回读原worker当前状态，不依赖上轮计时器缓存。
    return !page.retiring && (page.liveView || (archive && archive->sample &&
        SameLiveReplaySample(*archive->sample, page.live.ReadStatus())));
}

std::wstring WideAscii(std::string_view text) { return { text.begin(), text.end() }; }

// 将已验证目录的 UTF-8 采样名转成供 Win32 控件使用的文本。
std::wstring WideTitle(const std::string& text) {
    const int length = static_cast<int>(text.size()); // 项目层已限制标题字节数。
    const int chars = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length, nullptr, 0);
    if (chars <= 0) return {};
    std::wstring result(static_cast<std::size_t>(chars), L'\0'); // 原样保留 Unicode 名称。
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length, result.data(), chars);
    return result;
}

std::wstring RecordName(const EvidenceRecord& row) {
    if (row.callback) return L"线程创建回调 · 源序号 " + std::to_wstring(row.callback->sourceSequence);
    if (row.network) {
        return NetworkReplaySummary(*row.network);
    }
    if (!row.apiName.empty()) return row.apiName + L"()"; // 普通调用与分类线索都保留原API身份。
    // ETW 源描述符独立于 CanonicalEvent 种类，沿用原记录序号定位。
    if (row.etw) {
        return L"ETW 事件 " + std::to_wstring(row.etw->eventId) + L" / v" + std::to_wstring(row.etw->version);
    }
    if (row.eventOrdinal) return L"事件 #" + std::to_wstring(*row.eventOrdinal) + L" · 种类 " +
        std::to_wstring(row.eventKind) + L" · 类别 " + std::to_wstring(row.category);
    if (row.type == 3 && row.schemaVersion == 1) return L"原始记录 #" + std::to_wstring(row.sequence);
    return L"不透明记录 #" + std::to_wstring(row.sequence) + L" · 类型 " + std::to_wstring(row.type);
}

std::wstring ApiFamilyLabel(std::wstring_view family) {
    if (family == L"callback-entry") return L"回调进入前"; // 只用中文，不显示内部协议名（lg1-12、lg1-32）。
    if (family == L"memory-write") return L"内存写入";
    if (family == L"thread-create") return L"线程创建";
    if (family == L"apc-queue") return L"APC 入队";
    if (family == L"thread-context") return L"线程上下文";
    if (family == L"context-restore-request") return L"上下文恢复请求"; // 只用中文，不显示内部协议名。
    // 恢复请求与实际执行分别呈现，零旧挂起计数不显示为失败。
    if (family == L"thread-resume")
    {
        return L"线程恢复请求";
    }
    if (family == L"section-map") return L"节映射";
    // 生命周期分类沿用现有详情分组，不由调用成功推断内容或执行。
    if (family == L"memory-allocation")
    {
        return L"内存分配";
    }
    if (family == L"memory-protection")
    {
        return L"内存保护变更";
    }
    if (family == L"memory-free-request")
    {
        return L"内存释放请求";
    }
    if (family == L"memory-unmap-request")
    {
        return L"解除映射请求"; // 独立分类，不使用Free或保护变更标签。
    }
    // 新类别沿用原分类展示入口，名称不宣称执行、连接或持久化已生效。
    const std::pair<std::wstring_view, std::wstring_view> labels[] = {
        {L"registry-query", L"注册表查询"},
        {L"registry-write", L"注册表值写入"},
        {L"process-enumeration", L"进程枚举"},
        {L"module-query", L"模块查询"},
        {L"system-query", L"系统信息查询"},
        {L"process-start", L"进程创建请求"},
        {L"file-open", L"文件句柄打开"},
        {L"file-copy", L"文件复制"},
        {L"file-write", L"文件写入"},
        {L"service-control", L"服务管理调用"},
        {L"network-name-query", L"名称解析调用"},
        {L"network-session", L"网络会话句柄"},
        {L"network-request", L"HTTP 请求调用"},
        {L"process-query", L"进程信息查询"},
    }; // 已核验分类键与用户可见名称的固定映射，不改变现有页面结构。
    for (const auto& [key, label] : labels)
    {
        if (family == key)
        {
            return std::wstring(label);
        }
    }
    return std::wstring(family);
}

std::wstring ClassificationSummary(const ApiFamilyGroups& families, std::uint64_t verifiedApiClues) {
    if (families.empty()) return L"敏感 API：当前显示的范围里没有。";
    std::wstring summary = L"敏感 API（当前显示的范围）：";
    std::size_t shown = 0;
    for (const auto& [family, rows] : families) {
        if (shown) summary += L" / ";
        summary += ApiFamilyLabel(family) + L" " + std::to_wstring(rows.size());
        shown += rows.size();
    }
    if (verifiedApiClues > shown) summary += L" · 共 " + std::to_wstring(verifiedApiClues) + L" 条";
    return summary;
}

// API 名和分类来自已核验的 ASCII 目录，转换只用于共享求值器的输入。
std::string NarrowApiText(std::wstring_view text) {
    std::string ascii;
    ascii.reserve(text.size());
    for (const auto character : text) {
        ascii.push_back(static_cast<char>(character));
    }
    return ascii;
}

// 把一条已核验归档记录转换为规则引擎唯一认可的证据投影，不读取当前系统状态。
Rules::ApiPresetEvidence RuleEvidenceOf(const EvidenceRecord& record)
{
    Rules::ApiPresetEvidence evidence; // 当前归档行拥有的规则输入集合。
    evidence.actorPid = record.headerPid.value_or(0); // 仅保留原包报头 PID，零表示原包没有提供。
    evidence.injection = record.apiTransfer; // 写入事实经与CLI相同的规则入口，不从传播候选反推。
    evidence.injectionOutcome = record.apiTransferOutcome;
    evidence.writeMapping = record.apiWriteMapping;
    evidence.memory = record.apiMemoryLifecycle; // 复制 AAIM1 的有效位与请求/返回字段。
    evidence.apc = record.apiApc; // 复制 AAAP1 的线程、例程和目标身份字段。
    evidence.apcOutcome = record.apcOutcome; // 保留原始入队结果，不把请求当成执行结果。
    evidence.context = record.apiContext; // 复制 AACT1 的上下文请求字段。
    evidence.contextOutcome = record.contextOutcome; // 保留原始上下文调用结果。
    evidence.resume = record.apiThreadResume; // AATR1 原恢复前读取值；没有原生匹配也进入全部预置规则入口。
    evidence.resumeOutcome = record.threadResumeOutcome; // 原挂起计数与精确恢复结果，不借用 legacy 或 SetContext 字段。
    evidence.nativeProcessCreate = record.apiNativeProcessCreate; // 真实历史与规则详情沿正式ANPC1投影。
    evidence.map = record.apiSectionMap; // 复制原AASM1或AASM2公共投影；完整V2同时保留在下项。
    evidence.mapReturn = record.apiSectionMapReturn; // AASM2原值与Qt同路径进入共享规则投影。
    evidence.mapPacket = record.apiSectionMapPacket;
    evidence.mapOutcome = record.sectionMapOutcome; // 保留原始映射调用结果。
    evidence.behavior = record.behaviorObservation; // 复制普通强类型返回及严格解码参数。
    evidence.sandbox = record.sandboxObservation; // 保留原包业务准入与details完整性。
    evidence.stack = record.stackObservation; // 同次栈预算进入与CLI相同的条件字段投影。
    evidence.stackNames = record.stackNames;
    return evidence;
}

// 输入已核验原行，返回拥有型非API规则字段；详情与后台求值复用，不重新读取TDH或网络正文。
std::optional<Rules::SandboxEventProjection> OriginalRuleInput(const EvidenceRecord& row)
{
    if (row.network)
    {
        return Rules::ProjectSandboxNetworkEvent(row.network->flow.observation, row.network->flow.capture);
    }
    if (row.etwFilterEvent)
    {
        if (row.processStartMaterial)
        {
            return Rules::ProjectSandboxCorrelatedProcessStartEvent(*row.etwFilterEvent,
                *row.processStartMaterial); // 只用正式历史读侧的同条双引用材料，缺命令行不补造。
        }
        return Rules::ProjectSandboxEtwEvent(*row.etwFilterEvent);
    }
    return {};
}

// 输入同包投影并返回完整输入文档，保留字段quality；Unknown字段不伪装为Known空串。
std::wstring OriginalRuleInputText(const Rules::SandboxEventProjection& projection)
{
    using V = Ksword::Evidence::JsonValue;
    const auto event = projection.View(); // 借用值只在拥有型投影存活期间格式化。
    Ksword::Evidence::JsonObject fields; // 详情搜索、复制和导出共用的原字段文档。
    const auto add = [&](std::string name, std::string_view value, Rules::Quality quality)
    {
        fields.emplace_back(std::move(name), V::makeObject({{"value", V::makeString(std::string(value))},
            {"quality", V::makeUInt(static_cast<std::uint64_t>(quality))}}));
    };
    add("eventType", event.eventType, event.eventTypeQuality);
    add("path", event.path, event.pathQuality);
    add("commandLine", event.commandLine, event.commandLineQuality);
    add("processName", event.processName, event.processNameQuality);
    add("source", event.source, event.sourceQuality);
    // Data仅使用原投影已经提供的键；缺失键继续由引擎判定Unknown。
    for (const auto& field : event.fields)
    {
        add("data." + std::string(field.name), field.value, field.quality);
    }
    if (!projection.sourceEvidence.isNull())
    {
        fields.emplace_back("sourceEvidence", projection.sourceEvidence); // 既有JSON详情保留两侧真实坐标与独立代次。
    }
    return Utf8ToWide(Ksword::Evidence::WriteJson(V::makeObject(std::move(fields)), 2));
}

// 在项目或独立归档回放后台用同一份规则库处理已核验窗口，写入快照中的规则回执和加载诊断。
void EvaluateReplayApiRules(Snapshot& snapshot) {
    const auto database = Rules::LoadApiPresetDatabase(); // 两种配置均使用这次读取的版本。
    if (!database.error.empty()) {
        snapshot.ruleConfigError = Utf8ToWide(database.error);
        return;
    }
    snapshot.rulePresetSet = Utf8ToWide(database.presetSet);
    snapshot.ruleSourceSha256 = Utf8ToWide(database.sourceSha256);
    const auto& evidence = snapshot.evidence; // 归档仍归快照所有，规则失败不影响浏览。
    struct InputText {
        std::size_t rowIndex; // 线索在当前快照中的原始行索引。
        std::string api; // 精确导出名，供求值器同步借用。
        std::string family; // 已核验的 API 分类。
    };
    std::vector<InputText> input; // 为两个预置调用持有字符串和原始行关联。
    input.reserve(evidence.rows.size());
    std::vector<Rules::ArchivedApiObservation> observations; // 保留实际归档顺序与两种序号。
    observations.reserve(evidence.rows.size());
    for (std::size_t index = 0; index < evidence.rows.size(); ++index) {
        const auto& row = evidence.rows[index]; // 已提交检查点或已核验导入尾记中的一条记录。
        if (row.apiClue.empty()) {
            continue;
        }
        const auto& text = input.emplace_back(InputText{index, NarrowApiText(row.apiClue), NarrowApiText(row.apiFamily)});
        const auto& outcome = row.memoryWriteReturn; // 同一归档行的显式内存写入返回值。
        observations.push_back({row.sequence, row.apiSourceSequence, text.api, text.family,
            outcome ? std::optional{Rules::ArchivedApiMemoryWriteReturn{outcome->returned, outcome->statusCode}} : std::nullopt,
            RuleEvidenceOf(row)}); // 只传递已核验原包的拥有型值，不读取预览或活状态。
    }

    // 项目和独立段均已由原读取器核验；翻窗后的原序号不一定是全段最后一页。
    const auto analyze = [&](Rules::ApiPresetProfile profile) {
        return Rules::AnalyzeVerifiedApiPresetPage(database, observations, evidence.apiClues, profile);
    };
    auto grouped = analyze(Rules::ApiPresetProfile::Grouped); // 汇总规则与 Qt/CLI 使用同一份配置。
    auto byCategory = analyze(Rules::ApiPresetProfile::ByCategory); // 细分规则保留原始归档坐标。
    if (grouped.error != Rules::ApiPresetError::None || byCategory.error != Rules::ApiPresetError::None ||
        grouped.matches.size() != input.size() || byCategory.matches.size() != input.size()) {
        return;
    }

    // 两种配置都要与同一条原始坐标相符，再把拥有型文本移入快照。
    std::vector<ApiRuleDetails> details(evidence.rows.size()); // 索引与快照的未筛选原始行一致。
    for (std::size_t index = 0; index < input.size(); ++index) {
        const auto& observation = observations[index]; // 当前回放输入的两套序号。
        auto& group = grouped.matches[index]; // 实际汇总规则和原包坐标。
        auto& category = byCategory.matches[index]; // 实际细分规则和原包坐标。
        if (group.rawSequence != observation.rawSequence || group.sourceSequence != observation.sourceSequence ||
            category.rawSequence != observation.rawSequence || category.sourceSequence != observation.sourceSequence) {
            return;
        }
        // 新列表保留自有及沙箱全部命中；只有旧结果的列表为空时兼容首条behavior。
        if (category.behaviors.empty() && category.behavior)
        {
            category.behaviors.push_back(std::move(*category.behavior));
        }
        const auto& row = evidence.rows[input[index].rowIndex]; // 保存与规则输入相同的真实通道坐标。
        details[input[index].rowIndex] = {std::move(group.ruleId), std::move(category.ruleId), std::move(category.behaviors),
            std::move(category.diagnostics), row.lane, row.segmentOrdinal, row.sequence};
    }
    // 非API行只复用同包的拥有型ETW字段或网络元数据，不重跑TDH、不从preview解析业务语义。
    for (std::size_t index = 0; index < evidence.rows.size(); ++index)
    {
        const auto& row = evidence.rows[index];
        if (!row.apiName.empty())
        {
            continue;
        }
        const auto projection = OriginalRuleInput(row); // 与选中详情使用同一套同包字段。
        if (!projection)
        {
            continue;
        }
        auto result = Rules::AnalyzeSandboxOriginalEvent(database, projection->View());
        details[index] = {{}, {}, std::move(result.behaviors), std::move(result.diagnostics),
            row.lane, row.segmentOrdinal, row.sequence};
    }
    snapshot.apiRules = std::move(details);
}

// 根据冻结采样请求启用项目检查点核验。
Snapshot Load(const std::wstring& path, const std::optional<ProjectReplayRequest>& sample,
    ProjectReplayMode mode = ProjectReplayMode::Explicit, const std::function<bool()>& isCanceled = {},
    const ReplayWindow& window = {}, const std::shared_ptr<ProjectReplayReadSession>& readSession = {}) {
    Snapshot snapshot; // 只有完成后台工作后才由 UI 决定是否发布。
    snapshot.path = path;
    snapshot.sample = sample;
    snapshot.window = window;
    if (sample) {
        auto replay = ReadProjectReplay(*sample, mode, isCanceled, window, readSession);
        snapshot.windowRows = replay.windowRows;
        snapshot.windowReadFailed = replay.windowReadFailed;
        if ((isCanceled && isCanceled()) || (replay.network && replay.network->canceled))
        {
            snapshot.canceled = true;
            return snapshot;
        }
        snapshot.mixedStatus = DescribeMixedReplay(replay);
        if (replay.network)
        {
            snapshot.networkStatus = DescribeNetworkReplay(*replay.network);
            snapshot.networkVerifiedOrdinal = replay.network->checkpoint.ordinal;
        }
        snapshot.evidence = std::move(replay.raw);
        snapshot.checkpoint = std::move(replay.checkpoint);
        snapshot.callback = std::move(replay.callback);
        if (replay.mixedEtw) {
            snapshot.etwVerifiedOrdinal = replay.mixedEtw->checkpoint.lastVerifiedOrdinal;
            // 各流保留自己的有界窗口和归档顺序，不据此推断跨来源的时间顺序。
            auto& etw = replay.mixedEtw->raw;
            if (!snapshot.evidence.identity) snapshot.evidence.identity = std::move(etw.identity);
            auto& combined = snapshot.evidence.rows;
            combined.reserve(combined.size() + etw.rows.size());
            combined.insert(combined.end(), std::make_move_iterator(etw.rows.begin()), std::make_move_iterator(etw.rows.end()));
        }
        if (replay.network && replay.network->checkpoint.ordinal)
        {
            // 三路各保留自己的有界窗口，按来源拼接；不重新裁剪成一个互相挤占的时间窗口。
            if (!snapshot.evidence.identity)
            {
                snapshot.evidence.identity = SegmentIdentity{sample->projectId, sample->sampleId,
                    static_cast<std::uint32_t>(ks::cli::behavior_analysis::archive::StreamKind::Raw), 1};
            }
            auto& combined = snapshot.evidence.rows;
            combined.reserve(combined.size() + replay.network->records.size());
            for (auto& source : replay.network->records)
            {
                EvidenceRecord row;
                row.lane = RawEvidenceLane::NetworkTraffic;
                row.segmentOrdinal = source.segmentOrdinal;
                row.sequence = source.flow.recordSequence;
                row.offset = source.flow.recordOffset;
                row.type = 3;
                row.schemaVersion = 1;
                row.receiveQpc = source.flow.observation.receiveQpc;
                row.network = std::move(source); // 原内联字节偏移、来源绑定和预览均保留在同一拥有型值中。
                combined.push_back(std::move(row));
            }
        }
    } else {
        snapshot.evidence = OpenStoredEvidence(path, StoredReadMode::KeepLatest,
            window.Before(RawEvidenceLane::Primary), isCanceled); // 独立段复用整段核验及同一排他上界。
        snapshot.windowRows.eligible[0] = snapshot.evidence.eligibleRows;
        snapshot.windowReadFailed = !snapshot.evidence.diagnostic.empty(); // 坏段不能替换已发布窗口。
        snapshot.canceled = isCanceled && isCanceled();
        if (snapshot.canceled)
        {
            return snapshot;
        }
    }

    // 合并三路和原生历史后才共享名称，候选窗口外资料仍按同采样PID＋创建代次匹配。
    const RecordedProcessNames processNames(snapshot.evidence); // 后台值索引，不读取当前PID或目标文件。
    processNames.apply(snapshot.evidence);
    // 保持单段与项目回放的行结构一致，现有筛选、时间线及详情共享它。
    auto rows = std::make_shared<std::vector<Ui::VirtualListRow>>(); // 表格的后台值数据。
    rows->reserve(snapshot.evidence.rows.size());
    ApiFamilyGroups apiFamilies; // 各 API 类别的原行下标，只用于状态里的类别计数摘要。
    for (const auto& record : snapshot.evidence.rows) {
        // API 归档可来自 Records 流；不能用 Raw 流判断挡住合作 API 的规则回放。
        if (record.segmentOrdinal && !record.apiClue.empty() && !record.apiFamily.empty()) {
            apiFamilies[record.apiFamily].push_back(rows->size());
        }
        snapshot.hasNetwork |= record.network.has_value();
        snapshot.hasApi |= !record.apiName.empty(); // 来源开关不由是否命中分类器决定。
        Ui::VirtualListRow row;
        row.stableKey = RawLocation(record); // 搜索、视口锚点与选择均包含真实目录，不以跨源序号碰撞。
        row.itemData = static_cast<LPARAM>(rows->size());
        const auto pid = record.callback ? std::to_wstring(record.callback->targetPid) :
            record.network ? std::to_wstring(record.network->flow.observation.processId) : Number(record.headerPid);
        const auto tid = record.callback ? std::to_wstring(record.callback->targetTid) : Number(record.headerTid);
        auto source = !record.apiFamily.empty() ? ApiFamilyLabel(record.apiFamily) + L" · " + record.apiFamily :
                !record.apiName.empty() ? record.apiModule :
                record.callback ? WideAscii(Ksword::BehaviorAnalysis::kProjectCallbackSourceId) :
                record.network ? L"网络 · " + WideAscii(record.network->source.sourceId) :
                record.etw ? WideAscii(record.etw->providerId) : snapshot.mixedStatus.empty() ? Number(record.sourceDictionaryId) :
                record.lane == RawEvidenceLane::MixedEtw ? std::wstring(L"ETW 记录") : std::wstring(L"API 记录");
        const auto* image = MonitorRecordedImage(record); // 网络、ETW报头和API各自保留强身份边界。
        const auto processName = RecordedSourceName(record); // 同条弱payload可展示，但不能赋予创建代次。
        const auto processPath = image ? Utf8ToWide(image->imagePath) : std::wstring{}; // 路径参与既有全文筛选。
        row.cells = { EvidenceTimeText(record), pid, tid, processName.empty() ? L"—" : processName,
            RecordName(record), std::move(source), std::to_wstring(record.sequence),
            record.apiModule, record.apiDetailText, record.apiResultText, processPath };
        // 保留现有可见列；整行复制包含路径，详情正文提供同源名称/路径的复制导出。
        rows->push_back(std::move(row));
    }
    snapshot.classification = ClassificationSummary(apiFamilies, snapshot.evidence.apiClues);
    const bool hasOriginalInput = std::any_of(snapshot.evidence.rows.begin(), snapshot.evidence.rows.end(),
        [](const EvidenceRecord& row) { return row.network.has_value() || static_cast<bool>(row.etwFilterEvent); });
    if (snapshot.hasApi || hasOriginalInput || (snapshot.sample &&
        (snapshot.checkpoint.kind == ReplayCheckpointKind::PassiveApi && snapshot.checkpoint.lastVerifiedOrdinal))) {
        EvaluateReplayApiRules(snapshot);
    }
    // 后台准备两种语言的八列双行投影，原操作绝不被规则解释覆盖。
    snapshot.presentationEnglish = ProjectMonitorEventRows(snapshot.evidence, snapshot, *rows, false);
    snapshot.presentation = ProjectMonitorEventRows(snapshot.evidence, snapshot, *rows, true);
    return snapshot;
}

HWND MakeEdit(HWND owner, int id, DWORD style) {
    return ::CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
        0, 0, 0, 0, owner, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
}

// 页内自然高度工具栏先占位；结果区再由共享详情宿主分出详情区，其余空间交给时间线、事件表与关系图。
void Layout(Page& page) {
    RECT area{};
    ::GetClientRect(page.hwnd, &area);
    const int inset = Scale(6), gap = Scale(8), height = Scale(28);
    const int right = (std::max)(inset, static_cast<int>(area.right) - inset);
    const int width = right - inset;
    const bool side = !page.workspace && !page.liveView && width >= Scale(900);
    const int timelineWidth = (std::min)(width / 3, width >= Scale(640) ? Scale(178) : Scale(123));
    const int commandsWidth = side ? Scale(176) : 0;
    const int commandX = side ? right - commandsWidth : inset;
    const int mainX = inset + timelineWidth + gap;
    const int mainRight = side ? commandX - gap : right;
    const int controlStep = height + gap;
    const int switchWidth = Scale(96); // 单个视图入口（监控设置 / 查看采样）的宽度。
    const int switchPairWidth = 2 * switchWidth + gap; // 两个视图入口合计占用的宽度。
    const bool api = page.liveView && ApiMode(page);
    const bool cooperative = api && LiveApiMode(page); // 活管道共享布局，来源模式不影响实例身份。
    const int modeWidth = Scale(94), modeX = inset + switchPairWidth + gap;
    const int identityX = modeX + modeWidth + gap;
    const int pidWidth = Scale(110), providerMin = Scale(152), actionWidth = Scale(110);
    const bool liveSingleRow = width >= switchPairWidth + modeWidth + pidWidth + providerMin + 3 * actionWidth + 6 * gap;
    const bool liveWrapInputs = width < switchPairWidth + modeWidth + pidWidth + providerMin + 3 * gap;
    const int apiBrowseWidth = Scale(138);
    const int liveToolbarRows = liveSingleRow ? 1 : liveWrapInputs ? 3 : 2; // ETW保留原有工具行换列。
    std::vector<HWND> apiActions{page.liveStart, page.liveStop, page.liveFollow}; // 复用共享动作换行度量。
    if (api && LiveApiMode(page))
    {
        apiActions.push_back(page.livePauseAll);
        apiActions.push_back(page.liveResumeTransfer);
    }
    if (api) apiActions.push_back(page.memoryPayload);
    // “显示控制条”只在工作区里出现：监控设置（API）和采样事件两种视图的动作行末尾各放一个。
    const bool showControlBar = page.workspace && (!page.liveView || api);
    if (showControlBar && api) apiActions.push_back(page.showControlBar);
    ::ShowWindow(page.showControlBar, showControlBar ? SW_SHOWNA : SW_HIDE);
    // 开始按钮旁的参数区状态行只在 API 监控设置里显示，写明开始按钮灰显的原因（lg1-25）。
    const HWND startStatus = api ? page.startStatus : nullptr;
    ::ShowWindow(page.startStatus, api ? SW_SHOWNA : SW_HIDE);
    const int apiActionHeight = Ui::LayoutParameterActionsWithStatus(apiActions, startStatus, inset, inset, width,
        actionWidth, height, gap, false);
    // 两个固定文字的视图入口放在采样工具行最前面（lg1-16）。
    std::vector<HWND> archiveActions{page.viewSettings, page.viewSamples, page.retry};
    if (page.workspace && HasCurrentApiSession(page)) archiveActions.push_back(page.liveFollow);
    if (showControlBar && !page.liveView) archiveActions.push_back(page.showControlBar);
    if (ActiveApiArchive(page))
        archiveActions.insert(archiveActions.end(), {page.livePauseAll, page.liveResumeTransfer, page.liveStop});
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    const bool showWindows = archive && archive->sample && !page.samplePreview;
    const std::array windowActions{page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload};
    const std::array networkActions{page.networkExportPcap, page.networkExportJson}; // 作用于选中网络事件的导出动作。
    // 工作台的采样控制与窗口导航共用自然换行工具带，不为两组短动作各占一整行。
    const bool joinedArchiveActions = page.workspace && !page.liveView && showWindows;
    if (joinedArchiveActions) archiveActions.insert(archiveActions.end(), windowActions.begin(), windowActions.end());
    if (page.workspace && !page.liveView) archiveActions.insert(archiveActions.end(), networkActions.begin(), networkActions.end());
    const int archiveActionHeight = Ui::LayoutParameterActions(archiveActions, inset, inset, width, Scale(120), height, gap, false);
    const int apiParameterHeight = std::clamp(static_cast<int>(area.bottom) / 3, Scale(80), Scale(210)); // 结果仍保留主体空间。
    const int archiveToolbarTop = inset + (api ? controlStep + (page.targetPopup ? 0 : apiParameterHeight + gap) + apiActionHeight + gap :
        page.liveView ? liveToolbarRows * controlStep :
        side ? 0 : page.workspace ? archiveActionHeight + gap : height + Scale(28));
    // 非工作台布局：翻页与网络导出动作单独成行。
    std::vector<HWND> windowRowActions; // 非工作台时单独成行的采样动作。
    if (showWindows && !joinedArchiveActions) windowRowActions.insert(windowRowActions.end(), windowActions.begin(), windowActions.end());
    if (!page.workspace && !page.liveView) windowRowActions.insert(windowRowActions.end(), networkActions.begin(), networkActions.end());
    const int windowHeight = !windowRowActions.empty() ? Ui::LayoutParameterActions(windowRowActions, inset, archiveToolbarTop,
        mainRight - inset, Scale(120), height, gap) + gap : 0;
    for (const auto control : windowActions) ::ShowWindow(control, showWindows ? SW_SHOWNA : SW_HIDE);
    for (const auto control : networkActions) ::ShowWindow(control, page.liveView ? SW_HIDE : SW_SHOWNA);
    if (page.liveView && api) ::ShowWindow(page.memoryPayload, SW_SHOWNA);
    const int toolbarTop = archiveToolbarTop + windowHeight; // 翻页动作自然换行，结果保留其余高度。
    const int choiceButtonWidth = Scale(98);
    const int choiceButtonsWidth = 2 * choiceButtonWidth + gap;
    const bool stackedChoice = mainRight - mainX < Scale(300) + choiceButtonsWidth + gap;
    const int choiceHeight = page.workspace || page.liveView || page.choices.empty() ? 0 : (stackedChoice ? 2 : 1) * controlStep;
    const int top = toolbarTop + choiceHeight; // 样本草稿仅占用表格上方自然高度。
    // 筛选区（类别栏、筛选框、来源开关）按自然高度排在结果上方（lg1-28）。
    const int resultTop = top + LayoutEventFilters(page, inset, top, mainRight);
    const int statusHeight = (std::min)(Scale(page.workspace ? 28 : api ? 94 : 62),
        (std::max)(0, static_cast<int>(area.bottom) - 2 * inset));
    // messageHeight：最近操作结果消息条占用的高度（隐藏时为 0），放在状态行正上方。
    const int messageHeight = page.messageBar && Ui::IsMessageBarShown(page.messageBar) ? Ui::MessageBarPreferredHeight() + gap : 0;
    const int bottom = (std::max)(inset, static_cast<int>(area.bottom) - inset - statusHeight);
    const int resultBottom = (std::max)(resultTop, bottom - messageHeight); // 结果区底边，消息条与状态行在它下方。
    auto move = [](HWND hwnd, int x, int y, int w, int h) {
        ::MoveWindow(hwnd, x, y, (std::max)(1, w), (std::max)(1, h), TRUE);
    };
    ::ShowWindow(page.actions, side ? SW_SHOW : SW_HIDE);
    if (page.liveView || page.targetPopup) {
        if (page.liveView) {
            move(page.viewSettings, inset, inset, switchWidth, height);
            move(page.viewSamples, inset + switchWidth + gap, inset, switchWidth, height);
            move(page.liveApi, modeX, inset, modeWidth, height);
        }
        if (api || page.targetPopup) {
            // 标签与输入自然排列，只有参数正文滚动；正文宽度扣除共享滚动条及16px内边距。
            const int edge = Scale(16); // 参数画布四边等宽。
            RECT popupArea{};
            if (page.targetPopup) ::GetClientRect(page.targetPopup, &popupArea);
            const int parameterWidth = page.targetPopup ? (std::max)(1, static_cast<int>(popupArea.right) - 2 * inset) : width;
            const int fieldWidth = (std::max)(1, parameterWidth - ::GetSystemMetrics(SM_CXVSCROLL) - 2 * edge);
            int y = edge; // 按可见参数累计自然高度，不把剩余空间平均分到输入行。
            const auto field = [&](HWND label, HWND input, bool combo = false) {
                move(label, edge, y, fieldWidth, Scale(22));
                y += Scale(22);
                move(input, edge, y, fieldWidth, combo ? height * 5 : height);
                y += height + gap;
            };
            move(page.apiSourceLabel, edge, y, fieldWidth, Scale(22));
            y += Scale(22);
            for (const auto mode : page.startModes)
            {
                move(mode, edge, y, fieldWidth, height);
                y += height + gap;
            }
            if (LaunchApiMode(page))
            {
                if (PowerShellLaunchMode(page))
                {
                    move(page.apiPowerShellLabel, edge, y, fieldWidth, Scale(22));
                    y += Scale(22);
                    move(page.apiPowerShellCommand, edge, y, fieldWidth, height * 3);
                    y += height * 3 + gap; // 多行脚本在参数正文内滚动，动作栏保持固定。
                }
                else
                {
                    field(page.apiExecutableLabel, page.apiExecutable);
                    move(page.apiExecutableBrowse, edge, y, (std::min)(apiBrowseWidth, fieldWidth), height);
                    y += height + gap;
                    move(page.apiArguments, edge, y, fieldWidth, height);
                    y += height;
                    move(page.apiArgumentText, edge, y, fieldWidth, height);
                    y += height + gap;
                }
                for (const auto option : {page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart})
                {
                    move(option, edge, y, fieldWidth, height);
                    y += height + gap;
                }
            }
            else
            {
                const auto mode = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
                if (mode == 6)
                {
                    field(page.tidLabel, page.existingTid);
                }
                else
                {
                    field(page.apiPidLabel, page.apiPid, true);
                    move(page.processRefresh, edge, y, (std::min)(Scale(160), fieldWidth), height);
                    y += height + gap;
                    if (mode == 5)
                    {
                        move(page.shellcodeLabel, edge, y, fieldWidth, Scale(22));
                        y += Scale(22);
                        move(page.shellcode, edge, y, fieldWidth, height * 3);
                        y += height * 3 + gap;
                        move(page.wholeProcess, edge, y, fieldWidth, height);
                        y += height + gap;
                    }
                }
            }
            if (cooperative && !page.targetPopup) {
                field(page.apiDurationLabel, page.apiDuration, true);
            }
            if (!page.targetPopup) {
                field(page.apiNetworkTrafficLabel, page.apiNetworkTraffic, true);
                move(page.apiCaptureAgentEtw, edge, y, fieldWidth, height);
                y += height + gap;
            }
            if (cooperative && !page.targetPopup) {
                move(page.autoTransfer, edge, y, fieldWidth, height);
                y += height + gap; // 自然高度加入原参数滚动画布。
            }
            if (!cooperative && !page.targetPopup) {
                field(page.apiSessionLabel, page.apiSession);
                field(page.apiPathLabel, page.apiPath);
                move(page.apiBrowse, edge, y, (std::min)(apiBrowseWidth, fieldWidth), height);
                y += height + gap;
            }
            if (page.targetPopup) {
                const std::array actions{page.targetSubmit, page.targetClose};
                const int actionHeight = Ui::LayoutParameterActions(actions, 0, 0, parameterWidth, Scale(150), height, gap, false);
                const int footer = (std::max)(inset, static_cast<int>(popupArea.bottom) - Scale(68) - actionHeight - inset);
                page.apiParameters.Layout(inset, inset, parameterWidth, (std::max)(1, footer - gap - inset), y + edge);
                move(page.targetStatus, inset, footer, parameterWidth, Scale(64));
                Ui::LayoutParameterActions(actions, inset, footer + Scale(68), parameterWidth, Scale(150), height, gap);
                if (page.liveView) Ui::LayoutParameterActionsWithStatus(apiActions, startStatus, inset, inset + controlStep,
                    width, actionWidth, height, gap);
            } else {
                page.apiParameters.Layout(inset, inset + controlStep, width, apiParameterHeight, y + edge);
                Ui::LayoutParameterActionsWithStatus(apiActions, startStatus, inset, inset + controlStep + apiParameterHeight + gap,
                    width, actionWidth, height, gap);
            }
        } else {
            const int pidX = identityX;
            move(page.livePid, pidX, inset, pidWidth, height);
            const int providerX = liveWrapInputs ? inset : pidX + pidWidth + gap;
            const int providerY = inset + (liveWrapInputs ? controlStep : 0);
            const int suffixWidth = 3 * actionWidth + 2 * gap;
            const int providerRight = liveSingleRow ? right - suffixWidth - gap : right;
            move(page.liveProvider, providerX, providerY, (std::min)(Scale(370), providerRight - providerX), height);
            const int actionY = inset + (liveToolbarRows - 1) * controlStep;
            const int actionX = liveSingleRow ? right - suffixWidth : inset;
            const int actionSpace = liveSingleRow ? suffixWidth : width;
            const int buttonWidth = (std::min)(actionWidth, (std::max)(1, (actionSpace - 2 * gap) / 3));
            move(page.liveStart, actionX, actionY, buttonWidth, height);
            move(page.liveStop, actionX + buttonWidth + gap, actionY, buttonWidth, height);
            move(page.liveFollow, actionX + 2 * (buttonWidth + gap), actionY, buttonWidth, height);
        }
    }
    if (!page.liveView && side) {
        move(page.actions, commandX, inset, commandsWidth, height);
        move(page.createProject, commandX, inset + controlStep, commandsWidth, height);
        move(page.open, commandX, inset + 2 * controlStep, commandsWidth, height);
        // 两个视图入口在侧栏里并排分享一行。
        const int sideSwitchWidth = (std::max)(1, (commandsWidth - gap) / 2);
        move(page.viewSettings, commandX, inset + 3 * controlStep, sideSwitchWidth, height);
        move(page.viewSamples, commandX + sideSwitchWidth + gap, inset + 3 * controlStep, sideSwitchWidth, height);
        move(page.retry, commandX, inset + 4 * controlStep, commandsWidth, height);
        move(page.capability, commandX, inset + 5 * controlStep, commandsWidth, Scale(105));
    } else if (!page.liveView && page.workspace) {
        Ui::LayoutParameterActions(archiveActions, inset, inset, width, Scale(120), height, gap);
    } else if (!page.liveView) {
        move(page.createProject, inset, inset, Scale(106), height);
        move(page.open, inset + Scale(106) + gap, inset, Scale(106), height);
        const int switchX = inset + 2 * Scale(106) + 2 * gap; // 视图入口左边界。
        move(page.viewSettings, switchX, inset, switchWidth, height);
        move(page.viewSamples, switchX + switchWidth + gap, inset, switchWidth, height);
        move(page.retry, switchX + switchPairWidth + gap, inset, Scale(116), height);
        move(page.capability, inset, inset + height + Scale(3), width, Scale(25));
    }
    // 草稿和确认动作独立于现有列表，横向空间不足时按钮换行。
    const int choiceLeft = stackedChoice ? inset : mainX;
    const int choiceButtonsX = mainRight - choiceButtonsWidth;
    const int choiceButtonsY = toolbarTop + (stackedChoice ? height + gap : 0);
    const int choiceRight = stackedChoice ? mainRight : choiceButtonsX - gap;
    move(page.sampleChoice, choiceLeft, toolbarTop, choiceRight - choiceLeft, height * 9);
    move(page.replaySample, choiceButtonsX, choiceButtonsY, choiceButtonWidth, height);
    move(page.cancelChoice, choiceButtonsX + choiceButtonWidth + gap, choiceButtonsY, choiceButtonWidth, height);
    // 结果区：共享详情宿主先按全局方案分出详情区（右侧 / 下方折叠 / 独立窗口），返回其余的主区域（lg1-27）。
    const RECT mainArea = LayoutEventDetails(page, RECT{inset, resultTop, mainRight, resultBottom});
    const int mainLeft = static_cast<int>(mainArea.left);     // 主区域左边界。
    const int mainTop = static_cast<int>(mainArea.top);       // 主区域顶部。
    const int mainBottom = static_cast<int>(mainArea.bottom); // 主区域底边。
    const int mainWidth = (std::max)(0, static_cast<int>(mainArea.right) - mainLeft); // 主区域宽度。
    const int mainHeight = (std::max)(0, mainBottom - mainTop); // 主区域高度。
    const bool showRelations = RelationAreaVisible(page); // 有采样或实时命中规则时，事件表下方显示关系图。
    const int bodyGap = (std::min)(gap, mainHeight / 4); // 事件表与关系图之间的间距。
    const int listHeight = showRelations ? (std::max)(0, (mainHeight - bodyGap) * 11 / 20) : mainHeight; // 事件表与时间线同高。
    const int resultTimelineWidth = (std::min)(mainWidth / 3, mainWidth >= Scale(640) ? Scale(178) : Scale(123)); // 时间线宽度。
    const int listX = mainLeft + resultTimelineWidth + gap; // 事件表左边界。
    const int listWidth = (std::max)(0, static_cast<int>(mainArea.right) - listX); // 事件表宽度。
    // 正文不足时缩到主区域底边，不用人为最小高度把关系图和状态推到窗外。
    const auto moveBody = [mainBottom](HWND control, int x, int y, int w, int h) {
        const int visibleY = (std::min)(y, mainBottom);
        ::MoveWindow(control, x, visibleY, (std::max)(0, w),
            (std::max)(0, (std::min)(h, mainBottom - visibleY)), TRUE);
    };
    moveBody(page.timeline.hwnd(), mainLeft, mainTop, resultTimelineWidth, listHeight);
    moveBody(page.list.hwnd(), listX, mainTop, listWidth, listHeight);
    // 读取遮罩与事件表同位置同大小，盖住正在被替换的结果。
    moveBody(page.readOverlay, listX, mainTop, listWidth, listHeight);
    const int profile = listWidth >= Scale(630) ? 2 : listWidth >= Scale(390) ? 1 : 0;
    if (page.columnProfile != profile && page.list.hwnd()) {
        page.columnProfile = profile;
        const auto widths = profile == 2 ? std::array{72, 152, 152, 100, 100, 200, 300, 170}
            : profile == 1 ? std::array{64, 141, 130, 100, 100, 170, 240, 150}
            : std::array{64, 120, 120, 100, 100, 156, 200, 140};
        const int columns = static_cast<int>(widths.size());
        for (int column = 0; column < columns; ++column) {
            // columnWidth：本列按 DPI 缩放后的宽度（不与外层布局宽度 width 同名，避免 C4456 遮蔽）。
            const int columnWidth = Scale(widths[static_cast<std::size_t>(column)]);
            ListView_SetColumnWidth(page.list.hwnd(), column, column == 3 || column == 4 ?
                (std::max)(columnWidth, ListView_GetStringWidth(page.list.hwnd(), L"4294967295") + Scale(24)) : columnWidth);
            // PID/TID始终为完整uint32十进制预留实测文字宽度，窄窗保留表格水平滚动。
        }
    }
    moveBody(page.projection, listX + Scale(8), mainTop + Scale(28),
        listWidth - Scale(16), (std::max)(0, listHeight - Scale(36)));
    // 关系图（关系的唯一入口）放在事件表下方，有执行记录时上方带两个断点草稿动作（lg1-29）。
    LayoutRelationArea(page, RECT{mainLeft, mainTop + listHeight + bodyGap, static_cast<int>(mainArea.right), mainBottom},
        showRelations);
    move(page.status, inset, bottom, width, statusHeight);
    if (messageHeight > 0) {
        // 消息条紧贴状态行上方，宽度与状态行一致。
        move(page.messageBar, inset, bottom - messageHeight, width, Ui::MessageBarPreferredHeight());
    }
    if (page.workspace)
    {
        // 项目动作只属于顶层项目页；行为分析只保留采集、统一事件表及其详情。
        for (const auto control : {page.createProject, page.open, page.capability, page.actions,
            page.sampleChoice, page.replaySample, page.cancelChoice}) ::ShowWindow(control, SW_HIDE);
        if (!page.liveView)
        {
            ::ShowWindow(page.liveFollow, HasCurrentApiSession(page) ? SW_SHOWNA : SW_HIDE);
            for (const auto control : {page.livePauseAll, page.liveResumeTransfer, page.liveStop})
                ::ShowWindow(control, ActiveApiArchive(page) ? SW_SHOWNA : SW_HIDE);
        }
    }
    RefreshActionReasonPlacement(page); // 按钮移动或显隐后同步灰显原因提示的位置。
    ::InvalidateRect(page.hwnd, nullptr, FALSE);
}

const EvidenceRecord* SelectedRecord(const Page& page) {
    if (!page.liveView && page.selectedCandidate) {
        return &*page.selectedCandidate; // 表外候选仍从同一已发布范围进入现有详情。
    }
    const auto* evidence = DisplayedEvidence(page);
    if (!evidence || !page.selected || *page.selected >= evidence->rows.size()) return nullptr;
    return &evidence->rows[*page.selected];
}

// 事件表只显示中文行（lg1-32：行为分析界面统一中文，不再按系统语言切换英文行）。
void PresentArchiveRows(Page& page, const Snapshot& archive) {
    page.list.setSharedRows(archive.presentation);
}

// 语言变化只提交已准备的事件行和行为组文字，保留原始坐标、规则结果及选择。
void RefreshBehaviorLanguage(Page& page)
{
    if (page.behaviorLanguage == ::GetThreadUILanguage())
    {
        return;
    }
    if (!page.liveView) if (const auto* archive = DisplayedArchive(page))
    {
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        PresentArchiveRows(page, *archive);
        page.applyingProjection = wasProjecting;
        ApplyFilter(page);
    }
    if (page.liveView && page.liveProjection)
    {
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        page.list.setSharedRows(page.liveProjection->presentation); // 只显示中文行。
        page.applyingProjection = wasProjecting;
        ApplyFilter(page); // 活预览与归档都只换已准备的文字，保留原包身份与筛选草稿。
    }
    if (!page.behaviorGroup)
    {
        page.behaviorLanguage = ::GetThreadUILanguage();
        UpdateDetails(page);
        return;
    }
    const auto state = CaptureBehaviorTreeState(page, true);
    const bool wasProjecting = page.applyingProjection;
    page.applyingProjection = true;
    const auto tree = page.transferTree.hwnd();
    {
        // 原树在画布背后保持隐藏，语言刷新不能通过重绘开关重新显示它。
        const Ui::ScopedWindowRedrawLock redraw(::IsWindowVisible(tree) ? tree : nullptr);
        TreeView_DeleteItem(tree, page.behaviorGroup);
        ProjectBehaviorTree(page, page.liveView ? nullptr : DisplayedArchive(page), state);
        page.relationshipCanvas.Publish(true); // 语言更新替换了原树句柄，画布同步同一发布代次。
    }
    page.applyingProjection = wasProjecting;
    UpdateDetails(page);
}

// 当前选择的成员状态只读原typed快照；实现与对象菜单共用已采身份解析。
std::wstring SelectedMemberStatus(const Page& page);
// 总览原工具条投影显式线程状态，选择查询与点击执行均在原页面处理。
void PublishSelectedThreadControls(const Page& page, LightNativeControlState& state);
void QuerySelectedThread(Page& page);
void SubmitSelectedThread(Page& page, bool paused);

// typed接纳状态只映射显示，不按阶段文字推导实时控制资格。
const wchar_t* TargetStageText(Ksword::BehaviorAnalysis::ApiTargetStage stage)
{
    using Stage = Ksword::BehaviorAnalysis::ApiTargetStage;
    switch (stage)
    {
    case Stage::Queued: return L"等待处理";
    case Stage::Resolving: return L"解析目标";
    case Stage::Attaching: return L"正在附加";
    case Stage::WaitingOwner: return L"准备监控";
    case Stage::WaitingAgent: return L"等待监控组件就绪";
    case Stage::Ready: return L"就绪";
    case Stage::Failed: return L"失败";
    case Stage::Cancelled: return L"已取消";
    case Stage::CleanupPending: return L"正在收尾";
    }
    return L"未知";
}

// 目标状态文字：输入同一请求的目标状态和监控是否仍在运行，返回“目标 #n · 阶段 · PID/TID · 收尾情况（错误码）”。
// 调用：TargetStatusText(target, page.liveStatus.active)；终态不再承诺等待或重试。
std::wstring TargetStatusText(const Ksword::BehaviorAnalysis::ApiTargetState& target, bool workerActive)
{
    using Stage = Ksword::BehaviorAnalysis::ApiTargetStage;
    // stage：显示的阶段词；监控已结束时只区分“已停止”和“收尾未确认”。
    const auto stage = !workerActive && target.stage != Stage::Failed && target.stage != Stage::Cancelled ?
        (target.cleanupComplete ? L"已停止" : L"收尾未确认") :
        target.stage == Stage::Ready && target.active && (!target.ownerReady || !target.agentReady) ?
        L"等待就绪确认" : TargetStageText(target.stage);
    std::wstring text = L"目标 #" + std::to_wstring(target.requestId) + L" · "; // 返回的状态文字。
    if (workerActive && !target.active && target.stage == Stage::Ready) text += L"已停止 · ";
    text += stage;
    if (target.target.pid) text += L" · PID " + std::to_wstring(target.target.pid);
    if (target.target.tid) text += L" / TID " + std::to_wstring(target.target.tid);
    if (workerActive && CanContinueApiTarget(target)) text += L" · 已暂停，点“继续全部”放行";
    // 失败或取消的请求单独说明收尾情况。
    if (!target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
    {
        text += L" · 收尾未确认";
    }
    else if (workerActive && !target.cleanupComplete && !target.active && target.stage != Stage::CleanupPending)
    {
        text += L" · 正在收尾";
    }
    if (!target.active && target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
    {
        text += L" · 已结束并恢复";
    }
    if (target.error) text += L"（错误 " + std::to_wstring(target.error) + L"）";
    return text;
}

void UpdateStatus(Page& page) {
    UpdateNetworkExportActions(page); // 异步保存结束后恢复当前详情资格，不改变选区或草稿。
    ::EnableWindow(page.memoryPayload, !page.retiring && PayloadSample(page).has_value());
    const auto* windowArchive = page.liveView || page.samplePreview ? nullptr : DisplayedArchive(page);
    const bool canNavigate = windowArchive && (windowArchive->sample ||
        (windowArchive->evidence.identity && !windowArchive->windowReadFailed)) && !page.retiring && !page.catalogBusy &&
        page.task && !page.task->running();
    ::EnableWindow(page.previousWindow, canNavigate && windowArchive->windowRows.HasEarlier(windowArchive->evidence.rows));
    ::EnableWindow(page.nextWindow, canNavigate && page.windowVisits.size() > 1);
    ::EnableWindow(page.latestWindow, canNavigate);
    std::wstring text = page.requestStatus;
    std::wstring empty;
    const auto targets = page.live.ReadApiTargets(); // 本轮原worker纯值，排队成功不能显示为已就绪。
    std::wstring targetStatus;
    for (const auto& target : targets)
    {
        if (!targetStatus.empty()) targetStatus += L"\r\n";
        targetStatus += TargetStatusText(target, page.liveStatus.active); // 后加目标不能覆盖前一请求的失败和未结清退结果。
    }
    if (page.liveView) {
        const bool api = ApiMode(page);
        text = api == page.liveStatus.api.has_value() ? FormatLiveStatus(page.liveStatus) : std::wstring{};
        if (!targetStatus.empty()) text += L"\r\n" + targetStatus;
        if (page.preparingTarget) text += L"\r\n正在准备目标，参数已锁定…";
        if (!page.liveInputError.empty()) {
            if (!text.empty()) text += L"\r\n";
            text += page.liveInputError;
        }
        if (!api && page.failedEventRowsGeneration == page.live.Generation()) {
            text += L"\r\n事件列表刷新失败，仍显示上次的结果。";
        }
        if (text.empty()) text = !api ? L"选择进程和 ETW 提供程序后开始监控。" :
            L"选择一种起点并填写参数，然后点“开始监控”；切换起点会保留已填的参数。";
        if (page.liveStopRequested && page.liveStatus.active &&
            (page.liveStatus.capture.state == LiveCaptureState::Idle || page.liveStatus.capture.state == LiveCaptureState::Running)) {
            text += L" · 正在停止";
        }
        if (page.project && !page.liveStatus.active) {
            text += L"\r\n下次监控写入项目：" + page.project->manifestPath;
        }
        const auto* result = DisplayedEvidence(page);
        if (result && !result->rows.empty()) {
            text += L"\r\n当前显示 " + std::to_wstring(page.visibleRecords.size()) + L" / " +
                std::to_wstring(result->rows.size()) + L" 条";
            const auto& status = page.liveStatus.capture;
            if (result->identity && (status.sessionEpoch.empty() || result->identity->sampleId !=
                    (status.sampleId.empty() ? status.sessionEpoch : status.sampleId))) {
                text += L" · 上次监控的结果";
            }
            if (!page.followLive) text += page.liveStatus.active ? L" · 已暂停刷新，监控仍在后台进行" : L" · 已暂停刷新";
            if (page.selected && !EventRecordVisible(page, *page.selected)) {
                text += L" · 选中的事件被筛选隐藏";
            }
            empty = L"没有符合筛选条件的事件";
        } else if (api) {
            const bool live = page.liveStatus.api ? page.liveStatus.api->cooperative || page.liveStatus.api->explicitAttachment || page.liveStatus.api->launched : LiveApiMode(page);
            empty = live ? L"开始监控后，事件显示在这里" : L"停止监控后，可以在采样里查看 API 记录";
        } else if (page.liveStatus.capture.state == LiveCaptureState::Failed) {
            empty = L"监控失败，查看状态栏中的原因后重试";
        } else if (page.liveStatus.active) {
            empty = L"等待第一条事件";
        } else {
            empty = page.liveStatus.capture.pid ? L"本次监控没有可显示的事件" : L"尚未开始监控";
        }
    } else if (const auto* archive = DisplayedArchive(page)) {
        const auto& result = archive->evidence;
        if (!page.samplePreview && !page.snapshotStatus.empty()) {
            if (!text.empty()) text += L"\r\n";
            text += page.snapshotStatus;
        }
        const auto ordinal = archive->checkpoint.lastVerifiedOrdinal; // 字节范围对应的已验证段。
        text += page.samplePreview ? L"\r\n采样预览 · 显示 " : L"\r\n当前采样 · 显示 ";
        text += std::to_wstring(page.visibleRecords.size()) +
            L" / " + std::to_wstring(result.rows.size()) + L" 条";
        if (archive->mixedStatus.empty()) {
            if (ordinal > 1) {
                text += L" · 已确认 " + std::to_wstring(result.lastSequence.value_or(0)) + L" 条 · 第 " +
                    std::to_wstring(ordinal) + L" 段";
            }
            // 读取进度的原始计数，只用于排查。
            text += L" · 记录 " + std::to_wstring(result.records) +
                L" · 已读 " + std::to_wstring(result.framedBytes) + L" / " + std::to_wstring(result.fileBytes) +
                L" 字节 · 已解码 " + std::to_wstring(result.decodedPrefixBytes) + L" 字节";
        }
        if (page.selected && !EventRecordVisible(page, *page.selected)) {
            text += L" · 选中的事件被筛选隐藏";
        }
        if (page.selectedCandidate) text += L" · 选中的事件不在当前页";
        if (result.opaqueOptionalRecords || result.opaqueRequiredRecords) {
            text += L" · 无法解析的记录：可选 " + std::to_wstring(result.opaqueOptionalRecords) + L" / 必需 " +
                std::to_wstring(result.opaqueRequiredRecords);
        }
        if (!archive->networkStatus.empty()) text += L"\r\n" + archive->networkStatus;
        if (!page.samplePreview && (archive->sample || !archive->windowReadFailed)) {
            text += L"\r\n第 " + std::to_wstring((std::max)(std::size_t{1}, page.windowVisits.size())) + L" 页（由新到旧）";
            if (page.replayWindowPaused) text += L" · 已暂停跟随最新，点“最新”恢复";
            if (!archive->windowRows.HasEarlier(result.rows)) text += L" · 没有更早的事件";
        }
    }
    if (!page.liveView) {
        const auto* archive = DisplayedArchive(page);
        if (archive && archive->sample && SameLiveReplaySample(*archive->sample, page.liveStatus))
        {
            if (!page.liveStatus.active)
            {
                // 输入为当前归档与Page仍持有的最后确认快照；清单/项目/采样/hash全相等才输出终态全文。
                // 随本次诊断重建并交给原详情，快照被下一会话替换后不为历史补值，也不回写归档。
                text += L"\r\n\r\n" + FormatLiveStatus(page.liveStatus);
            }
            if (!targetStatus.empty()) text += L"\r\n" + targetStatus;
            if (!page.liveInputError.empty()) text += L"\r\n" + page.liveInputError;
            const auto memberStatus = SelectedMemberStatus(page); // 暂停/清退/错误更新不依赖新的归档行。
            if (!memberStatus.empty()) text += L"\r\n" + memberStatus;
        }
        if (page.project && text.find(page.project->manifestPath) == std::wstring::npos) {
            if (!text.empty()) text += L"\r\n";
            text += L"项目：" + page.project->manifestPath;
        }
        // empty：事件表空态文字，区分未打开、成功但为空、筛选后为空。
        empty = !archive ? (page.project ? L"选择一个采样，或开始监控" : L"尚未打开项目") : archive->evidence.rows.empty() ?
            (archive->callback ? L"该批次没有线程创建记录" :
                archive->evidence.diagnostic.empty() ? L"该采样没有事件" : L"已读取的部分没有可显示的事件") : L"没有符合筛选条件的事件";
        if (!archive && page.currentApiView) {
            text += L"\r\n" + FormatLiveStatus(page.liveStatus);
            empty = page.showNewApiSample ? L"等待本次采样保存第一批数据" : page.requestedSample ?
                L"正在读取本次采样…" : L"本次监控没有保存可查看的数据，原因见详情";
        }
        if (page.liveStatus.active) {
            text += page.liveStatus.cleanupPending ? L"\r\n监控收尾失败，等待重试：回到监控设置处理" : page.liveStatus.api ?
                (page.liveStatus.api->launched ? L"\r\n启动程序的监控正在后台运行" : page.liveStatus.api->explicitAttachment ? L"\r\n附加进程的监控正在后台运行" :
                    page.liveStatus.api->cooperative ? L"\r\n已装载组件的监控正在后台运行" : L"\r\n跟随文件的监控正在后台运行") :
                L"\r\n监控正在后台运行 · PID " + std::to_wstring(page.liveStatus.capture.pid);
        }
    }
    const auto timeRange = page.timeline.rangeSummary(); // 已应用范围随原结果显示，不随选中行静默变化。
    if (!timeRange.empty()) text += L"\r\n" + timeRange;
    if (page.workspace)
    {
        const bool changed = page.diagnosticStatus != text;
        page.diagnosticStatus = std::move(text);
        // 工作台摘要保留真实准备、失败及清退阶段；完整原文仍由同一详情编辑器展示。
        if (page.preparingTarget)
        {
            text = L"正在准备目标";
        }
        else if (!page.liveInputError.empty())
        {
            text = page.liveInputError;
        }
        else if (page.liveStatus.cleanupPending)
        {
            text = L"收尾失败，等待重试";
        }
        else if (page.liveStatus.api && (!page.liveStatus.api->failure.empty() || page.liveStatus.api->cleanupInProgress ||
            (!page.liveStatus.active && page.liveStatus.api->cleanupUnconfirmed)))
        {
            // 摘要只说明结论；首个错误原文与完整记录在详情的“技术信息”里。
            const auto& api = *page.liveStatus.api; // 本轮已冻结的监控状态，不取用户正在编辑的下一轮参数。
            if (!api.failure.empty())
            {
                text = L"API 监控未完成，原因见详情";
            }
            else if (api.cleanupInProgress)
            {
                text = L"正在停止";
            }
            else
            {
                text = L"API 监控未完成";
            }
            // 收尾情况由同一终态快照决定。
            if (api.cleanupInProgress)
            {
                text += L" · 正在收尾";
            }
            else if (!page.liveStatus.active)
            {
                if (api.cleanupUnconfirmed)
                {
                    text += L" · 收尾未确认，暂时不能再次开始监控";
                }
                else if (api.cleanupComplete || api.launchCleanupComplete == true)
                {
                    text += L" · 已结束并恢复";
                }
            } // 尚未开始监控就失败的参数/项目错误不显示收尾结果。
        }
        else if (page.liveStatus.capture.state == LiveCaptureState::Failed)
        {
            text = L"监控失败，原因见详情";
        }
        else if (page.liveStatus.active)
        {
            // Ready只取原worker的核验事实，不能用已点击开始或进程存在替代。
            const auto& source = page.liveStatus.api; // 文件跟随没有Agent屏障，沿用其原运行状态。
            const bool awaitingAgent = source && (source->cooperative || source->explicitAttachment || source->launched) &&
                !source->agentReady;
            const auto failed = std::find_if(targets.begin(), targets.end(), [](const auto& target)
            {
                return target.error || target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::Failed ||
                    target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending;
            }); // 后加目标Ready不能隐藏先前请求失败，详情仍列出全部请求。
            text = failed != targets.end() ? TargetStatusText(*failed, page.liveStatus.active) : page.liveStopRequested ? L"正在停止" : !targets.empty() ? TargetStatusText(targets.back(), page.liveStatus.active) :
                awaitingAgent ? L"等待就绪确认" : L"正在监控";
        }
        else
        {
            text = page.liveStatus.capture.state == LiveCaptureState::Idle ? L"尚未开始监控" : L"已停止";
        }
        text += L" · 事件 " + std::to_wstring(page.visibleRecords.size());
        const auto* shown = page.liveView ? nullptr : DisplayedArchive(page);
        if (shown && (!shown->sample || !SameLiveReplaySample(*shown->sample, page.liveStatus)))
            text = L"历史采样 · " + text; // 当前监控状态与历史事件数分别标识。
        if (shown && shown->sample && !page.samplePreview) {
            if (page.windowReadError) text = L"读取失败，仍显示上次的结果，可点“重新读取” · " + text;
            else if (page.requestedWindows && page.task->running()) text = L"正在读取 · " + text;
            text += L" · 第 " + std::to_wstring((std::max)(std::size_t{1}, page.windowVisits.size())) + L" 页";
            if (page.replayWindowPaused) text += L" · 已暂停跟随最新";
        }
        if (page.selected && !EventRecordVisible(page, *page.selected)) {
            text += L" · 选中的事件被筛选隐藏，详情仍保留";
        } else if (page.selectedCandidate) {
            text += L" · 选中的事件不在当前页，按 Enter 或双击定位";
        }
        if (page.liveStatus.api && page.liveStatus.api->heldMembers && *page.liveStatus.api->heldMembers)
            text += L" · 已暂停 " + std::to_wstring(*page.liveStatus.api->heldMembers) + L" 个进程";
        if (page.workspace->projectStatus != page.requestStatus || page.workspace->catalogBusy != page.catalogBusy)
        {
            page.workspace->projectStatus = page.requestStatus;
            page.workspace->catalogBusy = page.catalogBusy;
            RefreshBehaviorAnalysisProjectPage(page.workspace);
        }
        if (changed) UpdateDetails(page);
    }
    // 空态（lg1-26）：没有打开项目、也没有显示任何采样时，事件区给出“新建项目/打开项目”入口。
    const bool noProject = page.readOverlay && !page.project && !page.liveView && !page.catalogBusy &&
        !(page.task && page.task->running()) && DisplayedArchive(page) == nullptr;
    if (noProject && !page.projectEmptyShown)
    {
        Ui::OverlayEmptyState emptyState; // 空态内容。
        emptyState.message = L"还没有打开项目";
        emptyState.detail = L"项目保存每次监控的采样。新建一个项目，或打开已有项目查看采样。";
        emptyState.actions = {{kCreateProject, L"新建项目", L"选择一个新文件夹，在里面新建项目。"},
            {kOpen, L"打开项目", L"打开已有的行为分析项目。"}};
        Ui::ShowLoadingOverlayEmptyState(page.readOverlay, emptyState);
        page.projectEmptyShown = true;
    }
    else if (!noProject && page.projectEmptyShown)
    {
        Ui::SetLoadingOverlay(page.readOverlay, false);
        page.projectEmptyShown = false;
    }
    // 最近操作结果进消息条（输入/启动错误、网络导出结果、定位失败原因），各自只在内容变化时报告一次，
    // 不再拼进状态行或详情末尾。
    if (page.liveInputError != page.reportedInputError)
    {
        page.reportedInputError = page.liveInputError;
        if (!page.liveInputError.empty()) ReportResult(page, ResultLevelOf(page.liveInputError), page.liveInputError);
    }
    if (page.networkExportStatus != page.reportedExportStatus)
    {
        page.reportedExportStatus = page.networkExportStatus;
        if (!page.networkExportStatus.empty()) ReportResult(page, ResultLevelOf(page.networkExportStatus), page.networkExportStatus);
    }
    if (page.rawLocateStatus != page.reportedLocateStatus)
    {
        page.reportedLocateStatus = page.rawLocateStatus;
        if (!page.rawLocateStatus.empty()) ReportResult(page, Ui::MessageLevel::Warning, page.rawLocateStatus);
    }
    if (text != page.displayedStatus) {
        page.displayedStatus = std::move(text);
        ::SetWindowTextW(page.status, page.displayedStatus.c_str());
    }
    if (const auto* evidence = DisplayedEvidence(page); evidence && !evidence->rows.empty() &&
        page.visibleRecords.empty() && SemanticEventsOnly(page)) {
        empty = L"当前只显示命中规则的事件，没有命中。勾选 API、ETW 或流量可查看全部事件。";
    }
    if (empty != page.displayedEmpty) {
        page.displayedEmpty = std::move(empty);
        ::SetWindowTextW(page.projection, page.displayedEmpty.c_str());
    }
    const bool showEmpty = page.visibleRecords.empty(); // 空态仅在没有可见原事件时出现。
    if (static_cast<bool>(::GetWindowLongPtrW(page.projection, GWL_STYLE) & WS_VISIBLE) != showEmpty) {
        ::ShowWindow(page.projection, showEmpty ? SW_SHOW : SW_HIDE);
    }
    RefreshActionReasons(page); // 翻页、内存载荷等按钮资格刚更新，同步灰显原因（lg1-25）。
}

void SetListSelection(Page& page, std::size_t record, bool reveal) {
    const auto& visible = page.list.visibleIndexes();
    const auto it = std::find_if(visible.begin(), visible.end(), [&](std::size_t displayIndex) {
        return EventRecordIndex(page, displayIndex) == record;
    }); // 显示行和原包不是一对一；优先揭示该原包的普通行。
    if (it == visible.end()) return;
    const auto position = static_cast<int>(it - visible.begin());
    ListView_SetItemState(page.list.hwnd(), position, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    if (reveal) ListView_EnsureVisible(page.list.hwnd(), position, FALSE);
}

void SetLiveFollow(Page& page, bool enabled);

void SelectRecord(Page& page, std::size_t index) {
    const bool hadLocateStatus = !page.rawLocateStatus.empty();
    page.rawLocateStatus.clear();
    if (page.selected == index && !page.selectedCandidate && !page.selectedExecution && !page.selectedNativeHistory && !page.selectedFile) {
        if (hadLocateStatus) UpdateStatus(page);
        return;
    }
    page.selectedFile.reset(); // 列表选择恢复事件详情，不保留旧文件节点。
    page.selectedNativeHistory.reset(); // 用户列表选择回到原事件详情。
    page.selectedExecution.reset(); // 用户从列表选择时回到 API/事件详情。
    page.selectedCandidate.reset(); // 列表和时间线主动选择后回到原有记录身份。
    page.selected = index;
    if (page.liveView) page.liveSelection = index;
    else if (page.samplePreview) page.previewSelection = index;
    else page.historySelection = index;
    if (page.liveView && page.followLive && page.liveStatus.active) SetLiveFollow(page, false);
    page.timeline.select(index, true);
    UpdateDetails(page);
    UpdateStatus(page);
}

// 输入底色、强调色及0..255覆盖量，返回原生GDI所需实色；语义背景随当前主题实时合成。
COLORREF BlendEventColor(COLORREF base, COLORREF overlay, unsigned alpha)
{
    const auto channel = [alpha](unsigned a, unsigned b) { return (a * (255 - alpha) + b * alpha) / 255; };
    return RGB(channel(GetRValue(base), GetRValue(overlay)), channel(GetGValue(base), GetGValue(overlay)),
        channel(GetBValue(base), GetBValue(overlay)));
}

// 事件表原生适配：整行风险底色、第三列图标和跨末三列语义正文；只绘制当前可见行，不改业务选择。
bool DrawMonitorEventRow(Page& page, const NMHDR& notice, LRESULT& result)
{
    if (notice.hwndFrom != page.list.hwnd() || notice.code != NM_CUSTOMDRAW) return false;
    auto& draw = *reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(&notice));
    if (draw.nmcd.dwDrawStage == CDDS_PREPAINT)
    {
        result = CDRF_NOTIFYITEMDRAW;
        return true;
    }
    if (draw.nmcd.dwDrawStage != CDDS_ITEMPREPAINT) return false;
    const auto position = static_cast<std::size_t>(draw.nmcd.dwItemSpec); // 原生可视下标，不能当原包序号。
    if (position >= page.list.visibleIndexes().size()) return false;
    const auto displayIndex = page.list.visibleIndexes()[position];
    const auto index = EventRecordIndex(page, displayIndex);
    if (!index) return false;
    const auto& row = page.list.rows()[displayIndex];
    const bool semantic = IsMonitorSemanticRow(row);
    const auto& theme = Ui::AppTheme();
    COLORREF background = semantic ? BlendEventColor(theme.panelColor, row.backgroundColor, 48) : theme.panelColor;
    const bool selected = (ListView_GetItemState(page.list.hwnd(), static_cast<int>(position), LVIS_SELECTED) & LVIS_SELECTED) != 0;
    if (selected) background = BlendEventColor(background, theme.accentColor, semantic ? 28 : 48);
    else if (draw.nmcd.uItemState & CDIS_HOT) background = BlendEventColor(background, theme.accentColor, 14);
    // 填充包含尾部空白的整行，选中仍保留严重度色相，不落回系统蓝底覆盖风险提示。
    RECT bounds{};
    RECT client{};
    if (!ListView_GetItemRect(page.list.hwnd(), static_cast<int>(position), &bounds, LVIR_BOUNDS)) return false;
    ::GetClientRect(page.list.hwnd(), &client);
    bounds.left = client.left;
    bounds.right = client.right;
    const HDC dc = draw.nmcd.hdc;
    const int saved = ::SaveDC(dc);
    if (!saved) return false;
    ::IntersectClipRect(dc, bounds.left, bounds.top, bounds.right, bounds.bottom);
    const HBRUSH brush = ::CreateSolidBrush(background);
    ::FillRect(dc, &bounds, brush);
    ::DeleteObject(brush);
    const auto font = reinterpret_cast<HFONT>(::SendMessageW(page.list.hwnd(), WM_GETFONT, 0, 0));
    for (int column = 0; column < 8; ++column)
    {
        if (semantic && column > 5) break; // 语义只占一份完整正文，不伪装为原操作／结果。
        RECT cell{};
        if (!ListView_GetSubItemRect(page.list.hwnd(), static_cast<int>(position), column, LVIR_BOUNDS, &cell)) continue;
        if (column == 0) cell.right = cell.left + ListView_GetColumnWidth(page.list.hwnd(), 0);
        if (semantic && column == 5)
        {
            RECT last{};
            ListView_GetSubItemRect(page.list.hwnd(), static_cast<int>(position), 7, LVIR_BOUNDS, &last);
            cell.right = last.right;
        }
        if (cell.right <= bounds.left || cell.left >= bounds.right) continue;
        cell.left += Scale(6);
        cell.right -= Scale(6);
        if (column == 2 && page.eventIcons)
        {
            const auto& record = DisplayedEvidence(page)->rows[*index];
            const auto* image = MonitorRecordedImage(record); // 缺历史资料时仅通用图标，绝不按PID查当前进程。
            const auto path = image ? Utf8ToWide(image->imagePath) : std::wstring{};
            const auto key = path + L"|" + (image ? std::to_wstring(image->creationFileTime) : L"unknown");
            const int icon = path.empty() ? 0 : page.eventIcons->indexFor(key, [path, key] {
                return Ui::AsyncShellIconLoader::Source{path, key};
            });
            ImageList_Draw(page.eventImages, icon, dc, cell.left, cell.top + (cell.bottom - cell.top - Scale(16)) / 2, ILD_TRANSPARENT);
            cell.left += Scale(22);
        }
        const bool numeric = column == 0 || column == 3 || column == 4;
        Ui::DrawTextLine(dc, row.cells[static_cast<std::size_t>(column)], cell, theme.textColor, font,
            DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | (numeric ? DT_RIGHT : DT_LEFT | DT_END_ELLIPSIS));
    }
    if ((draw.nmcd.uItemState & CDIS_FOCUS) && ::GetFocus() == page.list.hwnd() &&
        !(::SendMessageW(page.list.hwnd(), WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS))
    {
        ::DrawFocusRect(dc, &bounds); // 保留原生键盘焦点，不因自绘取消可访问性。
    }
    ::RestoreDC(dc, saved);
    result = CDRF_SKIPDEFAULT;
    return true;
}

// PresentResults 把当前显示的数据（采样或实时）发布到事件表、时间线、关系图与详情。
// 入参 refreshLive：true 时只刷新实时预览，不重建采样的关系树与选择。
void PresentResults(Page& page, bool refreshLive = false) {
    static const std::vector<EvidenceRecord> empty;
    const auto* evidence = DisplayedEvidence(page);
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page);
    if (!refreshLive) {
        const bool sameCandidateScope = archive && page.candidateScope == archive->evidence.identity &&
            page.candidateSample == archive->sample && page.candidatePath == archive->path; // 完整范围身份。
        // 时间范围属于采样，而不是最新段；同采样增量发布保留边界，切换采样或独立文件才清除。
        const auto& identity = archive ? archive->evidence.identity : std::optional<SegmentIdentity>{};
        const bool sameTimeScope = identity && page.candidateScope && page.candidateSample == archive->sample &&
            page.candidatePath == archive->path && identity->projectId == page.candidateScope->projectId &&
            identity->sampleId == page.candidateScope->sampleId && identity->streamKind == page.candidateScope->streamKind;
        if (!sameTimeScope) page.timeline.clearTimeRange();
        if (!sameCandidateScope) {
            page.selectedFile.reset();
            page.selectedCandidate.reset();
            page.selectedExecution.reset();
            page.selectedNativeHistory.reset();
        }
        if (sameCandidateScope && page.selectedFile)
        {
            const auto& files = archive->evidence.fileArtifacts; // 只续持同一采样且本轮再次核验的文件证据。
            const auto found = std::find_if(files.begin(), files.end(), [&](const auto& file) {
                return file.ordinal == page.selectedFile->ordinal && file.archiveSha256 == page.selectedFile->archiveSha256;
            });
            page.selectedFile = found == files.end() ? std::nullopt : std::optional(*found);
        }
        if (sameCandidateScope && page.selectedNativeHistory)
        {
            const auto& entries = archive->evidence.nativeExecution.observations; // 新快照重核原物理来源。
            const auto found = std::find_if(entries.begin(), entries.end(), [&](const auto& entry) {
                return Ksword::Evidence::SameNativeExecutionHistory(entry, *page.selectedNativeHistory);
            });
            page.selectedNativeHistory = found != entries.end() ? std::optional(*found) : std::nullopt;
        }
        if (sameCandidateScope && page.selectedExecution)
        {
            const auto& candidates = archive->evidence.nativeExecution.candidates; // 新快照重新核对完整分支来源。
            const auto found = std::find_if(candidates.begin(), candidates.end(), [&](const auto& item) {
                return item.kind == page.selectedExecution->kind && item.nativeOrdinal == page.selectedExecution->nativeOrdinal &&
                    item.nativeSequence == page.selectedExecution->nativeSequence &&
                    item.nativeRecordOffset == page.selectedExecution->nativeRecordOffset &&
                    item.nativeSha256 == page.selectedExecution->nativeSha256 &&
                    CoordinateOf(item.request) == CoordinateOf(page.selectedExecution->request) &&
                    item.write.has_value() == page.selectedExecution->write.has_value() &&
                    (!item.write || CoordinateOf(*item.write) == CoordinateOf(*page.selectedExecution->write));
            });
            if (found == candidates.end())
            {
                page.selectedExecution.reset();
            }
            else
            {
                page.selectedExecution = *found;
            }
        }
        if (sameCandidateScope && page.selectedCandidate) {
            const auto coordinate = CoordinateOf(*page.selectedCandidate); // 只沿用新快照重新核验的原包。
            std::optional<EvidenceRecord> retained; // 候选窗口淘汰后不保留不再发布的旧详情。
            for (const auto& pair : archive->evidence.transferCandidates) {
                if (CoordinateOf(pair.write) == coordinate) {
                    retained = pair.write;
                } else if (CoordinateOf(pair.threadCreate) == coordinate) {
                    retained = pair.threadCreate;
                }
            }
            for (const auto& pair : archive->evidence.apcTransferCandidates) // APC 行续持仍需新快照重新核对。
            {
                if (CoordinateOf(pair.write) == coordinate)
                {
                    retained = pair.write;
                }
                else if (CoordinateOf(pair.queue) == coordinate)
                {
                    retained = pair.queue;
                }
            }
            // pair 为新快照中的上下文双方，只有仍被发布的原行才能续持表外详情。
            for (const auto& pair : archive->evidence.contextTransferCandidates)
            {
                if (CoordinateOf(pair.write) == coordinate)
                {
                    retained = pair.write;
                }
                else if (CoordinateOf(pair.context) == coordinate)
                {
                    retained = pair.context;
                }
            }
            for (const auto& candidate : archive->evidence.nativeExecution.candidates) // 执行树持有的窗口外 API 叶。
            {
                if (CoordinateOf(candidate.request) == coordinate)
                {
                    retained = candidate.request;
                }
                else if (candidate.write && CoordinateOf(*candidate.write) == coordinate)
                {
                    retained = *candidate.write;
                }
            }
            for (const auto& record : archive->evidence.rows)
            {
                if (CoordinateOf(record) == coordinate) retained = record;
            }
            page.selectedCandidate = std::move(retained);
        }
        const bool wasProjecting = page.applyingProjection; // 树重建的同步通知不得改变原选择身份。
        const auto behaviorState = CaptureBehaviorTreeState(page, sameCandidateScope);
        page.applyingProjection = true;
        page.transferTree.Publish(archive ? &archive->evidence : nullptr, sameCandidateScope);
        ProjectBehaviorTree(page, archive, behaviorState);
        page.relationshipCanvas.Publish(sameCandidateScope); // 所有分支完成后再投影，不借用旧树句柄。
        page.applyingProjection = wasProjecting;
        page.candidateScope = archive ? archive->evidence.identity : std::nullopt;
        page.candidateSample = archive ? archive->sample : std::nullopt;
        page.candidatePath = archive ? archive->path : std::wstring{};
        Layout(page); // 有界候选树只占底部视口，保留原详情和表格主要空间。
    }
    else if (page.liveView && page.liveProjection)
    {
        const bool hadBehavior = page.behaviorGroup != nullptr; // 仅行为入口首次出现或消失时更新原区域可见性。
        const auto behaviorState = CaptureBehaviorTreeState(page, true); // 原树仅消费新增冻结结果，不在UI求规则。
        const bool wasProjecting = page.applyingProjection;
        page.applyingProjection = true;
        page.transferTree.Publish(nullptr, false); // 原归档候选不进入直接活预览。
        ProjectBehaviorTree(page, nullptr, behaviorState);
        page.relationshipCanvas.Publish(true);
        page.applyingProjection = wasProjecting;
        if (hadBehavior != (page.behaviorGroup != nullptr))
        {
            Layout(page);
        }
    }
    page.timeline.replace(evidence ? evidence->rows : empty);
    page.timeline.select(page.selected, page.liveView);
    UpdateEventFilterAvailability(page); // 按新数据启用类别栏与来源开关，灰显时写明原因。
    page.applyingProjection = true;
    ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (page.liveView && evidence && page.liveProjection) {
        page.list.setSharedRows(page.liveProjection->presentation); // 只显示中文行。
    } else if (archive) {
        PresentArchiveRows(page, *archive);
    } else {
        page.list.setSharedRows({});
    }
    page.applyingProjection = false;
    ApplyFilter(page);
    if (page.selected && EventRecordVisible(page, *page.selected)) {
        page.timeline.select(page.selected, true); // 新快照恢复真实选择后，瀑布同步定位同一原行。
    }
    if (page.liveView && page.followLive && !page.list.visibleIndexes().empty()) {
        ListView_EnsureVisible(page.list.hwnd(), static_cast<int>(page.list.visibleIndexes().size() - 1), FALSE);
    }
    UpdateDetails(page);
    UpdateLiveControls(page); // 历史或当前归档一经发布就同步动作资格，不等下一轮采集进度。
}

constexpr auto kLegacyApiFollowStatus = L"这个旧版采样没有完整保存，没有可查看的事件。";

void ResetSamplePreview(Page& page) {
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    page.previewRequest.reset();
    page.previewSelection.reset();
    if (!page.samplePreview) return;
    auto previous = std::exchange(page.samplePreview, {});
    if (!page.liveView) {
        page.selected = page.historySelection;
        PresentResults(page);
    }
    Ui::RetireBackgroundValue(previous);
}

// 清空目录草稿，并在隐藏当前焦点控件前退回打开按钮。
void ClearChoices(Page& page) {
    ResetSamplePreview(page);
    if (page.choices.empty()) return;
    const HWND focus = ::GetFocus(); // 页内当前键盘焦点。
    if (focus == page.sampleChoice || focus == page.replaySample || focus == page.cancelChoice) {
        ::SetFocus(page.open);
    }
    for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, SW_HIDE);
    }
    ::SendMessageW(page.sampleChoice, CB_RESETCONTENT, 0, 0);
    page.choices.clear();
    Layout(page);
}

// 显示读取失败及原请求，当前证据表和已选详情仍属于上次成功发布。
// 读取失败：状态里保留完整原因与请求，消息条给出一行结论和“重试”（lg1-3、lg1-4）。
// 调用：ShowReadFailure(page, L"后台读取失败")；入参 detail：失败原因（已是用户文案）。
void ShowReadFailure(Page& page, const std::wstring& detail) {
    page.requestStatus = L"读取失败：" + detail + L"\r\n位置：" + page.requestPath;
    if (page.requestedSample) page.requestStatus += L"\r\n采样 ID：" + WideAscii(page.requestedSample->sampleId);
    const bool keepsPrevious = DisplayedArchive(page) != nullptr; // 是否仍显示上次的结果。
    if (keepsPrevious) page.requestStatus += L"\r\n仍显示上次的结果。";
    page.lastFailureIsCatalog = false;
    if (page.readOverlay) Ui::SetLoadingOverlay(page.readOverlay, false);
    // 消息条只取第一行原因，完整内容在详情“技术信息”里。
    const auto firstLine = detail.substr(0, detail.find(L'\r')); // 原因的第一行。
    ReportResult(page, Ui::MessageLevel::Error, L"读取失败：" + firstLine + (keepsPrevious ? L"（仍显示上次的结果）" : L""),
        page.requestPath.empty() ? 0 : kMessageRetryOpen, L"重试");
    UpdateStatus(page);
}

void UpdateProjectControls(Page& page) {
    ::EnableWindow(page.open, !page.catalogBusy);
    ::EnableWindow(page.createProject, !page.catalogBusy);
    ::EnableWindow(page.retry, !page.catalogBusy && !page.requestPath.empty());
    ::EnableWindow(page.sampleChoice, !page.catalogBusy);
    ::EnableWindow(page.cancelChoice, !page.catalogBusy);
    EnableViewSwitch(page, !page.catalogBusy); // 读取项目期间两个视图入口灰显，并写明原因。
    ::EnableWindow(page.replaySample, !page.catalogBusy && ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0) >= 0);
    if (page.workspace)
    {
        page.workspace->catalogBusy = page.catalogBusy;
        RefreshBehaviorAnalysisProjectPage(page.workspace);
    }
    RefreshActionReasons(page); // 项目与采样目录按钮的灰显原因（lg1-25）。
}

// 发布已提交的项目目录。不同项目的回放各自保有身份。
// 项目打开/新建失败：按原因映射成“发生了什么 + 能做什么”，写进工作区供项目页显示，并在本页消息条提示（lg1-4）。
// 调用：ShowCatalogFailure(page, description, path, creating)；入参 description：映射后的失败描述；
//      path：失败的项目路径或新建目录；creating：是否新建。
void ShowCatalogFailure(Page& page, const ProjectFailureDescription& description, const std::wstring& path, bool creating)
{
    const auto text = FormatProjectFailure(description); // 一行失败文案（内部码在末尾括号里）。
    page.failedCatalogPath = path;
    page.failedCatalogCreate = creating;
    page.lastFailureIsCatalog = true;
    page.requestStatus = (creating ? L"新建项目失败：" : L"打开项目失败：") + text + L"\r\n位置：" + path;
    if (page.workspace)
    {
        page.workspace->projectFailure = text;
        page.workspace->projectFailurePath = path;
        page.workspace->projectFailureCanRetry = description.canRetry;
        page.workspace->projectFailureCreating = creating;
        RefreshBehaviorAnalysisProjectPage(page.workspace);
    }
    ReportResult(page, Ui::MessageLevel::Error, (creating ? L"新建项目失败：" : L"打开项目失败：") + text,
        description.canRetry ? kMessageRetryOpen : kMessageReselect, description.canRetry ? L"重试" : L"重新选择");
    UpdateStatus(page);
}

// 项目打开/新建成功后清除上次的失败提示。
void ClearCatalogFailure(Page& page)
{
    page.failedCatalogPath.clear();
    if (page.workspace && !page.workspace->projectFailure.empty())
    {
        page.workspace->projectFailure.clear();
        page.workspace->projectFailurePath.clear();
        page.workspace->projectFailureCanRetry = false;
        page.workspace->projectFailureCreating = false;
    }
    if (page.lastFailureIsCatalog && page.messageBar) Ui::HideMessageBar(page.messageBar);
    page.lastFailureIsCatalog = false;
}

void PresentCatalog(Page& page, ProjectReplayCatalog catalog, bool created = false, bool preserveView = false) {
    page.catalogBusy = false;
    UpdateProjectControls(page);
    if (!catalog.diagnostic.empty()) {
        // 失败路径：新建时报告目标文件夹，打开时报告项目文件。
        const auto path = created ? std::filesystem::path(catalog.manifestPath).parent_path().wstring() : catalog.manifestPath;
        ShowCatalogFailure(page, DescribeProjectFailure(catalog.diagnostic, catalog.systemError, created),
            path.empty() ? page.requestPath : path, created);
        return;
    }
    ClearCatalogFailure(page);
    PublishProjectBreakpointCatalog(page.hwnd, catalog); // 仅向明确宿主发布此轮后台读取的定义，含成功空项目。
    if (page.workspace)
    {
        page.workspace->catalog = std::make_shared<const ProjectReplayCatalog>(catalog);
        SetProjectBreakpointCatalog(page.workspace->breakpoints, catalog);
        RefreshBehaviorAnalysisProjectPage(page.workspace);
    }
    const bool sameProject = page.project && page.project->projectId == catalog.projectId &&
        page.project->manifestPath == catalog.manifestPath;
    std::optional<ProjectReplayRequest> selection;
    const auto current = ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0);
    if (sameProject && current >= 0 && static_cast<std::size_t>(current) < page.choices.size()) {
        selection = page.choices[static_cast<std::size_t>(current)].request;
    }
    if (sameProject) {
        ::SendMessageW(page.sampleChoice, CB_RESETCONTENT, 0, 0);
        page.choices.clear();
    } else {
        ClearChoices(page);
        page.catalogRefreshPending = false;
        page.historySelection.reset();
        auto previous = std::exchange(page.snapshot, {});
        if (previous) Ui::RetireBackgroundValue(previous);
        if (!page.liveView) page.selected.reset();
    }
    page.project = NativeLiveProject{std::move(catalog.manifestPath), std::move(catalog.projectId), std::move(catalog.revisionId)};
    if (!preserveView || !sameProject) {
        page.requestPath = page.project->manifestPath;
        page.requestedSample.reset();
    }
    page.requestStatus = (created ? L"已新建项目：" : catalog.recoveredPrevious ? L"已打开项目（使用上次完整保存的目录）：" : L"已打开项目：") +
        page.project->manifestPath;
    if (catalog.choices.empty()) {
        if (!preserveView) ResetSamplePreview(page);
        for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) ::ShowWindow(control, SW_HIDE);
        Layout(page);
        page.requestStatus += L"\r\n项目里还没有采样，可以开始监控。";
        if (!page.liveView) PresentResults(page);
        else UpdateStatus(page);
        UpdateProjectControls(page);
        return;
    }

    // 标题可能重复或过长，列表先显示 UUID，再显示目录里的原始标题。
    page.choices = std::move(catalog.choices);
    for (const auto& choice : page.choices) {
        const auto label = WideAscii(choice.request.sampleId) + L" · " + WideTitle(choice.title);
        const auto index = ::SendMessageW(page.sampleChoice, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index == CB_ERR || index == CB_ERRSPACE) {
            ClearChoices(page);
            ShowReadFailure(page, L"无法显示采样目录");
            return;
        }
        if (selection == choice.request) ::SendMessageW(page.sampleChoice, CB_SETCURSEL, index, 0);
    }
    if (!preserveView && ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0) < 0) ResetSamplePreview(page);
    Layout(page);
    for (HWND control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, page.liveView || page.workspace ? SW_HIDE : SW_SHOW);
    }
    page.requestStatus += L"\r\n选择一个采样即可预览，点“查看采样”读取全部事件。";
    if (!page.liveView) PresentResults(page);
    else UpdateStatus(page);
    UpdateProjectControls(page);
}

// 发布一份成功的加载结果。同一归档重读按记录序号保留原选择。
bool PublishSnapshot(Page& page, Snapshot loaded, const std::optional<WindowNavigation>& navigation = {}) {
    if (loaded.canceled) return false;
    if (navigation && !navigation->resumeFollow && !loaded.sample)
    {
        const auto* current = DisplayedArchive(page); // 独立段翻窗必须仍属于原文件和原段身份。
        if (!current || current->sample || current->path != loaded.path ||
            current->evidence.identity != loaded.evidence.identity ||
            (!current->evidence.fileIdentity.empty() && current->evidence.fileIdentity != loaded.evidence.fileIdentity))
        {
            ShowReadFailure(page, L"采样数据文件已被替换，请点“最新”重新读取。");
            return false;
        }
    }
    if (navigation && navigation->locate) {
        const auto& locate = *navigation->locate;
        const auto* current = DisplayedArchive(page);
        const auto sameScope = [&](const std::optional<SegmentIdentity>& identity) {
            return identity && identity->projectId == locate.scope.projectId &&
                identity->sampleId == locate.scope.sampleId && identity->streamKind == locate.scope.streamKind;
        };
        // 全部检查在替换快照、重建树及提交栈之前完成；旧详情仍由原快照/候选拥有。
        if (page.liveView || page.samplePreview || !current || current->path != locate.path ||
            current->sample != std::optional{locate.sample} || !sameScope(current->evidence.identity) ||
            loaded.path != locate.path || loaded.sample != std::optional{locate.sample} ||
            !sameScope(loaded.evidence.identity) || navigation->visits.empty() ||
            loaded.window != navigation->visits.back().window ||
            std::none_of(loaded.evidence.rows.begin(), loaded.evidence.rows.end(), [&](const auto& row) {
                return CoordinateOf(row) == locate.coordinate;
            })) {
            ShowReadFailure(page, L"在该采样已确认的数据里找不到这条事件。");
            return false;
        }
    }
    const bool mixed = !loaded.mixedStatus.empty();
    const bool passiveApi = !mixed && loaded.checkpoint.kind == ReplayCheckpointKind::PassiveApi;
    if (passiveApi && loaded.checkpoint.state == CheckpointState::NotPublished) {
        page.requestStatus = kLegacyApiFollowStatus;
        if (loaded.sample) page.requestStatus += L" · " + WideAscii(loaded.sample->sampleId);
        if (DisplayedArchive(page)) page.requestStatus += L"（仍显示上次的结果）";
        if (!loaded.networkStatus.empty()) page.requestStatus += L"\r\n" + loaded.networkStatus;
        UpdateStatus(page);
        return false;
    }
    if (!mixed && !loaded.checkpoint.lastVerifiedOrdinal && loaded.checkpoint.state == CheckpointState::Pending) {
        page.requestStatus = passiveApi ? L"API 记录的第一批数据还在保存，稍后点“重新读取”。" :
            L"第一批数据还在保存，稍后点“重新读取”。";
        if (passiveApi && loaded.sample) page.requestStatus += L" · " + WideAscii(loaded.sample->sampleId);
        if (!loaded.networkStatus.empty()) page.requestStatus += L"\r\n" + loaded.networkStatus;
        UpdateStatus(page);
        return false;
    }
    const bool verifiedPending = loaded.checkpoint.state == CheckpointState::Pending &&
        loaded.checkpoint.lastVerifiedOrdinal != 0; // 已核验前缀在当前序号范围内可以没有行。
    if (!loaded.evidence.identity || (!mixed && !verifiedPending &&
        !loaded.evidence.diagnostic.empty() && loaded.evidence.rows.empty())) {
        auto diagnostic = mixed ? loaded.mixedStatus : ReplayDiagnosticText(loaded.evidence);
        if (!loaded.networkStatus.empty()) diagnostic += L"\r\n" + loaded.networkStatus;
        ShowReadFailure(page, diagnostic);
        return false;
    }
    const bool commitsPreview = page.samplePreview && page.samplePreview->sample == loaded.sample;
    const bool restorePreviewSelection = commitsPreview && page.previewSelection.has_value();
    const auto* previousSelectionSnapshot = restorePreviewSelection ? page.samplePreview.get() : page.snapshot.get();
    const auto index = restorePreviewSelection ? page.previewSelection : page.historySelection;
    std::optional<std::size_t> selection; // 同一证据中的新行索引。
    if (previousSelectionSnapshot && index && *index < previousSelectionSnapshot->evidence.rows.size() &&
        previousSelectionSnapshot->path == loaded.path && previousSelectionSnapshot->sample == loaded.sample &&
        previousSelectionSnapshot->evidence.identity == loaded.evidence.identity &&
        previousSelectionSnapshot->callback.has_value() == loaded.callback.has_value() &&
        (!loaded.callback || previousSelectionSnapshot->callback->prefixSha256 == loaded.callback->prefixSha256)) {
        // 项目、采样、流身份一致后，使用真正所属段与归档序号找回原始记录。
        const auto& selected = previousSelectionSnapshot->evidence.rows[*index];
        const auto& rows = loaded.evidence.rows; // 新完成的证据快照。
        const auto found = std::find_if(rows.begin(), rows.end(), [&selected](const auto& row) {
            if (CoordinateOf(row) != CoordinateOf(selected)) return false;
            return selected.apiFamily.empty() || (row.apiFamily == selected.apiFamily &&
                row.apiClue == selected.apiClue && row.preview == selected.preview);
        });
        if (found != rows.end()) selection = static_cast<std::size_t>(found - rows.begin());
    }

    if (navigation) {
        const auto coordinate = navigation->visits.back().selection;
        // 显式最近窗口仍可保留同采样且仍在窗口内的真实选中行。
        if (!navigation->resumeFollow || coordinate) selection.reset();
        if (coordinate) {
            const auto& rows = loaded.evidence.rows;
            const auto found = std::find_if(rows.begin(), rows.end(), [&](const auto& row) {
                return CoordinateOf(row) == *coordinate;
            });
            if (found != rows.end()) selection = static_cast<std::size_t>(found - rows.begin());
        }
    }
    const bool sameWindowSample = page.snapshot && page.snapshot->sample == loaded.sample && page.snapshot->path == loaded.path;
    if (navigation) {
        page.windowVisits = navigation->visits;
        page.replayWindowPaused = !navigation->resumeFollow;
    } else if (!sameWindowSample || page.windowVisits.empty() || page.windowVisits.back().window != loaded.window) {
        page.windowVisits = {{loaded.window, std::nullopt}};
        page.replayWindowPaused = false;
    }

    auto previousPreview = commitsPreview ? std::exchange(page.samplePreview, {}) : std::shared_ptr<const Snapshot>{};
    if (previousPreview) page.previewSelection.reset();
    auto next = std::make_shared<const Snapshot>(std::move(loaded)); // 将发布的数据固化为共享值。
    auto previous = std::exchange(page.snapshot, std::move(next)); // 旧大快照交给后台释放。
    page.historySelection = selection;

    // 分别显示项目提交状态、诊断预览和独立段的扫描状态。
    const auto& result = page.snapshot->evidence;
    const auto& checkpoint = page.snapshot->checkpoint; // 最新段的检查点和后续归档状态。
    if (mixed) {
        page.snapshotStatus = L"多来源采样 · " + WideAscii(result.identity->sampleId) + L"\r\n" + page.snapshot->mixedStatus;
    } else if (page.snapshot->callback) {
        page.snapshotStatus = L"回调记录已确认 · 监控覆盖未知";
    } else if (auto status = DescribeReplayCheckpoint(checkpoint, result); !status.empty()) {
        page.snapshotStatus = std::move(status);
    } else if (checkpoint.state == CheckpointState::NotPublished) {
        page.snapshotStatus = L"采样没有完整结束，只显示已保存的数据";
        if (!result.diagnostic.empty()) page.snapshotStatus += L" · " + ReplayDiagnosticText(result);
    } else if (!result.diagnostic.empty()) {
        page.snapshotStatus = (result.diagnostic == "view.scanLimit" ? L"只显示了一部分：" : L"部分数据可读：") + ReplayDiagnosticText(result);
    } else {
        page.snapshotStatus = result.opaqueRequiredRecords ? L"已读取，有部分记录无法解析" : L"已读取全部数据";
    }
    if (!mixed) page.snapshotStatus += L" · 第 " + std::to_wstring(result.identity->ordinal) + L" 段 · " + WideAscii(result.identity->sampleId);
    page.requestStatus.clear();
    if (!page.liveView) {
        if (navigation && navigation->locate) {
            page.selectedCandidate.reset(); // 成功重新核验后，详情改由目标窗口的真实原行提供。
            page.selectedExecution.reset();
            page.selectedNativeHistory.reset();
            page.selectedFile.reset();
        }
        page.selected = page.historySelection;
        PresentResults(page, false);
        if (selection) SetListSelection(page, *selection, true);
        else if (page.list.rowCount()) ListView_EnsureVisible(page.list.hwnd(), 0, FALSE);
    } else {
        UpdateStatus(page);
    }
    if (previous) Ui::RetireBackgroundValue(previous);
    if (previousPreview) Ui::RetireBackgroundValue(previousPreview);
    return true;
}

// 在原异步任务提交冻结的文件或样本请求。新请求代次取代在途旧回执。
void Open(Page& page, std::wstring path, std::optional<ProjectReplayRequest> sample = std::nullopt, bool followPrefix = false,
    std::optional<WindowNavigation> navigation = {}) {
    if (navigation && navigation->locate) {
        path = navigation->locate->path;
        sample = navigation->locate->sample; // 重试不借用后来变化的目录/采样草稿。
    }
    if (path.empty() || page.retiring || page.catalogBusy) return;
    page.rawLocateStatus.clear();
    if (!followPrefix)
    {
        ++page.navigationRevision;
        page.showNewApiSample = false;
        page.currentApiView.reset(); // 用户明确打开历史，即使与owner同采样也不保留旧的自动导航意图。
        // 用户从目录或重读入口打开同一活动采样时也跟随三路；其它采样不受活动通知影响。
        page.replayPrefixAttempt = sample && SameLiveReplaySample(*sample, page.liveStatus) ?
            std::optional{PublishedReplayPrefixes(page.liveStatus)} : std::nullopt;
    }
    // 同一采样的完整回放可接续当前预览及其原始行，失败仍可回看。
    if (!sample || !page.samplePreview || page.samplePreview->sample != sample) ResetSamplePreview(page);
    page.previewRequest = sample;
    const auto* currentArchive = DisplayedArchive(page);
    if (!navigation && page.replayWindowPaused && currentArchive && currentArchive->path == path &&
        currentArchive->sample == sample) {
        navigation = WindowNavigation{page.windowVisits, false}; // 历史窗口重读也只在整次成功后发布。
        if (navigation->visits.empty() || navigation->visits.back().window != currentArchive->window) {
            navigation->visits = {{currentArchive->window, std::nullopt}};
        }
        auto& selection = navigation->visits.back().selection;
        selection.reset();
        if (page.historySelection && *page.historySelection < currentArchive->evidence.rows.size()) {
            selection = CoordinateOf(currentArchive->evidence.rows[*page.historySelection]);
        }
    }
    ReplayWindow window; // 普通同采样重读沿当前窗口；新采样从最近窗口开始。
    if (navigation) window = navigation->visits.back().window;
    else if (currentArchive && currentArchive->path == path && currentArchive->sample == sample) window = currentArchive->window;
    page.requestedWindows = navigation;
    page.windowReadError = false;
    page.requestPath = std::move(path);
    page.requestedSample = std::move(sample);
    ::EnableWindow(page.retry, TRUE);
    page.requestStatus = L"正在读取：" + page.requestPath;
    if (page.requestedSample) page.requestStatus += L"\r\n采样 ID：" + WideAscii(page.requestedSample->sampleId);
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    const auto canceled = page.readCanceled = std::make_shared<std::atomic_bool>(false);
    // 用户主动打开/翻页时在事件区显示读取遮罩和“取消读取”（lg1-24）；后台跟随最新数据时不打扰。
    if (page.readOverlay && !followPrefix)
    {
        Ui::OverlayProgress progress; // 遮罩上的进度说明。
        progress.stageName = navigation ? L"读取这一页的事件" : L"读取采样";
        progress.cancelCommandId = kCancelRead;
        progress.cancelText = L"取消读取";
        Ui::ShowLoadingOverlayProgress(page.readOverlay, progress);
        page.projectEmptyShown = false; // 遮罩内容已换成读取进度。
    }
    if (!navigation && (!followPrefix || !page.readSession))
    {
        page.readSession = CreateProjectReplayReadSession(); // 用户显式完整重读不复用旧成功前缀。
    }
    const auto readSession = navigation ? std::shared_ptr<ProjectReplayReadSession>{} : page.readSession;
    page.task->request([path = page.requestPath, request = page.requestedSample, canceled, window, readSession] {
            return Load(path, request, ProjectReplayMode::Explicit,
                [canceled] { return canceled->load(std::memory_order_acquire); }, window, readSession);
        },
        [&page, canceled, navigation](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (canceled->load(std::memory_order_acquire)) {
                UpdateStatus(page); // 被取消或被新请求替换：只恢复按钮资格，不发布结果。
                return;
            }
            if (page.readOverlay) Ui::SetLoadingOverlay(page.readOverlay, false);
            if (error || !loaded) {
                page.windowReadError = navigation.has_value();
                ShowReadFailure(page, L"读取过程中出现内部错误");
            } else {
                auto snapshot = std::get<Snapshot>(std::move(*loaded));
                if (snapshot.canceled) return;
                if (navigation && snapshot.windowReadFailed) {
                    page.windowReadError = true;
                    ShowReadFailure(page, L"这一页的数据还没有确认完整，请重试。\r\n" +
                        (snapshot.evidence.diagnostic.empty() ? std::wstring{} : ReplayDiagnosticText(snapshot.evidence)) +
                        L"\r\n" + snapshot.mixedStatus + L"\r\n" + snapshot.networkStatus);
                } else if (PublishSnapshot(page, std::move(snapshot), navigation)) {
                    page.requestedWindows.reset();
                } else if (navigation) {
                    page.windowReadError = true;
                }
            }
            UpdateStatus(page);
        });
    UpdateStatus(page);
}

// 仅明确激活窗口外原包调用；在原单读槽按目标lane上界回放，不插行、不清筛选。
void LocateArchivedRecord(Page& page, const EvidenceRecord& row) {
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || !archive) return;
    const auto refuse = [&](const wchar_t* reason) {
        page.rawLocateStatus = reason;
        UpdateStatus(page);
    };
    if (page.catalogBusy || !page.task || page.task->running()) {
        refuse(L"正在读取，读取完成后再定位这条事件。");
        return;
    }
    const auto lane = static_cast<std::size_t>(row.lane);
    if (page.samplePreview || !archive->sample || !archive->evidence.identity ||
        archive->path.empty() || archive->sample->manifestPath.empty() || archive->sample->descriptionHash.empty() ||
        archive->sample->projectId.empty() || archive->sample->sampleId.empty() ||
        archive->sample->projectId != archive->evidence.identity->projectId ||
        archive->sample->sampleId != archive->evidence.identity->sampleId ||
        !archive->checkpoint.lastVerifiedOrdinal || archive->checkpoint.state == CheckpointState::NotPublished ||
        archive->checkpoint.state == CheckpointState::NotChecked || !row.segmentOrdinal || !row.sequence ||
        lane >= archive->window.beforeSequence.size()) {
        refuse(L"这条事件所在的数据没有完整保存，只能查看详情，不能跳到它所在的页。");
        return;
    }
    WindowNavigation navigation{page.windowVisits, false};
    if (navigation.visits.empty() || navigation.visits.back().window != archive->window) {
        navigation.visits = {{archive->window, std::nullopt}};
    }
    auto& previousSelection = navigation.visits.back().selection;
    previousSelection.reset();
    if (page.selected && *page.selected < archive->evidence.rows.size()) {
        previousSelection = CoordinateOf(archive->evidence.rows[*page.selected]);
    }
    auto window = archive->window; // 其它lane仍使用各自当前上界，不能用目标序号跨来源比较。
    window.beforeSequence[lane] = row.sequence == (std::numeric_limits<std::uint64_t>::max)() ?
        std::nullopt : std::optional{row.sequence + 1}; // 最大序号没有后继，无上界即可包含它。
    const auto coordinate = CoordinateOf(row);
    navigation.visits.push_back({window, coordinate});
    navigation.locate = RawLocateRequest{archive->path, *archive->sample, *archive->evidence.identity, coordinate};
    page.replayWindowPaused = true; // 冻结请求后即暂停视图续读，失败/取消不让活动进度抢旧窗。
    const auto path = archive->path;
    const auto sample = *archive->sample;
    Open(page, path, sample, false, std::move(navigation));
}

// 导航入口：行为分析事件表 → 历史结果页 → 原动作换行布局。
// 使用未筛选原行构造来源上界，筛选草稿及时间选区仍由原页面按同sample续持。
void NavigateWindow(Page& page, int command) {
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || page.catalogBusy || page.task->running() || !archive ||
        (!archive->sample && (!archive->evidence.identity || archive->windowReadFailed)) ||
        page.samplePreview) return;
    WindowNavigation navigation{page.windowVisits, command == kLatestWindow};
    if (navigation.visits.empty() || navigation.visits.back().window != archive->window) {
        navigation.visits = {{archive->window, std::nullopt}};
    }
    navigation.visits.back().selection.reset();
    if (page.selected && *page.selected < archive->evidence.rows.size()) {
        navigation.visits.back().selection = CoordinateOf(archive->evidence.rows[*page.selected]);
    }
    if (command == kPreviousWindow) {
        if (!archive->windowRows.HasEarlier(archive->evidence.rows)) return;
        navigation.visits.push_back({archive->windowRows.Earlier(archive->window, archive->evidence.rows), std::nullopt});
    } else if (command == kNextWindow) {
        if (navigation.visits.size() < 2) return;
        navigation.visits.pop_back();
    } else {
        navigation.visits = {{ReplayWindow{}, std::nullopt}};
    }
    page.replayWindowPaused = true; // 请求一经发出即停视图跟随；失败也不允许迟到进度抢走旧窗口。
    const auto path = archive->path; // 独立段保留真实文件路径，项目仍由冻结sample请求核验。
    const auto sample = archive->sample; // 可选项目身份；独立段不伪造项目checkpoint。
    Open(page, path, sample, false, std::move(navigation));
}

void OpenCatalog(Page& page, std::wstring path, bool create = false, std::optional<ProjectReplayRequest> replay = {},
    bool preserveView = false) {
    if (path.empty() || page.retiring || page.catalogBusy) return;
    if (!preserveView) {
        ++page.navigationRevision;
        page.showNewApiSample = false;
        page.currentApiView.reset();
        page.requestedWindows.reset();
        page.windowReadError = false;
    }
    const auto navigation = page.navigationRevision;
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    page.catalogBusy = true;
    if (!preserveView && !page.samplePreview) page.previewRequest.reset();
    if (!preserveView) {
        page.requestPath = create ? (std::filesystem::path(path) / L"project.ksaproj").wstring() : path;
        page.requestedSample.reset();
    }
    page.requestStatus = (create ? L"正在新建项目：" : L"正在读取项目：") + page.requestPath;
    // 读取项目期间事件区显示遮罩（lg1-24）；项目读取很快，不提供取消。
    if (page.readOverlay && !preserveView)
    {
        Ui::SetLoadingOverlay(page.readOverlay, true, create ? L"正在新建项目…" : L"正在读取项目…");
        page.projectEmptyShown = false; // 遮罩内容已换成读取提示，空态逻辑不要把它隐藏。
    }
    UpdateProjectControls(page);
    UpdateStatus(page);
    // failurePath：失败时报告的位置（新建时是所选文件夹，打开时是项目文件）。
    auto failurePath = path;
    page.task->request([path = std::move(path), create]() -> LoadResult {
            return create ? CreateProjectReplayCatalog(path) : ReadProjectReplayCatalog(path);
        }, [&page, create, preserveView, navigation, failurePath = std::move(failurePath), replay = std::move(replay)](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (page.readOverlay) Ui::SetLoadingOverlay(page.readOverlay, false);
            if (error || !loaded) {
                page.catalogBusy = false;
                UpdateProjectControls(page);
                ProjectFailureDescription failure; // 后台任务异常时的失败描述。
                failure.summary = create ? L"新建项目时出现内部错误" : L"读取项目时出现内部错误";
                failure.advice = L"重试；仍然失败时请重新选择项目";
                failure.canRetry = true;
                ShowCatalogFailure(page, failure, failurePath, create);
                return;
            }
            PresentCatalog(page, std::get<ProjectReplayCatalog>(std::move(*loaded)), create, preserveView);
            if (!replay || page.retiring || navigation != page.navigationRevision) return;
            const auto found = std::find_if(page.choices.begin(), page.choices.end(), [&](const auto& choice) { return choice.request == *replay; });
            if (found != page.choices.end()) {
                ::SendMessageW(page.sampleChoice, CB_SETCURSEL, static_cast<WPARAM>(found - page.choices.begin()), 0);
                UpdateProjectControls(page);
            }
            Open(page, replay->manifestPath, *replay); // 回放层再次核对样本及散列。
        });
}

void RefreshProjectAfterScan(Page& page) {
    if (!page.catalogRefreshPending || page.liveView || page.catalogBusy || page.retiring || !page.project ||
        page.task->running()) return;
    page.catalogRefreshPending = false;
    OpenCatalog(page, page.project->manifestPath, false, {}, true); // 只刷新目录，不清除原回放请求及后续前缀资格。
}

// 默认筛选工程清单，独立段通过诊断筛选打开。
void Browse(Page& page) {
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = L"行为分析项目\0project.ksaproj\0单个采样数据文件（排查用）\0*.ksaseg\0";
    dialog.nFilterIndex = 1;
    dialog.lpstrTitle = L"打开行为分析项目";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetOpenFileNameW(&dialog)) {
        if (IsProjectReplayManifest(path.data())) OpenCatalog(page, path.data());
        else Open(page, path.data());
    }
    else if (const DWORD error = ::CommDlgExtendedError()) {
        ReportResult(page, Ui::MessageLevel::Error, L"无法打开文件选择窗口（错误 " + std::to_wstring(error) + L"）");
    }
}

void BrowseNewProject(Page& page) {
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrTitle = L"新建行为分析项目（输入新文件夹名称）";
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetSaveFileNameW(&dialog)) OpenCatalog(page, path.data(), true);
    else if (const DWORD error = ::CommDlgExtendedError()) {
        ReportResult(page, Ui::MessageLevel::Error, L"无法打开文件夹选择窗口（错误 " + std::to_wstring(error) + L"）");
    }
}

// 消息条“重试”：最近失败的是项目打开/新建就按同一路径重试，否则重新读取上次请求的采样。
// 调用：RetryFailedRequest(page)；无返回值。
void RetryFailedRequest(Page& page)
{
    if (page.retiring || page.catalogBusy) return;
    if (page.lastFailureIsCatalog && !page.failedCatalogPath.empty())
    {
        OpenCatalog(page, page.failedCatalogPath, page.failedCatalogCreate);
        return;
    }
    if (page.requestPath.empty()) return;
    if (!page.requestedSample && IsProjectReplayManifest(page.requestPath)) OpenCatalog(page, page.requestPath);
    else Open(page, page.requestPath, page.requestedSample, false, page.requestedWindows);
}

// 遮罩上的“取消读取”：通知后台读取停止，保留上次的结果。
// 调用：CancelRead(page)；无返回值。
void CancelRead(Page& page)
{
    if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
    if (page.readOverlay) Ui::SetLoadingOverlay(page.readOverlay, false);
    page.requestedWindows.reset();
    page.requestStatus = DisplayedArchive(page) ? L"已取消读取，仍显示上次的结果。" : L"已取消读取。";
    ReportResult(page, Ui::MessageLevel::Info, page.requestStatus);
    UpdateStatus(page);
}

// 命中详情/菜单“在行为规则中查看”：切到“行为规则”页签并选中该规则（lg1-7）。
// 调用：ShowRuleInRulesPage(page, ruleId)；入参 ruleId：规则 ID（UTF-8）。失败时在消息条说明原因。
void ShowRuleInRulesPage(Page& page, const std::string& ruleId)
{
    if (ruleId.empty()) return;
    const bool activated = ActivateBehaviorAnalysisTab(page.hwnd, kBehaviorAnalysisTabRules); // 是否已切到规则页。
    const HWND rules = activated ? BehaviorAnalysisTabPage(page.hwnd, kBehaviorAnalysisTabRules, true) : nullptr;
    if (!rules || !ShowBehaviorAnalysisRule(rules, ruleId))
    {
        ReportResult(page, Ui::MessageLevel::Warning, L"在行为规则页找不到规则 " + Utf8ToWide(ruleId) + L"，规则库可能已更换。");
    }
}

void BrowseApi(Page& page) {
    const bool launched = LaunchApiMode(page); // 两个独立草稿只有对应来源可被选择器替换。
    std::vector<wchar_t> path(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = page.targetPopup ? page.targetPopup : ::GetAncestor(page.hwnd, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = launched ? L"程序 (*.exe)\0*.exe\0" : L"API JSONL\0*.jsonl\0";
    dialog.lpstrTitle = launched ? L"选择要启动的 64 位程序" : L"选择要跟随的 API 记录文件（JSONL）";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (::GetOpenFileNameW(&dialog)) {
        ::SetWindowTextW(launched ? page.apiExecutable : page.apiPath, path.data());
        page.liveInputError.clear();
    } else if (const DWORD error = ::CommDlgExtendedError()) {
        page.liveInputError = L"无法打开文件选择窗口（错误 " + std::to_wstring(error) + L"）";
    }
    UpdateStatus(page);
}

const ProjectReplayRequest* SelectedSample(const Page& page) {
    const auto selected = ::SendMessageW(page.sampleChoice, CB_GETCURSEL, 0, 0); // 草稿中的采样索引。
    if (selected < 0 || static_cast<std::size_t>(selected) >= page.choices.size()) return nullptr;
    return &page.choices[static_cast<std::size_t>(selected)].request;
}

void PreviewSelectedSample(Page& page) {
    if (page.liveView || page.retiring || page.catalogBusy || page.choices.empty()) return;
    const auto* selected = SelectedSample(page);
    ::EnableWindow(page.replaySample, selected != nullptr);
    if (selected && page.previewRequest == *selected) return;
    ++page.navigationRevision;
    page.showNewApiSample = false;
    page.currentApiView.reset();
    page.requestedWindows.reset();
    page.windowReadError = false;
    ResetSamplePreview(page);
    if (!selected) {
        page.requestStatus = L"选择采样即可预览。";
        UpdateStatus(page);
        return;
    }

    const auto request = *selected;
    page.previewRequest = request;
    page.requestStatus = L"正在预览采样 · " + WideAscii(request.sampleId);
    UpdateStatus(page);
    const auto canceled = page.readCanceled = std::make_shared<std::atomic_bool>(false);
    page.task->request([request, canceled] {
            return Load(request.manifestPath, request, ProjectReplayMode::SelectionPreview,
                [canceled] { return canceled->load(std::memory_order_acquire); });
        },
        [&page, request, canceled](std::uint64_t, std::optional<LoadResult>&& loaded, std::exception_ptr error) {
            if (canceled->load(std::memory_order_acquire) || page.retiring || page.previewRequest != request) return;
            auto* preview = !error && loaded ? std::get_if<Snapshot>(&*loaded) : nullptr;
            if (preview && preview->canceled) return;
            const auto sample = WideAscii(request.sampleId);
            const bool mixed = preview && !preview->mixedStatus.empty();
            const bool passiveApi = preview && !mixed && preview->checkpoint.kind == ReplayCheckpointKind::PassiveApi;
            if (preview && preview->evidence.diagnostic == "replaySelectionLimit") {
                page.requestStatus = L"采样 " + sample + L" 太大，无法快速预览，请点“查看采样”。";
            } else if (passiveApi && preview->checkpoint.state == CheckpointState::NotPublished) {
                page.requestStatus = std::wstring(kLegacyApiFollowStatus) + L" · " + sample;
            } else if (preview && !mixed && preview->checkpoint.state == CheckpointState::Pending) {
                page.requestStatus = L"采样 " + sample + (passiveApi ? L" 的 API 记录还在保存，可以点“查看采样”重试。" :
                    L" 的第一批数据还在保存，可以点“查看采样”重试。");
            } else if (!preview || !preview->evidence.identity ||
                (!mixed && !preview->evidence.diagnostic.empty() && preview->evidence.rows.empty())) {
                page.requestStatus = L"无法预览采样 " + sample;
                if (!preview || preview->evidence.diagnostic != kUnsupportedRawSource) {
                    page.requestStatus += L"，可以点“查看采样”重试。";
                }
                if (preview) page.requestStatus += mixed ? L"\r\n" + preview->mixedStatus : L" · " + ReplayDiagnosticText(preview->evidence);
            } else {
                page.requestStatus = L"快速预览 · " + sample;
                if (mixed) {
                    page.requestStatus += L" · 多来源\r\n" + preview->mixedStatus;
                } else if (preview->callback) {
                    page.requestStatus += L" · 回调记录已确认 · 监控覆盖未知";
                } else {
                    page.requestStatus += DescribeReplayPreview(preview->checkpoint, preview->evidence);
                }
                page.samplePreview = std::make_shared<const Snapshot>(std::move(*preview));
                if (!page.liveView) {
                    page.selected = page.previewSelection;
                    PresentResults(page);
                    if (page.list.rowCount()) ListView_EnsureVisible(page.list.hwnd(), 0, FALSE);
                    return;
                }
            }
            if (preview && !preview->networkStatus.empty()) page.requestStatus += L"\r\n" + preview->networkStatus;
            UpdateStatus(page);
        });
}

void ReplaySelectedSample(Page& page) {
    if (const auto* selected = SelectedSample(page)) {
        const auto request = *selected;
        Open(page, request.manifestPath, request);
    }
}

bool CanReplayApi(const Page& page) {
    const auto& status = page.liveStatus;
    return status.api && (!status.active || status.capture.verifiedSegments || status.api->networkPublishedOrdinal ||
        status.api->etwPublishedOrdinal || status.api->filePublishedOrdinal) && page.project && !status.capture.sampleId.empty() &&
        !status.api->sampleDescriptionHash.empty() && status.api->manifestPath == page.project->manifestPath &&
        status.capture.projectId == page.project->projectId;
}

// 沿用现有活动显示节拍和单个后台读取槽；任一路独立提交都可触发同采样回放。
void RefreshCommittedApiPrefix(Page& page) {
    if (page.replayWindowPaused || !page.requestedSample || !CanReplayApi(page) || page.liveView || page.retiring ||
        page.catalogBusy || page.task->running() || !::IsWindowVisible(page.hwnd) ||
        page.previewRequest != page.requestedSample) return;
    const auto& request = *page.requestedSample; // 由用户明确打开的当前回放。
    const auto& live = page.liveStatus; // 现有显示节拍已从采集所有者取到的只读回执。
    if (!SameLiveReplaySample(request, live)) return;
    // 用户可能在首条活动回执提供sample身份之前已打开该采样，身份到达后才允许跟随。
    if (!page.replayPrefixAttempt) page.replayPrefixAttempt.emplace();
    auto& attempted = *page.replayPrefixAttempt;
    if (page.snapshot && page.snapshot->sample == page.requestedSample)
    {
        // 在途读取可能已经包含较新的提交，按实际核验水位跳过随后到达的同版本通知。
        attempted.api = (std::max)(attempted.api, page.snapshot->checkpoint.lastVerifiedOrdinal);
        attempted.etw = (std::max)(attempted.etw, page.snapshot->etwVerifiedOrdinal);
        attempted.network = (std::max)(attempted.network, page.snapshot->networkVerifiedOrdinal);
    }
    const auto published = PublishedReplayPrefixes(live);
    if (published.api <= attempted.api && published.etw <= attempted.etw && published.network <= attempted.network &&
        published.files <= attempted.files) return;
    // 先记录尝试，再排入原读取槽；坏段不会因后续无变化活动通知无限重读。
    attempted.api = (std::max)(attempted.api, published.api);
    attempted.etw = (std::max)(attempted.etw, published.etw);
    attempted.network = (std::max)(attempted.network, published.network);
    attempted.files = (std::max)(attempted.files, published.files);
    Open(page, request.manifestPath, request, true);
}

void UpdateLiveMode(Page& page) {
    const auto startMode = static_cast<int>(::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0));
    if (page.displayedStartMode != startMode)
    {
        if (page.displayedStartMode == 2) page.attachProcessDraft = {WindowText(page.apiPid), page.processIdentity};
        if (page.displayedStartMode == 5) page.shellcodeProcessDraft = {WindowText(page.apiPid), page.processIdentity};
        if (startMode == 2 || startMode == 5)
        {
            const auto& draft = startMode == 2 ? page.attachProcessDraft : page.shellcodeProcessDraft;
            page.updatingProcessChoices = true;
            ::SetWindowTextW(page.apiPid, draft.text.c_str());
            page.processIdentity = draft.identity;
            page.updatingProcessChoices = false;
        }
        page.displayedStartMode = startMode;
    }
    // 共用三个原生复选框，但PE与PowerShell草稿分别保存；只在模式改变时装载。
    const bool nextPowerShell = PowerShellLaunchMode(page);
    if (page.showingPowerShell != nextPowerShell)
    {
        auto& previous = page.showingPowerShell ? page.powerShellDraft : page.peDraft;
        previous = {Checked(page.apiAdministrator), Checked(page.apiExplorerParent), Checked(page.apiHoldAtStart)};
        const auto& next = nextPowerShell ? page.powerShellDraft : page.peDraft;
        ::SendMessageW(page.apiAdministrator, BM_SETCHECK, next.administrator ? BST_CHECKED : BST_UNCHECKED, 0);
        ::SendMessageW(page.apiExplorerParent, BM_SETCHECK, next.explorerParent ? BST_CHECKED : BST_UNCHECKED, 0);
        ::SendMessageW(page.apiHoldAtStart, BM_SETCHECK, next.hold ? BST_CHECKED : BST_UNCHECKED, 0);
        page.showingPowerShell = nextPowerShell;
    }
    const bool api = ApiMode(page);
    const bool file = api && !LiveApiMode(page);
    const bool targetForm = page.liveView || page.targetPopup;
    for (const auto control : {page.livePauseAll, page.liveResumeTransfer})
    {
        ::ShowWindow(control, page.liveView && api && !file ? SW_SHOW : SW_HIDE);
    }
    ::ShowWindow(::GetParent(page.apiParameters.Body()), targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.livePid, page.liveProvider}) ::ShowWindow(control, page.liveView && !api ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.apiSource, page.liveView && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiPid, page.apiCreation, page.apiPidLabel, page.apiCreationLabel})
    {
        ::ShowWindow(control, page.liveView && api && !LaunchApiMode(page) ? SW_SHOW : SW_HIDE);
    }
    const bool process = targetForm && api && (startMode == 2 || startMode == 5);
    for (const auto control : {page.apiPid, page.apiPidLabel, page.processRefresh})
    {
        ::ShowWindow(control, process ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiCreation, page.apiCreationLabel, page.apiSource}) ::ShowWindow(control, SW_HIDE);
    for (const auto control : page.startModes) ::ShowWindow(control, targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.shellcodeLabel, page.shellcode, page.wholeProcess})
    {
        ::ShowWindow(control, process && startMode == 5 ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.tidLabel, page.existingTid})
    {
        ::ShowWindow(control, targetForm && api && startMode == 6 ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiExecutable, page.apiExecutableBrowse, page.apiExecutableLabel})
    {
        ::ShowWindow(control, targetForm && api && LaunchApiMode(page) && !PowerShellLaunchMode(page) ? SW_SHOW : SW_HIDE);
    }
    const bool launched = targetForm && api && LaunchApiMode(page);
    const bool powershell = launched && PowerShellLaunchMode(page);
    for (const auto control : {page.apiArguments, page.apiArgumentText})
    {
        ::ShowWindow(control, launched && !powershell ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart})
    {
        ::ShowWindow(control, launched ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiPowerShellLabel, page.apiPowerShellCommand})
    {
        ::ShowWindow(control, powershell ? SW_SHOW : SW_HIDE);
    }
    ::ShowWindow(page.autoTransfer, !page.targetPopup && page.liveView && api && LiveApiMode(page) ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiSession, page.apiBrowse, page.apiPath}) ::ShowWindow(control, page.liveView && file ? SW_SHOW : SW_HIDE);
    ::ShowWindow(page.apiSourceLabel, targetForm && api ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiNetworkTrafficLabel, page.apiNetworkTraffic, page.apiCaptureAgentEtw})
    {
        ::ShowWindow(control, !page.targetPopup && page.liveView && api ? SW_SHOW : SW_HIDE);
    }
    for (const auto control : {page.apiSessionLabel, page.apiPathLabel}) ::ShowWindow(control, page.liveView && file ? SW_SHOW : SW_HIDE);
    for (const auto control : {page.apiDurationLabel, page.apiDuration}) {
        ::ShowWindow(control, !page.targetPopup && page.liveView && api && !file ? SW_SHOW : SW_HIDE);
    }
    ::SendMessageW(page.apiPid, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(file ? L"文件里记录的 PID" : L"输入进程名或 PID"));
    ::ShowWindow(page.liveApi, page.liveView ? SW_SHOW : SW_HIDE);
    for (const auto source : {page.apiOnly, page.etwOnly, page.networkOnly}) ::ShowWindow(source, SW_SHOWNA);
    ::EnableWindow(page.filter, TRUE);
    ::SetWindowTextW(page.liveStart, file ? L"开始跟随文件" : L"开始监控");
    ::SetWindowTextW(page.liveFollow, api || (!page.liveView && page.liveStatus.api) ?
        (page.liveStatus.active ? L"返回当前采样" : L"返回最近采样") : page.followLive ? L"暂停刷新" : L"恢复刷新");
}

void UpdateLiveControls(Page& page) {
    const bool busy = page.liveStatus.active;
    const bool retry = page.liveStatus.cleanupPending;
    const bool apiControl = page.live.ApiControlAvailable(); // 原状态源同步核对Agent、目标准入及停止意图。
    const auto enable = [&](HWND control, bool enabled) {
        if (enabled != static_cast<bool>(::IsWindowEnabled(control))) {
            if (!enabled && ::GetFocus() == control) ::SetFocus(CurrentViewButton(page)); // 焦点交给当前视图入口。
            ::EnableWindow(control, enabled);
        }
    };
    const auto targets = page.live.ReadApiTargets(); // 同次按钮投影共用一份目标快照，迭代器不跨临时容器。
    const bool unresolvedTarget = std::any_of(targets.begin(), targets.end(), [](const auto& target)
    {
        return !target.cleanupComplete && (target.error || !target.active ||
            target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending);
    }); // 失败目标仍由原worker清退；按钮与真正提交均等待其clean。
    enable(page.liveStart, !page.retiring && !page.apiConfirming && !page.preparingTarget && !unresolvedTarget &&
        !page.filterEdits->running() && page.project.has_value() && ((!busy && page.live.Ready()) ||
        (apiControl && DisplayedApiSession(page) && !page.liveStopRequested)));
    const bool displayedSession = DisplayedApiSession(page); // 历史另一sample不借当前活动会话控制。
    enable(page.liveStop, (busy || retry) && !page.retiring && (!page.liveStopRequested || retry)); // 停止当前worker请求，未登记sample或仅剩清退责任也保留入口。
    const auto& api = page.liveStatus.api;
    const bool canControl = apiControl && api && displayedSession && !page.liveStopRequested;
    enable(page.livePauseAll, canControl && !api->pauseRequested);
    const bool heldTarget = std::any_of(targets.begin(), targets.end(), [](const auto& target) {
        return CanContinueApiTarget(target);
    });
    enable(page.liveResumeTransfer, canControl && (api->pauseRequested || heldTarget));
    enable(page.liveFollow, ApiMode(page) || (!page.liveView && page.liveStatus.api) ?
        !page.retiring && !page.catalogBusy && HasCurrentApiSession(page) : busy || page.liveProjection.has_value());
    if (page.liveStatus.api && (ApiMode(page) || !page.liveView))
        ::SetWindowTextW(page.liveFollow, busy ? L"返回当前采样" : L"返回最近采样");
    for (const auto control : {page.liveApi, page.apiSource, page.apiPid, page.apiSession, page.apiCreation, page.apiBrowse, page.apiDuration}) enable(control, !busy && !page.retiring);
    enable(page.apiExecutableBrowse, !busy && !page.retiring); // 运行期间冻结EXE选择，已有草稿不被实际PID改写。
    for (const auto control : {page.apiArguments, page.apiAdministrator, page.apiExplorerParent,
        page.apiHoldAtStart, page.apiPowerShellCommand})
    {
        enable(control, !busy && !page.retiring);
    }
    enable(page.apiArgumentText, !busy && !page.retiring && Checked(page.apiArguments));
    const bool editTarget = !page.retiring && !page.preparingTarget && !page.apiConfirming;
    for (const auto control : {page.apiPid, page.processRefresh, page.apiExecutableBrowse, page.apiArguments,
        page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart, page.apiPowerShellCommand,
        page.shellcode, page.wholeProcess, page.existingTid}) enable(control, editTarget);
    for (const auto mode : page.startModes) enable(mode, editTarget);
    enable(page.apiArgumentText, editTarget && Checked(page.apiArguments));
    ::SetWindowTextW(page.liveStart, ApiMode(page) ? (busy ? L"添加目标…" : L"开始监控") : L"开始监控");
    enable(page.autoTransfer, !busy && !page.retiring);
    enable(page.apiNetworkTraffic, ApiMode(page) && LiveApiMode(page) && !busy && !page.retiring);
    enable(page.apiCaptureAgentEtw, ApiMode(page) && LiveApiMode(page) && !busy && !page.retiring); // 不清除禁用草稿。
    const wchar_t* stopText = retry ? L"重试收尾" : L"停止监控";
    wchar_t current[32]{};
    ::GetWindowTextW(page.liveStop, current, static_cast<int>(std::size(current)));
    if (std::wstring_view(current) != stopText) ::SetWindowTextW(page.liveStop, stopText);
    const bool canAdd = canControl && !page.preparingTarget && !page.filterEdits->running() && page.project &&
        page.project->manifestPath == api->manifestPath && page.project->projectId == page.liveStatus.capture.projectId;
    if (page.targetSubmit) {
        enable(page.targetSubmit, canAdd && page.targetGeneration == page.live.Generation() &&
            page.targetSample == page.liveStatus.capture.sampleId);
        const std::wstring latest = targets.empty() ? L"沿用本次监控的筛选设置；选择目标后点“添加目标”，会先确认。" : TargetStatusText(targets.back(), page.liveStatus.active);
        const auto text = L"采样 " + WideAscii(page.targetSample) + L"\r\n" +
            (page.preparingTarget ? std::wstring(L"正在确认目标…") : !page.liveInputError.empty() ? page.liveInputError : latest);
        if (WindowText(page.targetStatus) != text) ::SetWindowTextW(page.targetStatus, text.c_str());
    }
    if (page.targetSource && page.workspace && page.workspace->controlPort) {
        LightNativeControlState state;
        const auto* archive = DisplayedArchive(page); // 选择切换通知原工具条重读资格，不新增刷新任务。
        state.sampleId = !page.liveView && archive && archive->sample ? archive->sample->sampleId : std::string{};
        state.enabled[static_cast<std::size_t>(LightNativeControlAction::AddTarget)] = canAdd;
        state.scope = canControl ? L"当前采样 " + WideAscii(page.liveStatus.capture.sampleId) : L"需要当前项目中正在进行的监控才能添加目标。";
        if (!targets.empty()) state.scope += L"\r\n" + TargetStatusText(targets.back(), page.liveStatus.active);
        PublishSelectedThreadControls(page, state); // 只读所选线程事实，不在周期刷新中Query。
        page.workspace->controlPort->Publish(page.targetSource, std::move(state));
        page.workspace->controlPort->NotifyExecutionChanged(); // 复用原采集状态刷新；隐藏断点页也能更新完整entry及原请求终态。
    }
    RefreshActionReasons(page); // 开始、停止、暂停等按钮资格刚更新，同步灰显原因与开始按钮状态行（lg1-25）。
}

void SubmitStartDraft(Page& page);
LRESULT CALLBACK NavigateControls(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data);

// 借出并归还唯一参数视口；关闭仅保留草稿，不取消原worker已经受理的请求。
void CloseTargetPopup(Page& page) {
    const HWND popup = std::exchange(page.targetPopup, nullptr);
    if (!popup) return;
    ::SetParent(::GetParent(page.apiParameters.Body()), page.hwnd);
    page.targetSubmit = page.targetClose = page.targetStatus = nullptr;
    ::DestroyWindow(popup);
    UpdateLiveMode(page);
    Layout(page);
}

LRESULT CALLBACK TargetPopupProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = static_cast<Page*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
        page->targetPopup = hwnd;
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE:
        page->targetSubmit = Ui::CreateButton(hwnd, IDOK, L"添加目标…", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        page->targetClose = Ui::CreateButton(hwnd, IDCANCEL, L"关闭", 0, 0, 1, 1);
        page->targetStatus = Ui::CreateText(hwnd, 0, L"", 0, 0, 1, 1);
        ::SetWindowSubclass(page->targetSubmit, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(page));
        ::SetWindowSubclass(page->targetClose, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(page));
        ::SetParent(::GetParent(page->apiParameters.Body()), hwnd);
        UpdateLiveMode(*page);
        UpdateLiveControls(*page);
        Layout(*page);
        return 0;
    case WM_SIZE: Layout(*page); return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK && HIWORD(wp) == BN_CLICKED) { SubmitStartDraft(*page); UpdateLiveControls(*page); return 0; }
        if (LOWORD(wp) == IDCANCEL) { CloseTargetPopup(*page); return 0; }
        return ::SendMessageW(page->hwnd, message, wp, lp);
    case WM_DRAWITEM: Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: return ::SendMessageW(page->hwnd, message, wp, lp);
    case WM_CLOSE: CloseTargetPopup(*page); return 0;
    case WM_DESTROY:
        if (page->targetPopup == hwnd) {
            page->targetPopup = nullptr;
            ::SetParent(::GetParent(page->apiParameters.Body()), page->hwnd);
            page->targetSubmit = page->targetClose = page->targetStatus = nullptr;
            UpdateLiveMode(*page);
            Layout(*page);
        }
        return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {Scale(320), Scale(300)};
        return 0;
    case WM_ERASEBKGND: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_NCDESTROY: ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

void OpenTargetPopup(Page& page) {
    if (page.targetPopup) { ::ShowWindow(page.targetPopup, SW_SHOWNORMAL); ::SetForegroundWindow(page.targetPopup); return; }
    const auto live = page.live.ReadStatus();
    if (page.retiring || !page.live.ApiControlAvailable() || !DisplayedApiSession(page) || !page.project ||
        !live.api || live.api->manifestPath != page.project->manifestPath ||
        live.capture.projectId != page.project->projectId || page.liveStopRequested) return;
    WNDCLASSW wc{};
    wc.lpfnWndProc = TargetPopupProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisAddTarget";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;
    page.targetGeneration = page.live.Generation();
    page.targetSample = live.capture.sampleId;
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int width = (std::min)(Scale(600), static_cast<int>(work.right - work.left));
    const int height = (std::min)(Scale(720), static_cast<int>(work.bottom - work.top));
    ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, wc.lpszClassName, L"添加目标到当前采样",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, work.left + (work.right - work.left - width) / 2,
        work.top + (work.bottom - work.top - height) / 2, width, height,
        ::GetAncestor(page.hwnd, GA_ROOT), nullptr, wc.hInstance, &page);
}

void SetLiveFollow(Page& page, bool enabled) {
    page.followLive = enabled;
    if (!ApiMode(page)) ::SetWindowTextW(page.liveFollow, enabled ? L"暂停刷新" : L"恢复刷新");
}

void ReplayLiveApi(Page& page);

void RefreshLive(Page& page) {
    const bool wasActive = page.liveStatus.active;
    const bool hadReturn = HasCurrentApiSession(page);
    const bool hadArchiveControls = ActiveApiArchive(page);
    page.liveStatus = page.live.ReadStatus();
    if (page.showNewApiSample && !page.liveStatus.active && !HasCurrentApiSession(page))
        page.showNewApiSample = false; // 启动失败且没有真实sample时保留本轮失败，不无限等待或回退旧采样。
    if (page.showNewApiSample && (page.liveView || page.currentApiView == page.live.Generation()) && !page.retiring && !page.catalogBusy &&
        ::IsWindowVisible(page.hwnd) && CanReplayApi(page))
    {
        page.showNewApiSample = false;
        ReplayLiveApi(page);
    }
    RefreshCommittedApiPrefix(page);
    if (page.liveView && !ApiMode(page) && page.followLive && ::IsWindowVisible(page.hwnd)) {
        if (auto next = page.live.TakeProjection()) {
            const auto generation = page.live.Generation(); // 只发布仍属于本轮控制器与视图的显示值。
            const auto navigation = page.navigationRevision;
            // 共享任务会拷贝工作闭包；传冻结值的所有权而不是在界面线程深拷贝完整记录。
            auto source = std::make_shared<NativeLiveProjection>(std::move(*next));
            page.eventRowsTask->request([source = std::move(source)] {
                auto projection = std::move(*source); // 单个在途任务只消费一次这份冻结值。
                const RecordedProcessNames processNames(projection.evidence); // 只整理原会话已交付的值，不改采集会话。
                processNames.apply(projection.evidence);
                LiveEventPresentation result; // 在单个只读任务里准备两种语言，UI不重建全量字符串。
                if (projection.presentation)
                {
                    result.english = ProjectMonitorEventRows(projection.evidence, projection, *projection.presentation, false);
                    projection.presentation = ProjectMonitorEventRows(projection.evidence, projection,
                        *projection.presentation, true);
                }
                result.projection = std::move(projection);
                return result; // 纯显示适配，不读现场或重新执行规则。
            }, [&page, generation, navigation](std::uint64_t, std::optional<LiveEventPresentation>&& projected, std::exception_ptr error) {
                if (page.retiring || !page.liveView || !page.followLive || ApiMode(page) ||
                    generation != page.live.Generation() || navigation != page.navigationRevision) return;
                if (error || !projected)
                {
                    page.failedEventRowsGeneration = generation;
                    UpdateStatus(page);
                    return;
                }
                page.failedEventRowsGeneration.reset();
                std::optional<RawCoordinate> selectedCoordinate; // 回调发布前取当前选择，不覆盖用户在途操作。
                if (const auto* selected = SelectedRecord(page); selected && page.liveProjection &&
                    page.liveProjection->evidence.identity == projected->projection.evidence.identity)
                {
                    selectedCoordinate = CoordinateOf(*selected);
                }
                page.livePresentationEnglish = std::move(projected->english);
                page.liveProjection = std::move(projected->projection);
                page.selected.reset();
                if (selectedCoordinate)
                {
                    const auto& rows = page.liveProjection->evidence.rows;
                    const auto found = std::find_if(rows.begin(), rows.end(), [&](const EvidenceRecord& row) {
                        return CoordinateOf(row) == *selectedCoordinate;
                    });
                    if (found != rows.end()) page.selected = static_cast<std::size_t>(found - rows.begin());
                }
                page.liveSelection = page.selected;
                PresentResults(page, true);
            });
        }
        // Ask after consuming so at most one full projection is prepared per display tick.
        if (!page.retiring && page.liveStatus.active) page.live.RequestProjection();
    }
    if (!page.liveStatus.active) {
        page.liveStopRequested = false;
        ::KillTimer(page.hwnd, kLiveDisplayTimer);
        const auto& capture = page.liveStatus.capture;
        if (wasActive && page.project && capture.projectId == page.project->projectId && !capture.sampleId.empty() &&
            (!page.liveStatus.api || page.liveStatus.api->manifestPath == page.project->manifestPath)) {
            page.catalogRefreshPending = true;
        }
        RefreshProjectAfterScan(page);
    }
    if (::IsWindowVisible(page.hwnd)) {
        if (wasActive != page.liveStatus.active || hadReturn != HasCurrentApiSession(page) ||
            hadArchiveControls != ActiveApiArchive(page)) Layout(page);
        UpdateLiveControls(page);
        UpdateStatus(page);
        if (page.liveView && ApiMode(page)) UpdateDetails(page);
    } else if (page.workspace && page.workspace->controlPort) {
        page.workspace->controlPort->NotifyExecutionChanged(); // 原采集页隐藏后仍沿既有状态刷新发布；不为编辑器另设timer。
    }
}

// ToggleView 在“监控设置”和“查看采样”两个视图之间切换（默认参数写在 BehaviorAnalysisPageCore.h 的声明里）。
void ToggleView(Page& page, bool refreshStatus, bool currentApi) {
    if (!page.liveView && !page.project) {
        page.requestStatus = L"需要先新建或打开项目，才能开始监控。";
        ReportResult(page, Ui::MessageLevel::Warning, page.requestStatus, kCreateProject, L"新建项目");
        UpdateStatus(page);
        return;
    }
    SaveEventFilterDraft(page); // 离开当前视图前保存它自己的筛选文字草稿。
    page.liveView = !page.liveView;
    ++page.navigationRevision;
    page.showNewApiSample = false; // 后续用户切换参数或历史，不被异步首段通知再次抢回。
    page.currentApiView = !page.liveView && currentApi ? std::optional{page.live.Generation()} : std::nullopt;
    page.selected = page.liveView ? (ApiMode(page) ? std::nullopt : page.liveSelection) :
        page.samplePreview ? page.previewSelection : page.historySelection;
    const int showLive = page.liveView ? SW_SHOW : SW_HIDE;
    const int showHistory = page.liveView ? SW_HIDE : SW_SHOW;
    SyncViewSwitch(page); // 两个视图入口文字固定，只更新哪个处于按下状态（lg1-16）。
    for (const auto control : {page.createProject, page.open, page.retry, page.capability}) {
        ::ShowWindow(control, showHistory);
    }
    for (const auto control : {page.liveStart, page.liveStop, page.liveFollow}) {
        ::ShowWindow(control, showLive);
    }
    UpdateLiveMode(page);
    for (const auto control : {page.sampleChoice, page.replaySample, page.cancelChoice}) {
        ::ShowWindow(control, !page.liveView && !page.choices.empty() ? SW_SHOW : SW_HIDE);
    }
    LoadEventFilterDraft(page); // 换上新视图自己的筛选文字草稿，不触发重新筛选通知。
    Layout(page);
    PresentResults(page);
    if (refreshStatus) RefreshLive(page);
}

void ReplayLiveApi(Page& page) {
    if (page.retiring || page.catalogBusy) return;
    page.liveStatus = page.live.ReadStatus(); // 显式返回使用当前owner，不用上次显示或历史归档回执。
    if (!HasCurrentApiSession(page)) return;
    const auto session = page.liveStatus;
    page.replayPrefixAttempt.reset();
    ::SetFocus(page.viewSamples); // 回到采样视图，焦点交给“查看采样”入口。
    // 打开已冻结采样之后再继续查询状态，避免收尾刷新抢占后台读取槽。
    if (page.liveView) ToggleView(page, false, true);
    else ++page.navigationRevision;
    page.currentApiView = page.live.Generation();
    page.showNewApiSample = !CanReplayApi(page);
    if (page.showNewApiSample) {
        if (page.readCanceled) page.readCanceled->store(true, std::memory_order_release);
        page.previewRequest.reset();
        page.requestedSample.reset();
        page.requestStatus = L"等待本次采样首段发布";
        page.selected.reset();
        PresentResults(page); // 旧归档仍持有但不作为当前采样展示或授予控制。
        UpdateLiveControls(page);
        return;
    }
    page.showNewApiSample = false;
    const ProjectReplayRequest replay{session.api->manifestPath, session.capture.projectId,
        session.capture.sampleId, session.api->sampleDescriptionHash};
    page.replayPrefixAttempt = PublishedReplayPrefixes(session);
    Open(page, replay.manifestPath, replay, true, WindowNavigation{{{ReplayWindow{}, std::nullopt}}, true}); // 显式返回清空边界。
    PresentResults(page);
    UpdateLiveControls(page);
}

// Parse the full decimal value without accepting partial input or wraparound.
std::uint64_t ReadPositiveDecimal(HWND input, int maxDigits = 20) {
    wchar_t digits[22]{};
    const int length = ::GetWindowTextW(input, digits, static_cast<int>(std::size(digits)));
    if (length > maxDigits || length != ::GetWindowTextLengthW(input)) return 0;
    std::uint64_t value = 0;
    for (int i = 0; i < length; ++i) {
        if (digits[i] < L'0' || digits[i] > L'9') return 0;
        const auto digit = static_cast<std::uint64_t>(digits[i] - L'0');
        if (value > (UINT64_MAX - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    return value;
}

bool ReadLiveProvider(HWND input, std::optional<GUID>& provider) {
    wchar_t value[40]{};
    const int length = ::GetWindowTextW(input, value, static_cast<int>(std::size(value)));
    if (!length) return true;
    const std::wstring_view text(value, static_cast<std::size_t>(length));
    const std::wstring braced = length == 36 ? L"{" + std::wstring(text) + L"}" : std::wstring(text);
    if (braced.size() != 38 || braced.front() != L'{' || braced.back() != L'}') return false;
    provider.emplace();
    return SUCCEEDED(::CLSIDFromString(braced.c_str(), &*provider)) && !::IsEqualGUID(*provider, GUID{});
}

// 输入已有后台枚举快照和编辑文本，输出下拉候选；筛选只改草稿，不查询或控制现场。
void FilterProcessChoices(Page& page)
{
    if (page.updatingProcessChoices) return;
    page.updatingProcessChoices = true;
    const auto text = WindowText(page.apiPid);
    auto query = text;
    std::transform(query.begin(), query.end(), query.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    ::SendMessageW(page.apiPid, CB_RESETCONTENT, 0, 0);
    for (std::size_t index = 0; index < page.processChoices.size(); ++index)
    {
        const auto& process = page.processChoices[index]; // 只有本次快照已采的PID/创建代次可成为选项。
        auto label = std::to_wstring(process.processId) + L" | " + process.imageName;
        auto searchable = label;
        std::transform(searchable.begin(), searchable.end(), searchable.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (!query.empty() && searchable.find(query) == std::wstring::npos) continue;
        const auto item = ::SendMessageW(page.apiPid, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (item != CB_ERR && item != CB_ERRSPACE) ::SendMessageW(page.apiPid, CB_SETITEMDATA, item, index);
    }
    ::SetWindowTextW(page.apiPid, text.c_str()); // 输入名称/PID时不自动选中首项，不执行任何动作。
    ::SendMessageW(page.apiPid, CB_SETEDITSEL, 0, MAKELPARAM(text.size(), text.size()));
    page.updatingProcessChoices = false;
}

// 刷新复用原后台文件/配置槽，成功空列表与失败分开；不新增常驻轮询或采集owner。
void RefreshProcessChoices(Page& page)
{
    if (page.retiring || page.filterEdits->running() || page.preparingTarget) return;
    auto result = std::make_shared<ks::r3::process::ProcessEnumerationResult>(); // 工作完成后才由UI消费。
    page.filterEdits->request([result] {
        *result = ks::r3::process::EnumerateProcessesByNtQuerySystemInformation();
        return result->success ? std::wstring{} : result->diagnosticText;
    }, [&page, result](std::uint64_t, std::optional<std::wstring>&& error, std::exception_ptr exception) {
        if (exception || !error || !error->empty() || !result->success)
        {
            page.liveInputError = error && !error->empty() ? *error : L"进程列表读取失败，请刷新重试。";
        }
        else
        {
            page.processChoices.clear();
            for (auto& row : result->rows)
            {
                if (row.processId > 4 && row.processId != ::GetCurrentProcessId() && row.creationTime100ns)
                    page.processChoices.push_back(std::move(row));
            }
            FilterProcessChoices(page);
            page.liveInputError.clear();
        }
        UpdateLiveControls(page);
        UpdateStatus(page);
    });
    UpdateLiveControls(page);
}

// 完成一次显式提交：运行中只追加到冻结代次；首次启动复用原LiveSession及唯一项目writer。
void StartPreparedApi(Page& page, NativeLiveRequest request, Ksword::BehaviorAnalysis::ApiTargetRequest target,
    bool adding, std::uint64_t generation, std::uint64_t navigation)
{
    if (page.retiring || !page.project || adding != page.live.ReadStatus().active ||
        generation != page.live.Generation() || !request.project ||
        request.project->manifestPath != page.project->manifestPath || request.project->projectId != page.project->projectId ||
        request.project->revisionId != page.project->revisionId)
    {
        page.liveInputError = L"确认目标期间监控或项目已经变化，请重新点“开始监控”。";
    }
    else if (adding && !DisplayedApiSession(page))
    {
        page.liveInputError = L"当前显示的是历史采样，请先点“返回当前采样”再添加目标。";
    }
    else if (adding)
    {
        if (!page.live.SubmitApiTarget(generation, std::move(target))) page.liveInputError = L"监控已经停止，不能再添加目标。";
        else page.liveInputError.clear(); // 受理只表示Queued，Ready取原worker typed回执。
    }
    else
    {
        if (!request.api->launched)
            request.api->initialTarget = std::move(target); // Process/Thread/shellcode都纳入集合；PE/PS由共享启动器纳入同一根实例。
        if (!::SetTimer(page.hwnd, kLiveDisplayTimer, kLiveDisplayIntervalMs, nullptr))
        {
            page.liveInputError = L"无法创建界面刷新计时器，请重试。";
        }
        else
        {
            const auto error = page.live.Start(std::move(request));
            if (error) page.liveInputError = L"无法开始监控，请重试（错误 " + std::to_wstring(error) + L"）。";
            else
            {
                page.liveInputError.clear();
                page.liveStopRequested = false;
                page.currentApiView.reset();
                page.liveStatus.active = true; // 首次回读已结束也需要处理本轮目录与终态。
                page.showNewApiSample = page.workspace && page.liveView && navigation == page.navigationRevision;
                SetLiveFollow(page, true);
            }
        }
    }
    RefreshLive(page);
    UpdateLiveControls(page);
    UpdateStatus(page);
}

// 起点确认（lg1-1）：附加已有进程、注入 shellcode、追踪已有线程，以及监控进行中添加任何目标，都在交给后台前确认。
// 首次“启动程序/PowerShell 命令”是用户自己选的新程序，不再额外确认。
// 调用：ConfirmStartTarget(page, target, adding)；入参 target：已解析出 PID + 启动时间的目标；adding：是否运行中添加。
// 返回：用户确认（或无需确认）为 true。
bool ConfirmStartTarget(Page& page, const Ksword::BehaviorAnalysis::ApiTargetRequest& target, bool adding)
{
    using Kind = Ksword::BehaviorAnalysis::ApiTargetKind;
    const bool launching = target.kind == Kind::LaunchImage || target.kind == Kind::PowerShell; // 是否启动新程序。
    if (launching && !adding) return true;
    Ui::ConfirmActionRequest request; // 确认框内容。
    // 目标行：进程、线程、程序或命令。
    if (launching) {
        request.targets.push_back({target.kind == Kind::PowerShell ? L"命令" : L"程序",
            target.kind == Kind::PowerShell ? target.powerShellCommand : target.executable});
    } else {
        request.targets.push_back({L"进程", TargetIdentityText(target.target.pid, target.target.processCreation)});
    }
    if (target.kind == Kind::Thread) {
        request.targets.push_back({L"线程", L"TID " + std::to_wstring(target.target.tid)});
    }
    // 动作、后果与能否撤销。
    if (target.kind == Kind::Shellcode) {
        request.title = L"注入 shellcode";
        request.targets.push_back({L"字节数", std::to_wstring(target.shellcode.size())});
        request.consequence = std::wstring(L"会把这段 shellcode 写入目标进程并创建线程执行，可能改变或破坏目标进程。") +
            (target.wholeProcess ? L"之后监控整个进程。" : L"之后只监控注入的线程。");
        request.reversibility = L"代码执行后不能撤销。";
        request.verificationText = L"我确认要在该进程中执行这段代码";
    } else if (target.kind == Kind::Thread) {
        request.title = L"追踪线程";
        request.consequence = L"会向该线程所在的进程装载监控组件，记录该线程的 API 调用。";
        request.reversibility = L"可以用“停止监控”结束。";
    } else if (launching) {
        request.title = L"添加目标";
        request.consequence = L"会启动该程序并加入正在进行的监控，程序会实际运行。";
        request.reversibility = L"可以用“停止监控”结束；程序已经做的事不能撤销。";
    } else {
        request.title = L"附加进程";
        request.consequence = L"会向该进程装载监控组件并记录它的 API 调用，进程可能变慢。";
        request.reversibility = L"可以用“停止监控”结束。";
    }
    if (adding) {
        request.heading = L"把该目标加入正在进行的监控？";
        request.targets.push_back({L"采样", WideAscii(page.liveStatus.capture.sampleId)});
    }
    request.confirmText = request.title;
    return Ui::ConfirmAction(page.targetPopup ? page.targetPopup : page.hwnd, request);
}

// 五种起点的唯一提交入口：UI先冻结草稿，原异步槽只做身份/字节解析，再回原worker执行。
void SubmitStartDraft(Page& page)
{
    using Kind = Ksword::BehaviorAnalysis::ApiTargetKind;
    if (page.retiring || !page.project || page.preparingTarget || page.filterEdits->running() ||
        page.nextTargetRequest == UINT64_MAX || page.liveStopRequested) return;
    const auto mode = ::SendMessageW(page.apiSource, CB_GETCURSEL, 0, 0);
    const auto live = page.live.ReadStatus(); // 冻结原owner范围，不向当前查看的历史采样追加。
    if ((!live.active && !page.live.Ready()) || (live.api && live.api->cleanupInProgress)) return;
    const auto targets = page.live.ReadApiTargets(); // 明确追加与按钮共用原目标清退事实，不修改目标资格。
    if (std::any_of(targets.begin(), targets.end(), [](const auto& target)
        { return !target.cleanupComplete && (target.error || !target.active ||
            target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending); })) return;
    const bool adding = live.active;
    if (page.targetPopup && (!adding || page.targetGeneration != page.live.Generation() ||
        page.targetSample != live.capture.sampleId)) {
        page.liveInputError = L"这个窗口对应的监控已经停止或切换，请关闭后重新打开。";
        UpdateLiveControls(page);
        return;
    }
    if (mode < 2 || mode > 6) return;
    if (adding && (!page.live.ApiControlAvailable() || !DisplayedApiSession(page) || !live.api || live.api->manifestPath != page.project->manifestPath ||
        (!live.capture.projectId.empty() && live.capture.projectId != page.project->projectId)))
    {
        page.liveInputError = L"当前打开的项目不是正在监控的项目，请先回到正在监控的项目。";
        UpdateStatus(page);
        return;
    }
    const auto generation = page.live.Generation();
    const auto navigation = page.navigationRevision;
    NativeLiveRequest request; // 从点击时开始持有项目/采样来源策略，后续不读取页面草稿。
    request.project = page.project;
    request.api.emplace();
    auto target = std::make_shared<Ksword::BehaviorAnalysis::ApiTargetRequest>(); // 后台解析完成后交回UI，无现场副作用。
    target->requestId = ++page.nextTargetRequest;
    target->kind = mode == 3 ? Kind::LaunchImage : mode == 4 ? Kind::PowerShell :
        mode == 5 ? Kind::Shellcode : mode == 6 ? Kind::Thread : Kind::Process;
    target->executable = target->kind == Kind::LaunchImage ? WindowText(page.apiExecutable) : std::wstring{};
    target->powerShellCommand = target->kind == Kind::PowerShell ? WindowText(page.apiPowerShellCommand) : std::wstring{};
    target->launchOptions.arguments = target->kind == Kind::LaunchImage && Checked(page.apiArguments) ? WindowText(page.apiArgumentText) : std::wstring{};
    const bool launching = target->kind == Kind::LaunchImage || target->kind == Kind::PowerShell;
    target->launchOptions.administrator = launching && Checked(page.apiAdministrator);
    target->launchOptions.explorerParent = launching && Checked(page.apiExplorerParent);
    target->launchOptions.explicitIdentity = true;
    target->hold = launching && Checked(page.apiHoldAtStart); // 隐藏的PE草稿不能挂起其它起点。
    target->wholeProcess = target->kind == Kind::Shellcode && Checked(page.wholeProcess);
    const auto shellcode = WindowText(page.shellcode); // 只解析用户明确给出的十六进制，不生成替代载荷。
    if (target->kind == Kind::Thread)
    {
        const auto tid = ReadPositiveDecimal(page.existingTid, 10);
        target->target.tid = tid <= MAXDWORD ? static_cast<DWORD>(tid) : 0;
    }
    if (target->kind == Kind::Process || target->kind == Kind::Shellcode)
    {
        if (page.processIdentity)
        {
            target->target = *page.processIdentity; // 刷新列表后仍核验原选中代次，不能按同名新PID替代。
        }
        else
        {
            const auto pid = ReadPositiveDecimal(page.apiPid, 10);
            target->target.pid = pid <= MAXDWORD ? static_cast<DWORD>(pid) : 0;
        }
    }
    auto& api = *request.api;
    api.launched = target->kind == Kind::LaunchImage || target->kind == Kind::PowerShell;
    api.executable = target->executable;
    api.powerShellCommand = target->powerShellCommand;
    api.launchArguments = target->launchOptions.arguments;
    api.launchAdministrator = api.launched && target->launchOptions.administrator;
    api.launchExplorerParent = api.launched && target->launchOptions.explorerParent;
    api.holdAtStart = api.launched && target->hold;
    api.explicitAttachment = !api.launched;
    api.attachmentConfirmed = !api.launched; // 本次点击即对冻结实例显式附加，worker仍核验强身份。
    api.autoTransfer = Checked(page.autoTransfer);
    api.captureAgentEtw = Checked(page.apiCaptureAgentEtw);
    DWORD duration = 0;
    const bool durationValid = ReadApiDuration(page.apiDuration, duration);
    const auto network = ::SendMessageW(page.apiNetworkTraffic, CB_GETCURSEL, 0, 0);
    page.liveInputError.clear();
    if (!durationValid || network < 0 || network > 2) page.liveInputError = L"请选择有效的监控时长和网络流量选项。";
    api.durationMs = duration;
    if (network == 1) api.networkTraffic = Ksword::BehaviorAnalysis::NetworkTrafficBackend::RawSocket;
    if (network == 2) api.networkTraffic = Ksword::BehaviorAnalysis::NetworkTrafficBackend::ExistingWfp;
    if (!adding)
    { // 追加仅使用原采样冻结的来源与筛选，当前配置不替换正在采集的策略。
        const auto filters = Monitor::ApiMonitorLightFilters()->Read(); // 已载入的正式配置快照，无UI磁盘读取。
        if (filters->revision && !filters->valid) page.liveInputError = L"API 筛选设置有误：请在“监控筛选”里修正或重新导入。";
        if (filters->revision) api.preFilter = filters->rules.pre;
        if (api.captureAgentEtw)
        {
            const auto etwFilters = Monitor::SharedMonitorEtwFilters(); // 原Pre快照保留来源不变。
            if (!etwFilters) page.liveInputError = L"ETW 筛选设置还没有读取：打开“监控筛选”后重试。";
            else api.etwAcceptRecord = etwFilters->preFilter();
        }
        if (api.networkTraffic)
        {
            const auto groups = Network::SharedTrafficFilterSettings()->active;
            api.networkAcceptPacket = [groups](const ks::network::PacketRecord& packet) {
                return groups.empty() || std::any_of(groups.begin(), groups.end(), [&packet](const auto& group) {
                    return ks::r3::monitor::MatchesTrafficFilter(packet, group);
                });
            };
        }
    }
    if (!page.liveInputError.empty()) { UpdateStatus(page); return; }
    page.preparingTarget = true;
    page.filterEdits->request([target, shellcode] {
        if (target->kind == Kind::LaunchImage) return target->executable.empty() ? std::wstring(L"请先选择要启动的程序。") : std::wstring{};
        if (target->kind == Kind::PowerShell) return target->powerShellCommand.empty() ? std::wstring(L"请输入 PowerShell 命令。") : std::wstring{};
        if (target->kind == Kind::Thread)
        {
            std::uint32_t error = 0;
            if (!Ksword::BehaviorAnalysis::ResolveApiTargetThread(target->target.tid, target->target, error))
                return L"找不到该线程，请确认 TID 正确且线程仍在运行（错误 " + std::to_wstring(error) + L"）";
        }
        else
        {
            if (target->target.pid <= 4 || target->target.pid == ::GetCurrentProcessId()) return std::wstring(L"不能选择系统进程或 KSword 自身，请选择其它进程。");
            ks::r3::process::ProcessIdentityEvidence identity;
            const auto creation = ks::r3::process::QueryProcessCreationTimeR3(target->target.pid, target->target.processCreation, &identity);
            if (!creation) return L"无法确认该进程：进程可能已退出，或 PID 已被其它进程使用（错误 " +
                std::to_wstring(identity.openError ? identity.openError : identity.timeError) + L"）";
            target->target.processCreation = creation;
        }
        if (target->kind == Kind::Shellcode)
        {
            int high = -1; // 用户十六进制高半字节，空白及0x前缀不生成字节。
            for (std::size_t index = 0; index < shellcode.size(); ++index)
            {
                const wchar_t c = shellcode[index];
                if (std::iswspace(c)) continue;
                if (high < 0 && c == L'0' && index + 1 < shellcode.size() && (shellcode[index + 1] == L'x' || shellcode[index + 1] == L'X'))
                {
                    ++index;
                    continue;
                }
                const int digit = c >= L'0' && c <= L'9' ? c - L'0' : c >= L'a' && c <= L'f' ? c - L'a' + 10 : c >= L'A' && c <= L'F' ? c - L'A' + 10 : -1;
                if (digit < 0) return std::wstring(L"shellcode 只能包含十六进制数字 0-9、A-F，可带空格和 0x 前缀。");
                if (high < 0) high = digit;
                else
                {
                    target->shellcode.push_back(static_cast<std::uint8_t>((high << 4) | digit));
                    high = -1;
                }
            }
            if (high >= 0 || target->shellcode.empty()) return std::wstring(L"shellcode 不完整：十六进制数字的个数必须是偶数。");
        }
        return std::wstring{};
    }, [&page, target, request = std::move(request), adding, generation, navigation](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) mutable {
        page.preparingTarget = false;
        if (error || !result || !result->empty())
        {
            page.liveInputError = result && !result->empty() ? *result : L"确认目标失败，填写的参数保留，可以重试。";
            UpdateLiveControls(page);
            UpdateStatus(page);
            return;
        }
        request.pid = target->target.pid;
        request.api->creationFileTime = target->target.processCreation;
        // 目标已确定（PID + 启动时间），交给后台之前确认附加、注入、追踪已有线程和运行中添加目标（lg1-1）。
        const HWND owner = page.hwnd; // 确认框期间页面可能关闭，返回后核对。
        const auto expected = reinterpret_cast<LONG_PTR>(&page);
        page.apiConfirming = true;
        UpdateLiveControls(page);
        const bool confirmed = ConfirmStartTarget(page, *target, adding);
        if (!::IsWindow(owner) || ::GetWindowLongPtrW(owner, GWLP_USERDATA) != expected) return;
        page.apiConfirming = false;
        if (!confirmed || page.retiring)
        {
            ReportResult(page, Ui::MessageLevel::Info, L"已取消，填写的参数保留。");
            UpdateLiveControls(page);
            UpdateStatus(page);
            return;
        }
        StartPreparedApi(page, std::move(request), std::move(*target), adding, generation, navigation);
    });
    if (!page.filterEdits->running()) page.preparingTarget = false; // 关闭协调器拒收时允许保留草稿后重试。
    UpdateLiveControls(page);
}

// “开始监控”入口：API 起点统一交给 SubmitStartDraft（附加、注入、追踪已有线程和运行中添加目标会先确认，lg1-1）；
// 这里只处理“只记录一个 ETW 提供程序”的监控。原先 API 分支（含旧的附加确认框）在 API 模式下已提前返回，永远执行不到，已删除。
// 调用：StartLive(page)；无返回值，失败原因写入 liveInputError 并显示在消息条。
void StartLive(Page& page) {
    if (page.liveView && ApiMode(page)) { SubmitStartDraft(page); return; }
    if (!page.liveView || page.retiring || page.liveStatus.active || page.apiConfirming || !page.project) return;
    constexpr GUID kSysmonProvider{0x5770385f, 0xc22a, 0x43e0, {0xbf, 0x4c, 0x06, 0xf5, 0x69, 0x8f, 0xfb, 0xd9}};
    NativeLiveRequest request; // 本次 ETW 监控请求，点击时冻结项目与参数。
    request.project = page.project;
    const auto pid = ReadPositiveDecimal(page.livePid, 10); // 用户输入的进程 PID。
    request.pid = pid <= MAXDWORD ? static_cast<DWORD>(pid) : 0;
    page.liveInputError.clear();
    // 参数校验：PID 与提供程序 GUID 都必须有效。
    if (!request.pid) {
        page.liveInputError = L"请输入有效的进程 PID（十进制）。";
        ::SetFocus(page.livePid);
    } else if (!ReadLiveProvider(page.liveProvider, request.provider) || !request.provider) {
        page.liveInputError = L"请输入有效的 ETW 提供程序 GUID。";
        ::SetFocus(page.liveProvider);
    } else if (::IsEqualGUID(*request.provider, kSysmonProvider)) {
        page.liveInputError = L"不支持 Sysmon 提供程序，请改用其它提供程序。";
        ::SetFocus(page.liveProvider);
    }
    if (!page.liveInputError.empty()) {
        UpdateStatus(page);
        return;
    }
    // 启动刷新计时器后交给后台开始监控。
    if (!::SetTimer(page.hwnd, kLiveDisplayTimer, kLiveDisplayIntervalMs, nullptr)) {
        page.liveInputError = L"无法创建界面刷新计时器，请重试。";
    } else {
        const DWORD error = page.live.Start(std::move(request));
        if (!error) {
            page.liveInputError.clear();
            page.liveStopRequested = false;
            page.liveStatus.active = true; // 即使首个回读已经终止，也处理本次结束。
            page.currentApiView.reset();
            page.showNewApiSample = page.workspace && page.liveView && page.live.ReadStatus().api.has_value();
            SetLiveFollow(page, true);
            // 在本次请求发布自己的结果前，保留上一次的结果。
            RefreshLive(page);
            return;
        }
        ::KillTimer(page.hwnd, kLiveDisplayTimer);
        page.liveInputError = L"无法开始监控，请重试（错误 " + std::to_wstring(error) + L"）。";
    }
    UpdateStatus(page);
}

// 原生工具提示跟随页内动作，不改变键盘或鼠标的焦点顺序。
void AddButtonTip(HWND tooltip, HWND page, HWND button, const wchar_t* title) {
    if (!tooltip) return;
    TOOLINFOW item{}; // 控件句柄作为悬停提示的身份。
    item.cbSize = sizeof(item);
    item.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    item.hwnd = page;
    item.uId = reinterpret_cast<UINT_PTR>(button);
    item.lpszText = const_cast<LPWSTR>(title); // 文本字面量与页面生命周期无关。
    ::SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&item));
}

LRESULT CALLBACK NavigateControls(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto& page = *reinterpret_cast<Page*>(data);
    if (msg == WM_KEYDOWN && wp == VK_TAB) {
        // order：页面固定的 Tab 顺序。筛选区、关系图与详情区的控件由各自文件给出（含筛选框和详情宿主内部的按钮）。
        std::vector<HWND> order{ page.createProject, page.open, page.viewSettings, page.viewSamples, page.retry,
            page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload,
            page.networkExportPcap, page.networkExportJson, page.sampleChoice, page.replaySample, page.cancelChoice,
            page.liveApi, page.livePid, page.liveProvider,
            page.startModes[0], page.startModes[1], page.startModes[2], page.startModes[3], page.startModes[4],
            page.apiSource, page.apiPid, page.processRefresh, page.shellcode, page.wholeProcess, page.existingTid,
            page.apiSession, page.apiCreation, page.apiDuration, page.apiBrowse, page.apiPath,
            page.apiArguments, page.apiArgumentText, page.apiAdministrator, page.apiExplorerParent, page.apiHoldAtStart, page.apiPowerShellCommand,
            page.apiExecutable, page.apiExecutableBrowse, page.apiNetworkTraffic, page.apiCaptureAgentEtw, page.autoTransfer, page.liveStart, page.liveStop, page.liveFollow,
            page.livePauseAll, page.liveResumeTransfer, page.showControlBar };
        const auto append = [&order](const std::vector<HWND>& controls) {
            order.insert(order.end(), controls.begin(), controls.end());
        };
        append(EventFilterTabStops(page));
        order.push_back(page.timeline.hwnd());
        order.push_back(page.list.hwnd());
        append(RelationTabStops(page));
        append(EventDetailTabStops(page));
        for (const HWND control : {page.status, page.targetSubmit, page.targetClose}) order.push_back(control); // 同份表单在弹窗时只遍历借出的控件。
        const auto found = std::find(order.begin(), order.end(), hwnd);
        const auto size = static_cast<int>(order.size());
        auto index = static_cast<int>(found - order.begin());
        const int direction = (::GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
        for (int i = 0; i < size; ++i) {
            if ((direction < 0 && index == 0) || (direction > 0 && index == size - 1)) {
                if (!page.targetPopup && ::SendMessageW(::GetParent(page.hwnd), kFocusLightNativeToolbar, direction < 0, 0)) return 0;
            }
            index = (index + direction + size) % size;
            const HWND next = order[static_cast<std::size_t>(index)];
            if (::IsWindowEnabled(next) && ::IsWindowVisible(next) &&
                (!page.targetPopup || !::IsChild(page.targetPopup, hwnd) || ::IsChild(page.targetPopup, next))) {
                page.apiParameters.Reveal(next); // 键盘遍历滚到参数，固定动作和结果不跟着移动。
                ::SetFocus(next);
                break;
            }
        }
        return 0;
    }
    if (hwnd == page.memoryPayload && wp == VK_RETURN) {
        // 页面不是对话框，为此原生按钮补齐 Enter。空格仍由按钮自身处理。
        if (msg == WM_KEYDOWN) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
        if (msg == WM_CHAR) return 0;
    }
    if (page.targetPopup && ::IsChild(page.targetPopup, hwnd)) {
        if (msg == WM_KEYDOWN && wp == VK_ESCAPE) { CloseTargetPopup(page); return 0; }
        if (msg == WM_KEYDOWN && wp == VK_RETURN && (hwnd == page.targetSubmit || hwnd == page.targetClose)) {
            if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
            return 0;
        }
    }
    if (msg == WM_CHAR && wp == L'\t') return 0;
    return ::DefSubclassProc(hwnd, msg, wp, lp);
}

bool CreateControls(Page& page) {
    // 悬停释义宿主与灰显原因提示最先创建，后面各区域创建控件时直接登记。
    page.tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, page.hwnd, nullptr,
        ::GetModuleHandleW(nullptr), nullptr);
    if (!CreateActionReasons(page)) return false;
    page.createProject = Ui::CreateButton(page.hwnd, kCreateProject, L"新建项目…", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    page.open = Ui::CreateButton(page.hwnd, kOpen, L"打开项目…", 0, 0, 0, 0);
    page.retry = Ui::CreateButton(page.hwnd, kRetry, L"重新读取", 0, 0, 0, 0);
    page.memoryPayload = Ui::CreateButton(page.hwnd, kMemoryPayload, L"内存载荷…", 0, 0, 0, 0);
    // “监控设置 / 查看采样”两个固定文字的视图入口（lg1-16）。
    if (!CreateViewSwitch(page)) return false;
    // 最近操作结果消息条（初始隐藏）、读取遮罩、“显示控制条”按钮。
    page.messageBar = Ui::CreateMessageBar(page.hwnd, kMessageBar, 0, 0, 1, Ui::MessageBarPreferredHeight());
    page.readOverlay = Ui::CreateLoadingOverlay(page.hwnd, kReadOverlay, RECT{0, 0, 1, 1});
    page.showControlBar = Ui::CreateButton(page.hwnd, kShowControlBar, L"显示控制条", 0, 0, 0, 0);
    if (!page.messageBar || !page.readOverlay || !page.showControlBar) return false;
    page.livePid = MakeEdit(page.hwnd, kLivePid, ES_AUTOHSCROLL | ES_NUMBER);
    page.liveProvider = MakeEdit(page.hwnd, kLiveProvider, ES_AUTOHSCROLL);
    page.liveApi = ::CreateWindowExW(0, L"BUTTON", L"API 采样", WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kLiveApi)), ::GetModuleHandleW(nullptr), nullptr);
    ::SendMessageW(page.liveApi, BM_SETCHECK, BST_CHECKED, 0); // 行为分析默认进入五起点与同采样API/ETW/流量工作流。
    if (!page.apiParameters.Create(page.hwnd)) return false;
    const HWND apiBody = page.apiParameters.Body(); // API 参数的唯一正文宿主，复用共享滚动/主题。
    page.apiSource = ::CreateWindowExW(0, WC_COMBOBOXW, L"API 来源", WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiSource)), ::GetModuleHandleW(nullptr), nullptr);
    if (!page.apiSource || ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"跟随 JSONL 文件")) != 0 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"已装载监控组件的进程")) != 1 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"附加已有进程")) != 2 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"启动程序")) != 3 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"PowerShell 命令")) != 4 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"注入 shellcode")) != 5 ||
        ::SendMessageW(page.apiSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"追踪已有线程")) != 6) return false;
    ::SendMessageW(page.apiSource, CB_SETCURSEL, 3, 0); // 正式启动页默认PE，其它模式互斥且保留独立草稿。
    // modeNames：五种起点单选的文字（动词短语）。
    const std::array<const wchar_t*, 5> modeNames{L"启动程序", L"附加进程", L"PowerShell 命令", L"注入 shellcode", L"追踪线程"};
    for (std::size_t index = 0; index < page.startModes.size(); ++index)
    {
        page.startModes[index] = ::CreateWindowExW(0, L"BUTTON", modeNames[index],
            WS_CHILD | WS_TABSTOP | BS_AUTORADIOBUTTON | (index == 0 ? WS_GROUP : 0), 0, 0, 0, 0, apiBody,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStartPe + index)), ::GetModuleHandleW(nullptr), nullptr);
        if (!page.startModes[index]) return false;
    }
    ::SendMessageW(page.startModes[0], BM_SETCHECK, BST_CHECKED, 0);
    page.apiPid = ::CreateWindowExW(WS_EX_CLIENTEDGE, WC_COMBOBOXW, L"",
        WS_CHILD | WS_TABSTOP | CBS_DROPDOWN | CBS_HASSTRINGS | WS_VSCROLL, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiPid)), ::GetModuleHandleW(nullptr), nullptr);
    page.processRefresh = Ui::CreateButton(apiBody, kProcessRefresh, L"刷新进程列表", 0, 0, 0, 0);
    page.shellcode = MakeEdit(apiBody, kShellcode, ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL);
    page.wholeProcess = ::CreateWindowExW(0, L"BUTTON", L"监控整个进程（默认只监控注入的线程）",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kWholeProcess)), ::GetModuleHandleW(nullptr), nullptr);
    page.existingTid = MakeEdit(apiBody, kExistingTid, ES_AUTOHSCROLL | ES_NUMBER);
    page.shellcodeLabel = Ui::CreateText(apiBody, 0, L"shellcode（十六进制字节）", 0, 0, 0, 0);
    page.tidLabel = Ui::CreateText(apiBody, 0, L"线程 TID", 0, 0, 0, 0);
    if (!page.processRefresh || !page.shellcode || !page.wholeProcess || !page.existingTid || !page.shellcodeLabel || !page.tidLabel) return false;
    page.apiSession = MakeEdit(apiBody, kApiSession, ES_AUTOHSCROLL | ES_NUMBER);
    page.apiCreation = MakeEdit(apiBody, kApiCreation, ES_AUTOHSCROLL | ES_NUMBER);
    page.autoTransfer = ::CreateWindowExW(0, L"BUTTON", L"自动跟踪注入到其它进程的代码",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kAutoTransfer)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiBrowse = Ui::CreateButton(apiBody, kApiBrowse, L"选择 JSONL 文件…", 0, 0, 0, 0);
    page.apiPath = MakeEdit(apiBody, kApiPath, ES_AUTOHSCROLL | ES_READONLY);
    page.apiExecutable = MakeEdit(apiBody, kApiExecutable, ES_AUTOHSCROLL | ES_READONLY);
    page.apiExecutableBrowse = Ui::CreateButton(apiBody, kApiExecutableBrowse, L"选择程序…", 0, 0, 0, 0);
    page.apiExecutableLabel = Ui::CreateText(apiBody, 0, L"要启动的程序", 0, 0, 0, 0);
    page.apiArguments = ::CreateWindowExW(0, L"BUTTON", L"附带命令行参数",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiArguments)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiArgumentText = MakeEdit(apiBody, kApiArgumentText, ES_AUTOHSCROLL);
    page.apiAdministrator = ::CreateWindowExW(0, L"BUTTON", L"以管理员权限启动",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiAdministrator)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiExplorerParent = ::CreateWindowExW(0, L"BUTTON", L"使用 Explorer 作为父进程",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiExplorerParent)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiHoldAtStart = ::CreateWindowExW(0, L"BUTTON", L"启动后先暂停主线程",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiHoldAtStart)), ::GetModuleHandleW(nullptr), nullptr);
    page.apiPowerShellLabel = Ui::CreateText(apiBody, 0, L"PowerShell 命令", 0, 0, 0, 0);
    page.apiPowerShellCommand = MakeEdit(apiBody, kApiPowerShellCommand, ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL);
    page.apiSourceLabel = Ui::CreateText(apiBody, 0, L"监控起点", 0, 0, 0, 0);
    page.apiPidLabel = Ui::CreateText(apiBody, 0, L"进程（输入 PID 或名称筛选）", 0, 0, 0, 0);
    page.apiCreationLabel = Ui::CreateText(apiBody, 0, L"进程启动时间（FILETIME 原值）", 0, 0, 0, 0);
    page.apiSessionLabel = Ui::CreateText(apiBody, 0, L"会话 ID（JSONL 文件里的会话）", 0, 0, 0, 0);
    page.apiPathLabel = Ui::CreateText(apiBody, 0, L"JSONL 文件", 0, 0, 0, 0);
    // 在原参数画布创建时限选择器；零持续，有限时长交给原会话从Ready后计算。
    page.apiDurationLabel = Ui::CreateText(apiBody, 0, L"监控时长（秒，0 表示一直监控）", 0, 0, 0, 0);
    page.apiDuration = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_TABSTOP | CBS_DROPDOWN | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiDuration)), ::GetModuleHandleW(nullptr), nullptr);
    if (!page.apiDuration) return false;
    ::SendMessageW(page.apiDuration, CB_LIMITTEXT, 7, 0); // 任意整秒草稿，乘1000前核验DWORD界。
    for (const DWORD seconds : {0UL, 1UL, 5UL, 10UL, 30UL, 60UL, 120UL, 300UL, 600UL, 1800UL, 3600UL, 86400UL}) {
        const std::wstring label = seconds == 0 ? L"一直监控" : std::to_wstring(seconds); // 单位来自可见标签。
        const auto index = ::SendMessageW(page.apiDuration, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index == CB_ERR || index == CB_ERRSPACE ||
            ::SendMessageW(page.apiDuration, CB_SETITEMDATA, index, seconds * 1000) == CB_ERR) return false;
    }
    ::SendMessageW(page.apiDuration, CB_SETCURSEL, 0, 0);
    // 原参数正文中的网络选择器只保存草稿，默认不启用；两个采集来源不做隐式回退。
    page.apiNetworkTrafficLabel = Ui::CreateText(apiBody, 0, L"网络流量", 0, 0, 0, 0);
    page.apiNetworkTraffic = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, apiBody, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiNetworkTraffic)), ::GetModuleHandleW(nullptr), nullptr);
    // 三个选项的下标对应原采集方式：0 不记录、1 原始套接字、2 已有 WFP。
    if (!page.apiNetworkTraffic || !page.apiNetworkTrafficLabel ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"不记录")) != 0 ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"原始套接字抓包")) != 1 ||
        ::SendMessageW(page.apiNetworkTraffic, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"使用已有 WFP 过滤")) != 2)
    {
        return false;
    }
    ::SendMessageW(page.apiNetworkTraffic, CB_SETCURSEL, 0, 0);
    page.apiCaptureAgentEtw = ::CreateWindowExW(0, L"BUTTON", L"同时记录 ETW 事件",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, 0, 0, 0, apiBody,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kApiCaptureAgentEtw)), ::GetModuleHandleW(nullptr), nullptr); // 复用原生参数主题。
    if (page.apiCaptureAgentEtw)
    {
        ::SendMessageW(page.apiCaptureAgentEtw, BM_SETCHECK, BST_CHECKED, 0); // 默认订阅完整ETW Provider目录与Agent来源。
    }
    page.liveStart = Ui::CreateButton(page.hwnd, kLiveStart, L"开始监控", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    // 停止监控、暂停全部会影响全部目标进程，用危险样式区分（lg1-2）。
    page.liveStop = Ui::CreateButton(page.hwnd, kLiveStop, L"停止监控", 0, 0, 0, 0, Ui::ButtonRole::Danger);
    page.liveFollow = Ui::CreateButton(page.hwnd, kLiveFollow, L"暂停刷新", 0, 0, 0, 0);
    // 翻页：更早 = 往前读一页；返回 = 回到上一次看的那页；最新 = 回到最新数据并恢复跟随（lg1-17）。
    page.previousWindow = Ui::CreateButton(page.hwnd, kPreviousWindow, L"更早", 0, 0, 0, 0);
    page.nextWindow = Ui::CreateButton(page.hwnd, kNextWindow, L"返回", 0, 0, 0, 0);
    page.latestWindow = Ui::CreateButton(page.hwnd, kLatestWindow, L"最新", 0, 0, 0, 0);
    page.livePauseAll = Ui::CreateButton(page.hwnd, kLivePauseAll, L"暂停全部", 0, 0, 0, 0, Ui::ButtonRole::Danger);
    page.liveResumeTransfer = Ui::CreateButton(page.hwnd, kLiveResumeTransfer, L"继续全部", 0, 0, 0, 0);
    page.actions = Ui::CreateText(page.hwnd, 0, L"项目", 0, 0, 0, 0);
    page.capability = Ui::CreateText(page.hwnd, 0, L"一个项目可以保存多次监控的采样。", 0, 0, 0, 0);
    // 筛选区：类别栏、共享筛选框、来源开关与“监控筛选…”（lg1-28）。
    if (!CreateEventFilterControls(page)) return false;
    if (!page.livePid || !page.liveProvider || !page.liveStart || !page.liveStop || !page.liveFollow ||
        !page.previousWindow || !page.nextWindow || !page.latestWindow || !page.memoryPayload ||
        !page.livePauseAll || !page.liveResumeTransfer ||
        !page.apiExecutable || !page.apiExecutableBrowse || !page.apiExecutableLabel || !page.apiCaptureAgentEtw ||
        !page.apiArguments || !page.apiArgumentText || !page.apiAdministrator || !page.apiExplorerParent ||
        !page.apiHoldAtStart || !page.apiPowerShellLabel || !page.apiPowerShellCommand ||
        !page.liveApi || !page.apiPid || !page.apiSession || !page.apiCreation || !page.apiBrowse || !page.apiPath || !page.autoTransfer ||
        !page.apiSourceLabel || !page.apiPidLabel || !page.apiCreationLabel || !page.apiSessionLabel || !page.apiPathLabel || !page.apiDurationLabel ||
        !page.createProject || !page.open || !page.retry || !page.actions || !page.capability) return false;
    for (const auto control : {page.liveStart, page.liveStop, page.liveFollow}) {
        ::ShowWindow(control, SW_HIDE);
    }
    ::SendMessageW(page.livePid, EM_SETLIMITTEXT, 11, 0);
    ::SendMessageW(page.liveProvider, EM_SETLIMITTEXT, 39, 0);
    ::SendMessageW(page.livePid, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"进程 PID"));
    ::SendMessageW(page.liveProvider, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"ETW 提供程序 GUID"));
    ::SendMessageW(page.apiPid, EM_SETLIMITTEXT, 11, 0);
    ::SendMessageW(page.apiSession, EM_SETLIMITTEXT, 21, 0);
    ::SendMessageW(page.apiCreation, EM_SETLIMITTEXT, 21, 0);
    ::SendMessageW(page.apiSession, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"会话 ID"));
    ::SendMessageW(page.apiCreation, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"启动时间（FILETIME 原值）"));
    ::SendMessageW(page.apiPath, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"未选择文件"));
    ::SendMessageW(page.apiExecutable, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"未选择程序"));
    ::SendMessageW(page.apiArgumentText, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"命令行参数（可选）"));
    ::SendMessageW(page.apiPowerShellCommand, EM_SETLIMITTEXT, 20000, 0);
    UpdateLiveMode(page);
    ::EnableWindow(page.retry, FALSE);
    if (!page.timeline.create(page.hwnd, kTimeline, [&page](std::size_t index) {
        SelectRecord(page, index); // 详情选择直接消费瀑布原行，不依赖 ListView 是否发送状态变化通知。
        SetListSelection(page, index, true);
    }, [&page] { ApplyFilter(page); })) return false;
    if (!page.list.create(page.hwnd, kRecords, 0, 0, 0, 0, WS_TABSTOP | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER)) return false;
    // 同一事件表固定八列；命中语义紧随原包，不另造第二张表或覆盖原始操作。
    std::vector<Ui::ListViewColumn> eventColumns{
        {0, 72, LVCFMT_RIGHT, L"编号"},
        {1, 152, LVCFMT_LEFT, L"时间"},
        {2, 152, LVCFMT_LEFT, L"进程名"},
        {3, 100, LVCFMT_RIGHT, L"PID"},
        {4, 100, LVCFMT_RIGHT, L"TID"},
        {5, 200, LVCFMT_LEFT, L"操作"},
        {6, 300, LVCFMT_LEFT, L"对象 / 路径"},
        {7, 170, LVCFMT_LEFT, L"结果"}
    };
    if (!page.list.addColumns(eventColumns)) return false;
    page.eventImages = ImageList_Create(Scale(16), Scale(16), ILC_COLOR32 | ILC_MASK, 1, 16);
    if (page.eventImages) {
        page.eventIcons = std::make_unique<Ui::AsyncShellIconLoader>(page.eventImages, page.hwnd, kEventIconComplete);
    }
    page.projection = Ui::CreateText(page.hwnd, 0, L"", 0, 0, 0, 0);
    if (page.projection) {
        const auto style = ::GetWindowLongPtrW(page.projection, GWL_STYLE);
        ::SetWindowLongPtrW(page.projection, GWL_STYLE,
            (style & ~static_cast<LONG_PTR>(SS_TYPEMASK)) | SS_LEFT | SS_NOPREFIX);
    } // 空态在事件正文内折行，不把长诊断裁成单行或覆盖下方关系区。
    ::SetWindowPos(page.projection, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    // 详情区：详情正文交给共享详情宿主（查找、复制全部、导出由宿主提供），网络导出动作放在采样工具行（lg1-27）。
    if (!CreateEventDetails(page)) return false;
    page.status = MakeEdit(page.hwnd, kStatus, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL);
    if (!page.projection || !page.status) return false;

    // 采样选择器只在收到已提交目录后显示，原工作台仍可查看当前证据。
    page.sampleChoice = ::CreateWindowExW(0, WC_COMBOBOXW, L"采样",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
        0, 0, 0, 0, page.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSampleChoice)),
        ::GetModuleHandleW(nullptr), nullptr);
    page.replaySample = Ui::CreateButton(page.hwnd, kReplaySample, L"查看采样", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    page.cancelChoice = Ui::CreateButton(page.hwnd, kCancelChoice, L"取消选择", 0, 0, 0, 0);
    if (!page.sampleChoice || !page.replaySample || !page.cancelChoice) return false;
    ::ShowWindow(page.replaySample, SW_HIDE);
    ::ShowWindow(page.cancelChoice, SW_HIDE);

    // 保留原生按钮的文字，并提供清单、段与重读范围的悬停说明。
    AddButtonTip(page.tooltip, page.hwnd, page.showControlBar, L"显示浮动控制条，切换页面时也能继续、单步或暂停。");
    // 关系入口：关系图是唯一入口，隐藏的关系树只作数据模型（lg1-29）。
    if (!CreateRelationControls(page)) return false;
    AddButtonTip(page.tooltip, page.hwnd, page.createProject, L"选择一个新文件夹，在里面新建行为分析项目。");
    AddButtonTip(page.tooltip, page.hwnd, page.open, L"打开已有的行为分析项目。");
    AddButtonTip(page.tooltip, page.hwnd, page.retry, L"按上次的项目和采样重新读取一次。");
    AddButtonTip(page.tooltip, page.hwnd, page.timeline.hwnd(), L"按时间排列事件；右键可以只看某段时间或清除时间范围。");
    AddButtonTip(page.tooltip, page.hwnd, page.replaySample, L"读取所选采样的全部事件。");
    AddButtonTip(page.tooltip, page.hwnd, page.cancelChoice, L"取消采样预览，回到当前项目。");
    AddButtonTip(page.tooltip, page.hwnd, page.livePid, L"要监控的进程 PID（十进制）。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveProvider, L"要记录的 ETW 提供程序 GUID。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveStop, L"停止本次监控，恢复目标进程；会先确认。收尾失败时可以再点一次重试。");
    AddButtonTip(page.tooltip, page.hwnd, page.livePauseAll, L"暂停本次监控自动跟踪的全部目标；会先确认。其它事件继续记录。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveResumeTransfer, L"让本次监控暂停的全部目标继续运行；会先确认。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveApi, L"选中时监控 API 调用；取消时只记录一个 ETW 提供程序。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiSource, L"选择从哪里开始监控。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiArguments, L"勾选后启动时带上命令行参数；取消勾选会保留已填的参数。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiAdministrator, L"以管理员权限启动程序，默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExplorerParent, L"让程序看起来由资源管理器启动，默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiHoldAtStart, L"程序启动并开始监控后先暂停主线程，点“继续全部”再运行；默认关闭。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiPowerShellCommand, L"要执行的 PowerShell 命令，可以多行。");
    AddButtonTip(page.tooltip, page.hwnd, page.processRefresh, L"重新读取进程列表。开始监控前会再次核对所选进程。");
    AddButtonTip(page.tooltip, page.hwnd, page.wholeProcess, L"不勾选时只监控注入的线程；勾选后监控整个进程。");
    AddButtonTip(page.tooltip, page.hwnd, page.shellcode, L"十六进制字节，可以带空格和 0x 前缀。会注入到所选进程并执行。");
    AddButtonTip(page.tooltip, page.hwnd, page.existingTid, L"要追踪的线程 TID；开始时会查出它所属的进程。");
    for (const auto mode : page.startModes) AddButtonTip(page.tooltip, page.hwnd, mode, L"切换起点只改参数，点“开始监控”才会执行。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExecutableBrowse, L"选择要启动的 64 位程序，开始后自动启动并监控。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiExecutable, L"要启动的程序；实际 PID 与启动时间见监控状态。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiSession, L"JSONL 文件里记录的会话 ID（十进制）。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiCreation, L"进程启动时间的 FILETIME 原值（十进制），与 PID 一起确定进程。");
    AddButtonTip(page.tooltip, page.hwnd, page.autoTransfer, L"目标往其它进程写入代码并创建线程时，自动在那段代码上设断点并继续监控。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiPid, L"输入 PID 或进程名筛选，再从列表里选择进程。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiBrowse, L"选择要跟随的 API 记录文件（JSONL）。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiDuration, L"从监控就绪开始计时，0 表示一直监控，最多 4294967 秒。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiNetworkTraffic, L"同时记录目标进程的网络流量，保存在同一个采样里；不解密 HTTPS。");
    AddButtonTip(page.tooltip, page.hwnd, page.apiCaptureAgentEtw, L"同时记录 ETW 事件，保存在同一个采样里；使用“监控筛选”里的 ETW 设置。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveStart, L"按所选起点开始监控，结果保存到当前项目；附加、注入和追踪会先确认。");
    AddButtonTip(page.tooltip, page.hwnd, page.liveFollow, L"回到正在进行或最近一次监控的采样；只记录 ETW 时暂停或恢复刷新。");
    AddButtonTip(page.tooltip, page.hwnd, page.previousWindow, L"往前读取一页更早的事件；翻页期间暂停跟随最新数据，监控不受影响。");
    AddButtonTip(page.tooltip, page.hwnd, page.nextWindow, L"回到上一次查看的那一页。");
    AddButtonTip(page.tooltip, page.hwnd, page.latestWindow, L"读取最新的事件，并恢复自动跟随。");
    AddButtonTip(page.tooltip, page.hwnd, page.memoryPayload, L"查看并导出该采样里保存的内存内容；选中的事件带地址时会预先填好。");
    // 复用既有键盘遍历子类，不另加全局快捷键；筛选区、关系图与详情区的控件由各自文件给出。
    std::vector<HWND> navigable{page.createProject, page.open, page.viewSettings, page.viewSamples, page.retry,
        page.sampleChoice, page.replaySample, page.cancelChoice,
        page.previousWindow, page.nextWindow, page.latestWindow, page.memoryPayload,
        page.networkExportPcap, page.networkExportJson, page.showControlBar,
        page.liveApi, page.livePid, page.liveProvider, page.apiSource, page.apiPid, page.apiSession, page.apiCreation, page.apiDuration, page.apiBrowse, page.apiPath,
        page.autoTransfer, page.apiExecutable, page.apiExecutableBrowse, page.apiNetworkTraffic, page.apiCaptureAgentEtw, page.liveStart, page.liveStop, page.liveFollow,
         page.livePauseAll, page.liveResumeTransfer,
         page.apiArguments, page.apiArgumentText, page.apiAdministrator, page.apiExplorerParent,
         page.apiHoldAtStart, page.apiPowerShellCommand,
         page.processRefresh, page.shellcode, page.wholeProcess, page.existingTid,
         page.startModes[0], page.startModes[1], page.startModes[2], page.startModes[3], page.startModes[4],
        page.timeline.hwnd(), page.list.hwnd(), page.status};
    for (const auto& region : {EventFilterTabStops(page), RelationTabStops(page), EventDetailTabStops(page)}) {
        navigable.insert(navigable.end(), region.begin(), region.end());
    }
    for (const HWND child : navigable) {
        if (!::SetWindowSubclass(child, NavigateControls, 1, reinterpret_cast<DWORD_PTR>(&page))) return false;
    }
    Ui::SetWindowFontRecursive(page.hwnd);
    UpdateLiveControls(page);
    UpdateStatus(page);
    UpdateDetails(page);
    Layout(page);
    return true;
}

// 输入当前树选择，返回已采强实例；API调用方与实际原生目标分别取各自原字段。
std::optional<Ksword::BehaviorAnalysis::ApiTargetIdentity> SelectedTreeObject(const Page& page)
{
    using Identity = Ksword::BehaviorAnalysis::ApiTargetIdentity;
    const auto* history = page.transferTree.History(); // 独立历史保留原生真实执行线程。
    const auto* execution = page.transferTree.Execution(); // 候选只在原生叶取目标，不从请求值推断。
    const auto* source = history ? &history->sourceDocument : execution ? &execution->sourceDocument : nullptr;
    if (source)
    {
        const auto* native = source->find("native"); // 已经由归档读端核验的原文档。
        const auto* target = native ? native->find("target") : nullptr;
        const auto* thread = native ? native->find("thread") : nullptr;
        const auto number = [](const Ksword::Evidence::JsonValue* object, std::string_view field)
        {
            std::uint64_t value = 0; // 缺值保持0，后续不授予对象动作资格。
            const auto* item = object ? object->find(field) : nullptr;
            return item && item->tryGetU64(value) ? value : 0;
        };
        const auto pid = number(target, "pid"); // 进程与线程编号都必须可由原平台类型表示。
        const auto tid = number(thread, "tid");
        Identity identity;
        if (!pid || pid > MAXDWORD) return {};
        identity.pid = static_cast<std::uint32_t>(pid);
        identity.processCreation = number(target, "creationFileTime");
        if (tid && tid <= MAXDWORD)
        {
            identity.tid = static_cast<std::uint32_t>(tid);
            identity.threadCreation = number(thread, "creationFileTime");
        }
        return identity;
    }
    const auto* row = page.transferTree.Activate(); // 普通来源和API叶都取原包调用方身份。
    if (!row) row = SelectedBehaviorRecord(page);
    if (!row)
    {
        if (const auto process = page.transferTree.FileSourceProcess())
        {
            return Identity{process->first, process->second}; // 文件源父节点只暴露原包核验过的强进程实例。
        }
    }
    if (!row || row->apiName.empty() || !row->headerPid.value_or(0)) return {};
    return Identity{*row->headerPid, row->apiReaderCreation100ns};
}

// 输入原控制器成员快照，输出用户状态；意图接纳与实际Held/清退始终分开。
std::wstring MemberStatusText(const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& member)
{
    // 结论在前：收尾、暂停、追踪；错误码放末尾括号（lg1-13）。
    std::wstring text = member.cleanupPending ? L"正在恢复" :
        member.awaitingRequest ? L"等待下一次调用后恢复追踪" : member.pausePending ? L"正在暂停" :
        member.heldComplete ? L"已暂停" : member.held ? L"部分线程已暂停" :
        member.tracking ? L"正在追踪" : L"未追踪";
    if (member.requestRevision > member.appliedRevision) text += L" · 操作正在应用";
    if (member.error || member.nativeError) {
        text += L"（错误 " + std::to_wstring(member.error ? member.error : member.nativeError) + L"）";
    }
    if (!member.active) text = L"已停止 · " + text;
    return text;
}

// 输入原worker线程事实，输出追踪能力和已有恢复入口；unsupported不与暂停失败混为一谈。
std::wstring ThreadTrackingStatusText(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    if (state && state->trackingControlSupported)
    {
        std::wstring text = state->tracking ? L"正在追踪该线程" : state->trackingExcluded ?
            L"已取消追踪该线程" : L"线程追踪还没有就绪"; // 未就绪与已取消分开显示。
        if (state->requestRevision != state->appliedRevision && !state->error && !state->trackingError)
        {
            text += L" · 操作正在应用";
        }
        if (state->trackingError) {
            text += L"（" + WideAscii(state->trackingStage) + L"，错误 " + std::to_wstring(state->trackingError) + L"）";
        }
        if (state->sourceScopeIncomplete)
        {
            // 取消线程追踪后，进程级保护无法逐线程撤销，记录范围仍可能包含该线程。
            text += L" · 取消追踪后仍可能记录到该线程的部分事件";
        }
        return text; // 菜单资格仍按 can 字段判断，不从文字推断。
    }
    // 不支持线程级追踪控制：只说明结论与可用的恢复方式，阶段与错误码放末尾括号。
    std::wstring text = L"该线程不支持单独取消追踪";
    const auto recovery = state ? state->recovery : Control::ThreadRecovery::ReselectCurrentOwner; // 可用的恢复方式。
    if (recovery == Control::ThreadRecovery::AwaitCleanup)
    {
        text += L" · 正在恢复该线程";
    }
    else if (recovery == Control::ThreadRecovery::ResumeOwnedSuspend)
    {
        text += L" · 可以用“恢复线程”取消本次监控的暂停";
    }
    else if (recovery == Control::ThreadRecovery::ReselectCurrentOwner)
    {
        text += L" · 线程状态已变化，请重新选择操作";
    }
    text += L"（" + WideAscii(state ? state->trackingStage : Control::kThreadTrackingStage) + L"，错误 " +
        std::to_wstring(state ? state->trackingError : Control::kThreadTrackingError) + L"）";
    return text;
}

// 输入原worker线程事实，返回实际票据与错误；不从stage字符串推导动作资格。
std::wstring ThreadStatusText(const std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState>& state)
{
    if (!state) return L"正在确认该线程";
    // 结论在前；阶段与错误码放末尾括号。
    std::wstring text = state->exited ? L"线程已退出，可查看已保存的数据" :
        state->cleanupPending ? L"正在恢复该线程" :
        !state->active ? L"该线程的监控已结束" :
        state->error ? L"线程操作没有完成" :
        state->requestRevision != state->appliedRevision ? L"操作正在应用" :
        state->suspendOwned ? L"本次监控已暂停该线程；“恢复线程”只取消这一次暂停" : L"本次监控没有暂停该线程";
    if (state->error || state->firstError) {
        text += L"（" + WideAscii(state->stage) + L"，错误 " + std::to_wstring(state->error ? state->error : state->firstError) + L"）";
    }
    text += L" · " + ThreadTrackingStatusText(state); // 树、画布、事件页和控制条显示同一追踪状态。
    return text;
}

// 输入当前页面，返回明确选择时冻结且仍匹配的完整线程；刷新不得补齐新owner字段。
std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget> SelectedThreadControl(const Page& page)
{
    const auto* archive = DisplayedArchive(page); // 用户正在看的实际结果归属，与启动草稿分开。
    const auto object = SelectedTreeObject(page); // 只接原节点已采强线程身份。
    if (page.liveView || page.retiring || !archive || !archive->sample || !object || !object->tid ||
        !page.selectedThreadControl || page.selectedThreadGeneration != page.live.Generation() ||
        !SameLiveReplaySample(*archive->sample, page.live.ReadStatus())) return {};
    const auto& target = *page.selectedThreadControl; // 不以新的活动成员回填原选择时的owner。
    if (target.sampleId != archive->sample->sampleId || target.pid != object->pid ||
        target.processCreation != object->processCreation || target.tid != object->tid ||
        target.threadCreation != object->threadCreation) return {};
    const auto member = page.live.ReadApiMember(target.pid, target.processCreation, target.sampleId);
    if (!member || member->sessionId != target.sessionId || member->epoch != target.epoch ||
        member->backendInstanceId != target.backendInstanceId) return {};
    return target;
}

// 只由鼠标/键盘明确选择或打开菜单调用；Query交原worker，采样刷新不会批量查询线程。
void QuerySelectedThread(Page& page)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    page.selectedThreadControl.reset(); // 选择进程/文件/分组也撤销上一线程的动作资格。
    const auto object = SelectedTreeObject(page);
    const auto* archive = DisplayedArchive(page);
    if (page.liveView || page.retiring || !object || !object->tid || !object->threadCreation ||
        !archive || !archive->sample || !SameLiveReplaySample(*archive->sample, page.live.ReadStatus())) return;
    const auto member = page.live.ReadApiMember(object->pid, object->processCreation, archive->sample->sampleId);
    if (!member) return;
    const Control::ThreadTarget target{member->sampleId, member->sessionId, member->epoch, member->backendInstanceId,
        object->pid, object->processCreation, object->tid, object->threadCreation}; // 八字段在同次选择冻结。
    const auto state = page.live.ReadApiThread(target); // 明确重新选择可重试上次失败；定时刷新不调用本函数。
    const bool retry = state && state->requestQuery && !state->exited && !state->cleanupPending &&
        (state->error || (state->trackingError && state->trackingError != ERROR_IO_PENDING));
    const bool accepted = retry ? state->requestQuery() : page.live.SetApiThreadAction(target, Control::ThreadAction::Query);
    if (accepted)
    {
        page.selectedThreadControl = target;
        page.selectedThreadGeneration = page.live.Generation(); // 复用原Light轮次，不创建新会话标识。
    }
}

// 输入本次工具条状态，输出两项线程资格与完整目标提示；只读typed状态，无I/O。
void PublishSelectedThreadControls(const Page& page, LightNativeControlState& state)
{
    const auto target = SelectedThreadControl(page); // 明确选择之外的成员不能使按钮启用。
    state.threadScope = L"请在关系图里选择一个正在监控的线程；历史采样或没有记录启动时间的线程不能控制。";
    if (!target) return;
    const auto thread = page.live.ReadApiThread(*target); // 两项资格与状态使用同次原worker快照。
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::PauseThread)] = thread && thread->canPause;
    state.enabled[static_cast<std::size_t>(LightNativeControlAction::ResumeThread)] = thread && thread->canResume;
    // 线程范围：进程与线程用“PID/TID · 启动于”显示，监控会话标识放最后一行（排查用）。
    state.threadScope = L"进程：" + TargetIdentityText(target->pid, target->processCreation) +
        L"\r\n线程：TID " + std::to_wstring(target->tid) + L" · " + Ui::FormatStartedAt(target->threadCreation) +
        L"\r\n" + ThreadStatusText(thread) + L"\r\n采样 " + WideAscii(target->sampleId) + L" · 监控会话 " +
        WideAscii(target->sessionId) + L" / " + WideAscii(target->epoch) + L" / " + WideAscii(target->backendInstanceId);
}

// 原工具条回调冻结当前已发布选择，原owner再校验完整身份及typed资格后只发布意图。
void SubmitSelectedThread(Page& page, bool paused)
{
    const auto target = SelectedThreadControl(page); // 点击不重建owner或将线程操作回退为进程动作。
    using Action = Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction;
    const bool accepted = target && page.live.SetApiThreadAction(*target, paused ? Action::Pause : Action::Resume);
    ReportResult(page, accepted ? Ui::MessageLevel::Info : Ui::MessageLevel::Warning,
        accepted ? L"已提交，正在应用到该线程。" : L"线程状态已经变化，请重新选择操作。");
    UpdateLiveControls(page);
    UpdateStatus(page); // 受理与实际状态分别显示，不把请求成功当作线程已经运行。
}

// 页内原节拍调用，无I/O；只在同采样原owner仍承认该已采强实例时显示活状态。
std::wstring SelectedMemberStatus(const Page& page)
{
    const auto* archive = DisplayedArchive(page);
    const auto object = SelectedTreeObject(page);
    if (!archive || !archive->sample || !object || !object->processCreation) return {};
    const auto live = page.live.ReadStatus(); // 项目/采样/描述完整身份仍须匹配。
    if (!SameLiveReplaySample(*archive->sample, live)) return {};
    const auto member = page.live.ReadApiMember(object->pid, object->processCreation, archive->sample->sampleId);
    if (object->tid)
    {
        const auto target = SelectedThreadControl(page); // 线程显示自己的票据，不能沿用整进程Held状态。
        return L"TID " + std::to_wstring(object->tid) + L" · " + (target ? ThreadStatusText(page.live.ReadApiThread(*target)) :
            std::wstring(L"该线程不在正在进行的监控中，可查看已保存的数据"));
    }
    return member ? L"PID " + std::to_wstring(object->pid) + L" · " + MemberStatusText(*member) : std::wstring{};
}

// 独立宿主只容纳原线程详情页，不另建线程采集或动作实现。
struct ThreadDetailHost {
    HWND child = nullptr;
    Ksword::BehaviorAnalysis::ApiTargetIdentity target;
    std::wstring archived;
};

LRESULT CALLBACK ThreadDetailHostProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<ThreadDetailHost*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        state = new ThreadDetailHost(*static_cast<ThreadDetailHost*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams));
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        state->child = ProcessDetail::ProcessDetailPage::Create(hwnd, state->target.pid, state->target.processCreation, area);
        if (!state->child) return -1;
        if (!ProcessDetail::ProcessDetailPage::NavigateThreadInstance(state->child, state->target.pid,
            state->target.processCreation, state->target.tid, state->target.threadCreation, state->archived)) return -1;
        return 0;
    }
    case WM_SIZE:
        ::MoveWindow(state->child, 0, 0, LOWORD(lp), HIWORD(lp), TRUE);
        return 0;
    case Ui::kBeginNativeRetirementMessage:
    case Ui::kPollNativeRetirementMessage:
    case Ui::kCancelNativeRetirementMessage:
        return state->child ? ::SendMessageW(state->child, message, wp, lp) : 0;
    case WM_NCDESTROY:
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete state;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

bool OpenThreadInstance(HWND owner, const Ksword::BehaviorAnalysis::ApiTargetIdentity& target, std::wstring archived) {
    if (!target.pid || !target.processCreation || !target.tid || !target.threadCreation) return false;
    WNDCLASSW wc{};
    wc.lpfnWndProc = ThreadDetailHostProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisThreadDetail";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    ThreadDetailHost input{nullptr, target, std::move(archived)};
    const auto title = L"线程实例详情 · PID " + std::to_wstring(target.pid) + L" / TID " + std::to_wstring(target.tid);
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, title.c_str(), WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        work.left, work.top, (std::min)(Scale(1100), static_cast<int>(work.right - work.left)),
        (std::min)(Scale(760), static_cast<int>(work.bottom - work.top)), ::GetAncestor(owner, GA_ROOT),
        nullptr, wc.hInstance, &input) != nullptr;
}

void CloseObjectDump(Page& page) {
    auto draft = std::move(page.dumpDraft);
    if (draft && draft->hwnd) ::DestroyWindow(draft->hwnd);
}

void LayoutObjectDump(ObjectDumpDraft& draft) {
    RECT area{}; ::GetClientRect(draft.hwnd, &area);
    const int edge = Scale(6), padding = Scale(16), row = Scale(28), gap = Scale(8);
    const int width = (std::max)(1, static_cast<int>(area.right) - 2 * edge);
    const int fieldWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL) - 2 * padding);
    ::MoveWindow(draft.summary, padding, padding, fieldWidth, Scale(88), TRUE);
    int y = padding + Scale(96);
    const std::array fields{draft.address, draft.length, draft.backend};
    for (std::size_t index = 0; index < fields.size(); ++index) {
        ::MoveWindow(draft.labels[index], padding, y, fieldWidth, Scale(24), TRUE);
        ::MoveWindow(fields[index], padding, y + Scale(24), fieldWidth, index == 2 ? row * 4 : row, TRUE);
        y += Scale(24) + row + gap;
    }
    const std::array actions{draft.submit, draft.close};
    const int actionHeight = Ui::LayoutParameterActions(actions, 0, 0, width, Scale(140), row, gap, false);
    const int footer = (std::max)(edge, static_cast<int>(area.bottom) - Scale(60) - actionHeight - edge);
    draft.parameters.Layout(edge, edge, width, (std::max)(1, footer - gap - edge), y + padding);
    ::MoveWindow(draft.status, edge, footer, width, Scale(56), TRUE);
    Ui::LayoutParameterActions(actions, edge, footer + Scale(60), width, Scale(140), row, gap);
}

void ExportObjectDump(Page& page) {
    if (!page.dumpDraft || page.retiring || page.filterEdits->running()) return;
    auto& draft = *page.dumpDraft;
    const auto sample = draft.sample;
    const auto target = draft.target;
    const auto* archive = DisplayedArchive(page);
    const auto verify = page.live.ApiMemberReadVerifier(draft.member);
    if (!archive || archive->sample != sample || draft.generation != page.live.Generation() ||
        !SameLiveReplaySample(sample, page.live.ReadStatus()) || !verify || !verify()) {
        ::SetWindowTextW(draft.status, L"显示的采样或该进程的监控状态已变化，请关闭后重新选择。");
        return;
    }
    Memory::DriverMemoryReadRequest request;
    std::wstring error;
    // 统一输入规则（lg1-19）：地址一律十六进制（0x 可省），长度一律十进制；先按共享规则解析，再交给内存读取请求。
    std::uint64_t address = 0, length = 0; // 解析后的起始地址与读取长度。
    Ui::AddressParseOptions addressOptions; // 起始地址的解析规则。
    addressOptions.fieldName = L"起始地址";
    Ui::CountParseOptions lengthOptions; // 读取长度的解析规则。
    lengthOptions.fieldName = L"读取长度";
    if (!Ui::ParseAddressText(WindowText(draft.address), address, &error, addressOptions) ||
        !Ui::ParseDecimalCount(WindowText(draft.length), length, &error, lengthOptions)) {
        ::SetWindowTextW(draft.status, error.c_str());
        return;
    }
    if (!Memory::ParseReadRequest(std::to_wstring(target.pid), Ui::FormatAddress(address),
        std::to_wstring(length), request, error)) {
        ::SetWindowTextW(draft.status, error.c_str());
        return;
    }
    const auto backend = ::SendMessageW(draft.backend, CB_GETCURSEL, 0, 0);
    if (backend != 0 && backend != 1) return;
    const HWND hwnd = page.hwnd, dialog = draft.hwnd;
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    Ui::TextExportDestination destination;
    const auto chosen = Ui::ChooseTextExportDestination(dialog, L"memory-range.bin", L"导出进程内存",
        L"二进制文件 (*.bin)\0*.bin\0所有文件\0*.*\0", L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected ||
        !page.dumpDraft || page.dumpDraft->hwnd != dialog) return;
    if (chosen != Ui::SaveTextFileResult::Saved) {
        if (chosen == Ui::SaveTextFileResult::Failed) ::SetWindowTextW(page.dumpDraft->status, error.c_str());
        return;
    }
    if (!verify() || page.retiring || page.filterEdits->running()) return;
    ::EnableWindow(page.dumpDraft->submit, FALSE);
    ::SetWindowTextW(page.dumpDraft->status, L"正在确认进程并读取内存…");
    page.filterEdits->request([target, request, backend, verify, destination, sample] {
        using ks::r3::common::UniqueHandle;
        UniqueHandle process, threadProcess, thread;
        std::wstring failure;
        if (!verify()) return std::wstring(L"该进程的监控状态已变化，没有导出。");
        if (!ks::r3::process_detail::OpenVerifiedProcessActionTarget(target.pid, target.processCreation,
            SYNCHRONIZE | (backend == 0 ? PROCESS_VM_READ : 0), process, failure)) return failure;
        if (target.tid && !ks::r3::process_detail::OpenVerifiedThreadActionTarget(target.pid, target.processCreation,
            target.tid, target.threadCreation, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, threadProcess, thread, failure)) return failure;
        const auto alive = [&] {
            return ::WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT &&
                (!target.tid || ::WaitForSingleObject(thread.get(), 0) == WAIT_TIMEOUT) && verify();
        };
        if (!alive()) return std::wstring(L"进程已退出或监控状态已变化，没有导出。");
        std::vector<std::uint8_t> bytes;
        if (backend == 1) {
            Memory::DriverMemoryClient client; // 既有ArkDriverClient门面，不引入原始IOCTL或新驱动。
            auto result = client.ReadMemoryVerified(request, target.processCreation); // 内核读取同时核验菜单冻结的原强实例。
            if (!result.success || result.bytes.size() != request.length) return L"内核读取没有读全，没有导出：" + result.statusText;
            bytes = std::move(result.bytes);
        } else {
            bytes.resize(request.length);
            SIZE_T read = 0;
            if (!::ReadProcessMemory(process.get(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(request.address)),
                bytes.data(), bytes.size(), &read) || read != bytes.size())
            {
                const DWORD readError = ::GetLastError(); // 读取失败的 Win32 错误码，先取出再拼文字。
                return L"用户态读取没有读全，没有导出：已读 " + std::to_wstring(read) + L" 字节，可改用内核读取（错误 " +
                    std::to_wstring(readError) + L"）";
            }
        }
        if (!alive()) return std::wstring(L"读取期间进程退出或监控状态变化，没有导出。");
        const auto description = L"sample=" + WideAscii(sample.sampleId) + L" PID=" + std::to_wstring(target.pid) +
            L" creation=" + std::to_wstring(target.processCreation) + L" TID=" + std::to_wstring(target.tid) +
            L" threadCreation=" + std::to_wstring(target.threadCreation) + L" address=" + std::to_wstring(request.address) +
            L" bytes=" + std::to_wstring(bytes.size()) + (backend == 0 ? L" R3" : L" R0");
        if (Ui::WriteBinaryToDestination(destination, bytes, L"行为分析现场内存范围", description, &failure) != Ui::SaveTextFileResult::Saved)
            return failure;
        return L"已导出 " + std::to_wstring(bytes.size()) + L" 字节：" + destination.path.data();
    }, [&page, dialog](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception) {
        // 结果同时显示在导出窗口状态行和本页消息条。
        const std::wstring text = exception || !result ? std::wstring(L"导出内存失败，请重试。") : *result;
        if (page.dumpDraft && page.dumpDraft->hwnd == dialog) {
            ::SetWindowTextW(page.dumpDraft->status, text.c_str());
            ::EnableWindow(page.dumpDraft->submit, !page.retiring);
        }
        ReportResult(page, ResultLevelOf(text), text);
    });
    if (!page.filterEdits->running() && page.dumpDraft) {
        ::EnableWindow(page.dumpDraft->submit, !page.retiring);
        ::SetWindowTextW(page.dumpDraft->status, L"上一次导出还在进行，请稍后重试。");
    }
}

LRESULT CALLBACK ObjectDumpNavigate(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
    auto* page = reinterpret_cast<Page*>(data);
    if (!page->dumpDraft) return ::DefSubclassProc(hwnd, message, wp, lp);
    auto& draft = *page->dumpDraft;
    if (message == WM_KEYDOWN && wp == VK_TAB) {
        const bool reverse = (::GetKeyState(VK_SHIFT) & 0x8000) != 0;
        const auto next = ::GetNextDlgTabItem(draft.hwnd, hwnd, reverse);
        if (next) { draft.parameters.Reveal(next); ::SetFocus(next); }
        return 0;
    }
    if (message == WM_KEYDOWN && wp == VK_ESCAPE) { CloseObjectDump(*page); return 0; }
    if (message == WM_KEYDOWN && wp == VK_RETURN && (hwnd == draft.submit || hwnd == draft.close)) {
        if (!(lp & (1LL << 30)) && ::IsWindowEnabled(hwnd)) ::SendMessageW(hwnd, BM_CLICK, 0, 0);
        return 0;
    }
    if (message == WM_CHAR && (wp == L'\t' || wp == L'\r')) return 0;
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

LRESULT CALLBACK ObjectDumpProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = static_cast<Page*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
        page->dumpDraft->hwnd = hwnd;
    }
    if (!page || !page->dumpDraft) return ::DefWindowProcW(hwnd, message, wp, lp);
    auto& draft = *page->dumpDraft;
    switch (message) {
    case WM_CREATE: {
        if (!draft.parameters.Create(hwnd)) return -1;
        const auto body = draft.parameters.Body();
        // summary：导出对象（进程/线程以“PID · 启动于”显示），读取的是正在运行的进程内存。
        const auto summary = L"读取正在运行的进程内存 · 采样 " + WideAscii(draft.sample.sampleId) + L"\r\n进程：" +
            TargetIdentityText(draft.target.pid, draft.target.processCreation) + (draft.target.tid ? L"\r\n线程：TID " +
            std::to_wstring(draft.target.tid) + L" · " + Ui::FormatStartedAt(draft.target.threadCreation) : std::wstring{});
        draft.summary = Ui::CreateText(body, 0, summary, 0, 0, 1, 1);
        const std::array labels{L"起始地址（十六进制，0x 可省）", L"读取长度（字节，十进制）", L"读取方式"};
        for (std::size_t i = 0; i < labels.size(); ++i) draft.labels[i] = Ui::CreateText(body, 0, labels[i], 0, 0, 1, 1);
        draft.address = MakeEdit(body, 61001, ES_AUTOHSCROLL);
        draft.length = MakeEdit(body, 61002, ES_AUTOHSCROLL);
        ::SetWindowTextW(draft.length, L"4096");
        // 选中事件里有同一进程的已知地址时预填起始地址（lg1-19），用户仍可修改。
        if (draft.initialAddress) ::SetWindowTextW(draft.address, Ui::FormatAddress(*draft.initialAddress).c_str());
        draft.backend = ::CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
            0, 0, 1, 1, body, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(61003)), ::GetModuleHandleW(nullptr), nullptr);
        ::SendMessageW(draft.backend, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"用户态读取（ReadProcessMemory）"));
        ::SendMessageW(draft.backend, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"内核读取（KSword 驱动）"));
        ::SendMessageW(draft.backend, CB_SETCURSEL, 0, 0);
        // status：说明下一步；预填了地址时写明地址来自选中事件的哪个字段。
        const std::wstring statusText = draft.initialAddress ?
            L"起始地址取自选中事件的“" + draft.initialAddressLabel + L"”，确认长度后点“读取并导出”。" :
            std::wstring(L"填写起始地址和长度后点“读取并导出”。");
        draft.status = Ui::CreateText(hwnd, 0, statusText, 0, 0, 1, 1);
        draft.submit = Ui::CreateButton(hwnd, IDOK, L"读取并导出…", 0, 0, 1, 1, Ui::ButtonRole::Primary);
        draft.close = Ui::CreateButton(hwnd, IDCANCEL, L"关闭", 0, 0, 1, 1);
        for (const auto control : {draft.address, draft.length, draft.backend, draft.submit, draft.close})
            ::SetWindowSubclass(control, ObjectDumpNavigate, 1, reinterpret_cast<DWORD_PTR>(page));
        Ui::SetWindowFontRecursive(hwnd);
        LayoutObjectDump(draft);
        return 0;
    }
    case WM_SIZE: LayoutObjectDump(draft); return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK && HIWORD(wp) == BN_CLICKED) { ExportObjectDump(*page); return 0; }
        if (LOWORD(wp) == IDCANCEL) { CloseObjectDump(*page); return 0; }
        break;
    case WM_CLOSE: CloseObjectDump(*page); return 0;
    case WM_DRAWITEM: Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp)); return TRUE;
    case WM_CTLCOLORSTATIC:
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case WM_GETMINMAXINFO: reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {Scale(320), Scale(300)}; return 0;
    case WM_ERASEBKGND: {
        RECT area{}; ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush()); return 1;
    }
    case WM_NCDESTROY: ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

// OpenObjectDump 打开“导出现场内存范围”窗口。入参 initialAddress：同一进程在选中事件里的已知地址（可空），
// 有值时预填起始地址并在状态行写明来源（lg1-19）。
void OpenObjectDump(Page& page, const ProjectReplayRequest& sample,
    const Ksword::BehaviorAnalysis::ApiTargetIdentity& target,
    const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& member,
    const std::optional<EventAddress>& initialAddress) {
    const auto verify = page.live.ApiMemberReadVerifier(member);
    if (!verify || !verify() || (target.tid && !target.threadCreation)) return;
    CloseObjectDump(page);
    page.dumpDraft = std::make_unique<ObjectDumpDraft>();
    page.dumpDraft->target = target; page.dumpDraft->member = member; page.dumpDraft->sample = sample;
    page.dumpDraft->generation = page.live.Generation();
    if (initialAddress)
    {
        page.dumpDraft->initialAddress = initialAddress->address;
        page.dumpDraft->initialAddressLabel = initialAddress->label;
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = ObjectDumpProc; wc.hInstance = ::GetModuleHandleW(nullptr);
    wc.hCursor = ::LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = L"KswordLight.BehaviorAnalysisObjectDump";
    if (!::RegisterClassW(&wc) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) { page.dumpDraft.reset(); return; }
    RECT work{}; ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const auto window = ::CreateWindowExW(WS_EX_CONTROLPARENT | WS_EX_TOOLWINDOW, wc.lpszClassName, L"导出现场内存范围 · R3 / R0",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN, work.left, work.top,
        (std::min)(Scale(600), static_cast<int>(work.right - work.left)),
        (std::min)(Scale(560), static_cast<int>(work.bottom - work.top)), ::GetAncestor(page.hwnd, GA_ROOT), nullptr, wc.hInstance, &page);
    if (!window) page.dumpDraft.reset();
}

// 普通来源、API原包和原生历史共用对象菜单；菜单期间只保留值，不借用会刷新的节点。
// 进程/线程的显示文字：“PID 1234 · 启动于 …”（节点身份里没有进程名）。
// 调用：TargetIdentityText(pid, creation)；返回一行文字。
std::wstring TargetIdentityText(std::uint32_t pid, std::uint64_t creation)
{
    return L"PID " + std::to_wstring(pid) + L" · " + Ui::FormatStartedAt(creation);
}

// 关系图节点“暂停/恢复/取消追踪”前确认（lg1-2）。
// 调用：ConfirmNodeAction(page, action, object)；入参 action：10 暂停、11 恢复、12 取消追踪；object：节点的进程/线程身份。
// 返回：用户确认为 true。
bool ConfirmNodeAction(Page& page, int action, const Ksword::BehaviorAnalysis::ApiTargetIdentity& object)
{
    const bool thread = object.tid != 0; // true：线程节点；false：进程节点。
    Ui::ConfirmActionRequest request;    // 确认框内容。
    request.targets.push_back({L"进程", TargetIdentityText(object.pid, object.processCreation)});
    if (thread) request.targets.push_back({L"线程", L"TID " + std::to_wstring(object.tid) + L" · " + Ui::FormatStartedAt(object.threadCreation)});
    if (action == 10)
    {
        request.title = thread ? L"暂停线程" : L"暂停进程";
        request.consequence = thread ? L"该线程会停止执行，直到恢复；进程的其它线程不受影响。" :
            L"该进程的所有线程会停止执行，窗口可能失去响应，直到恢复。";
        request.reversibility = L"可以在同一菜单里选“恢复”。";
    }
    else if (action == 11)
    {
        request.title = thread ? L"恢复线程" : L"恢复进程";
        request.consequence = L"本次监控暂停的执行会继续，目标会接着运行可能有害的代码。";
        request.reversibility = L"可以再次暂停。";
        request.risk = Ui::ConfirmRisk::Normal;
    }
    else
    {
        request.title = L"取消追踪";
        request.consequence = thread ? L"之后不再记录该线程的新事件，已保存的事件保留。" :
            L"之后不再记录该进程的新事件，已保存的事件保留。";
        request.reversibility = L"可以在同一菜单里选“继续追踪”。";
        request.risk = Ui::ConfirmRisk::Normal;
    }
    request.confirmText = request.title;
    return Ui::ConfirmAction(page.hwnd, request);
}

// “暂停全部/继续全部”前确认（lg1-2）。
// 调用：ConfirmPauseAll(page, pause)；入参 pause：true 暂停、false 继续。返回：用户确认为 true。
bool ConfirmPauseAll(Page& page, bool pause)
{
    const auto targets = page.live.ReadApiTargets(); // 本次监控登记的目标。
    Ui::ConfirmActionRequest request;                // 确认框内容。
    request.title = pause ? L"暂停全部" : L"继续全部";
    request.heading = pause ? L"暂停本次监控的全部目标？" : L"让本次监控暂停的全部目标继续运行？";
    request.targets.push_back({L"采样", WideAscii(page.liveStatus.capture.sampleId)});
    if (page.liveStatus.capture.pid)
    {
        request.targets.push_back({L"起始进程", TargetIdentityText(page.liveStatus.capture.pid, page.liveStatus.capture.creationFileTime)});
    }
    request.targets.push_back({L"目标数", std::to_wstring(targets.size())});
    request.consequence = pause ? L"自动跟踪到的目标会停止执行，窗口可能失去响应；其它事件继续记录。" :
        L"被暂停的目标（包括启动时先暂停的主线程）会继续执行。";
    request.reversibility = pause ? L"可以点“继续全部”恢复。" : L"可以再点“暂停全部”。";
    request.risk = pause ? Ui::ConfirmRisk::High : Ui::ConfirmRisk::Normal;
    request.confirmText = request.title;
    return Ui::ConfirmAction(page.hwnd, request);
}

// “停止监控”前确认（lg1-2）；只剩收尾重试时不再确认。
// 调用：ConfirmStopMonitoring(page, status)；入参 status：点击时读到的监控状态。返回：可以继续停止为 true。
bool ConfirmStopMonitoring(Page& page, const NativeLiveSnapshot& status)
{
    if (status.cleanupPending && !status.active) return true; // 重试收尾只做恢复，不需要确认。
    Ui::ConfirmActionRequest request; // 确认框内容。
    request.title = L"停止监控";
    request.heading = L"停止本次监控？";
    request.targets.push_back({L"采样", WideAscii(status.capture.sampleId)});
    if (status.capture.pid)
    {
        request.targets.push_back({L"起始进程", TargetIdentityText(status.capture.pid, status.capture.creationFileTime)});
    }
    request.consequence = L"不再记录新事件，已记录的事件保留在采样里；本次监控暂停的目标会恢复运行。";
    request.reversibility = L"停止后不能接着这次继续，需要重新开始监控。";
    request.confirmText = L"停止监控";
    return Ui::ConfirmAction(page.hwnd, request);
}

void ObjectContextMenu(Page& page, POINT point)
{
    using Control = Ksword::BehaviorAnalysis::ApiTransferControl;
    const auto object = SelectedTreeObject(page); // 历史观察本身没有活控制权。
    const auto* archive = DisplayedArchive(page);
    if (!object || !archive || !archive->sample || page.liveView || page.retiring) return;
    const auto sample = *archive->sample; // 冻结项目、采样和描述散列，不能跨回放选择使用。
    const auto* selectedHistory = page.transferTree.History(); // 冻结完整原来源，菜单期间选择变化不能改写详情对象。
    const auto history = selectedHistory ? std::optional(*selectedHistory) : std::nullopt;
    const auto* selectedExecution = page.transferTree.Execution();
    const auto execution = selectedExecution ? std::optional(*selectedExecution) : std::nullopt;
    const auto* selectedRow = page.transferTree.Activate();
    if (!selectedRow) selectedRow = SelectedBehaviorRecord(page);
    const auto row = selectedRow ? std::optional(*selectedRow) : std::nullopt;
    const auto live = page.live.ReadStatus();
    const auto member = SameLiveReplaySample(sample, live) && object->processCreation ?
        page.live.ReadApiMember(object->pid, object->processCreation, sample.sampleId) : std::nullopt;
    const HWND hwnd = page.hwnd; // 嵌套菜单可能销毁页面，返回后先检查真实宿主。
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    const auto generation = page.live.Generation();
    const bool processActions = !object->tid; // 线程节点不能把线程暂停/恢复偷换为整进程动作。
    QuerySelectedThread(page); // 菜单由用户明确打开，冻结本次强线程及owner，不在定时刷新中查询。
    const auto threadTarget = SelectedThreadControl(page);
    const auto thread = threadTarget ? page.live.ReadApiThread(*threadTarget) : std::nullopt;
    const auto readVerifier = member ? page.live.ApiMemberReadVerifier(*member) : std::function<bool()>{};
    // controlReason：暂停/恢复/追踪类动作整体不可用时的原因（菜单里灰显项后面显示）。
    const std::wstring controlReason = !object->processCreation ? L"没有记录启动时间，只能查看已保存的数据" :
        !member ? L"该进程不在正在进行的监控中" : object->tid && !thread ? L"正在确认该线程" :
        object->tid && thread->exited ? L"线程已退出" : object->tid && !thread->active ? L"该线程的监控已结束" : L"当前状态不允许";
    // state：菜单末尾的一行当前状态（只读）。
    std::wstring state = !object->processCreation ? L"没有记录启动时间，只能查看已保存的数据" :
        !member ? L"不在正在进行的监控中" : object->tid ? ThreadStatusText(thread) : MemberStatusText(*member);
    if (object->tid && thread && thread->active && !thread->exited)
    {
        state = thread->cleanupPending ? L"正在恢复该线程" : thread->trackingControlSupported ?
            (thread->tracking ? L"正在追踪该线程" : L"已取消追踪该线程") : L"正在监控该线程";
    }
    const bool canPause = processActions ? member && member->canPause : thread && thread->canPause;
    const bool canResume = processActions ? member && member->canResume : thread && thread->canResume;
    const bool canStopTracking = processActions ? member && member->canStopTracking : thread && thread->canStopTracking;
    const bool canResumeTracking = processActions ? member && member->canResumeTracking : thread && thread->canResumeTracking;
    const bool canDump = readVerifier && readVerifier() && (!object->tid || object->threadCreation); // 能否导出内存。
    std::vector<Ui::PopupMenuItem> items; // 节点菜单项（lg1-33：短动词，灰显写原因）。
    items.push_back(Ui::MakeMenuItem(1, L"查看详情", row || history || execution, L"该节点没有已保存的记录"));
    items.push_back(Ui::MakeMenuItem(2, L"打开进程详情", object->pid != 0, L"该节点没有进程"));
    items.push_back(Ui::MakeMenuItem(3, L"打开线程详情", object->processCreation && object->tid && object->threadCreation,
        object->tid ? L"没有记录线程启动时间" : L"该节点不是线程"));
    items.push_back(Ui::MakeMenuItem(4, L"导出内存…", canDump, L"该进程不在正在进行的监控中，或已退出"));
    items.push_back({0, L"", true});
    items.push_back(Ui::MakeMenuItem(10, object->tid ? L"暂停线程…" : L"暂停进程…", canPause, controlReason));
    items.push_back(Ui::MakeMenuItem(11, object->tid ? L"恢复线程…" : L"恢复进程…", canResume, controlReason));
    items.push_back(Ui::MakeMenuItem(12, L"取消追踪…", canStopTracking,
        object->tid && thread && !thread->trackingControlSupported ? L"线程暂不支持取消追踪" : controlReason));
    items.push_back(Ui::MakeMenuItem(13, L"继续追踪", canResumeTracking,
        object->tid && thread && !thread->trackingControlSupported ? L"线程暂不支持继续追踪" : controlReason));
    if (object->tid) items.push_back({14, L"查看操作状态"});
    items.push_back({0, L"", true});
    items.push_back(Ui::MakeDisabledMenuItem(0, L"状态：" + state, {}));
    const auto action = Ui::ShowPopupMenuForCommand(hwnd, point, items);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected || page.retiring) return;
    if (!action) return;
    // 暂停、恢复、取消追踪会改变目标进程的运行，执行前确认（lg1-2）。
    if (action >= 10 && action <= 12 && !ConfirmNodeAction(page, static_cast<int>(action), *object)) return;
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected || page.retiring) return;
    const auto* current = DisplayedArchive(page); // 菜单泵消息后的当前来源必须仍是同份采样。
    if (!current || current->sample != sample)
    {
        ReportResult(page, Ui::MessageLevel::Warning, L"显示的采样已经切换，请在当前节点上重新操作。");
    }
    else if (action == 14)
    {
        // 保留菜单打开时的强线程及owner，回读最新typed事实；不对新owner补齐旧请求。
        const auto latest = generation == page.live.Generation() && threadTarget && SameLiveReplaySample(sample, page.live.ReadStatus())
            ? page.live.ReadApiThread(*threadTarget) : std::nullopt;
        ReportResult(page, Ui::MessageLevel::Info, latest ? ThreadStatusText(latest) : state + L" · " + ThreadTrackingStatusText(std::nullopt));
    }
    else if (action == 1)
    {
        page.selectedFile.reset(); // 使用原详情宿主呈现菜单打开时的证据，不跟随后来的树选择。
        page.selectedExecution = execution;
        page.selectedNativeHistory = history;
        page.selectedCandidate = row;
        page.selected.reset();
        page.timeline.select(std::nullopt, false);
        ListView_SetItemState(page.list.hwnd(), -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        UpdateDetails(page); // 原生文档含当时实际线程身份及寄存器，不能用当前TID补全。
    }
    else if (action == 2)
    {
        // 有启动时间时按“PID + 启动时间”打开（PID 被复用会被拒绝）；没有时按 PID 打开并提示（lg1-7）。
        const bool routed = Ui::RequestOpenProcessDetails(hwnd, object->pid, object->processCreation);
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
        if (!routed) {
            ReportResult(page, Ui::MessageLevel::Error, L"无法打开进程详情：该进程已退出，或 PID 已被其它进程使用。");
        } else if (!object->processCreation) {
            ReportResult(page, Ui::MessageLevel::Info, L"该节点没有记录进程启动时间，已按 PID 打开；PID 可能已被其它进程复用。");
        }
    }
    else if (action == 3)
    {
        const auto* source = history ? &history->sourceDocument : execution ? &execution->sourceDocument : nullptr;
        const auto archived = L"[已保存的数据 · 采样 " + WideAscii(sample.sampleId) + L"]\r\n" +
            (source ? NativeExecutionDetails(*source) : std::wstring(L"没有保存该线程的执行记录。"));
        const bool opened = OpenThreadInstance(hwnd, *object, archived);
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
        if (!opened) ReportResult(page, Ui::MessageLevel::Error, L"无法打开线程详情：该线程可能已退出。");
    }
    else if (action == 4 && member && generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()))
    {
        // 节点对应的记录（或当前选中事件）里有同一进程的地址时，导出窗口预填起始地址（lg1-19）。
        OpenObjectDump(page, sample, *object, *member,
            EventAddressForProcess(page, row ? &*row : nullptr, object->pid, object->processCreation));
    }
    else if ((action == 10 || action == 11) && !processActions && threadTarget)
    {
        const bool accepted = generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()) &&
            page.live.SetApiThreadAction(*threadTarget, action == 10 ? Control::ThreadAction::Pause : Control::ThreadAction::Resume);
        ReportResult(page, accepted ? Ui::MessageLevel::Info : Ui::MessageLevel::Warning,
            accepted ? L"已提交，正在应用到该线程。" : L"线程状态已经变化，请重新选择操作。");
    }
    else if ((action == 12 || action == 13) && !processActions && threadTarget)
    {
        // 冻结同一代采样和owner；回调只发布原控制器线程意图，worker实际核验后才改变范围。
        const auto latest = page.live.ReadApiThread(*threadTarget);
        const bool accepted = generation == page.live.Generation() && SameLiveReplaySample(sample, page.live.ReadStatus()) &&
            latest && latest->requestTracking && latest->requestTracking(action == 13);
        ReportResult(page, accepted ? Ui::MessageLevel::Info : Ui::MessageLevel::Warning,
            accepted ? L"已提交，正在应用到该线程。" : L"线程状态已经变化，请重新选择操作。");
    }
    else if (action >= 10 && action <= 13 && processActions && member)
    {
        const auto intent = action == 10 ? Control::MemberAction::Pause : action == 11 ? Control::MemberAction::Resume :
            action == 12 ? Control::MemberAction::StopTracking : Control::MemberAction::ResumeTracking;
        const bool accepted = generation == page.live.Generation() &&
            SameLiveReplaySample(sample, page.live.ReadStatus()) && page.live.SetApiMemberAction(*member, intent);
        ReportResult(page, accepted ? Ui::MessageLevel::Info : Ui::MessageLevel::Warning,
            accepted ? L"已提交，正在应用到该进程。" : L"进程状态已经变化，请重新选择操作。");
    }
    UpdateLiveControls(page); // 菜单受理后立即撤销上一轮资格，等待原worker回投。
    UpdateStatus(page);
}

// 传播树菜单输入为当前命中点；冻结节点及完整项目范围后复用原配置/导出异步槽。
void FileContextMenu(Page& page, POINT point, bool selectedInCanvas)
{
    const HWND tree = page.transferTree.hwnd(); // 当前树对象，不跨菜单保留节点指针。
    const bool keyboard = point.x == -1 && point.y == -1;
    if (keyboard)
    {
        RECT bounds{};
        const auto selected = TreeView_GetSelection(tree);
        if (!selected || !TreeView_GetItemRect(tree, selected, &bounds, TRUE)) return;
        point = {bounds.left + Scale(8), bounds.top + Scale(8)};
        ::ClientToScreen(tree, &point);
    }
    else if (!selectedInCanvas)
    {
        TVHITTESTINFO hit{};
        hit.pt = point;
        ::ScreenToClient(tree, &hit.pt);
        if (!TreeView_HitTest(tree, &hit) || !(hit.flags & TVHT_ONITEM)) return;
        TreeView_SelectItem(tree, hit.hItem);
    }
    const auto* selected = page.transferTree.File();
    const auto* archive = DisplayedArchive(page);
    if (!selected)
    {
        ObjectContextMenu(page, point); // 非文件节点沿原worker成员控制与原对象详情导航。
        return;
    }
    if (!archive || !archive->sample || page.liveView) return;
    const auto file = *selected; // 菜单嵌套消息可能刷新树，此后只使用值副本。
    const auto sample = *archive->sample;
    const HWND hwnd = page.hwnd;
    const auto expected = reinterpret_cast<LONG_PTR>(&page);
    const bool available = file.complete && !page.retiring && !page.filterEdits->running();
    // exportReason：导出不可用时的原因；filePath：事件里记录的完整路径（未记录时为空）。
    const std::wstring exportReason = !file.complete ? L"该文件没有完整保存" : L"上一次导出还在进行";
    const std::wstring filePath = Utf8ToWide(file.observation.path);
    std::vector<Ui::PopupMenuItem> items; // 文件节点菜单（lg1-7、lg1-34）。
    items.push_back(Ui::MakeMenuItem(3, L"在文件页定位", !filePath.empty(), L"没有记录该文件的路径"));
    items.push_back(Ui::MakeMenuItem(4, L"复制路径", !filePath.empty(), L"没有记录该文件的路径"));
    items.push_back({0, L"", true});
    items.push_back(Ui::MakeMenuItem(1, L"导出保存的文件…", available, exportReason));
    items.push_back(Ui::MakeMenuItem(2, L"导出为编码文件（异或 ksword）…", available, exportReason));
    const auto action = Ui::ShowPopupMenuForCommand(hwnd, point, items);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
    if (action == 3)
    {
        // 定位的是磁盘上当前同路径的文件，可能已被修改或删除。
        if (!Ui::RequestLocateFile(hwnd, filePath))
            ReportResult(page, Ui::MessageLevel::Error, L"无法在文件页定位：文件可能已被删除或移动。");
        return;
    }
    if (action == 4)
    {
        Ui::CopyTextToClipboard(hwnd, filePath, L"文件路径");
        return;
    }
    if (!action || !available || page.retiring || page.filterEdits->running()) return;
    Ui::TextExportDestination destination; // 仅借用共享保存路径选择器，不调用文本写入器。
    const auto name = L"file-artifact-" + std::to_wstring(file.ordinal) + (action == 2 ? L".xor" : L".bin");
    std::wstring error; // 取消与失败保留各自状态，不写入空文件。
    const auto choice = Ui::ChooseTextExportDestination(hwnd, name.c_str(), L"导出保存的文件",
        L"导出的文件\0*.bin;*.xor\0所有文件\0*.*\0", action == 2 ? L"xor" : L"bin", destination, &error);
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return;
    if (choice != Ui::SaveTextFileResult::Saved)
    {
        if (choice == Ui::SaveTextFileResult::Failed) ReportResult(page, Ui::MessageLevel::Error, L"无法选择保存位置：" + error);
        return;
    }
    if (page.retiring || page.filterEdits->running()) return;
    const std::wstring path(destination.path.data()); // 冻结保存目标，后台不持有任何控件句柄。
    ReportResult(page, Ui::MessageLevel::Info, L"正在导出保存的文件…");
    page.filterEdits->request([sample, file, path, xorEncoded = action == 2] {
        return ExportArchivedFile(sample, file, path, xorEncoded);
    }, [&page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception) {
        // 导出结果（成功路径或失败原因）进消息条。
        const std::wstring text = exception || !result ? std::wstring(L"导出文件失败，请重试。") : *result;
        ReportResult(page, ResultLevelOf(text), text);
    });
}

LRESULT CALLBACK PageProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        page = new Page{};
        page->hwnd = hwnd;
        const auto* workspace = static_cast<const std::shared_ptr<BehaviorAnalysisWorkspace>*>(
            reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        if (workspace) page->workspace = *workspace;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    if (!page) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_CREATE: {
        page->task = std::make_unique<Ui::AsyncSnapshotTask<LoadResult>>(hwnd, kComplete);
        page->filterEdits = std::make_unique<Ui::AsyncSnapshotTask<std::wstring>>(hwnd, kFilterEditComplete);
        page->eventRowsTask = std::make_unique<Ui::AsyncSnapshotTask<LiveEventPresentation>>(hwnd, kEventRowsComplete);
        if (!CreateControls(*page)) return -1;
        if (page->workspace && page->workspace->controlPort) {
            page->targetSource = std::make_shared<LightNativeControlSource>();
            page->targetSource->readExecution = [page] {
                auto snapshot = page->live.ReadApiExecution();
                if (!DisplayedApiSession(*page) || (!page->liveView && page->currentApiView != page->live.Generation()))
                {
                    snapshot.active = false;
                    snapshot.entries.clear(); // 非当前采样不授予活owner资格；原导航返回同采样后重新取得完整entry。
                }
                return snapshot;
            };
            page->targetSource->hasCaptureOwner = [page](DWORD pid, std::uint64_t creation) {
                const auto snapshot = page->live.ReadApiExecution(); // 原active/retained控制器；不借用可执行entry判断清退占用。
                const auto member = snapshot.resultSource ? snapshot.resultSource->ReadMemberState(pid, creation) : std::nullopt;
                if (member && (member->active || member->tracking || !member->clean || member->cleanupPending)) return true;
                if (snapshot.resultSource) {
                    const auto targets = snapshot.resultSource->ReadTargets(); // 原显式目标准入/清退账，尚未发布执行成员时也保留。
                    if (std::any_of(targets.begin(), targets.end(), [&](const auto& target) {
                        return target.target.pid == pid && target.target.processCreation == creation &&
                            (target.active || !target.cleanupComplete);
                    })) return true;
                }
                const auto current = page->live.ReadStatus(); // root入口责任独立于已发布成员/条目。
                return current.capture.pid == pid && current.capture.creationFileTime == creation && current.api &&
                    current.api->transferControlAvailable && (current.active || current.cleanupPending ||
                        current.api->cleanupUnconfirmed || current.api->cleanupInProgress || !current.api->cleanupComplete ||
                        current.api->launchCleanupComplete == false);
            };
            page->targetSource->returnToCapture = [page](const std::string& projectId, const std::string& sampleId) {
                if (page->retiring || page->catalogBusy || !page->workspace) return false;
                page->liveStatus = page->live.ReadStatus();
                if (!HasCurrentApiSession(*page) || page->liveStatus.capture.projectId != projectId ||
                    page->liveStatus.capture.sampleId != sampleId) return false; // 不把旧恢复动作改投下一轮采样。
                // 导航已摊平：页签 2（监控与事件）就是本页，直接切过去（不再有内层页签）。
                if (!ActivateBehaviorAnalysisTab(page->hwnd, kBehaviorAnalysisTabMonitor)) return false;
                ReplayLiveApi(*page); // 与原“返回当前/最近采样”按钮共用导航和单个读取槽，断点页保持原对象与草稿。
                return true;
            };
            page->targetSource->submitExecution = [page](Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request) {
                return DisplayedApiSession(*page) && (page->liveView || page->currentApiView == page->live.Generation()) &&
                    page->live.SubmitApiExecution(request);
            };
            page->targetSource->acceptsSession = [page](const LightNativeControlState& state) {
                if (page->retiring) return false;
                if (page->liveView) return true; // 明确的实时页仍交原调试页再次冻结停点。
                const auto* archive = DisplayedArchive(*page); // 当前正在显示的不可变归档归属。
                return archive && archive->sample && !state.sampleId.empty() && !state.projectDirectory.empty() &&
                    archive->sample->sampleId == state.sampleId && archive->sample->projectId == state.projectId &&
                    _wcsicmp(std::filesystem::path(archive->sample->manifestPath).parent_path().lexically_normal().c_str(),
                        std::filesystem::path(state.projectDirectory).lexically_normal().c_str()) == 0;
            };
            page->targetSource->submit = [page](LightNativeControlAction action) {
                if (action == LightNativeControlAction::AddTarget) OpenTargetPopup(*page);
                else if (action == LightNativeControlAction::PauseThread) SubmitSelectedThread(*page, true);
                else if (action == LightNativeControlAction::ResumeThread) SubmitSelectedThread(*page, false);
            };
            page->workspace->controlPort->BindTargets(page->targetSource);
            UpdateLiveControls(*page);
        }
        const auto store = Monitor::ApiMonitorLightFilters(); // 历史回放也读取原配置，不依赖先打开筛选页或开始采集。
        page->filterEdits->request([store] {
            store->Load(); // 配置磁盘访问复用已有单个后台槽。
            const auto snapshot = store->Read();
            return snapshot->valid ? std::wstring{} : snapshot->diagnostic;
        }, [page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) {
            if (error || !result || !result->empty()) {
                page->requestStatus = L"API筛选配置读取失败，请打开筛选器重新载入或导入有效配置。";
            }
            ApplyFilter(*page);
        });
        return 0;
    }
    case kEventRowsComplete:
        page->eventRowsTask->consume(hwnd, wp, lp);
        return 0;
    case kEventIconComplete:
        if (page->eventIcons && !page->eventIcons->consume(wp).empty())
        {
            ::InvalidateRect(page->list.hwnd(), nullptr, FALSE);
        }
        return 0;
    case kFilterEditComplete:
        page->filterEdits->consume(hwnd, wp, lp);
        UpdateLiveControls(*page); // 原槽空闲后恢复开始/追加和刷新入口。
        return 0;
    case Monitor::kMonitorFiltersChangedMessage:
        if (page->status && !page->applyingProjection &&
            (page->apiPostRevision != Monitor::ApiMonitorLightFilters()->Read()->revision ||
                page->trafficPostRevision != Network::SharedTrafficFilterSettings()->revision ||
                page->etwPostRevision != Monitor::SharedMonitorEtwFilterRevision())) ApplyFilter(*page);
        return 0;
    case WM_SIZE:
        Layout(*page);
        return 0;
    case kDetailAreaChanged:
        // 详情宿主展开/收起详情或切换了详情位置：按新的主区域重新摆放事件表、时间线与关系图。
        page->detailRelayoutQueued = false;
        Layout(*page);
        return 0;
    case kRefreshReasonTips:
        RefreshActionReasonPlacement(*page); // 页面已可见：按当前可用性与位置登记灰显原因提示。
        return 0;
    case WM_SETFOCUS:
        if (page->status && !page->applyingProjection) ApplyFilter(*page); // 返回已保留页面时应用其它入口的新活动规则。
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        const HDC dc = ::BeginPaint(hwnd, &ps);
        ::FillRect(dc, &ps.rcPaint, Ui::AppTheme().windowBrush());
        ::EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_PRINTCLIENT: {
        RECT client{};
        ::GetClientRect(hwnd, &client);
        // 与普通WM_PAINT使用同一不透明页底，不依赖调用者预填背景。
        ::FillRect(reinterpret_cast<HDC>(wp), &client, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_ERASEBKGND: return 1;
    case WM_DRAWITEM:
        // 主动作与危险动作（停止监控、暂停全部）是自绘按钮，在这里登记绘制。
        if (wp == kCreateProject || wp == kReplaySample || wp == kLiveStart || wp == kMonitorFilters ||
            wp == kLiveStop || wp == kLivePauseAll) {
            Ui::DrawThemedButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
            return TRUE;
        }
        break;
    case WM_CTLCOLOREDIT:
        if (const auto child = reinterpret_cast<HWND>(lp); child == page->livePid || child == page->liveProvider ||
            child == page->apiPid || child == page->apiSession || child == page->apiCreation) {
            auto& theme = Ui::AppTheme();
            const auto dc = reinterpret_cast<HDC>(wp);
            ::SetTextColor(dc, theme.textColor);
            ::SetBkColor(dc, theme.panelColor);
            return reinterpret_cast<LRESULT>(theme.panelBrush());
        }
        break;
    case WM_CTLCOLORSTATIC: {
        const auto child = reinterpret_cast<HWND>(lp);
        auto& theme = Ui::AppTheme();
        const auto dc = reinterpret_cast<HDC>(wp);
        // 详情正文已交给共享详情宿主，它的颜色由宿主面板处理；这里只处理留在页面上的只读编辑框。
        if (child == page->status || child == page->apiPath || child == page->apiExecutable) {
            ::SetTextColor(dc, theme.textColor);
            ::SetBkColor(dc, theme.panelColor);
            return reinterpret_cast<LRESULT>(theme.panelBrush());
        }
        if (child == page->projection) return Ui::PaintLabelBackground(dc, child, theme.panelBrush(), theme.textColor);
        if (const LRESULT brush = Ui::PaintLabelBackground(dc, child, theme.windowBrush(), theme.textColor)) return brush;
        break;
    }
    case WM_CONTEXTMENU: {
        if (reinterpret_cast<HWND>(wp) == page->transferTree.hwnd())
        {
            FileContextMenu(*page, {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
            return 0;
        }
        if (reinterpret_cast<HWND>(wp) != page->list.hwnd()) break;
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // 鼠标按真实单元格，键盘按当前选择。
        const bool keyboard = point.x == -1 && point.y == -1;
        LVHITTESTINFO hit{}; // 命中后立即冻结原行和物理证据身份。
        if (keyboard) {
            hit.iItem = ListView_GetNextItem(page->list.hwnd(), -1, LVNI_SELECTED);
            RECT bounds{};
            if (hit.iItem < 0 || !ListView_GetItemRect(page->list.hwnd(), hit.iItem, &bounds, LVIR_BOUNDS)) return 0;
            point = {bounds.left + Scale(8), bounds.top + Scale(8)};
            ::ClientToScreen(page->list.hwnd(), &point);
        } else {
            hit.pt = point;
            ::ScreenToClient(page->list.hwnd(), &hit.pt);
            ListView_SubItemHitTest(page->list.hwnd(), &hit);
        }
        const auto* evidence = DisplayedEvidence(*page);
        if (!evidence || hit.iItem < 0 || static_cast<std::size_t>(hit.iItem) >= page->list.visibleIndexes().size()) return 0;
        const auto displayIndex = page->list.visibleIndexes()[static_cast<std::size_t>(hit.iItem)];
        const auto index = EventRecordIndex(*page, displayIndex);
        if (!index) return 0;
        const auto record = evidence->rows[*index]; // 菜单消息循环期间新回放仍可发布，不借用其内存。
        const auto row = page->list.rows()[displayIndex];
        if (IsMonitorSemanticRow(row) && hit.iSubItem >= 5) hit.iSubItem = 5; // 跨列语义的单元格复制使用完整正文。
        const auto networkSample = NetworkExportSample(*page); // 菜单循环前冻结结果归属，不借用之后目录选择。
        // targets：该行可跳转的对象（进程、地址、文件、注册表、服务）与命中的规则 ID。
        auto targets = CollectMonitorEventTargets(record);
        const ApiRuleDetails* ruleDetails = nullptr; // 该行的规则命中（历史采样或实时视图）。
        if (const auto* archive = DisplayedArchive(*page); archive && !page->liveView) ruleDetails = RuleDetailsForRecord(*archive, record);
        else if (page->liveView && page->liveProjection) ruleDetails = RuleDetailsForRecord(*page->liveProjection, record);
        if (ruleDetails) targets.ruleIds = ApiBehaviorRuleIds(ruleDetails->behaviors);
        const auto expected = reinterpret_cast<LONG_PTR>(page);
        const auto menu = ShowMonitorEventMenu(hwnd, point, record, row, hit.iSubItem,
            !page->retiring && !page->filterEdits->running(),
            networkSample.has_value() && !page->retiring && !page->filterEdits->running(), targets);
        if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected) return 0;
        const auto action = menu.action; // 需要本页继续处理的动作。
        if (action == MonitorEventAction::Message)
        {
            // 跳转失败或需要提示的结果进消息条。
            ReportResult(*page, menu.messageIsError ? Ui::MessageLevel::Error : Ui::MessageLevel::Info, menu.message);
            return 0;
        }
        if (action == MonitorEventAction::Details)
        {
            // 详情统一显示在本页详情区（不再另开窗口）：选中该行，展开共享详情区并把焦点交给详情。
            SelectRecord(*page, *index);
            ShowEventDetails(*page);
            return 0;
        }
        if (action == MonitorEventAction::ShowRule)
        {
            ShowRuleInRulesPage(*page, menu.ruleId);
            return 0;
        }
        if (action == MonitorEventAction::None || page->retiring || page->filterEdits->running()) return 0;
        if (action == MonitorEventAction::ExportNetworkPcap || action == MonitorEventAction::ExportNetworkJsonLines)
        {
            if (networkSample)
            {
                ExportNetworkRecord(*page, *networkSample, record, action == MonitorEventAction::ExportNetworkPcap);
            }
            return 0; // 导出动作不落入原API规则编辑分派。
        }
        if (record.etw && (action == MonitorEventAction::HideEtwProvider || action == MonitorEventAction::HideEtwEvent)) {
            const auto provider = L"{" + std::wstring(record.etw->providerId.begin(), record.etw->providerId.end()) + L"}";
            if (Monitor::ExcludeSharedMonitorEtwEvent(provider,
                action == MonitorEventAction::HideEtwProvider ? -1 : record.etw->eventId)) {
                ApplyFilter(*page); // 只重做Post显示，不改变本轮Pre和原始归档。
            }
            return 0;
        }
        // “下次监控不再记录”会改写下次监控的采集设置（与“API 监控”页共用），先确认（lg1-30）。
        if (action == MonitorEventAction::RejectFunction || action == MonitorEventAction::RejectModule)
        {
            const bool moduleScope = action == MonitorEventAction::RejectModule; // true：整个模块；false：单个函数。
            Ui::ConfirmActionRequest request; // 确认框内容。
            request.title = moduleScope ? L"不再记录此模块" : L"不再记录此函数";
            request.heading = moduleScope ? L"下次监控不再记录模块 " + record.apiModule + L" 的调用？" :
                L"下次监控不再记录 " + record.apiName + L"？";
            request.targets = {{L"模块", record.apiModule}};
            if (!moduleScope) request.targets.push_back({L"函数", record.apiName});
            request.consequence = L"之后开始的监控不会采集这些调用，规则也无法再命中它们；本次采样里已保存的记录不受影响。"
                L"这条设置同样作用于“API 监控”页。";
            request.reversibility = L"可以在“监控筛选”里删除这条规则恢复记录。";
            request.confirmText = L"不再记录";
            request.risk = Ui::ConfirmRisk::Normal;
            if (!Ui::ConfirmAction(hwnd, request)) return 0;
        }
        const auto store = Monitor::ApiMonitorLightFilters(); // 与独立API页同一版本、同一原文件。
        page->filterEdits->request([store, record, action] {
            store->Load(); // 首次目录尚未打开时也读取原cfg，不在UI线程访问磁盘。
            const auto snapshot = store->Read();
            auto rules = snapshot->rules;
            const bool pre = action == MonitorEventAction::RejectFunction || action == MonitorEventAction::RejectModule;
            const bool module = action == MonitorEventAction::HideModule || action == MonitorEventAction::RejectModule;
            Monitor::EditLightApiFilterRule(rules, record.apiModule, module ? L"" : record.apiName, pre, true);
            return store->Save(std::move(rules), snapshot->revision);
        }, [page, action](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr error) {
            // 保存结果进消息条：隐藏类只影响显示，“不再记录”从下次监控开始生效。
            const bool rejected = action == MonitorEventAction::RejectFunction || action == MonitorEventAction::RejectModule;
            if (error || !result) {
                ReportResult(*page, Ui::MessageLevel::Error, L"筛选规则保存失败，显示保持不变；可以重新打开菜单重试。");
            } else if (!result->empty()) {
                ReportResult(*page, Ui::MessageLevel::Error, L"筛选规则保存失败：" + *result);
            } else {
                ReportResult(*page, Ui::MessageLevel::Success, rejected ? L"已保存：下次监控不再记录这些调用。" :
                    L"已隐藏这些记录（只影响显示，可在“监控筛选”里恢复）。");
            }
            ApplyFilter(*page);
        });
        return 0;
    }
    case WM_COMMAND:
        // 消息条显示/隐藏后重新布局，让结果区让出或收回高度。
        if (LOWORD(wp) == kMessageBar && HIWORD(wp) == Ui::kMessageBarVisibilityChanged)
        {
            Layout(*page);
            return 0;
        }
        // 消息条动作：重试打开项目/读取采样、重新选择项目。
        if (LOWORD(wp) == kMessageRetryOpen && HIWORD(wp) == BN_CLICKED)
        {
            Ui::HideMessageBar(page->messageBar);
            RetryFailedRequest(*page);
            return 0;
        }
        if (LOWORD(wp) == kMessageReselect && HIWORD(wp) == BN_CLICKED)
        {
            Ui::HideMessageBar(page->messageBar);
            if (!page->retiring && !page->catalogBusy)
            {
                if (page->failedCatalogCreate) BrowseNewProject(*page);
                else Browse(*page);
            }
            return 0;
        }
        // “显示控制条”：控制条不再自动弹出，由用户手动打开。
        if (LOWORD(wp) == kShowControlBar && HIWORD(wp) == BN_CLICKED)
        {
            if (!ShowLightNativeToolbar(hwnd)) ReportResult(*page, Ui::MessageLevel::Warning, L"控制条暂时不能显示，请稍后重试。");
            return 0;
        }
        // 读取遮罩上的“取消读取”：取消本轮读取，保留上次的结果。
        if (LOWORD(wp) == kCancelRead && HIWORD(wp) == BN_CLICKED)
        {
            CancelRead(*page);
            return 0;
        }
        // 筛选区、视图入口、关系图与详情区的命令由各自文件处理。
        if (HandleEventFilterCommand(*page, wp)) return 0;
        if (HandleViewSwitchCommand(*page, wp)) return 0;
        if (HandleRelationCommand(*page, wp)) return 0;
        if (HandleEventDetailCommand(*page, wp)) return 0;
        if (LOWORD(wp) >= kStartPe && LOWORD(wp) <= kStartThread && HIWORD(wp) == BN_CLICKED && !page->preparingTarget)
        {
            constexpr std::array<int, 5> sources{3, 2, 4, 5, 6}; // 五个单选映射原来源，不复用隐藏JSONL/合作入口。
            const auto selected = static_cast<std::size_t>(LOWORD(wp) - kStartPe);
            for (std::size_t index = 0; index < page->startModes.size(); ++index)
                ::SendMessageW(page->startModes[index], BM_SETCHECK, index == selected ? BST_CHECKED : BST_UNCHECKED, 0);
            ::SendMessageW(page->apiSource, CB_SETCURSEL, sources[selected], 0);
            UpdateLiveMode(*page);
            UpdateLiveControls(*page);
            Layout(*page);
            if (sources[selected] == 2 || sources[selected] == 5)
            {
                FilterProcessChoices(*page);
                RefreshProcessChoices(*page);
            }
            return 0;
        }
        if (LOWORD(wp) == kApiPid && HIWORD(wp) == CBN_EDITCHANGE)
        {
            if (page->updatingProcessChoices) return 0;
            page->processIdentity.reset(); // 用户手改文本即撤销原选择；纯PID在明确提交后后台重新解析。
            FilterProcessChoices(*page);
            return 0;
        }
        if (LOWORD(wp) == kApiPid && HIWORD(wp) == CBN_SELCHANGE && !page->updatingProcessChoices)
        {
            const auto selected = ::SendMessageW(page->apiPid, CB_GETCURSEL, 0, 0);
            const auto item = selected == CB_ERR ? CB_ERR : ::SendMessageW(page->apiPid, CB_GETITEMDATA, selected, 0);
            page->processIdentity.reset();
            if (item != CB_ERR && static_cast<std::size_t>(item) < page->processChoices.size())
            {
                const auto& row = page->processChoices[static_cast<std::size_t>(item)];
                page->processIdentity = Ksword::BehaviorAnalysis::ApiTargetIdentity{row.processId, row.creationTime100ns};
            }
            return 0;
        }
        if (HIWORD(wp) == BN_CLICKED && !page->retiring) {
            switch (LOWORD(wp)) {
            case kMemoryPayload:
                if (const auto sample = PayloadSample(*page)) {
                    // 选中事件带已知地址时预填地址（和能确定的长度）；没有时沿用不预填的入口（lg1-19）。
                    const auto prefill = SelectedEventPayloadPrefill(*page);
                    const bool opened = prefill ? ShowArchivedMemoryPayloadWindow(hwnd, *sample, *prefill) :
                        ShowArchivedMemoryPayloadWindow(hwnd, *sample);
                    if (!opened) {
                        ReportResult(*page, Ui::MessageLevel::Error, L"无法打开内存载荷窗口，请重试。");
                    }
                }
                return 0;
            case kLiveApi:
                if (page->liveView && !page->liveStatus.active) {
                    page->liveInputError.clear();
                    page->selected = ApiMode(*page) ? std::nullopt : page->liveSelection;
                    UpdateLiveMode(*page);
                    Layout(*page);
                    PresentResults(*page);
                    RefreshLive(*page);
                }
                return 0;
            case kApiBrowse:
                if (page->liveView && ApiMode(*page) && !LiveApiMode(*page) && !page->liveStatus.active) BrowseApi(*page);
                return 0;
            case kApiExecutableBrowse:
                if ((page->liveView || page->targetPopup) && ApiMode(*page) && LaunchApiMode(*page) && !page->preparingTarget) BrowseApi(*page);
                return 0;
            case kProcessRefresh:
                RefreshProcessChoices(*page);
                return 0;
            case kApiArguments:
                UpdateLiveControls(*page);
                return 0;
            case kLiveStart: StartLive(*page); return 0;
            case kLivePauseAll:
            case kLiveResumeTransfer:
                if (DisplayedApiSession(*page) && page->liveStatus.api && !page->liveStopRequested)
                {
                    // 暂停/继续会作用于本次监控的全部目标进程，执行前确认（lg1-2）。
                    if (!ConfirmPauseAll(*page, LOWORD(wp) == kLivePauseAll)) return 0;
                    page->live.SetApiTransferPaused(LOWORD(wp) == kLivePauseAll);
                    RefreshLive(*page); // 即时展示已发布意图，生效及Held仍等待原worker回执。
                }
                return 0;
            case kLiveStop:
                if (page->retiring) return 0;
                {
                    const auto current = page->live.ReadStatus(); // 点击核对原请求生命周期，不以历史sample取得或阻止清退资格。
                    if ((!current.active && !current.cleanupPending) || (page->liveStopRequested && !current.cleanupPending)) return 0;
                    // 停止会结束本次监控并恢复目标进程，执行前确认（lg1-2）。
                    if (!ConfirmStopMonitoring(*page, current)) return 0;
                }
                page->liveStopRequested = true;
                page->live.Stop();
                RefreshLive(*page);
                return 0;
            case kLiveFollow:
                if (ApiMode(*page) || (!page->liveView && page->liveStatus.api)) { ReplayLiveApi(*page); return 0; }
                SetLiveFollow(*page, !page->followLive);
                RefreshLive(*page);
                return 0;
            }
        }
        if (LOWORD(wp) == kApiSource && page->liveView && !page->retiring && !page->liveStatus.active &&
            (HIWORD(wp) == CBN_CLOSEUP || (HIWORD(wp) == CBN_SELCHANGE && !::SendMessageW(page->apiSource, CB_GETDROPPEDSTATE, 0, 0)))) {
            page->liveInputError.clear();
            UpdateLiveMode(*page);
            UpdateLiveControls(*page); // 来源切换即同步网络选择资格，JSONL禁用且不重置草稿。
            Layout(*page);
            UpdateStatus(*page);
        }
        if (LOWORD(wp) == kCreateProject && HIWORD(wp) == BN_CLICKED && !page->retiring && !page->catalogBusy) BrowseNewProject(*page);
        if (LOWORD(wp) == kOpen && HIWORD(wp) == BN_CLICKED && !page->retiring && !page->catalogBusy) Browse(*page);
        if (LOWORD(wp) == kRetry && HIWORD(wp) == BN_CLICKED) {
            if (!page->requestedSample && IsProjectReplayManifest(page->requestPath)) OpenCatalog(*page, page->requestPath);
            else Open(*page, page->requestPath, page->requestedSample, false, page->requestedWindows);
        }
        if ((LOWORD(wp) == kPreviousWindow || LOWORD(wp) == kNextWindow || LOWORD(wp) == kLatestWindow) &&
            HIWORD(wp) == BN_CLICKED) {
            NavigateWindow(*page, LOWORD(wp));
            return 0;
        }
        if (LOWORD(wp) == kSampleChoice && (HIWORD(wp) == CBN_SELCHANGE || HIWORD(wp) == CBN_CLOSEUP)) {
            PreviewSelectedSample(*page);
        }
        if (LOWORD(wp) == kReplaySample && HIWORD(wp) == BN_CLICKED) ReplaySelectedSample(*page);
        if (LOWORD(wp) == kCancelChoice && HIWORD(wp) == BN_CLICKED && !page->catalogBusy) {
            ::SendMessageW(page->sampleChoice, CB_SETCURSEL, static_cast<WPARAM>(-1), 0);
            ResetSamplePreview(*page);
            UpdateProjectControls(*page);
            page->requestStatus = L"已取消选择采样。";
            UpdateStatus(*page);
        }
        return 0;
    case WM_NOTIFY: {
        const auto& notice = *reinterpret_cast<const NMHDR*>(lp);
        // 关系树（关系图的数据模型）的选择、双击与回车通知。
        if (HandleRelationNotify(*page, notice, lp)) return 0;
        LRESULT result = 0;
        if (DrawMonitorEventRow(*page, notice, result)) return result;
        if (page->list.handleNotify(notice, result)) return result;
        if (notice.idFrom == kRecords && (notice.code == NM_DBLCLK || (notice.code == LVN_KEYDOWN &&
            reinterpret_cast<const NMLVKEYDOWN*>(lp)->wVKey == VK_RETURN)))
        {
            const auto position = notice.code == NM_DBLCLK ? reinterpret_cast<const NMITEMACTIVATE*>(lp)->iItem :
                ListView_GetNextItem(page->list.hwnd(), -1, LVNI_SELECTED); // 双击空白不误开旧选择，Enter只处理当前选择。
            if (position >= 0 && static_cast<std::size_t>(position) < page->list.visibleIndexes().size())
            {
                const auto index = EventRecordIndex(*page, page->list.visibleIndexes()[static_cast<std::size_t>(position)]);
                if (index)
                {
                    // 详情统一显示在本页详情区：双击/回车选中该行，展开共享详情区并把焦点交给详情（lg1-27）。
                    SelectRecord(*page, *index);
                    ShowEventDetails(*page);
                }
            }
            return 0;
        }
        if (notice.idFrom == kRecords && notice.code == LVN_ITEMCHANGED && !page->applyingProjection) {
            const auto& item = *reinterpret_cast<const NMLISTVIEW*>(lp);
            if ((item.uChanged & LVIF_STATE) && (item.uNewState & LVIS_SELECTED) && item.iItem >= 0 &&
                static_cast<std::size_t>(item.iItem) < page->list.visibleIndexes().size()) {
                const auto displayIndex = page->list.visibleIndexes()[static_cast<std::size_t>(item.iItem)];
                if (const auto index = EventRecordIndex(*page, displayIndex)) SelectRecord(*page, *index);
            }
        }
        break;
    }
    case WM_TIMER:
        if (wp == kLiveDisplayTimer) {
            if (page->apiPostRevision != Monitor::ApiMonitorLightFilters()->Read()->revision ||
                page->trafficPostRevision != Network::SharedTrafficFilterSettings()->revision ||
                page->etwPostRevision != Monitor::SharedMonitorEtwFilterRevision()) ApplyFilter(*page);
            RefreshLive(*page);
            return 0;
        }
        break;
    case WM_SHOWWINDOW:
        NotifyLightNativeToolbarPage(hwnd, wp != 0); // 只同步浮栏显隐，不改变采集与归档生命周期。
        SetEventDetailsPageVisible(*page, wp != 0); // 详情放在独立窗口时随页面显示或隐藏。
        // WM_SHOWWINDOW 在真正变为可见之前到达，灰显原因提示要等显示完成后再按控件位置登记。
        if (wp) ::PostMessageW(hwnd, kRefreshReasonTips, 0, 0);
        if (wp && page->status)
        {
            ApplyFilter(*page);
            RefreshBehaviorLanguage(*page);
            RefreshLive(*page);
        }
        break;
    case WM_SETTINGCHANGE:
        if (page->status)
        {
            RefreshBehaviorLanguage(*page);
        }
        break;
    case Ui::kBeginNativeRetirementMessage:
        page->retiring = true;
        CloseTargetPopup(*page);
        CloseObjectDump(*page);
        if (page->readCanceled) page->readCanceled->store(true, std::memory_order_release);
        SetEventDetailsPageVisible(*page, false); // 退出期间收起详情的独立窗口。
        page->liveStopRequested = true;
        page->live.BeginRetirement();
        if (page->liveStatus.active) RefreshLive(*page);
        return Monitor::NotifyMonitorFilterWindow(hwnd, message) || !page->live.Ready() || page->filterEdits->running() ? 1 : 0;
    case Ui::kPollNativeRetirementMessage:
        return Monitor::NotifyMonitorFilterWindow(hwnd, message) || !page->live.Ready() || page->filterEdits->running() ? 1 : 0;
    case Ui::kCancelNativeRetirementMessage:
        page->retiring = false;
        Monitor::NotifyMonitorFilterWindow(hwnd, message);
        page->live.CancelRetirement();
        SetEventDetailsPageVisible(*page, ::IsWindowVisible(hwnd) != FALSE);
        if (page->status) RefreshLive(*page);
        return 0;
    case kComplete:
        page->task->consume(hwnd, wp, lp);
        UpdateStatus(*page); // 完成槽已释放后立即恢复翻页资格。
        RefreshCommittedApiPrefix(*page);
        RefreshProjectAfterScan(*page);
        return 0;
    case WM_DESTROY:
        CloseTargetPopup(*page);
        CloseObjectDump(*page);
        DestroyEventDetails(*page); // 先退共享详情宿主（归还正文、关闭独立窗口），再让页面销毁子控件。
        DestroyActionReasons(*page); // 灰显原因提示窗口按顶层窗口归属，不随页面自动销毁。
        if (page->targetSource) {
            page->targetSource->submit = {};
            page->targetSource->readExecution = {};
            page->targetSource->hasCaptureOwner = {};
            page->targetSource->returnToCapture = {};
            page->targetSource->submitExecution = {};
            page->targetSource->acceptsSession = {}; // 销毁前撤回捕获page的选择核验回调。
        }
        if (page->workspace && page->workspace->controlPort) page->workspace->controlPort->UnbindTargets(page->targetSource);
        return 0;
    case WM_NCDESTROY:
        Monitor::DestroyMonitorFilterWindow(hwnd);
        ::KillTimer(hwnd, kLiveDisplayTimer);
        page->live.BeginRetirement();
        if (page->readCanceled) page->readCanceled->store(true, std::memory_order_release);
        page->task.reset();
        page->filterEdits.reset();
        page->eventRowsTask.reset();
        page->eventIcons.reset(); // 先撤销异步结果投递，再释放本页拥有的图像列表。
        if (page->eventImages) ImageList_Destroy(page->eventImages);
        if (page->snapshot) Ui::RetireBackgroundValue(page->snapshot);
        if (page->samplePreview) Ui::RetireBackgroundValue(page->samplePreview);
        if (page->workspace && page->workspace->analysis == hwnd) page->workspace->analysis = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        delete page;
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage

namespace Ksword::Features::BehaviorAnalysis {

// 对外入口（BehaviorAnalysisPage.h）使用 AnalysisPage 里的页面状态与流程函数。
using namespace AnalysisPage;

HWND CreateBehaviorAnalysisExecutionWorkspace(HWND parent, const RECT& bounds) {
    return CreateBehaviorAnalysisControlWorkspace(parent, bounds);
}

void ChooseBehaviorAnalysisProject(HWND analysis, bool create) {
    ::SendMessageW(analysis, WM_COMMAND, MAKEWPARAM(create ? kCreateProject : kOpen, BN_CLICKED), 0);
}

// 项目页“重试”：交给本页按最近一次失败的路径重试（与消息条“重试”同一入口）。
void RetryBehaviorAnalysisProject(HWND analysis) {
    ::SendMessageW(analysis, WM_COMMAND, MAKEWPARAM(kMessageRetryOpen, BN_CLICKED), 0);
}

void ReplayBehaviorAnalysisProjectSample(HWND analysis, const ProjectReplayRequest& request) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(analysis, GWLP_USERDATA));
    if (!page || page->retiring || page->catalogBusy) return;
    if (page->liveView) ToggleView(*page, false);
    Open(*page, request.manifestPath, request);
}

void PrepareBehaviorAnalysisCapture(HWND analysis) {
    auto* page = reinterpret_cast<Page*>(::GetWindowLongPtrW(analysis, GWLP_USERDATA));
    if (!page || page->retiring || page->catalogBusy) return;
    if (!page->liveView) ToggleView(*page);
    else {
        ++page->navigationRevision;
        page->showNewApiSample = false; // 用户再次明确进入设置，同样撤销尚未发布的自动导航。
        page->currentApiView.reset();
    }
}

HWND CreateBehaviorAnalysisPage(HWND parent, const RECT& bounds, std::shared_ptr<BehaviorAnalysisWorkspace> workspace) {
    const auto instance = reinterpret_cast<HINSTANCE>(::GetWindowLongPtrW(parent, GWLP_HINSTANCE));
    WNDCLASSW cls{};
    cls.hInstance = instance;
    cls.lpfnWndProc = PageProc;
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = kPageClass;
    if (!::RegisterClassW(&cls) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    return ::CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, L"BehaviorAnalysis", WS_CHILD | WS_CLIPCHILDREN,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top, parent, nullptr, instance, &workspace);
}

} // namespace Ksword::Features::BehaviorAnalysis
