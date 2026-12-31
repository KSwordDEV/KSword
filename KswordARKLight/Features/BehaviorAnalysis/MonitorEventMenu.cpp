#include "MonitorEventMenu.h"
#include "ApiTransferPresentation.h"
#include "RecordedProcessNames.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <algorithm>
#include <array>
#include <cwctype>

// 监控与事件页的事件表右键菜单（lg1-6、lg1-25、lg1-30）：
// 复制、跳转到进程/内存/文件/注册表/网络/服务在菜单内完成，筛选规则编辑、导出、详情和“在行为规则中查看”交回页面。

namespace Ksword::Features::BehaviorAnalysis {
namespace {

// 菜单命令 ID（只在本菜单内使用）。
enum MenuCommand : UINT {
    kCmdDetails = 1, kCmdCopyCell, kCmdCopyRow, kCmdCopyPid, kCmdCopyPath,
    kCmdOpenProcess, kCmdOpenNetwork, kCmdLocateImage, kCmdLocateFile, kCmdOpenRegistry, kCmdOpenService,
    kCmdHideFunction, kCmdHideModule, kCmdRejectFunction, kCmdRejectModule,
    kCmdHideEtwProvider, kCmdHideEtwEvent, kCmdExportPcap, kCmdExportJson,
    kCmdOpenMemoryFirst = 100, // 内存地址跳转：100 + 地址下标。
    kCmdShowRuleFirst = 200    // 在行为规则中查看：200 + 规则下标。
};
constexpr std::size_t kMaxMenuAddresses = 4; // 菜单里最多列出的地址个数。
constexpr std::size_t kMaxMenuRules = 6;     // 菜单里最多列出的规则个数。

// 在 ETW 解码字段里按候选名称找第一个非空值。
// 调用：EtwField(record, {L"FileName", L"OpenPath"})；入参 names：候选字段名（不区分大小写）。
// 返回：字段值；没有时为空串。
std::wstring EtwField(const EvidenceRecord& record, std::initializer_list<const wchar_t*> names)
{
    if (!record.etwFilterEvent) return {};
    for (const auto* name : names) {
        for (const auto& [key, value] : record.etwFilterEvent->dataFields) {
            if (!value.empty() && ::lstrcmpiW(key.c_str(), name) == 0) return value;
        }
    }
    return {};
}

// 把内核注册表路径（\REGISTRY\MACHINE\…）换成注册表页使用的 HKEY_… 写法；其它写法原样返回。
// 调用：NormalizeRegistryPath(L"\\REGISTRY\\MACHINE\\SOFTWARE")；返回 L"HKEY_LOCAL_MACHINE\\SOFTWARE"。
std::wstring NormalizeRegistryPath(const std::wstring& path)
{
    // 前缀对照表：内核写法 → 注册表根键名。
    static const std::array<std::pair<const wchar_t*, const wchar_t*>, 2> prefixes{{
        {L"\\REGISTRY\\MACHINE", L"HKEY_LOCAL_MACHINE"},
        {L"\\REGISTRY\\USER", L"HKEY_USERS"},
    }};
    for (const auto& [kernel, root] : prefixes) {
        const std::size_t length = ::lstrlenW(kernel); // 前缀长度。
        if (path.size() >= length && ::CompareStringOrdinal(path.c_str(), static_cast<int>(length), kernel,
                static_cast<int>(length), TRUE) == CSTR_EQUAL) {
            return root + path.substr(length);
        }
    }
    return path;
}

// 把 UTF-8 文本转成宽字符串（空串直接返回）。
std::wstring Wide(const std::string& text)
{
    return text.empty() ? std::wstring{} : ks::r3::process::Utf8ToWide(text);
}

} // namespace

MonitorEventTargets CollectMonitorEventTargets(const EvidenceRecord& record)
{
    MonitorEventTargets targets; // 返回的可跳转对象。
    // 进程：事件报头里的 PID 与记录的启动时间、映像。
    targets.processId = record.headerPid.value_or(0);
    targets.processCreation100ns = RecordedSourceCreation(record);
    if (const auto* image = MonitorRecordedImage(record)) {
        targets.processName = Wide(image->name);
        targets.imagePath = Wide(image->imagePath);
    }
    // 文件、注册表、服务：只从 ETW 已解码字段里取，没有就留空。
    targets.filePath = EtwField(record, {L"FileName", L"OpenPath", L"FilePath"});
    targets.registryKey = NormalizeRegistryPath(EtwField(record, {L"KeyName", L"KeyPath", L"RelativeName"}));
    targets.serviceName = EtwField(record, {L"ServiceName"});
    targets.network = record.network.has_value();
    // 地址：API 记录里带进程身份的地址（写入、线程入口等）。
    for (const auto& address : ApiTransferAddresses(record)) {
        if (targets.addresses.size() >= kMaxMenuAddresses) break;
        targets.addresses.push_back({address.label, address.address, address.processId});
    }
    return targets;
}

MonitorEventMenuResult ShowMonitorEventMenu(HWND owner, POINT point, const EvidenceRecord& record,
    const Ui::VirtualListRow& row, int column, bool canEdit, bool canExportNetwork, const MonitorEventTargets& targets)
{
    using Ui::MakeMenuItem;
    const Ui::PopupMenuItem separator{0, L"", true}; // 分隔线。
    const bool hasProcess = targets.processId != 0;   // 事件是否带进程。
    const std::wstring copyPath = !targets.filePath.empty() ? targets.filePath : targets.imagePath; // “复制路径”复制的内容。
    std::vector<Ui::PopupMenuItem> items; // 菜单项（按“查看 → 跳转 → 复制 → 筛选 → 导出”分组）。

    // 查看。
    items.push_back({kCmdDetails, L"查看详情"});
    for (std::size_t index = 0; index < targets.ruleIds.size() && index < kMaxMenuRules; ++index) {
        items.push_back({static_cast<UINT>(kCmdShowRuleFirst + index),
            L"在行为规则中查看 " + Wide(targets.ruleIds[index])});
    }
    items.push_back(separator);

    // 跳转到其它页面。
    items.push_back(MakeMenuItem(kCmdOpenProcess, L"打开进程详情", hasProcess, L"该事件没有进程"));
    for (std::size_t index = 0; index < targets.addresses.size(); ++index) {
        const auto& address = targets.addresses[index];
        items.push_back(MakeMenuItem(static_cast<UINT>(kCmdOpenMemoryFirst + index),
            L"在内存页打开 " + Ui::FormatAddress(address.address) + (address.label.empty() ? L"" : L"（" + address.label + L"）"),
            address.processId != 0, L"不知道该地址属于哪个进程"));
    }
    items.push_back(MakeMenuItem(kCmdOpenNetwork, L"查看该进程的网络连接", hasProcess && targets.network,
        hasProcess ? L"该事件不是网络记录" : L"该事件没有进程"));
    items.push_back(MakeMenuItem(kCmdLocateImage, L"在文件页定位映像", !targets.imagePath.empty(), L"该事件没有记录映像路径"));
    if (!targets.filePath.empty()) items.push_back({kCmdLocateFile, L"在文件页定位文件"});
    if (!targets.registryKey.empty()) items.push_back({kCmdOpenRegistry, L"在注册表页打开"});
    if (!targets.serviceName.empty()) items.push_back({kCmdOpenService, L"在服务页打开"});
    items.push_back(separator);

    // 复制。
    items.push_back(MakeMenuItem(kCmdCopyCell, L"复制单元格",
        column >= 0 && static_cast<std::size_t>(column) < row.cells.size(), L"没有选中单元格"));
    items.push_back({kCmdCopyRow, L"复制整行"});
    items.push_back(MakeMenuItem(kCmdCopyPid, L"复制 PID", hasProcess, L"该事件没有进程"));
    items.push_back(MakeMenuItem(kCmdCopyPath, L"复制路径", !copyPath.empty(), L"该事件没有记录路径"));

    // 筛选规则：隐藏只影响显示；“不再记录”写入下次监控的设置（页面会先确认）。
    const std::wstring busyReason = L"上一条筛选规则正在保存"; // 规则保存中时的禁用原因。
    if (!record.apiName.empty() && !record.apiModule.empty()) {
        items.push_back(separator);
        items.push_back(MakeMenuItem(kCmdHideFunction, L"隐藏此函数的记录", canEdit, busyReason));
        items.push_back(MakeMenuItem(kCmdHideModule, L"隐藏此模块的记录", canEdit, busyReason));
        items.push_back(MakeMenuItem(kCmdRejectFunction, L"下次监控不再记录此函数…", canEdit, busyReason));
        items.push_back(MakeMenuItem(kCmdRejectModule, L"下次监控不再记录此模块…", canEdit, busyReason));
    }
    if (record.etw) {
        items.push_back(separator);
        items.push_back(MakeMenuItem(kCmdHideEtwProvider, L"隐藏此提供程序的事件", canEdit, busyReason));
        items.push_back(MakeMenuItem(kCmdHideEtwEvent, L"隐藏同类事件", canEdit, busyReason));
    }

    // 导出单条网络记录。
    if (record.network && record.lane == RawEvidenceLane::NetworkTraffic) {
        const bool exportable = canExportNetwork && record.segmentOrdinal && record.sequence; // 该行能否导出。
        const std::wstring reason = canExportNetwork ? L"该记录还没有保存到采样里" : L"正在导出上一条记录";
        items.push_back(separator);
        items.push_back(MakeMenuItem(kCmdExportPcap, L"导出为 PCAP…", exportable, reason));
        items.push_back(MakeMenuItem(kCmdExportJson, L"导出为 JSONL…", exportable, reason));
    }

    const auto selected = Ui::ShowPopupMenuForCommand(owner, point, items); // 用户选中的命令；0 表示取消。
    MonitorEventMenuResult result; // 返回给页面的结果。

    // 规则与地址跳转（区间命令）。
    if (selected >= kCmdShowRuleFirst && selected < kCmdShowRuleFirst + kMaxMenuRules) {
        result.action = MonitorEventAction::ShowRule;
        result.ruleId = targets.ruleIds[selected - kCmdShowRuleFirst];
        return result;
    }
    if (selected >= kCmdOpenMemoryFirst && selected < kCmdOpenMemoryFirst + kMaxMenuAddresses) {
        const auto& address = targets.addresses[selected - kCmdOpenMemoryFirst];
        if (!Ui::RequestOpenProcessMemory(owner, address.processId, address.address)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法打开内存页：进程 " + std::to_wstring(address.processId) + L" 可能已退出。";
            result.messageIsError = true;
        }
        return result;
    }

    // 其余单项命令。
    switch (selected) {
    case kCmdDetails: result.action = MonitorEventAction::Details; break;
    case kCmdCopyCell:
        Ui::CopyTextToClipboard(owner, row.cells[static_cast<std::size_t>(column)], L"事件单元格");
        break;
    case kCmdCopyRow: {
        std::wstring text; // 同一行全部字段的制表符文本。
        Ui::AppendTsvRow(text, row.cells, row.cells.size());
        Ui::CopyTextToClipboard(owner, text, L"事件整行");
        break;
    }
    case kCmdCopyPid: Ui::CopyTextToClipboard(owner, std::to_wstring(targets.processId), L"事件 PID"); break;
    case kCmdCopyPath: Ui::CopyTextToClipboard(owner, copyPath, L"事件路径"); break;
    case kCmdOpenProcess:
        // 有启动时间时按“PID + 启动时间”打开，PID 已被复用会被拒绝；没有启动时间时按 PID 打开并提示。
        if (!Ui::RequestOpenProcessDetails(owner, targets.processId, targets.processCreation100ns)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法打开进程详情：该进程已退出，或 PID 已被其它进程使用。";
            result.messageIsError = true;
        } else if (targets.processCreation100ns == 0) {
            result.action = MonitorEventAction::Message;
            result.message = L"该事件没有记录进程启动时间，已按 PID 打开；PID 可能已被其它进程复用。";
        }
        break;
    case kCmdOpenNetwork:
        if (!Ui::RequestOpenNetworkConnections(owner, targets.processId)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法打开网络连接页。";
            result.messageIsError = true;
        }
        break;
    case kCmdLocateImage:
    case kCmdLocateFile:
        if (!Ui::RequestLocateFile(owner, selected == kCmdLocateImage ? targets.imagePath : targets.filePath)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法在文件页定位：文件可能已被删除或移动。";
            result.messageIsError = true;
        }
        break;
    case kCmdOpenRegistry:
        if (!Ui::RequestOpenRegistryKey(owner, targets.registryKey)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法在注册表页打开该键：键可能已被删除。";
            result.messageIsError = true;
        }
        break;
    case kCmdOpenService:
        if (!Ui::RequestOpenService(owner, targets.serviceName)) {
            result.action = MonitorEventAction::Message;
            result.message = L"无法在服务页打开：找不到服务 " + targets.serviceName + L"。";
            result.messageIsError = true;
        }
        break;
    case kCmdHideFunction: result.action = MonitorEventAction::HideFunction; break;
    case kCmdHideModule: result.action = MonitorEventAction::HideModule; break;
    case kCmdRejectFunction: result.action = MonitorEventAction::RejectFunction; break;
    case kCmdRejectModule: result.action = MonitorEventAction::RejectModule; break;
    case kCmdHideEtwProvider: result.action = MonitorEventAction::HideEtwProvider; break;
    case kCmdHideEtwEvent: result.action = MonitorEventAction::HideEtwEvent; break;
    case kCmdExportPcap: result.action = MonitorEventAction::ExportNetworkPcap; break;
    case kCmdExportJson: result.action = MonitorEventAction::ExportNetworkJsonLines; break;
    default: break;
    }
    return result;
}

} // namespace Ksword::Features::BehaviorAnalysis
