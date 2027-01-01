#include "ApiTransferCandidateTree.h"
#include "RecordedProcessNames.h"
#include "ReplayStatusText.h" // 原生历史与文件读取失败复用读取诊断的用户文案。
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"

#include "../../Ui/AddressInput.h" // 地址一律 0x 十六进制。
#include "../../Ui/TimeFormat.h" // 进程写成“名称 (PID) · 启动于 …”。
#include "../../Ui/Controls.h"
#include "../../Ui/ListViewUtil.h"
#include "../../Ui/Theme.h"

#include <array>
#include <algorithm>
#include <commctrl.h>
#include <iomanip>
#include <optional>
#include <set>
#include <map>
#include <sstream>
#include <tuple>
#include <utility>
#include <ws2tcpip.h>

#pragma comment(lib, "Ws2_32.lib")

namespace Ksword::Features::BehaviorAnalysis {
namespace {

using Key = std::tuple<RawEvidenceLane, std::uint64_t, std::uint64_t, std::uint64_t>; // 原目录、段号、序号和偏移。
using NativeKey = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>; // native独立目录中的真实物理坐标。
using CandidateKey = std::tuple<int, Key, Key, NativeKey, std::string, bool, std::string,
    std::string, std::string, std::uint64_t, std::uint64_t>; // 双方坐标、来源代次、独立摘要与原包会话共同定位分支。
using NetworkKey = std::tuple<std::uint32_t, RawEvidenceLane, std::string, Key>; // 物理目录、网络来源及原坐标共同定位网络行。
constexpr LPARAM kHistoryLeaf = 1000000; // 独立历史节点值，与三角色候选编码分开。
constexpr LPARAM kNetworkLeaf = 2000000; // 独立网络叶值，与候选三角色和原生历史分开。
constexpr LPARAM kFileLeaf = 3000000; // 文件证据只定位本sample的raw-file ordinal。
constexpr LPARAM kSourceLeaf = 4000000; // 普通已采来源独立角色，不混入文件或传播叶。
constexpr LPARAM kFileSourceProcess = 5000000; // 文件来源进程父节点使用强PID/创建代次，不与来源行混用。
constexpr LPARAM kProcessCreateLeaf = 6000000; // APC1原包独立角色，不占用五类执行候选编码。
constexpr LPARAM kCallbackEntryLeaf = 7000000; // AACB1注册者/entry/原包角色，不与进程创建复用。
constexpr std::size_t kNetworkLeafLimit = 512; // 与现有候选窗口相同的树内网络行上限。

// 输入原候选一侧的EvidenceRef，返回保序无损字段；缺失序号与零值保持区别。
Ksword::Evidence::JsonValue RelationSourceReference(const Ksword::BehaviorAnalysis::Detection::EvidenceRef& source)
{
    using Value = Ksword::Evidence::JsonValue; // 原字段只用于稳定键，不创建第二份详情模型。
    return Value::makeArray({
        Value::makeString(source.projectId), Value::makeString(source.sampleId),
        Value::makeString(source.sourceId), Value::makeString(source.sourceEpoch),
        source.eventOrdinal ? Value::makeUInt(*source.eventOrdinal) : Value{},
        source.raw ? Value::makeUInt(source.raw->segmentOrdinal) : Value{},
        source.raw ? Value::makeUInt(source.raw->sequence) : Value{},
        source.sourceSequence ? Value::makeUInt(*source.sourceSequence) : Value{},
        Value::makeString(source.sourceGroup)
    });
}

// 输入候选双方真实来源，输出可用于有序集合的无歧义键；不使用分隔符拼接来源字符串。
std::string RelationSources(const Ksword::BehaviorAnalysis::Detection::EvidenceRef& write,
    const Ksword::BehaviorAnalysis::Detection::EvidenceRef& request)
{
    return Ksword::Evidence::WriteJson(Ksword::Evidence::JsonValue::makeArray({
        RelationSourceReference(write), RelationSourceReference(request)
    }));
}

// 输入原执行规范文档，返回双方来源代次及已有API段摘要；native物理键和摘要另行比较。
std::string NativeRelationSources(const Ksword::Evidence::JsonValue& source)
{
    Ksword::Evidence::JsonArray fields; // 只投影身份字段，不把正文变化当成拓扑变化。
    for (const auto name : {"write", "request", "writeSha256", "requestSha256", "mappingSha256"})
    {
        const auto* field = source.find(name); // 缺失字段保持null，不能推造SHA或来源代次。
        fields.push_back(field ? *field : Ksword::Evidence::JsonValue{});
    }
    return Ksword::Evidence::WriteJson(Ksword::Evidence::JsonValue::makeArray(std::move(fields)));
}

// 输入执行规范来源及写入存在位，返回必需API摘要是否已知；兼容旧请求摘要键，不从native摘要补值。
bool KnownNativeRelationSources(const Ksword::Evidence::JsonValue& source, bool hasWrite)
{
    const auto known = [](const Ksword::Evidence::JsonValue* field) {
        std::string hash; // 空串和null均表示Unknown，只消费读侧已核验的值。
        return field && field->tryGetString(hash) && !hash.empty();
    };
    const auto* write = source.find("write"); // 无前置写入的执行候选不要求写入摘要。
    const auto* request = source.find("request"); // 请求始终需要自己的已核验摘要。
    return (!hasWrite || known(write ? write->find("sha256") : nullptr) || known(source.find("writeSha256"))) &&
        (known(request ? request->find("sha256") : nullptr) || known(source.find("requestSha256")) ||
            known(source.find("mappingSha256")));
}

using NetworkFamily = ks::cli::behavior_analysis::archive::NetworkFamily;
using NetworkTransport = ks::cli::behavior_analysis::archive::NetworkTransport;
using NetworkDirection = ks::cli::behavior_analysis::archive::NetworkDirection;
using NetworkEndpointMetadata = ks::cli::behavior_analysis::archive::NetworkEndpointMetadata;
using NetworkFlowMetadata = ks::cli::behavior_analysis::archive::NetworkFlowMetadata;

// 只用归档中的数字地址和端口，保持与网络回放详情一致，不做名称解析。
std::wstring NetworkEndpointText(NetworkFamily family, const NetworkEndpointMetadata& endpoint)
{
    wchar_t address[INET6_ADDRSTRLEN]{};
    const bool ipv6 = family == NetworkFamily::IPv6;
    if (!::InetNtopW(ipv6 ? AF_INET6 : AF_INET, endpoint.address.data(), address, std::size(address)))
    {
        return L"地址格式化失败";
    }
    const std::wstring port = endpoint.port ? std::to_wstring(*endpoint.port) : std::wstring(L"端口未知");
    return ipv6 ? L"[" + std::wstring(address) + L"]:" + port : std::wstring(address) + L":" + port;
}

// 网络记录的进程归属方式：强实例不加说明，弱线索写明推断来源，不冒充强进程实例。
const wchar_t* NetworkAttributionText(NetworkFlowMetadata::ProcessAttribution attribution)
{
    switch (attribution)
    {
    case NetworkFlowMetadata::ProcessAttribution::VerifiedInstance: return L"";
    case NetworkFlowMetadata::ProcessAttribution::EndpointTableHint: return L"（按端口表推断）";
    case NetworkFlowMetadata::ProcessAttribution::NativePidHint: return L"（仅 PID 线索）";
    }
    return L"（归属未知）";
}

// 输入已采名称与 PID，返回节点里的进程写法“名称 (PID)”；名称缺失时写“PID n”。
// 调用：ProcessName(L"notepad.exe", 1234)。入参：名称（可空）、PID。返回：一行文字。
std::wstring ProcessName(const std::wstring& name, std::uint64_t processId)
{
    return name.empty() ? L"PID " + std::to_wstring(processId) : name + L" (" + std::to_wstring(processId) + L")";
}

// 输入名称索引与强实例，返回“名称 (PID) · 启动于 …”；启动时间为 0 时写“启动时间未知”。
// 调用：ProcessIdentityLabel(names, pid, creation)。只读当前快照的已采资料。
std::wstring ProcessIdentityLabel(const RecordedProcessNames& names, std::uint64_t processId, std::uint64_t creation)
{
    const auto name = creation ? names.name({static_cast<std::uint32_t>(processId), creation}) : std::wstring(); // 强实例才查名称。
    return ProcessName(name, processId) + L" · " + Ui::FormatStartedAt(creation);
}

// 输入记录所属的数据类别、段号与序号，返回“采样数据第 N 段第 M 条”这类位置文字，放在节点标题末尾括号里。
// 调用：RecordLocationText(L"采样数据", 1, 5)。入参：类别名称（采样数据／原生执行记录／网络记录／ETW 记录）、段号、序号。
// 返回：一行位置文字；不带括号，由调用方决定放置方式。
std::wstring RecordLocationText(const wchar_t* stream, std::uint64_t segment, std::uint64_t sequence)
{
    return std::wstring(stream) + L"第 " + std::to_wstring(segment) + L" 段第 " + std::to_wstring(sequence) + L" 条";
}

// 输入已核验网络行，输出“协议 方向 · 本地 → 远端 · 进程”叶标题；采样数据位置放在末尾括号。
// streamKind 只参与恢复选择的定位键，不再显示。
std::wstring NetworkLeafText(const EvidenceRecord& row, std::uint32_t /*streamKind*/)
{
    const auto& record = *row.network;
    const auto& flow = record.flow.observation;
    const auto transport = flow.transport == NetworkTransport::Tcp ? L"TCP" : L"UDP";
    const auto family = flow.family == NetworkFamily::IPv6 ? L"IPv6" : L"IPv4";
    const auto direction = flow.direction == NetworkDirection::Outbound ? L"出站" : L"入站";
    // 记录所在的数据类别：独立网络流量、混合 ETW 或 API 采样数据，只用于末尾位置文字。
    const auto directory = row.lane == RawEvidenceLane::NetworkTraffic ? L"网络记录" :
        row.lane == RawEvidenceLane::MixedEtw ? L"ETW 记录" : L"采样数据";
    std::wstring name; // 已保存的映像名，只用于展示。
    if (record.processImage && !record.processImage->name.empty())
    {
        const auto& utf8 = record.processImage->name; // UTF-8 名称，按共享方式转换。
        const int count = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
        name.assign(static_cast<std::size_t>((std::max)(0, count)), L'\0');
        if (count > 0) ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), name.data(), count);
    }
    return std::wstring(transport) + L"/" + family + L" " + direction + L" · " +
        NetworkEndpointText(flow.family, flow.sourceField) + L" → " + NetworkEndpointText(flow.family, flow.destinationField) +
        L" · " + ProcessName(name, flow.processId) + NetworkAttributionText(flow.processAttribution) +
        L"（" + RecordLocationText(directory, record.segmentOrdinal, record.flow.recordSequence) + L"）";
}

// 输入原行，输出真实坐标，不使用当前表格下标。
Key Coordinate(const EvidenceRecord& row)
{
    return {row.lane, row.segmentOrdinal, row.sequence, row.offset};
}

// 输入已核验网络行及其所属 raw stream，输出包含来源 lane 的稳定定位键。
NetworkKey NetworkCoordinate(const EvidenceRecord& row, std::uint32_t streamKind)
{
    if (!row.network)
    {
        return {streamKind, row.lane, {}, Coordinate(row)}; // 正常网络树行始终带有网络投影。
    }
    const auto& record = *row.network;
    return {streamKind, row.lane, record.source.sourceId,
        {row.lane, record.segmentOrdinal, record.flow.recordSequence, record.flow.recordOffset}};
}

// 输入双方原行与角色，输出“角色：API（采样数据第 N 段第 M 条）”叶标题；kind 是候选类型，请求不冒充执行。
std::wstring LeafText(const EvidenceRecord& row, bool write, int kind)
{
    const wchar_t* role = write ? L"写入" : kind == 6 ? L"回调进入前观察" : kind == 5 ? L"上下文恢复请求"
        : kind == 4 ? L"恢复线程请求" : kind == 3 ? L"内存范围请求" : kind == 2 ? L"设置上下文请求"
        : kind == 1 ? L"APC 入队" : L"创建线程"; // 节点角色名称。
    return std::wstring(role) + L"：" + row.apiClue + L"（" +
        RecordLocationText(L"采样数据", row.segmentOrdinal, row.sequence) + L"）";
}

// 输入无损协议整数，输出无前缀大写十六进制地址；零值仍保留为零。
std::wstring HexNumber(std::uint64_t value)
{
    std::wostringstream text; // 独立格式化器，不改变后续叶项的数字格式。
    text << std::uppercase << std::hex << value;
    return text.str();
}

// 原生观察阶段的界面名称；未登记的阶段保留原值。
// 调用：ObservationLabel("instruction-completed")。返回：中文阶段名。
std::wstring ObservationLabel(const std::string& stage)
{
    if (stage == "instruction-completed") return L"指令执行完成";
    if (stage == "execution-enter-attempt") return L"尝试进入执行";
    if (stage == "image-page-write-before") return L"映像页写入前";
    if (stage == "image-page-write-completed") return L"映像页写入完成";
    return std::wstring(stage.begin(), stage.end());
}

// 文件落地状态的界面名称；未登记的状态保留原值。
// 调用：FileStateLabel(file.state)。返回：中文状态。
std::wstring FileStateLabel(const std::string& state)
{
    if (state == "sampled") return L"已保存";
    if (state == "path-unavailable") return L"路径不可用";
    if (state == "changed") return L"读取期间被修改";
    if (state == "too-large") return L"文件过大，未保存";
    if (state == "unreadable") return L"无法读取";
    if (state == "reading") return L"读取未完成";
    if (state == "failed") return L"读取失败";
    return std::wstring(state.begin(), state.end());
}

// 输入已归档字节数组，按原顺序显示两位十六进制值；任一值非法时不拼造摘要。
std::wstring ImageWriteBytesText(const Ksword::Evidence::JsonValue* value)
{
    const auto* bytes = value ? value->asArray() : nullptr; // 仅使用归档保存的字节数组。
    if (!bytes || bytes->empty())
    {
        return {};
    }
    constexpr wchar_t digits[] = L"0123456789ABCDEF"; // 固定十六进制映射，不受区域设置影响。
    std::wstring text; // 目标地址中的原字节序。
    for (const auto& item : *bytes)
    {
        std::uint64_t byte = 0; // 当前协议字节值，必须落在八位范围。
        if (!item.tryGetU64(byte) || byte > 0xff)
        {
            return {};
        }
        if (!text.empty())
        {
            text += L' ';
        }
        text += digits[(byte >> 4) & 0x0f];
        text += digits[byte & 0x0f];
    }
    return text;
}

// 输入历史来源文档，输出阶段、事务号和已存字节摘要；不会查询进程或目标内存。
std::wstring NativeObservationText(const Ksword::Evidence::NativeExecutionHistoryEntry& entry)
{
    const auto* native = entry.sourceDocument.find("native"); // 唯一原生现场文档。
    if (native && Ksword::BehaviorAnalysis::IsNativeImageLoadJournalDocument(*native))
    {
        // 与详情标题保持同一记录身份；卸载或关闭日志不是执行停点。
        return L"映像加载结束记录";
    }
    if (native && Evidence::IsNativeExceptionDocument(*native))
    {
        const auto* type = native->find("kind"); // 同格式模块的精确种类，不借执行阶段推断异常。
        std::string kind; // 原异常事实与真实继续回执分别显示。
        const bool continuation = type && type->tryGetString(kind) && kind == "native-exception-continuation-v1";
        return continuation ? L"原生异常的继续处理记录" : L"原生异常历史";
    }
    const auto* observation = native ? native->find("observation") : nullptr; // 归档的观察阶段。
    std::string stage; // 不按API请求名称猜测原生观察类型。
    if (!observation || !observation->tryGetString(stage))
    {
        return L"原生观察";
    }
    if (stage != "image-page-write-before" && stage != "image-page-write-completed")
    {
        return stage == "instruction-completed" || stage == "execution-enter-attempt" ? ObservationLabel(stage) : L"原生观察";
    }

    // 映像页写入：阶段、事务号、写入地址与宽度、写前写后字节。
    const auto* write = native->find("imageWrite"); // 与执行完成事实分栏保存的写事务。
    const auto* sequenceField = write ? write->find("sequence") : nullptr; // 写前与写后共同引用的事务序号。
    std::uint64_t sequence = 0; // 仅显示协议中实际存在的事务身份。
    std::wstring text = ObservationLabel(stage); // 保留写前/写后阶段区别。
    if (sequenceField && sequenceField->tryGetU64(sequence))
    {
        text += L" · 写入事务 " + std::to_wstring(sequence);
    }

    const auto* addressField = write ? write->find("writeAddress") : nullptr; // 只显示实际写地址，不替换成指令IP。
    const auto* widthField = write ? write->find("writeBytes") : nullptr; // 原归档写入宽度。
    std::uint64_t address = 0; // 已记录写地址，未知时不显示。
    std::uint64_t width = 0; // 已记录宽度，未知时不显示。
    if (addressField && widthField && addressField->tryGetU64(address) && widthField->tryGetU64(width))
    {
        text += L" · 地址 0x" + HexNumber(address) + L" / " + std::to_wstring(width) + L" 字节";
    }

    const auto* supportedField = write ? write->find("advanceSupported") : nullptr; // 解码器能否自动越过这次写入。
    bool supported = false; // 缺失字段不冒充可越过。
    if (supportedField && supportedField->tryGetBool(supported) && !supported)
    {
        const auto* errorField = write->find("decodeError"); // 不支持时保留原始解码错误码。
        std::uint64_t error = 0; // 归档中的真实错误码。
        if (errorField && errorField->tryGetU64(error))
        {
            text += L" · 无法自动越过此写入（解码错误 " + std::to_wstring(error) + L"）";
        }
        else
        {
            text += L" · 无法自动越过此写入";
        }
    }
    else if (write)
    {
        const auto before = ImageWriteBytesText(write->find("before")); // 写前快照原值。
        const auto after = ImageWriteBytesText(write->find("after")); // 写后快照原值。
        if (!before.empty())
        {
            text += L" · 写前 " + before;
        }
        if (!after.empty())
        {
            text += L" · 写后 " + after;
        }
    }
    return text;
}

// 输入树、父项、文字与值，输出新节点；正值是双方下标，负值是独立分类根。
HTREEITEM InsertNode(HWND tree, HTREEITEM parent, const std::wstring& text, LPARAM data)
{
    TVINSERTSTRUCTW item{}; // TreeView 同步复制值和文字，不借用源快照指针。
    item.hParent = parent;
    item.hInsertAfter = TVI_LAST;
    item.item.mask = TVIF_TEXT | TVIF_PARAM;
    item.item.pszText = const_cast<wchar_t*>(text.c_str());
    item.item.lParam = data;
    return TreeView_InsertItem(tree, &item);
}

// 输入控件及节点，输出已保存的值；空节点返回零，不借用旧模型地址。
LPARAM NodeValue(HWND tree, HTREEITEM node)
{
    TVITEMW item{}; // 只读取同步保存的节点身份。
    item.mask = TVIF_PARAM;
    item.hItem = node;
    return node && TreeView_GetItem(tree, &item) ? item.lParam : 0;
}

} // namespace

// 按节点编码判断类型：负值是分组，-1000000 以下是页面追加的规则命中，正值按各角色的编码区间区分。
RelationNodeKind ClassifyRelationNode(LPARAM value)
{
    constexpr LPARAM kPageBehaviorLeaf = -1000000; // 页面行为规则命中叶的编码上界（BehaviorAnalysisPage 定义）。
    if (value <= kPageBehaviorLeaf)
    {
        return RelationNodeKind::RuleHit;
    }
    if (value <= 0)
    {
        return RelationNodeKind::Group; // 分类根与关联对父项。
    }
    // 进程创建与回调观察的三角色：0/1 为进程或线程，2 为记录。
    if (value >= kCallbackEntryLeaf)
    {
        return (value - kCallbackEntryLeaf) % 3 == 2 ? RelationNodeKind::Record : RelationNodeKind::Process;
    }
    if (value >= kProcessCreateLeaf)
    {
        return (value - kProcessCreateLeaf) % 3 == 2 ? RelationNodeKind::Record : RelationNodeKind::Process;
    }
    // 来源进程与文件来源进程是进程对象，其余正值都是记录。
    if (value >= kSourceLeaf)
    {
        return RelationNodeKind::Process;
    }
    return RelationNodeKind::Record;
}

// 输入现有工作台宿主与通知 ID，创建原生树；调用方用 hwnd 检查结果。
void ApiTransferCandidateTree::Create(HWND parent, int id)
{
    hwnd_ = ::CreateWindowExW(0, WC_TREEVIEWW, L"关系树", WS_CHILD | WS_TABSTOP |
        TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_SHOWSELALWAYS | TVS_INFOTIP,
        0, 0, 0, 0, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
    ::SendMessageW(hwnd_, WM_SETFONT, reinterpret_cast<WPARAM>(Ui::SystemUIFont()), FALSE);
    const auto& theme = Ui::AppTheme(); // 复用原生主题实底、文字与连接线颜色。
    TreeView_SetBkColor(hwnd_, theme.panelColor);
    TreeView_SetTextColor(hwnd_, theme.textColor);
    TreeView_SetLineColor(hwnd_, theme.mutedTextColor);
}

// 输入已发布快照及范围是否相同，同步更新三类API来源、五类执行候选及读取状态；不执行I/O。
void ApiTransferCandidateTree::Publish(const SegmentEvidence* evidence, bool sameScope)
{
    std::optional<Key> selected; // 当前候选叶项坐标，用于避免恢复时被父节点覆盖。
    std::optional<CandidateKey> selectedPair; // 当前候选类型与双方身份。
    std::optional<int> selectedRoot; // 当前分类根，不以旧节点句柄恢复。
    std::optional<NetworkKey> selectedNetwork; // 网络叶按 raw stream/lane、段、序号和偏移恢复。
    std::array<bool, 17> rootExpanded{}; // AACB1候选与原观察只追加，旧根身份保持稳定。
    using CallbackKey = std::pair<Key, std::string>; // 原坐标及完整规范原值共同区分刷新后的观察。
    const auto callbackKey = [](const EvidenceRecord& row) {
        return CallbackKey{Coordinate(row), Ksword::Evidence::WriteJson(
            Ksword::Evidence::ApiCallbackEntrySourceDocument(*row.apiCallbackEntry))};
    }; // 输入本树已解析原行，输出选择键；不解析正文或创建关联。
    std::optional<CallbackKey> selectedCallback; // 原观察选择按完整两套身份与会话恢复。
    int selectedCallbackRole = 2; // 注册者、entry、原观察详情各自保存选择角色。
    std::set<std::pair<CallbackKey, int>> expandedCallbacks; // 原观察两层节点的用户展开状态。
    std::optional<Key> selectedProcessCreate; // 创建叶按原段、序号与偏移恢复，不借用PID。
    int selectedProcessCreateRole = 2; // 同一原包的父进程、子进程、详情分别恢复选择。
    std::set<std::pair<Key, int>> expandedProcessCreates; // 只保存当前创建分支的展开状态。
    std::optional<std::pair<std::uint32_t, std::uint64_t>> selectedSource; // 普通来源依强实例恢复，不按列表下标。
    std::optional<std::pair<std::uint32_t, std::uint64_t>> selectedFileSourceProcess; // 文件父节点依强进程实例恢复。
    std::optional<std::pair<std::uint64_t, std::string>> selectedFile; // ordinal与归档摘要共同恢复选择。
    std::optional<Ksword::Evidence::NativeExecutionHistoryEntry> selectedHistory; // 原历史选择按散列与坐标恢复。
    std::optional<int> selectedSide; // 原生叶与同序号 API 叶不可互换。
    std::set<CandidateKey> expanded; // 三类重叠候选分别恢复展开。
    const auto current = TreeView_GetSelection(hwnd_); // 旧树当前节点。

    // 从旧树值恢复身份，整个过程使用树自有行，不借用即将替换的快照。
    const auto candidateKey = [](const Candidate& pair) {
        return CandidateKey{pair.kind, Coordinate(pair.write), Coordinate(pair.request), pair.execution
            ? NativeKey{pair.execution->nativeOrdinal, pair.execution->nativeSequence, pair.execution->nativeRecordOffset} : NativeKey{},
            pair.execution ? pair.execution->nativeSha256 : std::string{}, !pair.execution || pair.execution->write.has_value(),
            pair.sourceIdentity, pair.writeSha256, pair.requestSha256,
            pair.write.memorySourceSession, pair.request.memorySourceSession};
    }; // 输入原候选，输出完整分支键；不能以相同数量或末条序号代替。
    const auto restorable = [](const Candidate& pair) {
        return pair.execution ? !pair.execution->nativeSha256.empty() &&
            KnownNativeRelationSources(pair.execution->sourceDocument, pair.execution->write.has_value())
            : !pair.writeSha256.empty() && !pair.requestSha256.empty();
    }; // 输入候选，返回跨读取身份是否完整；未知摘要不能凭空串相等保留选择。
    const auto keyOf = [&](std::size_t index) {
        return candidateKey(candidates_[index]); // 保存和恢复选择始终使用同一键定义。
    }; // 输入候选下标，输出类型和双方坐标。
    if (sameScope)
    {
        const auto value = NodeValue(hwnd_, current); // 根为负值，叶为正值，候选父项为零。
        if (value >= kCallbackEntryLeaf)
        {
            const auto index = static_cast<std::size_t>((value - kCallbackEntryLeaf) / 3); // 原观察自持下标。
            if (index < callbackEntries_.size())
            {
                selectedCallback = callbackKey(callbackEntries_[index]);
                selectedCallbackRole = static_cast<int>((value - kCallbackEntryLeaf) % 3);
            }
        }
        else if (value >= kProcessCreateLeaf)
        {
            const auto index = static_cast<std::size_t>((value - kProcessCreateLeaf) / 3); // 创建原包索引。
            if (index < processCreates_.size())
            {
                selectedProcessCreate = Coordinate(processCreates_[index]);
                selectedProcessCreateRole = static_cast<int>((value - kProcessCreateLeaf) % 3);
            }
        }
        else if (const auto* source = Source())
        {
            if (const auto creation = RecordedSourceCreation(*source)) // 弱PID没有跨快照来源恢复资格。
            {
                selectedSource = std::make_pair(source->headerPid.value_or(0), creation);
            }
        }
        else if (const auto process = FileSourceProcess())
        {
            selectedFileSourceProcess = process;
        }
        else if (const auto* file = File())
        {
            selectedFile = std::make_pair(file->ordinal, file->archiveSha256);
        }
        else if (const auto* entry = History())
        {
            selectedHistory = *entry;
        }
        else if (value >= kNetworkLeaf)
        {
            const auto index = static_cast<std::size_t>(value - kNetworkLeaf);
            if (index < networkRecords_.size())
            {
                selectedNetwork = NetworkCoordinate(networkRecords_[index], networkStreamKind_);
            }
        }
        else if (value < 0)
        {
            selectedRoot = static_cast<int>(-value - 1);
        }
        else
        {
            const auto leafValue = value > 0 ? value : NodeValue(hwnd_, TreeView_GetChild(hwnd_, current)); // 父项由首叶解析。
            const auto index = leafValue > 0 ? static_cast<std::size_t>((leafValue - 1) / 3) : candidates_.size(); // 越界哨兵。
            if (index < candidates_.size() && restorable(candidates_[index]))
            {
                selectedPair = keyOf(index);
                if (value > 0)
                {
                    selectedSide = static_cast<int>((value - 1) % 3);
                    selected = Coordinate(*selectedSide == 0 ? candidates_[index].write : candidates_[index].request);
                }
            }
        }
        for (auto root = TreeView_GetRoot(hwnd_); root; root = TreeView_GetNextSibling(hwnd_, root))
        {
            const auto groupValue = NodeValue(hwnd_, root); // -1 创建，-2 APC，-3 上下文。
            const auto group = static_cast<int>(-groupValue - 1); // 独立根类型。
            if (group < 0 || group >= static_cast<int>(rootExpanded.size()))
            {
                continue;
            }
            rootExpanded[group] = (TreeView_GetItemState(hwnd_, root, TVIS_EXPANDED) & TVIS_EXPANDED) != 0;
            if (group == 16)
            {
                // 注册者和entry均定位同一原观察，展开状态按完整正文与角色恢复。
                for (auto actor = TreeView_GetChild(hwnd_, root); actor; actor = TreeView_GetNextSibling(hwnd_, actor))
                {
                    for (auto node = actor; node; node = TreeView_GetChild(hwnd_, node))
                    {
                        const auto callbackValue = NodeValue(hwnd_, node); // 不借节点文字反推身份。
                        const auto index = static_cast<std::size_t>((callbackValue - kCallbackEntryLeaf) / 3);
                        if (callbackValue >= kCallbackEntryLeaf && index < callbackEntries_.size() &&
                            (TreeView_GetItemState(hwnd_, node, TVIS_EXPANDED) & TVIS_EXPANDED))
                        {
                            expandedCallbacks.emplace(callbackKey(callbackEntries_[index]),
                                static_cast<int>((callbackValue - kCallbackEntryLeaf) % 3));
                        }
                    }
                }
                continue;
            }
            if (group == 13)
            {
                // 创建最多两层对象节点，按原包坐标与角色保存，刷新不强制展开已折叠分支。
                for (auto actor = TreeView_GetChild(hwnd_, root); actor; actor = TreeView_GetNextSibling(hwnd_, actor))
                {
                    for (auto node = actor; node; node = TreeView_GetChild(hwnd_, node))
                    {
                        // createValue：创建对象或详情的独立角色值（与外层选中节点的 value 区分，避免 C4456 遮蔽）。
                        const auto createValue = NodeValue(hwnd_, node);
                        const auto index = static_cast<std::size_t>((createValue - kProcessCreateLeaf) / 3);
                        if (createValue >= kProcessCreateLeaf && index < processCreates_.size() &&
                            (TreeView_GetItemState(hwnd_, node, TVIS_EXPANDED) & TVIS_EXPANDED))
                        {
                            expandedProcessCreates.emplace(Coordinate(processCreates_[index]),
                                static_cast<int>((createValue - kProcessCreateLeaf) % 3));
                        }
                    }
                }
            }
            if (group == 7 || group == 8 || group == 11 || group == 12 || group == 13)
            {
                continue; // -8 是原生历史状态根，-9 是网络根，二者没有 API 候选子节点。
            }
            for (auto node = TreeView_GetChild(hwnd_, root); node; node = TreeView_GetNextSibling(hwnd_, node))
            {
                const auto leafValue = NodeValue(hwnd_, TreeView_GetChild(hwnd_, node)); // 候选首叶。
                const auto index = leafValue > 0 ? static_cast<std::size_t>((leafValue - 1) / 3) : candidates_.size(); // 旧候选下标。
                if (index < candidates_.size() && restorable(candidates_[index]) &&
                    (TreeView_GetItemState(hwnd_, node, TVIS_EXPANDED) & TVIS_EXPANDED))
                {
                    expanded.insert(keyOf(index));
                }
            }
        }
    }

    // 最多512对API来源及512个执行候选自持原行，窗口外定位不借用旧快照地址。
    // 隐藏树只拥有节点身份；WM_SETREDRAW(TRUE)会重新设置WS_VISIBLE。
    const auto previousCandidates = std::move(candidates_); // 移走旧自有数据作拓扑比较，不另存第二份模型。
    const auto previousHistory = std::move(history_);
    const auto previousNetwork = std::move(networkRecords_);
    const auto previousFiles = std::move(files_);
    const auto previousSources = std::move(sources_);
    const auto previousCreates = std::move(processCreates_);
    const auto previousCallbacks = std::move(callbackEntries_); // 仅比较当前发布窗口，不积累第二份历史。
    const auto previousStream = networkStreamKind_; // 网络同坐标还必须属于同一原stream。
    candidates_.clear();
    history_.clear();
    networkRecords_.clear();
    files_.clear();
    fileSourceProcesses_.clear();
    sources_.clear();
    processCreates_.clear(); // 创建独立自持原行，与画布树同步更换快照。
    callbackEntries_.clear(); // 原观察与native候选分别归属当前快照。
    networkStreamKind_ = evidence && evidence->identity ? evidence->identity->streamKind : 0;
    const SegmentEvidence emptyEvidence; // 无结果时仅构造空名称索引，不拷贝现有完整快照。
    const RecordedProcessNames processNames(evidence ? *evidence : emptyEvidence); // 覆盖表窗外请求及原生target资料。
    // 输入完整强实例，返回可选名称后缀；无创建代次不尝试按PID回退。
    const auto nameSuffix = [&processNames](RecordedProcessInstance instance)
    {
        const auto name = processNames.name(instance); // UTF-8沿共享转换器转为原生窗口文字。
        return name.empty() ? std::wstring{} : L" · " + name;
    };
    // 输入 PID 与启动时间，返回节点里的“名称 (PID)”；启动时间未知时不按 PID 猜名称。
    const auto processLabel = [&processNames](std::uint64_t processId, std::uint64_t creation)
    {
        const auto name = creation ? processNames.name({static_cast<std::uint32_t>(processId), creation}) : std::wstring();
        return ProcessName(name, processId);
    };
    if (evidence)
    {
        files_ = evidence->fileArtifacts; // list只携带元数据，图更新不触发文件或进程读取。
        history_.assign(evidence->nativeExecution.observations.begin(), evidence->nativeExecution.observations.end());
        std::set<std::pair<std::uint32_t, std::uint64_t>> sourceInstances; // 只合并同一原采代次，弱PID单独保留。
        for (const auto& row : evidence->rows)
        {
            if (row.apiProcessCreate || row.apiNativeProcessCreate)
            {
                processCreates_.push_back(row); // 仅保留当前有界窗口的APC1；不扫描归档或现场。
            }
            if (row.apiCallbackEntry)
            {
                callbackEntries_.push_back(row); // 合法32位或零QPC观察也保留，native资格另由共享核心决定。
            }
            const auto creation = RecordedSourceCreation(row); // ETW仅消费已核验headerProcessName中的代次。
            if ((!row.apiName.empty() || row.etw) && row.headerPid.value_or(0) &&
                (!creation || sourceInstances.emplace(*row.headerPid, creation).second))
            {
                sources_.push_back(row); // 保留代表原包供原详情路径读取，不访问系统现场。
            }
            if (row.network)
            {
                if (networkRecords_.size() == kNetworkLeafLimit)
                {
                    networkRecords_.erase(networkRecords_.begin()); // 有界保留最新网络行，不先复制完整快照。
                }
                networkRecords_.push_back(row); // 仅复制当前不可变快照中已核验的网络行。
            }
        }
        // 三类写入关联：标题写“调用进程 → 目标进程”，地址一律 0x 十六进制。
        for (const auto& pair : evidence->transferCandidates)
        {
            candidates_.push_back({pair.write, pair.threadCreate, 0,
                processLabel(pair.link.actorPid, pair.link.actorCreationFileTime) + L" → " +
                processLabel(pair.link.targetPid, pair.link.targetCreationFileTime) +
                L" · 线程入口 " + Ui::FormatAddress(pair.link.requestedStartAddress)});
            candidates_.back().sourceIdentity = RelationSources(pair.link.write, pair.link.threadCreate); // 创建双方独立来源。
            candidates_.back().writeSha256 = pair.writeSha256; // 写入与请求分别消费共享读侧已核验摘要。
            candidates_.back().requestSha256 = pair.requestSha256;
        }
        for (const auto& pair : evidence->apcTransferCandidates)
        {
            candidates_.push_back({pair.write, pair.queue, 1,
                processLabel(pair.link.actorPid, pair.link.actorCreationFileTime) + L" → " +
                processLabel(pair.link.targetPid, pair.link.targetCreationFileTime) + L" · TID " +
                std::to_wstring(pair.link.targetTid) + L" · 例程 " + Ui::FormatAddress(pair.link.requestedRoutineAddress)});
            candidates_.back().sourceIdentity = RelationSources(pair.link.write, pair.link.queue); // APC请求不能借用写入方代次。
            candidates_.back().writeSha256 = pair.writeSha256; // 跨段写入保持原写入缓存提供的摘要。
            candidates_.back().requestSha256 = pair.requestSha256;
        }
        // 每个 pair 为已提交上下文候选，保留原请求 IP/SP/ABI，不标记 contextApplied。
        for (const auto& pair : evidence->contextTransferCandidates)
        {
            candidates_.push_back({pair.write, pair.context, 2,
                processLabel(pair.link.actorPid, pair.link.actorCreationFileTime) + L" → " +
                processLabel(pair.link.targetPid, pair.link.targetCreationFileTime) + L" · TID " +
                std::to_wstring(pair.link.targetTid) + L" · 请求 IP " + Ui::FormatAddress(pair.link.requestedIp) +
                L" · SP " + Ui::FormatAddress(pair.link.requestedSp) + L" · " +
                std::to_wstring(pair.link.contextArchitecture) + L" 位"});
            candidates_.back().sourceIdentity = RelationSources(pair.link.write, pair.link.context); // 上下文双方完整来源。
            candidates_.back().writeSha256 = pair.writeSha256; // 不修改核心EvidenceRef或链匹配判据。
            candidates_.back().requestSha256 = pair.requestSha256;
        }
        for (const auto& candidate : evidence->nativeExecution.candidates) // 仅消费共享匹配核心返回的只读候选。
        {
            Candidate row; // API 双方和 native 文档共同归属于一个稳定分支。
            row.write = candidate.write.value_or(EvidenceRecord{});
            row.request = candidate.request;
            row.kind = candidate.kind == 6 ? 15 : candidate.kind == 5 ? 14 : candidate.kind == 4 ? 9 : candidate.kind + 3; // 显式映射，AACB1不撞线程恢复根。
            row.title = candidate.request.apiClue + L" → 原生执行（" +
                RecordLocationText(L"原生执行记录", candidate.nativeOrdinal, candidate.nativeSequence) + L"）";
            const auto* sameProcess = candidate.sourceDocument.find("sameProcess"); // 与 Qt 同读规范来源，不从 PID 或标题猜测作用域。
            bool localContinuation = false; // 只有显式布尔字段才允许展示本地或跨进程标签。
            if (candidate.kind != 3 && sameProcess && sameProcess->tryGetBool(localContinuation))
            {
                // 回调进入前观察只标“同进程观察”，不称已继续执行。
                row.title = std::wstring(candidate.kind == 6 ? L"同进程观察"
                    : localContinuation ? L"同进程继续执行" : L"跨进程请求") + L" · " + row.title;
            }
            if (candidate.kind == 4)
            {
                const auto* entry = candidate.sourceDocument.find("entryRequest"); // 原恢复前读取及调用返回计数。
                const auto number = [entry](std::string_view name, bool hex) { // 缺失字段保持未知，不借用原生事件回填。
                    const auto* field = entry ? entry->find(name) : nullptr; // 仅消费原请求的现有字段。
                    std::uint64_t value = 0; // 当前规范字段的无损整数。
                    if (!field || !field->tryGetU64(value)) return std::wstring(L"未知");
                    return hex ? Ui::FormatAddress(value) : std::to_wstring(value);
                };
                row.title += L" · 恢复前 IP " + number("observedIp", true) + L" · 原挂起计数 " +
                    number("previousSuspendCount", false);
            }
            if (candidate.kind == 5)
            {
                row.title += L" · 只有调用前请求，结果未知"; // 只追加真实请求阶段，保持原分支键。
            }
            if (candidate.kind == 6)
            {
                row.title += L" · 回调结果未知"; // 只显示进入前阶段，不改独立native原文。
            }
            row.execution = candidate;
            row.sourceIdentity = NativeRelationSources(candidate.sourceDocument); // 沿原规范文档保留来源代次与请求SHA。
            candidates_.push_back(std::move(row));
        }
    }
    // 根是否存在取决于真实请求状态和累计数；正文/错误/计数变化仍在下方逐项更新文字。
    std::array<bool, 17> roots{}; // 新根仅追加，普通候选和其它业务根保持原身份。
    for (int kind = 0; evidence && kind < 16; ++kind)
    {
        if (kind == 7 || kind == 8 || (kind >= 10 && kind < 14))
        {
            continue;
        }
        const auto retained = std::count_if(candidates_.begin(), candidates_.end(),
            [&](const auto& pair) { return pair.kind == kind; }); // 本类当前可见叶数。
        const auto total = kind >= 3 ? static_cast<std::uint64_t>(retained) : kind == 2
            ? evidence->contextTransferCandidateCount : kind == 1 ? evidence->apcTransferCandidateCount : evidence->transferCandidateCount;
        roots[kind] = retained || total || evidence->evictedTransferWrites;
    }
    roots[7] = evidence && evidence->nativeExecution.state != Ksword::Evidence::NativeHistoryState::NotRequested;
    roots[8] = !networkRecords_.empty();
    roots[11] = evidence && evidence->fileArtifactsRead;
    roots[12] = !sources_.empty();
    roots[13] = !processCreates_.empty();
    roots[16] = !callbackEntries_.empty(); // 不依赖native读取状态或候选数量。
    // 文件和进程创建的强身份决定其内部父子结构，其它同键正文变化只更新原节点文字。
    const auto fileKey = [](const auto& file) {
        return std::tuple{file.ordinal, file.archiveSha256, file.observation.source.pid,
            file.observation.source.processCreation100ns};
    };
    const auto createKey = [](const EvidenceRecord& row) {
        // 两类创建尾记分别解释；键只保存影响本树关系和结果的纯值，不逐轮序列化整份JSON。
        if (row.apiNativeProcessCreate)
        {
            const auto& fields = *row.apiNativeProcessCreate; // 严格ANPC1，不能解引用不存在的APC1。
            return std::tuple{Coordinate(row),
                Ksword::Evidence::ApiNativeProcessCreateCallOutcome(fields) == Ksword::Evidence::ApiNativeProcessCreateOutcome::Succeeded,
                row.headerPid, fields.flags, fields.creatorCreationFileTime, fields.targetPid,
                fields.targetCreationFileTime, true, fields.ntStatus, static_cast<std::uint16_t>(fields.operation)};
        }
        const auto& fields = *row.apiProcessCreate; // 既有Win32分支仍只消费APC1。
        return std::tuple{Coordinate(row), row.apiProcessCreateSucceeded, row.headerPid, fields.flags,
            fields.actorCreationFileTime, fields.targetPid, fields.targetCreationFileTime, false, std::int32_t{0}, std::uint16_t{0}};
    };
    const bool reuse = sameScope && roots == rootPresence_ && previousStream == networkStreamKind_ &&
        std::ranges::equal(previousCandidates, candidates_, [&](const auto& before, const auto& after) {
            return restorable(before) && restorable(after) && candidateKey(before) == candidateKey(after);
        }) && std::ranges::equal(previousHistory, history_, Ksword::Evidence::SameNativeExecutionHistory) &&
        std::ranges::equal(previousNetwork, networkRecords_, [&](const auto& before, const auto& after) {
            return NetworkCoordinate(before, previousStream) == NetworkCoordinate(after, networkStreamKind_);
        }) && std::ranges::equal(previousFiles, files_, [&](const auto& before, const auto& after) {
            return fileKey(before) == fileKey(after);
        }) && std::ranges::equal(previousSources, sources_, [](const auto& before, const auto& after) {
            return Coordinate(before) == Coordinate(after) && RecordedSourceCreation(before) == RecordedSourceCreation(after);
        }) && std::ranges::equal(previousCallbacks, callbackEntries_, [&](const auto& before, const auto& after) {
            return callbackKey(before) == callbackKey(after); // 两套代次、会话或正文变化不能复用旧节点。
        }) && std::ranges::equal(previousCreates, processCreates_, [&](const auto& before, const auto& after) {
            return createKey(before) == createKey(after);
        });
    std::optional<Ui::ScopedWindowRedrawLock> redraw; // 仅发生真实节点/文字变更时暂停绘制，不让空更新重画整树。
    const auto lockRedraw = [&] {
        if (!redraw && ::IsWindowVisible(hwnd_))
        {
            redraw.emplace(hwnd_);
        }
    };
    if (!reuse)
    {
        lockRedraw();
        TreeView_DeleteAllItems(hwnd_); // 拓扑确实变化，继续原完整key的选择/展开恢复路径。
    }
    else
    {
        // 原页面每次Publish后重新追加行为组，先只清理非本发布者的根，保留全部关系节点句柄。
        for (auto root = TreeView_GetRoot(hwnd_); root;)
        {
            const auto next = TreeView_GetNextSibling(hwnd_, root); // 删除前冻结下一根，不能沿已销毁节点取兄弟。
            if (std::find(ownedRoots_.begin(), ownedRoots_.end(), root) == ownedRoots_.end())
            {
                lockRedraw();
                TreeView_DeleteItem(hwnd_, root);
            }
            root = next;
        }
    }
    rootPresence_ = roots;
    ownedRoots_.clear();
    std::map<HTREEITEM, HTREEITEM> cursors; // 单次发布的原节点游标，不保存正文或增加模型。
    const auto Insert = [&](HWND tree, HTREEITEM parent, const std::wstring& text, LPARAM value) {
        auto [position, first] = cursors.try_emplace(parent); // 按原渲染顺序遍历同拓扑的兄弟节点。
        if (first && reuse)
        {
            position->second = parent == TVI_ROOT ? TreeView_GetRoot(tree) : TreeView_GetChild(tree, parent);
        }
        auto node = position->second; // 同键同序节点，数据已由新快照接管。
        if (reuse && node)
        {
            position->second = TreeView_GetNextSibling(tree, node);
            std::wstring before(text.size() + 2, L'\0'); // 多读一个字符，旧长标题不能被截断后误判相同。
            TVITEMW item{}; // 只比较控件已有文字，不维护另一份文字缓存。
            item.mask = TVIF_TEXT;
            item.hItem = node;
            item.pszText = before.data();
            item.cchTextMax = static_cast<int>(before.size());
            if (!TreeView_GetItem(tree, &item) || std::wstring_view(before.c_str()) != text)
            {
                lockRedraw();
                item.pszText = const_cast<wchar_t*>(text.c_str());
                TreeView_SetItem(tree, &item); // 状态/计数/名称改变仍更新，原选择和展开不受影响。
            }
        }
        else
        {
            lockRedraw();
            node = InsertNode(tree, parent, text, value);
        }
        if (parent == TVI_ROOT && node)
        {
            ownedRoots_.push_back(node); // 行为组由原调用者另行追加，不能误认成自有关系根。
        }
        return node;
    };
    if (!processCreates_.empty())
    {
        const auto root = Insert(hwnd_, TVI_ROOT,
            L"进程创建（" + std::to_wstring(processCreates_.size()) + L"）", -14); // 独立分类，不称执行候选。
        for (std::size_t index = 0; index < processCreates_.size(); ++index)
        {
            const auto& row = processCreates_[index]; // 自持同包字段与原创建成功位。
            const auto* native = row.apiNativeProcessCreate ? &*row.apiNativeProcessCreate : nullptr; // 独立NT来源。
            const auto* win32 = row.apiProcessCreate ? &*row.apiProcessCreate : nullptr; // 保留Win32原语义。
            const auto required = Ksword::Evidence::ApiProcessCreateActorIdentity |
                Ksword::Evidence::ApiProcessCreateTargetIdentity; // 父子关系必须双方完整进程实例。
            const bool succeeded = native ? Ksword::Evidence::ApiNativeProcessCreateCallOutcome(*native) ==
                Ksword::Evidence::ApiNativeProcessCreateOutcome::Succeeded : row.apiProcessCreateSucceeded; // NT零值为成功。
            const bool identities = native ? (native->flags & (Ksword::Evidence::NativeCreateCreatorProcess |
                Ksword::Evidence::NativeCreateTargetProcess)) == (Ksword::Evidence::NativeCreateCreatorProcess |
                Ksword::Evidence::NativeCreateTargetProcess) : win32 && (win32->flags & required) == required; // 各协议独立有效位。
            const auto actorCreation = native ? native->creatorCreationFileTime : win32->actorCreationFileTime; // 真实creator代次。
            const auto targetPid = native ? native->targetPid : win32->targetPid; // 同包子对象PID。
            const auto targetCreation = native ? native->targetCreationFileTime : win32->targetCreationFileTime; // 同包子对象代次。
            const auto value = kProcessCreateLeaf + static_cast<LPARAM>(index * 3); // 三角色均定位同包详情。
            auto parent = root; // 身份不完整或失败时仅列原包，不构造对象连线。
            HTREEITEM actor = nullptr; // 父进程节点独立保留，用于恢复选择和展开。
            if (succeeded && row.headerPid.value_or(0) && identities && actorCreation && targetPid && targetCreation)
            {
                actor = Insert(hwnd_, root, L"创建者：" + ProcessIdentityLabel(processNames, *row.headerPid, actorCreation),
                    value);
                parent = Insert(hwnd_, actor, L"新进程：" + ProcessIdentityLabel(processNames, targetPid, targetCreation),
                    value + 1); // creator关系沿原树绘制，parent原字段留在详情。
            }
            // 调用结果只消费本包返回值；采样数据位置放在末尾括号。
            const auto leaf = Insert(hwnd_, parent, row.apiName + (succeeded ? L"：创建成功" : L"：创建失败") +
                L"（" + RecordLocationText(L"采样数据", row.segmentOrdinal, row.sequence) + L"）", value + 2);
            if (selectedProcessCreate == Coordinate(row))
            {
                TreeView_SelectItem(hwnd_, actor && selectedProcessCreateRole == 0 ? actor :
                    actor && selectedProcessCreateRole == 1 ? parent : leaf); // 恢复同包的原角色。
            }
            if (parent != root)
            {
                if (!sameScope || expandedProcessCreates.contains({Coordinate(row), 0}))
                {
                    TreeView_Expand(hwnd_, actor, TVE_EXPAND);
                }
                if (!sameScope || expandedProcessCreates.contains({Coordinate(row), 1}))
                {
                    TreeView_Expand(hwnd_, parent, TVE_EXPAND);
                }
            }
        }
        if (!sameScope || rootExpanded[13]) TreeView_Expand(hwnd_, root, TVE_EXPAND);
        if (selectedRoot == 13) TreeView_SelectItem(hwnd_, root);
    }
    if (!sources_.empty())
    {
        const auto root = Insert(hwnd_, TVI_ROOT, L"来源进程（" + std::to_wstring(sources_.size()) + L"）", -13);
        for (std::size_t index = 0; index < sources_.size(); ++index)
        {
            const auto& row = sources_[index]; // 路径和名称必须与归档强实例匹配，缺失保持未知。
            const auto creation = RecordedSourceCreation(row); // 名称与来源强身份分开，payload名称不提升代次。
            const auto name = RecordedSourceName(row); // 只显示与报头PID不冲突的同条已采名称。
            // 节点写“名称 (PID) · 启动于 …”；来自 ETW 事件报头的来源另加说明。
            const auto label = ProcessName(name, row.headerPid.value_or(0)) + L" · " + Ui::FormatStartedAt(creation) +
                (row.etw ? L"（来自 ETW 事件）" : L"");
            const auto leaf = Insert(hwnd_, root, label, kSourceLeaf + static_cast<LPARAM>(index));
            if (creation && selectedSource == std::make_pair(row.headerPid.value_or(0), creation))
            {
                TreeView_SelectItem(hwnd_, leaf); // 只恢复原强来源，弱PID不认领旧选择。
            }
        }
        if (!sameScope || rootExpanded[12]) TreeView_Expand(hwnd_, root, TVE_EXPAND);
        if (selectedRoot == 12) TreeView_SelectItem(hwnd_, root);
    }
    if (!callbackEntries_.empty())
    {
        const auto root = Insert(hwnd_, TVI_ROOT, L"回调进入前观察（" + std::to_wstring(callbackEntries_.size()) + L"）", -17);
        for (std::size_t index = 0; index < callbackEntries_.size(); ++index)
        {
            const auto& row = callbackEntries_[index]; // 自持同包原文，三个角色均只读。
            const auto& fields = row.apiCallbackEntry->fields; // 注册与entry两套完整强身份各自显示。
            const auto key = callbackKey(row); // 与保存选择时使用同一规范源。
            const auto value = kCallbackEntryLeaf + static_cast<LPARAM>(index * 3);
            // 三层：注册回调的进程/线程 → 即将执行回调的进程/线程 → 观察记录。
            const auto actor = Insert(hwnd_, root, L"注册者：" +
                ProcessIdentityLabel(processNames, fields.registeringPid, fields.registeringProcessCreationFileTime) +
                L" · TID " + std::to_wstring(fields.registeringTid), value);
            const auto entry = Insert(hwnd_, actor, L"即将执行回调：" +
                ProcessIdentityLabel(processNames, fields.currentPid, fields.currentProcessCreationFileTime) +
                L" · TID " + std::to_wstring(fields.currentTid), value + 1);
            const auto leaf = Insert(hwnd_, entry, LeafText(row, false, 6) + L" · 回调地址 0x" +
                HexNumber(fields.callbackAddress) + L" · 回调结果未知", value + 2);
            if (selectedCallback == key)
            {
                TreeView_SelectItem(hwnd_, selectedCallbackRole == 0 ? actor : selectedCallbackRole == 1 ? entry : leaf);
            }
            if (!sameScope || expandedCallbacks.contains({key, 0}))
            {
                TreeView_Expand(hwnd_, actor, TVE_EXPAND);
            }
            if (!sameScope || expandedCallbacks.contains({key, 1}))
            {
                TreeView_Expand(hwnd_, entry, TVE_EXPAND);
            }
        }
        if (!sameScope || rootExpanded[16])
        {
            TreeView_Expand(hwnd_, root, TVE_EXPAND);
        }
        if (selectedRoot == 16)
        {
            TreeView_SelectItem(hwnd_, root);
        }
    }
    for (int kind = 0; evidence && kind < 16; ++kind) // AACB1仅新增根编号，所有旧根保持不变。
    {
        if (kind == 7 || kind == 8 || (kind >= 10 && kind < 14))
        {
            continue; // 历史与网络在原独立发布链创建，不作为 API 候选消费。
        }
        const auto retained = kind >= 3 ? static_cast<std::size_t>(std::count_if(candidates_.begin(), candidates_.end(),
            [&](const auto& candidate) { return candidate.kind == kind; })) : kind == 2 ? evidence->contextTransferCandidates.size() : kind == 1
            ? evidence->apcTransferCandidates.size() : evidence->transferCandidates.size(); // 当前类型保留数量。
        const auto total = kind >= 3 ? retained : kind == 2 ? evidence->contextTransferCandidateCount : kind == 1
            ? evidence->apcTransferCandidateCount : evidence->transferCandidateCount; // 当前类型累计数，含裁剪部分。
        if (!retained && !total && !evidence->evictedTransferWrites)
        {
            continue;
        }
        // 分组标题：写入关联写“显示 R / 共 T”，较早写入不再参与关联时附上数量；执行匹配写条数。
        auto title = std::wstring(kind == 2 ? L"写入后设置线程上下文" : kind == 1
            ? L"写入后 APC 入队" : L"写入后创建线程") +
            L"（显示 " + std::to_wstring(retained) + L" / 共 " + std::to_wstring(total) + L"）" +
            (evidence->evictedTransferWrites ? L" · 较早的 " + std::to_wstring(evidence->evictedTransferWrites) +
                L" 次写入已不再参与关联" : std::wstring());
        if (kind >= 3)
        {
            const wchar_t* names[]{L"创建线程", L"APC 入队", L"设置线程上下文", L"内存范围（映射／分配／保护）"}; // 保留稳定根编号。
            title = (kind == 15 ? std::wstring(L"回调进入前观察") : kind == 14 ? std::wstring(L"上下文恢复请求")
                : kind == 9 ? std::wstring(L"恢复线程") : std::wstring(names[kind - 3])) +
                L"与原生执行匹配（" + std::to_wstring(retained) + L"）";
        }
        const auto group = Insert(hwnd_, TVI_ROOT, title, -kind - 1); // 分类根身份不依赖创建顺序。
        for (std::size_t index = 0; index < candidates_.size(); ++index)
        {
            const auto& pair = candidates_[index]; // 当前类型的候选双方。
            if (pair.kind != kind)
            {
                continue;
            }
            const auto key = keyOf(index); // 新快照中的完整分支身份。
            const auto node = Insert(hwnd_, group, pair.title, 0); // 父项仅控制展开。
            const EvidenceRecord* rows[]{&pair.write, &pair.request}; // 固定双方顺序。
            for (std::size_t side = 0; side < (pair.execution ? 3u : 2u); ++side)
            {
                auto text = side < 2 ? LeafText(*rows[side], side == 0, kind == 15 ? 6 : kind == 14 ? 5 : kind == 9 ? 4 : kind >= 3 ? kind - 3 : kind)
                    : std::wstring(L"原生执行"); // 叶标题：API 一侧写角色与 API，原生一侧下方补全。
                if (pair.execution && side == 2)
                {
                    // 原生执行叶：阶段 · 进程 · 线程 · 指令地址（采样数据位置）。
                    const auto* native = pair.execution->sourceDocument.find("native"); // 原观察类型不与请求混合。
                    const auto* observation = native ? native->find("observation") : nullptr;
                    std::string observationKind; // execution-enter-attempt 或 instruction-completed 原值。
                    if (observation && observation->tryGetString(observationKind))
                    {
                        text += L"：" + ObservationLabel(observationKind);
                    }
                    const auto number = [](const auto* object, std::string_view field, bool hex) { // 原文无损数值，不从 API 请求补值。
                        const auto* value = object ? object->find(field) : nullptr;
                        std::uint64_t decoded = 0; // 当前真实字段值。
                        if (!value || !value->tryGetU64(decoded)) return std::wstring(L"未知");
                        return hex ? Ui::FormatAddress(decoded) : std::to_wstring(decoded);
                    };
                    const auto* thread = native ? native->find("thread") : nullptr; // 实际执行线程。
                    const auto nativeTarget = RecordedNativeTarget(pair.execution->sourceDocument); // 原生目标强实例，不借来源API身份。
                    text += L" · " + (nativeTarget.first ? processLabel(nativeTarget.first, nativeTarget.second) : std::wstring(L"进程未知")) +
                        L" · TID " + number(thread, "tid", false) +
                        L" · IP " + number(native, "instructionAddress", true) +
                        L"（" + RecordLocationText(L"原生执行记录", pair.execution->nativeOrdinal,
                            pair.execution->nativeSequence) + L"）";
                }
                if (pair.execution && side == 1 && pair.execution->kind == 3)
                {
                    text = L"API 请求：" + pair.request.apiClue + L"（" +
                        RecordLocationText(L"采样数据", pair.request.segmentOrdinal, pair.request.sequence) + L"）";
                }
                if (pair.execution && side == 0 && !pair.execution->write)
                {
                    text = L"没有关联到之前的写入记录";
                }
                if (side < 2 && !(side == 0 && pair.execution && !pair.execution->write))
                {
                    const auto& record = *rows[side]; // 自持原行可位于表窗外，仍消费同一个名称索引。
                    const auto sourceName = RecordedSourceName(record); // 来源名称只属于该行的真实来源。
                    if (!sourceName.empty())
                    {
                        text += L" · 调用进程 " + ProcessName(sourceName, record.headerPid.value_or(0));
                    }
                    const auto targetInstance = RecordedTargetInstance(record); // 有效位及强身份双重限制。
                    const auto targetName = processNames.name(targetInstance);
                    if (!targetName.empty())
                    {
                        text += L" · 目标进程 " + ProcessName(targetName, targetInstance.first);
                    }
                }
                const auto leaf = Insert(hwnd_, node, text,
                    static_cast<LPARAM>(index * 3 + side + 1)); // 三种角色分开编码，不保存行指针。
                if (selectedSide == static_cast<int>(side) && selectedPair == key)
                {
                    TreeView_SelectItem(hwnd_, leaf);
                }
            }
            if (expanded.contains(key))
            {
                TreeView_Expand(hwnd_, node, TVE_EXPAND);
            }
            if (!selected && selectedPair == key)
            {
                TreeView_SelectItem(hwnd_, node);
            }
        }
        if (!sameScope || rootExpanded[kind])
        {
            TreeView_Expand(hwnd_, group, TVE_EXPAND);
        }
        if (selectedRoot == kind)
        {
            TreeView_SelectItem(hwnd_, group);
        }
    }
    if (evidence && !networkRecords_.empty())
    {
        const auto group = Insert(hwnd_, TVI_ROOT, L"网络记录（显示最近 " + std::to_wstring(networkRecords_.size()) + L" 条）", -9);
        for (std::size_t index = 0; index < networkRecords_.size(); ++index)
        {
            const auto& row = networkRecords_[index];
            const auto leaf = Insert(hwnd_, group, NetworkLeafText(row, networkStreamKind_),
                kNetworkLeaf + static_cast<LPARAM>(index));
            if (selectedNetwork && *selectedNetwork == NetworkCoordinate(row, networkStreamKind_))
            {
                TreeView_SelectItem(hwnd_, leaf);
            }
        }
        if (!sameScope || rootExpanded[8])
        {
            TreeView_Expand(hwnd_, group, TVE_EXPAND);
        }
        if (selectedRoot == 8)
        {
            TreeView_SelectItem(hwnd_, group);
        }
    }
    if (evidence && evidence->nativeExecution.state != Ksword::Evidence::NativeHistoryState::NotRequested)
    {
        const auto& native = evidence->nativeExecution; // 独立读取状态，候选为空也不隐藏。
        // 状态节点：已确认条数与匹配数在前，较早请求不再参与匹配时附上数量。
        auto status = L"原生执行历史：已确认 " + std::to_wstring(native.verifiedNativeCount) +
            L" 条，与 API 请求匹配 " + std::to_wstring(native.candidateCount) + L" 条（显示 " +
            std::to_wstring(native.candidates.size()) + L" 条）" +
            (native.evictedMaps ? L" · 较早的 " + std::to_wstring(native.evictedMaps) + L" 个请求已不再参与匹配" : std::wstring());
        if (native.state == Ksword::Evidence::NativeHistoryState::Failed)
        {
            const auto failure = DescribeReplayDiagnostic(std::string(Ksword::BehaviorAnalysis::ProjectErrorName(native.problem.error)) +
                "/" + native.problem.detail, 0, native.problem.nativeError); // 原错误映射成用户文案。
            status = L"原生执行历史第 " + std::to_wstring(native.failedOrdinal) + L" 段读取失败：" +
                FormatReplayDiagnostic(failure) + L"；其它来源的结果不受影响";
        }
        else if (native.state == Ksword::Evidence::NativeHistoryState::Canceled)
        {
            status = L"原生执行历史读取已取消";
        }
        const auto statusNode = Insert(hwnd_, TVI_ROOT, status, -8); // 成功空历史与失败均有稳定状态节点。
        for (std::size_t index = 0; index < history_.size(); ++index)
        {
            const auto& entry = history_[index]; // 原生流段号及实际记录坐标不借用API原行。
            const auto text = NativeObservationText(entry) + nameSuffix(RecordedNativeTarget(entry.sourceDocument)) +
                L"（" + RecordLocationText(L"原生执行记录", entry.nativeOrdinal, entry.nativeSequence) +
                L"）"; // 原生强目标名在前，采样数据位置在末尾括号。
            const auto leaf = Insert(hwnd_, statusNode, text, kHistoryLeaf + static_cast<LPARAM>(index));
            if (selectedHistory && Ksword::Evidence::SameNativeExecutionHistory(*selectedHistory, entry))
            {
                TreeView_SelectItem(hwnd_, leaf);
            }
        }
        if (!sameScope || rootExpanded[7])
        {
            TreeView_Expand(hwnd_, statusNode, TVE_EXPAND);
        }
        if (selectedRoot == 7)
        {
            TreeView_SelectItem(hwnd_, statusNode);
        }
    }
    if (evidence && evidence->fileArtifactsRead)
    {
        // 分组标题：已确认的文件数；文件记录读取不完整时附原因与内部码。
        const auto error = FormatReplayDiagnostic(DescribeReplayDiagnostic(evidence->fileArtifactError, 0, 0)); // 读取缺口说明。
        const auto root = Insert(hwnd_, TVI_ROOT, L"落地文件（" + std::to_wstring(files_.size()) + L" 个）" +
            (error.empty() ? std::wstring() : L" · 读取不完整：" + error), -12);
        std::map<std::pair<std::uint32_t, std::uint64_t>, HTREEITEM> processes; // 仅已采进程强身份合并来源节点。
        for (std::size_t index = 0; index < files_.size(); ++index)
        {
            const auto& file = files_[index]; // 文件名/大小/状态全部来自归档元数据。
            const auto& source = file.observation.source;
            HTREEITEM parent = root; // 缺进程创建代次的观察单列为来源缺口，不猜当前实例。
            if (source.pid && source.processCreation100ns)
            {
                const auto identity = std::make_pair(source.pid, source.processCreation100ns);
                auto [position, inserted] = processes.emplace(identity, nullptr);
                if (inserted)
                {
                    const auto processIndex = fileSourceProcesses_.size();
                    fileSourceProcesses_.push_back(identity); // 只保存raw-file核验过的强身份。
                    position->second = Insert(hwnd_, root, L"写入文件的进程：" +
                        ProcessIdentityLabel(processNames, source.pid, source.processCreation100ns),
                        kFileSourceProcess + static_cast<LPARAM>(processIndex));
                    if (selectedFileSourceProcess == identity) TreeView_SelectItem(hwnd_, position->second);
                }
                parent = position->second;
            }
            const auto utf8 = [](const std::string& value) { // 文件名保留UTF-8中文，不按ASCII展开。
                if (value.empty()) return std::wstring{};
                const int count = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
                std::wstring text(static_cast<std::size_t>((std::max)(0, count)), L'\0');
                if (count) ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), text.data(), count);
                return text;
            };
            // 文件叶：文件名 · 已保存字节数 · 状态 · 是否完整可导出；写入线程的启动时间原值留在详情。
            const auto label = (file.fileName.empty() ? std::wstring(L"路径未记录") : utf8(file.fileName)) +
                L" · 已保存 " + std::to_wstring(file.sampledBytes) + L" 字节 · " + FileStateLabel(file.state) +
                (file.complete ? L" · 完整，可导出" : L" · 不完整，无法导出") +
                (source.processCreation100ns ? L"" : L" · 写入进程的启动时间未知");
            const auto leaf = Insert(hwnd_, parent, label, kFileLeaf + static_cast<LPARAM>(index));
            if (selectedFile && *selectedFile == std::make_pair(file.ordinal, file.archiveSha256))
            {
                TreeView_SelectItem(hwnd_, leaf);
            }
            if (!reuse && parent != root)
            {
                TreeView_Expand(hwnd_, parent, TVE_EXPAND); // 新建分支沿用原默认；复用分支保持用户折叠状态。
            }
        }
        if (!sameScope || rootExpanded[11]) TreeView_Expand(hwnd_, root, TVE_EXPAND);
        if (selectedRoot == 11) TreeView_SelectItem(hwnd_, root);
    }
}

// 无参数；双击／Enter 时返回自有只读叶行，父项和分类根返回空。
const EvidenceRecord* ApiTransferCandidateTree::Activate() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_)); // 正值才有原包定位资格。
    if (value >= kCallbackEntryLeaf)
    {
        const auto index = static_cast<std::size_t>((value - kCallbackEntryLeaf) / 3); // 同一原观察的三角色均打开原详情。
        return index < callbackEntries_.size() ? &callbackEntries_[index] : nullptr;
    }
    if (value >= kProcessCreateLeaf)
    {
        const auto index = static_cast<std::size_t>((value - kProcessCreateLeaf) / 3); // 独立创建原包下标。
        return index < processCreates_.size() ? &processCreates_[index] : nullptr;
    }
    if (value >= kSourceLeaf && value < kFileSourceProcess) return Source();
    if (value >= kFileSourceProcess) return nullptr; // 文件进程父节点有强身份但没有可冒充的API原行。
    if (value >= kFileLeaf) return nullptr;
    if (value >= kNetworkLeaf)
    {
        const auto index = static_cast<std::size_t>(value - kNetworkLeaf);
        return index < networkRecords_.size() ? &networkRecords_[index] : nullptr;
    }
    if (value <= 0 || value >= kHistoryLeaf)
    {
        return nullptr;
    }
    const auto index = static_cast<std::size_t>((value - 1) / 3); // 当前分支的有界缓存下标。
    if (index >= candidates_.size())
    {
        return nullptr;
    }
    const auto& pair = candidates_[index]; // 返回树拥有的行，不产生强对象引用。
    const auto side = (value - 1) % 3; // 原生叶只能由 Execution 返回规范文档。
    if (side == 2 || (side == 0 && pair.execution && !pair.execution->write))
    {
        return nullptr;
    }
    return side == 0 ? &pair.write : &pair.request;
}

// 仅原生观察叶返回当前只读来源；调用方可用于选择详情、Enter 与双击。
const Ksword::Evidence::ApiNativeExecutionCandidate<EvidenceRecord>* ApiTransferCandidateTree::Execution() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_)); // 控件自持有的稳定角色编号。
    if (value <= 0 || value >= kHistoryLeaf || value >= kNetworkLeaf || (value - 1) % 3 != 2)
    {
        return nullptr;
    }
    const auto index = static_cast<std::size_t>((value - 1) / 3); // 当前只读分支下标。
    return index < candidates_.size() && candidates_[index].execution ? &*candidates_[index].execution : nullptr;
}

// 输入为当前树选择；只返回本树自有的独立历史，调用方复制值后才能跨快照保留。
const Ksword::Evidence::NativeExecutionHistoryEntry* ApiTransferCandidateTree::History() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_)); // 独立编码只用于历史叶。
    if (value < kHistoryLeaf || value >= kNetworkLeaf)
    {
        return nullptr;
    }
    const auto index = static_cast<std::size_t>(value - kHistoryLeaf); // 本轮有界历史窗口下标。
    return index < history_.size() ? &history_[index] : nullptr;
}

// 无系统访问；调用方跨菜单/后台任务前复制此元数据，不能保留树内部地址。
const Ksword::BehaviorAnalysis::FileArtifact* ApiTransferCandidateTree::File() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_));
    if (value < kFileLeaf || value >= kSourceLeaf) return nullptr;
    const auto index = static_cast<std::size_t>(value - kFileLeaf);
    return index < files_.size() ? &files_[index] : nullptr;
}

// 当前选择只有被明确编码的文件来源进程父节点才返回强实例身份。
std::optional<std::pair<std::uint32_t, std::uint64_t>> ApiTransferCandidateTree::FileSourceProcess() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_));
    if (value < kFileSourceProcess || value >= kProcessCreateLeaf) return {};
    const auto index = static_cast<std::size_t>(value - kFileSourceProcess);
    return index < fileSourceProcesses_.size() ? std::optional(fileSourceProcesses_[index]) : std::nullopt;
}

// 返回当前普通来源的代表原包；调用方跨菜单/异步操作前必须复制身份与采样范围。
const EvidenceRecord* ApiTransferCandidateTree::Source() const
{
    const auto value = NodeValue(hwnd_, TreeView_GetSelection(hwnd_));
    if (value < kSourceLeaf || value >= kFileSourceProcess) return nullptr;
    const auto index = static_cast<std::size_t>(value - kSourceLeaf);
    return index < sources_.size() ? &sources_[index] : nullptr;
}

} // namespace Ksword::Features::BehaviorAnalysis
