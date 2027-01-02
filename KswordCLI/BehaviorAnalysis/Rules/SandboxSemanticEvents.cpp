#include "SandboxSemanticEvents.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <initializer_list>
#include <optional>
#include <utility>

// ============================================================
// SandboxSemanticEvents.cpp
// 作用：实现 SandboxSemanticEvents.h 的换算规则。
// 每个 From* 函数处理一类记录：条件不满足时返回空，满足时填好路径、命令行、进程名与规则会读的数据字段。
// ============================================================

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

using Text = SandboxEventProjection::Text;
using Events = std::vector<SandboxEventProjection>;

// kCollectorOnlyFields：只有外部沙箱采集器才会写的字段。规则用它们排除采集器自身的噪声；
// 语义事件由本机记录直接换算，明确没有这些字段。
constexpr std::string_view kCollectorOnlyFields[] = {
    "producer", "component", "status", "vtStatus", "healthStatus", "message",
    "noise", "selfNoise", "collectorSelfNoise", "collectorNoise", "r0SelfNoise",
    "selfNoiseClass", "collectorNoiseClass", "behaviorCounted", "nonbehavior", "verdict",
    "sampleBehaviorCandidate", "pathTruncated", "filePathTruncated", "imagePathTruncated",
    "normalBehaviorBoundary", "sampleCorrelationBoundary", "systemModeImage"};

// Lower：单个 ASCII 字母转小写，其它字符原样返回。
char Lower(const char value)
{
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

// Same：两段文本是否相同（只折叠 ASCII 大小写）。
bool Same(const std::string_view left, const std::string_view right)
{
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(),
        [](const char a, const char b) { return Lower(a) == Lower(b); });
}

// EndsWith：text 是否以 suffix 结尾（只折叠 ASCII 大小写）。
bool EndsWith(const std::string_view text, const std::string_view suffix)
{
    return text.size() >= suffix.size() && Same(text.substr(text.size() - suffix.size()), suffix);
}

// Contains：text 是否包含 part（只折叠 ASCII 大小写）。
bool Contains(const std::string_view text, const std::string_view part)
{
    return std::search(text.begin(), text.end(), part.begin(), part.end(),
        [](const char a, const char b) { return Lower(a) == Lower(b); }) != text.end();
}

// BaseName：路径最后一段。
std::string BaseName(const std::string_view path)
{
    const auto separator = path.find_last_of("\\/"); // 最后一个目录分隔符。
    return std::string(separator == path.npos ? path : path.substr(separator + 1));
}

// Number：十进制文本转无符号整数，格式不对返回空。
std::optional<std::uint64_t> Number(const std::string_view text)
{
    std::uint64_t value = 0; // 解析结果。
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return !text.empty() && parsed.ec == std::errc{} && parsed.ptr == end ? std::optional(value) : std::nullopt;
}

// Record：对一条原事件的只读访问，只返回完整已知的字段。
class Record {
public:
    explicit Record(const SandboxRuleEvent& event) : event_(event) {}

    // Value：按名称取已知字段（ASCII 大小写无关）；未采集、截断或不存在都返回空。
    std::optional<std::string_view> Value(const std::string_view name) const
    {
        for (const auto& field : event_.fields)
        {
            if (Same(field.name, name))
            {
                return field.quality == Quality::Known ? std::optional(field.value) : std::nullopt;
            }
        }
        return std::nullopt;
    }

    // NonEmpty：已知且不为空的文本字段。
    std::optional<std::string_view> NonEmpty(const std::string_view name) const
    {
        const auto value = Value(name);
        return value && !value->empty() ? value : std::nullopt;
    }

    // Integer：已知的十进制整数字段。
    std::optional<std::uint64_t> Integer(const std::string_view name) const
    {
        const auto value = Value(name);
        return value ? Number(*value) : std::nullopt;
    }

    // IsTrue：布尔字段是否明确为真。
    bool IsTrue(const std::string_view name) const
    {
        return Value(name) == std::string_view("true");
    }

    // Event：原事件视图。
    const SandboxRuleEvent& Event() const
    {
        return event_;
    }

private:
    const SandboxRuleEvent& event_; // 调用期间借用的原事件。
};

// Put：写一个已知数据字段；同名字段以先写入的为准。
void Put(SandboxEventProjection& event, const std::string_view name, const std::string_view value)
{
    event.data.try_emplace(std::string(name), Text{std::string(value), Quality::Known});
}

// PutAll：同一个值写到规则库使用的多个同义字段名。
void PutAll(SandboxEventProjection& event, const std::initializer_list<std::string_view> names, const std::string_view value)
{
    for (const auto name : names)
    {
        Put(event, name, value);
    }
}

// SetProcess：登记发起进程（或新进程）的文件名；名称已知时进程排除条件才能得出结论。
void SetProcess(SandboxEventProjection& event, const std::string_view name)
{
    if (!name.empty())
    {
        event.processName = {std::string(name), Quality::Known};
        event.processNamesComplete = true;
    }
}

// Begin：新建一条语义事件，带上来源、准入结论、调用名与采集器专用字段。
SandboxEventProjection Begin(const Record& record, const std::string_view type)
{
    SandboxEventProjection result; // 独立拥有全部文本。
    result.eventType = {std::string(type), Quality::Known};
    result.source = {kSandboxSemanticSource, Quality::Known};
    result.eligible = record.Event().eligible;
    result.eligibleQuality = record.Event().eligibleQuality;
    for (const auto name : kCollectorOnlyFields)
    {
        result.data.emplace(std::string(name), Text{{}, Quality::Null});
    }
    if (const auto api = record.NonEmpty("api.name"))
    {
        PutAll(result, {"api", "operation", "operationName"}, *api);
    }
    if (const auto pid = record.NonEmpty("actor.pid"))
    {
        PutAll(result, {"processId", "sourceProcessId"}, *pid);
    }
    return result;
}

// SetActor：进程名取发起进程的映像文件名（除进程启动外的事件都按发起进程归属）。
void SetActor(SandboxEventProjection& event, const Record& record)
{
    if (const auto image = record.NonEmpty("actor.imagePath"))
    {
        PutAll(event, {"processPath", "sourceImage", "sourceProcessPath"}, *image);
        SetProcess(event, BaseName(*image));
    }
    else if (record.Event().processNameQuality == Quality::Known && !record.Event().processName.empty())
    {
        SetProcess(event, BaseName(record.Event().processName)); // ETW 记录自带的进程名。
    }
}

// SetPath：被操作对象的完整路径。
void SetPath(SandboxEventProjection& event, const std::string_view path)
{
    event.path = {std::string(path), Quality::Known};
    Put(event, "path", path);
}

// IsMonitorFile：KSword 监控自身写的配置与管道，不作为目标行为。
bool IsMonitorFile(const std::string_view path)
{
    return Contains(path, "\\KswordApiMon");
}

// FromProcessStart：成功的进程创建 → process.start。
Events FromProcessStart(const Record& record)
{
    auto result = Begin(record, "process.start");
    // 命令行：优先用从新进程读到的完整文本，其次是调用摘要里的请求文本（过长时摘要会截断并记为未采集）。
    const auto actual = record.Value("target.commandLine"); // 新进程的实际命令行。
    const auto commandLine = actual ? actual : record.Value("process.commandLine"); // 规则使用的命令行。
    const auto application = record.Value("process.application"); // 原请求映像参数。
    // 1) 映像：优先用创建后核对过的实际映像，其次按请求参数确定。
    auto image = record.NonEmpty("target.imagePath")
        ? SandboxCreatedImage{std::string(*record.NonEmpty("target.imagePath")), BaseName(*record.NonEmpty("target.imagePath"))}
        : ResolveCreatedImage(application.value_or(""), commandLine.value_or(""));
    SetProcess(result, image.name);
    if (!image.path.empty())
    {
        SetPath(result, image.path);
        PutAll(result, {"imagePath", "image", "processPath", "executedPath"}, image.path);
    }
    // 2) 命令行：请求没给命令行时，系统用映像参数作为新进程的命令行。
    const auto effective = commandLine && !commandLine->empty() ? commandLine : application; // 新进程实际拿到的命令行。
    if (effective && !effective->empty())
    {
        result.commandLine = {std::string(*effective), Quality::Known};
        PutAll(result, {"commandLine", "rawCommand", "command"}, *effective);
    }
    // 3) 父子关系。
    if (const auto parent = record.NonEmpty("actor.imagePath"))
    {
        PutAll(result, {"parentImage", "parentProcessPath"}, *parent);
        Put(result, "parentProcessName", BaseName(*parent));
    }
    if (const auto parentPid = record.NonEmpty("actor.pid"))
    {
        Put(result, "parentProcessId", *parentPid);
    }
    if (const auto child = record.NonEmpty("target.pid"))
    {
        result.data.insert_or_assign("processId", Text{std::string(*child), Quality::Known}); // 事件主体是新进程。
    }
    if (const auto flags = record.NonEmpty("process.creationFlags"))
    {
        Put(result, "creationFlags", *flags);
    }
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromRegistryWrite：成功的注册表值写入 → registry.set。键路径没有采到时路径保持未采集。
Events FromRegistryWrite(const Record& record)
{
    auto result = Begin(record, "registry.set");
    SetActor(result, record);
    const auto key = record.NonEmpty("registry.path"); // 已还原根键的绝对键路径。
    const auto value = record.Value("registry.valueName"); // 值名，空串表示默认值。
    if (value)
    {
        PutAll(result, {"valueName", "registryValueName"}, *value);
    }
    if (key)
    {
        PutAll(result, {"keyPath", "registryPath", "key"}, *key);
        SetPath(result, std::string(*key) + "\\" + std::string(value.value_or("")));
    }
    if (const auto data = record.Value("registry.valueData"))
    {
        // 只保存了前一部分时标成截断：能证明“包含”，不能证明“不包含”。
        const auto quality = record.Integer("registry.valueDataCut") == 0 ? Quality::Known : Quality::Truncated; // 数据完整性。
        for (const auto name : {"value", "data", "valueData", "newValue"})
        {
            result.data.try_emplace(name, Text{std::string(*data), quality});
        }
    }
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FileEvent：文件类事件的公共部分。
Events FileEvent(const Record& record, const std::string_view type, const std::string_view path)
{
    if (IsMonitorFile(path))
    {
        return {};
    }
    auto result = Begin(record, type);
    SetActor(result, record);
    SetPath(result, path);
    PutAll(result, {"filePath", "targetPath", "targetFilename"}, path);
    PutAll(result, {"fileName", "filename"}, BaseName(path));
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromRegistryKey：新建键 → registry.create（打开已有键不算）；删除键或值 → registry.delete。
Events FromRegistryKey(const Record& record, const std::string_view type)
{
    const auto key = record.NonEmpty("registry.path"); // 已还原根键的绝对键路径。
    if (!key || (type == "registry.create" && record.Integer("registry.disposition") != 1))
    {
        return {};
    }
    auto result = Begin(record, type);
    SetActor(result, record);
    PutAll(result, {"keyPath", "registryPath", "key"}, *key);
    const auto value = record.NonEmpty("registry.valueName"); // 删除值时的值名。
    if (value)
    {
        PutAll(result, {"valueName", "registryValueName"}, *value);
    }
    SetPath(result, value ? std::string(*key) + "\\" + std::string(*value) : std::string(*key));
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromFileOpen：以新建或覆盖方式打开 → file.created；以写权限截断 → file.modified。
// OPEN_ALWAYS 打开已有文件时内容没有变化，调用结果又分不出是否新建，所以这里不换算，由随后的写入记录给出 file.modified。
Events FromFileOpen(const Record& record)
{
    const auto path = record.NonEmpty("file.path"); // 请求路径。
    const auto disposition = record.Integer("file.creationDisposition"); // CREATE_NEW=1、CREATE_ALWAYS=2、OPEN_ALWAYS=4、TRUNCATE_EXISTING=5。
    const auto access = record.Integer("file.desiredAccess"); // 请求的访问权限。
    constexpr std::uint64_t writeAccess = 0x40000000ull | 0x10000000ull | 0x2ull | 0x4ull; // GENERIC_WRITE、GENERIC_ALL、写数据、追加数据。
    if (!path || !disposition || Contains(*path, "\\\\.\\"))
    {
        return {}; // 设备路径不是落地文件。
    }
    if (*disposition == 1 || *disposition == 2)
    {
        return FileEvent(record, "file.created", *path);
    }
    if (*disposition == 5 && access && (*access & writeAccess))
    {
        return FileEvent(record, "file.modified", *path);
    }
    return {};
}

// FromFileWrite：写入了至少一个字节且路径已采 → file.modified。
Events FromFileWrite(const Record& record)
{
    const auto path = record.NonEmpty("file.path"); // 写入句柄对应的路径。
    return path && record.Integer("file.transferredBytes").value_or(0) != 0
        ? FileEvent(record, "file.modified", *path) : Events{};
}

// FromFileCopy：复制成功，目标文件 → file.created。
Events FromFileCopy(const Record& record)
{
    const auto path = record.NonEmpty("file.path"); // 复制的目标路径。
    auto events = path ? FileEvent(record, "file.created", *path) : Events{};
    if (const auto source = record.NonEmpty("file.sourcePath"); source && !events.empty())
    {
        Put(events.front(), "sourcePath", *source);
    }
    return events;
}

// FromFileRename：改名 → file.renamed；扩展名变了时再给出一条 file.created。
// 先写成 .tmp 再改成 .exe 是常见的落地方式，只看写入时的名字会漏掉可执行文件。
// 指定了“重启后执行”的改名只是登记，文件还没有变化，不换算。
Events FromFileRename(const Record& record)
{
    constexpr std::uint64_t delayUntilReboot = 4; // MOVEFILE_DELAY_UNTIL_REBOOT。
    if (record.Integer("file.moveFlags").value_or(0) & delayUntilReboot)
    {
        return {};
    }
    const auto path = record.NonEmpty("file.path"); // 改名后的路径。
    const auto source = record.NonEmpty("file.sourcePath"); // 改名前的路径。
    auto events = path ? FileEvent(record, "file.renamed", *path) : Events{};
    if (events.empty() || !source)
    {
        return events;
    }
    PutAll(events.front(), {"sourcePath", "oldPath"}, *source);
    const auto extension = [](std::string_view text) // 取小写扩展名，没有扩展名时返回空。
    {
        const auto name = text.substr(text.find_last_of("\\/") + 1); // 文件名；找不到分隔符时 npos + 1 等于 0。
        const auto dot = name.rfind('.');
        std::string out{dot == name.npos ? std::string_view() : name.substr(dot)};
        std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : static_cast<char>(c); });
        return out;
    };
    if (extension(*path) != extension(*source))
    {
        auto created = FileEvent(record, "file.created", *path); // 以新名字出现的文件。
        for (auto& event : created)
        {
            Put(event, "sourcePath", *source);
            events.push_back(std::move(event));
        }
    }
    return events;
}

// ConnectWasSent：连接调用是否已经把请求发了出去。
// 传入 succeeded、status：调用结果与套接字错误码。传出：成功、仍在进行，或对端拒绝、重置、超时、不可达都算已发起；
// 参数错误、无网络等本机直接拒绝的情况不算。
bool ConnectWasSent(bool succeeded, std::uint64_t status)
{
    constexpr std::array<std::uint64_t, 7> sent{10035, 997, 10036, // WSAEWOULDBLOCK、WSA_IO_PENDING、WSAEINPROGRESS。
        10061, 10054, 10060, 10065};                                // 被拒绝、被重置、超时、主机不可达。
    return succeeded || std::find(sent.begin(), sent.end(), status) != sent.end();
}

// FromConnect：套接字连接 → network.tcp。控制端已经关闭时连接会被拒绝，这种尝试同样要参与规则。
// 数据报套接字的 connect 只记下默认对端，不发送任何数据；类型没有采到时也不下结论。
Events FromConnect(const Record& record)
{
    const auto address = record.NonEmpty("network.remoteAddress"); // 对端地址。
    const auto port = record.NonEmpty("network.remotePort"); // 对端端口。
    const auto status = record.Integer("result.status").value_or(0); // 失败时的套接字错误码。
    if (!address || !port || record.Integer("network.socketType") != 1 || !ConnectWasSent(record.IsTrue("result.succeeded"), status))
    {
        return {};
    }
    auto result = Begin(record, "network.tcp");
    SetActor(result, record);
    PutAll(result, {"remoteAddress", "destinationAddress", "destinationIp", "remoteIp", "remoteHost"}, *address);
    PutAll(result, {"remotePort", "destinationPort", "port"}, *port);
    PutAll(result, {"protocol", "protocolName"}, "tcp");
    Put(result, "direction", "outbound");
    Events events;
    events.push_back(std::move(result));
    return events;
}

// HttpTarget：网址拆出的各部分；不是 HTTP 或 HTTPS 网址时 host 为空。
struct HttpTarget
{
    std::string host;    // 主机，不含端口；IPv6 地址保留方括号。
    std::string port;    // 网址里写明的端口，没有写时为空。
    std::string path;    // 路径与查询串。
    std::string address; // 主机、端口与路径，不含协议前缀。
};

// SplitHttpUrl：拆开网址。传入完整网址，传出各部分。
HttpTarget SplitHttpUrl(const std::string_view url)
{
    HttpTarget out; // 输出。
    const auto mark = url.find("://"); // 协议结尾。
    std::string scheme(url.substr(0, mark == url.npos ? 0 : mark)); // 小写协议名。
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : static_cast<char>(c); });
    if (scheme != "http" && scheme != "https")
    {
        return out;
    }
    const auto rest = url.substr(mark + 3);          // 协议后面的部分。
    const auto slash = rest.find_first_of("/?#");    // 主机部分的结尾。
    auto authority = rest.substr(0, slash);          // 主机与端口。
    authority = authority.substr(authority.rfind('@') + 1); // 去掉用户信息；没有时 npos + 1 等于 0。
    const auto colon = authority.rfind(':');         // 端口前的冒号；IPv6 地址里的冒号在方括号内。
    const bool explicitPort = colon != authority.npos && (authority.front() != '[' || authority[colon - 1] == ']'); // 是否写明端口。
    out.host = authority.substr(0, explicitPort ? colon : authority.npos);
    out.port = explicitPort ? authority.substr(colon + 1) : std::string_view();
    out.path = slash == rest.npos ? std::string_view("/") : rest.substr(slash);
    out.address = std::string(authority) + out.path;
    return out;
}

// HttpEvent：一次已经发生的 HTTP 请求 → http.request。网址不是 HTTP 或 HTTPS 时不换算。
// 写进事件的网址不带协议前缀：规则库用有没有前缀判断“直接访问 IP”，写上会让每个请求都命中。
std::optional<SandboxEventProjection> HttpEvent(const Record& record, const std::string_view method)
{
    const auto url = record.NonEmpty("network.url"); // 完整网址。
    const auto target = SplitHttpUrl(url.value_or("")); // 拆开后的网址。
    if (target.host.empty())
    {
        return std::nullopt;
    }
    auto result = Begin(record, "http.request");
    SetActor(result, record);
    // 只保存了前一部分时标成截断：能证明“包含”，不能证明“不包含”。
    const auto quality = record.Integer("network.urlCut").value_or(0) == 0 ? Quality::Known : Quality::Truncated;
    for (const auto name : {"url", "sourceUrl"})
    {
        result.data.try_emplace(name, Text{target.address, quality});
    }
    for (const auto name : {"uri", "requestUri", "urlPath"})
    {
        result.data.try_emplace(name, Text{target.path, quality});
    }
    Put(result, "host", target.host);
    PutAll(result, {"method", "httpMethod"}, method);
    if (!target.port.empty())
    {
        PutAll(result, {"remotePort", "destinationPort"}, target.port);
    }
    return result;
}

// FromDownload：URLDownloadToFile 成功 → http.request，带网址与保存位置。这个接口也接受 file:// 与 ftp://，那些不是 HTTP 请求。
Events FromDownload(const Record& record)
{
    auto result = HttpEvent(record, "GET");
    Events events;
    if (result)
    {
        if (const auto file = record.NonEmpty("file.path"))
        {
            PutAll(*result, {"downloadPath", "filePath"}, *file);
        }
        events.push_back(std::move(*result));
    }
    return events;
}

// FromHttpRequest：请求已经发出 → http.request。异步发送返回“正在进行”，同样算已发出。
// 打开请求句柄只是准备，还没有联网，不换算；旧记录的发送调用没有网址，也不换算。
Events FromHttpRequest(const Record& record)
{
    constexpr std::uint64_t pending = 997; // ERROR_IO_PENDING。
    const auto method = record.NonEmpty("network.method"); // 请求方法。
    Events events;
    if (method && (record.IsTrue("result.succeeded") || record.Integer("result.status") == pending))
    {
        if (auto result = HttpEvent(record, *method))
        {
            events.push_back(std::move(*result));
        }
    }
    return events;
}

// FromNameQuery：解析了一个合法域名 → dns.query，附上查询长度与最长标签长度。
Events FromNameQuery(const Record& record, const std::string_view domain)
{
    if (domain.empty())
    {
        return {};
    }
    auto result = Begin(record, "dns.query");
    SetActor(result, record);
    PutAll(result, {"queryName", "qname", "domain", "host", "query", "name"}, domain);
    std::size_t longest = 0; // 最长标签的字符数（数据外传常用超长标签）。
    for (std::size_t begin = 0; begin <= domain.size();)
    {
        const auto dot = (std::min)(domain.find('.', begin), domain.size()); // 当前标签终点。
        longest = (std::max)(longest, dot - begin);
        begin = dot + 1;
    }
    Put(result, "queryLength", std::to_string(domain.size()));
    PutAll(result, {"maxLabelLength", "longestLabelLength"}, std::to_string(longest));
    if (const auto addresses = record.NonEmpty("network.addresses"))
    {
        PutAll(result, {"answers", "answerSummary"}, *addresses); // 解析得到的地址。
    }
    if (const auto type = record.Integer("network.recordType")) // 显式指定了记录类型的查询。
    {
        constexpr std::pair<std::uint64_t, std::string_view> names[] = {{1, "A"}, {5, "CNAME"}, {10, "NULL"}, {15, "MX"}, {16, "TXT"}, {28, "AAAA"}}; // 常见类型。
        const auto known = std::find_if(std::begin(names), std::end(names), [&type](const auto& item) { return item.first == *type; });
        PutAll(result, {"recordType", "queryType", "qtype"}, known == std::end(names) ? std::to_string(*type) : std::string(known->second));
    }
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromServiceCreate：创建服务成功 → service.created。
Events FromServiceCreate(const Record& record)
{
    const auto name = record.NonEmpty("service.name"); // 服务名。
    if (!name || !Contains(record.Value("api.name").value_or(""), "CreateService"))
    {
        return {};
    }
    auto result = Begin(record, "service.created");
    SetActor(result, record);
    Put(result, "serviceName", *name);
    if (const auto binary = record.NonEmpty("service.binaryPath"))
    {
        PutAll(result, {"imagePath", "binaryPath", "servicePath", "value", "data"}, *binary);
        SetPath(result, *binary);
    }
    if (const auto start = record.NonEmpty("service.startType"))
    {
        Put(result, "startType", *start);
    }
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromCrossProcess：目标是另一个进程实例的线程创建、APC、上下文或写内存 → type 指定的事件。
// 两侧 PID 与创建时间都采到才判断，PID 相同而创建时间不同说明身份矛盾，不生成。
Events FromCrossProcess(const Record& record, const std::string_view type)
{
    const auto actorPid = record.Integer("actor.pid"); // 发起进程。
    const auto targetPid = record.Integer("target.pid"); // 目标进程。
    const auto actorCreation = record.Integer("actor.creationFileTime"); // 发起进程创建时间。
    const auto targetCreation = record.Integer("target.creationFileTime"); // 目标进程创建时间。
    if (!actorPid || !targetPid || !actorCreation || !targetCreation || *actorPid == *targetPid)
    {
        return {};
    }
    auto result = Begin(record, type);
    SetActor(result, record);
    PutAll(result, {"targetProcessId", "targetPid"}, std::to_string(*targetPid));
    if (const auto thread = record.NonEmpty("target.tid"))
    {
        Put(result, "targetThreadId", *thread);
    }
    if (const auto image = record.NonEmpty("target.imagePath"))
    {
        PutAll(result, {"targetImage", "targetProcessPath"}, *image);
        PutAll(result, {"targetProcessName", "targetProcess", "target"}, BaseName(*image));
    }
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromApi：API 调用按分类换算；失败的调用没有产生效果，只保留域名解析请求本身。
Events FromApi(const Record& record)
{
    const auto family = record.Value("api.family").value_or(""); // 正式 API 分类。
    if (family == "network-name-query")
    {
        return FromNameQuery(record, record.NonEmpty("network.domainLower").value_or(""));
    }
    if (family == "network-connect")
    {
        return FromConnect(record); // 非阻塞连接返回失败码，由它自己判断。
    }
    if (family == "network-request")
    {
        return FromHttpRequest(record); // 异步发送返回失败码，由它自己判断。
    }
    if (!record.IsTrue("result.succeeded"))
    {
        return {};
    }
    // 1) 对象类。
    if (family == "process-start") return FromProcessStart(record);
    if (family == "registry-write") return FromRegistryWrite(record);
    if (family == "file-open") return FromFileOpen(record);
    if (family == "file-write") return FromFileWrite(record);
    if (family == "file-copy") return FromFileCopy(record);
    if (family == "registry-create") return FromRegistryKey(record, "registry.create");
    if (family == "registry-delete") return FromRegistryKey(record, "registry.delete");
    if (family == "file-delete")
    {
        const auto path = record.NonEmpty("file.path"); // 被删除的文件。
        return path ? FileEvent(record, "file.deleted", *path) : Events{};
    }
    if (family == "file-rename") return FromFileRename(record);
    if (family == "network-download") return FromDownload(record);
    if (family == "service-control") return FromServiceCreate(record);
    // 2) 跨进程类。
    if (family == "thread-create" || family == "apc-queue" || family == "thread-context")
    {
        return FromCrossProcess(record, "process.remote_thread");
    }
    if (family == "memory-write")
    {
        return FromCrossProcess(record, "process.write_memory");
    }
    return {};
}

// FromEtwRegistry：内核报告的注册表写入（成功）→ registry.set；新建键 → registry.create。
Events FromEtwRegistry(const Record& record)
{
    const auto& event = record.Event(); // 已核对描述符与结果的原事件。
    if (event.registrySet == RegistrySetState::Succeeded)
    {
        const auto key = record.NonEmpty("keyname"); // 绝对键路径（\REGISTRY\…）。
        const auto value = record.Value("valuename"); // 值名。
        if (!key || !value)
        {
            return {};
        }
        auto result = Begin(record, "registry.set");
        SetActor(result, record);
        PutAll(result, {"keyPath", "registryPath", "key"}, *key);
        PutAll(result, {"valueName", "registryValueName"}, *value);
        SetPath(result, std::string(*key) + "\\" + std::string(*value));
        if (event.registryDetailsQuality == Quality::Known)
        {
            PutAll(result, {"value", "data", "valueData", "newValue"}, event.registryDetails);
        }
        Events events;
        events.push_back(std::move(result));
        return events;
    }
    // CreateKey 是 1 号事件；Disposition 为 1 表示本次确实新建，打开已有键不算。
    const auto relative = record.NonEmpty("relativename"); // 本次请求的键名，可能相对于 basename。
    if (record.Value("eventid") != std::string_view("1") || record.Integer("disposition") != 1 || !relative)
    {
        return {};
    }
    const auto base = record.Value("basename").value_or(""); // 基键路径，绝对请求时为空。
    const auto path = base.empty() ? std::string(*relative) : std::string(base) + "\\" + std::string(*relative); // 完整键路径。
    auto result = Begin(record, "registry.create");
    SetActor(result, record);
    PutAll(result, {"keyPath", "registryPath", "key"}, path);
    SetPath(result, path);
    Events events;
    events.push_back(std::move(result));
    return events;
}

// FromEtwNetwork：内核报告的 TCP 连接发起 → network.tcp；DNS 客户端完成的解析 → dns.query。
Events FromEtwNetwork(const Record& record)
{
    const auto provider = record.Value("providerguid").value_or(""); // 来源 GUID。
    const auto id = record.Integer("eventid").value_or(0); // 事件编号。
    if (Same(provider, "{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}"))
    {
        return id == 3008 ? FromNameQuery(record, record.NonEmpty("queryname").value_or("")) : Events{};
    }
    // Kernel-Network：12 是 IPv4 连接发起，28 是 IPv6 连接发起；收发数据的事件太多且不表示新连接。
    const auto address = record.NonEmpty("destination_ip"); // 对端地址。
    const auto port = record.NonEmpty("destination_port"); // 对端端口。
    if (!Same(provider, "{7dd42a49-5329-4832-8dfd-43d979153a88}") || (id != 12 && id != 28) || !address || !port)
    {
        return {};
    }
    auto result = Begin(record, "network.tcp");
    SetActor(result, record);
    PutAll(result, {"remoteAddress", "destinationAddress", "destinationIp", "remoteIp", "remoteHost"}, *address);
    PutAll(result, {"remotePort", "destinationPort", "port"}, *port);
    PutAll(result, {"protocol", "protocolName"}, "tcp");
    Put(result, "direction", "outbound");
    Events events;
    events.push_back(std::move(result));
    return events;
}

} // namespace

// 带引号的命令行只有一种解释；不带引号时，只有第一个词本身就是完整文件名才采用。
SandboxCreatedImage ResolveCreatedImage(const std::string_view application, const std::string_view commandLine)
{
    std::string_view token = application; // 映像文本。
    if (token.empty())
    {
        const auto begin = commandLine.find_first_not_of(" \t"); // 跳过前导空白。
        if (begin == commandLine.npos)
        {
            return {};
        }
        const auto text = commandLine.substr(begin); // 从第一个词开始的命令行。
        if (text.front() == '"')
        {
            const auto close = text.find('"', 1); // 结束引号；没有时取到末尾，与系统一致。
            token = text.substr(1, close == text.npos ? text.npos : close - 1);
        }
        else
        {
            token = text.substr(0, text.find_first_of(" \t"));
            const bool complete = token.size() == text.size() || EndsWith(token, ".exe") || EndsWith(token, ".com")
                || EndsWith(token, ".bat") || EndsWith(token, ".cmd"); // 第一个词就是完整文件名。
            if (!complete && token.find_first_of("\\/") != token.npos)
            {
                return {}; // 例如 C:\Program Files\a b.exe：系统会依次尝试多个候选。
            }
        }
    }
    if (token.empty())
    {
        return {};
    }
    SandboxCreatedImage image; // 结果。
    image.name = BaseName(token);
    if (!image.name.empty() && image.name.find('.') == std::string::npos)
    {
        image.name += ".exe"; // 系统对没有扩展名的映像补 .exe。
    }
    if (token.find_first_of("\\/") != token.npos && !image.name.empty())
    {
        image.path = std::string(token.substr(0, token.size() - BaseName(token).size())) + image.name;
    }
    return image;
}

std::vector<SandboxEventProjection> DeriveSandboxSemanticEvents(const SandboxRuleEvent& event)
{
    // 没有通过业务准入的记录（采集器自身、生命周期事件）不换算。
    if (event.eventTypeQuality != Quality::Known || event.sourceQuality != Quality::Known ||
        event.eligibleQuality != Quality::Known || !event.eligible)
    {
        return {};
    }
    const Record record(event); // 字段访问器。
    if (event.source == "ksword-api-call-v1" && event.eventType == "api.call")
    {
        return FromApi(record);
    }
    if (event.source != "ksword-etw-v1")
    {
        return {};
    }
    // ETW：文件新建已由原描述符核对，路径取原事件字段。
    if (event.eventType == "file.etw")
    {
        return event.fileCreated && event.targetFilenameQuality == Quality::Known
            ? FileEvent(record, "file.created", event.targetFilename) : Events{};
    }
    if (event.eventType == "registry.etw")
    {
        return FromEtwRegistry(record);
    }
    return event.eventType == "network.etw" ? FromEtwNetwork(record) : Events{};
}

} // namespace Ksword::BehaviorAnalysis::Rules
