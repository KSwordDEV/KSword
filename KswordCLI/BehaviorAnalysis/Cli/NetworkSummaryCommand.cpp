#include "NetworkSummaryCommand.h"

#include <Windows.h>

#include "../../CommandRegistry.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include "../Project/NetworkTrafficSummary.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../Rules/SandboxNetworkEvents.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
namespace rules = project::Rules;
namespace net = Ksword::Evidence::Net;
using V = Ksword::Evidence::JsonValue;

// Text：非空文本，空串写成 null。
V Text(const std::string& value) { return value.empty() ? V::makeNull() : V::makeString(value); }

// Number：64 位计数。
V Number(std::uint64_t value) { return V::makeUInt(value); }

// Time：FILETIME 写成十进制字符串，避免 JSON 数字丢精度；0 表示未知，写成 null。
V Time(std::uint64_t value) { return value ? V::makeString(std::to_string(value)) : V::makeNull(); }

// Ref：报文在归档里的位置，可以直接交给 network-export 导出原始报文。
V Ref(const net::PacketRef& source)
{
    return V::makeObject({{"ordinal", Number(source.segment)}, {"recordSequence", Number(source.sequence)}});
}

// Strings：文本数组。
V Strings(const std::vector<std::string>& values)
{
    Ksword::Evidence::JsonArray items; // 输出。
    for (const auto& value : values)
    {
        items.push_back(V::makeString(value));
    }
    return V::makeArray(std::move(items));
}

// HttpDocument：一次 HTTP 请求与响应。
V HttpDocument(const net::HttpExchange& item)
{
    const auto& request = item.request; // 请求头。
    const auto* response = item.response ? &*item.response : nullptr; // 响应头。
    return V::makeObject({{"time", Time(item.time)}, {"packet", Ref(item.source)}, {"method", Text(request.method)}, {"host", Text(request.host)},
        {"target", Text(request.target)}, {"userAgent", Text(request.userAgent)},
        {"requestBytes", request.contentLength ? Number(*request.contentLength) : V::makeNull()},
        {"status", response ? Number(response->status) : V::makeNull()},
        {"contentType", response ? Text(response->contentType) : V::makeNull()},
        {"bodyMagic", response ? Text(response->bodyMagic) : V::makeNull()},
        {"location", response ? Text(response->location) : V::makeNull()}});
}

// ConversationDocument：一个会话，附 HTTP 与 TLS 内容。
V ConversationDocument(const net::Conversation& item)
{
    Ksword::Evidence::JsonArray http; // HTTP 请求。
    for (const auto& exchange : item.http)
    {
        http.push_back(HttpDocument(exchange));
    }
    auto tls = V::makeNull(); // TLS 握手。
    if (item.tls)
    {
        tls = V::makeObject({{"serverName", Text(item.tls->serverName)}, {"alpn", Strings(item.tls->alpn)},
            {"version", Text(std::string(net::TlsVersionText(item.tls->version)))}, {"ja3", Text(item.tls->ja3)}, {"ja4", Text(item.tls->ja4)}});
    }
    return V::makeObject({{"protocol", V::makeString(item.protocol == 6 ? "tcp" : "udp")},
        {"application", Text(item.application)}, {"state", V::makeString(std::string(net::ConnectStateKey(item.state)))},
        {"local", V::makeString(item.local)}, {"localPort", Number(item.localPort)},
        {"remote", V::makeString(item.remote)}, {"remotePort", Number(item.remotePort)},
        {"direction", V::makeString(item.inbound ? "inbound" : "outbound")},
        {"pid", item.pid ? Number(item.pid) : V::makeNull()}, {"pidFromPortTable", V::makeBool(item.weakPid)},
        {"firstPacket", Ref(item.source)},
        {"first", Time(item.first)}, {"last", Time(item.last)}, {"packetsOut", Number(item.packetsOut)},
        {"packetsIn", Number(item.packetsIn)}, {"bytesOut", Number(item.bytesOut)}, {"bytesIn", Number(item.bytesIn)},
        {"http", V::makeArray(std::move(http))}, {"tls", std::move(tls)}});
}

// DnsDocument：一个域名的解析过程。
V DnsDocument(const net::DnsLookup& item)
{
    Ksword::Evidence::JsonArray answers; // 应答记录。
    for (const auto& answer : item.answers)
    {
        answers.push_back(V::makeObject({{"type", V::makeString(answer.type)}, {"value", V::makeString(answer.value)}, {"ttl", Number(answer.ttl)}}));
    }
    return V::makeObject({{"name", V::makeString(item.name)}, {"type", V::makeString(item.type)},
        {"protocol", V::makeString(item.application)}, {"server", Text(item.server)}, {"pid", item.pid ? Number(item.pid) : V::makeNull()},
        {"first", Time(item.first)}, {"firstPacket", Ref(item.source)}, {"queries", Number(item.queries)}, {"answered", V::makeBool(item.answered)},
        {"responseCode", item.answered ? Number(item.code) : V::makeNull()}, {"answers", V::makeArray(std::move(answers))}});
}

// RuleHits：用当前规则库对报文事件求值。进程映像取自归档，很多规则要先排除已知进程才有结论。
// 传出 error：规则文件不可用时的原因。
V RuleHits(const project::NetworkTrafficSummary& summary, std::string& error)
{
    const auto imagePath = [&summary](std::uint32_t pid, std::uint64_t creation) // 采集时保存的映像路径。
    {
        const auto found = summary.images.find({pid, creation}); // 同一进程实例。
        return found == summary.images.end() ? std::string() : found->second;
    };
    Ksword::Evidence::JsonArray hits; // 命中清单。
    const auto database = rules::LoadApiPresetDatabase(); // 与其它离线命令使用同一份规则。
    error = database.error;
    if (!error.empty())
    {
        return V::makeNull();
    }
    for (const auto& item : rules::DeriveSandboxNetworkEvents(summary.conversations, imagePath))
    {
        const auto analysis = rules::AnalyzeSandboxOriginalEvent(database, item.event.View()); // 本条事件的命中。
        for (const auto& behavior : analysis.behaviors)
        {
            hits.push_back(V::makeObject({{"eventType", V::makeString(item.event.eventType.value)}, {"target", V::makeString(item.target)},
                {"pid", item.pid ? Number(item.pid) : V::makeNull()}, {"time", Time(item.time)},
                {"packet", Ref(item.source)}, {"behavior", rules::ApiPresetBehaviorDocument(behavior)}}));
        }
    }
    return V::makeArray(std::move(hits));
}

// Issue：项目错误；成功时为 null。
V Issue(const project::ProjectResult& status)
{
    return status ? V::makeNull() : V::makeObject({{"error", V::makeString(project::ProjectErrorName(status.error))},
        {"detail", V::makeString(status.detail)}, {"win32Error", Number(status.nativeError)}});
}

// Finish：把文档转成命令结果。
Result Finish(int code, const V& document)
{
    return {code, Json{ks::str::Utf8ToUtf16(Ksword::Evidence::WriteJson(document)), L"network-document"}, {}};
}

// Uuid：采样 UUID，只接受 ASCII。
std::string Uuid(const std::wstring& value)
{
    std::string text; // 窄文本。
    for (const auto c : value)
    {
        text.push_back(c < 128 ? static_cast<char>(c) : '?');
    }
    if (!storage::IsUuid(text))
    {
        throw std::invalid_argument("Expected a UUID");
    }
    return text;
}

// Summary：analyze network-summary。
Result Summary(const Args& args)
{
    const auto sampleId = Uuid(args.require(L"--sample")); // 采样。
    const auto limit = args.integer(L"--limit", 200);      // 会话与域名各自返回的条数。
    const auto offset = args.integer(L"--offset", 0);      // 会话起点。
    if (!limit || limit > 20000)
    {
        throw std::invalid_argument("--limit must be 1-20000");
    }
    project::ProjectDocument document; // 只读项目。
    if (const auto opened = document.Open(args.require(L"--project")); !opened)
    {
        return Finish(3, V::makeObject({{"projectError", Issue(opened)}}));
    }
    const auto summary = project::SummarizeNetworkTraffic(document, sampleId); // 汇总。
    const auto& network = summary.conversations;
    Ksword::Evidence::JsonArray conversations, dns; // 输出清单。
    for (auto index = offset; index < network.conversations.size() && conversations.size() < limit; ++index)
    {
        conversations.push_back(ConversationDocument(network.conversations[static_cast<std::size_t>(index)]));
    }
    for (const auto& item : network.dns)
    {
        if (dns.size() < limit)
        {
            dns.push_back(DnsDocument(item));
        }
    }
    std::string ruleError; // 规则文件错误。
    auto hits = RuleHits(summary, ruleError);
    const int code = summary.status ? 0 : summary.segments ? 6 : 3; // 只核验了前面一部分时返回 6。
    return Finish(code, V::makeObject({{"sampleId", V::makeString(sampleId)}, {"projectError", Issue(summary.status)},
        {"segments", Number(summary.segments)}, {"packets", Number(network.packets)}, {"undecodedPackets", Number(network.undecoded)},
        {"lostPackets", Number(summary.lostPackets)}, {"lossUnknown", V::makeBool(summary.lossUnknown)}, {"truncated", V::makeBool(network.truncated)},
        {"conversationCount", Number(network.conversations.size())}, {"offset", Number(offset)},
        {"conversations", V::makeArray(std::move(conversations))}, {"dnsCount", Number(network.dns.size())}, {"dns", V::makeArray(std::move(dns))},
        {"ruleError", Text(ruleError)}, {"ruleHits", std::move(hits)}}));
}

// Capture：analyze network-pcap。
Result Capture(const Args& args)
{
    const auto sampleId = Uuid(args.require(L"--sample")); // 采样。
    const auto format = args.get(L"--format", L"pcapng");  // 文件格式。
    if (format != L"pcap" && format != L"pcapng")
    {
        throw std::invalid_argument("--format must be pcap or pcapng");
    }
    project::ProjectDocument document; // 只读项目。
    if (const auto opened = document.Open(args.require(L"--project")); !opened)
    {
        return Finish(3, V::makeObject({{"projectError", Issue(opened)}}));
    }
    // 只新建文件，不覆盖已有文件；有报文时才创建，失败时删除本次创建的文件。
    const auto output = std::filesystem::absolute(args.require(L"--output")); // 输出路径。
    HANDLE file = INVALID_HANDLE_VALUE; // 本次创建的文件。
    DWORD fileError = 0;                // 创建或写入错误。
    const auto exported = project::WriteNetworkCapture(document, sampleId,
        format == L"pcap" ? project::NetworkCaptureFormat::Pcap : project::NetworkCaptureFormat::PcapNg,
        [&](std::span<const std::uint8_t> bytes)
        {
            if (file == INVALID_HANDLE_VALUE)
            {
                file = ::CreateFileW(output.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            }
            DWORD written = 0; // 实际写入长度。
            const bool saved = file != INVALID_HANDLE_VALUE &&
                ::WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size();
            fileError = saved ? 0 : ::GetLastError();
            return saved;
        });
    const bool created = file != INVALID_HANDLE_VALUE; // 是否创建过文件。
    if (created)
    {
        ::CloseHandle(file);
    }
    if (created && fileError)
    {
        ::DeleteFileW(output.c_str());
    }
    const int code = fileError || (!exported.status && !exported.packets) ? 3 : !exported.status || !exported.packets ? 6 : 0;
    return Finish(code, V::makeObject({{"sampleId", V::makeString(sampleId)}, {"projectError", Issue(exported.status)},
        {"fileError", fileError ? Number(fileError) : V::makeNull()}, {"format", V::makeString(format == L"pcap" ? "pcap" : "pcapng")},
        {"output", created && !fileError ? V::makeString(ks::str::Utf16ToUtf8(output.wstring())) : V::makeNull()},
        {"packets", Number(exported.packets)}, {"skippedRecords", Number(exported.skipped)},
        {"truncatedPackets", Number(exported.truncated)}, {"bytes", Number(exported.bytes)}}));
}
} // namespace

void RegisterNetworkSummaryCommands()
{
    Command summary; // 会话汇总。
    summary.path = L"analyze network-summary";
    summary.syntax = L"KswordCLI.exe analyze network-summary --project PATH --sample UUID [--offset N] [--limit N] [--json]";
    summary.summary = L"Reassemble archived packets into conversations with HTTP, TLS, DNS and rule hits.";
    summary.options = L"--limit: 1-20000 conversations and DNS names (default 200). --offset skips conversations.";
    summary.notes = L"Read-only and offline. Every segment is verified before use; a damaged segment stops the scan and returns exit 6 with the verified part. "
        L"Conversations report process, endpoints, bytes, connection result, HTTP requests with responses, TLS server name, ALPN, JA3 and JA4, and DNS answers. "
        L"Content comes only from captured plaintext; HTTPS bodies are not decrypted. pidFromPortTable means the owner was looked up in the port table while capturing. "
        L"ruleHits evaluates the installed sandbox rules on pcap.http, pcap.tls, pcap.dns and pcap.flow events built from the same data. "
        L"Exit 0 with zero packets means the sample has no archived network traffic.";
    summary.defaultBackend = L"offline";
    summary.supportsR3 = false;
    summary.run = Summary;
    addCommand(std::move(summary));
    Command capture; // 整段抓包导出。
    capture.path = L"analyze network-pcap";
    capture.syntax = L"KswordCLI.exe analyze network-pcap --project PATH --sample UUID --output PATH [--format pcapng|pcap] [--json]";
    capture.summary = L"Export every archived IP packet of one sample as a single capture file.";
    capture.options = L"--format defaults to pcapng, which keeps 100 ns timestamps, direction and a process comment on each packet; pcap is the classic microsecond format. --output must not exist.";
    capture.notes = L"Opens in Wireshark. Packets start at the IP header (LINKTYPE_RAW). Truncated packets keep their original length; missing bytes are not filled in. "
        L"Records without raw IP bytes or without a wall-clock time are counted in skippedRecords. No file is created when there is nothing to write (exit 6). "
        L"Use network-export for one exact record.";
    capture.defaultBackend = L"offline";
    capture.supportsR3 = false;
    capture.run = Capture;
    addCommand(std::move(capture));
}

} // namespace ks::cli::behavior_analysis
