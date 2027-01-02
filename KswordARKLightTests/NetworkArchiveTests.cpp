// 网络归档到会话汇总、抓包导出的往返测试。
//
// 这里用正式的项目与归档写入接口落盘，再用正式读侧核验后汇总，不绕过任何一步：
//   * 两段归档里的报文能还原成 HTTP、TLS 与域名解析，进程名与创建时间来自采集时保存的窗口；
//   * 导出的 pcapng 与 pcap 结构正确、报文数一致，截断的报文保留原长度；
//   * 第二段损坏时给出错误，第一段的内容仍然可用；
//   * 没有抓过网络的采样不产生文件。
// 输出固定在测试程序旁边的 network-archive-test 文件夹，结束时删除；
// 设置环境变量 KSWORD_TEST_KEEP_OUTPUT=1 可以保留，用 Wireshark 打开核对。

#include "TestSupport.h"
#include "NetworkPacketBuilders.h"

#include "../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficSummary.h"

#include <Windows.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace
{
using namespace KswordTests::Packets;
namespace project = Ksword::BehaviorAnalysis;
namespace archive = ks::cli::behavior_analysis::archive;
namespace net = Ksword::Evidence::Net;

constexpr std::uint32_t kPid = 4321;                      // 归档里的目标进程。
constexpr std::uint64_t kCreation = kStart - 5 * kSecond; // 它的创建时间。

// OutputFolder：测试输出位置，固定在测试程序旁边。
std::filesystem::path OutputFolder()
{
    std::wstring image(32768, L'\0'); // 测试程序路径。
    image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
    return std::filesystem::path(image).parent_path() / L"network-archive-test";
}

// Row：一条要归档的报文；bytes 由调用方保存到写入完成。
struct Row
{
    Data bytes;               // 报文。
    bool outbound = true;     // 方向。
    std::uint64_t time = 0;   // 抓包时间。
    std::uint64_t length = 0; // 报文原长度，0 表示与保存的字节相同。
};

// Observe：把报文换成归档接口的输入，端点直接取自报文。
project::ProjectNetworkObservation Observe(const Row& row)
{
    const auto packet = net::ReadIpPacket(row.bytes); // 端口与协议。
    project::ProjectNetworkObservation out;           // 归档输入。
    out.flow.transport = packet && packet->protocol == 17 ? archive::NetworkTransport::Udp : archive::NetworkTransport::Tcp;
    out.flow.direction = row.outbound ? archive::NetworkDirection::Outbound : archive::NetworkDirection::Inbound;
    std::memcpy(out.flow.sourceField.address.data(), row.bytes.data() + 12, 4);
    std::memcpy(out.flow.destinationField.address.data(), row.bytes.data() + 16, 4);
    if (packet)
    {
        out.flow.sourceField.port = packet->sourcePort;
        out.flow.destinationField.port = packet->destinationPort;
    }
    out.flow.processAttribution = archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint;
    out.flow.processId = kPid;
    out.flow.sourceTimestamp = row.time;
    out.capture.layer = archive::NetworkCaptureLayer::IpPacket;
    out.capture.originalLength = row.length ? row.length : row.bytes.size();
    out.capture.bytes = row.bytes;
    out.capture.sourceTruncated = row.length != 0;
    return out;
}

// Commit：写一段网络归档并发布检查点。
bool Commit(project::ProjectDocument& document, const std::string& sampleId, const std::vector<Row>& rows, project::ProjectNetworkCheckpoint& checkpoint,
    const archive::NetworkEvidenceBinding& source)
{
    std::vector<project::ProjectNetworkObservation> observations; // 归档输入。
    for (const auto& row : rows)
    {
        observations.push_back(Observe(row));
    }
    project::ProjectNetworkTargetWindow window; // 采集时保存的进程窗口与映像。
    window.pid = kPid;
    window.creationFileTime = kCreation;
    window.startUtc = kStart - kSecond;
    window.root = true;
    window.processImage = Ksword::Evidence::CapturedProcessImage{kPid, kCreation, "C:\\u\\a.exe", "a.exe"};
    project::ProjectNetworkEvidenceReceipt receipt; // 写入回执。
    const auto status = project::CommitNetworkEvidence(document, sampleId, source, observations, {}, archive::NetworkArchiveEnd::Stopped,
        kPid, kCreation, "stopped", checkpoint, receipt, std::span(&window, 1));
    if (!status)
    {
        std::wcerr << L"  commit: " << status.detail << L'\n';
    }
    return static_cast<bool>(status);
}

// U32：读取小端整数。
std::uint32_t U32(const Data& bytes, std::size_t offset)
{
    std::uint32_t value = 0; // 结果。
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

// Export：导出到内存，并在输出文件夹留一份文件。
project::NetworkCaptureExport Export(const project::ProjectDocument& document, const std::string& sampleId, project::NetworkCaptureFormat format,
    const std::filesystem::path& path, Data& content)
{
    content.clear();
    const auto result = project::WriteNetworkCapture(document, sampleId, format, [&content](std::span<const std::uint8_t> bytes)
    {
        content.insert(content.end(), bytes.begin(), bytes.end());
        return true;
    });
    if (!content.empty())
    {
        std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(content.data()), static_cast<std::streamsize>(content.size()));
    }
    return result;
}

// CountBlocks：核对 pcapng 的块结构，返回报文块个数；块长度首尾不一致或越界时返回 0。
std::size_t CountBlocks(const Data& content)
{
    std::size_t packets = 0; // 报文块个数。
    for (std::size_t offset = 0; offset < content.size();)
    {
        if (offset + 12 > content.size())
        {
            return 0;
        }
        const auto length = U32(content, offset + 4); // 块长度。
        if (length < 12 || length % 4 != 0 || length > content.size() - offset || U32(content, offset + length - 4) != length)
        {
            return 0;
        }
        packets += U32(content, offset) == 6;
        offset += length;
    }
    return packets;
}
} // namespace

int RunNetworkArchiveTests()
{
    KswordTests::Suite suite(L"BA network archive"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    const auto folder = OutputFolder(); // 固定输出位置，只含本测试创建的文件。
    std::error_code ignored;            // 删除失败不影响结论，下面的创建会报告。
    std::filesystem::remove_all(folder, ignored);
    std::filesystem::create_directories(folder, ignored);
    {
        // 1) 建立项目与采样，写两段归档。
        project::ProjectDocument document; // 可写项目。
        project::SampleInfo sample, empty; // 有网络数据与没有网络数据的采样。
        const bool created = document.Create((folder / L"project").wstring(), {"network test", ""}) && document.CreateSample("traffic", sample) &&
            document.CreateSample("empty", empty);
        suite.expect(created, L"建立测试项目");
        if (created)
        {
            archive::NetworkEvidenceBinding source; // 来源声明。
            const auto uuid = [](const std::string& text) // UUID 文本转字节。
            {
                archive::ArchiveUuid out{}; // 结果。
                std::size_t digits = 0;     // 已处理的十六进制位数。
                for (const char c : text)
                {
                    if (c != '-')
                    {
                        out[digits / 2] = static_cast<std::uint8_t>(out[digits / 2] << 4 | (c <= '9' ? c - '0' : c - 'a' + 10));
                        ++digits;
                    }
                }
                return out;
            };
            source.project = uuid(document.Info()->projectId);
            source.sample = uuid(sample.sampleId);
            source.sourceEpoch = uuid(sample.sampleId);
            source.sourceId = "test-raw-socket";
            source.clockId = "filetime";
            source.bootId = "test-boot";
            source.clockDomain = archive::NetworkTimeDomain::FileTime;
            const auto request = Text("GET /p.exe HTTP/1.1\r\nHost: dl.test\r\nUser-Agent: agent/1\r\n\r\n"); // 请求。
            const auto response = Text("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 2\r\n\r\nMZ"); // 响应。
            project::ProjectNetworkCheckpoint checkpoint; // 续写水位。
            suite.expect(Commit(document, sample.sampleId, {{Udp(true, 50005, 53, Dns("dl.test", 1, false)), true, kStart},
                {Udp(false, 50005, 53, Dns("dl.test", 1, true, 0, 1, Data{0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9})), false, kStart + 1},
                {Tcp(true, 50003, 80, 100, net::kTcpSyn), true, kStart + 2}, {Tcp(false, 50003, 80, 900, net::kTcpSyn | net::kTcpAck), false, kStart + 3},
                {Tcp(true, 50003, 80, 101, net::kTcpAck, request), true, kStart + 4}, {Tcp(false, 50003, 80, 901, net::kTcpAck, response), false, kStart + 5}},
                checkpoint, source), L"写入第一段");
            auto cut = Tcp(true, 50004, 443, static_cast<std::uint32_t>(1 + BrowserHello().size()), net::kTcpAck, Data(300, 9)); // 截断的报文。
            const auto full = cut.size(); // 原长度。
            cut.resize(100);
            suite.expect(Commit(document, sample.sampleId, {{Tcp(true, 50004, 443, 1, net::kTcpAck, BrowserHello()), true, kStart + 6},
                {cut, true, kStart + 7, full}}, checkpoint, source), L"写入第二段");

            // 2) 汇总：内容、进程身份与报文坐标。
            const auto summary = project::SummarizeNetworkTraffic(document, sample.sampleId); // 会话汇总。
            const auto& list = summary.conversations.conversations;
            suite.expect(summary.status && summary.segments == 2 && summary.conversations.packets == 8 && list.size() == 3, L"两段报文归并成三个会话");
            const auto* web = list.size() == 3 ? &list[1] : nullptr; // 下载会话。
            suite.expect(web && web->http.size() == 1 && web->http[0].request.host == "dl.test" && web->http[0].response &&
                web->http[0].response->bodyMagic == "MZ" && web->http[0].source.segment == 1 && web->http[0].source.sequence != 0, L"HTTP 请求带归档位置");
            suite.expect(web && web->pid == kPid && web->creation == kCreation && web->weakPid, L"创建时间取自采集窗口，归属仍标为推测");
            suite.expect(summary.images.size() == 1 && summary.images.contains({kPid, kCreation}) && summary.images.at({kPid, kCreation}) == "C:\\u\\a.exe", L"带出采集时保存的映像路径");
            suite.expect(list.size() == 3 && list[2].tls && list[2].tls->ja4 == "t13d1516h2_8daaf6152771_e5627efa2ab1" && !list[2].tls->ja3.empty(),
                L"汇总时计算 TLS 指纹");
            suite.expect(summary.conversations.dns.size() == 1 && summary.conversations.dns[0].answers.size() == 1, L"域名解析与应答");

            // 3) 导出两种格式。
            Data content; // 文件内容。
            const auto ng = Export(document, sample.sampleId, project::NetworkCaptureFormat::PcapNg, folder / L"traffic.pcapng", content);
            const std::string text(content.begin(), content.end()); // 按文本查找注释。
            suite.expect(ng.status && ng.packets == 8 && ng.truncated == 1 && ng.bytes == content.size() && CountBlocks(content) == 8, L"pcapng 结构与报文数");
            suite.expect(text.find("a.exe (PID 4321, from port table)") != text.npos, L"pcapng 报文带进程注释");
            const auto classic = Export(document, sample.sampleId, project::NetworkCaptureFormat::Pcap, folder / L"traffic.pcap", content);
            suite.expect(classic.packets == 8 && content.size() > 40 && U32(content, 0) == 0xa1b2c3d4 && U32(content, 20) == 101 &&
                U32(content, 24) == (kStart - 116444736000000000ull) / kSecond, L"pcap 文件头与时间");

            // 4) 没有网络数据的采样。
            const auto none = Export(document, empty.sampleId, project::NetworkCaptureFormat::PcapNg, folder / L"empty.pcapng", content);
            suite.expect(none.status && none.packets == 0 && content.empty(), L"没有报文时不写任何内容");

            // 5) 损坏第二段：错误要报告，第一段仍可用。
            const auto raw = folder / L"project" / L"samples" / sample.sampleId / L"raw-network"; // 网络段文件夹。
            std::filesystem::path second; // 第二段文件。
            for (const auto& entry : std::filesystem::directory_iterator(raw, ignored))
            {
                second = second.empty() || entry.path().filename() > second.filename() ? entry.path() : second;
            }
            std::fstream damaged(second, std::ios::in | std::ios::out | std::ios::binary); // 改掉文件中部一个字节。
            damaged.seekg(static_cast<std::streamoff>(std::filesystem::file_size(second, ignored) / 2));
            const auto original = damaged.peek(); // 原字节。
            damaged.seekp(damaged.tellg());
            damaged.put(static_cast<char>(original ^ 0x5A));
            damaged.close();
            const auto partial = project::SummarizeNetworkTraffic(document, sample.sampleId); // 损坏后的汇总。
            suite.expect(!partial.status && partial.segments == 1 && partial.conversations.conversations.size() == 2, L"损坏的段报错，前面的内容保留");
        }
    }
    wchar_t keep[2]{}; // 是否保留输出供人工核对。
    if (!GetEnvironmentVariableW(L"KSWORD_TEST_KEEP_OUTPUT", keep, 2))
    {
        std::filesystem::remove_all(folder, ignored);
    }
    suite.report();
    return suite.failures();
}
