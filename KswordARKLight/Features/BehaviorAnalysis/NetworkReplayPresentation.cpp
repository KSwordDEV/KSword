#include "../../Core/Win32Lean.h"
#include "NetworkReplayPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficRead.h"

#include <ws2tcpip.h>

#pragma comment(lib, "Ws2_32.lib")

namespace Ksword::Features::BehaviorAnalysis {

namespace {
// 复用本模块的UTF-8转换，导出失败细节与既有网络详情保持相同编码。
std::wstring ImageText(const std::string& value);
}

// 只读重开冻结项目，核对采样身份后导出精确单记录；不使用详情预览，不触碰采集owner。
std::wstring ExportNetworkReplayRecord(const ProjectReplayRequest& sample, std::uint64_t ordinal,
    std::uint64_t sequence, bool pcap, const Ui::TextExportDestination& destination)
{
    namespace Project = Ksword::BehaviorAnalysis;
    const auto scope = L"Project/sample " + std::wstring(sample.projectId.begin(), sample.projectId.end()) + L"/" +
        std::wstring(sample.sampleId.begin(), sample.sampleId.end()) + L" · raw-network/" + std::to_wstring(ordinal) +
        L"#" + std::to_wstring(sequence); // 每个回执绑定原结果，不借用后来页面选择。
    if (!ordinal || !sequence || sample.projectId.empty() || sample.sampleId.empty())
    {
        return scope + L"\r\nnetwork-export-invalid-coordinate";
    }
    Project::ProjectDocument document; // 后台只读句柄，不创建项目或第二writer。
    auto status = document.Open(sample.manifestPath, Project::ProjectAccess::ReadOnly); // 保留原打开失败。
    Project::SampleRecord stored; // 与冻结描述散列核对的原目录记录。
    if (status)
    {
        status = document.ReadSample(sample.sampleId, stored);
    }
    if (status && (document.Info()->projectId != sample.projectId || stored.info.descriptionHash != sample.descriptionHash))
    {
        status = {Project::ProjectError::InvalidArgument, ERROR_INVALID_DATA, "network-export-sample-identity"};
    }
    const auto issue = [](const Project::ProjectResult& failure) // 原错误细节按UTF-8转换，PCAP不适用不静默转格式。
    {
        return ImageText(failure.detail) + L" · Win32 " + std::to_wstring(failure.nativeError);
    };
    if (!status)
    {
        return scope + L"\r\n" + issue(status);
    }
    const auto exported = Project::BuildNetworkTrafficExport(document, sample.sampleId, ordinal, sequence,
        pcap ? Project::NetworkTrafficExportFormat::Pcap : Project::NetworkTrafficExportFormat::JsonLines); // 全段核验并重读完整记录。
    if (!exported.status)
    {
        return scope + L"\r\n" + issue(exported.status);
    }
    std::wstring error; // 共享二进制保存工具负责短写、flush及目的地写失败。
    if (Ui::WriteBinaryToDestination(destination, exported.bytes, L"行为分析网络原记录", scope, &error,
        pcap ? L"pcap" : L"jsonl") != Ui::SaveTextFileResult::Saved)
    {
        return scope + L"\r\n" + error;
    }
    return scope + L"\r\n已导出 " + std::to_wstring(exported.bytes.size()) + L" 字节 · " + destination.path.data();
}

namespace {

using namespace ks::cli::behavior_analysis::archive;

// 输入归档UTF-8名称/路径，返回原生正文；只转换编码，不访问映像文件或当前进程。
std::wstring ImageText(const std::string& value)
{
    if (value.empty())
    {
        return {};
    }
    const int length = ::MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0); // 目标字符数。
    std::wstring text(length > 0 ? static_cast<std::size_t>(length) : 0, L'\0'); // 拥有转换后的原生文字。
    if (length > 0)
    {
        ::MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), text.data(), length);
    }
    return text;
}

// 按 RFC 字节顺序格式化归档 UUID，返回可复制的文本。
std::wstring UuidText(const ArchiveUuid& bytes) {
    constexpr wchar_t digits[] = L"0123456789abcdef"; // 十六进制数字表。
    std::wstring text; // 逐字节追加的 UUID 文本。
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            text += L'-';
        }
        text += digits[bytes[i] >> 4];
        text += digits[bytes[i] & 0xf];
    }
    return text;
}

// 仅做本地数字格式化。保留归档端口零值，并明确标出缺失端口。
std::wstring Endpoint(NetworkFamily family, const NetworkEndpointMetadata& endpoint) {
    wchar_t address[INET6_ADDRSTRLEN]{}; // Winsock 数字地址缓冲区，不进行名称解析。
    const bool ipv6 = family == NetworkFamily::IPv6; // IPv6 需要括号区分地址和端口。
    if (!::InetNtopW(ipv6 ? AF_INET6 : AF_INET, endpoint.address.data(), address, std::size(address))) {
        return L"地址格式化失败";
    }
    const auto port = endpoint.port ? std::to_wstring(*endpoint.port) : L"端口未知"; // 缺失不同于 0。
    return ipv6 ? L"[" + std::wstring(address) + L"]:" + port : std::wstring(address) + L":" + port;
}

// 输出真实方向、协议与地址族，供列表和详情复用。
std::wstring Protocol(const NetworkFlowMetadata& flow) {
    const auto transport = flow.transport == NetworkTransport::Tcp ? L"TCP" : L"UDP"; // 已校验的传输协议。
    const auto family = flow.family == NetworkFamily::IPv6 ? L"IPv6" : L"IPv4"; // 已校验的地址族。
    const auto direction = flow.direction == NetworkDirection::Outbound ? L"出站" : L"入站"; // 原始方向。
    return std::wstring(transport) + L"/" + family + L" " + direction;
}

// 根据已保存的材料分类说明字节状态，独立保留完整、截断与完整性未知。
const wchar_t* ByteState(const NetworkCaptureSummary& capture) {
    switch (capture.CommunicationEvidence()) {
    case NetworkCommunicationEvidence::MetadataOnly: return L"仅元数据";
    case NetworkCommunicationEvidence::ConfirmedEmpty: return L"已确认原始长度为 0";
    case NetworkCommunicationEvidence::RetainedBytes:
        if (capture.state == NetworkPayloadState::Complete) {
            return L"完整字节已归档";
        }
        return capture.state == NetworkPayloadState::Truncated ? L"已归档字节（截断）" : L"已归档字节（完整性未知）";
    case NetworkCommunicationEvidence::MissingBytes: return L"已截断，归档未保留字节";
    case NetworkCommunicationEvidence::UnknownPresence: return L"归档未保留字节，原始内容存在性未知";
    }
    return L"未知";
}

// 归档口径中的采集层不同于计数来源，保持独立名称。
const wchar_t* Layer(NetworkCaptureLayer layer) {
    switch (layer) {
    case NetworkCaptureLayer::FlowMetadata: return L"流元数据";
    case NetworkCaptureLayer::TransportPayload: return L"传输层负载";
    case NetworkCaptureLayer::IpPacket: return L"IP 包";
    case NetworkCaptureLayer::LinkFrame: return L"链路帧";
    }
    return L"未知";
}

// 输入原包归属等级，返回说明正文；已核验来源和逐包进程身份是不同事实。
const wchar_t* Attribution(NetworkFlowMetadata::ProcessAttribution attribution) {
    switch (attribution) {
    case NetworkFlowMetadata::ProcessAttribution::VerifiedInstance: return L"已核验进程实例";
    case NetworkFlowMetadata::ProcessAttribution::EndpointTableHint: return L"端口表 PID 线索";
    case NetworkFlowMetadata::ProcessAttribution::NativePidHint: return L"原生 PID 线索";
    }
    return L"未知";
}

// 仅对缺失值返回未知，零为有效观测。
std::wstring Number(std::optional<std::uint64_t> number) {
    return number ? std::to_wstring(*number) : L"未知";
}

} // namespace

std::wstring NetworkReplaySummary(const NetworkStoredFlowPreview& record) {
    const auto& flow = record.flow.observation; // 端点字段和方向来自同一条已验证记录。
    const auto& peer = flow.direction == NetworkDirection::Outbound ? flow.destinationField : flow.sourceField;
    return Protocol(flow) + L" 网络通信 · 归档 " + std::to_wstring(record.flow.capture.capturedLength) +
        L" B · " + Endpoint(flow.family, peer);
}

std::wstring NetworkReplayDetails(const NetworkStoredFlowPreview& record) {
    const auto& flow = record.flow.observation; // 归档观测，不进行实时进程或网络查询。
    const auto& source = record.source; // 源、时钟及代次声明。
    const auto& capture = record.flow.capture; // 字节长度按本条的采集层解释。
    const auto epoch = UuidText(source.sourceEpoch); // 来源代次 UUID，独立于采样 ID。
    const bool instanceKnown = flow.processAttribution == NetworkFlowMetadata::ProcessAttribution::VerifiedInstance &&
        flow.processCreatedUtc100ns != 0; // 弱PID归属没有事件时创建时间，保留未知而不是展示0。
    std::wstring text = Protocol(flow) + L"\r\n源端点：" + Endpoint(flow.family, flow.sourceField) +
        L"\r\n目的端点：" + Endpoint(flow.family, flow.destinationField) +
        L"\r\n归档进程 PID：" + std::to_wstring(flow.processId) + L"    创建 FILETIME：" +
        (instanceKnown ? std::to_wstring(flow.processCreatedUtc100ns) : L"未知") + L"    进程对象 ID：" + Number(flow.processObjectId) +
        L"\r\n进程归属说明：" + Attribution(flow.processAttribution) +
        L"\r\n网络来源绑定：" + (record.sourceTrust == NetworkSourceTrust::MatchedVerifiedBinding
            ? L"已核验来源绑定" : L"仅归档来源声明") +
        L"\r\n来源（归档声明）：" + std::wstring(source.sourceId.begin(), source.sourceId.end()) +
        L"    代次：" + epoch + L"\r\n时钟：" + std::wstring(source.clockId.begin(), source.clockId.end()) +
        L"    启动标识：" + std::wstring(source.bootId.begin(), source.bootId.end()) +
        (source.clockDomain == NetworkTimeDomain::Qpc ? L"    域：QPC" : L"    域：FILETIME") +
        L"    频率（Hz）：" + Number(source.frequencyHz) + L"\r\n来源时间戳：" +
        std::to_wstring(flow.sourceTimestamp) + L"    接收 QPC：" + Number(flow.receiveQpc) +
        L"    生产者序号：" + Number(flow.producerSequence);
    // 已采名称资料不改变上方逐包归属；事件页和网络独立页共用这份可查找、复制、导出的正文。
    text += L"\r\n已采进程名称：" + (record.processImage ? ImageText(record.processImage->name) : L"名称未采集") +
        L"\r\n已采映像路径：" + (record.processImage ? ImageText(record.processImage->imagePath) : L"未知") +
        L"\r\n名称资料创建 FILETIME：" + (record.processImage ? std::to_wstring(record.processImage->creationFileTime) : L"未知");
    // ETW 描述符可缺失，缺失时不能据此推断为 API 或其他采集器。
    if (flow.etw) {
        text += L"\r\nETW 描述符（归档声明）：事件 " + std::to_wstring(flow.etw->eventId) + L" / v" +
            std::to_wstring(flow.etw->version) + L" / opcode " + std::to_wstring(flow.etw->opcode);
    } else {
        text += L"\r\nETW 描述符：未知";
    }

    // 来源观测计数与已归档的通信字节各自按对应的口径和上下文展示。
    text += L"\r\n来源观测计数（字节）：" + Number(flow.observedBytes) + L"\r\n采集层：" + Layer(capture.layer) +
        L"    通信字节：" + ByteState(capture) + L"\r\n原始长度：" + Number(capture.originalLength) +
        L"    生产端保留：" + std::to_wstring(capture.producerCapturedLength) +
        L"    归档保留：" + std::to_wstring(capture.capturedLength) +
        (capture.sourceTruncated ? L"    来源声明截断" : L"");
    if (!record.bytes.empty()) {
        text += L"\r\n\r\n通信字节预览：" + std::to_wstring(record.bytes.size()) + L" / " +
            std::to_wstring(capture.capturedLength) + L" B";
        if (record.inlineFileOffset) {
            text += L"    文件字节偏移：" + std::to_wstring(*record.inlineFileOffset);
        }
        // 每行显示 16 字节，保留精确位值并明确标记预览边界。
        constexpr wchar_t digits[] = L"0123456789abcdef";
        for (std::size_t i = 0; i < record.bytes.size(); ++i) {
            text += i % 16 == 0 ? L"\r\n" : L" ";
            const auto byte = record.bytes[i]; // 已完成 CRC 与正文校验的真实内联字节。
            text += digits[byte >> 4];
            text += digits[byte & 0xf];
        }
        if (record.bytes.size() < capture.capturedLength) {
            text += L"\r\n[字节预览截断]";
        }
    }
    return text;
}

} // namespace Ksword::Features::BehaviorAnalysis
