#include "../../Core/Win32Lean.h"
#include "NetworkReplayPresentation.h"
#include "ReplayStatusText.h" // 导出失败复用读取诊断的用户文案。
#include "../../Ui/TimeFormat.h" // 进程启动时间显示为本地时间。
#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficRead.h"

#include <ws2tcpip.h>

#pragma comment(lib, "Ws2_32.lib")

namespace Ksword::Features::BehaviorAnalysis {

namespace {
// 复用本模块的UTF-8转换，导出失败细节与既有网络详情保持相同编码。
std::wstring ImageText(const std::string& value);
}

// 只读重开冻结项目，核对采样身份后导出精确单记录；不使用详情预览，不触碰采集owner。
// 返回给状态行的一行结果：成功写“已导出网络记录：N 字节 → 路径”，失败写原因与建议，内部位置放在末尾括号。
std::wstring ExportNetworkReplayRecord(const ProjectReplayRequest& sample, std::uint64_t ordinal,
    std::uint64_t sequence, bool pcap, const Ui::TextExportDestination& destination)
{
    namespace Project = Ksword::BehaviorAnalysis;
    const auto scope = L"Project/sample " + std::wstring(sample.projectId.begin(), sample.projectId.end()) + L"/" +
        std::wstring(sample.sampleId.begin(), sample.sampleId.end()) + L" · raw-network/" + std::to_wstring(ordinal) +
        L"#" + std::to_wstring(sequence); // 每个回执绑定原结果，不借用后来页面选择；写入导出记录，界面只在技术信息里出现。
    const auto location = L"raw-network/" + std::to_wstring(ordinal) + L" #" + std::to_wstring(sequence); // 记录在采样里的位置。
    if (!ordinal || !sequence || sample.projectId.empty() || sample.sampleId.empty())
    {
        return L"导出网络记录失败：所选记录缺少位置信息，请重新选择记录（" + location + L"）";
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
    // 失败文案：原因与建议在前，记录位置和内部码在末尾括号；PCAP 不适用时不静默改成其它格式。
    const auto issue = [&location](const Project::ProjectResult& failure)
    {
        auto description = DescribeReplayDiagnostic(std::string(Project::ProjectErrorName(failure.error)) + "/" +
            failure.detail, 0, failure.nativeError); // 原错误映射成用户文案。
        description.technical = location + L"，" + description.technical;
        return L"导出网络记录失败：" + FormatReplayDiagnostic(description);
    };
    if (!status)
    {
        return issue(status);
    }
    const auto exported = Project::BuildNetworkTrafficExport(document, sample.sampleId, ordinal, sequence,
        pcap ? Project::NetworkTrafficExportFormat::Pcap : Project::NetworkTrafficExportFormat::JsonLines); // 全段核验并重读完整记录。
    if (!exported.status)
    {
        return issue(exported.status);
    }
    std::wstring error; // 共享二进制保存工具负责短写、flush及目的地写失败。
    if (Ui::WriteBinaryToDestination(destination, exported.bytes, L"行为分析网络原记录", scope, &error,
        pcap ? L"pcap" : L"jsonl") != Ui::SaveTextFileResult::Saved)
    {
        return L"导出网络记录失败：" + error;
    }
    return L"已导出网络记录：" + std::to_wstring(exported.bytes.size()) + L" 字节 → " + destination.path.data();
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
    case NetworkCommunicationEvidence::MetadataOnly: return L"只记录了连接信息，没有内容";
    case NetworkCommunicationEvidence::ConfirmedEmpty: return L"原始内容为空";
    case NetworkCommunicationEvidence::RetainedBytes:
        if (capture.state == NetworkPayloadState::Complete) {
            return L"已完整保存";
        }
        return capture.state == NetworkPayloadState::Truncated ? L"已保存部分内容（被截断）" : L"已保存内容（是否完整未知）";
    case NetworkCommunicationEvidence::MissingBytes: return L"内容被截断，未保存";
    case NetworkCommunicationEvidence::UnknownPresence: return L"未保存内容，原始内容是否存在未知";
    }
    return L"未知";
}

// 保存内容所在的网络层次（技术信息用）。
const wchar_t* Layer(NetworkCaptureLayer layer) {
    switch (layer) {
    case NetworkCaptureLayer::FlowMetadata: return L"连接元数据";
    case NetworkCaptureLayer::TransportPayload: return L"传输层负载";
    case NetworkCaptureLayer::IpPacket: return L"IP 包";
    case NetworkCaptureLayer::LinkFrame: return L"数据帧（第二层）";
    }
    return L"未知";
}

// 输入进程归属方式，返回说明：强实例写“已确认”，弱线索写明推断来源。
const wchar_t* Attribution(NetworkFlowMetadata::ProcessAttribution attribution) {
    switch (attribution) {
    case NetworkFlowMetadata::ProcessAttribution::VerifiedInstance: return L"已确认（PID 与启动时间相符）";
    case NetworkFlowMetadata::ProcessAttribution::EndpointTableHint: return L"按端口表推断";
    case NetworkFlowMetadata::ProcessAttribution::NativePidHint: return L"只有 PID 线索";
    }
    return L"未知";
}

// 仅对缺失值返回未知，零为有效观测。
std::wstring Number(std::optional<std::uint64_t> number) {
    return number ? std::to_wstring(*number) : L"未知";
}

// 输入一条网络记录，返回进程的界面写法：强实例写“名称 (PID) · 启动于 …”，弱线索写明推断方式。
// 调用：ProcessText(record)；只读归档值，不查询现场进程。
std::wstring ProcessText(const NetworkStoredFlowPreview& record) {
    const auto& flow = record.flow.observation; // 同一条记录的进程归属字段。
    const auto name = record.processImage ? ImageText(record.processImage->name) : std::wstring(); // 已保存的映像名。
    if (flow.processId == 0) {
        return L"未知";
    }
    const bool instanceKnown = flow.processAttribution == NetworkFlowMetadata::ProcessAttribution::VerifiedInstance &&
        flow.processCreatedUtc100ns != 0; // 只有强实例才有可信的启动时间。
    if (instanceKnown) {
        return Ui::FormatProcessIdentity(name, flow.processId, flow.processCreatedUtc100ns);
    }
    // 弱线索：只给名称与 PID，并说明来源，启动时间未核对。
    const auto label = name.empty() ? L"PID " + std::to_wstring(flow.processId)
        : name + L" (" + std::to_wstring(flow.processId) + L")"; // 名称与 PID。
    return label + L"（" + Attribution(flow.processAttribution) + L"，未核对启动时间）";
}

// 输入一条网络记录，返回来源时间的界面写法：墙钟显示本地时间，计时器显示读数或刻度。
// 调用：SourceTimeText(record)；复用事件列的同一时间格式。
std::wstring SourceTimeText(const NetworkStoredFlowPreview& record) {
    EvidenceTime clock; // 按来源声明构造的时钟，只用于格式化。
    clock.domain = record.source.clockDomain == NetworkTimeDomain::FileTime ? L"filetime-100ns" : L"qpc";
    clock.frequencyHz = clock.domain == L"qpc" ? record.source.frequencyHz.value_or(0) : 0;
    return EvidenceTimeValueText(clock, record.flow.observation.sourceTimestamp);
}

} // namespace

// 列表摘要：协议方向、对端与已保存的字节数。
std::wstring NetworkReplaySummary(const NetworkStoredFlowPreview& record) {
    const auto& flow = record.flow.observation; // 端点字段和方向来自同一条已验证记录。
    const auto& peer = flow.direction == NetworkDirection::Outbound ? flow.destinationField : flow.sourceField;
    return Protocol(flow) + L" · 对端 " + Endpoint(flow.family, peer) + L" · 已保存 " +
        std::to_wstring(record.flow.capture.capturedLength) + L" 字节";
}

// 详情：先写发生了什么（协议、端点、进程、时间、内容），再写字节预览，来源与原始字段放在末尾“技术信息”。
std::wstring NetworkReplayDetails(const NetworkStoredFlowPreview& record) {
    const auto& flow = record.flow.observation; // 归档观测，不进行实时进程或网络查询。
    const auto& source = record.source; // 源、时钟及代次声明。
    const auto& capture = record.flow.capture; // 字节长度按本条的采集层解释。

    // 结论字段：通信双方、所属进程与时间。
    std::wstring text = Protocol(flow) + L" 网络通信" +
        L"\r\n本地端点 → 远端：" + Endpoint(flow.family, flow.sourceField) + L" → " + Endpoint(flow.family, flow.destinationField) +
        L"\r\n进程：" + ProcessText(record) +
        L"\r\n时间：" + SourceTimeText(record); // 详情正文。
    if (record.processImage && !record.processImage->imagePath.empty()) {
        text += L"\r\n映像路径：" + ImageText(record.processImage->imagePath);
    }
    // 通信内容：保存状态与长度。
    text += L"\r\n通信内容：" + std::wstring(ByteState(capture)) + L"；原始长度 " + Number(capture.originalLength) +
        L" 字节，已保存 " + std::to_wstring(capture.capturedLength) + L" 字节" +
        (capture.sourceTruncated ? L"（来源已截断）" : L"");

    // 字节预览：每行 16 字节，保留精确位值并标记预览边界。
    if (!record.bytes.empty()) {
        text += L"\r\n\r\n通信字节预览（前 " + std::to_wstring(record.bytes.size()) + L" / " +
            std::to_wstring(capture.capturedLength) + L" 字节）";
        constexpr wchar_t digits[] = L"0123456789abcdef";
        for (std::size_t i = 0; i < record.bytes.size(); ++i) {
            text += i % 16 == 0 ? L"\r\n" : L" ";
            const auto byte = record.bytes[i]; // 已完成 CRC 与正文校验的真实内联字节。
            text += digits[byte >> 4];
            text += digits[byte & 0xf];
        }
        if (record.bytes.size() < capture.capturedLength) {
            text += L"\r\n（预览到此为止，导出可获得完整字节）";
        }
    }

    // 技术信息：来源声明、时钟身份、原始时间值、归属等级与采集层计数。
    text += L"\r\n\r\n技术信息";
    text += L"\r\n来源：" + std::wstring(source.sourceId.begin(), source.sourceId.end()) +
        L" · 来源代次 " + UuidText(source.sourceEpoch) + L" · " +
        (record.sourceTrust == NetworkSourceTrust::MatchedVerifiedBinding ? L"来源绑定已确认" : L"仅有归档中的来源声明");
    text += L"\r\n时钟：" + std::wstring(source.clockId.begin(), source.clockId.end()) +
        L" · 启动标识 " + std::wstring(source.bootId.begin(), source.bootId.end()) +
        (source.clockDomain == NetworkTimeDomain::Qpc ? L" · 计时器时间" : L" · 墙钟时间（FILETIME）") +
        L" · 频率 " + Number(source.frequencyHz) + L" 次/秒";
    text += L"\r\n来源时间原值：" + std::to_wstring(flow.sourceTimestamp) + L" · 接收时计时器刻度：" + Number(flow.receiveQpc) +
        L" · 生产者序号：" + Number(flow.producerSequence);
    text += L"\r\n进程归属：" + std::wstring(Attribution(flow.processAttribution)) + L" · PID " + std::to_wstring(flow.processId) +
        L" · 启动时间原值 " + (flow.processCreatedUtc100ns ? std::to_wstring(flow.processCreatedUtc100ns) : std::wstring(L"未知")) +
        L" · 进程对象 ID " + Number(flow.processObjectId);
    if (record.processImage) {
        text += L"\r\n名称资料：PID " + std::to_wstring(record.processImage->pid) + L" · 启动时间原值 " +
            std::to_wstring(record.processImage->creationFileTime);
    }
    // ETW 描述符可缺失，缺失时不能据此推断为 API 或其他采集器。
    if (flow.etw) {
        text += L"\r\nETW 描述符：事件 " + std::to_wstring(flow.etw->eventId) + L" / 版本 " +
            std::to_wstring(flow.etw->version) + L" / 操作码 " + std::to_wstring(flow.etw->opcode);
    } else {
        text += L"\r\nETW 描述符：未知";
    }
    text += L"\r\n保存层次：" + std::wstring(Layer(capture.layer)) + L" · 来源观测计数 " + Number(flow.observedBytes) +
        L" 字节 · 生产端保留 " + std::to_wstring(capture.producerCapturedLength) + L" 字节";
    if (record.inlineFileOffset) {
        text += L" · 文件字节偏移 " + std::to_wstring(*record.inlineFileOffset);
    }
    return text;
}

} // namespace Ksword::Features::BehaviorAnalysis
