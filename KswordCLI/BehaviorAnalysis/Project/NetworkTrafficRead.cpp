#include <WinSock2.h>
#include <WS2tcpip.h>
#include "NetworkTrafficRead.h"
#include "ProjectStorage.h"

#include <objbase.h>
#include <algorithm>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace Archive = ks::cli::behavior_analysis::archive;

// 此处只读取系统启动标识，不创建采集会话或取得任何控制权。
std::string ReadNetworkTrafficBootId()
{
    return ProjectStorage::ReadObservedBootId(); // 原入口保留，身份读取只有共享的一份实现。
}

// 整段与检查点链先通过原读端核验；失败丢弃暂存内容，避免页面展示未验证尾部。
NetworkTrafficReadResult ReadNetworkTraffic(const ProjectDocument& project,
    std::string_view sampleId, std::uint64_t ordinal, std::uint64_t recordSequence)
{
    NetworkTrafficReadResult out; // 暂存已验证结果，调用方按status决定发布。
    if (!ordinal) {
        out.status = LoadNetworkEvidenceTail(project, sampleId, out.checkpoint);
        if (!out.status) {
            return out;
        }
        ordinal = out.checkpoint.ordinal;
    }
    if (!ordinal) {
        out.status = ProjectStorage::Failure(ProjectError::NotFound, "networkCheckpointUnavailable");
        return out;
    }

    // 只读固定项目与原sample；默认每条64字节，精确序号不裁剪归档正文。
    if (!ProjectStorage::IsUuid(sampleId) || !project.Info()) {
        out.status = ProjectStorage::Failure(ProjectError::InvalidArgument, "networkReadIdentity");
        return out;
    }
    const Archive::SegmentIdentity identity{Archive::StreamKind::Raw, ordinal,
        ProjectStorage::UuidBytes(project.Info()->projectId), ProjectStorage::UuidBytes(sampleId)};
    out.status = ReadNetworkEvidence(project, sampleId, ordinal, out.checkpoint,
        [&](const auto&, const auto& flows, std::span<const Archive::RecordView> records) {
            out.totalRecords += flows.size();
            for (std::size_t index = 0; index < flows.size(); ++index) {
                if (recordSequence && flows[index].recordSequence != recordSequence) {
                    continue;
                }
                if (out.records.size() == Archive::kNetworkQueueCapacity) {
                    continue;
                }
                const auto projected = Archive::ProjectNetworkFlowRecord(identity, records[index]);
                if (!projected) {
                    continue; // 原ReadNetworkEvidence仍独立核验完整正文，不跳过坏尾。
                }
                Archive::NetworkStoredFlowPreview preview; // 所有字节拥有到UI发布结束。
                preview.segmentOrdinal = ordinal;
                preview.flow = flows[index];
                preview.source = projected->source;
                preview.sourceTrust = Archive::NetworkSourceTrust::MatchedVerifiedBinding;
                const auto count = recordSequence ? projected->inlineBytes.size() :
                    (std::min)(projected->inlineBytes.size(), std::size_t{64});
                preview.bytes.assign(projected->inlineBytes.begin(), projected->inlineBytes.begin() + count);
                out.records.push_back(std::move(preview));
            }
        });
    if (!out.status) {
        out.records.clear();
        out.totalRecords = 0;
    } else if (recordSequence && out.records.empty()) {
        out.status = ProjectStorage::Failure(ProjectError::NotFound, "networkRecordUnavailable");
    } else {
        for (auto& row : out.records) row.processImage = ReadNetworkProcessImage(out.checkpoint, row.flow.observation);
    }
    return out;
}

// 精确记录导出复用网络历史读侧；预览裁剪结果不能直接成为导出正文。
NetworkTrafficExportResult BuildNetworkTrafficExport(const ProjectDocument& project,
    std::string_view sampleId, std::uint64_t ordinal, std::uint64_t recordSequence,
    NetworkTrafficExportFormat format)
{
    NetworkTrafficExportResult out; // 拥有本次读取身份及最终文件字节。
    if (!ordinal || !recordSequence) {
        out.status = ProjectStorage::Failure(ProjectError::InvalidArgument, "networkExportSelection");
        return out;
    }
    out.read = ReadNetworkTraffic(project, sampleId, ordinal, recordSequence);
    out.status = out.read.status;
    if (!out.status) {
        return out;
    }
    const auto& row = out.read.records.front(); // 精确序号只对应一个已核验原记录。
    const auto& capture = row.flow.capture; // 原始长度与归档实际保留长度分别使用。
    const auto& flow = row.flow.observation; // 不提升PID线索为强实例。
    constexpr std::uint64_t epoch = 116444736000000000ull; // FILETIME至Unix纪元偏移。
    const bool unixTime = row.source.clockDomain == Archive::NetworkTimeDomain::FileTime &&
        flow.sourceTimestamp >= epoch;
    const auto ticks = unixTime ? flow.sourceTimestamp - epoch : 0; // 仅有效FILETIME允许换算。
    if (format == NetworkTrafficExportFormat::Pcap) {
        // 沿用现有PCAP 2.4/DLT_RAW格式，保留全部捕获字节，不伪造IP头或QPC校准。
        const auto length = capture.originalLength.value_or(capture.producerCapturedLength);
        const auto version = row.bytes.empty() ? 0 : row.bytes.front() >> 4;
        if (capture.layer != Archive::NetworkCaptureLayer::IpPacket || row.bytes.empty() ||
            (version != 4 && version != 6) || !unixTime || ticks / 10000000ull > MAXDWORD ||
            length > MAXDWORD || length < row.bytes.size()) {
            out.status = ProjectStorage::Failure(ProjectError::Unsupported, "networkPcapRequiresTimedIpPacket");
            return out;
        }
        const auto append = [&](std::uint32_t value, unsigned count) {
            // 按PCAP文件头声明的小端序写整数，与宿主结构体对齐无关。
            for (unsigned index = 0; index < count; ++index) {
                out.bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
            }
        };
        append(0xa1b2c3d4, 4);
        append(2, 2);
        append(4, 2);
        append(0, 4);
        append(0, 4);
        append(static_cast<std::uint32_t>(Archive::kNetworkMaxInlineBytes), 4);
        append(101, 4);
        append(static_cast<std::uint32_t>(ticks / 10000000ull), 4);
        append(static_cast<std::uint32_t>((ticks % 10000000ull) / 10), 4);
        append(static_cast<std::uint32_t>(row.bytes.size()), 4);
        append(static_cast<std::uint32_t>(length), 4);
        out.bytes.insert(out.bytes.end(), row.bytes.begin(), row.bytes.end());
        return out;
    }
    if (format != NetworkTrafficExportFormat::JsonLines) {
        out.status = ProjectStorage::Failure(ProjectError::InvalidArgument, "networkExportFormat");
        return out;
    }

    // JSONL保持原报文Dump的字段形状，并附加归档坐标、时钟及原捕获状态。
    const auto address = [&](const Archive::NetworkEndpointMetadata& endpoint) {
        char text[INET6_ADDRSTRLEN]{}; // 格式化原网络序地址，不做名称解析。
        InetNtopA(flow.family == Archive::NetworkFamily::IPv4 ? AF_INET : AF_INET6,
            endpoint.address.data(), text, sizeof(text));
        return ProjectStorage::Text(text);
    };
    const bool outbound = flow.direction == Archive::NetworkDirection::Outbound;
    const auto& local = outbound ? flow.sourceField : flow.destinationField; // 原方向的本地端点。
    const auto& remote = outbound ? flow.destinationField : flow.sourceField; // 原方向的远端端点。
    std::string hex; // 保存全部归档正文，禁止使用64字节预览代替。
    constexpr char digits[] = "0123456789abcdef";
    hex.reserve(row.bytes.size() * 2);
    for (const auto byte : row.bytes) {
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 15]);
    }
    using namespace ProjectStorage;
    const auto optionalNumber = [](const auto& value) {
        return value ? Number(*value) : JsonValue::makeNull();
    }; // 未采字段保持null，不用零冒充已采。
    const auto optionalInteger = [](const auto& value) {
        return value ? JsonValue::makeUInt(*value) : JsonValue::makeNull();
    }; // 原报文Dump的端口及wireLength保留JSON整数类型。
    std::string sourceEpoch; // 将原来源代次按标准UUID顺序保存，不分配新的代次。
    for (std::size_t index = 0; index < row.source.sourceEpoch.size(); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) {
            sourceEpoch.push_back('-');
        }
        sourceEpoch.push_back(digits[row.source.sourceEpoch[index] >> 4]);
        sourceEpoch.push_back(digits[row.source.sourceEpoch[index] & 15]);
    }
    const auto document = Object({
        {"timestampMs", unixTime ? Number(ticks / 10000) : JsonValue::makeNull()},
        {"sequence", Number(row.flow.recordSequence)}, {"pid", JsonValue::makeUInt(flow.processId)},
        {"direction", Text(outbound ? "Outbound" : "Inbound")},
        {"protocol", Text(flow.transport == Archive::NetworkTransport::Tcp ? "TCP" : "UDP")},
        {"local", address(local)}, {"remote", address(remote)},
        {"localPort", optionalInteger(local.port)}, {"remotePort", optionalInteger(remote.port)},
        {"wireLength", optionalInteger(capture.originalLength)},
        {"truncated", JsonValue::makeBool(capture.sourceTruncated || capture.state == Archive::NetworkPayloadState::Truncated)},
        {"metadataOnly", JsonValue::makeBool(capture.layer == Archive::NetworkCaptureLayer::FlowMetadata)},
        {"hex", Text(hex)}, {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sampleId)},
        {"stream", Text("raw-network")}, {"ordinal", Number(ordinal)},
        {"recordOffset", Number(row.flow.recordOffset)}, {"sourceId", Text(row.source.sourceId)},
        {"sourceEpoch", Text(sourceEpoch)}, {"bootId", Text(row.source.bootId)},
        {"sourceClockId", Text(row.source.clockId)}, {"sourceTimestamp", Number(flow.sourceTimestamp)},
        {"sourceTimeDomain", Text(row.source.clockDomain == Archive::NetworkTimeDomain::FileTime ? "filetime" : "qpc")},
        {"frequencyHz", optionalNumber(row.source.frequencyHz)},
        {"creationFileTime", flow.processCreatedUtc100ns ? Number(flow.processCreatedUtc100ns) : JsonValue::makeNull()},
        {"packetSourceFlags", optionalInteger(flow.packetSourceFlags)},
        {"sourceTruncated", JsonValue::makeBool(capture.sourceTruncated)},
        {"captureLayer", Number(static_cast<unsigned>(capture.layer))},
        {"payloadState", Number(static_cast<unsigned>(capture.state))},
        {"producerCapturedLength", Number(capture.producerCapturedLength)},
        {"capturedLength", Number(capture.capturedLength)},
        {"processAttribution", Text(flow.processAttribution == Archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance ?
            "verified-instance" : flow.processAttribution == Archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint ?
            "endpoint-table-hint" : "native-pid-hint")},
        {"sha256", Text(out.read.checkpoint.sha256)},
        {"queueDropped", Number(out.read.checkpoint.loss.queueDropped)},
        {"sourceLost", Number(out.read.checkpoint.loss.sourceLost)},
        {"sourceLossUnquantified", JsonValue::makeBool(out.read.checkpoint.loss.sourceLossUnquantified)}});
    auto text = Evidence::WriteJson(document); // 一条原记录对应一行完整JSON文档。
    text.push_back('\n');
    out.bytes.assign(text.begin(), text.end());
    return out;
}

} // namespace Ksword::BehaviorAnalysis
