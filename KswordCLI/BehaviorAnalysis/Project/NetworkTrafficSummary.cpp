#include "NetworkTrafficSummary.h"

#include "ProjectStorage.h"
#include "TlsFingerprint.h"

#include <algorithm>
#include <utility>
#include <vector>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace Archive = ks::cli::behavior_analysis::archive;
using Evidence::Net::Bytes;

// VerifiedPacket：已核验段里的一条网络记录；全部引用只在回调期间有效。
struct VerifiedPacket {
    const Archive::NetworkArchivedFlow& flow;       // 归档里的流信息。
    const Archive::NetworkEvidenceBinding& source;  // 来源与时钟。
    const ProjectNetworkCheckpoint& checkpoint;     // 所属段的检查点。
    Bytes bytes;                                    // 实际保存的字节。
};

// ForEachPacket：按顺序核验每一段，核验通过后逐条回调。
// 传入 visit：返回 false 时停止。传出：首个读取错误；没有网络数据时为成功。segments 为已核验段数。
ProjectResult ForEachPacket(const ProjectDocument& project, std::string_view sampleId, const std::function<bool()>& isCanceled,
    bool& canceled, std::uint64_t& segments, const std::function<bool(const VerifiedPacket&)>& visit,
    const std::function<void(const ProjectNetworkCheckpoint&)>& verified)
{
    if (!project.Info() || !ProjectStorage::IsUuid(sampleId))
    {
        return ProjectStorage::Failure(ProjectError::InvalidArgument, "networkSummaryIdentity");
    }
    ProjectNetworkCheckpoint last; // 先核验整条链，段数以此为准，末尾损坏时后面的循环会给出具体错误。
    const auto tail = LoadNetworkEvidenceTail(project, sampleId, last, isCanceled);
    canceled = isCanceled && isCanceled(); // 大采样核验整条链也要一段时间，期间取消在这里生效。
    if (canceled)
    {
        return {};
    }
    for (std::uint64_t ordinal = 1; ordinal <= last.ordinal; ++ordinal)
    {
        canceled = isCanceled && isCanceled();
        if (canceled)
        {
            return {};
        }
        // 1) 读取一段：回调先于整段核验，内容先存在草稿里。
        struct Draft {
            Archive::NetworkArchivedFlow flow;      // 流信息。
            Archive::NetworkEvidenceBinding source; // 来源。
            std::size_t offset = 0, count = 0;      // 在 content 里的位置。
        };
        std::vector<Draft> drafts;            // 本段全部记录。
        std::vector<std::uint8_t> content;    // 本段全部报文字节。
        ProjectNetworkCheckpoint checkpoint;  // 本段检查点。
        const Archive::SegmentIdentity identity{Archive::StreamKind::Raw, ordinal,
            ProjectStorage::UuidBytes(project.Info()->projectId), ProjectStorage::UuidBytes(sampleId)};
        const auto read = ReadNetworkEvidence(project, sampleId, ordinal, checkpoint,
            [&](const auto&, const auto&, std::span<const Archive::RecordView> records)
            {
                for (const auto& record : records)
                {
                    const auto row = Archive::ProjectNetworkFlowRecord(identity, record); // 流记录；其它类型跳过。
                    if (row)
                    {
                        drafts.push_back({row->flow, row->source, content.size(), row->inlineBytes.size()});
                        content.insert(content.end(), row->inlineBytes.begin(), row->inlineBytes.end());
                    }
                }
            });
        if (!read)
        {
            return read;
        }
        // 2) 整段核验通过，交给调用方。
        ++segments;
        if (verified)
        {
            verified(checkpoint);
        }
        for (const auto& draft : drafts)
        {
            if (!visit({draft.flow, draft.source, checkpoint, Bytes(content).subspan(draft.offset, draft.count)}))
            {
                return {};
            }
        }
    }
    return tail;
}

// IsIpPacket：记录保存的是否为从 IP 头开始的报文。
bool IsIpPacket(const VerifiedPacket& packet)
{
    const auto version = packet.bytes.empty() ? 0 : packet.bytes.front() >> 4; // IP 版本。
    return packet.flow.capture.layer == Archive::NetworkCaptureLayer::IpPacket && (version == 4 || version == 6);
}

// FileTimeOf：记录的 FILETIME；来源用的是其它时钟时返回 0。
std::uint64_t FileTimeOf(const VerifiedPacket& packet)
{
    return packet.source.clockDomain == Archive::NetworkTimeDomain::FileTime ? packet.flow.observation.sourceTimestamp : 0;
}

// Buffer：按小端序拼装文件内容。
class Buffer {
public:
    std::vector<std::uint8_t> bytes; // 已拼好的内容。

    // number：写 count 字节的小端整数。
    void number(std::uint64_t value, int count)
    {
        for (int index = 0; index < count; ++index)
        {
            bytes.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
        }
    }

    // append：写一段字节，不补齐。
    void append(Bytes data) { bytes.insert(bytes.end(), data.begin(), data.end()); }

    // pad：补 0 到 4 字节边界。
    void pad() { bytes.resize((bytes.size() + 3) & ~std::size_t{3}); }

    // option：写一个 pcapng 选项：编号、长度、内容、补齐。
    void option(std::uint16_t code, std::string_view value)
    {
        number(code, 2);
        number(value.size(), 2);
        append(Bytes(reinterpret_cast<const std::uint8_t*>(value.data()), value.size()));
        pad();
    }

    // block：把 body 包成一个 pcapng 块：类型、总长度、内容、总长度。
    void block(std::uint32_t type, const Buffer& body)
    {
        const auto total = body.bytes.size() + 12; // 块总长度。
        number(type, 4);
        number(total, 4);
        append(body.bytes);
        number(total, 4);
    }
};

// FileHeader：文件开头。pcapng 为节头块与接口块，接口按 IP 报文、100 纳秒精度声明。
Buffer FileHeader(NetworkCaptureFormat format)
{
    constexpr std::uint32_t linkRawIp = 101; // LINKTYPE_RAW：报文从 IP 头开始。
    Buffer out; // 文件头。
    if (format == NetworkCaptureFormat::Pcap)
    {
        out.number(0xa1b2c3d4, 4);
        out.number(2, 2);
        out.number(4, 2);
        out.number(0, 8); // 时区与精度，固定为 0。
        out.number(Archive::kNetworkMaxInlineBytes, 4);
        out.number(linkRawIp, 4);
        return out;
    }
    Buffer section; // 节头。
    section.number(0x1a2b3c4d, 4);
    section.number(1, 2);
    section.number(0, 2);
    section.number(UINT64_MAX, 8); // 节长度未声明。
    section.option(4, "KSword");
    section.number(0, 4); // 选项结束。
    out.block(0x0a0d0d0a, section);
    Buffer link; // 接口说明。
    link.number(linkRawIp, 2);
    link.number(0, 2);
    link.number(0, 4); // 不限制报文长度。
    link.option(9, "\x07"); // 时间精度 10 的负 7 次方秒，与 FILETIME 相同。
    link.number(0, 4);
    out.block(1, link);
    return out;
}

// ProcessComment：报文所属进程的注释，例如 “a.exe (PID 1234)”；没有归属时返回空串。
std::string ProcessComment(const VerifiedPacket& packet)
{
    const auto& flow = packet.flow.observation; // 流信息。
    if (!flow.processId)
    {
        return {};
    }
    const auto image = ReadNetworkProcessImage(packet.checkpoint, flow); // 采集时保存的映像。
    const bool guessed = flow.processAttribution == Archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint; // 端口表推测。
    return (image && !image->name.empty() ? image->name + ' ' : std::string()) + "(PID " + std::to_string(flow.processId) +
        (guessed ? ", from port table)" : ")");
}

// PacketBlock：编码一个报文。传入 length：报文在网络上的长度；unixTicks：从 1970 年起的 100 纳秒数。
Buffer PacketBlock(NetworkCaptureFormat format, const VerifiedPacket& packet, std::uint64_t length, std::uint64_t unixTicks)
{
    Buffer out; // 输出。
    if (format == NetworkCaptureFormat::Pcap)
    {
        out.number(unixTicks / 10000000, 4);
        out.number(unixTicks % 10000000 / 10, 4);
        out.number(packet.bytes.size(), 4);
        out.number(length, 4);
        out.append(packet.bytes);
        return out;
    }
    Buffer body; // 增强报文块。
    body.number(0, 4); // 接口编号。
    body.number(unixTicks >> 32, 4);
    body.number(unixTicks & 0xFFFFFFFF, 4);
    body.number(packet.bytes.size(), 4);
    body.number(length, 4);
    body.append(packet.bytes);
    body.pad();
    if (const auto comment = ProcessComment(packet); !comment.empty())
    {
        body.option(1, comment);
    }
    const char direction = packet.flow.observation.direction == Archive::NetworkDirection::Outbound ? 2 : 1; // 1 收到，2 发出。
    const std::string flags{direction, 0, 0, 0}; // 报文标志，最低两位是方向。
    body.option(2, flags);
    body.number(0, 4);
    out.block(6, body);
    return out;
}

} // namespace

NetworkTrafficSummary SummarizeNetworkTraffic(const ProjectDocument& project, std::string_view sampleId,
    const std::function<bool()>& isCanceled)
{
    using Attribution = Archive::NetworkFlowMetadata::ProcessAttribution;
    NetworkTrafficSummary out;                      // 输出。
    Evidence::Net::ConversationBuilder builder;     // 归并器。
    out.status = ForEachPacket(project, sampleId, isCanceled, out.canceled, out.segments,
        [&builder](const VerifiedPacket& packet)
        {
            if (!IsIpPacket(packet))
            {
                return true; // 只有流信息没有报文的记录由报告的逐条统计处理。
            }
            const auto& flow = packet.flow.observation; // 流信息。
            auto creation = flow.processCreatedUtc100ns; // 归属进程的创建时间。
            if (!creation && flow.processId)
            {
                const auto image = ReadNetworkProcessImage(packet.checkpoint, flow); // 只有一个实例符合时才有结果。
                creation = image ? image->creationFileTime : 0;
            }
            builder.Add({FileTimeOf(packet), flow.direction == Archive::NetworkDirection::Outbound, flow.processId, creation,
                flow.processAttribution == Attribution::EndpointTableHint, packet.bytes,
                {packet.checkpoint.ordinal, packet.flow.recordSequence}});
            return true;
        },
        [&out](const ProjectNetworkCheckpoint& checkpoint)
        {
            out.lostPackets += checkpoint.loss.queueDropped + checkpoint.loss.sourceLost;
            out.lossUnknown = out.lossUnknown || checkpoint.loss.sourceLossUnquantified;
            for (const auto& window : checkpoint.targetWindows)
            {
                if (window.processImage)
                {
                    out.images.try_emplace({window.pid, window.creationFileTime}, window.processImage->imagePath);
                }
            }
        });
    out.conversations = builder.Finish();
    for (auto& conversation : out.conversations.conversations)
    {
        if (conversation.tls)
        {
            FillTlsFingerprints(*conversation.tls); // 系统哈希接口失败时指纹留空，其余内容照常使用。
        }
    }
    return out;
}

NetworkCaptureExport WriteNetworkCapture(const ProjectDocument& project, std::string_view sampleId,
    NetworkCaptureFormat format, const CaptureSink& sink, const std::function<bool()>& isCanceled)
{
    constexpr std::uint64_t unixEpoch = 116444736000000000ull; // FILETIME 与 1970 年的差。
    constexpr std::size_t flushBytes = 1 << 20;                // 攒够 1 MB 写一次。
    NetworkCaptureExport out; // 输出。
    Buffer pending;           // 等待写出的内容。
    bool writable = true;     // sink 是否一直成功。
    const auto flush = [&]
    {
        writable = writable && (pending.bytes.empty() || sink(pending.bytes));
        out.bytes += writable ? pending.bytes.size() : 0;
        pending.bytes.clear();
        return writable;
    };
    std::uint64_t segments = 0; // 已核验段数，这里不使用。
    out.status = ForEachPacket(project, sampleId, isCanceled, out.canceled, segments, [&](const VerifiedPacket& packet)
    {
        const auto& capture = packet.flow.capture; // 抓包长度信息。
        const auto length = (std::max<std::uint64_t>)(capture.originalLength.value_or(capture.producerCapturedLength), packet.bytes.size()); // 原长度。
        const auto time = FileTimeOf(packet); // 抓包时间。
        if (!IsIpPacket(packet) || time < unixEpoch || length > UINT32_MAX || (time - unixEpoch) / 10000000 > UINT32_MAX)
        {
            ++out.skipped;
            return true;
        }
        if (out.packets == 0)
        {
            pending = FileHeader(format);
        }
        pending.append(PacketBlock(format, packet, length, time - unixEpoch).bytes);
        ++out.packets;
        out.truncated += length > packet.bytes.size();
        return pending.bytes.size() < flushBytes || flush();
    }, {});
    flush();
    if (!writable)
    {
        out.status = ProjectStorage::Failure(ProjectError::IoError, "networkCaptureWrite");
    }
    return out;
}

} // namespace Ksword::BehaviorAnalysis
