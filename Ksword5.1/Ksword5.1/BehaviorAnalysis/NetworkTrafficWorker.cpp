#include "../Framework.h"
#include "NetworkTrafficWorker.h"
#include "GroupControlPresentation.h"

#include <QDateTime>

#include <WS2tcpip.h>
#include <algorithm>
#include <limits>

namespace ks::behavior_analysis {
namespace project = Ksword::BehaviorAnalysis;
namespace archive = ks::cli::behavior_analysis::archive;
namespace {

// 本文件在后台线程运行：只写中文源文，需要翻译的值用 translateValue=true 交给界面线程翻译。

// PayloadStateSource：归档器记录的字节保存状态（源文）。
QString PayloadStateSource(archive::NetworkPayloadState state)
{
    switch (state) {
    case archive::NetworkPayloadState::MetadataOnly: return QStringLiteral("只有元数据");
    case archive::NetworkPayloadState::NoPayload: return QStringLiteral("没有负载");
    case archive::NetworkPayloadState::Complete: return QStringLiteral("完整");
    case archive::NetworkPayloadState::Truncated: return QStringLiteral("已截断");
    case archive::NetworkPayloadState::Captured: return QStringLiteral("已抓取");
    }
    return QStringLiteral("未知");
}

// CaptureLayerSource：本条记录的抓取层级（源文）；不根据端口猜测应用协议。
QString CaptureLayerSource(archive::NetworkCaptureLayer layer)
{
    switch (layer) {
    case archive::NetworkCaptureLayer::FlowMetadata: return QStringLiteral("流元数据");
    case archive::NetworkCaptureLayer::TransportPayload: return QStringLiteral("传输层负载");
    case archive::NetworkCaptureLayer::IpPacket: return QStringLiteral("IP 包");
    case archive::NetworkCaptureLayer::LinkFrame: return QStringLiteral("二层帧");
    }
    return QStringLiteral("未知");
}

// AttributionSource：报文进程归属的可信程度（源文）。
QString AttributionSource(archive::NetworkFlowMetadata::ProcessAttribution attribution)
{
    switch (attribution) {
    case archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance: return QStringLiteral("已确认进程");
    case archive::NetworkFlowMetadata::ProcessAttribution::NativePidHint: return QStringLiteral("系统提供的 PID 线索");
    case archive::NetworkFlowMetadata::ProcessAttribution::EndpointTableHint: return QStringLiteral("按端口表推断的 PID");
    }
    return QStringLiteral("未知");
}

// YesNoSource：是/否源文，配合 translateValue 使用。
QString YesNoSource(bool value)
{
    return value ? QStringLiteral("是") : QStringLiteral("否");
}

// Endpoint：只格式化归档中的网络序地址，不做 DNS 或实时连接查询；端口未知时写“?”。
QString Endpoint(const archive::NetworkEndpointMetadata& endpoint, archive::NetworkFamily family)
{
    wchar_t address[INET6_ADDRSTRLEN]{}; // 系统转换的地址文字。
    const bool ipv6 = family == archive::NetworkFamily::IPv6; // IPv6 端口用方括号分隔。
    if (!InetNtopW(ipv6 ? AF_INET6 : AF_INET, endpoint.address.data(), address, INET6_ADDRSTRLEN)) {
        return QStringLiteral("?");
    }
    const auto host = QString::fromWCharArray(address); // 纯数值端点，不翻译。
    const auto port = endpoint.port ? QString::number(*endpoint.port) : QStringLiteral("?");
    return ipv6 ? QStringLiteral("[%1]:%2").arg(host, port) : host + QLatin1Char(':') + port;
}

// PacketTime：来源时间转本地时间 HH:mm:ss.zzz；无效时返回空字符串。
QString PacketTime(std::uint64_t fileTime)
{
    constexpr std::uint64_t kUnixEpoch100ns = 116444736000000000ULL; // 1970-01-01 的 FILETIME。
    if (fileTime < kUnixEpoch100ns) {
        return {};
    }
    const std::uint64_t milliseconds = (fileTime - kUnixEpoch100ns) / 10000ULL; // 自 1970 起的毫秒数。
    if (milliseconds > static_cast<std::uint64_t>((std::numeric_limits<qint64>::max)())) {
        return {};
    }
    return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(milliseconds)).toLocalTime()
        .toString(QStringLiteral("HH:mm:ss.zzz"));
}

// HexPreview：按每行 16 字节、带偏移的格式生成十六进制预览。
QString HexPreview(const std::vector<std::uint8_t>& bytes)
{
    QString text; // 预览正文。
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index % 16 == 0) {
            text += QStringLiteral("%1  ").arg(static_cast<qulonglong>(index), 4, 16, QLatin1Char('0'));
        }
        text += QStringLiteral("%1").arg(static_cast<unsigned>(bytes[index]), 2, 16, QLatin1Char('0'));
        text += (index % 16 == 15 || index + 1 == bytes.size()) ? QLatin1Char('\n') : QLatin1Char(' ');
    }
    return text;
}

// AppendResult：把项目结果写成“结论 + 技术信息”；成功时写“成功”。
void AppendResult(ks::ui::FieldDocument& fields, TechnicalFields& tech, const QString& name,
    const project::ProjectResult& status)
{
    fields.field(name, status ? QStringLiteral("成功") : ProjectErrorSentenceSource(status.error), true);
    if (!status) {
        tech.add(QStringLiteral("错误名"), QString::fromLatin1(project::ProjectErrorName(status.error)));
        tech.add(QStringLiteral("阶段码"), QString::fromLatin1(status.detail));
        tech.add(QStringLiteral("错误码"), status.nativeError ? QString::number(status.nativeError) : QString());
    }
}

// EndReasonSource：监控结束原因的源文；未登记的原因返回空字符串，由调用方写原值。
QString EndReasonSource(const std::string& reason)
{
    if (reason == "duration-elapsed") return QStringLiteral("到达设定时长");
    if (reason == "cancelled") return QStringLiteral("手动停止");
    if (reason == "target-exited") return QStringLiteral("目标进程已退出");
    if (reason == "stopped") return QStringLiteral("已停止");
    if (reason == "not-started") return QStringLiteral("没有开始");
    if (reason == "invalid-plan") return QStringLiteral("参数无效");
    if (reason == "target-identity-failed") return QStringLiteral("无法确认目标进程");
    if (reason == "source-unavailable") return QStringLiteral("抓取来源不可用");
    if (reason == "archive-failed") return QStringLiteral("保存失败");
    return {};
}

// BuildPacket：把一条已核验的网络记录转成数据包表的一行和字段详情。
NetworkPacketRow BuildPacket(const archive::NetworkStoredFlowPreview& record)
{
    NetworkPacketRow row; // 表格行。
    const auto& flow = record.flow.observation; // 原观测；PID 线索不升级为确认的进程实例。
    const bool outbound = flow.direction == archive::NetworkDirection::Outbound; // 方向。
    row.sequence = record.flow.recordSequence;
    row.time = PacketTime(flow.sourceTimestamp);
    row.outbound = outbound;
    row.localEndpoint = Endpoint(outbound ? flow.sourceField : flow.destinationField, flow.family);
    row.remoteEndpoint = Endpoint(outbound ? flow.destinationField : flow.sourceField, flow.family);
    row.protocol = flow.transport == archive::NetworkTransport::Tcp ? QStringLiteral("TCP") : QStringLiteral("UDP");
    row.length = record.flow.capture.originalLength ? *record.flow.capture.originalLength : record.flow.capture.capturedLength;
    row.pid = flow.processId;
    row.verifiedInstance = flow.processAttribution == archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance &&
        flow.processCreatedUtc100ns != 0; // 线索中占位的 0 不当作真实启动时间。
    row.creationFileTime = row.verifiedInstance ? flow.processCreatedUtc100ns : 0;
    if (record.processImage) {
        row.processName = QString::fromStdString(record.processImage->name);
        row.imagePath = QString::fromStdString(record.processImage->imagePath);
    }
    row.hex = HexPreview(record.bytes);

    // 字段详情：报文与进程两组，内部编号进技术信息。
    auto& fields = row.fields;
    fields.title = QStringLiteral("报文详情");
    const bool truncated = record.flow.capture.sourceTruncated ||
        record.flow.capture.state == archive::NetworkPayloadState::Truncated; // 是否截断。
    fields.section(QStringLiteral("报文"))
        .field(QStringLiteral("记录序号"), QString::number(record.flow.recordSequence))
        .field(QStringLiteral("时间"), row.time)
        .field(QStringLiteral("方向"), outbound ? QStringLiteral("发出") : QStringLiteral("接收"), true)
        .field(QStringLiteral("协议"), row.protocol)
        .field(QStringLiteral("本地地址"), row.localEndpoint)
        .field(QStringLiteral("远端地址"), row.remoteEndpoint)
        .field(QStringLiteral("原始长度"), record.flow.capture.originalLength
            ? QString::number(*record.flow.capture.originalLength) : QStringLiteral("未知"), !record.flow.capture.originalLength)
        .field(QStringLiteral("已保存字节数"), QString::number(record.flow.capture.capturedLength))
        .field(QStringLiteral("当前显示字节数"), QString::number(record.bytes.size()))
        .field(QStringLiteral("字节状态"), PayloadStateSource(record.flow.capture.state), true)
        .field(QStringLiteral("已截断"), YesNoSource(truncated), true)
        .field(QStringLiteral("来源绑定"), record.sourceTrust == archive::NetworkSourceTrust::MatchedVerifiedBinding
            ? QStringLiteral("已核对来源") : QStringLiteral("只有来源声明"), true)
        .field(QStringLiteral("抓取层级"), CaptureLayerSource(record.flow.capture.layer), true);
    TechnicalFields packetTech; // 报文技术信息。
    packetTech.add(QStringLiteral("记录偏移"), QString::number(record.flow.recordOffset));
    packetTech.add(QStringLiteral("来源 ID"), QString::fromStdString(record.source.sourceId));
    packetTech.add(QStringLiteral("来源时间 FILETIME"), QString::number(flow.sourceTimestamp));
    packetTech.add(QStringLiteral("来源记录序号"), flow.producerSequence ? QString::number(*flow.producerSequence) : QString());
    packetTech.add(QStringLiteral("来源标志"), flow.packetSourceFlags ? QString::number(*flow.packetSourceFlags) : QString());
    packetTech.add(QStringLiteral("生产端保留字节数"), QString::number(record.flow.capture.producerCapturedLength));
    AppendTechnicalGroup(fields, packetTech);

    // 进程：归属可信程度在前；名称资料来自同一记录的已采集信息，不现场补查。
    fields.section(QStringLiteral("进程"))
        .field(QStringLiteral("进程归属"), AttributionSource(flow.processAttribution), true)
        .field(QStringLiteral("PID"), QString::number(flow.processId))
        .field(QStringLiteral("进程名"), record.processImage ? row.processName : QStringLiteral("没有采集到"), !record.processImage)
        .field(QStringLiteral("映像路径"), record.processImage ? row.imagePath : QStringLiteral("未知"), !record.processImage)
        .field(QStringLiteral("启动时间"), row.verifiedInstance ? FileTimeLocalText(row.creationFileTime) : QStringLiteral("未知"),
            !row.verifiedInstance);
    TechnicalFields processTech; // 进程技术信息。
    processTech.add(QStringLiteral("启动时间 FILETIME"), row.verifiedInstance ? QString::number(row.creationFileTime) : QString());
    processTech.add(QStringLiteral("名称资料启动 FILETIME"), record.processImage
        ? QString::number(record.processImage->creationFileTime) : QString());
    AppendTechnicalGroup(fields, processTech);
    fields.note(QStringLiteral("报文上的 PID 来自系统提供的线索，只作参考；“已确认进程”的报文才对应具体进程实例。"));
    return row;
}

// Present：构造摘要与数据包行；页面参数变化不会重新解释已发布结果的来源。
void Present(NetworkTrafficView& view)
{
    const auto& result = view.result; // 已完成操作的唯一结果。
    const auto& request = result.request; // 点击时冻结的参数。
    auto& fields = view.fields; // 共享字段文档同时用于搜索、复制和导出。
    fields.title = QStringLiteral("网络流量");

    // 结果来源：项目、操作与打开结果。
    TechnicalFields sourceTech; // 来源技术信息。
    fields.section(QStringLiteral("结果来源"))
        .field(QStringLiteral("项目路径"), QString::fromStdWString(request.projectPath))
        .field(QStringLiteral("操作"), request.capture ? QStringLiteral("开始监控") : QStringLiteral("读取已保存"), true);
    AppendResult(fields, sourceTech, QStringLiteral("打开项目"), result.opened);
    sourceTech.add(QStringLiteral("项目 ID"), QString::fromStdString(result.projectId));
    sourceTech.add(QStringLiteral("采样 ID"), QString::fromStdString(request.plan.sampleId));
    AppendTechnicalGroup(fields, sourceTech);
    if (!result.opened) {
        return;
    }

    if (request.capture) {
        // 监控结果：计数与丢失分别列出，不用报文数推定来源完整。
        const auto& receipt = result.receipt; // 采集器回执。
        const QString reason = EndReasonSource(receipt.reason); // 结束原因源文。
        TechnicalFields captureTech; // 监控技术信息。
        fields.section(QStringLiteral("监控结果"))
            .field(QStringLiteral("目标 PID"), QString::number(request.plan.pid))
            .field(QStringLiteral("目标启动时间"), FileTimeLocalText(request.plan.creationFileTime))
            .field(QStringLiteral("时长（秒）"), QString::number(request.plan.durationMs / 1000.0, 'f', 1))
            .field(QStringLiteral("抓取方式"), request.plan.backend == project::NetworkTrafficBackend::RawSocket
                ? QStringLiteral("抓取原始报文") : QStringLiteral("读取防火墙记录"), true)
            .field(QStringLiteral("结束原因"), reason.isEmpty() ? QString::fromStdString(receipt.reason) : reason, !reason.isEmpty())
            .field(QStringLiteral("来源已就绪"), YesNoSource(receipt.sourceReady), true)
            .field(QStringLiteral("来源已正常关闭"), YesNoSource(receipt.cleanupConfirmed), true)
            .field(QStringLiteral("已保存报文数"), QString::number(receipt.packets))
            .field(QStringLiteral("已保存字节数"), QString::number(receipt.capturedBytes))
            .field(QStringLiteral("来不及保存而丢弃"), QString::number(receipt.queueDropped))
            .field(QStringLiteral("来源中断次数"), QString::number(receipt.sourceGap))
            .field(QStringLiteral("格式不支持的记录"), QString::number(receipt.unsupportedPackets));
        AppendResult(fields, captureTech, QStringLiteral("保存到项目"), receipt.status);
        captureTech.add(QStringLiteral("目标启动时间 FILETIME"), QString::number(request.plan.creationFileTime));
        captureTech.add(QStringLiteral("结束原因码"), QString::fromStdString(receipt.reason));
        for (const auto& diagnostic : receipt.diagnostics) {
            captureTech.add(QStringLiteral("来源诊断"), QString::fromUtf8(diagnostic.data(), static_cast<qsizetype>(diagnostic.size())));
        }
        AppendTechnicalGroup(fields, captureTech);
        if (request.plan.backend == project::NetworkTrafficBackend::RawSocket) {
            fields.note(QStringLiteral("抓取原始报文只能看到经过网卡的报文，本机回环流量不在其中；没有报文时，目标仍可能通过回环通信。"));
        }
        if (!receipt.checkpoint.ordinal) {
            return; // 本次没有保存新数据段时，不把旧数据段当作本次结果。
        }
    }

    // 网络数据段：读取结果、计数与丢失；校验信息进技术信息。
    const auto& read = result.read; // 显式读取或采集末段的重新读取。
    TechnicalFields readTech; // 数据段技术信息。
    fields.section(QStringLiteral("网络数据段"));
    AppendResult(fields, readTech, QStringLiteral("读取与校验"), read.status);
    if (read.status) {
        fields.field(QStringLiteral("数据段"), QString::number(read.checkpoint.ordinal))
            .field(QStringLiteral("段内报文数"), QString::number(read.totalRecords))
            .field(QStringLiteral("显示报文数"), QString::number(read.records.size()))
            .field(QStringLiteral("来不及保存而丢弃"), QString::number(read.checkpoint.loss.queueDropped))
            .field(QStringLiteral("来源中断次数"), QString::number(read.checkpoint.loss.sourceLost))
            .field(QStringLiteral("有无法计数的丢失"), YesNoSource(read.checkpoint.loss.sourceLossUnquantified), true);
        readTech.add(QStringLiteral("段末偏移"), QString::number(read.checkpoint.endOffset));
        readTech.add(QStringLiteral("末记录序号"), QString::number(read.checkpoint.lastSequence));
        readTech.add(QStringLiteral("SHA-256"), QString::fromStdString(read.checkpoint.sha256));
        readTech.add(QStringLiteral("请求 PID"), QString::number(read.checkpoint.requestedPid));
        readTech.add(QStringLiteral("请求启动 FILETIME"), QString::number(read.checkpoint.requestedCreation));
        readTech.add(QStringLiteral("来源 ID"), QString::fromStdString(read.checkpoint.source.sourceId));
        readTech.add(QStringLiteral("来源时钟 ID"), QString::fromStdString(read.checkpoint.source.clockId));
        readTech.add(QStringLiteral("启动 ID"), QString::fromStdString(read.checkpoint.source.bootId));
        readTech.add(QStringLiteral("结束原因码"), QString::fromStdString(read.checkpoint.stopReason));
    }
    AppendTechnicalGroup(fields, readTech);
    if (!read.status) {
        return;
    }

    // 本段实际纳入的目标进程范围；这是筛选范围，不给弱 PID 报文补造进程实例身份。
    for (const auto& target : read.checkpoint.targetWindows) {
        fields.section(QStringLiteral("监控的目标进程"))
            .field(QStringLiteral("PID"), QString::number(target.pid))
            .field(QStringLiteral("启动时间"), FileTimeLocalText(target.creationFileTime))
            .field(QStringLiteral("最初选择的目标"), YesNoSource(target.root), true)
            .field(QStringLiteral("加入时间"), FileTimeLocalText(target.startUtc))
            .field(QStringLiteral("结束时间"), target.endUtc ? FileTimeLocalText(target.endUtc) : QStringLiteral("尚未结束"), !target.endUtc);
        TechnicalFields windowTech; // 窗口技术信息。
        windowTech.add(QStringLiteral("启动时间 FILETIME"), QString::number(target.creationFileTime));
        windowTech.add(QStringLiteral("结束原因码"), QString::fromStdString(target.endReason));
        AppendTechnicalGroup(fields, windowTech);
    }

    // 数据包行：全段预览最多 256 条、每条 64 字节；指定序号时为该记录全部保存的字节。
    view.packets.reserve(read.records.size());
    for (const auto& record : read.records) {
        view.packets.push_back(BuildPacket(record));
    }
}
} // namespace

// 本端worker串行拥有正式文档，原生服务及归档器均由CaptureNetworkTraffic复用。
NetworkTrafficView RunNetworkTraffic(project::NetworkTrafficRequest request, const std::atomic_bool& cancelled)
{
    NetworkTrafficView view; // 回投给Qt的纯值，不持窗口。
    view.result.request = std::move(request);
    auto& result = view.result; // worker唯一可变结果。
    project::ProjectDocument document; // 正式项目目录锁覆盖整个采集和提交过程。
    result.opened = document.Open(result.request.projectPath, result.request.capture ?
        project::ProjectAccess::ReadWrite : project::ProjectAccess::ReadOnly);
    if (result.opened) {
        result.projectId = document.Info()->projectId;
        if (result.request.capture) {
            result.request.plan.bootId = project::ReadNetworkTrafficBootId();
            result.receipt = project::CaptureNetworkTraffic(document, result.request.plan, cancelled);
            if (result.receipt.checkpoint.ordinal) {
                result.read = project::ReadNetworkTraffic(document, result.request.plan.sampleId,
                    result.receipt.checkpoint.ordinal);
            }
        } else {
            result.read = project::ReadNetworkTraffic(document, result.request.plan.sampleId,
                result.request.ordinal, result.request.recordSequence);
        }
    }
    Present(view);
    return view;
}

// 后台只读打开项目，按页列出全部采样并按创建时间从新到旧排序。
NetworkSampleList ReadNetworkSamples(const std::wstring& projectPath)
{
    NetworkSampleList list; // 返回给界面的纯值。
    project::ProjectDocument document; // 只读租约，函数返回即释放。
    list.status = document.Open(projectPath, project::ProjectAccess::ReadOnly);
    if (!list.status) {
        return list;
    }
    std::uint64_t start = 0; // 当前页起点。
    while (start < project::kProjectSampleLimit) {
        std::vector<project::SampleInfo> page; // 本页采样。
        list.status = document.ListSamples(start, project::kProjectCatalogPageSize, page);
        if (!list.status) {
            return list;
        }
        for (const auto& sample : page) {
            list.samples.push_back({sample.sampleId, QString::fromStdString(sample.title), sample.createdUtc});
        }
        if (page.size() < project::kProjectCatalogPageSize) {
            break;
        }
        start += page.size();
    }
    std::sort(list.samples.begin(), list.samples.end(), [](const auto& left, const auto& right) {
        return left.createdUtc > right.createdUtc;
    });
    return list;
}

} // namespace ks::behavior_analysis
