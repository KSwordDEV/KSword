#include "NetworkTrafficCommand.h"
#include "NetworkSummaryCommand.h"

#include <WinSock2.h>
#include <WS2tcpip.h>

#include "../../CommandRegistry.h"
#include "../../MonitorFilterFile.h"
#include "../../../shared/usermode/backend/monitor/TrafficFilter.h"
#include "../Project/NetworkTrafficCapture.h"
#include "../Project/NetworkTrafficRead.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../Rules/SandboxEventProjection.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
namespace rules = project::Rules;

// 规则文档保留完整名称、依据与来源；只转编码，不在命令层改写推断。
Json RuleDocument(const Ksword::Evidence::JsonValue& value)
{
    return Json{ks::str::Utf8ToUtf16(Ksword::Evidence::WriteJson(value)), L"rule-document"};
}

// 配置读取与匹配入口在原头文件中共享给 Qt/Light，不链接 CLI 命令或复制解析逻辑。
using filter_detail::TrafficFilters;
using filter_detail::TrafficMatches;

// CLI UUID 使用 ASCII，异常输入不能在宽窄转换中被静默丢弃或替换。
std::string Uuid(const std::wstring& value)
{
    std::string text;
    for (const auto ch : value) {
        if (ch > 127) throw std::invalid_argument("Expected an ASCII UUID");
        text.push_back(static_cast<char>(ch));
    }
    if (!storage::IsUuid(text)) throw std::invalid_argument("Expected a UUID");
    return text;
}

// 统一返回项目错误，保留原生错误码及具体责任阶段。
Json Issue(const project::ProjectResult& status)
{
    if (status) return {};
    return Json::object({{L"error", Json::string(storage::WideAscii(project::ProjectErrorName(status.error)))},
        {L"detail", Json::string(storage::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}});
}

// 将已校验的归档网络序地址输出为可阅读的端点，端口保持有值零与缺失的区别。
Json Endpoint(const archive::NetworkEndpointMetadata& endpoint, archive::NetworkFamily family)
{
    char address[INET6_ADDRSTRLEN]{};
    const auto native = family == archive::NetworkFamily::IPv4 ? AF_INET : AF_INET6;
    const auto* text = InetNtopA(native, endpoint.address.data(), address, sizeof(address));
    return Json::object({{L"address", text ? Json::string(storage::WideAscii(address)) : Json{}},
        {L"port", endpoint.port ? Json::number(*endpoint.port) : Json{}}});
}

// 来源标签来自新归档字段；缺字段的历史档继续使用原有强实例语义。
std::wstring Attribution(archive::NetworkFlowMetadata::ProcessAttribution value)
{
    using enum archive::NetworkFlowMetadata::ProcessAttribution;
    switch (value) {
    case EndpointTableHint: return L"endpoint-table-hint";
    case NativePidHint: return L"native-pid-hint";
    case VerifiedInstance: return L"verified-instance";
    }
    return L"unknown";
}

// 输入记录的实际采集层，输出稳定机器值；不根据TCP端口推测HTTPS明文或应用层负载。
const wchar_t* CaptureLayer(archive::NetworkCaptureLayer layer)
{
    switch (layer)
    {
    case archive::NetworkCaptureLayer::FlowMetadata:
        return L"flow-metadata";
    case archive::NetworkCaptureLayer::TransportPayload:
        return L"transport-payload";
    case archive::NetworkCaptureLayer::IpPacket:
        return L"ip-packet";
    case archive::NetworkCaptureLayer::LinkFrame:
        return L"link-frame";
    }
    return L"unknown";
}

// 输入原归档字节状态，输出与桌面详情相同的口径；captured不自动等于complete。
const wchar_t* PayloadState(archive::NetworkPayloadState state)
{
    switch (state)
    {
    case archive::NetworkPayloadState::MetadataOnly:
        return L"metadata-only";
    case archive::NetworkPayloadState::NoPayload:
        return L"no-payload";
    case archive::NetworkPayloadState::Complete:
        return L"complete";
    case archive::NetworkPayloadState::Truncated:
        return L"truncated";
    case archive::NetworkPayloadState::Captured:
        return L"captured";
    }
    return L"unknown";
}

// 将同一段保存的实例窗口原样返回CLI；输入为已核验快照，输出不授予实时控制或逐包强归属。
Json TargetWindows(const std::vector<project::ProjectNetworkTargetWindow>& windows)
{
    std::vector<Json> result; // 与当前网络段一致的采集范围，旧档没有窗口时保持空数组。
    result.reserve(windows.size());
    for (const auto& window : windows)
    {
        result.push_back(Json::object({{L"pid", Json::number(window.pid)},
            {L"creationFileTime", Json::count(window.creationFileTime)},
            {L"startUtc", Json::count(window.startUtc)},
            {L"endUtc", window.endUtc ? Json::count(window.endUtc) : Json{}},
            {L"root", Json::boolean(window.root)},
            {L"endReason", Json::string(storage::WideAscii(window.endReason))},
            {L"processImage", RuleDocument(Ksword::Evidence::CapturedProcessImageDocument(window.processImage))}}));
    }
    return Json::array(result);
}

// 已存在 sample 是唯一结果归属；显式来源选择没有 R0/R3 失败后的隐式切换。
Result Capture(const Args& args, const std::string& bootId)
{
    project::NetworkTrafficCapturePlan plan;
    plan.sampleId = Uuid(args.require(L"--sample"));
    plan.bootId = bootId;
    plan.pid = args.u32(L"--pid");
    plan.creationFileTime = args.integer(L"--create-time");
    plan.durationMs = args.u32(L"--duration-ms");
    if (args.has(L"--filter-file")) {
        auto groups = TrafficFilters(args.require(L"--filter-file")); // 只拒收本轮归档，不改变系统抓包策略。
        plan.acceptPacket = [groups = std::move(groups)](const auto& packet) { return TrafficMatches(packet, groups); };
    }
    const auto source = args.get(L"--source", L"raw-socket"); // 用户明确选择的采集能力。
    if (source == L"raw-socket") plan.backend = project::NetworkTrafficBackend::RawSocket;
    else if (source == L"existing-wfp") plan.backend = project::NetworkTrafficBackend::ExistingWfp;
    else throw std::invalid_argument("Use --source raw-socket or existing-wfp");
    if (!plan.pid || !plan.creationFileTime || plan.durationMs < 100 || plan.durationMs > 60000) {
        throw std::invalid_argument("Expected a PID, creation FILETIME and duration of 100..60000 ms");
    }
    project::ProjectDocument document; // 同一项目的写租约覆盖采集和检查点发布全过程。
    const auto opened = document.Open(args.require(L"--project"), project::ProjectAccess::ReadWrite);
    if (!opened) return {3, Json::object({{L"projectError", Issue(opened)}}), {}};
    const Cancellation cancellation;
    const auto receipt = project::CaptureNetworkTraffic(document, plan, *cancellation.token);
    std::vector<Json> diagnostics; // 原始服务 UTF-8 状态转为 CLI Unicode，避免 ASCII 扩展损坏中文。
    for (const auto& message : receipt.diagnostics) {
        const auto count = MultiByteToWideChar(CP_UTF8, 0, message.data(), static_cast<int>(message.size()), nullptr, 0);
        std::wstring text(count > 0 ? static_cast<std::size_t>(count) : 0, L'\0');
        if (count > 0) MultiByteToWideChar(CP_UTF8, 0, message.data(), static_cast<int>(message.size()), text.data(), count);
        diagnostics.push_back(Json::string(text));
    }
    // 零包只证明本次没有观察到流量，不能用来源Ready和正常计时结束报告抓包能力通过。
    // 即使有有效正文，覆盖率仍独立保留unknown；退出0只表示本次归档及生命周期完成。
    const int code = !receipt.status ? 3 : !receipt.sourceReady ? 5 :
        receipt.HasCapturedTraffic() && receipt.reason == "duration-elapsed" && receipt.cleanupConfirmed &&
            !receipt.queueDropped && !receipt.sourceGap && !receipt.unsupportedPackets ? 0 : 6;
    return {code, Json::object({
        {L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(plan.sampleId))}, {L"stream", Json::string(L"raw-network")},
        {L"checkpointDirectory", Json::string(L"checkpoints-network")},
        {L"source", Json::string(source)}, {L"captureLayer", Json::string(L"ip-packet")},
        {L"captureCoverage", Json::string(L"unknown")}, {L"sourceReady", Json::boolean(receipt.sourceReady)},
        {L"trafficObserved", Json::boolean(receipt.HasCapturedTraffic())},
        {L"sourceLossUnquantified", Json::boolean(true)},
        {L"requestedPid", Json::number(plan.pid)}, {L"requestedCreationFileTime", Json::count(plan.creationFileTime)},
        {L"targetWindows", TargetWindows(receipt.targets)},
        {L"processAttribution", Json::string(source == L"raw-socket" ? L"endpoint-table-hint" : L"per-record-pid-hint")},
        {L"reason", Json::string(storage::WideAscii(receipt.reason))},
        {L"ordinal", Json::count(receipt.checkpoint.ordinal)}, {L"endOffset", Json::count(receipt.checkpoint.endOffset)},
        {L"lastSequence", Json::count(receipt.checkpoint.lastSequence)},
        {L"sha256", Json::string(storage::WideAscii(receipt.checkpoint.sha256))},
        {L"packetCount", Json::count(receipt.packets)}, {L"capturedLength", Json::count(receipt.capturedBytes)},
        {L"preFilteredPackets", Json::count(receipt.preFilteredPackets)},
        {L"queueDropped", Json::count(receipt.queueDropped)}, {L"sourceCursorGap", Json::count(receipt.sourceGap)},
        {L"unsupportedPackets", Json::count(receipt.unsupportedPackets)},
        {L"cleanupConfirmed", Json::boolean(receipt.cleanupConfirmed)}, {L"projectError", Issue(receipt.status)},
        {L"sourceDiagnostics", Json::array(diagnostics)}}), {}};
}

// 只读原 sample 已发布的网络段。可选精确序号返回完整内联字节，默认给有界预览。
Result Read(const Args& args)
{
    const auto sampleId = Uuid(args.require(L"--sample"));
    const auto ordinal = args.integer(L"--ordinal");
    const auto selected = args.integer(L"--record-sequence");
    const auto groups = args.has(L"--filter-file") ? TrafficFilters(args.require(L"--filter-file")) :
        std::vector<ks::r3::monitor::TrafficFilterGroup>{}; // 回放仅隐藏输出，原档保持原样。
    project::ProjectDocument document;
    if (const auto opened = document.Open(args.require(L"--project")); !opened) {
        return {3, Json::object({{L"projectError", Issue(opened)}}), {}};
    }
    project::ProjectNetworkCheckpoint checkpoint; // 查询先核验网络检查点，不读取未发布尾部。
    const auto database = rules::LoadApiPresetDatabase(); // 有界读取期间冻结一份规则，加载失败仍保留原报文。
    std::vector<Json> rows;
    std::vector<archive::NetworkStoredFlowPreview> decoded; // 先核验整段，再用同段目标窗口补已采名称。
    const auto status = project::ReadNetworkEvidence(document, sampleId, ordinal, checkpoint,
        [&](const auto&, const auto& flows, std::span<const archive::RecordView> records) {
            for (std::size_t index = 0; index < flows.size(); ++index) {
                const auto& row = flows[index];
                if (selected && row.recordSequence != selected) continue;
                if (decoded.size() == archive::kNetworkQueueCapacity) break;
                const auto projected = archive::ProjectNetworkFlowRecord(
                    {archive::StreamKind::Raw, ordinal, storage::UuidBytes(document.Info()->projectId),
                        storage::UuidBytes(sampleId)}, records[index]);
                if (!projected) continue;
                const auto& flow = row.observation;
                ks::network::PacketRecord packet; // 按归档方向恢复原配置中的 local/remote 语义。
                packet.processId = flow.processId;
                const bool outbound = flow.direction == archive::NetworkDirection::Outbound;
                char sourceAddress[INET6_ADDRSTRLEN]{}, destinationAddress[INET6_ADDRSTRLEN]{};
                const auto family = flow.family == archive::NetworkFamily::IPv4 ? AF_INET : AF_INET6;
                InetNtopA(family, flow.sourceField.address.data(), sourceAddress, sizeof(sourceAddress));
                InetNtopA(family, flow.destinationField.address.data(), destinationAddress, sizeof(destinationAddress));
                packet.localAddress = outbound ? sourceAddress : destinationAddress;
                packet.remoteAddress = outbound ? destinationAddress : sourceAddress;
                packet.localPort = (outbound ? flow.sourceField.port : flow.destinationField.port).value_or(0);
                packet.remotePort = (outbound ? flow.destinationField.port : flow.sourceField.port).value_or(0);
                packet.totalPacketSize = static_cast<std::uint32_t>(flow.observedBytes.value_or(row.capture.producerCapturedLength));
                if (!TrafficMatches(packet, groups)) continue;
                archive::NetworkStoredFlowPreview preview;
                preview.flow = row;
                const auto count = selected ? projected->inlineBytes.size() :
                    (std::min)(projected->inlineBytes.size(), std::size_t{64});
                preview.bytes.assign(projected->inlineBytes.begin(), projected->inlineBytes.begin() + count);
                decoded.push_back(std::move(preview));
            }
        });
    if (!status) return {3, Json::object({{L"projectError", Issue(status)}}), {}};
    for (const auto& preview : decoded) {
                const auto& row = preview.flow;
                const auto& flow = row.observation;
                const auto image = project::ReadNetworkProcessImage(checkpoint, flow);
                const auto ruleInput = rules::ProjectSandboxNetworkEvent(flow, row.capture); // 当前包真实元字段，不从字节猜协议。
                const auto analysis = rules::AnalyzeSandboxOriginalEvent(database, ruleInput.View());
                rows.push_back(Json::object({{L"recordSequence", Json::count(row.recordSequence)},
                    {L"recordOffset", Json::count(row.recordOffset)}, {L"pid", Json::number(flow.processId)},
                    {L"processName", image ? Json::string(ks::str::Utf8ToUtf16(image->name)) : Json{}},
                    {L"processNameStatus", Json::string(image ? L"recorded-target-window" : L"not-collected")},
                    {L"processImage", RuleDocument(Ksword::Evidence::CapturedProcessImageDocument(image))},
                    {L"processAttribution", Json::string(Attribution(flow.processAttribution))},
                    {L"creationFileTime", flow.processCreatedUtc100ns ? Json::count(flow.processCreatedUtc100ns) : Json{}},
                    {L"direction", Json::string(flow.direction == archive::NetworkDirection::Outbound ? L"outbound" : L"inbound")},
                    {L"protocol", Json::string(flow.transport == archive::NetworkTransport::Tcp ? L"TCP" : L"UDP")},
                    {L"sourceEndpoint", Endpoint(flow.sourceField, flow.family)},
                    {L"destinationEndpoint", Endpoint(flow.destinationField, flow.family)},
                    {L"sourceFileTime", Json::count(flow.sourceTimestamp)},
                    {L"producerSequence", flow.producerSequence ? Json::count(*flow.producerSequence) : Json{}},
                    {L"packetSourceFlags", flow.packetSourceFlags ? Json::number(*flow.packetSourceFlags) : Json{}},
                    {L"capturedLength", Json::number(row.capture.capturedLength)},
                    {L"captureLayer", Json::string(CaptureLayer(row.capture.layer))},
                    {L"payloadState", Json::string(PayloadState(row.capture.state))},
                    {L"producerCapturedLength", Json::count(row.capture.producerCapturedLength)},
                    {L"sourceTruncated", Json::boolean(row.capture.sourceTruncated)},
                    {L"originalLength", row.capture.originalLength ? Json::count(*row.capture.originalLength) : Json{}},
                    {L"truncated", Json::boolean(row.capture.sourceTruncated || row.capture.state == archive::NetworkPayloadState::Truncated)},
                    {L"bytes", Json::bytes(preview.bytes, selected ? archive::kNetworkMaxInlineBytes : 64)},
                    {L"behaviors", RuleDocument(rules::ApiPresetBehaviorsDocument(analysis.behaviors))},
                    {L"ruleDiagnostics", RuleDocument(analysis.diagnostics)}}));
    }
    return {selected && rows.empty() ? 5 : 0, Json::object({
        {L"rulePresetSet", Json::string(ks::str::Utf8ToUtf16(database.presetSet))},
        {L"ruleSourceSha256", Json::string(ks::str::Utf8ToUtf16(database.sourceSha256))},
        {L"ruleConfigError", database.error.empty() ? Json{} : Json::string(ks::str::Utf8ToUtf16(database.error))},
        {L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sampleId))}, {L"stream", Json::string(L"raw-network")},
        {L"ordinal", Json::count(checkpoint.ordinal)}, {L"checkpointVerified", Json::boolean(true)},
        {L"sha256", Json::string(storage::WideAscii(checkpoint.sha256))},
        {L"sourceId", Json::string(storage::WideAscii(checkpoint.source.sourceId))},
        {L"sourceClockId", Json::string(storage::WideAscii(checkpoint.source.clockId))},
        {L"sourceTimeDomain", Json::string(checkpoint.source.clockDomain == archive::NetworkTimeDomain::FileTime ? L"filetime" : L"qpc")},
        {L"requestedPid", Json::number(checkpoint.requestedPid)},
        {L"requestedCreationFileTime", Json::count(checkpoint.requestedCreation)},
        {L"targetWindows", TargetWindows(checkpoint.targetWindows)},
        // 只返回已核验的可选历史范围；旧档缺失保持null，不补当前对象或零统计。
        {L"targetScopeSnapshot", checkpoint.scope ? RuleDocument(checkpoint.scope->snapshot.Json()) : Json{}},
        {L"scopeFiltered", checkpoint.scope ? Json::count(checkpoint.scope->filtered) : Json{}},
        {L"scopeUnknown", checkpoint.scope ? Json::count(checkpoint.scope->unknown) : Json{}},
        {L"scopeRejected", checkpoint.scope ? Json::count(checkpoint.scope->filtered + checkpoint.scope->unknown) : Json{}},
        {L"scopeTimeResolution100ns", checkpoint.scope ? Json::number(checkpoint.scope->resolution100ns) : Json{}},
        {L"loss", Json::object({{L"queueDropped", Json::count(checkpoint.loss.queueDropped)},
            {L"sourceLost", Json::count(checkpoint.loss.sourceLost)},
            {L"sourceLossUnquantified", Json::boolean(checkpoint.loss.sourceLossUnquantified)},
            {L"queueCounterSaturated", Json::boolean(checkpoint.loss.queueCounterSaturated)},
            {L"sourceCounterSaturated", Json::boolean(checkpoint.loss.sourceCounterSaturated)}})},
        {L"stopReason", Json::string(storage::WideAscii(checkpoint.stopReason))}, {L"records", Json::array(rows)}}), {}};
}
// 输入冻结的原段及精确记录，只导出已核验的归档字节，不读取活动目标。
Result Export(const Args& args)
{
    const auto sampleId = Uuid(args.require(L"--sample")); // 原采样身份。
    const auto ordinal = args.integer(L"--ordinal"); // 网络流段号。
    const auto sequence = args.integer(L"--record-sequence"); // 原记录序号。
    const auto format = args.require(L"--format"); // 显式文件格式。
    if (!ordinal || !sequence || (format != L"pcap" && format != L"jsonl")) {
        throw std::invalid_argument("--ordinal and --record-sequence must be nonzero; --format must be pcap or jsonl");
    }
    project::ProjectDocument document; // 读侧租约固定到本次编码结束。
    if (const auto status = document.Open(args.require(L"--project")); !status) {
        return {3, Json::object({{L"projectError", Issue(status)}}), {}};
    }
    const auto encoded = project::BuildNetworkTrafficExport(document, sampleId, ordinal, sequence,
        format == L"pcap" ? project::NetworkTrafficExportFormat::Pcap : project::NetworkTrafficExportFormat::JsonLines);
    if (!encoded.status) {
        return {3, Json::object({{L"projectError", Issue(encoded.status)}}), {}};
    }

    // 复用既有导出文件边界；CREATE_NEW拒绝覆盖已有用户文件。
    const auto destination = std::filesystem::absolute(args.require(L"--output")); // 实际输出路径。
    storage::Directory parent; // 固定父目录身份。
    storage::Handle file; // 本次创建的新文件。
    auto status = storage::OpenRoot(destination.parent_path().wstring(), false, true, parent);
    if (status) {
        status = storage::OpenFile(parent, destination.filename().wstring(), GENERIC_READ | GENERIC_WRITE,
            0, CREATE_NEW, file);
    }
    if (status) {
        DWORD written = 0; // 单记录有界正文的真实写入长度。
        if (!WriteFile(file.get(), encoded.bytes.data(), static_cast<DWORD>(encoded.bytes.size()), &written, nullptr) ||
            written != encoded.bytes.size()) {
            const auto error = GetLastError(); // 保留原写入错误，短写使用WRITE_FAULT。
            status = storage::WinFailure("networkExportWrite", error ? error : ERROR_WRITE_FAULT);
        } else if (!FlushFileBuffers(file.get())) {
            status = storage::WinFailure("networkExportFlush", GetLastError());
        }
    }
    std::string hash; // 输出文件摘要，与来源段摘要独立。
    if (status) {
        status = storage::HashArchivePrefix(file.get(), encoded.bytes.size(), hash);
    }
    if (!status) {
        return {3, Json::object({{L"projectError", Issue(status)},
            {L"output", Json::string(destination.wstring())}}), {}};
    }

    // 成功仅说明所选原记录已保存，保留原截断、弱归属与损失口径。
    const auto& checkpoint = encoded.read.checkpoint; // 本次使用的原检查点。
    const auto& row = encoded.read.records.front(); // 已核验的唯一记录。
    return {0, Json::object({
        {L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sampleId))}, {L"stream", Json::string(L"raw-network")},
        {L"ordinal", Json::count(ordinal)}, {L"recordSequence", Json::count(sequence)},
        {L"recordOffset", Json::count(row.flow.recordOffset)}, {L"checkpointVerified", Json::boolean(true)},
        {L"sourceSha256", Json::string(storage::WideAscii(checkpoint.sha256))},
        {L"sourceId", Json::string(storage::WideAscii(checkpoint.source.sourceId))},
        {L"sourceClockId", Json::string(storage::WideAscii(checkpoint.source.clockId))},
        {L"sourceTimeDomain", Json::string(checkpoint.source.clockDomain == archive::NetworkTimeDomain::FileTime ? L"filetime" : L"qpc")},
        {L"capturedLength", Json::count(row.bytes.size())},
        {L"sourceTruncated", Json::boolean(row.flow.capture.sourceTruncated)},
        {L"processAttribution", Json::string(Attribution(row.flow.observation.processAttribution))},
        {L"loss", Json::object({{L"queueDropped", Json::count(checkpoint.loss.queueDropped)},
            {L"sourceLost", Json::count(checkpoint.loss.sourceLost)},
            {L"sourceLossUnquantified", Json::boolean(checkpoint.loss.sourceLossUnquantified)}})},
        {L"format", Json::string(format)}, {L"output", Json::string(destination.wstring())},
        {L"writtenBytes", Json::count(encoded.bytes.size())}, {L"sha256", Json::string(storage::WideAscii(hash))}}), {}};
}
} // namespace

// 由既有 RegisterNetworkCaptureCommand 接入正式命令目录和 help，不触碰旧主入口文件。
void RegisterNetworkTrafficCommands(std::function<std::string()> bootId)
{
    // 每个入口进入同一正式命令目录，内置 help 由 Command 元数据自动生成。
    for (const auto* action : {L"query", L"validate", L"import", L"export"}) {
        const std::wstring operation(action); // 回调拥有当前操作名。
        Command config;
        config.path = L"analyze network-filter " + operation;
        config.syntax = L"KswordCLI.exe " + config.path + L" [--path PATH]" +
            (operation == L"import" ? L" --input PATH" : operation == L"export" ? L" --output PATH" : L"") + L" [--json]";
        config.summary = L"Read, validate or copy the Qt wireshark.cfg traffic filter configuration.";
        config.options = L"--path defaults to config/wireshark.cfg beside CLI. import requires --input; export requires --output.";
        config.notes = L"Uses the existing traffic-page parser and compiler. Import validates before replacement. Export retains original bytes. --filter-file on network-traffic rejects before archival; on network-read it only hides output. No system filtering or disconnect operation.";
        config.run = [operation](const Args& args) {
            const auto path = monitorFilterPath(args, L"wireshark.cfg"); // 共同配置文件落点。
            const auto source = operation == L"import" ? std::filesystem::absolute(args.require(L"--input")) : path;
            std::string original; // 同一读取快照校验成功后才发布。
            TrafficFilters(source, &original);
            if (operation == L"import") writeMonitorFilterFile(path, original);
            if (operation == L"export") writeMonitorFilterFile(std::filesystem::absolute(args.require(L"--output")), original);
            return Result{0, Json::object({{L"path", Json::string(path.wstring())}, {L"valid", Json::boolean(true)},
                {L"configuration", operation == L"query" ? monitorFilterDocument(original) : Json{}}}), {}};
        };
        addCommand(std::move(config));
    }
    Command capture;
    capture.path = L"analyze network-traffic";
    capture.syntax = L"KswordCLI.exe analyze network-traffic --project PATH --sample UUID --pid PID --create-time FILETIME --duration-ms MS [--source raw-socket|existing-wfp] [--filter-file PATH] [--json]";
    capture.summary = L"Capture real IP packet bytes into an existing BehaviorAnalysis sample using the Network traffic monitor backend.";
    capture.options = L"The sample must already exist. Duration: 100..60000 ms. Source defaults to raw-socket; existing-wfp reads an already enabled WFP ring.";
    capture.options += L" --filter-file imports Qt wireshark.cfg and rejects unmatched packets before archival, without changing the source or system policy.";
    capture.notes = L"Raw sockets observe interfaces and filter PID hints after capture; loopback visibility is not guaranteed. sourceReady means initialization only. trafficObserved requires committed packet bytes; no observed bytes returns partial-result exit 6 and does not prove the target had no traffic. Exit 0 requires observed bytes and normal completion, not complete coverage. PID hints are not verified event-time process instances. Requires capture permissions. WFP is read-only and never enables, disables or resets global capture. Coverage is unknown; HTTPS decryption is deferred. Output: raw-network plus checkpoints-network; read with analyze network-read.";
    capture.run = [bootId = std::move(bootId)](const Args& args) { return Capture(args, bootId()); };
    addCommand(std::move(capture));
    Command read;
    read.path = L"analyze network-read";
    read.syntax = L"KswordCLI.exe analyze network-read --project PATH --sample UUID --ordinal N [--record-sequence N] [--filter-file PATH] [--json]";
    read.summary = L"Verify and read a committed sample-local network segment and its captured bytes.";
    read.options = L"Select a committed network ordinal. Optional --record-sequence returns all retained bytes for one exact record; otherwise each record has a 64-byte preview.";
    read.options += L" --filter-file applies the same Qt traffic filter only to returned rows; it never removes archived packets.";
    read.notes = L"Read-only. Verifies sample identity, checkpoint SHA-256, framing, network bodies and adjacent checkpoint chain. targetWindows preserves the registered process identities, capture intervals and optional processImage from this checkpoint. Records expose processName/processImage only for a unique matching recorded instance/window; old archives remain not-collected. This does not upgrade packet PID hints to verified event-time instances. Source declarations and weak PID attribution remain explicit.";
    read.notes += L" Optional targetScopeSnapshot is checked against each original flow timestamp and PID using the archived time resolution; thread-only authorization cannot supply a missing network TID. scopeFiltered and scopeUnknown stay separate from source loss. Older checkpoints omit these values.";
    read.notes += L" Each record preserves captureLayer, payloadState, producerCapturedLength and sourceTruncated separately from retained bytes. IP packet bytes are not application payload or decrypted HTTPS. sourceTimeDomain and sourceClockId describe the original timestamp scale.";
    read.notes += L" Returned rows evaluate original behavior rules against same-record flow metadata. behaviors contains all known-true matches; ruleDiagnostics preserves Unknown, unsupported declarations and budgets. ruleConfigError leaves raw packet readback available.";
    read.run = Read;
    addCommand(std::move(read));

    Command exportPacket; // 正式命令元数据同时接入内置help。
    exportPacket.path = L"analyze network-export";
    exportPacket.syntax = L"KswordCLI.exe analyze network-export --project PATH --sample UUID --ordinal N --record-sequence N --format pcap|jsonl --output PATH [--json]";
    exportPacket.summary = L"Export one verified historical network record as PCAP or packet JSONL.";
    exportPacket.options = L"Requires exact nonzero ordinal and record sequence. Output must be a new file in an existing directory.";
    exportPacket.notes = L"Exports all retained bytes after full segment verification. PCAP 2.4 DLT_RAW requires IP packet bytes and an archived FILETIME convertible to Unix time. Other layers or uncalibrated QPC return an error. JSONL retains original clock, attribution, capture state, loss and archive coordinates. Truncated capture stays truncated; missing bytes are not reconstructed. Existing output files are never replaced. No live PID access or network policy changes.";
    exportPacket.run = Export;
    addCommand(std::move(exportPacket));
    RegisterNetworkSummaryCommands(); // 同一组离线网络命令：会话汇总与整段抓包导出。
}

} // namespace ks::cli::behavior_analysis
