#include "StoredEvidence.h"
#include "RecordedProcessNames.h"

#include "../../Core/Win32Lean.h"
#include "../../Ui/TimeFormat.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresetFields.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/usermode/backend/monitor/EtwSessionController.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cwchar>
#include <deque>
#include <iterator>
#include <string_view>
#include <objbase.h>

namespace Ksword::Features::BehaviorAnalysis {

ks::r3::monitor::EtwEvent EtwHeaderProjection(const Ksword::Evidence::ArchivedEtwObservation& source) {
    ks::r3::monitor::EtwEvent row; // 与原匹配器共用的值式行；未知字段不补零。
    row.providerText = L"{" + std::wstring(source.providerId.begin(), source.providerId.end()) + L"}";
    row.timestamp = source.fileTime;
    row.processId = source.headerPid;
    row.threadId = source.headerTid;
    row.eventId = source.eventId;
    row.version = source.version;
    row.opcode = source.opcode;
    row.filterFields = {{"provider_guid", row.providerText}, {"event_id", std::to_wstring(row.eventId)},
        {"header_pid", std::to_wstring(row.processId)}, {"header_tid", std::to_wstring(row.threadId)},
        {"opcode", std::to_wstring(row.opcode)}, {"timestamp", std::to_wstring(row.timestamp)}};
    // Provider名称只由原固定目录提供，不查询当前进程或解析预览字符串。
    static const auto defaults = ks::r3::monitor::EtwFilterModel{}.state();
    GUID provider{}; // 规范归档身份对应的原生Provider。
    if (SUCCEEDED(::CLSIDFromString(row.providerText.c_str(), &provider))) {
        for (const auto& preset : defaults.providers) {
            if (::IsEqualGUID(provider, preset.providerGuid)) {
                row.filterFields["provider_name"] = preset.name;
                break;
            }
        }
    }
    return row;
}

std::shared_ptr<const ks::r3::monitor::EtwEvent> DecodeMonitorArchivedEtw(
    const Ksword::Evidence::ArchivedEtwObservation& observation,
    const Ksword::Evidence::JsonValue& metadata, std::span<const std::uint8_t> payload) {
    static const auto defaults = ks::r3::monitor::EtwFilterModel{}.state(); // 复用原Provider目录。
    auto replay = ks::r3::monitor::ReplayArchivedEtwRecord(metadata, payload, defaults); // 三端共用严格元字段恢复。
    if (!replay)
    {
        return {}; // 坏元字段不降级成可能命中业务条件的伪造记录。
    }
    (void)observation; // 上层保留的基础观察仍用于原表坐标，解码只消费完整metadata。
    return std::make_shared<const ks::r3::monitor::EtwEvent>(std::move(replay->event));
}

namespace {

using Bytes = std::span<const std::uint8_t>;
using namespace Ksword::Evidence;
namespace Archive = ks::cli::behavior_analysis::archive;

constexpr std::size_t kSegmentHeaderBytes = 96;
constexpr std::size_t kBlockHeaderBytes = 80;
constexpr std::size_t kRecordHeaderBytes = 32;
constexpr std::size_t kEventCoreBytes = 128;
constexpr std::size_t kJsonPreviewBytes = 4096;
constexpr std::size_t kHexPreviewBytes = 128;

std::uint64_t Little(Bytes bytes, std::size_t offset, unsigned width) {
    std::uint64_t value = 0;
    for (unsigned index = 0; index < width; ++index) {
        value |= static_cast<std::uint64_t>(bytes[offset + index]) << (8 * index);
    }
    return value;
}

bool StartsWith(Bytes bytes, std::string_view text) {
    return std::equal(text.begin(), text.end(), bytes.begin());
}

std::uint32_t Crc32c(Bytes bytes) {
    static constexpr auto table = [] {
        std::array<std::uint32_t, 256> values{};
        for (std::size_t index = 0; index < values.size(); ++index) {
            auto value = static_cast<std::uint32_t>(index);
            for (unsigned bit = 0; bit < 8; ++bit) {
                value = (value >> 1) ^ ((value & 1) ? 0x82F63B78U : 0U);
            }
            values[index] = value;
        }
        return values;
    }();
    std::uint32_t crc = 0xffffffffU;
    for (const auto byte : bytes) crc = table[(crc ^ byte) & 0xffU] ^ (crc >> 8);
    return crc ^ 0xffffffffU;
}

std::string Uuid(Bytes bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) out += '-';
        out += digits[bytes[index] >> 4];
        out += digits[bytes[index] & 0xf];
    }
    return out;
}

// 把已通过 UTF-8 校验的正文转换成有界预览，保留原始 JSON 拼写。
void AppendJsonPreview(Bytes bytes, std::wstring& preview) {
    auto end = bytes.size(); // 显示的末端必须位于完整 UTF-8 字符边界。
    if (end > kJsonPreviewBytes) {
        end = kJsonPreviewBytes;
        while ((bytes[end] & 0xc0) == 0x80) {
            --end;
        }
    }
    const auto* data = reinterpret_cast<const char*>(bytes.data()); // 已验证的 UTF-8 字节。
    const auto length = static_cast<int>(end); // Win32 转码输入长度。
    const int units = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, length, nullptr, 0);
    std::wstring text(static_cast<std::size_t>(units), L'\0'); // 本次转码后的宽字符正文。
    ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, length, text.data(), units);
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == L'\n' && (i == 0 || text[i - 1] != L'\r')) {
            preview += L'\r';
        }
        preview += text[i];
    }
    if (end < bytes.size()) {
        preview += L"\r\n[JSON 预览截断]";
    }
}

bool ReadJsonObject(Bytes bytes, std::wstring* preview, EvidenceRecord* event = nullptr,
    JsonValue* metadata = nullptr) {
    const std::string_view input(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    JsonValue document;
    if (Archive::DecodeStoredJsonObject(input, &document) != Archive::BodyIssue::None) return false;
    if (event) {
        const auto headerId = [&](std::string_view key) -> std::optional<std::uint32_t> {
            const auto* field = document.find(key);
            if (!field) return {};
            const auto* type = field->find("type");
            const auto* state = field->find("state");
            const auto* value = field->find("value");
            std::string typeName, stateName;
            std::uint64_t number = 0;
            if (type && type->tryGetString(typeName) && typeName == "u32" &&
                state && state->tryGetString(stateName) && stateName == "known" &&
                value && (value->type() == JsonType::UInt || value->type() == JsonType::Int) &&
                value->tryGetU64(number) && number <= UINT32_MAX) return static_cast<std::uint32_t>(number);
            return {};
        };
        event->headerPid = headerId("source.headerPid");
        event->headerTid = headerId("source.headerTid");
    }
    if (metadata) {
        *metadata = std::move(document); // 将本次共享严格解析的同一正文交给 ETW 投影。
    }
    if (preview) {
        AppendJsonPreview(bytes, *preview);
    }
    return true;
}

std::wstring HexPreview(Bytes bytes) {
    static constexpr wchar_t digits[] = L"0123456789abcdef";
    const auto count = (std::min)(bytes.size(), kHexPreviewBytes);
    std::wstring result;
    for (const auto byte : bytes.first(count)) {
        if (!result.empty()) result += L' ';
        result += digits[byte >> 4];
        result += digits[byte & 0xf];
    }
    if (count == 0) result = L"（空）";
    if (count < bytes.size()) result += L" … [字节预览截断]";
    return result;
}

// 把已解封原包写入待发布行；分类可空，只有实际分类继续提供线索与关系字段。
void SetApiPacketPreview(EvidenceRecord& row, const ArchivedApiMonitorClue& clue, Bytes bytes) {
    row.apiName = ApiMonitorPacketText(clue.packet.apiName);
    row.apiDetailText = ApiMonitorPacketText(clue.packet.detailText);
    const auto* displayClue = clue.clue ? clue.clue : ClassifyApiMonitorCall(clue.packet); // 仅补展示，不改归档线索计数。
    if (displayClue) {
        row.apiClue = displayClue->api;
        row.apiFamily.assign(displayClue->family.begin(), displayClue->family.end());
    }
    row.apiFileTime100ns = clue.packet.timestamp100ns; // 与 CLI eventTime 使用同一原包字段。
    row.apiModule = ApiMonitorPacketText(clue.packet.moduleName); // 只保存已验证原包的身份字段，不扩大原包窗口。
    row.apiSourceSequence = clue.sourceSequence;
    row.headerPid = clue.packet.pid;
    row.headerTid = clue.packet.tid;
    row.apiReaderCreation100ns = clue.readerCreation; // 保留已采声明，实时动作还须匹配当前同sample原owner。
    row.processImage = clue.processImage;
    row.targetProcessImage = clue.targetProcessImage; // 保留共享reader的强目标身份，不自行解析或现场补采。
    row.memoryWriteReturn = ReadApiMonitorMemoryWriteReturn(clue.packet);
    auto evidence = Ksword::BehaviorAnalysis::Rules::ReadApiPresetEvidence(clue); // 同记录已采名称与原包一起进入规则。
    row.apiWriteMapping = std::move(evidence.writeMapping); // 沿原返回与完成长度核验后的尾记，不查询历史目标。
    row.behaviorObservation = std::move(evidence.behavior);
    row.sandboxObservation = std::move(evidence.sandbox);
    row.stackObservation = std::move(evidence.stack);
    row.stackNames = std::move(evidence.stackNames);
    row.apiTransfer = std::move(evidence.injection);
    if (row.apiTransfer) {
        row.apiTransferOutcome = Ksword::Evidence::ApiInjectionCallOutcome(clue.packet, *row.apiTransfer);
    }
    row.apiApc = std::move(evidence.apc); // 每种独立协议保留自己的有效位和原调用返回。
    row.apcOutcome = evidence.apcOutcome;
    row.apiContext = std::move(evidence.context);
    row.contextOutcome = evidence.contextOutcome;
    row.apiContextRestore = ReadApiContextRestoreFields(clue.packet); // 严格AACR1，不通过请求IP合成返回。
    row.apiCallbackEntry = ReadApiCallbackEntryHistory(clue.packet); // 唯一正式读侧，保存完整owning历史值。
    row.apiThreadResume = std::move(evidence.resume);
    row.threadResumeOutcome = evidence.resumeOutcome;
    row.apiProcessCreate = ReadApiProcessCreateFields(clue.packet); // 只用共享解码器解释同包身份。
    row.apiProcessCreateSucceeded = row.apiProcessCreate &&
        clue.packet.hookAddress != 0 && clue.packet.resultCode == 0; // 原创建结果，不回填后续Ready。
    row.apiNativeProcessCreate = std::move(evidence.nativeProcessCreate); // 同包严格ANPC1，绝不从APC1尾硬读。
    row.apiSectionMap = std::move(evidence.map);
    row.apiSectionMapReturn = std::move(evidence.mapReturn); // 保留同包实际offset，不投回旧文本协议。
    row.apiSectionMapPacket = std::move(evidence.mapPacket);
    row.sectionMapOutcome = evidence.mapOutcome;
    row.apiMemoryLifecycle = std::move(evidence.memory);
    if (row.apiMemoryLifecycle)
    {
        row.memorySourceSession = clue.packet.sessionIdentity; // 来源会话与目标强实例分开显示。
    }
    // 内联区是 Stored raw 负载的末尾。原包偏移相对于这条记录实际所属的段文件。
    const auto packetOffset = row.offset + kRecordHeaderBytes + row.payloadBytes - bytes.size();
    row.preview = L"FILETIME：" +
        std::to_wstring(clue.packet.timestamp100ns) + L"\r\n内联原包字节偏移：" + std::to_wstring(packetOffset) +
        L"    原包长度：" + std::to_wstring(bytes.size()) + L" B\r\n";
    // 使用协议字段名保留完整原参数文本与结果；错误码为零不等于调用成功。
    using V = JsonValue;
    const auto number = [](std::uint64_t value) { return V::makeString(std::to_string(value)); };
    const bool call = clue.packet.eventKind == static_cast<std::uint32_t>(ks::winapi_monitor::EventKind::ApiCall);
    const bool returned = call && clue.packet.snapshotIndex == ks::winapi_monitor::kApiCallReturnValueMarker &&
        clue.packet.resultKind != static_cast<std::uint32_t>(ks::winapi_monitor::EventResultKind::EntryOnly);
    const auto result = V::makeObject({
        {"eventKind", V::makeUInt(clue.packet.eventKind)},
        {"resultKind", V::makeUInt(clue.packet.resultKind)},
        {"resultCode", V::makeInt(clue.packet.resultCode)},
        {"returnValueBits", returned ? number(clue.packet.hookAddress) : V::makeNull()}});
    const auto resultJson = WriteJson(result);
    AppendJsonPreview(Bytes(reinterpret_cast<const std::uint8_t*>(resultJson.data()), resultJson.size()), row.apiResultText);
    // JSON 使用原始数值枚举及返回位，不猜测通用 API 的返回类型或实际效果。
    const auto utf8 = [](std::wstring_view text) {
        if (text.empty()) return std::string{};
        const auto count = static_cast<int>(text.size());
        const int size = ::WideCharToMultiByte(CP_UTF8, 0, text.data(), count, nullptr, 0, nullptr, nullptr);
        std::string value(static_cast<std::size_t>(size), '\0');
        ::WideCharToMultiByte(CP_UTF8, 0, text.data(), count, value.data(), size, nullptr, nullptr);
        return value;
    };
    const auto document = V::makeObject({
        {"moduleName", V::makeString(utf8(row.apiModule))},
        {"apiName", V::makeString(utf8(row.apiName))},
        {"detailText", V::makeString(utf8(row.apiDetailText))},
        {"pid", V::makeUInt(clue.packet.pid)}, {"tid", V::makeUInt(clue.packet.tid)},
        {"category", V::makeUInt(clue.packet.category)},
        {"apiId", V::makeUInt(clue.packet.apiId)}, {"hookKind", V::makeUInt(clue.packet.hookKind)},
        {"sessionIdentity", number(clue.packet.sessionIdentity)}, {"operationId", number(clue.packet.operationId)},
        {"result", result},
        {"duration100ns", call && clue.packet.snapshotCount == ks::winapi_monitor::kApiCallDurationMarker ?
            number(clue.packet.snapshotRevision) : V::makeNull()},
        {"classificationStatus", V::makeString(displayClue ? "classified" : "not-classified")},
        {"apiContextRestore", row.apiContextRestore ? ApiContextRestoreSourceDocument(*row.apiContextRestore) : V::makeNull()},
        {"apiCallbackEntry", row.apiCallbackEntry ? ApiCallbackEntrySourceDocument(*row.apiCallbackEntry) : V::makeNull()},
        {"apiNativeProcessCreate", row.apiNativeProcessCreate ? ApiNativeProcessCreateSourceDocument(*row.apiNativeProcessCreate) : V::makeNull()},
        {"apiProcessCreate", row.apiProcessCreate ? ApiProcessCreateSourceDocument(
            *row.apiProcessCreate, row.apiProcessCreateSucceeded) : V::makeNull()}});
    const auto packetJson = WriteJson(document, 2);
    AppendJsonPreview(Bytes(reinterpret_cast<const std::uint8_t*>(packetJson.data()), packetJson.size()), row.preview);
    row.preview += L"\r\n";
    // 新版包的已采字段在同一详情中单独显示，旧摘要不能把这些字段重新标成未知。
    if (row.apiProcessCreate || row.apiNativeProcessCreate)
    {
        row.preview += L"创建结果与进程信息见 API 详情；监控是否接入新进程、新进程是否执行未知。\r\n";
    }
    else if (row.apiThreadResume)
    {
        row.preview += L"恢复前 IP、目标线程与原挂起计数见 API 详情；线程之后是否执行需看执行记录。\r\n";
    }
    else if (row.apiMemoryLifecycle)
    {
        row.preview += L"只记录本次调用的请求与返回；释放的完整范围、之后是否执行需结合其它记录判断。\r\n";
    }
    else if (row.apiContext || row.apiSectionMap)
    {
        row.preview += L"请求与返回见 API 详情；是否生效、之后是否执行需看执行记录。\r\n";
    }
    else if (row.apiApc)
    {
        row.preview += L"APC 参数见 API 详情；APC 是否投递或执行需看执行记录。\r\n";
    }
    else if (row.apiTransfer)
    {
        row.preview += L"目标进程与写入范围见 API 详情；是否执行、与其它事件的关系未知。\r\n";
    }
    else if (clue.clue)
    {
        row.preview += L"目标进程、实际写入范围、是否执行及与其它事件的关系未知。\r\n";
    }
    row.preview += HexPreview(bytes);
}

// 将已核验的输入类型和序号写入原生详情，尾记声明只在旧导入段上显示。
void SetApiClueSourcePreview(EvidenceRecord& row, std::optional<ApiMonitorArchiveSource> source, bool importTail) {
    row.apiArchiveSource = source;
    std::wstring fields; // 详情首部与原包预览共用同一个可复制文本。
    if (importTail && source && *source != ApiMonitorArchiveSource::LegacyUnspecified) {
        const auto name = ApiMonitorArchiveSourceName(*source); // 与 CLI 共用的 ASCII 来源标识。
        fields = L"归档输入类型（尾记声明）：" + std::wstring(name.begin(), name.end()) + L"\r\n";
    }
    fields += source == ApiMonitorArchiveSource::CooperativePipe ? L"合作流水号（非 JSONL 行号）：" : L"源归档行号：";
    row.preview.insert(0, fields + std::to_wstring(row.apiSourceSequence) + L"\r\n");
}

// 普通原始行保留有界 JSON 与原包预览，不附加分类或关系。
std::wstring RawPreview(Bytes metadata, Bytes inlineData) {
    std::wstring preview = L"原始记录元数据（归档 JSON）\r\n";
    AppendJsonPreview(metadata, preview);
    preview += L"\r\n\r\n内联原始字节（" + std::to_wstring(inlineData.size()) + L" 字节）\r\n" + HexPreview(inlineData);
    return preview;
}

// 解码一个已通过封装检查的记录，并按需要构造独立预览。
std::string_view DecodeRecord(Bytes payload, EvidenceRecord& row, bool show, bool rawStream,
    const Archive::SegmentIdentity& identity, bool& apiImport, ApiMonitorClueReadback& api,
    bool& showRow, SegmentEvidence& out, bool legacyFirstRecord,
    Ksword::Evidence::ApiTransferCandidateWindow<EvidenceRecord>& transfers) {
    if (row.schemaVersion != 1 || (row.type != 3 && row.type != 4)) {
        if (apiImport) return "raw.apiImportRecord";
        if (show) row.preview = L"不透明负载（十六进制）\r\n" + HexPreview(payload);
        return {};
    }
    if (row.type == 3) {
        if (payload.size() < 4) return "raw.length";
        const auto jsonBytes = static_cast<std::size_t>(Little(payload, 0, 4));
        if (jsonBytes > payload.size() - 4) return "raw.length";
        JsonValue metadata; // 识别 API、ETW 和网络记录的原始元数据。
        const auto jsonData = payload.subspan(4, jsonBytes); // 已验证的归档 JSON 子范围。
        if (!ReadJsonObject(jsonData, nullptr, nullptr, rawStream ? &metadata : nullptr)) return "raw.json";
        const auto inlineData = payload.subspan(4 + jsonBytes); // 已由正文边界验证的内联数据。
        std::string kindName;
        if (rawStream) {
            if (const auto* kind = metadata.find("kind")) kind->tryGetString(kindName);
            // 已停用的历史来源不得降级为普通原始记录。
            if (kindName == "sysmon-retained-plan-v1" || kindName == "sysmon-event8-v2-observation" ||
                kindName == "sysmon-retained-end-v1") return kUnsupportedRawSource;
            // 这里只分派段首计划。任何回调行都不得由通用预览发布，独立段也不能替代采样绑定校验。
            if (kindName == "kswordark-callback-thread-create-plan-v1") {
                return legacyFirstRecord ? kCallbackProjectRequired : kCallbackProjectOnly;
            }
            if (kindName == "kswordark-callback-thread-create-observation-v1" ||
                kindName == "kswordark-callback-thread-create-end-v1") return "raw.callbackPlanMissing";
        }
        if (rawStream && kindName == Archive::kRawJsonDocumentPartKind) {
            if (!legacyFirstRecord) return "raw.documentProjectRequired";
            std::string documentKind;
            const auto* role = metadata.find("documentKind");
            if (!role || !role->tryGetString(documentKind)) return "raw.documentPart";
            if (documentKind == Ksword::BehaviorAnalysis::kApiFollowPlanKind) {
                out.apiFollowRequiresCheckpoint = true;
            } else if (documentKind == "etw-capture-plan-v1") {
                out.continuousEtwPlan = true;
            } else {
                return "raw.documentProjectRequired";
            }
            showRow = false;
            return {}; // 首片只分派完整项目读侧；不将片段伪装成普通原始结果。
        }
        if (rawStream && (row.sequence == 1 || legacyFirstRecord)) {
            if (legacyFirstRecord && kindName == Ksword::BehaviorAnalysis::kApiFollowPlanKind) {
                out.apiFollowRequiresCheckpoint = metadata.find("checkpointRequired") != nullptr;
                return {}; // 只识别段首跟随计划，直接退出，不投影此块或后续块。
            }
            if (row.sequence == 1) {
                apiImport = apiImport || IsApiMonitorClueImport(metadata);
                const auto* duration = metadata.find("durationMs"); // 零表示无预设时限。
                std::uint64_t milliseconds = 0; // 只接受非负整数型时长。
                out.continuousEtwPlan = kindName == "etw-capture-plan-v1" && duration && duration->type() == JsonType::UInt &&
                    duration->tryGetU64(milliseconds) && milliseconds == 0;
            }
        }
        if (apiImport) {
            std::optional<ArchivedApiMonitorClue> clue; // 尾记只更新回读状态，省略 UI 行。
            const std::string_view original(reinterpret_cast<const char*>(inlineData.data()), inlineData.size());
            if (row.sequence != api.clues + 1 || !api.Accept(metadata, original, clue)) return "raw.apiImportRecord";
            showRow = show && clue.has_value();
            if (showRow) {
                SetApiPacketPreview(row, *clue, inlineData);
                transfers.Accept(*clue, row, row.segmentOrdinal, row.sequence); // 独立文件只在本段串链。
            }
            return {};
        }
        if (rawStream) {
            const auto* record = metadata.find("record"); // 丢失摘要与尾记保留普通原始行。
            std::string recordName;
            if (kindName == "ksword.behaviorAnalysis.network.v1" &&
                record && record->tryGetString(recordName) && recordName == "flow") {
                const Archive::RecordView view{row.type, row.schemaVersion, row.flags, row.sequence,
                    row.offset, payload.data(), row.payloadBytes, true}; // 本条的封装、边界与 CRC 已通过。
                if (!show) {
                    return Archive::ProjectNetworkFlowRecord(identity, view) ? "" : "raw.networkFlow";
                }
                row.network = Archive::PreviewStoredNetworkFlow(identity, view);
                if (!row.network) {
                    return "raw.networkFlow";
                }
                row.receiveQpc = row.network->flow.observation.receiveQpc;
                return {};
            }
        }
        if (show && rawStream) {
            row.etw = ReadArchivedEtwObservation(metadata, inlineData.size());
            if (row.etw) {
                row.headerPid = row.etw->headerPid;
                row.headerTid = row.etw->headerTid;
                row.receiveQpc = row.etw->receiveQpc;
                row.etwFilterEvent = DecodeMonitorArchivedEtw(*row.etw, metadata, inlineData); // 同一原包后台解码一次。
            }
        }
        if (show) row.preview = RawPreview(jsonData, inlineData);
        return {};
    }

    if (apiImport) return "raw.apiImportRecord";
    if (payload.size() < kEventCoreBytes || Little(payload, 124, 4) != payload.size() - kEventCoreBytes) {
        return "event.length";
    }
    const auto bits = Little(payload, 120, 4);
    if (bits & ~2047ULL) return "event.validityBits";
    const auto source = Little(payload, 16, 8);
    const auto epoch = Little(payload, 24, 8);
    if (source == 0 || epoch == 0) return "event.requiredId";
    constexpr std::array<std::size_t, 11> offsets{ 8, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104 };
    constexpr std::array<const wchar_t*, 11> labels{ L"主原始记录序号", L"生产者序号", L"来源原始时间戳",
        L"接收 QPC", L"执行者进程对象 ID", L"目标进程对象 ID", L"观察线程对象 ID", L"操作字典 ID",
        L"采集修订字典 ID", L"生效修订字典 ID", L"覆盖字典 ID" };
    for (std::size_t index = 0; index < offsets.size(); ++index) {
        const auto value = Little(payload, offsets[index], 8);
        const bool present = (bits & (1ULL << index)) != 0;
        if ((!present && value != 0) || (present && index >= 4 && value == 0)) return "event.validityValue";
        if (show) row.preview += std::wstring(labels[index]) + L" = " +
            (present ? std::to_wstring(value) : L"无有效值") + L"\r\n";
    }
    std::wstring json;
    if (!ReadJsonObject(payload.subspan(kEventCoreBytes), show ? &json : nullptr, show ? &row : nullptr)) return "event.json";
    row.eventOrdinal = Little(payload, 0, 8);
    row.sourceDictionaryId = source;
    row.epochDictionaryId = epoch;
    if (bits & (1 << 0)) row.rawSequence = Little(payload, 8, 8);
    if (bits & (1 << 2)) row.sourceTimestamp = Little(payload, 40, 8);
    row.sourceClockDomain = static_cast<std::uint8_t>(Little(payload, 119, 1)); // 保留枚举，不借网络枚举解释规范事件。
    if (bits & (1 << 3)) row.receiveQpc = Little(payload, 48, 8);
    if (bits & (1 << 4)) row.actorObjectId = Little(payload, 56, 8);
    if (bits & (1 << 5)) row.targetObjectId = Little(payload, 64, 8);
    if (bits & (1 << 6)) row.threadObjectId = Little(payload, 72, 8);
    row.eventKind = static_cast<std::uint32_t>(Little(payload, 112, 4));
    row.category = static_cast<std::uint16_t>(Little(payload, 116, 2));
    if (show) row.preview += L"事件种类编号 = " + std::to_wstring(Little(payload, 112, 4)) +
        L"\r\n类别编号 = " + std::to_wstring(Little(payload, 116, 2)) +
        L"\r\n阶段编号 = " + std::to_wstring(Little(payload, 118, 1)) +
        L"\r\n时钟域编号 = " + std::to_wstring(Little(payload, 119, 1)) +
        L"\r\n\r\n事件字段（归档 JSON）\r\n" + json;
    return {};
}

} // namespace

// 按 CLI 的非零原始时间契约判断资格；仅保存 QPC 数值/频率不构成时钟身份。
bool EvidenceTime::comparable() const {
    return value && *value != 0 && (domain == L"filetime-100ns" ||
        (domain == L"qpc" && !clockId.empty() && !sourceEpoch.empty()));
}

// 只选取各来源已经声明的事件时间；接收时间仍独立保留，绝不借用来源时钟 ID。
EvidenceTime ReadEvidenceTime(const EvidenceRecord& row) {
    EvidenceTime time; // 返回值拥有标签，允许在瀑布排序和筛选状态中冻结。
    if (row.network) {
        const auto& source = row.network->source; // 已验证的网络来源与原始时钟域。
        time.value = row.network->flow.observation.sourceTimestamp;
        time.domain = source.clockDomain == ks::cli::behavior_analysis::archive::NetworkTimeDomain::FileTime ?
            L"filetime-100ns" : L"qpc";
        if (time.domain == L"qpc") {
            time.frequencyHz = source.frequencyHz.value_or(0); // 只用来源自己声明的频率换算时长，缺失保持 0。
        }
        time.clockId.assign(source.clockId.begin(), source.clockId.end());
        // UUID 的规范文本直接来自归档字节，不以段号或当前采样代替来源代次。
        constexpr wchar_t hex[] = L"0123456789abcdef";
        for (std::size_t index = 0; index < source.sourceEpoch.size(); ++index) {
            if (index == 4 || index == 6 || index == 8 || index == 10) time.sourceEpoch += L'-';
            time.sourceEpoch += hex[source.sourceEpoch[index] >> 4];
            time.sourceEpoch += hex[source.sourceEpoch[index] & 15];
        }
    } else if (!row.apiName.empty()) {
        time.value = row.apiFileTime100ns;
        time.domain = L"filetime-100ns";
    } else if (row.etw) {
        time.value = row.etw->fileTime;
        time.domain = L"filetime-100ns";
        time.sourceEpoch.assign(row.etw->sourceEpoch.begin(), row.etw->sourceEpoch.end());
    } else if (row.callback && row.callback->sourceUtc100ns > 0) {
        time.value = static_cast<std::uint64_t>(row.callback->sourceUtc100ns);
        time.domain = L"filetime-100ns";
    } else if (row.sourceTimestamp) {
        time.value = row.sourceTimestamp;
        time.domain = L"source-domain:" + std::to_wstring(row.sourceClockDomain.value_or(0));
    } else if (row.receiveQpc) {
        time.value = row.receiveQpc;
        time.domain = L"qpc"; // 无归档接收时钟 ID；绝不能借 provider 或 source 字典 ID 补齐。
    }
    return time;
}

// 双方均有资格才比较；FILETIME 不按来源拆墙钟，QPC 不跨来源代次。
bool SameEvidenceClock(const EvidenceTime& left, const EvidenceTime& right) {
    return left.comparable() && right.comparable() && left.domain == right.domain &&
        (left.domain == L"filetime-100ns" ||
            (left.clockId == right.clockId && left.sourceEpoch == right.sourceEpoch));
}

// 把同一时钟下的一个时间值写成界面文字；FILETIME 换成本地时间，计时器刻度换成时长或读数。
// 调用方：事件列（EvidenceTimeText）、瀑布图时间范围（EvidenceTimeline::rangeSummary）。
std::wstring EvidenceTimeValueText(const EvidenceTime& clock, std::uint64_t value, std::optional<std::uint64_t> qpcBase) {
    // 墙钟时间：0 表示来源没有记录时间，其余按该时刻所在日期的时区规则换成本地时间。
    if (clock.domain == L"filetime-100ns") {
        if (value == 0) {
            return L"未记录";
        }
        return Ui::FormatFileTimeLocalPrecise(value);
    }
    // 计时器时间：有同组基准时写相对时长；没有基准时写读数，频率未知时只能写刻度并注明单位。
    if (clock.domain == L"qpc") {
        if (qpcBase) {
            const auto delta = static_cast<std::int64_t>(value - *qpcBase); // 相对同组第一条的刻度差，可为负。
            if (clock.frequencyHz != 0) {
                return Ui::FormatQpcOffset(delta, static_cast<std::int64_t>(clock.frequencyHz));
            }
            return std::wstring(delta >= 0 ? L"+" : L"") + std::to_wstring(delta) + L" 个计时器刻度";
        }
        if (clock.frequencyHz != 0) {
            wchar_t text[64]{}; // “计时器读数 N 秒”的格式化缓冲。
            swprintf_s(text, L"计时器读数 %.3f 秒", static_cast<double>(value) / static_cast<double>(clock.frequencyHz));
            return text;
        }
        return L"计时器刻度 " + std::to_wstring(value);
    }
    // 其它来源的时钟类型无法解释，只保留原值并说明。
    return L"原始时间值 " + std::to_wstring(value) + L"（时钟类型未知）";
}

// 时钟组名称只说明时间怎么读，时钟 ID 与来源代次留在技术信息里。
std::wstring EvidenceClockName(const EvidenceTime& clock) {
    if (!clock.comparable()) {
        return L"时间未知，按记录顺序";
    }
    return clock.domain == L"qpc" ? L"计时器时间" : L"本地时间";
}

// 事件列显示本地时间；同一函数也用于整行复制，原值另见 EvidenceTimeRawText。
std::wstring EvidenceTimeText(const EvidenceRecord& row) {
    const auto time = ReadEvidenceTime(row); // 与瀑布图共用的时间投影。
    if (!time.value) {
        return L"未知";
    }
    return EvidenceTimeValueText(time, *time.value);
}

// 原值加单位，只给技术信息、复制与导出使用。
std::wstring EvidenceTimeRawText(const EvidenceRecord& row) {
    const auto time = ReadEvidenceTime(row); // 同一投影，保证与事件列对应同一个值。
    if (!time.value) {
        return L"未记录";
    }
    // 单位说明：墙钟为 100 纳秒刻度，计时器为来源计时器刻度，其它为来源自定义刻度。
    const std::wstring unit = time.domain == L"filetime-100ns" ? L"FILETIME，100 纳秒" :
        time.domain == L"qpc" ? L"计时器刻度" : L"来源时钟 " + time.domain;
    return std::to_wstring(*time.value) + L"（" + unit + L"）";
}

// 技术信息：原值、时钟身份、独立接收计时器和排序资格，逐行输出。
std::wstring EvidenceTimeTechnical(const EvidenceRecord& row) {
    const auto time = ReadEvidenceTime(row); // 选中事件时间与独立接收时间分别呈现。
    std::wstring text = L"时间原值：" + EvidenceTimeRawText(row) + L"\r\n"; // 逐行累积的技术信息。
    if (time.frequencyHz != 0) {
        text += L"计时器频率：" + std::to_wstring(time.frequencyHz) + L" 次/秒\r\n";
    }
    if (!time.clockId.empty()) {
        text += L"时钟 ID：" + time.clockId + L"\r\n";
    }
    if (!time.sourceEpoch.empty()) {
        text += L"来源代次：" + time.sourceEpoch + L"\r\n";
    }
    if (row.receiveQpc) {
        text += L"接收时计时器刻度：" + std::to_wstring(*row.receiveQpc) + L"\r\n";
    }
    // 排序资格：只有同一时钟组内的事件按时间排序，其余保持记录顺序。
    text += time.comparable() ? L"排序：与同一时钟的事件按时间排序\r\n" : L"排序：缺少可比较的时间，按记录顺序排列\r\n";
    return text;
}

// 详情：先给本地时间，再附技术信息；保留旧调用方式。
std::wstring EvidenceTimeDetails(const EvidenceRecord& row) {
    return L"事件时间：" + EvidenceTimeText(row) + L"\r\n" + EvidenceTimeTechnical(row);
}

// 从只读输入流逐块核验完整段；首窗/最近窗只限制展示行，不限制核验范围。
SegmentEvidence ReadStoredEvidence(std::uint64_t size, const ReadExact& read, const SegmentIdentity* expected,
    StoredReadMode mode, std::optional<std::uint64_t> beforeSequence, const std::function<bool()>& isCanceled) {
    const bool keepLatest = mode != StoredReadMode::Default; // 显式独立段及项目旧档按上界保留最近配额。
    SegmentEvidence out;
    out.fileBytes = size;
    const auto fail = [&](std::string_view diagnostic, std::uint64_t offset) {
        out.diagnostic = diagnostic;
        out.failureOffset = offset;
    };
    bool readCanceled = false; // 分块读中的取消经break返回，不能因此交付Legacy诊断前缀。
    const auto readAt = [&](std::span<std::uint8_t> bytes, std::uint64_t offset) {
        out.systemError = read(bytes);
        if (out.systemError) {
            readCanceled = out.systemError == ERROR_OPERATION_ABORTED && isCanceled && isCanceled();
            fail(readCanceled ? "read.canceled" : "file.read", offset);
        }
        return out.systemError == 0;
    };
    if (size < kSegmentHeaderBytes) fail("truncated", 0);
    if (!out.diagnostic.empty()) return out;

    std::array<std::uint8_t, kSegmentHeaderBytes> segment{};
    if (!readAt(segment, 0)) return out;
    const Bytes header(segment);
    if (!StartsWith(header, std::string_view("KSAASEG\0", 8))) fail("segment.magic", 0);
    else if (Little(header, 92, 4) != Crc32c(header.first(92))) fail("segment.headerCrc", 92);
    else if (Little(header, 8, 2) != 1) fail("segment.major", 8);
    else if (Little(header, 10, 2) != 0) fail("segment.minor", 10);
    else if (Little(header, 12, 4) != kSegmentHeaderBytes) fail("segment.headerBytes", 12);
    else if (Little(header, 16, 4) != 0) fail("segment.requiredFlags", 16);
    else if (std::any_of(header.begin() + 72, header.begin() + 92, [](auto b) { return b != 0; })) {
        fail("segment.reserved", 72);
    }
    if (!out.diagnostic.empty()) return out;

    const SegmentIdentity identity{ Uuid(header.subspan(32, 16)), Uuid(header.subspan(48, 16)),
        static_cast<std::uint32_t>(Little(header, 20, 4)), Little(header, 24, 8) };
    if (identity.streamKind < 1 || identity.streamKind > 4 || identity.ordinal == 0 ||
        (expected && identity != *expected)) {
        fail("segment.identity", 20);
        return out;
    }
    out.identity = identity;
    Archive::SegmentIdentity archiveIdentity{static_cast<Archive::StreamKind>(identity.streamKind),
        identity.ordinal}; // 使用同一已验证段头的 RFC 顺序身份，直接交给共用正文投影。
    std::copy_n(header.begin() + 32, archiveIdentity.project.size(), archiveIdentity.project.begin());
    std::copy_n(header.begin() + 48, archiveIdentity.sample.size(), archiveIdentity.sample.begin());
    out.createdUtc100ns = Little(header, 64, 8);
    out.framedBytes = out.decodedPrefixBytes = kSegmentHeaderBytes;
    std::optional<std::uint64_t> previousBlock, previousSequence;
    std::string_view firstDecodeError;
    std::uint64_t firstDecodeErrorOffset = 0;
    bool apiImport = false; // 由首条原始记录明确声明的 API 导入格式。
    ApiMonitorClueReadback api; // 共享尾记和来源序号校验状态。
    Ksword::Evidence::ApiTransferCandidateWindow<EvidenceRecord> transfers(
        {identity.projectId, identity.sampleId, {}, {}}); // 发布必须等待整段和尾记通过。
    std::deque<EvidenceRecord> recentRows; // 只包含完整通过封装与正文核验的块；不同模式分别决定交付时机。
    RecordedProcessNames stagedNames; // 名称只保留每强实例一份资料，坏段和取消均丢弃本草稿。

    while (out.framedBytes < size) {
        if (isCanceled && isCanceled()) {
            fail("read.canceled", out.framedBytes);
            return out;
        }
        const auto start = out.framedBytes;
        if (size - start < kBlockHeaderBytes) { fail("truncated", start); break; }
        std::array<std::uint8_t, kBlockHeaderBytes> block{};
        if (!readAt(block, start)) break;
        const auto count = Little(block, 12, 4);
        const auto blockOrdinal = Little(block, 16, 8);
        const auto stored = Little(block, 44, 4);
        const auto decoded = Little(block, 40, 4);
        const auto flags = Little(block, 10, 2);
        if (!StartsWith(block, "AAB1")) fail("block.magic", start);
        else if (Little(block, 76, 4) != Crc32c(Bytes(block).first(76))) fail("block.headerCrc", start + 76);
        else if (Little(block, 4, 2) != kBlockHeaderBytes || Little(block, 6, 2) != 1) fail("block.layout", start + 4);
        else if (Little(block, 8, 2) != 0) fail("block.codec", start + 8);
        else if ((flags & ~1ULL) || Little(block, 72, 4)) fail("block.flags", start + 10);
        else if (count < 1 || count > Archive::kMaxBlockRecords || count > decoded / kRecordHeaderBytes)
            fail("block.recordCount", start + 12);
        else if (previousBlock && blockOrdinal <= *previousBlock) fail("block.ordinal", start + 16);
        else if (decoded > Archive::kMaxDecodedBlockBytes || stored > Archive::kMaxStoredBlockBytes || stored != decoded) fail("block.length", start + 40);
        else if ((flags & 1) && Little(block, 48, 8) > Little(block, 56, 8)) fail("block.qpcRange", start + 48);
        const auto bodyOffset = start + kBlockHeaderBytes;
        if (!out.diagnostic.empty()) break;
        if (stored > size - bodyOffset) { fail("truncated", bodyOffset); break; }

        std::vector<std::uint8_t> body(static_cast<std::size_t>(stored));
        if (!body.empty() && !readAt(body, bodyOffset)) break;
        const auto crc = Crc32c(body);
        if (crc != Little(block, 68, 4)) { fail("block.storedCrc", bodyOffset); break; }
        if (crc != Little(block, 64, 4)) { fail("block.decodedCrc", bodyOffset); break; }

        std::size_t position = 0, opaqueRequired = 0, opaqueOptional = 0;
        std::uint64_t eligibleRows = 0; // 整块通过后才提交计数。
        std::vector<EvidenceRecord> rows;
        std::deque<EvidenceRecord> blockRecentRows; // 本块草稿不得提前淘汰此前已验最近窗。
        auto sequence = previousSequence;
        std::string_view decodeError;
        std::uint64_t decodeOffset = 0;
        for (std::uint64_t index = 0; index < count; ++index) {
            if (isCanceled && isCanceled()) {
                fail("read.canceled", bodyOffset + position);
                return out;
            }
            const auto recordOffset = bodyOffset + position;
            if (body.size() - position < kRecordHeaderBytes) { fail("record.length", recordOffset); break; }
            const auto record = Bytes(body).subspan(position, kRecordHeaderBytes);
            EvidenceRecord row;
            row.segmentOrdinal = identity.ordinal;
            row.offset = recordOffset;
            row.blockOrdinal = blockOrdinal;
            row.type = static_cast<std::uint16_t>(Little(record, 4, 2));
            row.schemaVersion = static_cast<std::uint16_t>(Little(record, 6, 2));
            row.flags = static_cast<std::uint32_t>(Little(record, 8, 4));
            row.payloadBytes = static_cast<std::uint32_t>(Little(record, 12, 4));
            row.sequence = Little(record, 16, 8);
            const auto total = Little(record, 0, 4);
            if (Little(record, 28, 4) != Crc32c(record.first(28))) fail("record.headerCrc", recordOffset + 28);
            else if (total != kRecordHeaderBytes + static_cast<std::uint64_t>(row.payloadBytes) ||
                total > body.size() - position) fail("record.length", recordOffset);
            else if (row.flags & ~1U) fail("record.flags", recordOffset + 8);
            else if ((sequence && row.sequence <= *sequence) || (index == 0 && row.sequence != Little(block, 24, 8)) ||
                (index + 1 == count && row.sequence != Little(block, 32, 8))) fail("record.sequence", recordOffset + 16);
            if (!out.diagnostic.empty()) break;
            const auto payload = Bytes(body).subspan(position + kRecordHeaderBytes, row.payloadBytes);
            if (Little(record, 24, 4) != Crc32c(payload)) { fail("record.payloadCrc", recordOffset + 32); break; }

            const bool show = firstDecodeError.empty() && decodeError.empty(); // 窗口外也解码强实例资料，不保留全部事件。
            bool showRow = show; // API 导入尾记不进入结果列表。
            const bool legacyFirstRecord = mode == StoredReadMode::LegacyProject && !previousBlock && index == 0;
            const auto error = DecodeRecord(payload, row, show, identity.streamKind == 1, archiveIdentity, apiImport, api, showRow, out,
                legacyFirstRecord, transfers);
            if (out.apiFollowRequiresCheckpoint.has_value() || (legacyFirstRecord && out.continuousEtwPlan)) return out;
            if (error == kUnsupportedRawSource || error == kCallbackProjectRequired ||
                error == kCallbackProjectOnly || error == "raw.callbackPlanMissing") {
                SegmentEvidence unsupported;
                unsupported.diagnostic = error;
                unsupported.failureOffset = recordOffset;
                return unsupported;
            }
            if (!error.empty() && decodeError.empty()) { decodeError = error; decodeOffset = recordOffset; }
            if (row.schemaVersion != 1 || (row.type != 3 && row.type != 4)) {
                if (row.flags & 1) ++opaqueRequired;
                else ++opaqueOptional;
            }
            if (showRow && error.empty())
            {
                stagedNames.rememberRecord(row); // 必须先于recentRows淘汰及beforeSequence过滤，仍未发布。
            }
            if (showRow && error.empty() && (!beforeSequence || row.sequence < *beforeSequence)) {
                ++eligibleRows;
                if (keepLatest || apiImport) {
                    if (blockRecentRows.size() == kEvidenceRows) {
                        blockRecentRows.pop_front();
                    }
                    blockRecentRows.push_back(std::move(row));
                } else if (out.rows.size() + rows.size() < kEvidenceRows) {
                    rows.push_back(std::move(row));
                }
            }
            sequence = Little(record, 16, 8);
            position += static_cast<std::size_t>(total);
        }
        if (!out.diagnostic.empty()) break;
        if (position != body.size()) { fail("block.trailingBytes", bodyOffset + position); break; }

        out.framedBytes = bodyOffset + stored;
        if (firstDecodeError.empty()) {
            if (decodeError.empty()) {
                out.decodedPrefixBytes = out.framedBytes;
                out.lastBlockOrdinal = blockOrdinal;
                out.lastSequence = sequence;
                out.eligibleRows += eligibleRows;
                out.rows.insert(out.rows.end(), std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
                for (auto& row : blockRecentRows) {
                    if (recentRows.size() == kEvidenceRows) recentRows.pop_front();
                    recentRows.push_back(std::move(row));
                }
            } else {
                firstDecodeError = decodeError;
                firstDecodeErrorOffset = decodeOffset;
            }
        }
        ++out.blocks;
        out.records += static_cast<std::size_t>(count);
        out.opaqueOptionalRecords += opaqueOptional;
        out.opaqueRequiredRecords += opaqueRequired;
        previousBlock = blockOrdinal;
        previousSequence = sequence;
    }

    // Keep the first payload failure even when later framing has its own failure.
    if (!firstDecodeError.empty()) {
        if (out.diagnostic.empty()) fail(firstDecodeError, firstDecodeErrorOffset);
        else out.diagnostic = std::string(firstDecodeError) + " @ " + std::to_string(firstDecodeErrorOffset) +
            " / " + out.diagnostic;
    }
    if (apiImport) {
        // 文件前缀可用于诊断，线索详情只在导入收尾及文件都有效时发布。
        if (out.diagnostic.empty() && !api.ended) fail("raw.apiImportEnd", out.decodedPrefixBytes);
        if (out.diagnostic.empty()) {
            out.apiClues = api.clues;
            // 只给通过整段核验的最近线索补上尾记声明和确切的序号口径。
            for (auto& row : recentRows) {
                SetApiClueSourcePreview(row, api.source, true);
            }
            out.transferCandidates.assign(transfers.Candidates().begin(), transfers.Candidates().end());
            out.transferCandidateCount = transfers.CandidateCount();
            out.apcTransferCandidates.assign(transfers.ApcCandidates().begin(), transfers.ApcCandidates().end());
            out.apcTransferCandidateCount = transfers.ApcCandidateCount();
            out.contextTransferCandidates.assign(transfers.ContextCandidates().begin(), transfers.ContextCandidates().end());
            out.contextTransferCandidateCount = transfers.ContextCandidateCount();
            out.sectionMapRequests = transfers.Requests();
            out.evictedSectionMaps = transfers.EvictedRequests();
            for (auto& mapping : out.sectionMapRequests)
            {
                SetApiClueSourcePreview(mapping.row, api.source, true);
            }
            for (auto& candidate : out.contextTransferCandidates) // candidate 为完整导入通过后发布的双方原行。
            {
                SetApiClueSourcePreview(candidate.write, api.source, true);
                SetApiClueSourcePreview(candidate.context, api.source, true);
            }
            out.evictedTransferWrites = transfers.EvictedWrites();
            for (auto& candidate : out.apcTransferCandidates) // 导入尾记通过后同步双方来源。
            {
                SetApiClueSourcePreview(candidate.write, api.source, true);
                SetApiClueSourcePreview(candidate.queue, api.source, true);
            }
            for (auto& candidate : out.transferCandidates) {
                SetApiClueSourcePreview(candidate.write, api.source, true);
                SetApiClueSourcePreview(candidate.threadCreate, api.source, true);
            }
        } else {
            out.rows.clear();
        }
    }
    const bool legacyPrefix = mode == StoredReadMode::LegacyProject && !apiImport && !readCanceled;
    if ((keepLatest || apiImport) && (out.diagnostic.empty() || legacyPrefix)) {
        out.rows.assign(std::make_move_iterator(recentRows.begin()), std::make_move_iterator(recentRows.end()));
    }
    if (out.diagnostic.empty())
    {
        out.processImages = stagedNames.images(); // 完整帧、正文及API尾记通过后才发布名称映射。
    }
    return out;
}

// 输入同次已验证ETW原包，输出自有展示行和可选强身份；失败由调用方丢弃整段。
std::optional<EvidenceRecord> PreviewCommittedEtwRecord(const Archive::BlockInfo& block,
    const Archive::DecodedRecord& record, const Archive::RawRecordV1& raw, std::uint64_t segmentOrdinal,
    const Ksword::Evidence::JsonValue& metadata,
    std::optional<ks::r3::monitor::EtwProcessStartIdentity>* processStartIdentity)
{
    EvidenceRecord row; // 所有坐标直接来自同次封装核验，不从显示序号反推。
    row.segmentOrdinal = segmentOrdinal;
    row.offset = record.recordOffset;
    row.blockOrdinal = block.ordinal;
    row.sequence = record.recordSequence;
    row.type = record.recordType;
    row.schemaVersion = record.recordSchemaVersion;
    row.flags = record.flags;
    row.payloadBytes = raw.inlineRawOffsetInPayload + raw.inlineRawBytes;

    const Bytes inlineData(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size()); // 原包完整实存负载。
    row.etw = ReadArchivedEtwObservation(metadata, inlineData.size()); // 计划与尾记仍保留普通原始行。
    if (processStartIdentity)
    {
        processStartIdentity->reset(); // 调用方复用输出时不得留下上一条身份。
    }
    if (row.etw)
    {
        static const auto filters = ks::r3::monitor::EtwFilterModel{}.state(); // 复用原Provider目录，不引入显示过滤。
        auto replay = ks::r3::monitor::ReplayArchivedEtwRecord(metadata, inlineData, filters); // 同条只调用一次原TDH桥。
        if (!replay)
        {
            return std::nullopt; // 已声明原记录不可读时保持失败，不退化成无关联行。
        }
        if (processStartIdentity)
        {
            *processStartIdentity = ks::r3::monitor::ReadCapturedEtwProcessStartIdentity(*replay);
        }
        row.headerPid = row.etw->headerPid;
        row.headerTid = row.etw->headerTid;
        row.receiveQpc = row.etw->receiveQpc;
        row.etwFilterEvent = std::make_shared<const ks::r3::monitor::EtwEvent>(std::move(replay->event));
    }
    const Bytes jsonData(reinterpret_cast<const std::uint8_t*>(raw.metadataJson.data()), raw.metadataJson.size()); // 复用原字节拼写供详情显示。
    row.preview = RawPreview(jsonData, inlineData);
    return row; // 回调返回后不再引用metadata、raw或块缓冲。
}

EvidenceRecord PreviewCommittedApiRecord(const Archive::BlockInfo& block, const Archive::DecodedRecord& record,
    const Archive::RawRecordV1& raw, std::uint64_t segmentOrdinal) {
    EvidenceRecord row; // 原始坐标来自正在验证的块和记录头。
    row.segmentOrdinal = segmentOrdinal;
    row.offset = record.recordOffset;
    row.blockOrdinal = block.ordinal;
    row.sequence = record.recordSequence;
    row.type = record.recordType;
    row.schemaVersion = record.recordSchemaVersion;
    row.flags = record.flags;
    row.payloadBytes = raw.inlineRawOffsetInPayload + raw.inlineRawBytes;
    const Bytes inlineData(reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size());
    if (const auto clue = Ksword::BehaviorAnalysis::ReadCommittedApiPacket(raw)) {
        SetApiPacketPreview(row, *clue, inlineData);
    } else {
        const Bytes metadata(reinterpret_cast<const std::uint8_t*>(raw.metadataJson.data()), raw.metadataJson.size());
        row.preview = RawPreview(metadata, inlineData);
    }
    return row;
}

// 全部原包观测都保留来源；旧检查点继续显示 JSONL 行号。
void ApplyCommittedApiClueSource(EvidenceRecord& row, ApiMonitorArchiveSource source) {
    if (!row.apiName.empty()) {
        SetApiClueSourcePreview(row, source == ApiMonitorArchiveSource::LegacyUnspecified ? std::nullopt :
            std::optional{source}, false);
    }
}

SegmentEvidence OpenStoredEvidence(const std::wstring& path, StoredReadMode mode,
    std::optional<std::uint64_t> beforeSequence, const std::function<bool()>& isCanceled) {
    struct File {
        HANDLE handle;
        ~File() { if (handle != INVALID_HANDLE_VALUE) ::CloseHandle(handle); }
    } file{ ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN, nullptr) };
    if (file.handle == INVALID_HANDLE_VALUE) {
        SegmentEvidence error; // 单段入口的原生打开错误。
        error.systemError = ::GetLastError();
        error.diagnostic = "file.open";
        return error;
    }
    return ReadOpenStoredEvidence(file.handle, std::nullopt, nullptr, mode, beforeSequence, isCanceled);
}

// 单段和项目回放复用投影。项目端点只在实际文件包含整个范围时才可用。
SegmentEvidence ReadOpenStoredEvidence(HANDLE file, std::optional<std::uint64_t> endOffset,
    const SegmentIdentity* expected, StoredReadMode mode, std::optional<std::uint64_t> beforeSequence,
    const std::function<bool()>& isCanceled) {
    SegmentEvidence error; // 无法取得文件范围时的只读回执。
    LARGE_INTEGER size{}; // 本次句柄的物理长度。
    if (::GetFileType(file) != FILE_TYPE_DISK) {
        error.diagnostic = "file.notDisk";
        return error;
    }
    if (!::GetFileSizeEx(file, &size)) {
        error.systemError = ::GetLastError();
        error.diagnostic = "file.size";
        return error;
    }
    const auto physicalBytes = static_cast<std::uint64_t>(size.QuadPart); // 包括未提交尾部。
    if (endOffset && *endOffset > physicalBytes) {
        error.fileBytes = physicalBytes;
        error.failureOffset = physicalBytes;
        error.diagnostic = "truncated";
        return error;
    }

    // 散列复核移动过游标，投影从同一文件的段头重新读取。
    if (!::SetFilePointerEx(file, LARGE_INTEGER{}, nullptr, FILE_BEGIN)) {
        error.systemError = ::GetLastError();
        error.diagnostic = "file.seek";
        return error;
    }
    auto result = ReadStoredEvidence(endOffset.value_or(physicalBytes), [&](std::span<std::uint8_t> buffer) {
        while (!buffer.empty()) {
            if (isCanceled && isCanceled()) return DWORD{ERROR_OPERATION_ABORTED};
            const auto count = static_cast<DWORD>((std::min)(buffer.size(), std::size_t{64 * 1024}));
            DWORD received = 0; // 分块推进同一冻结文件，不将成功短读误作已完整消费。
            if (!::ReadFile(file, buffer.data(), count, &received, nullptr)) return ::GetLastError();
            if (!received) return DWORD{ERROR_HANDLE_EOF};
            buffer = buffer.subspan(received);
        }
        return DWORD{ERROR_SUCCESS};
    }, expected, mode, beforeSequence, isCanceled);
    result.fileBytes = physicalBytes;
    BY_HANDLE_FILE_INFORMATION identity{}; // 详情显示的本地卷、文件和修改身份。
    if (::GetFileInformationByHandle(file, &identity)) {
        const auto combine = [](DWORD high, DWORD low) { return (static_cast<std::uint64_t>(high) << 32) | low; };
        result.fileIdentity = std::to_wstring(identity.dwVolumeSerialNumber) + L" / " +
            std::to_wstring(combine(identity.nFileIndexHigh, identity.nFileIndexLow)) + L" / " +
            std::to_wstring(combine(identity.ftLastWriteTime.dwHighDateTime, identity.ftLastWriteTime.dwLowDateTime));
    }
    return result;
}

} // namespace Ksword::Features::BehaviorAnalysis
