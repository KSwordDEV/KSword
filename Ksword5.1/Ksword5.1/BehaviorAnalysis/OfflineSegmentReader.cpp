#include "OfflineSegmentReader.h"
#include "OfflineSegmentFiles.h"
#include "LiveSampleArchive.h"
#include "OfflineRowVisitorScope.h"
#include "OfflineSegmentNetworkReplay.h"
#include "OfflineSegmentObjects.h"
#include "OfflineSegmentProcessNames.h"
#include "SegmentEtwFilterProjection.h"

#include "../../../KswordCLI/BehaviorAnalysis/Archive/SegmentBodies.h"
#include "../../../KswordCLI/BehaviorAnalysis/Archive/NetworkEvidenceArchive.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectEtwCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectRawEvidence.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <QUuid>
#include <QDir>
#include <QFileInfo>
#include <algorithm>
#include <deque>
#include <iterator>
#include <limits>
#include <mutex>
#include <set>
#include <tuple>
#include <utility>
#include <windows.h>

namespace ks::behavior_analysis
{
namespace replay_detail
{
    struct ApiCursor
    {
        Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache rules;
        std::shared_ptr<const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> behaviorDatabase;
        SegmentSnapshot snapshot;
        std::deque<SegmentRow> rows;
        Ksword::BehaviorAnalysis::ProjectApiCheckpoint checkpoint;
        std::optional<Ksword::Evidence::ApiTransferCandidateWindow<SegmentRow>> transfers;
        std::string epoch;
        Ksword::Evidence::JsonValue plan;
        Ksword::Evidence::ApiNativeExecutionReadCursor<SegmentRow> native; // 与原API成功前缀同事务持有有序栈和展示状态。
    };
    struct EtwCursor
    {
        Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache rules;
        std::shared_ptr<const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> behaviorDatabase;
        SegmentSnapshot snapshot;
        std::deque<SegmentRow> rows;
        std::uint64_t sequence = 0;
        bool final = false;
    };
    struct State
    {
        std::tuple<QString, QString, QString, QString, QString> identity;
        // 游标按哪种行上限累计：false 为最近窗口，true 为完整信息流；与本次读取不同就清空游标整份重读，
        // 避免有上限的旧窗口和完整信息流的行混在同一个游标里。
        bool fullStream = false;
        ApiCursor api;
        Ksword::Evidence::ApiNativeExecutionReadCursor<SegmentRow> native; // 无API流/旧档入口复用原session，不使用全局缓存。
        std::map<Ksword::BehaviorAnalysis::ProjectEvidenceLane, EtwCursor> etw;
        Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache rules;
        std::shared_ptr<const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase> behaviorDatabase;
        std::map<std::tuple<Ksword::BehaviorAnalysis::ProjectEvidenceLane, quint64, quint64>, SegmentBehaviorProjection> behaviorRows;
    };
}

class OfflineSegmentReadSession
{
public:
    std::mutex mutex; // 同一原异步槽的取消与下一请求也不能并发写入游标。
    replay_detail::State state;
};

std::shared_ptr<OfflineSegmentReadSession> CreateOfflineSegmentReadSession()
{
    return std::make_shared<OfflineSegmentReadSession>();
}

namespace
{
    namespace archive = ks::cli::behavior_analysis::archive;
    namespace project = Ksword::BehaviorAnalysis;
    constexpr std::size_t kPreviewRows = 4096; // 一次提交到 UI 的记录上限。
    constexpr std::size_t kUnlimitedRows = (std::numeric_limits<std::size_t>::max)(); // 完整信息流：不裁剪最近窗口的哨兵值。

    // PreviewRowLimit：
    // - 作用：把“是否完整信息流”换成本次读取的行窗口上限；
    // - 入参 fullStream：true 表示完整信息流；返回：kUnlimitedRows 或 kPreviewRows。
    constexpr std::size_t PreviewRowLimit(bool fullStream)
    {
        return fullStream ? kUnlimitedRows : kPreviewRows;
    }

    constexpr std::size_t kNetworkPreviewBytes = 256; // 每条已验证网络记录保留此前缀。
    constexpr std::size_t kEtwPreviewBytes = 128; // 详情显示的实际 UserData 前缀。
    constexpr std::size_t kApiPreviewBytes = 64; // API 详情只复制报头前缀。

    // 只读且独占文件位置的句柄，离开工作线程函数前释放。
    struct SegmentFile
    {
        HANDLE handle = INVALID_HANDLE_VALUE; // 扫描器借用的 Win32 同步读句柄。
        ~SegmentFile()
        {
            if (handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(handle);
            }
        }
    };

    // 从已打开的句柄核对最终路径，拒绝目录重定向到项目之外的文件。
    bool MatchesProjectPath(HANDLE file, const QString& path)
    {
        constexpr DWORD capacity = 32768; // Win32 支持的完整本地路径上限。
        wchar_t finalPath[capacity]; // 只读工作线程持有的路径缓冲。
        const DWORD length = GetFinalPathNameByHandleW(file, finalPath, capacity, FILE_NAME_NORMALIZED);
        if (!length || length >= capacity)
        {
            return false;
        }
        const auto actual = QString::fromWCharArray(finalPath, length); // Win32 返回扩展长度路径。
        const auto expected = QStringLiteral("\\\\?\\") + QDir::toNativeSeparators(QDir::cleanPath(path));
        return actual.compare(expected, Qt::CaseInsensitive) == 0;
    }

    // 将段头 RFC 字节身份按规范小写文本呈现。
    QString UuidText(const archive::ArchiveUuid& uuid)
    {
        const auto* bytes = reinterpret_cast<const char*>(uuid.data()); // 原始字节按 RFC 顺序。
        return QUuid::fromRfc4122(QByteArrayView(bytes, static_cast<qsizetype>(uuid.size()))).toString(QUuid::WithoutBraces);
    }

    // 输入原记录及可选的同次已解析文档，输出自有ETW字段；回调借用的文档不随行保留。
    void ProjectRawEtw(const archive::RecordBody& body, SegmentRow& row,
        const Ksword::Evidence::JsonValue* checkedDocument = nullptr)
    {
        const auto* raw = std::get_if<archive::RawRecordV1>(&body); // 类型化原始记录封装。
        if (!raw)
        {
            return;
        }
        Ksword::Evidence::JsonValue standaloneDocument; // 仅独立段入口拥有临时文档，项目检查点复用原校验文档。
        if (!checkedDocument)
        {
            auto parsed = Ksword::Evidence::ParseJson(raw->metadataJson); // 当前调用内的自有解析结果。
            if (!parsed.ok())
            {
                return;
            }
            standaloneDocument = std::move(parsed.value);
            checkedDocument = &standaloneDocument;
        }
        const auto etw = Ksword::Evidence::ReadArchivedEtwObservation(*checkedDocument, raw->inlineRawData.size()); // 只借用本次调用的文档。
        if (!etw)
        {
            return;
        }

        // 来源 PID/TID 进入记录列，进程及线程对象字段仍保持缺失。
        row.liveEtw = LiveEtwHeader{QString::fromStdString(etw->providerId), etw->fileTime,
            etw->eventId, etw->version, etw->opcode};
        row.pid = etw->headerPid;
        row.tid = etw->headerTid;
        if (etw->headerProcessName)
        {
            row.processName = QString::fromStdString(etw->headerProcessName->name);
            row.processCreationFileTime = etw->headerProcessName->creationFileTime;
        }
        if (etw->receiveQpc)
        {
            row.receiveQpc = *etw->receiveQpc;
        }
        const auto length = (std::min)(raw->inlineRawData.size(), kEtwPreviewBytes); // 预览配额内的字节数。
        row.archivedEtw = SegmentEtwPayload{QString::fromStdString(etw->sourceEpoch), etw->qpcFrequencyHz,
            etw->originalPayloadBytes, raw->inlineRawBytes, etw->malformedPayload,
            QByteArray(raw->inlineRawData.data(), static_cast<qsizetype>(length))};
        // 全段校验仍逐条执行；TDH和详情组装只对最终保留行执行，避免解码随后淘汰的历史。
        row.archivedEtw->pendingMetadata = QByteArray(raw->metadataJson.data(),
            static_cast<qsizetype>(raw->metadataJson.size()));
        row.archivedEtw->pendingPayload = QByteArray(raw->inlineRawData.data(),
            static_cast<qsizetype>(raw->inlineRawData.size()));
    }

    // 输入最终已核验窗口及原取消检查，在原后台任务中完成筛选/详情投影；取消时不交付半成品。
    bool FinalizeArchivedEtw(SegmentSnapshot& snapshot, const CancelCheck& isCanceled)
    {
        for (auto& row : snapshot.rows)
        {
            if (isCanceled())
            {
                snapshot.end = SegmentEnd::Canceled;
                snapshot.rows.clear();
                return false;
            }
            if (!row.archivedEtw || row.archivedEtw->pendingMetadata.isEmpty())
            {
                continue;
            }

            // 元数据和完整字节均来自同条已验原包；沿用原严格桥，不重读文件或补查现场。
            auto& etw = *row.archivedEtw; // 当前窗口拥有的待解码ETW行。
            ++snapshot.etwRowsProjected;
            const auto parsed = Ksword::Evidence::ParseJson(std::string_view(etw.pendingMetadata.constData(),
                static_cast<std::size_t>(etw.pendingMetadata.size()))); // 保持同包类型，不从摘要还原。
            if (parsed.ok())
            {
                etw.filterProjection = SegmentEtwFilterProjection::FromArchived(parsed.value, etw.pendingPayload);
                if (etw.filterProjection)
                {
                    const auto& decoded = etw.filterProjection->row(); // 同包解码名称不能跨目标归属。
                    if (!decoded.processNameText.isEmpty() && !row.processCreationFileTime &&
                        (!decoded.targetPidValid || (row.pid && decoded.targetPid == *row.pid)))
                    {
                        row.processName = decoded.processNameText; // payload显示名不覆盖已有强报头名，也不补创建代次。
                    }
                }
            }
            etw.pendingMetadata = {};
            etw.pendingPayload = {};
        }
        return true;
    }

    // 输入当前会话或局部规则缓存；规则原字节变更时清空旧段游标，返回本次真实数据库。
    template<class Cursor>
    auto PrepareBehaviorDatabase(Cursor* cursor, Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache& local)
    {
        const auto database = Ksword::BehaviorAnalysis::Rules::LoadApiPresetDatabase(cursor ? cursor->rules : local); // 本轮规则身份。
        if (cursor && cursor->behaviorDatabase && cursor->behaviorDatabase != database)
        {
            auto rules = std::move(cursor->rules); // 仅保留刚载入的规则缓存，不继承旧拓扑或行。
            *cursor = {};
            cursor->rules = std::move(rules);
        }
        if (cursor)
        {
            cursor->behaviorDatabase = database;
        }
        return database;
    }

    // 输入段内草稿和同条原行，按摘要边界求值；返回取消状态，实际解码量累加到调用方计数。
    bool StageBehaviorRow(SegmentBehaviorHistory& history, SegmentRow& row, const SegmentRowWindow& window,
        const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase& database, const CancelCheck& isCanceled,
        quint64& projectedRows)
    {
        if (isCanceled())
        {
            return false;
        }
        if (!window.containsSemantic(row.evidenceLane, row.sequence))
        {
            return true;
        }
        if (row.archivedEtw && !row.archivedEtw->pendingMetadata.isEmpty() && database.error.empty())
        {
            SegmentSnapshot single; // 局部单行解码容器，不提前提交整段摘要。
            single.rows.append(std::move(row));
            const bool completed = FinalizeArchivedEtw(single, isCanceled); // 局部解码同样计入本次真实工作量。
            projectedRows += single.etwRowsProjected;
            if (!completed)
            {
                return false;
            }
            row = std::move(single.rows.front());
        }
        RetainSegmentBehavior(history, row, window, database);
        return !isCanceled();
    }

    // 只投影明确已知的来源头 u32，缺少字段或任何其它状态都保留为空。
    std::optional<quint32> HeaderId(const Ksword::Evidence::JsonValue& fields, std::string_view key)
    {
        const auto* field = fields.find(key); // 来源头字段，非进程实例解析结果。
        if (!field)
        {
            return {};
        }
        const auto* type = field->find("type"); // 精确要求 A0 u32。
        const auto* state = field->find("state"); // 精确要求 known。
        const auto* value = field->find("value"); // 保留合法零，不接受字符串形式。
        std::string typeName; // 字段字面量类型名。
        std::string stateName; // 字段字面量状态名。
        std::uint64_t number = 0; // 公共解析器的无符号输出。
        if (!type || !state || !value || !type->tryGetString(typeName) || typeName != "u32"
            || !state->tryGetString(stateName) || stateName != "known"
            || value->type() != Ksword::Evidence::JsonType::UInt || !value->tryGetU64(number) || number > UINT32_MAX)
        {
            return {};
        }
        return static_cast<quint32>(number);
    }

    // 将共享正文值复制成独立 Qt 投影，回调后不留块缓冲区引用。
    void ProjectBody(const archive::RecordBody& body, SegmentRow& row)
    {
        row.decoded = !std::holds_alternative<std::monostate>(body);
        const auto* event = std::get_if<archive::CanonicalEventV1>(&body); // 固定正文字段所在记录。
        if (!event)
        {
            return;
        }
        row.ordinal = event->eventOrdinal;
        row.receiveQpc = event->receiveQpc;
        row.category = event->category;
        row.eventKind = event->eventKind;
        row.sourceId = event->sourceInstanceDictionaryId;
        row.actorId = event->actorProcessObjectId;
        row.targetId = event->targetProcessObjectId;
        row.threadId = event->observedThreadObjectId;

        // A0 字段集只用于读取两个已知头字段，保留共享解码器的正文校验边界。
        const auto parsed = Ksword::Evidence::ParseJson(event->fieldJson); // 临时值，不随模型保留。
        if (parsed.ok())
        {
            row.pid = HeaderId(parsed.value, "source.headerPid");
            row.tid = HeaderId(parsed.value, "source.headerTid");
        }
    }

    // 根据低层扫描回执生成 Qt 状态，不把中止或字节上限当文件完成。
    SegmentEnd ScanEnd(const archive::SegmentScanResult& scan, std::uint64_t boundary)
    {
        switch (scan.status)
        {
        case archive::SegmentScanStatus::FramingComplete:
            return scan.fileBytes > boundary ? SegmentEnd::PreviewLimit : SegmentEnd::Complete;
        case archive::SegmentScanStatus::Truncated:
            return scan.fileBytes > boundary && scan.error.offset == boundary ? SegmentEnd::PreviewLimit : SegmentEnd::Truncated;
        case archive::SegmentScanStatus::Corrupt:
            return SegmentEnd::Invalid;
        case archive::SegmentScanStatus::Unsupported:
            return SegmentEnd::Unsupported;
        case archive::SegmentScanStatus::Stopped:
            return SegmentEnd::Canceled;
        case archive::SegmentScanStatus::IoError:
            return SegmentEnd::Unavailable;
        }
        return SegmentEnd::Unavailable;
    }

    // 输入原记录、端点及可选同次JSON，返回自有Qt行；偏移只在该源段中有效，不保留借用地址。
    SegmentRow ProjectRecord(const archive::SegmentIdentity& identity, const archive::DecodedRecord& record,
        std::uint64_t end, const Ksword::Evidence::JsonValue* checkedDocument = nullptr)
    {
        SegmentRow row; // 不借用共享解码块内存的结果。
        row.sequence = record.recordSequence;
        row.offset = record.recordOffset;
        row.segmentOrdinal = identity.ordinal;
        row.type = record.recordType;
        row.version = record.recordSchemaVersion;
        row.payloadBytes = static_cast<quint32>(end - record.recordOffset - archive::kRecordHeaderBytes);
        ProjectBody(record.body, row);
        if (identity.stream == archive::StreamKind::Raw)
        {
            ProjectRawEtw(record.body, row, checkedDocument);
        }
        // 借用已校验载荷，只复制结果需要的前缀及本段内的起点。
        if (const auto network = archive::ProjectNetworkFlowRecord(identity, record))
        {
            const auto length = (std::min)(network->inlineBytes.size(), kNetworkPreviewBytes); // 字节预览长度。
        const auto offset = record.recordOffset + archive::kRecordHeaderBytes + network->inlineOffsetInPayload; // 字节起点。
            row.network = SegmentNetworkEvidence{network->flow, network->source, network->sourceTrust, offset,
                QByteArray(network->inlineBytes.data(), static_cast<qsizetype>(length))};
            row.receiveQpc = network->flow.observation.receiveQpc;
            row.actorId = network->flow.observation.processObjectId;
        }
        return row;
    }

    // 复制通过校验的 API 调用与有界报头预览；输入来自同一 Stored 段，分类允许为空。
    SegmentRow ProjectApiClue(const Ksword::Evidence::ArchivedApiMonitorClue& clue,
        const archive::SegmentIdentity& identity, const archive::DecodedRecord& record, std::uint64_t end)
    {
        SegmentRow row; // 不借用扫描块或原包的 UI 行。
        row.sequence = record.recordSequence;
        row.offset = record.recordOffset;
        row.segmentOrdinal = identity.ordinal;
        row.type = record.recordType;
        row.version = record.recordSchemaVersion;
        row.payloadBytes = static_cast<quint32>(end - record.recordOffset - archive::kRecordHeaderBytes);
        row.decoded = true;

        // 头部 PID/TID 只作来源提示，操作菜单所需的对象字段继续为空。
        row.pid = clue.packet.pid;
        row.tid = clue.packet.tid;
        if (clue.readerCreation)
        {
            row.processCreationFileTime = clue.readerCreation; // 有强身份但未采名称的历史仍保留原代次。
        }
        if (clue.processImage)
        {
            // 共享读侧已按原包PID及创建时间核对；只复制值，不在Qt或UI线程访问现场。
            row.processName = QString::fromStdString(clue.processImage->name);
            row.processImagePath = QString::fromStdString(clue.processImage->imagePath);
            row.processCreationFileTime = clue.processImage->creationFileTime;
        }
        const auto processDetails = clue.processImage ? clue.processImage->details
            : Ksword::Evidence::CapturedProcessDetailsPtr(); // 同一记录保存的进程详情，多数记录没有。
        const auto name = Ksword::Evidence::ApiMonitorPacketText(clue.packet.apiName); // 精确名称直接来自原包。
        const auto* displayClue = clue.clue ? clue.clue : Ksword::Evidence::ClassifyApiMonitorCall(clue.packet); // 展示回退不改变归档线索计数。
        row.archivedApi = SegmentApiClue{QString::fromWCharArray(name.data(), static_cast<qsizetype>(name.size())),
            displayClue ? QString::fromLatin1(displayClue->family.data(), displayClue->family.size()) : QString(), clue.packet.timestamp100ns,
            clue.sourceSequence, clue.readerCreation ? std::optional<quint64>(clue.readerCreation) : std::nullopt,
            QByteArray(reinterpret_cast<const char*>(&clue.packet), kApiPreviewBytes),
            Ksword::Evidence::ReadApiMonitorMemoryWriteReturn(clue.packet)}; // 只让共享读侧解释完整原包中的返回字段。
        auto& api = *row.archivedApi; // 源字段与规范对象引用分别保存，不改变旧菜单对象资格。
        const auto module = Ksword::Evidence::ApiMonitorPacketText(clue.packet.moduleName); // 模块仅取原包定长字段，不由导出名推断。
        api.module = QString::fromWCharArray(module.data(), static_cast<qsizetype>(module.size()));
        const auto detail = Ksword::Evidence::ApiMonitorPacketText(clue.packet.detailText); // 同包保存的参数及返回摘要。
        api.detailText = QString::fromWCharArray(detail.data(), static_cast<qsizetype>(detail.size()));
        api.resultCode = clue.packet.resultCode;
        api.resultKind = clue.packet.resultKind;
        api.resultBits = clue.packet.hookAddress;
        api.sessionIdentity = clue.packet.sessionIdentity;
        api.targetProcessImage = clue.targetProcessImage; // 同包子目标名称不覆盖父进程行名。
        api.processDetails = processDetails;
        api.apiTransfer = Ksword::Evidence::ReadApiInjectionFields(clue.packet);
        if (api.apiTransfer) {
            api.apiTransferOutcome = Ksword::Evidence::ApiInjectionCallOutcome(clue.packet, *api.apiTransfer);
        }
        auto evidence = Ksword::BehaviorAnalysis::Rules::ReadApiPresetEvidence(clue); // 只读同包及同记录已采名称。
        api.apiWriteMapping = std::move(evidence.writeMapping); // 严格读侧已核对原调用与实际完成长度，不能只解码尾记。
        api.apiApc = std::move(evidence.apc);
        api.apcOutcome = evidence.apcOutcome;
        api.apiContext = std::move(evidence.context);
        api.contextOutcome = evidence.contextOutcome;
        api.apiContextRestore = Ksword::Evidence::ReadApiContextRestoreFields(clue.packet); // 原包只读解码，与AACT1分开。
        api.apiCallbackEntry = Ksword::Evidence::ReadApiCallbackEntryHistory(clue.packet); // 正式owning历史值，UI不另解析原包。
        api.apiThreadResume = std::move(evidence.resume);
        api.resumeOutcome = evidence.resumeOutcome;
        api.apiProcessCreate = Ksword::Evidence::ReadApiProcessCreateFields(clue.packet); // 旧摘要不补造身份。
        api.apiProcessCreateSucceeded = api.apiProcessCreate &&
            clue.packet.hookAddress != 0 && clue.packet.resultCode == 0; // 保留原BOOL与错误码组合。
        api.apiNativeProcessCreate = std::move(evidence.nativeProcessCreate); // 正式严格读侧，不将NT成功零值解释为BOOL。
        api.apiSectionMap = std::move(evidence.map);
        api.apiSectionMapReturn = std::move(evidence.mapReturn); // 保留同包输出有效位、源ABI及两份offset。
        api.apiSectionMapPacket = std::move(evidence.mapPacket);
        api.sectionMapOutcome = evidence.mapOutcome;
        api.apiMemoryLifecycle = std::move(evidence.memory);
        api.behaviorObservation = std::move(evidence.behavior);
        api.sandboxObservation = std::move(evidence.sandbox); // 传到规则回放，不因UI重组而丢失真实来源。
        api.stackObservation = std::move(evidence.stack); // 原帧数与未知/截断状态原样保留。
        api.stackNames = std::move(evidence.stackNames);
        if (api.apiMemoryLifecycle)
        {
            api.memorySourceSession = clue.packet.sessionIdentity; // 仅同一完整原包的来源身份。
        }
        return row;
    }

    // 首条原始记录识别未发布的连续采样或完整项目文档；孤立片段不授予完成状态。
    bool IsContinuousPlan(const archive::DecodedRecord& record)
    {
        const auto* raw = std::get_if<archive::RawRecordV1>(&record.body); // 计划属于 RawRecord v1。
        if (!raw)
        {
            return false;
        }
        const auto parsed = Ksword::Evidence::ParseJson(raw->metadataJson); // 与检查点共用的元数据语义。
        const auto* kind = parsed.ok() ? parsed.value.find("kind") : nullptr; // 报文类型字段。
        const auto* duration = parsed.ok() ? parsed.value.find("durationMs") : nullptr; // 零表示连续模式。
        std::string name; // 解码后的类型。
        std::uint64_t ms = 0; // 以毫秒保存的计划时长。
        if (!kind || !kind->tryGetString(name))
        {
            return false;
        }
        if (name == archive::kRawJsonDocumentPartKind)
        {
            return true; // 跨记录文档只能由项目检查点授予完成状态，孤立片段保持未完成。
        }
        return record.recordSequence == 1 && name == "etw-capture-plan-v1" && duration &&
            duration->type() == Ksword::Evidence::JsonType::UInt && duration->tryGetU64(ms) && ms == 0;
    }
}

// 只接受项目目录生成的绝对本地清单路径和规范采样 ID。
QString SampleRawSegmentPath(const SampleRequest& sample)
{
    const QFileInfo manifest(sample.manifestPath); // 已打开目录的冻结清单。
    const auto root = manifest.absolutePath(); // 与项目读取器相同的本地盘符路径。
    const QUuid id(sample.sample.id); // 校验目录分量，拒绝全零或非规范标识。
    if (!manifest.isAbsolute() || manifest.fileName().compare(QLatin1String("project.ksaproj"), Qt::CaseInsensitive) != 0 ||
        root.size() < 3 || root.at(1) != u':' || root.at(2) != u'/' ||
        id.isNull() || id.toString(QUuid::WithoutBraces) != sample.sample.id)
    {
        return {};
    }
    return QDir(root).filePath(QStringLiteral("samples/%1/raw/00000000000000000001.ksaseg").arg(sample.sample.id));
}

namespace
{
// 读取独立文件或无检查点的旧段；首条计划仅用于分派严格读取，不发布专用批次的部分结果。
// progress 可选：每个已核验块按条数累加到读取进度，不影响取消与发布判定。
// visitor 可选：整份文件只算一段，逐行 stage，整文件（及 API 尾记）核验通过才 commit，否则 discard。
// rowLimit 可选：保留的最近行数上限，完整信息流传 kUnlimitedRows（不裁剪）；核验范围不受影响。
SegmentSnapshot ReadStandalone(const QString& path, const CancelCheck& isCanceled, const SampleRequest* expected,
    bool* qtLive = nullptr, bool* callback = nullptr, const SegmentRowWindow& window = {},
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr,
    std::size_t rowLimit = kPreviewRows)
{
    OfflineRowVisitorScope rowVisitor(visitor); // 本文件这一段的旁路观察状态；漏掉的退出路径由析构补丢弃。
    SegmentSnapshot snapshot; // 只有通过实际检查的数据才发布。
    snapshot.path = path;
    snapshot.rowWindow = window;
    snapshot.checkpoint = expected ? SegmentCheckpoint::Unpublished : SegmentCheckpoint::NotRequested;
    if (isCanceled())
    {
        snapshot.end = SegmentEnd::Canceled;
        return snapshot;
    }
    const auto nativePath = QDir::toNativeSeparators(path).toStdWString(); // Win32 打开路径。
    const SegmentFile file{CreateFileW(nativePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
    if (file.handle == INVALID_HANDLE_VALUE)
    {
        // 打开失败时立即保存 Win32 码，界面据此区分“不存在 / 无权限 / 被占用”。
        snapshot.osError = static_cast<quint32>(GetLastError());
        return snapshot;
    }
    if (GetFileType(file.handle) != FILE_TYPE_DISK)
    {
        return snapshot;
    }
    if (expected && !MatchesProjectPath(file.handle, path))
    {
        snapshot.end = SegmentEnd::WrongSample;
        return snapshot;
    }

    // 首次只验证段头，冻结同一文件、大小和真实段身份。
    archive::SegmentScanOptions headerOptions; // 扫描边界阻止此轮读取正文。
    headerOptions.endOffset = archive::kSegmentHeaderBytes;
    const auto header = archive::ScanOpenSegment(file.handle, headerOptions);
    snapshot.fileBytes = header.fileBytes;
    if (!header.header)
    {
        snapshot.end = ScanEnd(header, archive::kSegmentHeaderBytes);
        snapshot.failureOffset = header.error.offset;
        snapshot.osError = header.status == archive::SegmentScanStatus::IoError ? header.error.win32Error : 0; // 读失败保留原 Win32 码。
        return snapshot;
    }
    const auto& identity = header.header->identity; // 由已通过 CRC 的段头提供。
    snapshot.projectId = UuidText(identity.project);
    snapshot.sampleId = UuidText(identity.sample);
    if (expected && (snapshot.projectId != expected->projectId || snapshot.sampleId != expected->sample.id ||
        identity.ordinal != 1 || identity.stream != archive::StreamKind::Raw))
    {
        snapshot.end = SegmentEnd::WrongSample;
        return snapshot; // 不发布错误段的记录、段号或前缀。
    }
    snapshot.ordinal = identity.ordinal;
    snapshot.stream = static_cast<quint32>(identity.stream);
    snapshot.prefixBytes = archive::kSegmentHeaderBytes;

    // 记录回调只接受经过共享扫描器验证的块和已理解的必需正文。
    const auto boundary = header.fileBytes; // 全文件核验，4096仅限制返回窗口，不再截断64MiB前缀。
    std::optional<SegmentEnd> stop; // Qt 预览提前停止的原因。
    Ksword::Evidence::ApiMonitorClueReadback api; // 导入段读到合法尾记前不发布行。
    bool apiImport = false; // 由首条记录声明的专用导入格式。
    std::deque<SegmentRow> apiRows; // 有界最近窗口，扫描会继续验证窗口外记录。
    SegmentProcessImages stagedImages; // 全段核验通过才交出的强实例名称，不保存窗口外事件。
    SegmentObjectDictionary stagedObjects; // 全段核验通过才交出的对象编号字典，窗口外记录也登记。
    SegmentActivitySummary stagedActivity; // 独立段与API导入的活动同样在完整核验后发布。
    quint64 eligibleRows = 0; // 本窗口上界内的真实可展示记录总数。
    bool ordinarySeen = false; // 窗口为空时也不重复将后续记录当作首条格式声明。
    QString stagedEtwPlanJson; // 旧式单段 ETW 档首条计划的原文草稿，整文件核验通过才写进快照。
    SegmentBehaviorHistory stagedBehavior;
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache behaviorRules;
    const auto behaviorDatabase = Ksword::BehaviorAnalysis::Rules::LoadApiPresetDatabase(behaviorRules);
    Ksword::Evidence::ApiTransferCandidateWindow<SegmentRow> transfers(
        {snapshot.projectId.toStdString(), snapshot.sampleId.toStdString(), {}, {}}); // 独立段仅消费当前文件。
    const auto body = archive::ScanOpenSegmentBodies(file.handle, identity, boundary,
        [&](const archive::SegmentIdentity& checkedIdentity, const archive::BlockInfo& block,
            const std::vector<archive::DecodedRecord>& records) {
            if (progress)
            {
                progress->add(records.size()); // 本块已通过封装与正文校验的记录数。
            }
            for (std::size_t index = 0; index < records.size(); ++index)
            {
                const auto& record = records.at(index); // 块内已校验的记录及正文。
                if (isCanceled())
                {
                    stop = SegmentEnd::Canceled;
                }
                else if (checkedIdentity.stream == archive::StreamKind::Raw &&
                    !ordinarySeen && !apiImport && apiRows.empty())
                {
                    const auto* raw = std::get_if<archive::RawRecordV1>(&record.body); // 已验证封装的首条记录。
                    SegmentRow first; // 仅作格式探测，严格扫描会重新构造可发布的行。
                    QtLiveTerminal terminal; // 首段允许是零观测的单独终止段。
                    if (raw && ProjectQtLiveMetadata(*raw, first, terminal) != QtLiveRecordKind::Other)
                    {
                        if (qtLive)
                        {
                            *qtLive = true; // 项目入口将重新核对连续目录及真实终段。
                        }
                        else
                        {
                            stop = SegmentEnd::IncompleteSample; // 单独文件不能证明Qt多段采样已结束。
                            snapshot.checkpoint = SegmentCheckpoint::Pending;
                        }
                        return false;
                    }
                }
                if (!stop && checkedIdentity.stream == archive::StreamKind::Raw && (apiImport || !ordinarySeen))
                {
                    const auto* raw = std::get_if<archive::RawRecordV1>(&record.body); // 已解封的 raw 元数据。
                    const auto metadata = raw ? Ksword::Evidence::ParseJson(raw->metadataJson) : Ksword::Evidence::JsonParseResult{}; // 首条记录的归档格式声明。
                    // 只读探测与回退打开之间可能出现首段。跟随档必须通过检查点入口发布。
                    const auto* kind = metadata.ok() ? metadata.value.find("kind") : nullptr; // 首记录的格式类别。
                    std::string format; // 首条记录声明的格式；仅用于拒绝不适用的回退。
                    if (kind && !apiImport)
                    {
                        kind->tryGetString(format);
                    }
                    if (record.recordSequence == 1 && raw && format == "etw-capture-plan-v1")
                    {
                        // 旧式单段 ETW 档的计划只有这一条记录：保留原文，连续采样的计划随后被判为未完成，草稿不会发布。
                        stagedEtwPlanJson = QString::fromUtf8(raw->metadataJson.data(),
                            static_cast<qsizetype>(raw->metadataJson.size()));
                    }
                    if (record.recordSequence == 1 && format == project::kProjectCallbackPlanKind)
                    {
                        // 无项目描述时无法核对回调计划；有项目时交给严格读侧重读整段。
                        if (callback)
                        {
                            *callback = true;
                        }
                        snapshot = {};
                        snapshot.path = path;
                        snapshot.failureOffset = record.recordOffset;
                        stop = SegmentEnd::CallbackProjectRequired;
                        return false;
                    }
                    // 只识别已退役来源的格式标记以拒绝归档；不读取其来源字段或检查点。
                    if (format == "sysmon-retained-plan-v1" || format == "sysmon-event8-v2-observation" ||
                        format == "sysmon-retained-end-v1")
                    {
                        stop = SegmentEnd::Unsupported;
                        // 仅交回诊断锚点，不让通用 raw 投影发布任何记录或段身份。
                        snapshot = {};
                        snapshot.path = path;
                        snapshot.failureOffset = record.recordOffset;
                        return false;
                    }
                    if (record.recordSequence == 1 && format == project::kApiFollowPlanKind)
                    {
                        stop = SegmentEnd::IncompleteSample;
                        snapshot.checkpoint = metadata.value.find(project::kApiFollowCheckpointField) ? SegmentCheckpoint::Pending
                            : SegmentCheckpoint::ApiLegacyUnpublished;
                        return false;
                    }
                    apiImport = apiImport || (record.recordSequence == 1 && raw && metadata.ok() &&
                        Ksword::Evidence::IsApiMonitorClueImport(metadata.value));
                    if (apiImport)
                    {
                        std::optional<Ksword::Evidence::ArchivedApiMonitorClue> clue; // 尾记不会产生表格行。
                        if (!raw || !metadata.ok() || record.recordSequence != api.clues + 1 ||
                            !api.Accept(metadata.value, raw->inlineRawData, clue))
                        {
                            stop = SegmentEnd::Invalid;
                        }
                        else
                        {
                            // 整段的校验水位与最近窗口容量独立推进。
                            const auto end = index + 1 < records.size() ? records.at(index + 1).recordOffset : block.endOffset;
                            if (clue)
                            {
                                auto row = ProjectApiClue(*clue, checkedIdentity, record, end); // 名称先进入本段草稿。
                                RememberOfflineProcessNames(stagedImages, row);
                                transfers.Accept(*clue, row, checkedIdentity.ordinal, record.recordSequence);
                                AddSegmentActivity(stagedActivity, row); // 导入单段通过原尾记后才发布。
                                if (!StageBehaviorRow(stagedBehavior, row, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected)) return false;
                                // 暂存点：与活动草稿同批、在窗口裁剪之前，窗口外的线索也交给观察者；尾记通过后随整段提交。
                                rowVisitor.stage(row);
                                if (!window.contains(project::ProjectEvidenceLane::Primary, row.sequence))
                                {
                                    snapshot.prefixBytes = end;
                                    continue; // 上界外仍完整核验并聚合强实例，不进入UI窗口。
                                }
                                ++eligibleRows;
                                if (apiRows.size() == rowLimit)
                                {
                                    apiRows.pop_front(); // 完整信息流的上限是哨兵值，这里永远不会淘汰。
                                }
                                apiRows.push_back(std::move(row));
                            }
                            snapshot.prefixBytes = end;
                            continue;
                        }
                    }
                }
                if (!stop && !ordinarySeen && IsContinuousPlan(record))
                {
                    stop = SegmentEnd::IncompleteSample;
                    snapshot.checkpoint = SegmentCheckpoint::Pending;
                }
                else if (!stop && (record.flags & archive::kRequiredRecord) && std::holds_alternative<std::monostate>(record.body))
                {
                    stop = SegmentEnd::Unsupported;
                }
                if (stop)
                {
                    snapshot.failureOffset = record.recordOffset;
                    return false;
                }

                // Stored 记录无填充，下一记录或块尾即为当前记录的精确边界。
                const auto end = index + 1 < records.size() ? records.at(index + 1).recordOffset : block.endOffset;
                auto row = ProjectRecord(checkedIdentity, record, end); // 不借用扫描内存。
                RememberOfflineProcessNames(stagedImages, row); // 窗口外强报头名也先进入本段草稿。
                RememberOfflineObject(stagedObjects, row); // 网络流里的对象编号同样先进本段草稿。
                AddSegmentActivity(stagedActivity, row);
                ordinarySeen = true;
                if (!StageBehaviorRow(stagedBehavior, row, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected)) return false;
                // 暂存点：放在规则求值之后，ETW 行此时已按需解码；窗口裁剪之前，窗口外的行同样暂存。
                rowVisitor.stage(row);
                // 逐条验证完整文件，只对本来源上界内的行累计并保留最近窗口。
                if (window.contains(project::ProjectEvidenceLane::Primary, row.sequence))
                {
                    ++eligibleRows;
                    if (static_cast<std::size_t>(snapshot.rows.size()) == rowLimit)
                    {
                        snapshot.rows.removeFirst(); // 完整信息流的上限是哨兵值，这里永远不会淘汰。
                    }
                    snapshot.rows.append(std::move(row));
                }
                snapshot.prefixBytes = end;
            }
            return true;
        });
    // 把工作线程取消、解码失败及封装回执分开报告。
    if (stop)
    {
        snapshot.end = *stop;
    }
    else if (isCanceled())
    {
        snapshot.end = SegmentEnd::Canceled;
    }
    else if (body.bodyFailure.issue != archive::BodyIssue::None)
    {
        snapshot.end = body.bodyFailure.issue == archive::BodyIssue::JsonBudget ? SegmentEnd::PreviewLimit : SegmentEnd::Invalid;
        snapshot.failureOffset = body.bodyFailure.recordOffset;
    }
    else
    {
        snapshot.end = ScanEnd(body.framing, boundary);
        snapshot.failureOffset = body.framing.error.offset;
        snapshot.osError = body.framing.status == archive::SegmentScanStatus::IoError ? body.framing.error.win32Error : 0; // 正文读失败同样保留 Win32 码。
        if (snapshot.end == SegmentEnd::PreviewLimit && !snapshot.failureOffset)
        {
            snapshot.failureOffset = snapshot.prefixBytes;
        }
    }
    // API 导入只有在校验完整文件和尾记后才交出行，失败重读保留页面旧结果。
    if (apiImport && snapshot.end == SegmentEnd::Complete)
    {
        if (api.ended)
        {
            snapshot.hasArchivedApi = true;
            snapshot.apiArchiveSource = api.source; // 空历史窗口也保留已核验尾记声明的来源。
            snapshot.verifiedRows = api.clues;
            snapshot.verifiedApiClueRows = api.clues;
            // 尾记中的输入类型只随整段已核验的行发布，不影响被动跟随档。
            for (auto& row : apiRows)
            {
                row.archivedApi->archiveSource = api.source;
            }
            snapshot.rows.assign(std::make_move_iterator(apiRows.begin()), std::make_move_iterator(apiRows.end()));
            snapshot.transferCandidates.assign(transfers.Candidates().begin(), transfers.Candidates().end());
            snapshot.transferCandidateCount = transfers.CandidateCount();
            snapshot.apcTransferCandidates.assign(transfers.ApcCandidates().begin(), transfers.ApcCandidates().end());
            snapshot.apcTransferCandidateCount = transfers.ApcCandidateCount();
            snapshot.contextTransferCandidates.assign(transfers.ContextCandidates().begin(), transfers.ContextCandidates().end());
            snapshot.contextTransferCandidateCount = transfers.ContextCandidateCount();
            for (auto& candidate : snapshot.contextTransferCandidates) // candidate 为整段及尾记核验后的双方副本。
            {
                candidate.write.archivedApi->archiveSource = api.source;
                candidate.context.archivedApi->archiveSource = api.source;
            }
            snapshot.evictedTransferWrites = transfers.EvictedWrites();
            snapshot.sectionMapRequests = transfers.Requests();
            snapshot.evictedSectionMaps = transfers.EvictedRequests();
            if (expected && !snapshot.sectionMapRequests.empty())
            {
                std::string hash; // 同一只读文件句柄上的完整已验 API 段摘要。
                if (project::ProjectStorage::HashArchivePrefix(file.handle, snapshot.prefixBytes, hash))
                {
                    // 只复用原分支已经取得的实际摘要；候选双方独立按来源/段号接线，不新增hash调用。
                    Ksword::Evidence::CommitApiTransferCandidateSegment(snapshot.transferCandidates,
                        snapshot.apcTransferCandidates, snapshot.contextTransferCandidates,
                        {snapshot.projectId.toStdString(), snapshot.sampleId.toStdString(), {}, {}}, identity.ordinal, hash);
                    for (auto& mapping : snapshot.sectionMapRequests)
                    {
                        Ksword::Evidence::CommitApiTransferEvidenceSha256(
                            {snapshot.projectId.toStdString(), snapshot.sampleId.toStdString(), {}, {}},
                            mapping.evidence, identity.ordinal, hash, {}, mapping.sha256);
                        mapping.row.archivedApi->archiveSource = api.source;
                    }
                }
            }
            for (auto& candidate : snapshot.apcTransferCandidates) // 尾记来源仅在完整导入通过后发布。
            {
                candidate.write.archivedApi->archiveSource = api.source;
                candidate.queue.archivedApi->archiveSource = api.source;
            }
            for (auto& candidate : snapshot.transferCandidates)
            {
                candidate.write.archivedApi->archiveSource = api.source;
                candidate.threadCreate.archivedApi->archiveSource = api.source;
            }
        }
        else
        {
            snapshot.end = SegmentEnd::Invalid;
        }
    }
    // 项目仅有段头时无从核对来源或终态；独立段仍允许诊断性空预览。
    if (expected && snapshot.end == SegmentEnd::Complete && snapshot.prefixBytes == archive::kSegmentHeaderBytes)
    {
        snapshot.end = SegmentEnd::IncompleteSample;
    }
    // 只有整文件及API尾记均通过才开放导航；损坏前缀继续保留原诊断，不能伪称完整。
    if (snapshot.end == SegmentEnd::Complete)
    {
        snapshot.windowRowCounts[project::ProjectEvidenceLane::Primary] = eligibleRows;
        for (auto& row : stagedBehavior.rows)
            if (row.archivedApi) row.archivedApi->archiveSource = api.source;
        MergeSegmentBehaviorHistory(snapshot.behaviorHistory, stagedBehavior);
        snapshot.rowWindowAvailable = true;
        MergeOfflineProcessNames(snapshot.processImages, std::move(stagedImages));
        MergeOfflineObjects(snapshot.objects, std::move(stagedObjects)); // 坏段不会贡献对象编号。
        MergeSegmentActivity(snapshot.activity, stagedActivity);
        snapshot.etwPlanJson = std::move(stagedEtwPlanJson); // 旧式单段 ETW 计划随整文件一同发布，其它格式保持空串。
        // 提交点：整文件（API 导入另含尾记）核验通过，本段草稿刚并入快照，观察者同步提交。
        rowVisitor.commit();
    }
    else
    {
        // 文件损坏、取消、未完成或格式不受支持：本段草稿全部作废，观察者同步丢弃。
        rowVisitor.discard();
    }
    snapshot.hasArchivedEtw = std::any_of(snapshot.rows.cbegin(), snapshot.rows.cend(),
        [](const SegmentRow& row) { return row.liveEtw.has_value(); }); // 来源能力取当前窗口，不借旧窗口状态。
    // 旧档诊断也不能把已识别的连续首段或取消的结果提交到页面。
    if (snapshot.end == SegmentEnd::IncompleteSample || snapshot.end == SegmentEnd::Canceled ||
        snapshot.end == SegmentEnd::InvalidCheckpoint)
    {
        SegmentSnapshot pending; // 仅返回稳定的请求锚点和状态，不发布未提交数据。
        pending.path = path;
        pending.end = snapshot.end;
        pending.checkpoint = snapshot.checkpoint;
        pending.failedOrdinal = snapshot.end == SegmentEnd::InvalidCheckpoint ? 1 : 0;
        return pending;
    }
    return snapshot;
}

// 只在整段通过验证后推进共享窗口，坏段没有机会移出已核验的旧行。
// rowLimit：保留的最近行数上限，完整信息流传 kUnlimitedRows，此时只追加不淘汰。
void MergePage(std::deque<SegmentRow>& rows, std::deque<SegmentRow>& page, std::size_t rowLimit)
{
    for (auto& row : page)
    {
        if (rows.size() == rowLimit)
        {
            rows.pop_front();
        }
        rows.push_back(std::move(row));
    }
}

// 摘要独立于原始热窗口；原始行保持连续尾窗，翻页不能跳过中间记录。
// rowLimit：保留的最近行数上限，完整信息流传 kUnlimitedRows，此时不裁剪。
void TrimApiRows(std::deque<SegmentRow>& rows, std::size_t rowLimit)
{
    // 摘要另有独立窗口，原始行必须保留连续尾窗，翻页才能覆盖中间所有原包。
    while (rows.size() > rowLimit) rows.pop_front();
}

// 把已核验页接到 API 窗口末尾，再按 rowLimit 裁剪最旧的行。
void MergeApiPage(std::deque<SegmentRow>& rows, std::deque<SegmentRow>& page, std::size_t rowLimit)
{
    rows.insert(rows.end(), std::make_move_iterator(page.begin()), std::make_move_iterator(page.end()));
    TrimApiRows(rows, rowLimit);
}

// 统一项目首段锚点和采样身份。保留可筛选的 ETW 头，包括纯 raw 头。
void FinishProjectReplay(const SampleRequest& expected, std::deque<SegmentRow>& rows, SegmentSnapshot& snapshot)
{
    snapshot.projectId = expected.projectId;
    snapshot.sampleId = expected.sample.id;
    snapshot.ordinal = 1;
    snapshot.stream = static_cast<quint32>(archive::StreamKind::Raw);
    snapshot.hasArchivedEtw = std::any_of(rows.cbegin(), rows.cend(),
        [](const auto& row) { return row.liveEtw.has_value(); });
    snapshot.rows.assign(std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
}

// 同一采样的连续 Qt raw 文件逐段整体验证，找不到下一段时只报告已验证的中间前缀。
// visitor 可选：每个 raw 文件是一段，逐行 stage，整文件及 Qt 语义核验通过才 commit，否则 discard。
// rowLimit 可选：保留的最近行数上限，完整信息流传 kUnlimitedRows（不裁剪）。
SegmentSnapshot ReadQtRawReplay(const QString& path, const CancelCheck& isCanceled, const SampleRequest& expected,
    const project::ProjectDocument& document, const std::string& sampleId, quint64 maxSegments,
    const SegmentRowWindow& window, OfflineReadProgressCounter* progress = nullptr,
    const OfflineRowVisitor* visitor = nullptr, std::size_t rowLimit = kPreviewRows)
{
    OfflineRowVisitorScope rowVisitor(visitor); // 逐段旁路观察状态；漏掉的退出路径由析构补丢弃。
    SegmentSnapshot snapshot; // 返回页只拥有已验证的文件信息及观测行。
    snapshot.path = path;
    std::deque<SegmentRow> rows; // 跨段保留最近窗口。
    quint64 previousSource = 0; // 已通过整段验证的原观测水位，允许队列丢弃导致的跳号。
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache behaviorRules;
    const auto behaviorDatabase = Ksword::BehaviorAnalysis::Rules::LoadApiPresetDatabase(behaviorRules);
    for (quint64 ordinal = 1; !isCanceled(); ++ordinal)
    {
        // 预算只在已提交段边界检查，已验证窗口仍可用于自动预览。
        if (maxSegments && ordinal > maxSegments)
        {
            snapshot.end = SegmentEnd::PreviewLimit;
            break;
        }
        std::deque<SegmentRow> page; // 暂存当前候选段的观测行。
        SegmentActivitySummary stagedActivity; // 坏段不能贡献累计活动。
        SegmentProcessImages stagedImages; // 本段强报头资料，完整文件及Qt语义核验后才提交。
        std::optional<QtLiveTerminal> terminal; // 同段终止记录，必须是最后一条。
        auto source = previousSource; // 候选段的原观测水位。
        SegmentBehaviorHistory stagedBehavior;
        quint64 invalidOffset = 0; // 语义错误位置优先于共享扫描器的停止位置。
        quint64 eligibleRows = 0; // 本段窗口内观测数，整段核验成功后才发布。
        // raw 写入器分配连续封装序号。共有项目读取器核对固定路径、身份和整个文件。
        const project::ProjectRawEvidenceRead request{document.Info()->projectId, sampleId, ordinal,
            std::nullopt, snapshot.verifiedRows,
            [&](const archive::SegmentIdentity& identity, const archive::BlockInfo& block,
                const std::vector<archive::DecodedRecord>& records) {
                if (progress)
                {
                    progress->add(records.size()); // 本块已通过共享读取器校验的记录数。
                }
                for (std::size_t index = 0; index < records.size(); ++index)
                {
                    if (isCanceled())
                    {
                        return false;
                    }
                    // Stored 块内无填充，下一记录或块端点即当前记录的边界。
                    const auto& record = records.at(index); // 共享读取器已验证封装类型与序号。
                    const auto end = index + 1 < records.size() ? records.at(index + 1).recordOffset : block.endOffset; // 本记录端点。
                    SegmentRow row; // 先验证 Qt 语义，再填入不可变归档坐标。
                    QtLiveTerminal candidate; // 只有终止类型会提供统计。
                    const auto kind = ProjectQtLiveMetadata(std::get<archive::RawRecordV1>(record.body), row, candidate);
                    if (!terminal && kind == QtLiveRecordKind::Terminal && candidate.observed >= source &&
                        candidate.observed - candidate.dropped == record.recordSequence - 1)
                    {
                        terminal = candidate;
                        continue;
                    }
                    if (terminal || kind != QtLiveRecordKind::Observation || !row.liveSourceSequence ||
                        *row.liveSourceSequence <= source)
                    {
                        invalidOffset = record.recordOffset;
                        return false;
                    }

                    // 只保留声明的进程活动或 ETW 头，不生成任何载荷或跨流引用。
                    source = *row.liveSourceSequence;
                    row.sequence = record.recordSequence;
                    row.offset = record.recordOffset;
                    row.segmentOrdinal = identity.ordinal;
                    row.type = record.recordType;
                    row.version = record.recordSchemaVersion;
                    row.decoded = true;
                    row.payloadBytes = static_cast<quint32>(end - record.recordOffset - archive::kRecordHeaderBytes);
                    RememberOfflineProcessNames(stagedImages, row); // 淘汰或排除前收集，弱payload名不具备创建代次。
                    AddSegmentActivity(stagedActivity, row); // 窗口淘汰前保留已读活动，整段成功才发布。
                    if (!StageBehaviorRow(stagedBehavior, row, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected)) return false;
                    // 暂存点：与活动草稿同批、在窗口裁剪之前；本文件核验通过后随段提交。
                    rowVisitor.stage(row);
                    if (!window.contains(project::ProjectEvidenceLane::Primary, row.sequence))
                    {
                        continue; // 上界仅限制保留窗口，完整观测连续性和终段仍照常验证。
                    }
                    ++eligibleRows;
                    if (page.size() == rowLimit)
                    {
                        page.pop_front(); // 完整信息流的上限是哨兵值，这里永远不会淘汰。
                    }
                    page.push_back(std::move(row));
                }
                return true;
            }, std::nullopt}; // 逐块有界解码整个已发布文件，不以字节预览配额代替终段核验。
        archive::RawEvidenceScanResult raw; // 只有完整文件的实际端点可提交。
        const auto result = document.ReadRawEvidenceSegment(request, raw);
        if (isCanceled())
        {
            rowVisitor.discard(); // 取消：本段草稿不提交，观察者同步丢弃。
            break;
        }
        if (result.error == project::ProjectError::NotFound)
        {
            rowVisitor.discard(); // 下一段尚未发布：没有可提交的段，按丢弃处理（本段无暂存时不通知）。
            snapshot.end = SegmentEnd::IncompleteSample;
            break;
        }

        const auto& framing = raw.segment.framing; // 段文件自身的包络回执。
        if (!result || !raw.checked || !raw.VerifiedBoundary(*raw.checked) || raw.checked->byteOffset != framing.fileBytes)
        {
            rowVisitor.discard(); // 本段核验失败：草稿行与 page 一同作废。
            snapshot.end = !result ? (result.error == project::ProjectError::LimitExceeded ? SegmentEnd::PreviewLimit
                : SegmentEnd::Unavailable) : SegmentEnd::Invalid;
            snapshot.failedOrdinal = ordinal;
            snapshot.failureOffset = invalidOffset ? invalidOffset : raw.invalidRecordOffset;
            if (!snapshot.failureOffset)
            {
                snapshot.failureOffset = raw.segment.bodyFailure.recordOffset ? raw.segment.bodyFailure.recordOffset
                    : framing.error.offset;
            }
            break;
        }

        MergePage(rows, page, rowLimit);
        MergeSegmentActivity(snapshot.activity, stagedActivity);
        rowVisitor.commit(); // 提交点：本文件整段及 Qt 语义核验通过，活动草稿刚并入快照，观察者同步提交。
        MergeOfflineProcessNames(snapshot.processImages, std::move(stagedImages)); // 坏段不会贡献名称或路径。
        previousSource = source;
        MergeSegmentBehaviorHistory(snapshot.behaviorHistory, stagedBehavior);
        snapshot.windowRowCounts[project::ProjectEvidenceLane::Primary] += eligibleRows;
        snapshot.rowWindowAvailable = true;
        snapshot.checkpoint = SegmentCheckpoint::QtRawVerified;
        snapshot.lastVerifiedOrdinal = ordinal;
        snapshot.verifiedRows = raw.checked->lastSequence;
        snapshot.fileBytes = framing.fileBytes;
        snapshot.prefixBytes = raw.checked->byteOffset;
        if (terminal)
        {
            snapshot.qtArchiveDropped = terminal->dropped;
            snapshot.end = SegmentEnd::Complete;
            break;
        }
    }

    if (isCanceled())
    {
        snapshot = {};
        snapshot.path = path;
        snapshot.end = SegmentEnd::Canceled;
    }
    else if (snapshot.lastVerifiedOrdinal)
    {
        FinishProjectReplay(expected, rows, snapshot);
    }
    return snapshot;
}

// 从首段开始核对被动 API 标记。同一文件句柄上的投影只在整段和散列均通过后才发布。
// visitor 可选：每个 API 检查点段是一段，逐行 stage，检查点读侧整段核验通过才 commit，否则 discard；
// 会话游标复用的已核验段不再回调。
// rowLimit 可选：保留的最近行数上限，完整信息流传 kUnlimitedRows（不裁剪）。
SegmentSnapshot ReadApiFollowReplay(const QString& path, const CancelCheck& isCanceled, const SampleRequest& expected,
    const project::ProjectDocument& document, const std::string& sampleId, quint64 maxSegments,
    SegmentProjection projection, bool& mixedEtw, const SegmentRowWindow& window, replay_detail::ApiCursor* cursor,
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr,
    std::size_t rowLimit = kPreviewRows)
{
    OfflineRowVisitorScope rowVisitor(visitor); // 逐段旁路观察状态；漏掉的退出路径由析构补丢弃。
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache behaviorRules;
    const auto behaviorDatabase = PrepareBehaviorDatabase(cursor, behaviorRules);
    SegmentSnapshot snapshot = cursor ? cursor->snapshot : SegmentSnapshot{};
    snapshot.rows.clear(); // 工作游标保存各通道原窗口，发布列表每次重新组合。
    snapshot.failureOffset = snapshot.failedOrdinal = 0;
    snapshot.apiSegmentsRead = 0;
    snapshot.apiSegmentsReused = snapshot.lastVerifiedOrdinal;
    snapshot.path = path;
    if (!snapshot.lastVerifiedOrdinal) snapshot.checkpoint = SegmentCheckpoint::Pending;
    std::deque<SegmentRow> rows = cursor ? cursor->rows : std::deque<SegmentRow>{};
    project::ProjectApiCheckpoint checkpoint = cursor ? cursor->checkpoint : project::ProjectApiCheckpoint{};
    auto transfers = cursor && cursor->transfers ? *cursor->transfers
        : Ksword::Evidence::ApiTransferCandidateWindow<SegmentRow>({expected.projectId.toStdString(), sampleId, {}, {}});
    std::string sourceEpoch = cursor ? cursor->epoch : std::string{};
    auto capturedPlan = cursor ? cursor->plan : Ksword::Evidence::JsonValue{};
    mixedEtw = checkpoint.mixedEtw;
    snapshot.end = checkpoint.finalSegment ? SegmentEnd::Complete : SegmentEnd::IncompleteSample;
    for (quint64 ordinal = checkpoint.finalSegment || checkpoint.ordinal == UINT64_MAX ? 0 : checkpoint.ordinal + 1;
        ordinal && !isCanceled(); ++ordinal)
    {
        if (maxSegments && ordinal > maxSegments)
        {
            snapshot.end = SegmentEnd::PreviewLimit;
            break;
        }
        std::deque<SegmentRow> page; // 本段尚未通过水位核验的临时投影。
        SegmentActivitySummary stagedActivity; // API完整段提交前的活动草稿。
        SegmentProcessImages stagedImages; // 当前段全部API强实例，和page一同通过检查点后发布。
        quint64 pageClues = 0; // 该段线索总数，独立于最近窗口容量。
        SegmentBehaviorHistory stagedBehavior;
        quint64 eligibleRows = 0; // 本段窗口内行数，验证失败时不推进导航。
        auto stagedTransfers = transfers; // 本段失败时不提交链状态或候选。
        auto stagedEpoch = sourceEpoch; // 未通过的首段声明不能污染已发布来源。
        auto stagedPlan = capturedPlan; // 坏段不能将未核验映像资料贴到已发布窗口。
        const auto read = project::ReadApiCheckpoint(document, sampleId, ordinal, ordinal > 1 ? &checkpoint : nullptr,
            checkpoint, [&](const archive::SegmentIdentity& identity, const archive::BlockInfo& block,
                 const std::vector<archive::DecodedRecord>& records) {
                if (progress)
                {
                    progress->add(records.size()); // 本块已通过检查点读侧校验的 API 记录数。
                }
                for (std::size_t index = 0; index < records.size(); ++index)
                {
                    if (isCanceled())
                    {
                        return false;
                    }
                    const auto& record = records.at(index); // 共享验证器保证本记录是有效 RawRecord。
                    const auto end = index + 1 < records.size() ? records.at(index + 1).recordOffset : block.endOffset;
                    const auto& raw = std::get<archive::RawRecordV1>(record.body); // 仅在回调期间借用。
                    auto clue = project::ReadCommittedApiPacket(raw); // 普通调用与分类线索共享原包核验。
                    if (clue)
                    {
                        clue->processImage = project::ReadCommittedApiProcessImage(stagedPlan, *clue);
                        stagedTransfers.ObserveUnclassifiedSectionView(*clue, identity.ordinal,
                            record.recordSequence, stagedEpoch); // 坏AASM2不因分类或显示筛选跳过。
                    }
                    else
                    {
                        const auto metadata = Ksword::Evidence::ParseJson(raw.metadataJson);
                        if (metadata.ok() && project::ProjectStorage::IsString(metadata.value, "kind",
                            project::kApiFollowDocumentPartKind))
                        {
                            continue; // 长文档物理片段已由检查点完整消费，不充当API事件或展示行。
                        }
                    }
                    const bool classified = clue && clue->clue != nullptr; // 分类字段是借用指针；规则页配额仍只统计分类线索。
                    pageClues += classified;
                    auto row = clue ? ProjectApiClue(*clue, identity, record, end) : ProjectRecord(identity, record, end); // 本段草稿行。
                    RememberOfflineProcessNames(stagedImages, row); // 上界外或未分类API也可能提供真实名称。
                    AddSegmentActivity(stagedActivity, row);
                    if (projection == SegmentProjection::Overview &&
                        !StageBehaviorRow(stagedBehavior, row, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected)) return false;
                    // 暂存点：与活动草稿同批，在分类筛选和窗口裁剪之前，未分类调用和窗口外的行也交给观察者。
                    rowVisitor.stage(row);
                    if (!classified && projection == SegmentProjection::ApiClues)
                    {
                        continue;
                    }
                    if (classified)
                    {
                        stagedTransfers.Accept(*clue, row, identity.ordinal, record.recordSequence, stagedEpoch);
                    }
                    if (!window.contains(project::ProjectEvidenceLane::Primary, row.sequence))
                    {
                        continue; // 完整传播关联继续核验，不因历史窗口漏掉后续事实。
                    }
                    ++eligibleRows;
                    // 段内草稿超过两倍上限先裁一次；完整信息流不设上限，跳过以免 2 倍哨兵值溢出。
                    if (rowLimit != kUnlimitedRows && page.size() >= 2 * rowLimit) TrimApiRows(page, rowLimit);
                    page.push_back(std::move(row));
                }
                return true;
            }, project::ProjectEvidenceLane::Primary,
            [&](const Ksword::Evidence::JsonValue& plan) { // plan 是共享读侧重组且核验后的完整计划；失败时不发布本段草稿。
                if (isCanceled() || !project::ProjectStorage::GetUuid(plan, "sourceEpoch", stagedEpoch))
                {
                    return false;
                }
                stagedPlan = plan; // 同时兼容旧完整文档和分片文档，不把首条分片元数据当作计划。
                return true;
            });
        if (!read)
        {
            // 检查点缺失、核验失败或回调中途取消：本段草稿全部作废，观察者同步丢弃。
            rowVisitor.discard();
            snapshot.end = read.error == project::ProjectError::NotFound ? SegmentEnd::IncompleteSample : SegmentEnd::InvalidCheckpoint;
            snapshot.failedOrdinal = read.error == project::ProjectError::NotFound ? 0 : ordinal;
            break;
        }
        ++snapshot.apiSegmentsRead;

        // 累计水位包含未分类包与计划，API 筛选只作用于当前窗口里的已知线索。
        // 摘要赋值仍可能分配失败；先完成本段草稿，再发布，避免失败改写旧候选前缀。
        stagedTransfers.CommitSegment(ordinal, checkpoint.rawSha256, stagedEpoch);
        stagedTransfers.CommitSectionViews(checkpoint, checkpoint.terminalDocument); // 原连续核验后发布完整回放，不以预览行当历史。
        transfers = std::move(stagedTransfers);
        MergeOfflineProcessNames(snapshot.processImages, std::move(stagedImages)); // 坏段名称不会污染已核验前缀。
        sourceEpoch = std::move(stagedEpoch);
        capturedPlan = std::move(stagedPlan);
        if (snapshot.apiPlanJson.isEmpty() && !capturedPlan.isNull())
        {
            // 计划原文：共享读侧已核对各段计划摘要一致，只在首个提交段序列化一次；会话复用的快照已带此字段。
            snapshot.apiPlanJson = QString::fromStdString(Ksword::Evidence::WriteJson(capturedPlan));
        }
        mixedEtw = checkpoint.mixedEtw;
        snapshot.apiArchiveSource = checkpoint.source;
        snapshot.recordedRulePresetSet = QString::fromStdString(checkpoint.rulePresetSet);
        snapshot.recordedRuleSourceSha256 = QString::fromStdString(checkpoint.ruleSourceSha256);
        if (checkpoint.source == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe)
        {
            // 整页通过核验后才为合作线索标记流水号来源。
            for (auto& row : page)
            {
                if (row.archivedApi)
                {
                    row.archivedApi->archiveSource = checkpoint.source;
                }
            }
        }
        MergeApiPage(rows, page, rowLimit);
        for (auto& row : stagedBehavior.rows)
            if (row.archivedApi) row.archivedApi->archiveSource = checkpoint.source;
        MergeSegmentBehaviorHistory(snapshot.behaviorHistory, stagedBehavior);
        MergeSegmentActivity(snapshot.activity, stagedActivity);
        rowVisitor.commit(); // 提交点：本段检查点、原始前缀摘要均通过，草稿刚并入快照，观察者同步提交。
        snapshot.checkpoint = SegmentCheckpoint::ApiRawVerified;
        snapshot.windowRowCounts[project::ProjectEvidenceLane::Primary] += eligibleRows;
        snapshot.rowWindowAvailable = true; // 规则回放也使用真实来源窗口，不能把最近分类页当作全部。
        snapshot.lastVerifiedOrdinal = ordinal;
        snapshot.verifiedRows = checkpoint.rawEnd.lastSequence;
        snapshot.verifiedApiClueRows += pageClues;
        snapshot.apiFollowSourceRows = checkpoint.lastSourceSequence;
        snapshot.fileBytes = checkpoint.rawFileBytes;
        snapshot.prefixBytes = checkpoint.rawEnd.byteOffset;
        if (checkpoint.finalSegment)
        {
            if (!checkpoint.startup.isNull())
            {
                // 只在完整终段核验成功后发布，详情、复制和导出共用此份回执。
                snapshot.apiStartupJson = QString::fromStdString(Ksword::Evidence::WriteJson(checkpoint.startup));
            }
            if (!checkpoint.processExit.isNull())
            {
                snapshot.apiProcessExitJson = QString::fromStdString(Ksword::Evidence::WriteJson(checkpoint.processExit));
            }
            if (!checkpoint.termination.isNull())
            {
                snapshot.apiTerminationJson = QString::fromStdString(Ksword::Evidence::WriteJson(checkpoint.termination));
            }
            if (!checkpoint.captureIntegrity.isNull())
            {
                // 零线索和局部命中同样保留真实采集缺口，详情不依赖当前行是否存在。
                snapshot.apiCaptureIntegrityJson = QString::fromStdString(Ksword::Evidence::WriteJson(checkpoint.captureIntegrity));
            }
            snapshot.end = SegmentEnd::Complete;
            break;
        }
    }
    if (isCanceled())
    {
        snapshot = {};
        snapshot.path = path;
        snapshot.end = SegmentEnd::Canceled;
    }
    else if (snapshot.lastVerifiedOrdinal)
    {
        FinishProjectReplay(expected, rows, snapshot);
        snapshot.transferCandidates.assign(transfers.Candidates().begin(), transfers.Candidates().end());
        snapshot.transferCandidateCount = transfers.CandidateCount();
        snapshot.apcTransferCandidates.assign(transfers.ApcCandidates().begin(), transfers.ApcCandidates().end());
        snapshot.apcTransferCandidateCount = transfers.ApcCandidateCount();
        snapshot.contextTransferCandidates.assign(transfers.ContextCandidates().begin(), transfers.ContextCandidates().end());
        snapshot.contextTransferCandidateCount = transfers.ContextCandidateCount();
        snapshot.sectionMapRequests = transfers.Requests();
        snapshot.evictedSectionMaps = transfers.EvictedRequests();
        for (auto& mapping : snapshot.sectionMapRequests)
        {
            mapping.row.archivedApi->archiveSource = snapshot.apiArchiveSource;
        }
        for (auto& candidate : snapshot.contextTransferCandidates) // candidate 只来自已提交段草稿。
        {
            candidate.write.archivedApi->archiveSource = snapshot.apiArchiveSource;
            candidate.context.archivedApi->archiveSource = snapshot.apiArchiveSource;
        }
        snapshot.evictedTransferWrites = transfers.EvictedWrites();
        for (auto& candidate : snapshot.apcTransferCandidates) // 与线程创建共享已核验段事务。
        {
            candidate.write.archivedApi->archiveSource = snapshot.apiArchiveSource;
            candidate.queue.archivedApi->archiveSource = snapshot.apiArchiveSource;
        }
        for (auto& candidate : snapshot.transferCandidates)
        {
            candidate.write.archivedApi->archiveSource = snapshot.apiArchiveSource;
            candidate.threadCreate.archivedApi->archiveSource = snapshot.apiArchiveSource;
        }
        snapshot.hasArchivedApi = std::any_of(snapshot.rows.cbegin(), snapshot.rows.cend(),
            [](const SegmentRow& row) { return row.archivedApi.has_value(); });
        // 原后台任务逐段核验并投影，不为512条展示窗口先持有全链正文。
        snapshot.nativeExecution = Ksword::Evidence::ReadApiNativeExecutionProjection<SegmentRow>(
            document, {document.Info()->projectId, sampleId, {}, {}}, snapshot.transferCandidates,
            snapshot.apcTransferCandidates, snapshot.contextTransferCandidates,
            snapshot.sectionMapRequests, snapshot.evictedSectionMaps, isCanceled, cursor ? &cursor->native : nullptr);
    }
    if (cursor && !isCanceled() && snapshot.lastVerifiedOrdinal && !snapshot.failedOrdinal
        && (snapshot.end == SegmentEnd::Complete || snapshot.end == SegmentEnd::IncompleteSample))
    {
        cursor->snapshot = snapshot;
        cursor->snapshot.rows.clear();
        cursor->rows.assign(snapshot.rows.cbegin(), snapshot.rows.cend());
        cursor->checkpoint = std::move(checkpoint);
        cursor->transfers = std::move(transfers);
        cursor->epoch = std::move(sourceEpoch);
        cursor->plan = std::move(capturedPlan);
    }
    return snapshot;
}

// 复用 ETW 检查点和原包投影，通道号同时约束检查点、实际读取路径及行锚点。
// visitor 可选：每个 ETW 检查点段是一段，逐行 stage，双流校验、段间连续性和进程启动关联全部通过才 commit，否则 discard；
// 进程启动关联行在关联核验、解码之后才 stage；会话游标复用的已核验段不再回调。
// rowLimit 可选：保留的最近行数上限，完整信息流传 kUnlimitedRows（不裁剪）。
SegmentSnapshot ReadEtwReplay(const QString& path, const CancelCheck& isCanceled, const SampleRequest& expected,
    const project::ProjectDocument& document, const std::string& sampleId, quint64 maxSegments,
    project::ProjectEvidenceLane lane, const SegmentRowWindow& window, replay_detail::EtwCursor* cursor,
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr,
    std::size_t rowLimit = kPreviewRows)
{
    OfflineRowVisitorScope rowVisitor(visitor); // 逐段旁路观察状态；漏掉的退出路径由析构补丢弃。
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache behaviorRules;
    const auto behaviorDatabase = PrepareBehaviorDatabase(cursor, behaviorRules);
    SegmentSnapshot snapshot = cursor ? cursor->snapshot : SegmentSnapshot{};
    snapshot.rows.clear();
    snapshot.failureOffset = snapshot.failedOrdinal = 0;
    snapshot.etwSegmentsRead = snapshot.etwRowsProjected = 0;
    snapshot.etwSegmentsReused = snapshot.lastVerifiedOrdinal;
    snapshot.path = path;
    std::deque<SegmentRow> rows = cursor ? cursor->rows : std::deque<SegmentRow>{};
    std::uint64_t previousSequence = cursor ? cursor->sequence : 0;
    bool final = cursor && cursor->final;
    snapshot.end = final ? SegmentEnd::Complete : SegmentEnd::IncompleteSample;
    for (quint64 ordinal = final || snapshot.lastVerifiedOrdinal == UINT64_MAX ? 0 : snapshot.lastVerifiedOrdinal + 1;
        ordinal && !isCanceled(); ++ordinal)
    {
        if (maxSegments && ordinal > maxSegments)
        {
            snapshot.end = SegmentEnd::PreviewLimit;
            break;
        }
        std::deque<SegmentRow> page; // 本段自有展示草稿，最终SHA与段间序号通过前不淘汰已提交行。
        SegmentActivitySummary stagedActivity; // ETW全段活动不随最近窗口淘汰。
        SegmentBehaviorHistory stagedBehavior;
        SegmentProcessImages stagedImages; // 窗外强进程名称同样暂存，坏段不污染已验证前缀。
        quint64 eligibleRows = 0; // 原窗口范围内全部记录数，不以保留页长度代替。
        Ksword::Evidence::JsonValue processStartBindings; // 仅当前段plan中的关联声明，不跨段借用。
        std::optional<project::CaptureScopeSnapshot> processStartScope; // 与声明来自同一plan的严格范围副本。
        std::set<std::uint64_t> declaredProcessStarts; // 当前plan尚未匹配到原始记录的声明坐标。
        struct ProcessStartDraft
        {
            ks::r3::monitor::EtwProcessStartIdentity identity; // 同条模板/载荷身份，缺失保留空值交正式读侧判定。
            std::uint32_t headerPid = 0; // 同条来源报头PID，不充当子进程身份。
            std::uint32_t headerTid = 0; // 同条来源报头TID，不查询当前线程。
            quint64 sequence = 0; // 当前段Stored坐标，成功后匹配展示草稿。
            std::shared_ptr<SegmentRow> retained;
        };
        std::vector<ProcessStartDraft> processStarts; // 当前段待核验引用，含窗口外行以免隐藏坏关联。
        project::ProjectEtwReadOptions options; // 借用原检查点扫描，不再打开同段做第二轮扫描及SHA。
        options.cancelled = isCanceled;
        options.onPlan = [&](const Ksword::Evidence::JsonValue& metadata) {
            if (isCanceled()) return false;
            if (const auto* bindings = metadata.find(project::kProcessStartBindingsField))
            {
                const auto* scope = metadata.find("targetScopeSnapshot"); // 不以其它段或当前现场范围替代。
                processStartScope = scope ? project::CaptureScopeSnapshot::Read(*scope) : std::nullopt;
                if (bindings->isNull() || (scope && !processStartScope))
                {
                    return false; // 已保存坏范围必须失败；未保存范围交正式读侧区分明确缺失与坏associated。
                }
                const auto* records = bindings->find("records"); // 原关联声明目录，不枚举callback历史。
                const auto* entries = records ? records->asArray() : nullptr; // 目录必须沿正式版本完整读取。
                if (!project::ProjectStorage::IsString(*bindings, "kind", "process-start-correlations-v1") || !entries)
                {
                    return false;
                }
                for (const auto& entry : *entries)
                {
                    std::uint64_t sequence = 0; // 声明指向本段的ETW Stored序号。
                    if (!project::ProjectStorage::GetNumber(entry, "etwRecordSequence", sequence) ||
                        !sequence || !declaredProcessStarts.insert(sequence).second)
                    {
                        return false; // 重复或坏坐标不能因窗口裁剪而被忽略。
                    }
                }
                processStartBindings = *bindings;
            }
            return true;
        };
        options.visitor = [&](const archive::SegmentIdentity& identity, const archive::BlockInfo&,
            const archive::DecodedRecord& record, const Ksword::Evidence::JsonValue& metadata) {
            if (isCanceled())
            {
                return false;
            }
            if (progress)
            {
                progress->add(1); // ETW 读侧逐条交回已校验记录。
            }
            const auto& raw = std::get<archive::RawRecordV1>(record.body); // 共享校验器保证正文类型及实存载荷范围。
            if (declaredProcessStarts.contains(record.recordSequence) &&
                project::ProjectStorage::IsString(metadata, "kind", "etw-observation-v1"))
            {
                const auto payload = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(raw.inlineRawData.data()), raw.inlineRawData.size()); // 同条完整实存字节。
                const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, payload); // 只还原模板及载荷，不调用TDH。
                if (!replay)
                {
                    return false;
                }
                auto capturedIdentity = ks::r3::monitor::ReadCapturedEtwProcessStartIdentity(*replay)
                    .value_or(ks::r3::monitor::EtwProcessStartIdentity{}); // 缺模板保持空身份，由正式读侧判定声明状态。
                declaredProcessStarts.erase(record.recordSequence);
                processStarts.push_back({std::move(capturedIdentity), replay->raw.headerPid,
                    replay->raw.headerTid, record.recordSequence}); // associated缺强身份必须失败，明确未采状态允许空材料。
            }
            const auto end = record.recordOffset + archive::kRecordHeaderBytes +
                static_cast<std::uint64_t>(raw.inlineRawOffsetInPayload) + raw.inlineRawBytes; // 使用原封装实长恢复记录端点。
            auto row = ProjectRecord(identity, record, end, &metadata); // 复用已解析JSON，仅复制行拥有的字段与载荷。
            row.evidenceLane = lane;
            if (!processStarts.empty() && processStarts.back().sequence == row.sequence)
                processStarts.back().retained = std::make_shared<SegmentRow>(row);
            else if (!StageBehaviorRow(stagedBehavior, row, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected)) return false;
            RememberOfflineProcessNames(stagedImages, row);
            AddSegmentActivity(stagedActivity, row);
            // 暂存点：普通行此时已完成规则求值（按需解码）。进程启动关联行刚留了副本、尚未解码，
            // 留到下面的关联循环里解码后再暂存，避免同一行暂存两次。没有观察者时连这个判断都不做。
            if (rowVisitor.active() && (processStarts.empty() || processStarts.back().sequence != row.sequence))
            {
                rowVisitor.stage(row);
            }
            if (!window.contains(lane, row.sequence))
            {
                return true; // 窗外仍由原校验器验证完整正文、边界及SHA，只不保留展示行。
            }
            ++eligibleRows;
            if (page.size() == rowLimit)
            {
                page.pop_front(); // 只淘汰本段草稿，不触及先前成功前缀；完整信息流的上限是哨兵值，永远不会淘汰。
            }
            page.push_back(std::move(row));
            return true;
        };
        project::ProjectEtwCheckpoint checkpoint; // 本段记录流、原始流及终段证据，仅成功后有值。
        const auto result = document.ReadEtwCheckpoint(sampleId, checkpoint, ordinal, lane, &options);
        if (isCanceled())
        {
            rowVisitor.discard(); // 取消：本段草稿不提交，观察者同步丢弃。
            break;
        }
        if (result.error == project::ProjectError::NotFound)
        {
            rowVisitor.discard(); // 下一段尚未发布：没有可提交的段，按丢弃处理（本段无暂存时不通知）。
            snapshot.end = SegmentEnd::IncompleteSample;
            break;
        }

        // 段间只能接续本通道的上一序号；未验证行不能挤出先前有效行。
        if (!result || previousSequence == UINT64_MAX || checkpoint.planRawSequence != previousSequence + 1 ||
            !declaredProcessStarts.empty())
        {
            rowVisitor.discard(); // 检查点核验或段间连续性失败：本段草稿全部作废。
            snapshot.end = SegmentEnd::InvalidCheckpoint;
            snapshot.failedOrdinal = ordinal;
            break;
        }
        bool bindingsVerified = true; // 所有本段引用通过后才能合并任何名称、计数或行。
        for (const auto& candidate : processStarts)
        {
            if (isCanceled())
            {
                bindingsVerified = false;
                break;
            }
            std::optional<project::ProcessStartRuleMaterial> material; // 本条双侧引用的独立拥有型结果。
            const auto bindingStatus = project::ReadProcessStartBinding(document, sampleId, processStartBindings,
                processStartScope ? &*processStartScope : nullptr, candidate.identity, candidate.headerPid, candidate.headerTid, ordinal,
                candidate.sequence, lane == project::ProjectEvidenceLane::MixedEtw ? "raw-etw" : "raw",
                checkpoint.raw.sha256, material); // 必须使用本段最终核验的实际SHA。
            if (!bindingStatus)
            {
                bindingsVerified = false;
                break;
            }
            const auto found = std::lower_bound(page.begin(), page.end(), candidate.sequence,
                [](const SegmentRow& row, quint64 sequence) { return row.sequence < sequence; }); // 原序号递增的本段展示窗。
            if (candidate.retained && candidate.retained->archivedEtw)
            {
                candidate.retained->archivedEtw->processStartMaterial = std::move(material);
                if (!StageBehaviorRow(stagedBehavior, *candidate.retained, window, *behaviorDatabase, isCanceled, snapshot.etwRowsProjected))
                {
                    bindingsVerified = false;
                    break;
                }
                if (found != page.end() && found->sequence == candidate.sequence) *found = *candidate.retained;
            }
            if (candidate.retained)
            {
                // 进程启动关联行的暂存点：本条关联已核验、已按需解码（带规则材料），在同段提交之前交给观察者。
                // 读侧没能投影出 ETW 字段的行也照样暂存，保证本段每条记录恰好暂存一次。
                rowVisitor.stage(*candidate.retained);
            }
        }
        if (!bindingsVerified)
        {
            rowVisitor.discard(); // 关联核验失败或取消：连同已暂存的普通行一起丢弃。
            snapshot.end = SegmentEnd::InvalidCheckpoint;
            snapshot.failedOrdinal = ordinal;
            break; // 先前成功前缀及游标保持原值，当前段关联草稿全部销毁。
        }
        // 原双流校验、原始前缀SHA及段间连续性全部成功后，才提交本段名称、计数和展示行。
        snapshot.fileBytes = checkpoint.rawFileBytes;
        snapshot.prefixBytes = checkpoint.raw.end.byteOffset;
        MergeOfflineProcessNames(snapshot.processImages, std::move(stagedImages));
        snapshot.windowRowCounts[lane] += eligibleRows;
        MergeSegmentBehaviorHistory(snapshot.behaviorHistory, stagedBehavior);
        snapshot.rowWindowAvailable = true;
        MergePage(rows, page, rowLimit);
        MergeSegmentActivity(snapshot.activity, stagedActivity);
        rowVisitor.commit(); // 提交点：双流校验、段间连续性与关联全部通过，草稿刚并入快照，观察者同步提交。
        if (snapshot.etwPlanJson.isEmpty() && !checkpoint.planDocument.isNull())
        {
            // 计划原文取首个提交段：后续段可能是续采的新代次，首段才是这次采集的原始计划；会话复用的快照已带此字段。
            snapshot.etwPlanJson = QString::fromStdString(Ksword::Evidence::WriteJson(checkpoint.planDocument));
        }
        ++snapshot.etwSegmentsRead;
        snapshot.checkpoint = SegmentCheckpoint::Verified;
        snapshot.lastVerifiedOrdinal = ordinal;
        previousSequence = checkpoint.raw.end.lastSequence;
        if (checkpoint.finalSegment)
        {
            final = true;
            snapshot.end = SegmentEnd::Complete;
            break;
        }
    }

    // 与原回放一致，取消只交回回执，不交付部分行。
    if (isCanceled())
    {
        SegmentSnapshot canceled; // 只携带可归属的取消结果。
        canceled.path = path;
        canceled.end = SegmentEnd::Canceled;
        return canceled;
    }
    if (snapshot.lastVerifiedOrdinal)
    {
        snapshot.verifiedRows = previousSequence;
        FinishProjectReplay(expected, rows, snapshot);
    }
    if (cursor && !isCanceled() && snapshot.lastVerifiedOrdinal && !snapshot.failedOrdinal
        && (snapshot.end == SegmentEnd::Complete || snapshot.end == SegmentEnd::IncompleteSample))
    {
        // 只解码首次进入该通道窗口的行；旧行已拥有同包投影，不再重复TDH或常驻完整UserData。
        if (!FinalizeArchivedEtw(snapshot, isCanceled)) return snapshot;
        cursor->snapshot = snapshot;
        cursor->snapshot.rows.clear();
        cursor->rows.assign(snapshot.rows.cbegin(), snapshot.rows.cend());
        cursor->sequence = previousSequence;
        cursor->final = final;
    }
    return snapshot;
}

// API 主快照仍保留原坐标和累计计数；已核验的 ETW 前缀使用单独的回执与坐标。
// rowLimit：两路合计保留的最近行数上限，完整信息流传 kUnlimitedRows，此时两路全部保留。
void AddMixedEtwReplay(SegmentSnapshot& api, SegmentSnapshot etw, std::size_t rowLimit)
{
    api.etwSegmentsRead = etw.etwSegmentsRead;
    api.etwSegmentsReused = etw.etwSegmentsReused;
    api.etwRowsProjected += etw.etwRowsProjected;
    MergeOfflineProcessNames(api.processImages, std::move(etw.processImages)); // 仅合并ETW读侧已逐段提交的同采样强资料。
    for (const auto& [lane, count] : etw.windowRowCounts) // 独立来源计数不能借用API水位。
    {
        api.windowRowCounts[lane] = count;
    }
    api.rowWindowAvailable = api.rowWindowAvailable || etw.rowWindowAvailable;
    if (api.etwPlanJson.isEmpty())
    {
        api.etwPlanJson = std::move(etw.etwPlanJson); // 混采 ETW 通道已提交段的计划原文；主快照自身没有 ETW 计划时才带过来。
    }
    api.mixed = MixedArchiveReadback{api.end, etw.end, etw.lastVerifiedOrdinal,
        etw.verifiedRows, etw.failedOrdinal, etw.failureOffset};
    if (!api.ordinal && etw.ordinal)
    {
        // 仅补足已核验的样本身份；不得把 ETW 段计入 API 水位。
        api.projectId = etw.projectId;
        api.sampleId = etw.sampleId;
        api.ordinal = etw.ordinal;
        api.stream = etw.stream;
    }
    // 先报告坏段，再报告尚未发布终段，最后才是自动预览预算。
    if (etw.end == SegmentEnd::InvalidCheckpoint || api.end == SegmentEnd::Complete ||
        (etw.end == SegmentEnd::IncompleteSample && api.end == SegmentEnd::PreviewLimit))
    {
        api.end = etw.end;
    }

    MergeSegmentBehaviorHistory(api.behaviorHistory, etw.behaviorHistory);
    // 原始热窗口继续裁剪；摘要依据独立保存，稍后加入模型。
    MergeSegmentActivity(api.activity, etw.activity); // 累计活动先合并，表格窗口只裁正文。
    qsizetype apiRows = api.rows.size(); // API 近期记录数；完整信息流全部保留。
    qsizetype etwRows = etw.rows.size(); // ETW 近期记录数；完整信息流全部保留。
    if (rowLimit != kUnlimitedRows)
    {
        // 有上限时两路按原规则分配：ETW 最多占一半，另一路不足时余量给对方。
        const auto half = static_cast<qsizetype>(rowLimit / 2); // 每路的保留配额。
        const auto limit = static_cast<qsizetype>(rowLimit); // 总览窗口上限。
        apiRows = (std::min)(api.rows.size(), limit - (std::min)(etw.rows.size(), half));
        etwRows = (std::min)(etw.rows.size(), limit - apiRows);
    }
    api.rows.remove(0, api.rows.size() - apiRows);
    api.rows.reserve(apiRows + etwRows);
    for (auto it = etw.rows.begin() + (etw.rows.size() - etwRows); it != etw.rows.end(); ++it)
    {
        api.rows.append(std::move(*it));
    }
    api.hasArchivedEtw = std::any_of(api.rows.cend() - etwRows, api.rows.cend(),
        [](const SegmentRow& row) { return row.liveEtw.has_value(); });
    api.hasArchivedApi = std::any_of(api.rows.cbegin(), api.rows.cbegin() + apiRows,
        [](const SegmentRow& row) { return row.archivedApi.has_value(); });
}

// 读取已登记采样的回调首批。整段与冻结描述同时通过才返回可展示的快照。
// visitor 可选：整批在投影前已核验，逐行 stage 后立即一次 commit；核验失败时不投影任何行，也就没有暂存。
SegmentSnapshot ReadCallbackReplay(const QString& path, const CancelCheck& isCanceled, const SampleRequest& expected,
    const project::ProjectDocument& document, const std::string& sampleId, const SegmentRowWindow& window,
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr)
{
    OfflineRowVisitorScope rowVisitor(visitor); // 整批一段的旁路观察状态；漏掉的退出路径由析构补丢弃。
    SegmentSnapshot snapshot; // 失败和取消都只返回本次请求状态。
    snapshot.path = path;
    snapshot.rowWindow = window;
    if (isCanceled())
    {
        snapshot.end = SegmentEnd::Canceled;
        return snapshot;
    }
    project::ProjectCallbackEvidenceReceipt batch; // 共享读侧返回的全批回执及每条坐标。
    const auto result = project::ReadInitialCallbackEvidence(document, sampleId, batch); // 仅从只读项目句柄核验档案。
    if (progress && result)
    {
        progress->add(batch.records.size()); // 回调批次整批核验后一次性计入。
    }
    if (isCanceled())
    {
        snapshot.end = SegmentEnd::Canceled;
        return snapshot;
    }
    if (!result)
    {
        snapshot.end = SegmentEnd::InvalidCallbackBatch;
        snapshot.failedOrdinal = 1;
        return snapshot;
    }
    if (batch.projectId != expected.projectId.toStdString() || batch.sampleId != sampleId ||
        batch.descriptionHash != expected.sample.descriptionHash.toStdString())
    {
        snapshot.end = SegmentEnd::WrongSample;
        return snapshot;
    }

    // 空批也保存首尾核验水位。原生序号、Stored 坐标及覆盖状态分别传给界面。
    snapshot.end = SegmentEnd::Complete;
    snapshot.projectId = QString::fromStdString(batch.projectId);
    snapshot.sampleId = QString::fromStdString(batch.sampleId);
    snapshot.ordinal = batch.segmentOrdinal;
    snapshot.stream = static_cast<quint32>(archive::StreamKind::Raw);
    snapshot.fileBytes = batch.boundary.byteOffset;
    snapshot.prefixBytes = batch.boundary.byteOffset;
    snapshot.lastVerifiedOrdinal = batch.segmentOrdinal;
    snapshot.verifiedRows = batch.boundary.lastSequence;
    snapshot.callbackBatch = SegmentCallbackBatch{std::move(batch.plan), batch.end, batch.boundary.blockOrdinal,
        QString::fromStdString(batch.prefixSha256)};
    snapshot.rows.reserve(static_cast<qsizetype>(batch.records.size()));
    snapshot.rowWindowAvailable = true; // 现有格式仅raw/1单批，源端more-available不代表还有已存档批次。
    snapshot.windowRowCounts[project::ProjectEvidenceLane::Primary] = 0;
    for (const auto& record : batch.records) // 只投影通过整批核验的线程创建子集。
    {
        SegmentRow row; // 保持 QPC、规范事件、进程和线程对象引用字段为空。
        const auto& packet = record.event; // 只读取原包字段，不推断调用者或对象实例。
        row.sequence = record.rawSequence;
        row.offset = record.rawOffset;
        row.segmentOrdinal = batch.segmentOrdinal;
        row.decoded = true;
        row.pid = static_cast<quint32>(packet.targetProcessId);
        row.tid = static_cast<quint32>(packet.targetThreadId);
        row.archivedCallback = SegmentCallbackObservation{packet.sequence, packet.timeUtc100ns,
            packet.originatingProcessId ? std::optional<quint32>(packet.originatingProcessId) : std::nullopt,
            packet.originatingThreadId ? std::optional<quint32>(packet.originatingThreadId) : std::nullopt,
            record.inlineOffset, static_cast<quint32>(sizeof(packet))};
        AddSegmentActivity(snapshot.activity, row); // 全批已验证，历史窗口只限制正文，累计活动覆盖整批。
        rowVisitor.stage(row); // 暂存点：与活动同批、在窗口裁剪之前，整批核验已在上面完成。
        if (!window.contains(project::ProjectEvidenceLane::Primary, record.rawSequence))
        {
            continue;
        }
        ++snapshot.windowRowCounts[project::ProjectEvidenceLane::Primary];
        snapshot.rows.append(std::move(row));
    }
    rowVisitor.commit(); // 提交点：整批与冻结描述在投影前已核验通过，活动已直接计入快照，观察者同步提交。
    return snapshot;
}

// 绑定同一个已登记采样，按证据类型分派。缺标记不等于终止，不扫描未提交的后续 raw 文件。
// progress 可选：转交给实际执行读取的各条路径，累计本次读取已核验的记录条数。
// visitor 可选：原样转交给实际执行读取的各条路径。分派中先试读、后被放弃的路径只会在没有任何段提交时被放弃，
// 因此已 commit 的段都会出现在返回结果里（返回 Canceled 时除外）。
// rowLimit 可选：各读法保留的最近行数上限，完整信息流传 kUnlimitedRows；会话游标按上限种类分开累计。
SegmentSnapshot ReadProjectReplay(const QString& path, const CancelCheck& isCanceled, const SampleRequest& expected,
    quint64 maxSegments, SegmentProjection projection, const SegmentRowWindow& window, replay_detail::State* state,
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr,
    std::size_t rowLimit = kPreviewRows)
{
    SegmentSnapshot snapshot; // 仅发布连续通过验证的归档前缀或失败回执。
    snapshot.path = path;
    const auto boundPath = SampleRawSegmentPath(expected); // 请求的唯一入口路径。
    if (boundPath.isEmpty() || QDir::fromNativeSeparators(path).compare(boundPath, Qt::CaseInsensitive) != 0)
    {
        snapshot.end = SegmentEnd::WrongSample;
        return snapshot;
    }
    project::ProjectDocument document; // 本次读取专用的项目目录句柄。
    if (!document.Open(expected.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly))
    {
        return snapshot;
    }
    const auto sampleId = expected.sample.id.toStdString(); // 目录请求中的规范 UUID。
    project::SampleRecord sample; // 重新核对已登记的冻结采样描述。
    if (document.Info()->projectId != expected.projectId.toStdString() || !document.ReadSample(sampleId, sample) ||
        sample.info.descriptionHash != expected.sample.descriptionHash.toStdString())
    {
        snapshot.end = SegmentEnd::WrongSample;
        return snapshot;
    }

    if (isCanceled())
    {
        snapshot.end = SegmentEnd::Canceled;
        return snapshot;
    }

    if (state)
    {
        const auto identity = std::make_tuple(QDir::cleanPath(QFileInfo(expected.manifestPath).absoluteFilePath()),
            QDir::cleanPath(QFileInfo(path).absoluteFilePath()), expected.projectId, expected.sample.id, expected.sample.descriptionHash);
        const bool fullStream = rowLimit == kUnlimitedRows; // 本次读取是否为完整信息流。
        // 换了采样或换了行上限种类都清空游标：旧游标里的窗口行不能和新上限下的行拼在一起。
        if (state->identity != identity || state->fullStream != fullStream)
        {
            *state = {};
            state->identity = identity;
            state->fullStream = fullStream;
        }
    }

    // API 首段若不可核验，只有 ETW 自身的已验证混采检查点能证明另一通道存在。
    const auto withMixedEtw = [&](SegmentSnapshot api, bool declared) {
        if (projection == SegmentProjection::ApiClues || api.end == SegmentEnd::Canceled)
        {
            return api;
        }
        auto etw = ReadEtwReplay(path, isCanceled, expected, document, sampleId, maxSegments,
            project::ProjectEvidenceLane::MixedEtw, window,
            state ? &state->etw[project::ProjectEvidenceLane::MixedEtw] : nullptr, progress, visitor, rowLimit);
        if (etw.end == SegmentEnd::Canceled)
        {
            return etw;
        }
        // 混采通道只要提交过段（lastVerifiedOrdinal 非零）就一定并入主结果，观察者已提交的 ETW 段不会被丢掉。
        if (declared || etw.lastVerifiedOrdinal)
        {
            AddMixedEtwReplay(api, std::move(etw), rowLimit);
        }
        return api;
    };
    // 确认被动 API 格式，阻止旧跟随档进入普通首段回退。
    project::ApiFollowArchiveKind apiKind; // 只用于分派读取器，探测不授予水位。
    const auto apiProbe = project::ProbeApiFollowArchive(document, sampleId, apiKind);
    if (!apiProbe)
    {
        snapshot.end = SegmentEnd::InvalidCheckpoint;
        snapshot.failedOrdinal = 1;
        return withMixedEtw(std::move(snapshot), false);
    }
    if (apiKind == project::ApiFollowArchiveKind::Checkpointed)
    {
        bool mixedEtw = false; // 只接受已经核验通过的 API 计划字段。
        auto api = ReadApiFollowReplay(path, isCanceled, expected, document, sampleId, maxSegments, projection, mixedEtw, window,
            state ? &state->api : nullptr, progress, visitor, rowLimit);
        if (!mixedEtw && api.lastVerifiedOrdinal)
        {
            return api;
        }
        return withMixedEtw(std::move(api), mixedEtw);
    }
    if (apiKind == project::ApiFollowArchiveKind::Legacy)
    {
        snapshot.end = SegmentEnd::IncompleteSample;
        snapshot.checkpoint = SegmentCheckpoint::ApiLegacyUnpublished;
        return withMixedEtw(std::move(snapshot), false);
    }

    auto etw = ReadEtwReplay(path, isCanceled, expected, document, sampleId, maxSegments,
        project::ProjectEvidenceLane::Primary, window, state ? &state->etw[project::ProjectEvidenceLane::Primary] : nullptr,
        progress, visitor, rowLimit);
    // ETW 主通道没提交任何段时才继续试别的读法，此时观察者只收到过 discard，后续读法重读同一份数据不会重复计入。
    if (etw.lastVerifiedOrdinal || etw.end == SegmentEnd::Canceled)
    {
        return etw;
    }
    etw = withMixedEtw(std::move(etw), false); // API 标记不可辨识时，只接受另一通道自身核验的首段。
    if (etw.mixed || etw.end != SegmentEnd::IncompleteSample)
    {
        return etw;
    }

    // 普通项目仅在首标记缺失时回退；混采 ETW 永远不使用这个旧档入口。
    bool qtLive = false; // 单个 Qt 计划只分派到纯 raw 项目路径。
    bool callback = false; // 回调专用计划只分派到整批读侧。
    // 旧档试读：识别出 Qt 自写档或回调批次时在首条记录就停下，此前没有暂存任何行，改走专用读法不会重复计入。
    auto legacy = ReadStandalone(path, isCanceled, &expected, &qtLive, &callback, window, progress, visitor,
        rowLimit); // 合法旧档同样完整核验并分页。
    if (callback)
    {
        return ReadCallbackReplay(path, isCanceled, expected, document, sampleId, window, progress, visitor);
    }
    if (!qtLive && ((legacy.hasArchivedApi && legacy.end == SegmentEnd::Complete) || legacy.end == SegmentEnd::Unavailable))
    {
        // 旧档及无API流历史同样完整核验前链，仅保留当前投影实际需要的正文。
        legacy.nativeExecution = Ksword::Evidence::ReadApiNativeExecutionProjection<SegmentRow>(
            document, {document.Info()->projectId, sampleId, {}, {}}, legacy.transferCandidates,
            legacy.apcTransferCandidates, legacy.contextTransferCandidates, legacy.sectionMapRequests, legacy.evictedSectionMaps,
            isCanceled, state ? &state->native : nullptr);
        const auto& native = legacy.nativeExecution; // 直接使用同次流式读取状态，不另建全链history集合。
        const auto attributes = GetFileAttributesW(reinterpret_cast<const wchar_t*>(path.utf16())); // 只确认普通raw是否实际缺失。
        const auto missingError = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS; // 不把无权限当无主流。
        // 原生链失败或取消独立返回；即使没有可发布的观察，也不能退回普通raw缺失而吞掉真实原因。
        if (native.state == Ksword::Evidence::NativeHistoryState::Canceled)
        {
            legacy.end = SegmentEnd::Canceled;
            return legacy;
        }
        if (legacy.end == SegmentEnd::Unavailable &&
            (missingError == ERROR_FILE_NOT_FOUND || missingError == ERROR_PATH_NOT_FOUND))
        {
            if (native.state == Ksword::Evidence::NativeHistoryState::Failed)
            {
                legacy.end = SegmentEnd::InvalidCheckpoint;
            }
            else if (!legacy.nativeExecution.observations.empty())
            {
                legacy.nativeHistoryOnly = true;
                legacy.projectId = expected.projectId;
                legacy.sampleId = expected.sample.id;
                legacy.ordinal = 1; // 项目回放的逻辑采样锚点，实际段号只在历史叶中使用。
                legacy.end = native.state == Ksword::Evidence::NativeHistoryState::Complete
                    ? SegmentEnd::Complete : SegmentEnd::PreviewLimit; // 描述原生链读取，不表示实时采样终止。
            }
        }
    }
    return qtLive ? ReadQtRawReplay(path, isCanceled, expected, document, sampleId, maxSegments, window, progress, visitor,
            rowLimit)
        : std::move(legacy);
}
} // namespace

// 活动前缀内原包不可变；规则原字节改变时全部重算，旧行不重复遍历整套原文规则。
void ProjectIncrementalBehavior(SegmentSnapshot& snapshot, const CancelCheck& isCanceled, replay_detail::State& state)
{
    const auto database = Ksword::BehaviorAnalysis::Rules::LoadApiPresetDatabase(state.rules);
    if (!database->error.empty())
    {
        ProjectOfflineSegmentBehavior(snapshot, isCanceled, &state.rules);
        return;
    }
    if (state.behaviorDatabase != database) state.behaviorRows.clear();
    quint64 lastRaw = 0, lastSource = 0;
    for (const auto& row : snapshot.rows)
    {
        if (!row.archivedApi || row.archivedApi->family.isEmpty()) continue;
        // 保留完整当前窗口的双流水顺序核验，不能用行缓存跳过跨行约束。
        if (row.sequence <= lastRaw || row.archivedApi->sourceSequence <= lastSource)
        {
            ProjectOfflineSegmentBehavior(snapshot, isCanceled, &state.rules);
            return;
        }
        lastRaw = row.sequence;
        lastSource = row.archivedApi->sourceSequence;
    }
    auto delta = snapshot;
    delta.rows.clear();
    delta.behavior = {};
    decltype(state.behaviorRows) retained;
    for (const auto& row : snapshot.rows)
    {
        const auto key = std::make_tuple(row.evidenceLane, row.segmentOrdinal, row.sequence);
        const auto cached = state.behaviorRows.find(key);
        if (cached != state.behaviorRows.end()) retained.emplace(key, cached->second);
        else delta.rows.append(row);
    }
    ProjectOfflineSegmentBehavior(delta, isCanceled, &state.rules);
    if (isCanceled() || delta.behavior.state != SegmentBehaviorState::Ready)
    {
        snapshot.behavior = std::move(delta.behavior);
        return;
    }
    if (delta.behavior.sourceSha256 != QString::fromStdString(database->sourceSha256))
    {
        // 求值前文件又被替换时整窗重算，不把两版规则结果拼接发布。
        state.behaviorDatabase.reset();
        state.behaviorRows.clear();
        ProjectOfflineSegmentBehavior(snapshot, isCanceled, &state.rules);
        return;
    }
    for (const auto& row : delta.rows)
    {
        auto& result = retained[std::make_tuple(row.evidenceLane, row.segmentOrdinal, row.sequence)];
        result.analyzedRows = (row.archivedApi && !row.archivedApi->family.isEmpty()) ||
            (!row.archivedApi && (row.network || (row.archivedEtw && row.archivedEtw->filterProjection))) ? 1 : 0;
    }
    for (auto match : delta.behavior.matches)
        retained[std::make_tuple(match.lane, match.segment, match.rawSequence)].matches.append(std::move(match));
    for (auto diagnostic : delta.behavior.diagnostics)
        retained[std::make_tuple(diagnostic.lane, diagnostic.segment, diagnostic.sequence)].diagnostics.append(std::move(diagnostic));
    auto projection = std::move(delta.behavior);
    projection.matches.clear();
    projection.diagnostics.clear();
    projection.analyzedRows = 0;
    for (qsizetype offset = 0; offset < snapshot.rows.size(); ++offset)
    {
        const auto& row = snapshot.rows.at(offset);
        const auto& result = retained.at(std::make_tuple(row.evidenceLane, row.segmentOrdinal, row.sequence));
        projection.analyzedRows += result.analyzedRows;
        for (auto match : result.matches) { match.rowOffset = offset; projection.matches.append(std::move(match)); }
        for (auto diagnostic : result.diagnostics) { diagnostic.rowOffset = offset; projection.diagnostics.append(std::move(diagnostic)); }
    }
    snapshot.behavior = std::move(projection);
    state.behaviorDatabase = database;
    state.behaviorRows = std::move(retained);
}

// 项目请求进入多段只读回放；独立文件完整核验后按原序号返回有界窗口。
// visitor 可选：转交给主流各读法与网络回放；文件落地、原生执行链等非行数据不经过它。
// fullStream：完整信息流时各读法不裁剪最近窗口，返回快照的 fullStream 同步置位。
SegmentSnapshot ReadOfflineSegment(const QString& path, const CancelCheck& isCanceled, const SampleRequest* expected,
    quint64 maxProjectSegments, SegmentProjection projection, const SegmentRowWindow& window,
    const std::shared_ptr<OfflineSegmentReadSession>& session, const OfflineReadProgress& progress,
    const OfflineRowVisitor* visitor, bool fullStream)
{
    OfflineReadProgressCounter counter(progress); // 本次读取的已核验条数，各路径按块累加；回调为空时只计数。
    const auto rowLimit = PreviewRowLimit(fullStream); // 本次读取各来源保留的最近行数上限。
    std::unique_lock<std::mutex> sessionLock;
    std::optional<replay_detail::State> staged;
    if (session && expected && !maxProjectSegments && projection == SegmentProjection::Overview && window.latest())
    {
        sessionLock = std::unique_lock<std::mutex>(session->mutex);
        if (!isCanceled()) staged = session->state; // 工作副本只在所有读取/投影成功后提交。
    }
    if (expected && !isCanceled())
    {
        auto snapshot = ReadProjectReplay(path, isCanceled, *expected, maxProjectSegments, projection, window,
            staged ? &*staged : nullptr, &counter, visitor, rowLimit);
        snapshot.rowWindow = window;
        snapshot.fullStream = fullStream;
        if (projection == SegmentProjection::Overview)
        {
            // 网络通道是本次读取的一部分：主流各读法全部结束后才开始，观察者按段继续收到网络行。
            // 完整信息流时网络记录不限条数，也不把主流与网络合计裁到 4096 行。
            AppendOfflineNetworkReplay(snapshot, *expected, isCanceled, maxProjectSegments, window, &counter, visitor,
                fullStream);
            AppendOfflineFileArtifacts(snapshot, *expected, isCanceled); // 同一次读档发布文件落地，不用GUI现场补查。
        }
        if (snapshot.ordinal && snapshot.projectId == expected->projectId && snapshot.sampleId == expected->sample.id)
        {
            snapshot.sampleDescriptionHash = expected->sample.descriptionHash;
        }
        if (projection == SegmentProjection::Overview)
        {
            if (!FinalizeArchivedEtw(snapshot, isCanceled))
            {
                counter.flush();
                return snapshot;
            }
            PublishSegmentBehaviorHistory(snapshot);
            ResolveOfflineProcessNames(snapshot);
            ResolveOfflineObjectNames(snapshot); // 对象字典沿用刚补齐的同采样进程名索引。
            if (staged) ProjectIncrementalBehavior(snapshot, isCanceled, *staged);
            else ProjectOfflineSegmentBehavior(snapshot, isCanceled);
        }
        if (staged && !isCanceled() && !snapshot.failedOrdinal &&
            (!snapshot.mixed || !snapshot.mixed->etwFailedOrdinal) &&
            (snapshot.end == SegmentEnd::Complete || snapshot.end == SegmentEnd::IncompleteSample))
            session->state = std::move(*staged);
        counter.flush();
        return snapshot;
    }
    auto snapshot = ReadStandalone(path, isCanceled, expected, nullptr, nullptr, window, &counter, visitor,
        rowLimit); // 独立段完整核验后返回有界窗口；完整信息流不裁剪。
    snapshot.fullStream = fullStream;
    if (projection == SegmentProjection::Overview)
    {
        if (!FinalizeArchivedEtw(snapshot, isCanceled))
        {
            counter.flush();
            return snapshot;
        }
        PublishSegmentBehaviorHistory(snapshot);
        ResolveOfflineProcessNames(snapshot);
        ResolveOfflineObjectNames(snapshot); // 独立段没有采样登记环境，字典只补名称。
        ProjectOfflineSegmentBehavior(snapshot, isCanceled);
    }
    counter.flush();
    return snapshot;
}
}
