#include "SegmentEtwFilterProjection.h"

#include "../../../shared/usermode/backend/monitor/EtwRecordReplay.h"

#include <utility>
#include <QJsonArray>

namespace ks::behavior_analysis
{
namespace
{
    // 将原Qt详情中的已解码顶层标量接入共享事件；保留原属性名，不把嵌套/数组或兜底字节当字符串条件。
    ks::r3::monitor::EtwEvent RuleEvent(const MonitorDock::EtwCapturedEventRow& row,
        ks::r3::monitor::EtwEvent event)
    {
        event.timeText = row.timestampText.toStdWString();
        const auto properties = row.detailObject.value(QStringLiteral("properties")).toArray(); // 唯一已解码属性源。
        for (const auto& value : properties)
        {
            const auto property = value.toObject(); // 原Qt decoder输出的拥有型属性对象。
            const auto name = property.value(QStringLiteral("name")).toString();
            const auto text = property.value(QStringLiteral("value"));
            if (name.isEmpty() || name.contains(QLatin1Char('.')) || name.contains(QLatin1Char('[')) ||
                property.value(QStringLiteral("fallback")).toBool(true) || !text.isString() ||
                text.toString().startsWith(QLatin1Char('[')))
            {
                continue; // 详情未保存数组标志；方括号值保守留未知，避免把渲染数组冒充完整标量。
            }
            event.dataFields.emplace(name.toStdWString(), text.toString().toStdWString());
        }
        const auto alias = [&](const char* name, const QString& text)
        {
            if (!text.isEmpty())
            {
                event.filterFields.emplace(name, text.toStdWString()); // 只复用原Qt已解析别名，缺失不补空串。
            }
        };
        alias("provider_name", row.providerName);
        alias("event_name", row.eventName);
        alias("process_name", row.processNameText);
        alias("command_line", row.commandLineText);
        alias("file_path", row.filePathText);
        alias("registry_key_path", row.registryKeyPathText);
        alias("registry_value_name", row.registryValueNameText);
        return event; // 原dataFields优先由共享规范事件投影器处理，不用摘要填details。
    }

    // 输入共享只读桥，输出原MonitorDock行；仅布局和负载可用时调用既有TDH解码器。
    // 桥拥有原字节，原生指针只在同步回调内有效，结果不引用输入缓冲。
    MonitorDock::EtwCapturedEventRow DecodeReplay(const ks::r3::monitor::EtwRecordReplay& replay)
    {
        MonitorDock::EtwCapturedEventRow row; // 旧档/截断记录的确定报头，不补业务字段。
        const auto& raw = replay.raw; // 唯一已采原始来源。
        row.timestampValue = raw.sourceFileTime100ns;
        row.providerGuid = QString::fromStdWString(replay.event.providerText);
        row.headerPid = raw.headerPid;
        row.headerTid = raw.headerTid;
        row.eventId = raw.descriptor.id;
        row.opcode = raw.descriptor.opcode;
        row.pidTidText = QStringLiteral("%1 / %2").arg(raw.headerPid).arg(raw.headerTid);

        // 完整元字段可独立查看；扩展项缺失不抹掉已经原样保存的描述符。
        if (replay.headerMetadataComplete)
        {
            row.task = raw.descriptor.task;
            row.level = raw.descriptor.level;
            row.keywordMaskValue = raw.descriptor.keyword;
            row.keywordMaskText = QString::number(raw.descriptor.keyword, 16);
        }
        const bool decoded = ks::r3::monitor::WithEtwReplayRecord(replay,
            [&row](const EVENT_RECORD& record)
            {
                row = MonitorDock::decodeEtwRecordSnapshot(&record, QString(), true);
            }); // Qt保留原字段别名、详情结构和筛选语义。
        if (!decoded || !replay.extensionsComplete)
        {
            row.decodedReady = false; // 部分原扩展项未保存时不宣称完整原生快照。
        }
        // 同条payload名称优先；报头实例名称只能补空且不能冒充明确不同的目标PID。
        if (row.processNameText.isEmpty() && raw.headerProcessName &&
            (!row.targetPidValid || row.targetPid == raw.headerPid))
        {
            row.processNameText = QString::fromUtf8(raw.headerProcessName->name.data(),
                static_cast<qsizetype>(raw.headerProcessName->name.size()));
        }
        return row;
    }
}

// 构造器只接管解码结果，不查询进程、目标文件或当前系统状态。
SegmentEtwFilterProjection::SegmentEtwFilterProjection(MonitorDock::EtwCapturedEventRow row,
    ks::r3::monitor::EtwEvent event, bool preserveEvent)
    : m_row(std::move(row)), m_ruleEvent(preserveEvent ? std::move(event) : RuleEvent(m_row, std::move(event)))
{
}

// 从完整metadata恢复已存描述符和ABI，非法组不降级成猜测布局。
std::shared_ptr<const SegmentEtwFilterProjection> SegmentEtwFilterProjection::FromArchived(
    const Ksword::Evidence::JsonValue& metadata, const QByteArray& inlinePayload)
{
    const auto bytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(inlinePayload.constData()),
        static_cast<std::size_t>(inlinePayload.size())); // 同步读取本条完整内联字节。
    const auto replay = ks::r3::monitor::ReadArchivedEtwReplayRecord(metadata, bytes);
    if (!replay)
    {
        return {};
    }
    return std::shared_ptr<const SegmentEtwFilterProjection>(
        new SegmentEtwFilterProjection(DecodeReplay(*replay), replay->event));
}

// 实时Passive与历史使用同一个桥，负载前缀不再作为完整记录喂给原decoder。
std::shared_ptr<const SegmentEtwFilterProjection> SegmentEtwFilterProjection::FromPassive(
    const ks::r3::monitor::PassiveEtwRecord& source)
{
    const auto replay = ks::r3::monitor::MakePassiveEtwReplayRecord(source); // 拥有同步解码所需字节。
    return std::shared_ptr<const SegmentEtwFilterProjection>(
        new SegmentEtwFilterProjection(DecodeReplay(replay), replay.event));
}

// 原生回调期间直接复用原Qt decoder；无需对已经完整的实时EVENT_RECORD再建归档桥。
std::shared_ptr<const SegmentEtwFilterProjection> SegmentEtwFilterProjection::FromRecord(
    const EVENT_RECORD& record, const QString& providerName)
{
    auto row = MonitorDock::decodeEtwRecordSnapshot(&record, providerName, true); // 自持有Qt字段与详情。
    ks::r3::monitor::EtwEvent event; // 原生完整头可直接投影，不调用共享decoder再读一次属性。
    event.timestamp = row.timestampValue;
    event.providerText = row.providerGuid.toStdWString();
    event.eventId = record.EventHeader.EventDescriptor.Id;
    event.version = record.EventHeader.EventDescriptor.Version;
    event.opcode = record.EventHeader.EventDescriptor.Opcode;
    event.level = record.EventHeader.EventDescriptor.Level;
    event.task = record.EventHeader.EventDescriptor.Task;
    event.keyword = record.EventHeader.EventDescriptor.Keyword;
    event.processId = record.EventHeader.ProcessId;
    event.threadId = record.EventHeader.ThreadId;
    event.filterFields = {{"provider_guid", event.providerText}, {"event_id", std::to_wstring(event.eventId)},
        {"header_pid", std::to_wstring(event.processId)}, {"header_tid", std::to_wstring(event.threadId)}};
    return std::shared_ptr<const SegmentEtwFilterProjection>(
        new SegmentEtwFilterProjection(std::move(row), std::move(event)));
}

// 规则原事件直接拷贝同次回调，避免用Qt文本投影替代其真实dataFields及已知字段质量。
std::shared_ptr<const SegmentEtwFilterProjection> SegmentEtwFilterProjection::FromRecord(
    const EVENT_RECORD& record, const ks::r3::monitor::EtwEvent& event)
{
    const auto provider = event.filterFields.find("provider_name"); // 仅使用同次来源名称，缺失保持原GUID。
    const auto name = QString::fromStdWString(provider == event.filterFields.end()
        ? event.providerText : provider->second);
    auto row = MonitorDock::decodeEtwRecordSnapshot(&record, name, true); // 原Qt筛选与详情照常拥有解码结果。
    const auto processName = event.filterFields.find("process_name"); // 同次共享payload解码字段，不是现场PID资料。
    if (row.processNameText.isEmpty() && processName != event.filterFields.end())
    {
        row.processNameText = QString::fromStdWString(processName->second);
    }
    return std::shared_ptr<const SegmentEtwFilterProjection>(
        new SegmentEtwFilterProjection(std::move(row), event, true)); // 不合并Qt推导别名或当前PID资料。
}

// 只读访问同次解码快照，保持原事件及详情身份。
const MonitorDock::EtwCapturedEventRow& SegmentEtwFilterProjection::row() const noexcept
{
    return m_row;
}

// 返回同次已解码字段的拥有型共享事件，生命周期与筛选快照一致。
const ks::r3::monitor::EtwEvent& SegmentEtwFilterProjection::ruleEvent() const noexcept
{
    return m_ruleEvent;
}
}
