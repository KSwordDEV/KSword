#include "CallbackArchivePresentation.h"
#include "OfflineSegmentReader.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using Ksword::BehaviorAnalysis::CallbackBatchState;
    using Ksword::BehaviorAnalysis::kProjectCallbackSourceId;

    // 由回执枚举返回本地化源文案，描述一次原生读取的游标状态。
    QString CursorStateText(CallbackBatchState state)
    {
        switch (state)
        {
        case CallbackBatchState::CaughtUp:
            return QStringLiteral("已读至本次源快照末尾");
        case CallbackBatchState::MoreAvailable:
            return QStringLiteral("源快照仍有后续记录");
        case CallbackBatchState::SnapshotRace:
            return QStringLiteral("源快照在读取期间发生变化");
        case CallbackBatchState::NotRead:
            return QStringLiteral("未知");
        }
        return QStringLiteral("未知");
    }

    // 显示源回执提供的值，数值零单独保留；空字段使用本地化的未知。
    template<class Number>
    QString ReportedNumber(const std::optional<Number>& value)
    {
        return value ? QString::number(static_cast<qulonglong>(*value)) : sourceText(QStringLiteral("未知"));
    }
}

// 返回已识别的回调观测标签，供表、关系叶项和关键字筛选复用。
QString CallbackArchiveRowLabel()
{
    return sourceText(QStringLiteral("KSwordARK 线程创建回调"));
}

// 输入为核验通过的归档观测数；提示整批的可读性和实际采集覆盖是两个字段。
QString CallbackArchiveStatus(qsizetype observationCount)
{
    return observationCount == 0
        ? sourceText(QStringLiteral("已核验 KSwordARK 回调空批次。采集覆盖未知。"))
        : sourceText(QStringLiteral("已核验 KSwordARK 回调批次。采集覆盖未知。"));
}

// 向当前规范文档加入整批的来源和游标诊断，供详情视图、复制与导出共用。
void AppendCallbackBatchFields(ks::ui::FieldDocument& document, const SegmentCallbackBatch& batch)
{
    Q_UNUSED(batch); // 归档游标与块坐标只服务内部回读，不进入可复制字段。
    document.section(QStringLiteral("KSwordARK 回调批次"))
        .field(QStringLiteral("采集覆盖"), QStringLiteral("未知"), true);
}

// 只在当前行具有回调原包时调用，显示同一 raw 段的实际记录和原包坐标。
void AppendCallbackObservation(ks::ui::FieldDocument& document, const QString& sampleId, const SegmentRow& row)
{
    Q_UNUSED(sampleId); // 采样身份保留在快照中，不进入用户可见详情。
    const auto& callback = *row.archivedCallback; // 当前所选回调记录的冻结值。
    document.section(QStringLiteral("KSwordARK 线程创建回调"))
        .field(QStringLiteral("观察时间"), QString::number(callback.timeUtc100ns))
        .note(QStringLiteral("进程和线程实例、实际写入、执行及跨进程归因均未知。"));
}

// 仅匹配回调行已有的来源 ID、原生序号和上下文提示。目标编号由表格筛选处理。
bool MatchesCallbackKeyword(const SegmentRow& row, const QString& keyword)
{
    if (!row.archivedCallback)
    {
        return false;
    }
    const auto& callback = *row.archivedCallback; // 同一行的来源和提示。
    return QString::fromLatin1(kProjectCallbackSourceId).contains(keyword, Qt::CaseInsensitive) ||
        QString::number(callback.sourceSequence).contains(keyword) ||
        (callback.contextPid && QString::number(*callback.contextPid).contains(keyword)) ||
        (callback.contextTid && QString::number(*callback.contextTid).contains(keyword));
}
}
