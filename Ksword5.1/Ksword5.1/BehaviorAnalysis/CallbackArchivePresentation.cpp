#include "CallbackArchivePresentation.h"
#include "BehaviorRuleText.h"
#include "OfflineSegmentReader.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/StructuredFieldView.h"

#include <QAction>
#include <QMenu>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using Ksword::BehaviorAnalysis::kProjectCallbackSourceId;
}

// 返回回调记录的标签，供表、关系图叶项和关键字筛选复用。
QString CallbackArchiveRowLabel()
{
    return sourceText(QStringLiteral("KSwordARK 线程创建回调"));
}

// 整批状态：先写已确认，再写无法确定是否完整采集。
QString CallbackArchiveStatus(qsizetype observationCount)
{
    return observationCount == 0
        ? sourceText(QStringLiteral("KSwordARK 回调记录已确认，本批没有记录；无法确定是否完整采集。"))
        : sourceText(QStringLiteral("KSwordARK 回调记录已确认；无法确定是否完整采集。"));
}

// 整批字段：只给出是否完整采集；游标与块坐标不进入可复制字段。
void AppendCallbackBatchFields(ks::ui::FieldDocument& document, const SegmentCallbackBatch& batch)
{
    Q_UNUSED(batch);
    document.section(QStringLiteral("KSwordARK 回调记录"))
        .field(QStringLiteral("是否完整采集"), QStringLiteral("无法确定"), true);
}

// 一条回调记录：本地时间与上下文 PID/TID；原始时间值和序号放进折叠的技术信息。
void AppendCallbackObservation(ks::ui::FieldDocument& document, const QString& sampleId, const SegmentRow& row)
{
    Q_UNUSED(sampleId); // 采样身份保留在快照里，不进入可见详情。
    if (!row.archivedCallback)
    {
        return;
    }
    const auto& callback = *row.archivedCallback; // 选中的回调记录。
    const auto time = callback.timeUtc100ns > 0
        ? FiletimeLocalText(static_cast<quint64>(callback.timeUtc100ns)) : sourceText(QStringLiteral("未知")); // 本地时间。
    document.section(QStringLiteral("KSwordARK 线程创建回调"))
        .field(QStringLiteral("发生时间"), time)
        .field(QStringLiteral("上下文 PID"), callback.contextPid ? QString::number(*callback.contextPid) : sourceText(QStringLiteral("未知")))
        .field(QStringLiteral("上下文 TID"), callback.contextTid ? QString::number(*callback.contextTid) : sourceText(QStringLiteral("未知")))
        .note(QStringLiteral("只记录回调发生的时间和上下文 PID/TID；目标线程身份和之后的执行需看其它记录。"));
    document.section(QStringLiteral("技术信息"))
        .field(QStringLiteral("回调序号"), QString::number(callback.sourceSequence))
        .field(QStringLiteral("原始时间（FILETIME）"), QString::number(callback.timeUtc100ns));
    document.nodes.last().initiallyExpanded = false;
}

// 匹配回调来源 ID、原生序号和上下文 PID/TID。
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

// 回调只有上下文 PID，没有启动时间：菜单写明“按 PID 打开”。
int AppendCallbackJumpActions(QMenu& menu, const SegmentRow& row, bool addSeparator)
{
    if (!row.archivedCallback || !row.archivedCallback->contextPid || *row.archivedCallback->contextPid == 0)
    {
        return 0;
    }
    const auto pid = *row.archivedCallback->contextPid; // 冻结的上下文 PID。
    if (addSeparator)
    {
        menu.addSeparator();
    }
    auto* action = menu.addAction(sourceText(QStringLiteral("按 PID 打开进程 %1")).arg(pid)); // 菜单项。
    action->setToolTip(sourceText(QStringLiteral("打开当前占用这个 PID 的进程，可能已不是当时的进程")));
    QObject::connect(action, &QAction::triggered, &menu, [pid]()
    {
        ks::ui::RequestOpenProcessDetail(pid, 0);
    });
    return 1;
}
}
