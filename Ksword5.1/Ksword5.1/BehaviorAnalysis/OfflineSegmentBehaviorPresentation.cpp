#include "OfflineSegmentBehaviorPresentation.h"
#include "OfflineSegmentReader.h"
#include "OfflineSegmentBehavior.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"

#include <algorithm>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;

// 输入冻结的双语释义，按 GUI 当前语言取值；缺中文时沿用规则默认释义。
QString SegmentBehaviorSummary(const SegmentBehaviorMatch& match)
{
    const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId()
        .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0; // 只读 GUI 当前语言。
    const auto& summary = chinese && !match.behavior.summaryZh.empty()
        ? match.behavior.summaryZh : match.behavior.summary; // 同一规则结果中的当前语言文本。
    return QString::fromStdString(summary);
}

// 状态明确限定当前窗口，加载失败与成功零命中有不同文字和原始诊断。
QString SegmentBehaviorStatus(const SegmentBehaviorProjection& projection)
{
    if (projection.state == SegmentBehaviorState::Failed)
    {
        return sourceText(QStringLiteral("行为规则不可用；详情中的记录判读状态可供查看。"));
    }
    return sourceText(QStringLiteral("行为命中（当前窗口 %1 / 已分析事件 %2）"))
        .arg(projection.matches.size()).arg(projection.analyzedRows);
}

// 叶项显示规则名称与释义；段号、来源序号和规则 ID 留在内部命中记录中。
QString SegmentBehaviorRowText(const SegmentBehaviorMatch& match)
{
    const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId()
        .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0; // 树标题使用当前显示语言。
    const auto& title = chinese && !match.behavior.titleZh.empty()
        ? match.behavior.titleZh : match.behavior.title; // 原名称缺失时继续显示旧规则释义。
    const auto readableTitle = title.empty() ? SegmentBehaviorSummary(match) : QString::fromStdString(title);
    const auto summary = SegmentBehaviorSummary(match); // 当前语言对应的可读规则解释。
    if (readableTitle.isEmpty() || readableTitle == summary)
    {
        return readableTitle.isEmpty() ? sourceText(QStringLiteral("行为命中")) : readableTitle;
    }
    return readableTitle + QStringLiteral(" · ") + summary;
}

// OfflineSegmentOverview 重建详情时传入文档、同次快照和选中行；按原包坐标追加字段，无返回值。
void AppendSegmentBehaviorFields(ks::ui::FieldDocument& document,
    const SegmentSnapshot& snapshot, const SegmentRow& row)
{
    const bool ruleRow = row.archivedApi || row.archivedEtw || row.network; // 三路原记录均可查同包规则输入和诊断。

    // 不论规则成功、失败还是加载失败，都从真实原行生成同一份生产 Known 字段投影。
    if (ruleRow)
    {
        // 规则身份和诊断绑定当前快照；这里不重读规则文件，也不重新执行规则求值。
        QString status; // 当前快照的规则状态文本，供详情字段和导出共用。
        bool translateStatus = true; // 只有原始语言键需要交给字段文档翻译。
        switch (snapshot.behavior.state)
        {
        case SegmentBehaviorState::Failed:
            status = QStringLiteral("规则求值失败");
            break;
        case SegmentBehaviorState::Ready:
            status = SegmentBehaviorStatus(snapshot.behavior);
            translateStatus = false;
            break;
        case SegmentBehaviorState::NotRequested:
            status = QStringLiteral("行为规则未请求");
            break;
        }
        document.section(QStringLiteral("事件规则回执"))
            .field(QStringLiteral("规则状态"), status, translateStatus);
        if (!snapshot.behavior.error.isEmpty())
        {
            document.field(QStringLiteral("规则库状态"), sourceText(QStringLiteral("规则库未能完成判读。")));
        }
    }
    if (!ruleRow)
    {
        return;
    }
    // 诊断也按lane/segment/sequence核对，Unknown只显示原因，不创建行为树命中。
    for (const auto& diagnostic : snapshot.behavior.diagnostics)
    {
        if (diagnostic.lane == row.evidenceLane && diagnostic.segment == row.segmentOrdinal && diagnostic.sequence == row.sequence)
        {
            document.field(QStringLiteral("规则求值状态"), sourceText(QStringLiteral("此记录的规则判读未完成。")));
        }
    }
    // 输入选中原行的完整身份，追加同一原包的全部规则；不使用第一个命中代替整个列表。
    for (const auto& match : snapshot.behavior.matches) // 同一不可变快照内的拥有型规则结果。
    {
        if (match.lane != row.evidenceLane || match.segment != row.segmentOrdinal || match.rawSequence != row.sequence ||
            (row.archivedApi && match.sourceSequence != row.archivedApi->sourceSequence))
        {
            continue;
        }
        const auto chinese = ks::i18n::LanguageManager::instance().currentLanguageId()
            .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
        const auto& title = chinese && !match.behavior.titleZh.empty()
            ? match.behavior.titleZh : match.behavior.title;
        const auto titleText = QString::fromStdString(title);
        const auto summary = SegmentBehaviorSummary(match);
        document.section(QStringLiteral("行为规则命中（当前窗口）"))
            .field(QStringLiteral("行为命中"), titleText.isEmpty() || titleText == summary
                ? summary : titleText + QStringLiteral(" · ") + summary);
    }
}
}
