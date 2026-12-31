#include "OfflineSegmentBehaviorPresentation.h"
#include "BehaviorRuleText.h"
#include "OfflineSegmentReader.h"
#include "OfflineSegmentBehavior.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"

#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    namespace json = Ksword::Evidence;

    // IsChinese：当前界面是否为简体中文。
    bool IsChinese()
    {
        return ks::i18n::LanguageManager::instance().currentLanguageId()
            .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
    }

    // Text：读取 JSON 对象的字符串成员，缺失时返回空字符串。
    QString Text(const json::JsonValue& object, std::string_view key)
    {
        std::string value; // 成员原值。
        const auto* field = object.find(key); // 只读查找。
        return field && field->tryGetString(value) ? QString::fromStdString(value) : QString();
    }

    // SourceName：来源 ID 翻译为来源名称。
    QString SourceName(const QString& sourceId)
    {
        if (sourceId.isEmpty())
        {
            return sourceText(QStringLiteral("KSword 自带"));
        }
        if (sourceId == QStringLiteral("ksword-sandbox"))
        {
            return sourceText(QStringLiteral("KSword 沙箱规则库"));
        }
        if (sourceId == QStringLiteral("ksword-api-caller"))
        {
            return sourceText(QStringLiteral("KSword 调用方检查"));
        }
        if (sourceId == QStringLiteral("ksword-security-mitigations"))
        {
            return sourceText(QStringLiteral("KSword 缓解策略检查"));
        }
        if (sourceId == QStringLiteral("sigma"))
        {
            return QStringLiteral("Sigma");
        }
        if (sourceId == QStringLiteral("yara-forge"))
        {
            return QStringLiteral("YARA Forge");
        }
        return sourceId;
    }

    // RuleErrorText：规则文件类错误和读取类错误使用不同的翻译表。
    QString RuleErrorText(const QString& error)
    {
        if (error.startsWith(QStringLiteral("rules-")) || error.startsWith(QStringLiteral("source-rules")))
        {
            return RuleProfileErrorText(error);
        }
        return PresetReplayErrorText(error);
    }

    // SameRow：命中是否属于这条记录（通道、段、原序号，API 记录再核对来源序号）。
    bool SameRow(const SegmentBehaviorMatch& match, const SegmentRow& row)
    {
        return match.lane == row.evidenceLane && match.segment == row.segmentOrdinal && match.rawSequence == row.sequence &&
            (!row.archivedApi || match.sourceSequence == row.archivedApi->sourceSequence);
    }
}

// 整理一条命中：名称、说明、证据级别与来源署名都按当前语言取值。
BehaviorRuleRef MakeBehaviorRuleRef(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
{
    const bool chinese = IsChinese(); // 当前语言。
    BehaviorRuleRef ref; // 结果。
    ref.ruleId = QString::fromStdString(behavior.ruleId);
    const auto& title = chinese && !behavior.titleZh.empty() ? behavior.titleZh : behavior.title; // 名称原值。
    const auto& summary = chinese && !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary; // 说明原值。
    ref.title = QString::fromStdString(title.empty() ? summary : title);
    ref.summary = title.empty() || title == summary ? QString() : QString::fromStdString(summary);
    if (ref.title.isEmpty())
    {
        ref.title = ref.ruleId;
    }
    ref.evidence = BehaviorEvidenceText(behavior.evidence);
    ref.sourceName = SourceName(QString::fromStdString(behavior.sourceId));
    // 来源元数据：Sigma/YARA 带作者、许可和链接；导入原规则只有原标题。
    const auto& source = behavior.sourceMetadata; // 冻结的来源对象。
    if (source.type() == json::JsonType::Object)
    {
        ref.author = Text(source, "author");
        ref.license = Text(source, "license");
        const auto licenseUrl = Text(source, "license_url"); // YARA 规则自带的许可链接。
        if (ref.license.isEmpty() && licenseUrl.startsWith(QStringLiteral("http")))
        {
            ref.license = licenseUrl;
        }
        const auto originalUrl = Text(source, "source_url"); // 作者原文链接。
        const auto packageUrl = Text(source, "url"); // 来源包或规则文件链接。
        ref.url = originalUrl.startsWith(QStringLiteral("http")) ? originalUrl
            : packageUrl.startsWith(QStringLiteral("http")) ? packageUrl : QString();
        ref.originalTitle = Text(source, "originalTitle");
        if (ref.originalTitle.isEmpty())
        {
            if (const auto* original = source.find("originalRule"))
            {
                ref.originalTitle = Text(*original, "title");
            }
        }
    }
    return ref;
}

// 追加一条命中：常用字段在前，规则 ID 收进折叠的技术信息。
void AppendBehaviorRuleRefFields(ks::ui::FieldDocument& document, const BehaviorRuleRef& ref)
{
    document.section(QStringLiteral("行为规则命中"))
        .field(QStringLiteral("规则"), ref.title);
    if (!ref.summary.isEmpty())
    {
        document.field(QStringLiteral("说明"), ref.summary);
    }
    document.field(QStringLiteral("证据级别"), ref.evidence)
        .field(QStringLiteral("来源"), ref.sourceName);
    if (!ref.originalTitle.isEmpty() && ref.originalTitle != ref.title)
    {
        document.field(QStringLiteral("原规则标题"), ref.originalTitle);
    }
    if (!ref.author.isEmpty())
    {
        document.field(QStringLiteral("作者"), ref.author);
    }
    if (!ref.license.isEmpty())
    {
        document.field(QStringLiteral("许可"), ref.license);
    }
    if (!ref.url.isEmpty())
    {
        document.field(QStringLiteral("原规则链接"), ref.url);
    }
    document.section(QStringLiteral("技术信息"))
        .field(QStringLiteral("规则 ID"), ref.ruleId);
    document.nodes.last().initiallyExpanded = false;
}

// 这条记录的全部命中，按引擎原顺序。
QList<BehaviorRuleRef> SegmentBehaviorRulesForRow(const SegmentSnapshot& snapshot, const SegmentRow& row)
{
    QList<BehaviorRuleRef> refs; // 结果。
    for (const auto& match : snapshot.behavior.matches)
    {
        if (SameRow(match, row))
        {
            refs.append(MakeBehaviorRuleRef(match.behavior));
        }
    }
    return refs;
}

// 规则没有运行时的真实原因。
QString SegmentBehaviorFailureText(const SegmentBehaviorProjection& projection)
{
    if (projection.state != SegmentBehaviorState::Failed && projection.error.isEmpty())
    {
        return {};
    }
    return projection.error.isEmpty()
        ? sourceText(QStringLiteral("行为规则没有运行。打开规则管理检查后重新读取。"))
        : RuleErrorText(projection.error);
}

// 当前语言的规则说明；缺中文时沿用规则默认说明。
QString SegmentBehaviorSummary(const SegmentBehaviorMatch& match)
{
    const auto& summary = IsChinese() && !match.behavior.summaryZh.empty()
        ? match.behavior.summaryZh : match.behavior.summary; // 当前语言文本。
    return QString::fromStdString(summary);
}

// 状态：结论在前；失败时直接给出原因，成功时写命中数与本页事件数。
QString SegmentBehaviorStatus(const SegmentBehaviorProjection& projection)
{
    if (projection.state == SegmentBehaviorState::Failed)
    {
        return sourceText(QStringLiteral("行为规则没有运行：%1")).arg(SegmentBehaviorFailureText(projection));
    }
    return sourceText(QStringLiteral("行为命中 %1 条（本页已分析 %2 条事件）"))
        .arg(projection.matches.size()).arg(projection.analyzedRows);
}

// 叶项文字：规则名称与说明；规则 ID 和坐标只在详情的技术信息里。
QString SegmentBehaviorRowText(const SegmentBehaviorMatch& match)
{
    const auto& title = IsChinese() && !match.behavior.titleZh.empty()
        ? match.behavior.titleZh : match.behavior.title; // 当前语言名称。
    const auto readableTitle = title.empty() ? SegmentBehaviorSummary(match) : QString::fromStdString(title);
    const auto summary = SegmentBehaviorSummary(match); // 当前语言说明。
    if (readableTitle.isEmpty() || readableTitle == summary)
    {
        return readableTitle.isEmpty() ? sourceText(QStringLiteral("行为命中")) : readableTitle;
    }
    return readableTitle + QStringLiteral(" · ") + summary;
}

// 详情：规则状态（含真实原因）、这条记录的全部命中及来源署名。
void AppendSegmentBehaviorFields(ks::ui::FieldDocument& document,
    const SegmentSnapshot& snapshot, const SegmentRow& row)
{
    const bool ruleRow = row.archivedApi || row.archivedEtw || row.network; // 只有这三类记录会交给规则判断。
    if (!ruleRow)
    {
        return;
    }
    // 1) 规则状态：没有运行、运行失败（附原因）、已运行（命中数）。
    QString status; // 状态文字（已翻译）。
    switch (snapshot.behavior.state)
    {
    case SegmentBehaviorState::Failed:
        status = sourceText(QStringLiteral("行为规则没有运行"));
        break;
    case SegmentBehaviorState::Ready:
        status = SegmentBehaviorStatus(snapshot.behavior);
        break;
    case SegmentBehaviorState::NotRequested:
        status = sourceText(QStringLiteral("没有运行行为规则"));
        break;
    }
    document.section(QStringLiteral("行为规则"))
        .field(QStringLiteral("状态"), status);
    const auto failure = SegmentBehaviorFailureText(snapshot.behavior); // 真实原因。
    if (!failure.isEmpty())
    {
        document.field(QStringLiteral("原因"), failure);
    }
    // 2) 引擎对这条记录有无法判断的规则时给一句提示。
    for (const auto& diagnostic : snapshot.behavior.diagnostics)
    {
        if (diagnostic.lane == row.evidenceLane && diagnostic.segment == row.segmentOrdinal && diagnostic.sequence == row.sequence)
        {
            document.field(QStringLiteral("判断情况"), sourceText(QStringLiteral("部分规则因缺少数据无法判断这条记录。")));
            break;
        }
    }
    // 3) 这条记录的全部命中，不用第一条代替整个列表。
    for (const auto& ref : SegmentBehaviorRulesForRow(snapshot, row))
    {
        AppendBehaviorRuleRefFields(document, ref);
    }
}
}
