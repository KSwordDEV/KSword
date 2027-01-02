#include "BehaviorReportModel.h"
#include "BehaviorRuleSeverity.h"
#include "../../../shared/evidence/BehaviorReportClassify.h"

#include <QDateTime>
#include <QTimeZone>

#include <algorithm>

// ============================================================
// BehaviorReportModel.cpp
// 作用：报告数据模型的小工具：时间格式、规则级别与 ATT&CK 提取、稳定键名、总体判定。
// 全部函数语言无关、不访问界面，可以在后台线程调用。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace json = Ksword::Evidence;
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;

    // kUnixEpochFiletime：1970-01-01 对应的 FILETIME，用于换算 Unix 毫秒。
    constexpr quint64 kUnixEpochFiletime = 116444736000000000ULL;
    // kMaxFiletime：9999-12-31 附近的 FILETIME 上限，越界值不换算墙上时间。
    constexpr quint64 kMaxFiletime = 2650467743999999999ULL;

    // UtcDateTime：FILETIME 转 UTC QDateTime；0、早于 1970 或越界返回无效值。
    QDateTime UtcDateTime(quint64 filetime)
    {
        if (filetime < kUnixEpochFiletime || filetime > kMaxFiletime)
        {
            return {};
        }
        const auto milliseconds = static_cast<qint64>((filetime - kUnixEpochFiletime) / 10000ULL); // Unix 毫秒。
        return QDateTime::fromMSecsSinceEpoch(milliseconds, QTimeZone::utc());
    }

    // Padded：数字左补零到指定宽度。
    QString Padded(qint64 value, int width)
    {
        return QString::number(value).rightJustified(width, QLatin1Char('0'));
    }

    // FindOriginalRule：取来源规则原文对象（sourceMetadata.originalRule），没有时返回 nullptr。
    const json::JsonValue* FindOriginalRule(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
    {
        const auto* original = behavior.sourceMetadata.find("originalRule"); // 同次规则原文。
        return original && original->asObject() ? original : nullptr;
    }

    // FindMemberInsensitive：在对象里按不区分大小写的键名查找成员。
    const json::JsonValue* FindMemberInsensitive(const json::JsonValue& object, const QString& name)
    {
        const auto* members = object.asObject(); // 只读成员列表。
        if (!members)
        {
            return nullptr;
        }
        for (const auto& [key, value] : *members)
        {
            if (QString::fromStdString(key).compare(name, Qt::CaseInsensitive) == 0)
            {
                return &value;
            }
        }
        return nullptr;
    }

    // AppendAttackTagsFrom：从一个对象的 mitreTechniqueId 与 tags 数组提取 ATT&CK 标签，追加到 out（去重）。
    void AppendAttackTagsFrom(const json::JsonValue& object, QStringList& out)
    {
        const auto add = [&out](const QString& tag)
        {
            const auto trimmed = tag.trimmed(); // 去掉首尾空白的标签。
            if (!trimmed.isEmpty() && !out.contains(trimmed, Qt::CaseInsensitive))
            {
                out.append(trimmed);
            }
        };
        if (const auto* technique = FindMemberInsensitive(object, QStringLiteral("mitreTechniqueId")))
        {
            std::string text; // 技术编号原文。
            if (technique->tryGetString(text))
            {
                add(QString::fromStdString(text).toUpper());
            }
        }
        const auto* tags = FindMemberInsensitive(object, QStringLiteral("tags")); // 规则标签数组。
        if (!tags || !tags->asArray())
        {
            return;
        }
        for (const auto& item : *tags->asArray())
        {
            std::string text; // 单个标签原文。
            if (!item.tryGetString(text))
            {
                continue;
            }
            const auto tag = QString::fromStdString(text).trimmed(); // 标签文本。
            if (!tag.startsWith(QStringLiteral("attack."), Qt::CaseInsensitive))
            {
                continue;
            }
            const auto suffix = tag.mid(7); // “attack.” 之后的部分。
            // attack.t1059.001 这类写法转成 T1059.001；战术名（如 execution）保留原文。
            const bool technique = suffix.size() >= 5 && (suffix.at(0) == QLatin1Char('t') || suffix.at(0) == QLatin1Char('T'))
                && suffix.at(1).isDigit();
            add(technique ? suffix.toUpper() : suffix);
        }
    }
}

// FILETIME 转为可读 UTC 文本；只用数字拼接，不含需要翻译的字面量。
QString ReportFiletimeText(quint64 filetime)
{
    const auto time = UtcDateTime(filetime); // UTC 时间。
    if (!time.isValid())
    {
        return {};
    }
    const auto date = time.date(); // 日期部分。
    const auto clock = time.time(); // 时刻部分。
    const auto text = QStringLiteral("%1-%2-%3 %4:%5:%6.%7")
        .arg(Padded(date.year(), 4), Padded(date.month(), 2), Padded(date.day(), 2))
        .arg(Padded(clock.hour(), 2), Padded(clock.minute(), 2), Padded(clock.second(), 2), Padded(clock.msec(), 3));
    return text + QStringLiteral(" UTC");
}

// FILETIME 转 ISO-8601 UTC（Qt 标准格式，末尾 Z）。
QString ReportIsoUtc(quint64 filetime)
{
    const auto time = UtcDateTime(filetime); // UTC 时间。
    return time.isValid() ? time.toString(Qt::ISODateWithMs) : QString();
}

// 毫秒时长转 "H:MM:SS"；不足一秒时带毫秒，便于看清极短的采样。
QString ReportDurationText(quint64 milliseconds)
{
    const quint64 totalSeconds = milliseconds / 1000ULL; // 整秒数。
    const quint64 hours = totalSeconds / 3600ULL; // 小时（可超过 24）。
    const quint64 minutes = (totalSeconds / 60ULL) % 60ULL; // 分钟。
    const quint64 seconds = totalSeconds % 60ULL; // 秒。
    if (totalSeconds == 0)
    {
        return QStringLiteral("0:00:00.%1").arg(Padded(static_cast<qint64>(milliseconds), 3));
    }
    return QStringLiteral("%1:%2:%3").arg(QString::number(hours),
        Padded(static_cast<qint64>(minutes), 2), Padded(static_cast<qint64>(seconds), 2));
}

// 当前 UTC 时间的 FILETIME（由 Unix 毫秒换算）。
quint64 ReportCurrentFiletime()
{
    const auto milliseconds = QDateTime::currentMSecsSinceEpoch(); // 当前 Unix 毫秒。
    return milliseconds < 0 ? 0 : static_cast<quint64>(milliseconds) * 10000ULL + kUnixEpochFiletime;
}

// 读取 JSON 对象的字符串成员。
QString ReportMetadataText(const json::JsonValue& object, std::string_view key)
{
    std::string value; // 成员原值。
    const auto* field = object.find(key); // 只读查找。
    return field && field->tryGetString(value) ? QString::fromStdString(value) : QString();
}

// 级别映射：报告与事件表共用 BehaviorRuleSeverity（先看来源规则原文的 severity，没有时读 Sigma 的 level，
// 都不区分大小写；critical/high→3，medium→2，low→1，其它→0；rawText 为未改大小写的原级别字符串）。
int ReportSeverityOf(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior, QString* rawText)
{
    return BehaviorRuleSeverity(behavior, rawText);
}

// 级别编号转稳定键。
QString ReportSeverityKey(int severity)
{
    switch (severity)
    {
    case 3: return QStringLiteral("high");
    case 2: return QStringLiteral("medium");
    case 1: return QStringLiteral("low");
    default: return QStringLiteral("none");
    }
}

// 规则原文与来源元数据里的 ATT&CK 标签，原文优先。
QStringList ReportAttackTags(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
{
    QStringList tags; // 去重保序的标签。
    if (const auto* original = FindOriginalRule(behavior))
    {
        AppendAttackTagsFrom(*original, tags);
    }
    if (behavior.sourceMetadata.asObject())
    {
        AppendAttackTagsFrom(behavior.sourceMetadata, tags);
    }
    return tags;
}

// 来源规则链接：source_url 优先，其次 url；只接受不含空白与控制字符的 http(s) 链接。
QString ReportSourceUrl(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
{
    for (const auto key : {std::string_view("source_url"), std::string_view("url")})
    {
        const auto url = ReportMetadataText(behavior.sourceMetadata, key).trimmed(); // 候选链接。
        const bool http = url.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive)
            || url.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive);
        const bool clean = std::none_of(url.cbegin(), url.cend(), [](QChar character)
        {
            return character.isSpace() || character.unicode() < 0x20 || character.unicode() == 0x7F;
        });
        if (http && clean && url.size() <= 2048)
        {
            return url;
        }
    }
    return {};
}

// 显示类别编号转类别键。
QString ReportCategoryKey(quint16 category)
{
    switch (category)
    {
    case 65000: return QStringLiteral("file");
    case 65001: return QStringLiteral("registry");
    case 65002: return QStringLiteral("memory");
    case 65003: return QStringLiteral("thread");
    case 65004: return QStringLiteral("process");
    case 65005: return QStringLiteral("network");
    case 65006: return QStringLiteral("service");
    default: return QStringLiteral("other");
    }
}

// 原操作键归入操作类：委托给 shared/evidence 的纯值分类（完整词匹配，离线测试覆盖相似名称）。
QString ReportOperationClass(const QString& operation, const QString& api)
{
    namespace classify = ksword::evidence::report;
    const auto operationUtf8 = operation.toStdString(); // 原操作键。
    const auto apiUtf8 = api.toStdString(); // 导出名。
    const auto value = classify::ClassifyOperation(operationUtf8, apiUtf8); // 操作类。
    const auto key = classify::OperationClassKey(value); // 稳定键。
    return QString::fromLatin1(key.data(), static_cast<qsizetype>(key.size()));
}

// 活动图类别顺序与图例一致。
std::size_t ReportActivityCategoryIndex(const QString& category)
{
    static const std::array<const char*, kReportActivityCategories> order{"file", "registry", "network", "process",
        "service", "memory", "thread", "other"}; // 类别顺序。
    for (std::size_t index = 0; index < order.size(); ++index)
    {
        if (category == QLatin1String(order[index]))
        {
            return index;
        }
    }
    return kReportActivityCategories - 1;
}

QString ReportActivityCategoryKey(std::size_t index)
{
    static const std::array<const char*, kReportActivityCategories> order{"file", "registry", "network", "process",
        "service", "memory", "thread", "other"}; // 类别顺序。
    return QString::fromLatin1(index < order.size() ? order[index] : "other");
}

// 卷设备名 → 盘符：只替换已经从采样里推出的映射，前缀按不区分大小写比较。
QString ReportDisplayPath(const ReportData& data, const QString& path)
{
    if (data.volumeMap.empty() || !path.startsWith(QLatin1String("\\Device\\"), Qt::CaseInsensitive))
    {
        return path;
    }
    const auto separator = path.indexOf(QLatin1Char('\\'), 8); // 卷名之后的分隔符。
    if (separator < 0)
    {
        return path;
    }
    const auto found = data.volumeMap.find(path.left(separator).toLower()); // 已推出的盘符。
    return found == data.volumeMap.end() ? path : found->second + path.mid(separator);
}

// 通道转稳定键，与读侧目录名保持一致。
QString ReportLaneKey(Lane lane)
{
    switch (lane)
    {
    case Lane::Primary: return QStringLiteral("raw");
    case Lane::MixedEtw: return QStringLiteral("raw-etw");
    case Lane::NetworkTraffic: return QStringLiteral("raw-network");
    case Lane::MemorySnapshots: return QStringLiteral("memory-snapshots");
    case Lane::NativeExecution: return QStringLiteral("native-execution");
    case Lane::FileArtifacts: return QStringLiteral("file-artifacts");
    case Lane::ApiCoverage: return QStringLiteral("api-coverage");
    case Lane::CallbackProcessCreate: return QStringLiteral("callback-process-create");
    case Lane::CallbackThreadNotify: return QStringLiteral("callback-thread-notify");
    case Lane::CallbackObjectHandle: return QStringLiteral("callback-object-handle");
    }
    return QStringLiteral("unknown");
}

// 读取终态转稳定键。
QString ReportEndKey(SegmentEnd end)
{
    switch (end)
    {
    case SegmentEnd::Complete: return QStringLiteral("complete");
    case SegmentEnd::Unavailable: return QStringLiteral("unavailable");
    case SegmentEnd::Truncated: return QStringLiteral("truncated");
    case SegmentEnd::Invalid: return QStringLiteral("invalid");
    case SegmentEnd::Unsupported: return QStringLiteral("unsupported");
    case SegmentEnd::PreviewLimit: return QStringLiteral("preview-limit");
    case SegmentEnd::Canceled: return QStringLiteral("canceled");
    case SegmentEnd::WrongSample: return QStringLiteral("wrong-sample");
    case SegmentEnd::InvalidCheckpoint: return QStringLiteral("invalid-checkpoint");
    case SegmentEnd::IncompleteSample: return QStringLiteral("incomplete-sample");
    case SegmentEnd::InvalidCallbackBatch: return QStringLiteral("invalid-callback-batch");
    case SegmentEnd::CallbackProjectRequired: return QStringLiteral("callback-project-required");
    }
    return QStringLiteral("unknown");
}

// 判定转稳定键。
QString ReportVerdictKey(ReportVerdict verdict)
{
    switch (verdict)
    {
    case ReportVerdict::High: return QStringLiteral("high");
    case ReportVerdict::Medium: return QStringLiteral("medium");
    case ReportVerdict::Low: return QStringLiteral("low");
    case ReportVerdict::Hint: return QStringLiteral("hint");
    case ReportVerdict::NoHits: return QStringLiteral("no-hits");
    case ReportVerdict::RulesNotRun: return QStringLiteral("rules-not-run");
    }
    return QStringLiteral("rules-not-run");
}

// IOC 种类转 JSON 键。
QString ReportIocKindKey(ReportIocKind kind)
{
    switch (kind)
    {
    case ReportIocKind::File: return QStringLiteral("files");
    case ReportIocKind::Registry: return QStringLiteral("registry");
    case ReportIocKind::Domain: return QStringLiteral("domains");
    case ReportIocKind::Ip: return QStringLiteral("ips");
    case ReportIocKind::Url: return QStringLiteral("urls");
    case ReportIocKind::Hash: return QStringLiteral("hashes");
    case ReportIocKind::Process: return QStringLiteral("processes");
    case ReportIocKind::CommandLine: return QStringLiteral("command_lines");
    case ReportIocKind::Service: return QStringLiteral("services");
    case ReportIocKind::Module: return QStringLiteral("modules");
    case ReportIocKind::Mutex: return QStringLiteral("mutexes");
    case ReportIocKind::Count: break;
    }
    return QStringLiteral("other");
}

// 判定只看命中规则的最高级别；数据不完整的各种情形单独标记，不改变级别本身。
void ComputeReportVerdict(ReportData& data)
{
    // 1) 命中最高级别与命中记录总数。
    int highest = -1; // -1 表示没有命中。
    for (const auto& hit : data.hits)
    {
        highest = (std::max)(highest, hit.severity);
    }
    quint64 eligible = 0; // 全采样命中规则的记录数。
    for (const auto& [lane, count] : data.coverage.eligibleRows)
    {
        Q_UNUSED(lane);
        eligible += count;
    }

    // 2) 判定：规则没跑 → 没命中 → 按最高级别。
    if (data.coverage.behaviorState != SegmentBehaviorState::Ready)
    {
        data.verdict = ReportVerdict::RulesNotRun;
    }
    else if (highest < 0)
    {
        data.verdict = eligible > 0 ? ReportVerdict::Hint : ReportVerdict::NoHits;
    }
    else
    {
        data.verdict = highest >= 3 ? ReportVerdict::High
            : highest == 2 ? ReportVerdict::Medium
            : highest == 1 ? ReportVerdict::Low : ReportVerdict::Hint;
    }
    data.ruleVerdict = data.verdict;

    // 2b) 内存加载链：与规则结论取较高者。规则没有运行时也照样按加载链给出结论，
    //     规则本身的问题由 ruleVerdict 保留，概要里单独说明。
    const auto rank = [](ReportVerdict verdict)
    {
        switch (verdict)
        {
        case ReportVerdict::High: return 5;
        case ReportVerdict::Medium: return 4;
        case ReportVerdict::Low: return 3;
        case ReportVerdict::Hint: return 2;
        case ReportVerdict::NoHits: return 1;
        case ReportVerdict::RulesNotRun: return 0;
        }
        return 0;
    };
    if (data.memoryLevel > 0)
    {
        const ReportVerdict memoryVerdict = data.memoryLevel >= 3 ? ReportVerdict::High
            : data.memoryLevel == 2 ? ReportVerdict::Medium : ReportVerdict::Low; // 加载链给出的结论。
        if (rank(memoryVerdict) > rank(data.verdict))
        {
            data.verdict = memoryVerdict;
        }
    }

    // 3) 数据不完整：采样没读完、某条通道没读完、IOC 或命中没有覆盖全部记录。
    const auto& coverage = data.coverage; // 覆盖范围。
    bool incomplete = coverage.end != SegmentEnd::Complete;
    incomplete = incomplete || (coverage.mixed && coverage.mixed->etwEnd != SegmentEnd::Complete);
    incomplete = incomplete || (coverage.network && coverage.network->end != SegmentEnd::Complete);
    incomplete = incomplete || coverage.iocFromWindowOnly || coverage.iocUnavailable || coverage.etwRowsUndecoded > 0;
    incomplete = incomplete || !coverage.historyError.isEmpty() || coverage.earlierHitPagesFailed;
    incomplete = incomplete || !coverage.fileArtifactError.isEmpty();
    incomplete = incomplete || (coverage.behaviorState == SegmentBehaviorState::Ready && data.hitRowsListed < eligible);
    data.incomplete = incomplete;
}
}
