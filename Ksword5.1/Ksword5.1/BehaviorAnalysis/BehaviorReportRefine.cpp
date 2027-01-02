#include "BehaviorReportRefine.h"

#include <QHash>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <map>
#include <tuple>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportRefine.cpp
// 作用：报告汇总后的路径合并、清单排序与行为要点生成。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // kListLimit：合并时各列表保留的上限（与聚合器一致）。
    constexpr qsizetype kListLimit = 16;
    // kSampleLimit：每条行为要点保留的示例个数。
    constexpr qsizetype kSampleLimit = 5;
    // kPidLimit：合并后单项保留的 PID 个数上限。
    constexpr std::size_t kPidLimit = 32;

    // DeviceVolumePattern：\Device\HarddiskVolumeN\ 前缀（捕获卷名）。
    const QRegularExpression& DeviceVolumePattern()
    {
        static const QRegularExpression pattern(QStringLiteral("^(\\\\Device\\\\HarddiskVolume[0-9]+)\\\\(.+)$"),
            QRegularExpression::CaseInsensitiveOption); // 设备卷路径。
        return pattern;
    }

    // DrivePattern：X:\ 前缀（捕获盘符），前面可有 \??\ 或 \\?\。
    const QRegularExpression& DrivePattern()
    {
        static const QRegularExpression pattern(QStringLiteral("^(?:\\\\\\?\\?\\\\|\\\\\\\\\\?\\\\)?([A-Za-z]:)\\\\(.+)$")); // 盘符路径。
        return pattern;
    }

    // StripNt：去掉 \??\ 与 \\?\ 前缀。
    QString StripNt(const QString& path)
    {
        if (path.startsWith(QLatin1String("\\??\\")) || path.startsWith(QLatin1String("\\\\?\\")))
        {
            return path.mid(4);
        }
        return path;
    }

    // BaseName：路径最后一段。
    QString BaseName(const QString& path)
    {
        const auto position = (std::max)(path.lastIndexOf(QLatin1Char('\\')), path.lastIndexOf(QLatin1Char('/'))); // 最后的分隔符。
        return position < 0 ? path : path.mid(position + 1);
    }

    // IsNameOnly：只有文件名，没有目录。
    bool IsNameOnly(const QString& path)
    {
        return !path.contains(QLatin1Char('\\')) && !path.contains(QLatin1Char('/'));
    }

    // AppendAll：把 source 里没有的项追加到 target（有上限）。
    void AppendAll(QStringList& target, const QStringList& source)
    {
        for (const auto& item : source)
        {
            if (!item.isEmpty() && !target.contains(item) && target.size() < kListLimit)
            {
                target.append(item);
            }
        }
    }

    // MergeEntry：把 from 合并进 into（计数相加、时间取早、集合取并、关注程度取高）。
    // 入参 keepRelevance：为真时保留 into 的关注程度（把只有文件名的写法并入完整路径时使用：
    // 完整路径更能说明位置，LoadLibrary("ws2_32.dll") 不应让 System32 下的模块变成“值得关注”）。
    void MergeEntry(ReportIocEntry& into, const ReportIocEntry& from, bool keepRelevance = false)
    {
        into.count += from.count;
        if (from.firstUtc != 0 && (into.firstUtc == 0 || from.firstUtc < into.firstUtc))
        {
            into.firstUtc = from.firstUtc;
        }
        for (const auto pid : from.pids)
        {
            if (into.pids.size() < kPidLimit || into.pids.contains(pid))
            {
                into.pids.insert(pid);
            }
        }
        for (const auto pid : from.weakPids)
        {
            if (into.weakPids.size() < kPidLimit || into.weakPids.contains(pid))
            {
                into.weakPids.insert(pid);
            }
        }
        into.pidsTruncated = into.pidsTruncated || from.pidsTruncated;
        into.valueTruncated = into.valueTruncated || from.valueTruncated;
        AppendAll(into.operations, from.operations);
        AppendAll(into.operationClasses, from.operationClasses);
        AppendAll(into.sources, from.sources);
        AppendAll(into.details, from.details);
        AppendAll(into.aliases, from.aliases);
        if (from.value != into.value)
        {
            AppendAll(into.aliases, {from.value});
        }
        if (!keepRelevance && from.relevance == QLatin1String("notable"))
        {
            into.relevance = from.relevance;
            into.reason.clear();
        }
        into.persistence = into.persistence || from.persistence;
        if (into.scope.isEmpty())
        {
            into.scope = from.scope;
        }
    }

    // LearnVolumeMap：同一段卷内路径同时以设备写法和盘符写法出现时建立映射；一个卷对应多个盘符时放弃。
    std::map<QString, QString> LearnVolumeMap(const std::vector<QString>& paths)
    {
        QHash<QString, QString> driveByTail; // 小写卷内路径 → 盘符（出现冲突时记为空）。
        for (const auto& path : paths)
        {
            const auto match = DrivePattern().match(path); // 盘符写法。
            if (!match.hasMatch())
            {
                continue;
            }
            const auto tail = match.captured(2).toLower(); // 卷内路径。
            const auto drive = match.captured(1).toUpper(); // 盘符。
            const auto existing = driveByTail.constFind(tail);
            if (existing == driveByTail.constEnd())
            {
                driveByTail.insert(tail, drive);
            }
            else if (existing.value() != drive)
            {
                driveByTail[tail] = QString();
            }
        }
        std::map<QString, QString> mapping; // 小写设备卷名 → 盘符。
        QSet<QString> ambiguous;            // 对应到多个盘符的设备卷名。
        for (const auto& path : paths)
        {
            const auto match = DeviceVolumePattern().match(path); // 设备写法。
            if (!match.hasMatch())
            {
                continue;
            }
            const auto drive = driveByTail.value(match.captured(2).toLower()); // 同一卷内路径的盘符。
            const auto volume = match.captured(1).toLower(); // 设备卷名。
            if (drive.isEmpty() || ambiguous.contains(volume))
            {
                continue;
            }
            const auto existing = mapping.find(volume);
            if (existing == mapping.end())
            {
                mapping.emplace(volume, drive);
            }
            else if (existing->second != drive)
            {
                mapping.erase(existing);
                ambiguous.insert(volume);
            }
        }
        return mapping;
    }

    // RefineList：对一类路径清单做显示值换算、同值合并、文件名折叠与（可选）目录折叠。
    void RefineList(const ReportData& data, ReportIocList& list, bool detectDirectories)
    {
        // 1) 显示值换算并按小写显示值合并。
        std::vector<ReportIocEntry> merged; // 合并后的条目。
        QHash<QString, std::size_t> byKey;  // 小写显示值 → 下标。
        for (auto& entry : list.entries)
        {
            const auto display = ReportDisplayPath(data, StripNt(entry.value)); // 显示值。
            if (display != entry.value)
            {
                AppendAll(entry.aliases, {entry.value});
                entry.value = display;
            }
            const auto key = display.toLower(); // 合并键。
            const auto found = byKey.constFind(key);
            if (found == byKey.constEnd())
            {
                byKey.insert(key, merged.size());
                merged.push_back(std::move(entry));
            }
            else
            {
                MergeEntry(merged[found.value()], entry);
            }
        }
        // 2) 只有文件名的条目：恰好一条完整路径同名时并入它。
        QHash<QString, std::vector<std::size_t>> byBase; // 小写文件名 → 完整路径条目下标。
        for (std::size_t index = 0; index < merged.size(); ++index)
        {
            if (!IsNameOnly(merged[index].value))
            {
                byBase[BaseName(merged[index].value).toLower()].push_back(index);
            }
        }
        std::vector<char> removed(merged.size(), 0); // 已并入别处的条目。
        for (std::size_t index = 0; index < merged.size(); ++index)
        {
            if (!IsNameOnly(merged[index].value))
            {
                continue;
            }
            const auto candidates = byBase.value(merged[index].value.toLower()); // 同名完整路径。
            if (candidates.size() == 1)
            {
                MergeEntry(merged[candidates.front()], merged[index], true);
                removed[index] = 1;
            }
        }
        // 3) 目录：有别的路径以它加 “\” 开头、且只有读取类操作的条目折叠为目录。
        if (detectDirectories)
        {
            std::vector<QString> keys; // 全部小写显示值。
            for (std::size_t index = 0; index < merged.size(); ++index)
            {
                if (!removed[index])
                {
                    keys.push_back(merged[index].value.toLower());
                }
            }
            std::sort(keys.begin(), keys.end());
            for (std::size_t index = 0; index < merged.size(); ++index)
            {
                auto& entry = merged[index]; // 当前条目。
                const bool readOnly = std::none_of(entry.operationClasses.cbegin(), entry.operationClasses.cend(), [](const QString& value)
                {
                    return value == QLatin1String("create") || value == QLatin1String("write") || value == QLatin1String("delete")
                        || value == QLatin1String("rename") || value == QLatin1String("copy");
                }); // 只有读取类操作。
                if (removed[index] || !readOnly || entry.relevance != QLatin1String("notable"))
                {
                    continue;
                }
                const auto prefix = entry.value.toLower() + QLatin1Char('\\'); // 子路径前缀。
                const auto next = std::lower_bound(keys.begin(), keys.end(), prefix); // 第一个不小于前缀的值。
                if (next != keys.end() && next->startsWith(prefix))
                {
                    entry.relevance = QStringLiteral("routine");
                    entry.reason = QStringLiteral("directory");
                }
            }
        }
        // 4) 写回并重新排序。
        list.entries.clear();
        for (std::size_t index = 0; index < merged.size(); ++index)
        {
            if (!removed[index])
            {
                list.entries.push_back(std::move(merged[index]));
            }
        }
        SortReportIocList(list);
    }

    // IsModifyingEntry：条目是否有改动类操作。
    bool IsModifyingEntry(const ReportIocEntry& entry)
    {
        return std::any_of(entry.operationClasses.cbegin(), entry.operationClasses.cend(), [](const QString& value)
        {
            return value == QLatin1String("create") || value == QLatin1String("write") || value == QLatin1String("delete")
                || value == QLatin1String("rename") || value == QLatin1String("copy");
        });
    }

    // AddHighlight：把一组示例写成一条要点（count 为 0 时不写）。
    void AddHighlight(ReportData& data, const QString& key, quint64 count, quint64 occurrences, const QStringList& samples,
        int severity = -1)
    {
        if (count == 0)
        {
            return;
        }
        ReportHighlight highlight; // 新要点。
        highlight.key = key;
        highlight.count = count;
        highlight.occurrences = occurrences;
        highlight.samples = samples.mid(0, kSampleLimit);
        highlight.severity = severity;
        data.highlights.push_back(std::move(highlight));
    }

    // EntryHighlight：按条件从一类 IOC 里挑值得关注的条目生成要点。
    template<typename Predicate>
    void EntryHighlight(ReportData& data, ReportIocKind kind, const QString& key, Predicate predicate)
    {
        quint64 count = 0;       // 条目数。
        quint64 occurrences = 0; // 出现次数。
        QStringList samples;     // 示例。
        for (const auto& entry : data.iocs[static_cast<std::size_t>(kind)].entries)
        {
            if (entry.relevance != QLatin1String("notable") || !predicate(entry))
            {
                continue;
            }
            ++count;
            occurrences += entry.count;
            if (samples.size() < kSampleLimit)
            {
                samples.append(entry.value);
            }
        }
        AddHighlight(data, key, count, occurrences, samples);
    }

    // EndpointText：对端的显示写法（IPv6 加方括号）。
    QString EndpointText(const ReportNetworkEndpoint& endpoint)
    {
        if (endpoint.port == 0)
        {
            return endpoint.address;
        }
        const bool ipv6 = endpoint.address.contains(QLatin1Char(':')); // IPv6 字面量。
        return (ipv6 ? QLatin1Char('[') + endpoint.address + QLatin1Char(']') : endpoint.address)
            + QLatin1Char(':') + QString::number(endpoint.port);
    }
}

void SortReportIocList(ReportIocList& list)
{
    list.routineByReason.clear();
    for (const auto& entry : list.entries)
    {
        if (entry.relevance != QLatin1String("notable"))
        {
            ++list.routineByReason[entry.reason];
        }
    }
    std::stable_sort(list.entries.begin(), list.entries.end(), [](const ReportIocEntry& left, const ReportIocEntry& right)
    {
        const bool leftRoutine = left.relevance != QLatin1String("notable"); // 左侧是否常见活动。
        const bool rightRoutine = right.relevance != QLatin1String("notable"); // 右侧是否常见活动。
        if (leftRoutine != rightRoutine)
        {
            return !leftRoutine;
        }
        if (leftRoutine)
        {
            return std::make_tuple(left.reason, -static_cast<qint64>(left.count)) < std::make_tuple(right.reason, -static_cast<qint64>(right.count));
        }
        return std::make_tuple(left.firstUtc == 0, left.firstUtc) < std::make_tuple(right.firstUtc == 0, right.firstUtc);
    });
}

// 路径来源：目标映像、进程树映像、文件/进程/模块清单。
void RefineReportPaths(ReportData& data)
{
    std::vector<QString> paths; // 参与推断的全部路径。
    paths.push_back(StripNt(data.target.imagePath));
    for (const auto& node : data.processes)
    {
        paths.push_back(StripNt(node.imagePath));
    }
    for (const auto kind : {ReportIocKind::File, ReportIocKind::Process, ReportIocKind::Module})
    {
        for (const auto& entry : data.iocs[static_cast<std::size_t>(kind)].entries)
        {
            paths.push_back(StripNt(entry.value));
        }
    }
    data.volumeMap = LearnVolumeMap(paths);
    RefineList(data, data.iocs[static_cast<std::size_t>(ReportIocKind::File)], true);
    RefineList(data, data.iocs[static_cast<std::size_t>(ReportIocKind::Process)], false);
    RefineList(data, data.iocs[static_cast<std::size_t>(ReportIocKind::Module)], false);
}

// 要点顺序：规则命中 → 网络 → 进程 → 文件 → 注册表 → 服务 → 模块 → 同进程内存操作。
void BuildReportHighlights(ReportData& data)
{
    data.highlights.clear();
    // 1) 规则命中：示例是规则 ID（HTML 按规则统计换成标题）。
    if (!data.ruleStats.empty())
    {
        QStringList ruleIds; // 命中的规则 ID（按级别、次数排序）。
        int severity = 0;    // 最高级别。
        for (const auto& stat : data.ruleStats)
        {
            ruleIds.append(stat.ruleId);
            severity = (std::max)(severity, stat.severity);
        }
        AddHighlight(data, QStringLiteral("rule-hit"), data.ruleStats.size(), data.hitRowsListed, ruleIds, severity);
    }
    // 1b) 内存加载链：示例是结论下标（HTML 换成标题与区域），级别取最高的一条。
    if (!data.memoryFindings.empty())
    {
        QStringList indexes; // 结论下标（已按严重程度排序）。
        for (std::size_t index = 0; index < data.memoryFindings.size(); ++index)
        {
            indexes.append(QString::number(index));
        }
        AddHighlight(data, QStringLiteral("memory-chain"), data.memoryFindings.size(), data.memoryEventsInChains, indexes, data.memoryLevel);
    }
    // 1c) 落地文件：写出后又运行的，以及写出的可执行程序。
    for (const auto& [key, runOnly] : {std::pair{QStringLiteral("dropped-run"), true}, std::pair{QStringLiteral("dropped-program"), false}})
    {
        quint64 count = 0;   // 文件数。
        QStringList samples; // 示例。
        for (const auto& file : data.droppedFiles)
        {
            const bool program = file.facts && file.facts->pe; // 内容是否为程序。
            if (runOnly ? !file.executed : !program || file.executed)
            {
                continue;
            }
            ++count;
            if (samples.size() < kSampleLimit)
            {
                samples.append(file.path);
            }
        }
        AddHighlight(data, key, count, count, samples);
    }
    // 2) 网络请求：按次数从多到少取示例。
    auto requests = data.network.requests; // 副本，排序用。
    std::stable_sort(requests.begin(), requests.end(), [](const ReportNetworkRequest& left, const ReportNetworkRequest& right)
    {
        return left.count > right.count;
    });
    QStringList requestSamples; // 示例。
    quint64 requestTotal = 0;   // 请求次数合计。
    for (const auto& request : requests)
    {
        requestTotal += (std::max)(request.count, request.sends);
        if (requestSamples.size() < kSampleLimit)
        {
            QString where = request.host.isEmpty() ? QString() : request.host
                + (request.port != 0 ? QLatin1Char(':') + QString::number(request.port) : QString()); // 主机:端口。
            requestSamples.append((request.method.isEmpty() ? QString() : request.method + QLatin1Char(' ')) + where + request.path);
        }
    }
    AddHighlight(data, QStringLiteral("network-request"), requests.size(), requestTotal, requestSamples);
    // 3) 网络对端：公网与主机名、内网、本机分三条。
    for (const auto& [key, scopes] : {std::pair{QStringLiteral("connect-remote"), QStringList{QStringLiteral("public"), QStringLiteral("host")}},
             std::pair{QStringLiteral("connect-private"), QStringList{QStringLiteral("private"), QStringLiteral("link-local")}},
             std::pair{QStringLiteral("connect-loopback"), QStringList{QStringLiteral("loopback")}}})
    {
        quint64 count = 0;       // 对端数。
        quint64 occurrences = 0; // 记录数。
        QStringList samples;     // 示例。
        for (const auto& endpoint : data.network.endpoints)
        {
            if (!scopes.contains(endpoint.scope))
            {
                continue;
            }
            ++count;
            occurrences += endpoint.count;
            if (samples.size() < kSampleLimit)
            {
                samples.append(EndpointText(endpoint));
            }
        }
        AddHighlight(data, key, count, occurrences, samples);
    }
    // 4) 域名解析：只计合法的名字。
    {
        quint64 count = 0;       // 名字数。
        quint64 occurrences = 0; // 次数。
        QStringList samples;     // 示例。
        for (const auto& query : data.network.dns)
        {
            if (!query.validName)
            {
                continue;
            }
            ++count;
            occurrences += query.count;
            if (samples.size() < kSampleLimit)
            {
                samples.append(query.name);
            }
        }
        AddHighlight(data, QStringLiteral("dns"), count, occurrences, samples);
    }
    // 5) 启动的子进程与跨进程操作。
    {
        quint64 count = 0;   // 子进程数。
        QStringList samples; // 示例。
        for (const auto& node : data.processes)
        {
            if (!node.hasParent || node.isTarget)
            {
                continue;
            }
            ++count;
            if (samples.size() < kSampleLimit)
            {
                samples.append(node.name.isEmpty() ? QStringLiteral("PID ") + QString::number(node.pid) : node.name);
            }
        }
        AddHighlight(data, QStringLiteral("process-start"), count, count, samples);
    }
    {
        QStringList samples; // 示例：API → 目标进程。
        for (const auto& item : data.crossProcess)
        {
            if (samples.size() >= kSampleLimit)
            {
                break;
            }
            const auto target = item.targetName.isEmpty() ? QStringLiteral("PID ") + QString::number(item.targetPid)
                : item.targetName + QLatin1String(" (") + QStringLiteral("PID ") + QString::number(item.targetPid) + QLatin1Char(')'); // 目标。
            samples.append(item.api + QStringLiteral(" → ") + target);
        }
        AddHighlight(data, QStringLiteral("cross-process"), data.crossProcess.size(), data.crossProcessTotal, samples);
    }
    // 6) 文件：改动与读取分两条；注册表：自启动类位置与其它写入分两条；服务；非系统模块。
    EntryHighlight(data, ReportIocKind::File, QStringLiteral("file-modified"), IsModifyingEntry);
    // 读取：至少有一次打开、读取、查询或枚举（只在落地文件清单里出现、没有访问记录的条目不算）。
    EntryHighlight(data, ReportIocKind::File, QStringLiteral("file-read"), [](const ReportIocEntry& entry)
    {
        const bool accessed = std::any_of(entry.operationClasses.cbegin(), entry.operationClasses.cend(), [](const QString& value)
        {
            return value == QLatin1String("read") || value == QLatin1String("open") || value == QLatin1String("query")
                || value == QLatin1String("enumerate");
        }); // 是否有访问记录。
        return accessed && !IsModifyingEntry(entry);
    });
    EntryHighlight(data, ReportIocKind::Registry, QStringLiteral("registry-persistence"), [](const ReportIocEntry& entry) { return entry.persistence; });
    EntryHighlight(data, ReportIocKind::Registry, QStringLiteral("registry-write"), [](const ReportIocEntry& entry) { return !entry.persistence; });
    EntryHighlight(data, ReportIocKind::Service, QStringLiteral("service-change"), [](const ReportIocEntry&) { return true; });
    // 只有文件名的模块（LoadLibrary("x.dll")）不知道所在目录，不计入“非系统目录下的模块”。
    EntryHighlight(data, ReportIocKind::Module, QStringLiteral("module-user"), [](const ReportIocEntry& entry) { return !IsNameOnly(entry.value); });
    // 7) 同进程内存、线程操作：只给总数与最多的三个 API。
    if (data.selfOperationTotal != 0)
    {
        std::map<QString, quint64> byApi; // API → 次数。
        for (const auto& operation : data.selfOperations)
        {
            byApi[operation.api] += operation.count;
        }
        std::vector<std::pair<QString, quint64>> sorted(byApi.begin(), byApi.end()); // 按次数排序。
        std::stable_sort(sorted.begin(), sorted.end(), [](const auto& left, const auto& right) { return left.second > right.second; });
        QStringList samples; // 示例：API ×次数。
        for (std::size_t index = 0; index < sorted.size() && index < 3; ++index)
        {
            samples.append(sorted[index].first + QStringLiteral(" ×") + QString::number(sorted[index].second));
        }
        AddHighlight(data, QStringLiteral("self-memory"), byApi.size(), data.selfOperationTotal, samples);
    }
}
}
