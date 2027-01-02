#include "../Framework.h"
#include "BehaviorReportStory.h"

#include <algorithm>
#include <map>
#include <tuple>
#include <utility>

// ============================================================
// BehaviorReportStory.cpp
// 作用：行为概览主线的生成。网络活动按进程合并成一个节点（外联对象与请求都挂在它的分支下），
//       内存加载链每条一个节点，时间线上的网络条目不再重复出现。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // WallOf：事件时间换成 FILETIME；不是墙上时间时返回 0。
    quint64 WallOf(const ReportEventRef& event)
    {
        return event.clock.key == QLatin1String("filetime") ? event.clock.value : 0;
    }

    // EarlierUtc：两个 FILETIME 取较早的非零值。
    quint64 EarlierUtc(const quint64 left, const quint64 right)
    {
        if (left == 0)
        {
            return right;
        }
        if (right == 0)
        {
            return left;
        }
        return (std::min)(left, right);
    }

    // TimelineKind：时间线条目在概览上的节点种类；网络与进程创建返回空（由专门节点表示）。
    QString TimelineKind(const ReportTimelineItem& item)
    {
        const auto& event = item.event; // 事件摘要。
        if (event.processRelation == 2)
        {
            return QStringLiteral("cross-process");
        }
        const auto category = ReportCategoryKey(event.category); // 类别键。
        const auto& operation = event.operationClass; // 操作类键。
        if (category == QLatin1String("network"))
        {
            return {};
        }
        if (category == QLatin1String("file"))
        {
            if (operation == QLatin1String("delete"))
            {
                return QStringLiteral("file-delete");
            }
            if (operation == QLatin1String("read") || operation == QLatin1String("open") || operation == QLatin1String("query"))
            {
                return QStringLiteral("file-read");
            }
            return QStringLiteral("file-write");
        }
        if (category == QLatin1String("registry"))
        {
            return QStringLiteral("registry-write");
        }
        if (category == QLatin1String("service"))
        {
            return QStringLiteral("service");
        }
        if (category == QLatin1String("process"))
        {
            // 进程启动由进程树节点表示；模块加载单独成节点。
            return operation == QLatin1String("load") ? QStringLiteral("module") : QString();
        }
        return item.ruleHit ? QStringLiteral("rule") : QString();
    }

    // ProcessNameOf：在进程树里按 PID（与创建时间）找进程名。
    QString ProcessNameOf(const ReportData& data, const quint32 pid, const quint64 creation)
    {
        for (const auto& node : data.processes)
        {
            if (node.pid == pid && (creation == 0 || node.creation == 0 || node.creation == creation))
            {
                return node.name;
            }
        }
        return {};
    }
}

QString ReportStoryAnchor(const QString& kind, const quint32 pid, const int index)
{
    // 形如 bt-network-95680 或 bt-finding-95680-2；只含 ASCII 字母数字与连字符，可直接作 HTML id。
    QString anchor = QStringLiteral("bt-") + kind + QLatin1Char('-') + QString::number(pid);
    if (index >= 0)
    {
        anchor += QLatin1Char('-') + QString::number(index);
    }
    return anchor;
}

void BuildReportStory(ReportData& data)
{
    std::vector<ReportStoryStep> steps; // 全部候选节点。

    // 1) 进程：监控目标的启动与子进程创建。
    for (std::size_t index = 0; index < data.processes.size(); ++index)
    {
        const auto& node = data.processes[index]; // 进程树节点。
        ReportStoryStep step; // 节点。
        step.kind = node.isTarget || !node.hasParent ? QStringLiteral("process-start") : QStringLiteral("child-process");
        step.utc = node.creation;
        step.pid = node.pid;
        step.creation = node.creation;
        step.processName = node.name;
        step.processIndex = static_cast<int>(index);
        steps.push_back(std::move(step));
    }

    // 2) 网络：按进程合并成一个节点，时间取该进程最早的请求、对端或域名解析。
    std::map<quint32, quint64> networkFirst; // 进程 → 最早网络时间（0 表示未知但有活动）。
    for (const auto& request : data.network.requests)
    {
        auto [it, inserted] = networkFirst.try_emplace(request.pid, request.firstUtc);
        if (!inserted)
        {
            it->second = EarlierUtc(it->second, request.firstUtc);
        }
    }
    for (const auto& endpoint : data.network.endpoints)
    {
        for (const quint32 pid : endpoint.pids)
        {
            auto [it, inserted] = networkFirst.try_emplace(pid, endpoint.firstUtc);
            if (!inserted)
            {
                it->second = EarlierUtc(it->second, endpoint.firstUtc);
            }
        }
    }
    for (const auto& query : data.network.dns)
    {
        for (const quint32 pid : query.pids)
        {
            auto [it, inserted] = networkFirst.try_emplace(pid, query.firstUtc);
            if (!inserted)
            {
                it->second = EarlierUtc(it->second, query.firstUtc);
            }
        }
    }
    for (const auto& [pid, first] : networkFirst)
    {
        ReportStoryStep step; // 网络节点。
        step.kind = QStringLiteral("network");
        step.utc = first;
        step.pid = pid;
        step.processName = ProcessNameOf(data, pid, 0);
        steps.push_back(std::move(step));
    }

    // 3) 内存加载链：每条结论一个节点，级别沿用结论级别。
    for (std::size_t index = 0; index < data.memoryFindings.size(); ++index)
    {
        const auto& finding = data.memoryFindings[index]; // 加载链结论。
        ReportStoryStep step; // 节点。
        step.kind = QStringLiteral("memory");
        step.utc = finding.firstUtc;
        step.pid = finding.pid;
        step.creation = finding.creation;
        step.processName = finding.processName.isEmpty() ? ProcessNameOf(data, finding.pid, finding.creation) : finding.processName;
        step.severity = finding.severity;
        step.memoryIndex = static_cast<int>(index);
        steps.push_back(std::move(step));
    }

    // 4) 时间线：文件、注册表、服务、模块、跨进程与规则命中；网络条目已在网络节点里。
    for (std::size_t index = 0; index < data.timeline.size(); ++index)
    {
        const auto& item = data.timeline[index]; // 时间线条目。
        const auto kind = TimelineKind(item); // 节点种类。
        if (kind.isEmpty())
        {
            continue;
        }
        ReportStoryStep step; // 节点。
        step.kind = kind;
        step.utc = WallOf(item.event);
        step.pid = item.event.pid;
        step.creation = item.event.creation;
        step.processName = item.event.processName.isEmpty()
            ? ProcessNameOf(data, item.event.pid, item.event.creation) : item.event.processName;
        step.severity = item.ruleIds.isEmpty() ? 0 : (std::max)(item.severity, 1);
        step.timelineIndex = static_cast<int>(index);
        steps.push_back(std::move(step));
    }

    // 5) 按时间排序：时间未知的排在后面；同一时间时进程启动在前，其后按生成顺序。
    std::stable_sort(steps.begin(), steps.end(), [](const ReportStoryStep& left, const ReportStoryStep& right)
    {
        const bool leftUnknown = left.utc == 0; // 左侧时间未知。
        const bool rightUnknown = right.utc == 0; // 右侧时间未知。
        if (leftUnknown != rightUnknown)
        {
            return !leftUnknown;
        }
        const bool leftStart = left.kind == QLatin1String("process-start"); // 左侧是进程启动。
        const bool rightStart = right.kind == QLatin1String("process-start"); // 右侧是进程启动。
        return std::tie(left.utc, rightStart) < std::tie(right.utc, leftStart);
    });

    // 6) 上限：高危与可疑节点优先保留，其余按时间截断；保留下来的仍按时间排列。
    data.storyCandidates = steps.size();
    if (steps.size() > kReportStoryLimit)
    {
        std::vector<std::size_t> order(steps.size()); // 按重要程度挑选的下标。
        for (std::size_t index = 0; index < order.size(); ++index)
        {
            order[index] = index;
        }
        std::stable_sort(order.begin(), order.end(), [&](const std::size_t left, const std::size_t right)
        {
            const auto leftKey = steps[left].kind == QLatin1String("process-start") ? 4 : steps[left].severity; // 左侧优先级。
            const auto rightKey = steps[right].kind == QLatin1String("process-start") ? 4 : steps[right].severity; // 右侧优先级。
            return leftKey > rightKey;
        });
        order.resize(kReportStoryLimit);
        std::sort(order.begin(), order.end());
        std::vector<ReportStoryStep> kept; // 保留的节点。
        kept.reserve(order.size());
        for (const std::size_t index : order)
        {
            kept.push_back(std::move(steps[index]));
        }
        steps.swap(kept);
    }
    data.story = std::move(steps);
}
}
