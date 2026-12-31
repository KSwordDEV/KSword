#include "ProcessDetectionSummary.h"
#include "ProcessResearchCatalog.h"

#include <algorithm>
#include <QSet>

namespace ksword::detection
{
    DetectionSelection fastMethods(DetectionSelection selected)
    {
        for (const auto& p : ResearchCatalog())
            if (p.cost != Cost::Fast) selected.research.reset(p.id-1);
        for (const auto& m : Methods())
            if (m.cost != Cost::Fast) selected.sources &= ~m.bit;
        return selected;
    }

    ProcessObservations summarizeProcesses(const ScanResult& scan)
    {
        ProcessObservations summary;
        summary.sampled = scan.startedUtc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        summary.startFileTime = quint64(scan.startedUtc.toMSecsSinceEpoch() + 11644473600000LL) * 10000ULL;
        summary.usable = std::any_of(scan.reports.begin(), scan.reports.end(), [](const auto& report) {
            return report.status == Status::Complete || report.status == Status::Partial;
        });
        QSet<quint32> listedPids;
        for (const auto& entry : scan.evidence)
            if (entry.methods & ProcessBaseline) listedPids.insert(entry.pid);
        QMap<MethodMask, QString> names;
        for (const auto& method : Methods()) names.insert(method.bit, method.name);
        names[ProcessBaseline] = QStringLiteral("进程快照");
        names[ThreadOwners] = QStringLiteral("线程");
        names[DesktopWindows] = QStringLiteral("窗口");
        names[NetworkEndpoints] = QStringLiteral("网络端点");
        for (const auto& entry : scan.evidence)
        {
            if (!entry.pid && !(entry.methods & ProcessBaseline)) continue;
            const auto origin = entry.historical ? ObservationOrigin::Historical :
                entry.lifetimeUnknown ? ObservationOrigin::LifetimeUnknown : ObservationOrigin::Live;
            const QString imageKey = !entry.creationTime100ns && (!entry.scope.isEmpty() || origin != ObservationOrigin::Live)
                ? entry.image : QString();
            auto& row = summary.rows[{entry.scope, entry.pid, entry.creationTime100ns, origin, imageKey}];
            if (row.image.isEmpty()) row.image = entry.image;
            row.missing |= entry.absentFromBaseline;
            row.listed |= entry.scope.isEmpty() && !entry.historical && listedPids.contains(entry.pid);
            if (entry.historical && !row.findings.contains(QStringLiteral("历史记录"))) row.findings.append(QStringLiteral("历史记录"));
            if (entry.lifetimeUnknown && !row.findings.contains(QStringLiteral("是否仍在运行待核实")))
                row.findings.append(QStringLiteral("是否仍在运行待核实"));
            for (const auto& point : ResearchCatalog())
                if (entry.researchPoints.test(point.id-1))
                {
                    const auto name = point.id == 41 ? names.value(NetworkEndpoints) : point.name;
                    if (!row.methods.contains(name)) row.methods.append(name);
                }
            if (entry.researchPoints.none())
                for (auto method = names.cbegin(); method != names.cend(); ++method)
                    if ((method.key() & entry.methods) && !row.methods.contains(method.value())) row.methods.append(method.value());
            if (!entry.category.isEmpty() && !row.findings.contains(entry.category)) row.findings.append(entry.category);
        }
        const auto addMismatch = [&](const auto& entries, bool processList) {
            for (const auto& row : entries) {
                const auto flags = ComparableAnomalies(scan, row);
                if (!row.processId || !flags) continue;
                auto& hit = summary.rows[{QString(), row.processId, 0, ObservationOrigin::Live, QString()}];
                if (processList && (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_ACTIVE_LIST))
                    hit.missingFromKernelList = true;
                if (hit.image.isEmpty()) hit.image = QString::fromStdString(row.imageName);
                // 保留这条内核记录的可比较异常位与置信度，进程页据此给出与风险中心一致的判定等级。
                hit.kernelMismatches.append(qMakePair(static_cast<quint32>(flags), static_cast<quint32>(row.confidence)));
                const auto description = QStringLiteral("内核记录不一致");
                if (!hit.findings.contains(description)) hit.findings.append(description);
                const auto method = QStringLiteral("内核交叉检查");
                if (!hit.methods.contains(method)) hit.methods.append(method);
            }
        };
        if (scan.processCrossView) addMismatch(scan.processCrossView->entries, true);
        if (scan.threadCrossView) addMismatch(scan.threadCrossView->entries, false);
        return summary;
    }

}
