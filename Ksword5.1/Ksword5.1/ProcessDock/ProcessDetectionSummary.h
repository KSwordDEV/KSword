#pragma once
#include <QList>
#include <QMap>
#include <QPair>
#include <QStringList>
#include <tuple>

namespace ksword::detection
{
    struct ScanResult;
    struct DetectionSelection;
    struct ProcessObservation
    {
        QString image;
        QStringList methods;
        QStringList findings;
        bool missing = false;
        bool listed = false;
        bool missingFromKernelList = false;
        // kernelMismatches：内核交叉检查中这个 PID 的每条不一致记录（可比较异常位，驱动置信度）。
        // 这里只保存原始数值、不评分；进程页按风险中心同一套评分把它换成判定等级。
        QList<QPair<quint32, quint32>> kernelMismatches;
    };
    enum class ObservationOrigin { Live, Historical, LifetimeUnknown };
    // Without a creation time, differing image names must not collapse into one identity.
    using ObservationKey = std::tuple<QString, quint32, quint64, ObservationOrigin, QString>;
    struct ProcessObservations
    {
        QMap<ObservationKey, ProcessObservation> rows;
        QString sampled;
        quint64 startFileTime = 0;
        bool usable = false;
    };
    ProcessObservations summarizeProcesses(const ScanResult& scan);

    DetectionSelection fastMethods(DetectionSelection selected);
}
