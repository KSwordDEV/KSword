#pragma once
#include <QMap>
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
