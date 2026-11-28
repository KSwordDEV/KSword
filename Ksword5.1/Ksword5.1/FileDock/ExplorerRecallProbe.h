#pragma once

#include <QJsonArray>
#include <QStringList>
#include <optional>

namespace ks::recall
{
    // Only handles the dedicated read-only subprocess, before normal application startup.
    std::optional<int> runProbeIfRequested(int argc, char** argv);

    struct Report
    {
        QJsonArray rows;
        QString source;
        QString error;
        QStringList warnings;
        void warn(const QString& message);
    };

    void collectApps(Report& report);
    void collectRecent(Report& report, const QString& appId);
    void collectSessions(Report& report);
    QString localFileTime(quint64 ticks);
}
