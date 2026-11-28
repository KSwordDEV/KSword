#pragma once

#include <QString>
#include <functional>

namespace ksword::detection
{
    struct ProcessLiveDumpResult
    {
        QString path;
        QString detail;
        bool cancelled = false;
    };

    // Run on a worker after consent. The caller owns the private temporary directory.
    // A successful capture returns a closed dump file ready for the analyzer.
    ProcessLiveDumpResult CaptureProcessLiveDump(const QString& destination, bool includeUserPages,
        const std::function<bool()>& stop);
}
