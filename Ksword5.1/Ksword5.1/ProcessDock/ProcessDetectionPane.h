#pragma once

#include <QWidget>
#include "../ksword/process/process.h"
#include <unordered_set>

class QTableView;
#include "ProcessDetectionSummary.h"

#include <functional>
#include <memory>

namespace ksword::detection
{
    struct ProcessEnumeration
    {
        std::vector<ks::process::ProcessRecord> records;
        std::unordered_set<std::uint32_t> kernelOnly;
        std::vector<QStringList> reports;
        QString userMethod;
        int complete = 0, partial = 0, failed = 0;
    };
    using EnumerateProcesses = std::function<ProcessEnumeration(int, bool)>;
    class ProcessDetectionPane final : public QWidget
    {
    public:
        explicit ProcessDetectionPane(QTableView* processes, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent);
        ~ProcessDetectionPane() override;

        void runSelected();
        void setReportChanged(std::function<void(ProcessEnumeration, ProcessObservations)> callback);

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
