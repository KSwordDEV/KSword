#pragma once

#include <QWidget>
#include "../ksword/process/process.h"
#include <unordered_set>

class QTableView;
class QCheckBox;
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
    using EnumerationReady = std::function<void(std::shared_ptr<const ProcessEnumeration>)>;
    using EnumerateProcesses = std::function<ProcessEnumeration(int, bool, const EnumerationReady&)>;
    class ProcessDetectionPane final : public QWidget
    {
    public:
        explicit ProcessDetectionPane(QTableView* processes, QCheckBox* tree, std::function<void()> refreshTree, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent);
        ~ProcessDetectionPane() override;

        void runSelected();
        void setReportChanged(std::function<void(const ProcessEnumeration&, const ProcessObservations&)> callback);

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
