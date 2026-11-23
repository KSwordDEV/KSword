#pragma once

#include <QWidget>
#include "ProcessDetectionSummary.h"

#include <functional>
#include <memory>

namespace ksword::detection
{
    struct ScanInputs;
    class ProcessDetectionPane final : public QWidget
    {
    public:
        explicit ProcessDetectionPane(bool deep, QWidget* parent);
        ~ProcessDetectionPane() override;

        void runSelected();
        void runSelection(const DetectionSelection&, const ScanInputs&);
        void setStatusChanged(std::function<void(const QString&)> callback);
        void setShowProcesses(std::function<void()> callback);
        void setReportChanged(std::function<void(ProcessObservations)> callback);

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
