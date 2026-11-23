#pragma once

#include "ProcessDetectionMethods.h"
#include <QPushButton>

namespace ksword::detection
{
    class ProcessDetectionSelector final : public QPushButton
    {
    public:
        explicit ProcessDetectionSelector(bool deep, QWidget* parent = nullptr);
        DetectionSelection selectedMethods() const { return m_selected; }
        void onSelectionApplied(std::function<void()> callback) { m_applied = std::move(callback); }
        ScanInputs scanInputs() const { return m_inputs; }

    private:
        void edit();
        void updateCaption();
        std::function<void()> m_applied;
        bool m_deep;
        DetectionSelection m_selected;
        ScanInputs m_inputs;
    };
}
