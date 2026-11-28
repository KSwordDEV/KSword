#pragma once
#include "ProcessDetectionMethods.h"
#include <array>

namespace ksword::detection
{
    enum class ResearchBackend { Shared, Objects, Activity, External };
    struct ResearchPoint
    {
        int id;
        QString name;
        Cost cost;
        ResearchBackend backend;
        MethodMask sources;
    };
    const std::array<ResearchPoint, ResearchCount>& ResearchCatalog();
    QString ResearchSource(const ResearchPoint& point);
    DetectionSelection DetectionDefaults(bool deep);
    struct LiveDumpNeeds
    {
        int methodCount = 0;
        bool includeUserPages = false;
        bool needsVolatility = false;
    };
    LiveDumpNeeds RequiredLiveDump(const DetectionSelection& selection, const ScanInputs& inputs = {});
    ScanResult SelectedPreview(const ScanResult& partial, const DetectionSelection& selection, const ScanInputs& inputs);
    using ScanProgress = std::function<void(int completed, int total, const QString& step)>;
    ScanResult RunSelected(const DetectionSelection& selection, const std::function<bool()>& cancelled = {},
        const ScanInputs& inputs = {}, const ScanProgress& progress = {}, const ScanFeedback& feedback = {});
}
