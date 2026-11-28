#pragma once

#include "../ArkDriverClient/ArkDriverTypes.h"

#include <QDateTime>
#include <QString>
#include <QVector>
#include <bitset>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace ksword::detection
{
    struct VmrsProcessFiles;
    using MethodMask = std::uint64_t;
    inline constexpr MethodMask ProcessBaseline = 1ULL << 0;
    inline constexpr MethodMask ThreadOwners = 1ULL << 1;
    inline constexpr MethodMask DesktopWindows = 1ULL << 2;
    inline constexpr MethodMask NetworkEndpoints = 1ULL << 3;
    inline constexpr MethodMask ProcessCrossView = 1ULL << 4;
    inline constexpr MethodMask ThreadCrossView = 1ULL << 5;
    inline constexpr MethodMask ProcessHandles = 1ULL << 6;
    inline constexpr MethodMask CsrssHandles = 1ULL << 7;
    inline constexpr MethodMask CallbackHistory = 1ULL << 8;
    inline constexpr MethodMask ActiveProcesses = 1ULL << 9;
    inline constexpr MethodMask CidProcesses = 1ULL << 10;
    inline constexpr MethodMask LinkedThreads = 1ULL << 11;
    inline constexpr MethodMask CidThreads = 1ULL << 12;
    inline constexpr MethodMask ProcessKernelMethods = ProcessCrossView | ActiveProcesses | CidProcesses;
    inline constexpr MethodMask ThreadKernelMethods = ThreadCrossView | LinkedThreads | CidThreads;

    enum class Cost { Fast, Moderate, Slow };
    enum class Status { Complete, Partial, Unavailable, Failed, Cancelled };
    struct Method
    {
        MethodMask bit;
        QString name;
        Cost cost;
    };
    struct ScanInputs
    {
        QString memoryImage;
        QString volatilityProgram;
        QString memProcFsRoot;
        QString eventTraceFile;
        QString flatPhysicalImage;
        QString guestProcessFile;
        QString processorTraceFile;
        QString processorTraceTool;
        QString xenTraceFile;
        QString debuggerProgram;
        QString debuggerTarget;
        QString memProcFsLibrary;
        QString vmiMountRoot;
        QString dmaMountRoot;
        QString hypervSavedState;
        QString vmwareProcessId;
        QString memoryImageScope;
        QString dumpUnavailableReason;
        bool fetchMissingWindowsSymbols = false;
    };
    constexpr int ResearchCount = 66;
    using ResearchSet = std::bitset<ResearchCount>;
    struct DetectionSelection
    {
        ResearchSet research;
        MethodMask sources = 0;
        bool empty() const { return research.none() && sources == 0; }
    };
    struct MethodReport
    {
        MethodMask method = 0;
        Status status = Status::Complete;
        qint64 elapsedMs = 0;
        quint64 count = 0;
        QString detail;
        int researchId = 0;
        quint32 capturedCategories = 0;
        bool completeForCapturedCategories = false;
    };
    struct Evidence
    {
        quint32 pid = 0;
        quint64 creationTime100ns = 0; // Windows FILETIME from the observed object, or unknown.
        quint64 objectAddress = 0;
        MethodMask methods = 0;
        QString image;
        QString detail;
        bool absentFromBaseline = false;
        bool historical = false;
        QString scope; // Non-local evidence is never compared with the live host baseline.
        QString category;
        bool lifetimeUnknown = false;
        int researchId = 0; // Typed evidence subtype supplied by the originating collector.
        ResearchSet researchPoints;
    };
    struct ScanResult;
    using ScanFeedback = std::function<void(const ScanResult&, quint64 done, quint64 total, const QString& unit)>;
    struct ScanResult
    {
        // Worker-only observer. Cleared before returning or transferring the completed result.
        ScanFeedback feedback;
        void checkpoint(quint64 done = 0, quint64 total = 0, const QString& unit = {}) const {
            if (feedback) feedback(*this, done, total, unit);
        }
        QDateTime startedUtc;
        MethodMask selected = 0;
        bool cancelled = false;
        QVector<MethodReport> reports;
        QVector<Evidence> evidence;
        std::optional<ark::ProcessCrossViewResult> processCrossView;
        std::optional<ark::ThreadCrossViewResult> threadCrossView;
        std::shared_ptr<ark::HvmEventResult> researchHvmEvents;
        std::shared_ptr<const VmrsProcessFiles> researchVmrsProcessFiles;
    };

    QVector<Method> Methods();
    MethodMask Defaults(bool deep);
    quint32 ComparableAnomalies(const ScanResult& result, const ark::ProcessCrossViewEntry& entry);
    quint32 ComparableAnomalies(const ScanResult& result, const ark::ThreadCrossViewEntry& entry);
    // Invoked before acquisition. Shared kernel walks announce their source bits together.
    using SourceProgress = std::function<void(int completed, MethodMask next)>;
    ScanResult Run(MethodMask selected, const std::function<bool()>& cancelled = {},
        const ScanInputs& inputs = {}, const SourceProgress& progress = {}, const ScanFeedback& feedback = {});
}
