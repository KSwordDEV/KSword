#pragma once

#include "ProcessDetectionMethods.h"
#include <QStringList>

namespace ksword::detection
{
    using CancelCheck = std::function<bool()>;
    inline constexpr MethodMask SecurityHistory = 1ULL << 32;
    inline constexpr MethodMask SysmonHistory = 1ULL << 33;
    inline constexpr MethodMask MountedDtb = 1ULL << 34;
    inline constexpr MethodMask MountedPfn = 1ULL << 35;
    inline constexpr MethodMask HvmWatchHistory = 1ULL << 36;
    inline constexpr MethodMask KernelIntegrity = 1ULL << 37;
    inline constexpr MethodMask CpuIntegrity = 1ULL << 38;
    inline constexpr MethodMask EtlProcesses = 1ULL << 53;
    inline constexpr MethodMask EtlThreads = 1ULL << 54;
    inline constexpr MethodMask RawPageRoots = 1ULL << 55;

    QVector<Method> VolatilityMethods();
    void RunVolatilityPlugin(ScanResult&, MethodReport&, const ScanInputs&, const CancelCheck&,
        const QString& plugin, const QStringList& args, const QString& pluginDirectory = {});
    void ReadVolatility(ScanResult& result, MethodReport& report, const ScanInputs& inputs, const CancelCheck& stop);
    void ReadMountedMemory(ScanResult& result, MethodReport& report, const QString& root, const CancelCheck& stop);
    void ReadEventHistory(ScanResult& result, MethodReport& report, const CancelCheck& stop);
    bool DecodeProcessHistoryEvent(const QString& document, Evidence& evidence);
    void ReadServiceInstallHistory(ScanResult& result, MethodReport& report, const CancelCheck& stop);
    void ReadEtl(ScanResult& result, MethodReport& report, const QString& path, const CancelCheck& stop);
    void ScanRawPageRoots(ScanResult& result, MethodReport& report, const QString& path, const CancelCheck& stop, const QString& scope = {});
    // ReadDriverObjectIntegrity：KernelIntegrity 方法的采集（实现在 ProcessDetectionDriverIntegrity.cpp）。
    // 调用方式：检测后台线程调用；逐个已加载驱动查询完整性，只把可疑及以上的行与可选全局变量摘要写成证据；
    // 入参 result / report：检测结果与本方法回执；stop：两次驱动查询之间检查的取消回调。
    void ReadDriverObjectIntegrity(ScanResult& result, MethodReport& report, const CancelCheck& stop);
}
