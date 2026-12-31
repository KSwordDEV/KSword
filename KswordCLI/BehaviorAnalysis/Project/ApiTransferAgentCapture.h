#pragma once
#include "../../../shared/ApiMonitorCapture.h"
#include <atomic>
#include <memory>
#include <map>

namespace Ksword::BehaviorAnalysis {
// 单实例控制器只负责真实Agent会话和原包队列；容量以容器及实际资源为限，不持有项目或归档writer。
class ApiTransferAgentCapture final {
public:
    struct StopRequest {
        const char* caller = nullptr; // 仅传入静态调用点/原因；停止路径不分配。
        const char* reason = nullptr;
        const char* startupStage = nullptr;
        DWORD error = ERROR_SUCCESS;
        std::uint64_t operationId = 0;
        std::uint64_t utc100ns = 0, qpc = 0, qpcFrequency = 0, tickMs = 0;
        bool ready = false, workerFinished = false;
    };
    struct Batch {
        std::vector<ks::winapi_monitor::ApiMonitorEventPacket> packets;
        std::vector<ks::winapi_monitor::CaptureAgentLoaderThread> loaderThreads;
        std::optional<ks::winapi_monitor::CaptureStartupProgress> startup;
        std::optional<ks::winapi_monitor::CaptureResult> finished;
        std::optional<StopRequest> firstStop;
        std::uint64_t session = 0, coverageRevision = 0, dropped = 0;
        DWORD queueError = ERROR_SUCCESS; // 首次真实入队失败；dropped饱和，不因Drain清除。
        bool ready = false;
    };
    ApiTransferAgentCapture(DWORD pid, std::uint64_t creation,
        ks::winapi_monitor::InjectionEndpoint endpoint,
        ks::winapi_monitor::InjectionEndpoint imageProtectionEndpoint, std::wstring agentPath,
        std::shared_ptr<ks::winapi_monitor::CaptureThreadScope> threadScope,
        const std::map<std::wstring, std::wstring>& rawOptions, bool imageProtectionSelfMainOnly = false,
        bool imageProtectionSelfOwnerEnabled = true);
    ~ApiTransferAgentCapture();
    bool Start();
    void Stop(const char* caller, const char* reason, DWORD error = ERROR_SUCCESS,
        std::uint64_t operationId = 0) noexcept;
    std::optional<StopRequest> ReadStop() const;
    bool Finished() const;
    // 原串行worker显式重试；不重启capture，不改写Drain已交付的首次结果。
    void RetryCleanup();
    bool CleanupComplete() const;
    Batch Drain(); // 仅handoff原worker调用；一次转移队列及唯一终态回执。
    // 读取同一capture最新控制值；不移动原包、loader身份或终态，不改变FIFO排空责任。
    void RefreshProgress(Batch& retained) const;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
}
