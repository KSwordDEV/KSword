#include "ApiTransferAgentCapture.h"
#include <exception>
#include <limits>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>

namespace Ksword::BehaviorAnalysis {
namespace m = ks::winapi_monitor;
class ApiTransferAgentCapture::Impl {
public:
    DWORD pid;
    std::uint64_t creation;
    m::InjectionEndpoint endpoint;
    m::InjectionEndpoint imageProtectionEndpoint; // 显式目标也保留自身保护同步，独立于自动接续授权。
    const bool imageProtectionSelfMainOnly; // 来自原owner不可变site，不能从随后追加范围的binding推导。
    const bool imageProtectionSelfOwnerEnabled; // 仅原site的映像写页责任，不把追加执行入口当作写页owner。
    std::wstring agentPath; // 原主capture解析出的产品路径，沿同一来源传递。
    const std::map<std::wstring, std::wstring> rawOptions; // 根已核验四键的拥有型副本，递归期间不重读草稿或会话INI。
    std::shared_ptr<m::CaptureThreadScope> threadScope;
    mutable std::mutex mutex;
    std::atomic_bool cancel{false};
    std::thread worker;
    Batch queued;
    std::exception_ptr queueException;
    bool finished = false;
    bool cleanupComplete = true; // 尚未启动时没有Agent清退责任。
    std::shared_ptr<m::CaptureCleanup> cleanup; // 独立于Drain转移的首次回执保留原控制器。
    void CopyProgress(Batch& out) const // 调用方持mutex，不能把控制进度锁在尚未排完的旧批次上。
    {
        out.startup = queued.startup;
        out.session = queued.session;
        out.coverageRevision = queued.coverageRevision;
        out.ready = queued.ready;
        out.dropped = queued.dropped;
        out.queueError = queued.queueError;
        out.firstStop = queued.firstStop;
    }
    Impl(DWORD p, std::uint64_t c, m::InjectionEndpoint e, m::InjectionEndpoint protection, std::wstring path,
        const std::map<std::wstring, std::wstring>& options, bool selfMainOnly, bool selfOwnerEnabled)
        : pid(p), creation(c), endpoint(std::move(e)), imageProtectionEndpoint(std::move(protection)),
          imageProtectionSelfMainOnly(selfMainOnly), imageProtectionSelfOwnerEnabled(selfOwnerEnabled),
          agentPath(std::move(path)), rawOptions(options) {}

    // 调用方持mutex；失败路径不分配，保留首错并仅计本次未能入队的原包。
    void StopLocked(const char* caller, const char* reason, DWORD error = ERROR_SUCCESS,
        std::uint64_t operationId = 0) noexcept
    {
        const auto savedError = GetLastError();
        if (!queued.firstStop) {
            StopRequest stop;
            stop.caller = caller; stop.reason = reason; stop.error = error;
            stop.operationId = operationId;
            FILETIME utc{}; GetSystemTimePreciseAsFileTime(&utc);
            stop.utc100ns = (std::uint64_t{utc.dwHighDateTime} << 32) | utc.dwLowDateTime;
            LARGE_INTEGER counter{}, frequency{};
            if (QueryPerformanceCounter(&counter)) stop.qpc = counter.QuadPart;
            if (QueryPerformanceFrequency(&frequency)) stop.qpcFrequency = frequency.QuadPart;
            stop.tickMs = GetTickCount64();
            stop.startupStage = queued.startup ? m::CaptureStartupStageName(queued.startup->stage) : "not-published";
            stop.ready = queued.ready; stop.workerFinished = finished;
            queued.firstStop = stop; // 在发布取消位之前冻结首次调用，后续Close/析构不能覆盖。
        }
        cancel.store(true);
        SetLastError(savedError);
    }
    void FailQueue(DWORD error) noexcept
    {
        if (!queued.queueError) {
            queued.queueError = error;
            queueException = std::current_exception();
        }
        if (queued.dropped != (std::numeric_limits<std::uint64_t>::max)()) ++queued.dropped;
        StopLocked("ApiTransferAgentCapture::FailQueue", "packet-queue-failed", error);
    }

    void Run()
    {
        m::CaptureResult result;
        try {
            m::CaptureRequest request;
            request.options = rawOptions; // 根及全部递归Agent发布同一组值，包含显式0与显式空列表。
            request.pid = pid;
            request.agentPath = agentPath;
            request.attachCreationFileTime = creation;
            request.attachConfirmed = request.strictReadOnlyObservation = true;
            request.durationMs = 0;
            request.startupTimeoutMs = 10000; // 在同步Hook交接总时限内完成真实Ready。
            request.eventLimit = 0;
            request.transferHandoff = endpoint;
            request.imageProtectionHandoff = imageProtectionEndpoint; // 同一原控制器服务现有映像owner，不新增采集线程。
            request.imageProtectionSelfMainOnly = imageProtectionSelfMainOnly;
            request.imageProtectionSelfOwnerEnabled = imageProtectionSelfOwnerEnabled;
            request.threadScope = threadScope;
            request.onControlPoll = [] {}; // 管道由原handoff worker持续服务，不在此线程重入项目。
            request.onAgentLoaderThread = [&](HANDLE process, HANDLE thread) -> DWORD {
                m::CaptureAgentLoaderThread identity;
                if (!m::CaptureAgentLoaderIdentity(process, thread, identity)) return GetLastError();
                std::lock_guard lock(mutex);
                try { queued.loaderThreads.push_back(std::move(identity)); }
                catch (...) {
                    if (!queued.queueError) { queued.queueError = ERROR_NOT_ENOUGH_MEMORY; queueException = std::current_exception(); }
                    StopLocked("ApiTransferAgentCapture::onAgentLoaderThread", "loader-identity-queue-failed", ERROR_NOT_ENOUGH_MEMORY);
                    return ERROR_NOT_ENOUGH_MEMORY; // 身份入队失败不伪增原API包丢失数。
                }
                return ERROR_SUCCESS;
            };
            request.onStartupProgress = [&](const auto& progress) {
                std::lock_guard lock(mutex);
                queued.startup = progress;
            };
            request.onResidentReady = [&](auto session, auto revision) {
                std::lock_guard lock(mutex);
                queued.session = session;
                queued.coverageRevision = revision;
                queued.ready = session && revision;
            };
            request.onVerifiedPacket = [&](const auto& packet) {
                std::lock_guard lock(mutex);
                try {
                    if (queued.packets.size() == queued.packets.max_size())
                        throw std::length_error("recursive Agent packet queue capacity exhausted");
                    queued.packets.push_back(packet);
                } catch (const std::bad_alloc&) {
                    FailQueue(ERROR_NOT_ENOUGH_MEMORY);
                    throw; // 原capture停止回调并继续既有stop/drain，不在此等待空间或重试。
                } catch (const std::length_error&) {
                    FailQueue(ERROR_BUFFER_OVERFLOW);
                    throw;
                } catch (...) {
                    FailQueue(ERROR_GEN_FAILURE);
                    throw;
                }
            };
            result = m::captureApiMonitor(request, cancel, &result); // 回执投影分配失败仍保留原清退controller。
        } catch (...) {
            result.code = 3;
            result.completedInterval = false;
            result.exception = std::current_exception();
            try { result.errors.push_back(L"recursive Agent capture controller exception"); } catch (...) {}
        }
        std::lock_guard lock(mutex);
        if (queued.queueError) {
            result.code = 3;
            result.completedInterval = false;
            if (!result.exception) result.exception = queueException;
            const auto maximum = (std::numeric_limits<std::uint64_t>::max)();
            result.bufferDropped = queued.dropped > maximum - result.bufferDropped ? maximum :
                result.bufferDropped + queued.dropped;
            try { result.errors.push_back(L"recursive Agent packet queue failed; capture incomplete"); } catch (...) {}
        }
        cleanup = result.cleanup;
        cleanupComplete = result.cleanupComplete;
        queued.finished.emplace(std::move(result));
        finished = true;
    }
};
ApiTransferAgentCapture::ApiTransferAgentCapture(DWORD pid, std::uint64_t creation,
    m::InjectionEndpoint endpoint, m::InjectionEndpoint imageProtectionEndpoint,
    std::wstring agentPath, std::shared_ptr<m::CaptureThreadScope> threadScope,
    const std::map<std::wstring, std::wstring>& rawOptions, bool imageProtectionSelfMainOnly,
    bool imageProtectionSelfOwnerEnabled)
    : impl_(std::make_unique<Impl>(pid, creation, std::move(endpoint), std::move(imageProtectionEndpoint),
        std::move(agentPath), rawOptions, imageProtectionSelfMainOnly, imageProtectionSelfOwnerEnabled))
{ impl_->threadScope = std::move(threadScope); }
ApiTransferAgentCapture::~ApiTransferAgentCapture()
{
    Stop("ApiTransferAgentCapture::~ApiTransferAgentCapture", "capture-destructor");
    if (impl_->worker.joinable()) impl_->worker.join();
}
bool ApiTransferAgentCapture::Start()
{
    if (impl_->worker.joinable()) return false;
    {
        std::lock_guard lock(impl_->mutex);
        impl_->cleanupComplete = false;
    }
    try { impl_->worker = std::thread([self = impl_.get()] { self->Run(); }); return true; }
    catch (...) {
        const auto failure = std::current_exception();
        std::lock_guard lock(impl_->mutex);
        impl_->finished = true;
        impl_->cleanupComplete = true; // worker未创建，没有capture/Agent需要停止。
        // 线程未创建也必须可清退；低内存诊断分配失败不能让Close等待不存在的线程。
        try {
            impl_->queued.finished.emplace();
            impl_->queued.finished->exception = failure;
            impl_->queued.finished->errors.push_back(L"recursive Agent capture thread creation failed");
        } catch (...) {}
        return false;
    }
}
void ApiTransferAgentCapture::Stop(const char* caller, const char* reason, DWORD error,
    std::uint64_t operationId) noexcept
{
    std::lock_guard lock(impl_->mutex);
    impl_->StopLocked(caller, reason, error, operationId);
}
std::optional<ApiTransferAgentCapture::StopRequest> ApiTransferAgentCapture::ReadStop() const
{
    std::lock_guard lock(impl_->mutex);
    return impl_->queued.firstStop;
}
bool ApiTransferAgentCapture::Finished() const { std::lock_guard lock(impl_->mutex); return impl_->finished; }
void ApiTransferAgentCapture::RetryCleanup()
{
    std::shared_ptr<m::CaptureCleanup> cleanup;
    {
        std::lock_guard lock(impl_->mutex);
        if (!impl_->finished) return; // 运行中的原capture仍独占清退，不并发Retry。
        cleanup = impl_->cleanup;
    }
    if (cleanup && !cleanup->Complete()) cleanup->Retry(); // 原异常向调用方传播，不伪造完成。
}
bool ApiTransferAgentCapture::CleanupComplete() const
{
    std::lock_guard lock(impl_->mutex);
    return impl_->cleanup ? impl_->finished && impl_->cleanup->Complete() : impl_->cleanupComplete;
}
ApiTransferAgentCapture::Batch ApiTransferAgentCapture::Drain()
{
    std::lock_guard lock(impl_->mutex);
    Batch out;
    out.packets.swap(impl_->queued.packets);
    out.loaderThreads.swap(impl_->queued.loaderThreads);
    out.finished.swap(impl_->queued.finished);
    impl_->CopyProgress(out);
    return out;
}
void ApiTransferAgentCapture::RefreshProgress(Batch& retained) const
{
    std::lock_guard lock(impl_->mutex);
    impl_->CopyProgress(retained);
}
}
