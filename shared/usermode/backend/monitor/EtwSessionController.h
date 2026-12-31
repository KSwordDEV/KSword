#pragma once

#include "../Win32.h"
#include "EtwEventModel.h"
#include "EtwFilterModel.h"
#include "EtwTraceProfile.h"

#include <evntrace.h>
#include <evntcons.h>

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <thread>

namespace ks::r3::monitor {
// 后台调用：record仅在调用期间借用，返回行及filterFields完全自持有。
// state提供同次订阅的Provider名称；复用controller原TDH投影，不创建采集会话。
// 详细属性沿原Qt TDH布局展开结构/数组及动态长度，summary/detail_keyword保留原字段路径。
// 缺schema或不支持的属性保持缺失；只有顶层标量参与语义别名，不用报头伪造目标字段。
EtwEvent DecodeEtwRecordSnapshot(const EVENT_RECORD& record, const EtwFilterState& state);

// 原回调内取得同条事件的完整TDH类型表；失败保留原码，绝不使用其它版本或事件的缓存。
ULONG FreezeEtwRecordSchema(const EVENT_RECORD& record, std::vector<std::uint8_t>& schema);

struct EtwProviderEvidence {
    std::wstring name,guid;
    ULONG status = ERROR_SUCCESS;
    bool headerPidFilterApplied = false; // 当前Provider是否接受Windows原生报头PID筛选。
    ULONG headerPidFilterStatus = ERROR_SUCCESS; // 原生筛选请求原码，回退本端过滤后仍保留。
    bool payloadTargetRouting = false; // 显式选择payload路由，未向Windows请求报告者PID过滤。
    bool systemEnableFlags = false; // 经典system provider由StartTrace EnableFlags启用，不冒充EnableTraceEx2成功。
};
enum class EtwStartupAbort { None, BeforeOpenTrace, BeforeProcessTrace };

struct EtwSessionEvidence {
    std::wstring sessionName;
    bool startAttempted = false,startSucceeded = false,threadStartFailed = false;
    // A startup abort identifies an API call the worker skipped after stop intent.
    EtwStartupAbort startupAbort = EtwStartupAbort::None;
    bool openAttempted = false;
    bool processAttempted = false; // Dispatch committed on the worker, before the native call.
    bool processCompleted = false;
    bool consumerJoined = false; // The owner joined a worker for this session.
    bool tailDeliveryUnconfirmed = false; // Consumer retired before the owned logger stopped.
    bool closeAttempted = false,statisticsKnown = false,sessionStopped = false,callbackFailed = false;
    ULONG startStatus = ERROR_SUCCESS,openStatus = ERROR_SUCCESS,processStatus = ERROR_SUCCESS,closeStatus = ERROR_SUCCESS;
    ULONG eventsLost = 0,logBuffersLost = 0,realTimeBuffersLost = 0;
    std::uint64_t receivedEvents = 0,filteredEvents = 0;
    std::vector<EtwProviderEvidence> providers;
    std::vector<ULONG> stopStatuses;
    EtwTraceProfile profile = EtwTraceProfile::Providers;
    ULONG systemEnableFlags = 0; // 本次实际StartTrace请求，失败保留startStatus，不回退普通logger。
};

// EtwSessionController owns a real-time ETW session. The owner serializes
// start and stop calls. The worker opens the consumer and processes records.
class EtwSessionController final {
public:
    using EventCallback = std::function<void(const EtwEvent&)>;
    // Raw record is valid only during the callback; consumers must copy any data.
    using RawEventCallback = std::function<void(const EtwEvent&, const EVENT_RECORD&)>;
    // 只借用原生记录，适用于不需要旧界面格式化行的来源。
    using NativeRecordCallback = std::function<void(const EVENT_RECORD&)>;
    using StatusCallback = std::function<void(const std::wstring&)>;

    EtwSessionController();
    ~EtwSessionController();

    EtwSessionController(const EtwSessionController&) = delete;
    EtwSessionController& operator=(const EtwSessionController&) = delete;

    // setEventCallback stores the UI/model event sink. Input is callable; no return.
    void setEventCallback(EventCallback callback);
    void setRawEventCallback(RawEventCallback callback);
    // 设置原生订阅回调，保留既有行回调和过滤的行为。
    void setNativeRecordCallback(NativeRecordCallback callback);

    // setStatusCallback stores the UI status sink. Input is callable; no return.
    void setStatusCallback(StatusCallback callback);

    // start creates a real-time ETW trace session and starts ProcessTrace on a
    // worker thread. Input is filter state; output is true when the session starts.
    bool start(const EtwFilterState& filterState, std::span<const std::uint32_t> headerPids = {},
        EtwTraceProfile profile = EtwTraceProfile::Providers);
    // 更新同一自有logger的原生报头范围；超过Windows PID数上限时撤原生筛选，保留调用方本端筛选。
    // 不改Provider目录、级别或关键字，不重新创建会话；false保留各Provider实际回执。
    bool setHeaderPidFilter(std::span<const std::uint32_t> headerPids);
    // 原子替换同一会话的事件规则；不修改已启用的Provider、不重开会话。
    // 验证失败返回false并保留原快照，error接收原因。
    bool setFilterConfig(const EtwFilterConfig& config, std::wstring& error);

    // stop requests ProcessTrace shutdown and releases ETW handles. No input.
    void stop();
    // Exact retirement receipt: failed STOP/CloseTrace retains its original
    // resource identity and returns false, so the value owner can retry safely.
    bool stopChecked();
    bool cleanupPending() const noexcept { return cleanupPending_.load(std::memory_order_acquire); }

    // running reports whether the controller currently owns an active session.
    bool running() const;

    // lastError returns the latest human-readable error/status text.
    std::wstring lastError() const;
    EtwSessionEvidence evidence() const;

private:
    static VOID WINAPI EventRecordCallback(EVENT_RECORD* record);
    void handleEventRecord(EVENT_RECORD* record);
    void workerLoop();
    bool enableProviders();
    void publishStatus(const std::wstring& text);
    void publishLastError(const std::wstring& text);
    void stopOwnedSession();
    bool closeConsumer();

    mutable std::mutex mutex_;
    EventCallback eventCallback_;
    RawEventCallback rawEventCallback_;
    NativeRecordCallback nativeRecordCallback_; // 新来源直接复制 EVENT_RECORD 的入口。
    StatusCallback statusCallback_;
    EtwFilterState filterState_;
    std::atomic<std::shared_ptr<const EtwFilterConfig>> filterConfig_; // 回调只读的已验证规则。
    std::wstring sessionName_;
    std::wstring lastError_;
    std::atomic<TRACEHANDLE> sessionHandle_{ 0 };
    std::atomic<TRACEHANDLE> consumerHandle_{ INVALID_PROCESSTRACE_HANDLE };
    std::mutex resourceMutex_;
    std::vector<std::uint32_t> nativeHeaderPids_; // resourceMutex_保护；只存Windows可接纳的有界集合。
    std::condition_variable consumerOpened_; // 等原消费线程完成OpenTrace后才启用Provider，避免启动线程与订阅抢占。
    EtwSessionEvidence evidence_;
    std::thread workerThread_;
    std::atomic<bool> running_{ false };
    std::atomic_bool consumerFinished_{true};
    std::atomic_bool cleanupPending_{false};
    std::atomic<bool> stopRequested_{ false };
    EtwTraceProfile traceProfile_ = EtwTraceProfile::Providers; // start/stop期间冻结，不在回调中切模式。
    GUID sessionGuid_{}; // system logger使用本方新GUID，不复用系统保留logger身份。
};

} // namespace ks::r3::monitor
