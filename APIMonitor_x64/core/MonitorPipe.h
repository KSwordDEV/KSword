#pragma once

// ============================================================
// core/MonitorPipe.h
// 作用：
// 1) 负责 Agent 端命名管道服务端创建与关闭；
// 2) 把 Hook 事件组装为固定长度事件包并发送给 UI；
// 3) 提供“当前句柄是否是监控管道”判断，避免 WriteFile Hook 自递归。
// ============================================================

#include "pch.h"
#include "MonitorConfig.h"

namespace Ksword::Evidence {
struct ApiInjectionFieldsV1; // 既有写入/线程创建协议，只在发送时借用。
struct ApiApcFieldsV1; // 独立 APC 入队协议，不表示执行。
struct ApiContextFieldsV1; // 独立上下文请求协议。
struct ApiSectionMapFieldsV1; // 独立映射请求/成功输出协议。
struct ApiMemoryLifecycleFieldsV1; // 独立分配/保护/释放请求协议。
struct ApiThreadResumeFieldsV1; // 独立恢复请求及恢复前观察 IP 协议，不表示实际执行。
enum class ApiResumeProducerStage : std::size_t;
struct ApiProcessCreateFieldsV1; // 原创建返回句柄身份，与后续子Agent就绪分别保存。
struct ApiNativeProcessCreateFieldsV1; // ANPC1原NT创建结果，与Win32 APC1独立。
struct ApiWindowHookFieldsV1;
struct ApiMemoryReadFieldsV1;
struct ApiContextReadFieldsV1; // 独立AACQ1读取请求/返回观察，不授予目的执行。
struct ApiThreadSuspendFieldsV1; // 独立AATS1原挂起结果与安全取得的旧计数。
}

namespace apimon
{
    // 无TLS、分配或I/O；只记录实际到达的生产分支，由原sender发送累计原包。
    void RecordResumeProducerStage(bool native, Ksword::Evidence::ApiResumeProducerStage stage) noexcept;
    class ApiContextRestoreObservation;
    class ApiSectionMapReturnObservation;
    class MonitorSectionReferenceSession;
    // wrapper只持有本会话ticket；未完成最终发送时析构自动进入原取消链。
    class MonitorSectionReferenceTicket final {
    public:
        MonitorSectionReferenceTicket() noexcept = default;
        ~MonitorSectionReferenceTicket();
        MonitorSectionReferenceTicket(MonitorSectionReferenceTicket&& other) noexcept;
        MonitorSectionReferenceTicket& operator=(MonitorSectionReferenceTicket&& other) noexcept;
        MonitorSectionReferenceTicket(const MonitorSectionReferenceTicket&) = delete;
        MonitorSectionReferenceTicket& operator=(const MonitorSectionReferenceTicket&) = delete;
    private:
        friend MonitorSectionReferenceTicket CaptureMonitorSectionReference(HANDLE, std::uint64_t) noexcept;
        friend void CancelMonitorSectionReference(MonitorSectionReferenceTicket&) noexcept;
        friend void CompleteMonitorSectionReference(MonitorSectionReferenceTicket&,
            const ks::winapi_monitor::ApiMonitorEventPacket&, bool) noexcept;
        std::shared_ptr<MonitorSectionReferenceSession> session_;
        std::uint64_t pinId_ = 0;
    };
    // 原trampoline前使用同一operation；门禁不通过或pin失败时返回空ticket，不阻止原API。
    MonitorSectionReferenceTicket CaptureMonitorSectionReference(HANDLE originalSection, std::uint64_t operation) noexcept;
    void CancelMonitorSectionReference(MonitorSectionReferenceTicket& ticket) noexcept;
    // AASM2沿原门禁和环队列同步发送同包；KST1写入后用最终包Complete，拒绝则Cancel。
    // reference只传wrapper原ticket，成功入队也不表示归档或视图绑定。
    bool SendMonitorSectionMapReturn(const ApiSectionMapReturnObservation& observation,
        bool hasDuration, std::uint64_t duration100ns, MonitorSectionReferenceTicket* reference = nullptr);
    // AACR1完整请求包沿既有环队列发送；不借AACT1返回路径或普通摘要限长。
    bool SendMonitorContextRestoreRequest(const ApiContextRestoreObservation& observation);
    struct ApiCallbackRegistrationIdentity;
    struct ApiCallbackTransferObservation;
    // 仅AACB1调用前观察可越过当前线程尚未发布scope的门槛；正文仍核验原注册与当前会话。
    // 原用户callback的普通业务包继续走既有CurrentThreadTracked检查，不因此获得范围。
    bool SendMonitorCallbackPreEntry(const ApiCallbackRegistrationIdentity& registration,
        const ApiCallbackTransferObservation& entry);
    bool StartMonitorPipeServer(const MonitorConfig& configValue, std::wstring* errorTextOut);
    // 原worker先RetireSource/RetireAll并保留原ASR1认证Cancel回包，直至本函数返回。
    // Stop在原worker/sender等待；宿主仍活着时不因超时丢pin或取消债，不在原API栈等待。
    void StopMonitorPipeServer();
    // 有限等待供调用方探测；worker清退用INFINITE并传原detach标志。
    // 排空只证明原管道写入完成，不代替控制端归档或清退确认。
    bool DrainMonitorPipeServer(DWORD timeoutMs = 2000, const std::atomic_bool* processDetach = nullptr);
    // HooksInstalled carries the coverage revision published for the installation.
    bool SendHooksInstalledEvent(const std::wstring& detail);
    // 仅真实卸钩成功后调用；snapshotRevision携带最终覆盖修订。退出/detach不是卸钩ACK。
    bool SendHooksRemovedEvent(const std::wstring& detail);
    bool SendMonitorEvent(
        ks::winapi_monitor::EventCategory categoryValue,
        const wchar_t* moduleName,
        const wchar_t* apiName,
        std::int32_t resultCode,
        const std::wstring& detailText);
    bool SendMonitorEventRaw(
        ks::winapi_monitor::EventCategory categoryValue,
        const wchar_t* moduleName,
        const wchar_t* apiName,
        std::int32_t resultCode,
        const wchar_t* detailText,
        ks::winapi_monitor::EventResultKind resultKind = ks::winapi_monitor::EventResultKind::StatusCode,
        ks::winapi_monitor::EventKind eventKind = ks::winapi_monitor::EventKind::ApiCall,
        std::uint64_t operationId = 0, std::uint32_t apiId = 0, std::uint64_t coverageRevision = 0);
    // An explicitly captured return value, separate from the status/error code.
    bool SendMonitorEventRawWithReturn(
        ks::winapi_monitor::EventCategory categoryValue,
        const wchar_t* moduleName, const wchar_t* apiName,
        std::int32_t resultCode, const wchar_t* detailText,
        std::uint64_t returnBits);
    // SendMonitorEventRawWithMetrics：同步封装一个原队列业务包，调用后不保存字段指针。
    // 普通 Hook 的可选字段均为空；对应 Hook 只传自己的独立协议，不改 AAIP1。
    bool SendMonitorEventRawWithMetrics(
        ks::winapi_monitor::EventCategory categoryValue, // 原事件业务类别。
        const wchar_t* moduleName, // 定义中的模块身份。
        const wchar_t* apiName, // 定义中的精确 API 名。
        std::int32_t resultCode, // 原状态或错误码。
        const wchar_t* detailText, // 普通事件的可截断文本摘要。
        bool hasReturnValue, // 是否保存原返回位。
        std::uint64_t returnBits, // 原返回位模式，与状态码分开。
        bool hasDuration, // 耗时是否有效。
        std::uint64_t duration100ns, // 原调用耗时，单位 100ns。
        std::uint32_t apiId = 0, // 既有 API ID，零表示按模块和名称查找。
        ks::winapi_monitor::EventResultKind resultKind = ks::winapi_monitor::EventResultKind::StatusCode, // 状态语义。
        std::uint64_t operationId = 0, // 既有操作关联标识。
        const Ksword::Evidence::ApiInjectionFieldsV1* injectionFields = nullptr, // 既有 AAIP1 字段。
        const Ksword::Evidence::ApiApcFieldsV1* apcFields = nullptr, // AAAP1 入队请求字段。
        const Ksword::Evidence::ApiContextFieldsV1* contextFields = nullptr, // AACT1 请求上下文字段。
        const Ksword::Evidence::ApiSectionMapFieldsV1* sectionMapFields = nullptr, // AASM1 映射字段。
        const Ksword::Evidence::ApiMemoryLifecycleFieldsV1* memoryFields = nullptr, // AAIM1 生命周期字段。
        const Ksword::Evidence::ApiThreadResumeFieldsV1* resumeFields = nullptr, // AATR1 恢复请求字段，仅本次调用借用。
        const Ksword::Evidence::ApiProcessCreateFieldsV1* processFields = nullptr, // APC1同包创建身份尾记。
        const Ksword::Evidence::ApiNativeProcessCreateFieldsV1* nativeProcessFields = nullptr,
        const Ksword::Evidence::ApiWindowHookFieldsV1* windowHookFields = nullptr,
        const Ksword::Evidence::ApiMemoryReadFieldsV1* memoryReadFields = nullptr,
        const Ksword::Evidence::ApiContextReadFieldsV1* contextReadFields = nullptr,
        const Ksword::Evidence::ApiThreadSuspendFieldsV1* suspendFields = nullptr); // 同一原队列。
    std::uint32_t FlushCoverageSnapshot(std::uint32_t budget);
    std::uint32_t FlushPendingMonitorEvents(std::uint32_t maxPacketsToFlush);
    bool IsMonitorPipeHandle(HANDLE handleValue);
}
