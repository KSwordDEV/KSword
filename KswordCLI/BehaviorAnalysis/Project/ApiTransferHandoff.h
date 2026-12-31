#pragma once
#include "ProjectNativeExecution.h"
#include "ApiTransferControl.h"
#include "ApiExplicitTargets.h"
#include "CapturedProcessImage.h"
#include "../Detection/InjectionDiscovery.h"
#include "../../../shared/ApiTransferHandoffProtocol.h"
#include "../../../shared/ApiMonitorCapture.h"
#include <atomic>
#include <memory>
#include <map>

namespace Ksword::BehaviorAnalysis {
// 原采集worker持有，借用同一项目writer/sample；原生owner保留各自调试线程和恢复账。
class ApiTransferHandoff final {
public:
    // 同一原worker串行交付，含Ready前控制/coverage原包；回调异常停止递归采集并记Incomplete。
    using SourcePacket = std::function<void(DWORD, std::uint64_t,
        const ks::winapi_monitor::ApiMonitorEventPacket&, const Evidence::JsonValue&)>;
    // 强实例准入后、成功ACK前同步登记；HANDLE仅在回调期间借用，消费者可复制查询句柄但不可授范围。
    using TargetDiscovered = std::function<void(DWORD, std::uint64_t,
        const std::optional<Evidence::CapturedProcessImage>&, HANDLE)>;
    // 原worker输入真实根来源与初始范围；根全进程授权与后续显式请求合并，不改变owner责任。
    ApiTransferHandoff(ProjectDocument& project, std::string sampleId, DWORD sourcePid,
        std::uint64_t sourceCreation, const std::atomic_bool& cancel,
        const std::wstring& agentPath, SourcePacket onPacket, TargetDiscovered onTarget,
        std::shared_ptr<ApiTransferControl> control, bool automaticTransfers, ApiExplicitTargets::RootScope rootScope,
        std::shared_ptr<CaptureTargetScope> captureScope,
        const std::map<std::wstring, std::wstring>& rawOptions, bool holdBreakpointExceptions = false,
        bool captureKernelThreads = false);
    ~ApiTransferHandoff();
    bool Start();
    // 原worker仅在Start建好原endpoint后、发布Agent配置前，传入当前project/sample的真实machine/boot范围。
    // 缺真实采样身份时不调用；sample、epoch或新GUID不能充当机器/启动身份，缺证仍Unknown。
    void InitializeSectionReferences(const Detection::SampleScope& actualScope);
    // 真实执行停点先保存native，再沿原owner提取实际登记范围到同sample的raw-memory，最后才按原策略继续。
    // 每范围首个停点提取一次；部分/失败独立记入Describe及采集终段，不新增停止或恢复责任。
    void Poll();
    // 原group拥有的快照通知，借用至handoff销毁；不是事件/归档/ACK完成凭据。
    HANDLE NativePublicationEvent() const noexcept;
    // 同一串行worker在归档回调寿命结束前解除借用；保留原native/Agent清退所有者。
    void DetachCallbacks() noexcept;
    // 首次与后续显式Close均先恢复原raw-native冻结事务，再保存Held并清退原成员；不重写已封API终段。
    // 线程、来源、native等待共用10秒轮询预算；同步owner/存储调用不提供硬实时上限。
    // 未保存的Hook Held和未ACK释放回读保原owner/session/writer，预算到期只公开closeWaitTimedOut。
    // 整体Close接管后不再补交成员Close；成员清退只在后续显式Close时允许重试。
    // 原worker须保留项目writer至CleanupTerminal；解除回调不释放原归档或释放回读责任。
    void Close(const char* reason = "explicit-close"); // reason须为静态字符串，首次停止来源保留到终档。
    bool CleanupTerminal() const; // 完整清退，或确定不可重试归档失败且全部原生活体责任已归还；不等于归档完整。
    bool CleanupComplete() const; // 资源、冻结归档、各原生队列及Hook释放回读均已收口；历史错误另由Incomplete报告。
    bool HasActiveAgents() const; // 根来源结束后，仍有安装中/活跃递归采集或待完成准入。
    bool AcceptPacket(const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation,
        Evidence::JsonValue* mappingLifecycleReceipt = nullptr);
    // 原writer成功刷盘、严格回读并发布检查点后，绑定同一生命周期原包及其owner回执坐标。
    bool BindArchivedMappingLifecycleReceipt(DWORD sourcePid, std::uint64_t sourceCreation,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, const Evidence::JsonValue& receipt,
        const Detection::EvidenceRef& evidence);
    // 原writer成功刷盘、严格回读并发布检查点后，同worker交付原路由身份、同一最终AASM2包及真实坐标。
    // 实现须拥有型保存packet/ref，容许pin或归档任一先到；不能以Ready、pin尚缺或回调已解除丢弃通知。
    // 终批沿既有清退顺序可能晚于Close/DetachCallbacks；这里只绑定历史来源，不重开准入或授予scope。
    void BindArchivedSectionMapPacket(DWORD sourcePid, std::uint64_t sourceCreation,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence);
    // 正式API检查点回读后，先给已有调用前事务绑定原返回全文/真实坐标（终批关闭后仍可补历史）。
    // 无原事务的成功跨进程返回仅提交既有Thread观察job；关闭后不再准入，不追认附加前执行。
    void BindArchivedThreadPacket(DWORD sourcePid, std::uint64_t sourceCreation,
        const ks::winapi_monitor::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence);
    // 沿现有主capture回调登记真实根Ready及终态；不更改共享capture回调协议。
    void OriginalSourceReady(std::uint64_t session, std::uint64_t coverageRevision);
    // 根API停止/卸钩等待前，同worker先保存其停点并清退该原native owner；不提前停止其它来源。
    void OriginalSourceStopping();
    // 输入根capture借原核验句柄采得的可空资料，复用到传播快照，避免再次查询根对象。
    void OriginalSourceImage(const std::optional<Evidence::CapturedProcessImage>& image);
    // 原根beforeResidentPublish回调借出已核验进程柄；仅本地Duplicate保存原强对象，Ready实际session到达后再Admit。
    // 原柄须具query/synchronize/dup权限；不足时保留原采集及节对象Unknown，不按PID重开、不扩大原scope。
    void OriginalSourceProcess(HANDLE admittedProcess);
    void AgentLoaderThread(ks::winapi_monitor::CaptureAgentLoaderThread identity);
    void OriginalSourceFinished();
    ks::winapi_monitor::InjectionEndpoint Endpoint() const;
    // 原worker进度包含targets成员实际状态及memberControls独立请求/应用修订。
    // UI沿构造时共享的ApiTransferControl::PublishMember发布，不跨线程调用本对象或原owner。
    // 端侧资格读取同对象ReadMemberState/ReadMembers的typed快照，禁止从Describe JSON推断授权。
    // 线程Query/Pause/Resume及StopTracking/ResumeTracking沿PublishThread；ReadThreadState/ReadThreads回读实际范围，不能转为成员动作。
    // windowHookEntryReleases逐原事件公开首次Continue、各次清退的receipt/readback及ACK；submitted不等于continued。
    Evidence::JsonValue Describe() const;
    bool Incomplete() const; // 本轮拒绝、归档失败或原owner未清退时为真；不拿API采集成功覆盖控制缺口。
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
}
