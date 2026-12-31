#pragma once

#include "ApiSectionAliasObjects.h"
#include "../../../shared/ApiSectionReferenceNative.h"
#include <memory>

namespace Ksword::BehaviorAnalysis {

enum class ApiSectionReferenceState {
    WaitingReference, Held, Associated, Unknown, Conflict, Cancelled, NotFound
};

struct ApiSectionReferenceAssociation {
    ApiSectionReferenceState state = ApiSectionReferenceState::Unknown;
    DWORD error = ERROR_SUCCESS;
    // 只有Associated才输出可消费的值；其viewBinding/continuity仍是registry原Unknown。
    std::optional<ApiSectionAliasObjectValue> value;
    std::optional<ApiSectionAliasObjectResult> registration; // 原NTSTATUS/BOOL/LastError不丢失。
    std::optional<ApiSectionAliasMapReference> firstMap, conflictingMap; // 归档先到的坐标矛盾也保全。
    std::optional<ks::winapi_monitor::ApiMonitorEventPacket> conflictingPacket;
    std::optional<ks::winapi_monitor::SectionReferenceRequest> conflictingReference; // token已清零。
    std::uint64_t conflictingPinId = 0; // 输入票据矛盾，不当作不同对象已证。
    bool conflictDetailsIncomplete = false;
};

struct ApiSectionReferencePair {
    bool eligible = false;
    ApiSectionAliasObjectPair objects; // 双方Associated才实际比较；eligible为false也保留CompareUnknown原值。
};

// 仅原capture/Handoff串行worker拥有；不增线程、不自行打开来源/目标、不授scope。
class ApiSectionReferenceReceiver final {
public:
    ApiSectionReferenceReceiver();
    ~ApiSectionReferenceReceiver();
    ApiSectionReferenceReceiver(const ApiSectionReferenceReceiver&) = delete;
    ApiSectionReferenceReceiver& operator=(const ApiSectionReferenceReceiver&) = delete;

    ApiSectionAliasObjectStatus Initialize(const Detection::SampleScope& actualScope,
        const std::string& referenceDomain, const ks::winapi_monitor::InjectionEndpoint& originalEndpoint) noexcept;
    // 只接受现有SourceAuthenticated/SourceReady与scope检查已通过、仍持有的原进程对象。
    // 实际读取PID/creation并复制该进程对象供后续认证，不按PID另开，不生成Agent session。
    DWORD AdmitSource(HANDLE admittedProcess, std::uint64_t actualAgentSession) noexcept;
    // 原Handoff先按size/tag分发ASR1；此处再核原token、管道实际客户端、原持有实例/会话。
    // originalScopeError必须来自原来源/线程历史scope检查，拒绝也落终态；Cancel不受撤权阻止。
    // 函数只处理请求，不写管道。原worker沿原Reply责任把返回值写回。
    ks::winapi_monitor::SectionReferenceResponse Receive(HANDLE connectedOriginalPipe,
        const ks::winapi_monitor::SectionReferenceRequest& request, DWORD bytes, DWORD originalScopeError) noexcept;
    // 必须在原writer成功归档之后传同一完整AASM2包及writer返回的实际EvidenceRef。
    // 两种到达顺序均可；未有真实引用则WaitingReference，未有实际归档则Held。
    // admittedMapKey来自原writer路由持有的来源creation及原包头；坏正文不能借解码失败保留旧资格。
    ApiSectionReferenceAssociation BindArchived(const ApiSectionAliasMapKey& admittedMapKey,
        const ks::winapi_monitor::ApiMonitorEventPacket& originalPacket,
        const Detection::EvidenceRef& actualArchivedEvidence) noexcept;
    ApiSectionReferenceAssociation Lookup(const ApiSectionAliasMapKey& key) const noexcept;
    ApiSectionReferencePair Compare(const ApiSectionAliasMapKey& first, const ApiSectionAliasMapKey& second) const noexcept;
    // 停追踪/源退出/会话撤销先封接收、关待绑定pin；旧归档/迟到Offer不能复活。
    // 返回后原worker仍须排空当前Reply/源sender，才能通知源端ReleaseAfterReceiverRetired。
    bool RetireSource(DWORD pid, std::uint64_t creation, std::uint64_t actualAgentSession) noexcept;
    void RetireAll() noexcept;
    // 当前接收器持有的候选pin数，包含Associated为后续坐标矛盾保留的独立候选。
    std::size_t PendingReferenceCount() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Ksword::BehaviorAnalysis
