#pragma once

#include "ApiMonitorInjectionProtocol.h"
#include "evidence/ApiSectionMapReturnFields.h"
#include <type_traits>

namespace ks::winapi_monitor {

// 只由原Handoff消息管道分发；新tag不能当作旧TransferHandoffRequest解释。
// Offer只交引用；实际AASM2与writer坐标另由BindArchived输入，不以Offer伪造原调用成功。
inline constexpr DWORD kSectionReferenceTag = 0x31525341; // ASR1
enum class SectionReferenceAction : DWORD { Offer = 1, Cancel = 2 };
enum class SectionReferenceDisposition : DWORD {
    Retry = 0, Held = 1, Cancelled = 2, Unknown = 3, Conflict = 4
};

#pragma pack(push, 8) // 固定x86/x64消息布局，不依赖包含方的临时pack状态。
struct SectionReferenceRequest {
    DWORD size = sizeof(SectionReferenceRequest), tag = kSectionReferenceTag;
    SectionReferenceAction action = SectionReferenceAction::Offer;
    DWORD reserved = 0;
    std::uint64_t pinId = 0;
    std::uint64_t sourcePin = 0; // 仅为已认证来源中仍持有的复制定位符，不是对象ID。
    DWORD sourcePid = 0, sourceTid = 0;
    std::uint64_t sourceCreation = 0, sourceSession = 0, mapOperationId = 0;
    std::uint64_t originalSectionValue = 0; // 仅核原参数来源，不赋对象/视图身份。
    std::uint64_t sourceThreadCreation = 0;
    std::uint64_t pinCapturedUtc = 0; // 真实pin捕获入口UTC供原线程scope判定，不冒充原API/执行时刻。
    DWORD sourcePointerBits = 0, reservedTail = 0;
    wchar_t token[128]{}; // 原InjectionEndpoint.token；不另造认证或监听端点。
};

struct SectionReferenceResponse {
    DWORD size = sizeof(SectionReferenceResponse), tag = kSectionReferenceTag;
    SectionReferenceDisposition disposition = SectionReferenceDisposition::Retry;
    DWORD error = ERROR_INVALID_DATA;
    std::uint64_t pinId = 0, session = 0, operationId = 0;
    // 诊断保留实际返回；Held只表示控制端已有独立Section pin，不表示绑定视图或执行。
    LONG typeNtStatus = 0;
    DWORD typeError = 0, typeReturnedBytes = 0, typeBufferBytes = 0;
    DWORD typeAttempted = 0, sectionType = 0; // 0 Unknown / 1 Section / 2 NotSection
    BOOL duplicateReturned = FALSE;
    DWORD duplicateError = 0;
};
#pragma pack(pop)

static_assert(std::is_trivially_copyable_v<SectionReferenceRequest>);
static_assert(std::is_trivially_copyable_v<SectionReferenceResponse>);
static_assert(offsetof(SectionReferenceRequest, token) == 96);
static_assert(sizeof(SectionReferenceRequest) == 352 && sizeof(SectionReferenceResponse) == 72);

inline bool ValidSectionReferenceRequest(const SectionReferenceRequest& request, DWORD bytes) noexcept
{
    if (bytes != sizeof(request) || request.size != sizeof(request) || request.tag != kSectionReferenceTag ||
        request.reserved || request.reservedTail || !request.pinId || !request.sourcePin ||
        !request.sourcePid || !request.sourceTid || !request.sourceCreation || !request.sourceSession ||
        !request.mapOperationId || !request.sourceThreadCreation || !request.originalSectionValue ||
        !request.pinCapturedUtc || request.pinCapturedUtc < request.sourceCreation ||
        request.pinCapturedUtc < request.sourceThreadCreation ||
        (request.sourcePointerBits != 32 && request.sourcePointerBits != 64) ||
        (request.action != SectionReferenceAction::Offer && request.action != SectionReferenceAction::Cancel) ||
        !std::wmemchr(request.token, 0, std::size(request.token))) return false;
    return request.sourcePointerBits != 32 ||
        (request.sourcePin <= UINT32_MAX && request.originalSectionValue <= UINT32_MAX);
}

inline bool SameSectionReferencePacket(const ApiMonitorEventPacket& first,
    const ApiMonitorEventPacket& second) noexcept
{
    // 比较完整原包，不忽略KST1/返回槽或把缺字段补为成功；两端只能传最终冻结的同一包。
    return std::memcmp(&first, &second, sizeof(first)) == 0;
}

} // namespace ks::winapi_monitor
