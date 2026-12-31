#pragma once
#include "../Control/NativeBreakpointImage.h"
#include "../Control/NativeDebugOwner.h"
#include "../Control/OwnedExecutionGroup.h"
#include "ApiTargetAdmission.h"

namespace Ksword::BehaviorAnalysis {

// 比较目标真实解析站点与原owner已绑定站点；同RVA/同路径均不能代替实际base和地址。
// 此处只判断一次显式站点兼容性，不声称映像装卸连续性或新mappingGeneration。
inline bool ApiTargetImageBindingMatches(
    const ks::cli::behavior_analysis::control::NativeImageSite& selected,
    const ks::cli::behavior_analysis::control::NativeBreakpointBinding& binding,
    std::uint32_t monitoredTid = 0, std::uint64_t monitoredThreadCreation = 0)
{
    return selected.base && selected.address && !selected.pointerExportAddress &&
        selected.base == selected.allocationBase && selected.address >= selected.base &&
        selected.address - selected.base == selected.rva &&
        (binding.state == ks::cli::behavior_analysis::control::NativeBreakpointState::Armed ||
            binding.state == ks::cli::behavior_analysis::control::NativeBreakpointState::Held) &&
        !binding.observationOnly && !binding.waitingForModule && binding.memoryType == MEM_IMAGE &&
        !binding.explicitPrivateAddress && !binding.explicitImageAddress &&
        !binding.executePointerExport && !binding.pointerExportAddress &&
        !binding.rangeBytes && !binding.writeWatchBytes && !binding.imageWritePages && binding.executionRanges.empty() &&
        binding.monitoredTid == monitoredTid && binding.monitoredThreadCreation == monitoredThreadCreation &&
        !binding.monitoredThreadExited &&
        binding.address == selected.address && binding.moduleBase == selected.base && binding.rva == selected.rva &&
        binding.allocationBase == selected.allocationBase && binding.regionBase == selected.regionBase &&
        binding.regionBytes == selected.regionBytes && binding.regionProtection == selected.regionProtection &&
        binding.allocationProtection == selected.allocationProtection;
}

// 仅当前集合回读与原Ready请求相互印证；不凭debugger-present或旧Ready授予接管资格。
inline bool ApiTargetImageOwnerMatches(const ApiTargetState& prior,
    const ks::cli::behavior_analysis::control::ExecutionGroupMember& member,
    const ApiTargetIdentity& target, std::string_view sample)
{
    const auto& live = member.control;
    return !sample.empty() && prior.sampleId == sample && member.owner.sampleId == sample &&
        prior.stage == ApiTargetStage::Ready && prior.active && !prior.error &&
        prior.ownerReady && prior.agentReady && prior.executionArmed &&
        !prior.sessionId.empty() && !prior.epoch.empty() && !prior.backendInstanceId.empty() &&
        prior.sessionId == member.owner.sessionId && prior.epoch == member.owner.epoch &&
        prior.backendInstanceId == member.owner.backendInstanceId &&
        prior.target.pid == target.pid && prior.target.processCreation == target.processCreation &&
        prior.target.tid == target.tid && prior.target.threadCreation == target.threadCreation &&
        member.site.pid == target.pid && member.site.creationFileTime == target.processCreation &&
        live.pid == target.pid && live.processCreationTime == target.processCreation &&
        member.attachAccepted && live.attached && !live.clean && !live.retirement &&
        !live.firstRecoveryFailure && !live.win32Error && live.breakpoint &&
        live.breakpoint->monitoredTid == target.tid &&
        live.breakpoint->monitoredThreadCreation == target.threadCreation &&
        !live.breakpoint->monitoredThreadExited;
}

} // namespace Ksword::BehaviorAnalysis
