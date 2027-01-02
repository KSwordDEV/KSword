#include "AttachedApiCapture.h"

namespace Ksword::BehaviorAnalysis {
CooperativeApiReceipt CaptureAttachedApi(ProjectDocument& document, const AttachedApiRequest& target,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady,
    const CooperativeApiCommitted& onCommitted, const CooperativeApiTransferCommitted& onTransfers,
    const CooperativeApiStartup& onStartup, const CooperativeApiControlPoll& onControl,
    CooperativeApiReceipt* retainedReceipt)
{
    if (!target.confirmed || target.useR0Injection || !target.creationFileTime ||
        target.pid <= 4 || target.pid == GetCurrentProcessId()) {
        CooperativeApiReceipt rejected;
        rejected.requestedTarget = {target.pid, target.creationFileTime};
        rejected.failureStage = "attached-api-admission";
        rejected.failureError = ERROR_INVALID_PARAMETER;
        rejected.sampleStatus = {ProjectError::InvalidArgument, ERROR_INVALID_PARAMETER, "attachedApiAdmission"};
        rejected.capture.cleanupComplete = true; // 未启动来源，无清退责任。
        if (retainedReceipt) *retainedReceipt = rejected;
        return rejected;
    }
    // 一套封段、原包回读、规则与候选流水线；默认合作入口仍不装载 Agent。
    const CooperativeApiRequest capture{target.pid, target.creationFileTime, target.durationMs,
        target.title, target.revisionId, target.captureAgentEtw, ApiCaptureMode::ExplicitAttachment, target.boundSampleId,
        target.autoTransfer, target.networkTraffic, target.transferControl, target.preFilter, target.networkAcceptPacket};
    auto configuredCapture = capture; // 保留原聚合输入，追加明确起点。
    configuredCapture.etwAcceptRecord = target.etwAcceptRecord; // 透传本轮冻结的ETW前置规则。
    configuredCapture.initialTarget = target.initialTarget; // 只透传明确输入，不在封装端另起采样或注入。
    configuredCapture.rawOptions = target.rawOptions; // 显式关闭和自定义列表沿原根请求发布，不重建默认。
    configuredCapture.holdBreakpointExceptions = target.holdBreakpointExceptions;
    configuredCapture.captureKernelThreads = target.captureKernelThreads;
    configuredCapture.captureScreenshots = target.captureScreenshots;
    return CaptureCooperativeApi(document, configuredCapture, cancel, onReady, onCommitted, onTransfers,
        onStartup, onControl, retainedReceipt);
}
}
