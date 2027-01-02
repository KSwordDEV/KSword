#pragma once
#include "CooperativeApiCapture.h"

namespace Ksword::BehaviorAnalysis {
// 与驻留合作准入分开；只允许精确实例、显式确认和 R3。字符串在本次调用内借用。
struct AttachedApiRequest {
    DWORD pid = 0;
    std::uint64_t creationFileTime = 0;
    bool confirmed = false;
    bool useR0Injection = false;
    DWORD durationMs = 3000;
    std::string_view title;
    std::string_view revisionId;
    std::string_view boundSampleId; // 非空时仅写原采样的空API流，不创建另一采样或writer。
    bool autoTransfer = false;
    std::optional<NetworkTrafficBackend> networkTraffic; // 可选同源多目标网络，复用原采样与writer。
    bool captureAgentEtw = false; // 同一采样订阅自有Agent ETW，自动接管时追加目标报头PID。
    std::shared_ptr<ApiTransferControl> transferControl; // 本轮共享控制意图，透传原采集worker。
    ks::winapi_monitor::CliEventFilter preFilter; // 原配置前置拒收；调用端在准入前冻结。
    std::function<bool(const ks::network::PacketRecord&)> networkAcceptPacket; // 同采样网络原规则，空值不筛选。
    std::function<bool(const EVENT_RECORD&)> etwAcceptRecord; // 同采样ETW原始记录前置规则，空值沿用共享默认全接收。
    std::optional<ApiTargetRequest> initialTarget; // 可选已有强线程或用户字节起点，原根Ready后再提交。
    ApiRawCaptureOptions rawOptions; // 本轮冻结的四项Raw观察配置，空值使用共享默认。
    bool holdBreakpointExceptions = false; // 原auto-transfer owner的显式普通断点策略。
    bool captureKernelThreads = false; // 同一采样冻结的来源选择；内核通知须显式启用。
    bool captureScreenshots = false; // 保存目标窗口截图，默认关闭。
};
// 在原工作线程借用document；输入精确实例、确认及可选原sample，输出原采集/归档完整回执。
// boundSampleId为空沿用独立采样；非空由同一核心核验原API流未使用，不另开writer。
CooperativeApiReceipt CaptureAttachedApi(ProjectDocument& document, const AttachedApiRequest& target,
    const std::atomic_bool& cancel, const CooperativeApiReady& onReady = {},
    const CooperativeApiCommitted& onCommitted = {}, const CooperativeApiTransferCommitted& onTransfers = {},
    const CooperativeApiStartup& onStartup = {}, const CooperativeApiControlPoll& onControl = {},
    CooperativeApiReceipt* retainedReceipt = nullptr);
}
