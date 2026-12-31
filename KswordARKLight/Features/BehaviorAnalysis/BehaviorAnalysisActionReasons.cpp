// “监控与事件”页灰显按钮原因提示的实现（lg1-25）。
// 每个原因函数只在按钮灰显时调用，按 UpdateLiveControls / UpdateStatus / UpdateProjectControls 里的启用条件
// 逐条找出第一个不满足的条件，写成和菜单灰显项同一套的短句；不修改任何启用条件或起点提交流程。

#include "BehaviorAnalysisActionReasons.h"

#include <algorithm>
#include <string>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {
namespace {

// ReasonWhenDisabled 只在控件灰显时调用 compute 计算原因；控件可用或不存在时返回空串（撤下提示）。
// 入参 control：按钮；compute：返回原因短句的函数。
template<typename Compute>
std::wstring ReasonWhenDisabled(HWND control, Compute compute)
{
    if (!control || ::IsWindowEnabled(control))
    {
        return {};
    }
    return compute();
}

// StartReason 返回“开始监控 / 添加目标…”灰显的原因（对应 UpdateLiveControls 中 liveStart 的启用条件）。
std::wstring StartReason(const Page& page)
{
    if (page.retiring) return L"页面正在关闭";
    if (!page.project) return L"需要先新建或打开项目";
    if (page.apiConfirming) return L"正在等待确认";
    if (page.preparingTarget) return L"正在准备目标，请稍候";
    const auto targets = page.live.ReadApiTargets(); // 本轮登记的目标（只读）。
    const bool unresolvedTarget = std::any_of(targets.begin(), targets.end(), [](const auto& target) {
        return !target.cleanupComplete && (target.error || !target.active ||
            target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending);
    }); // 失败或停止的目标还没有收尾完成。
    if (unresolvedTarget) return L"上一个目标还在收尾，完成后才能开始";
    if (page.filterEdits && page.filterEdits->running()) return L"另一项操作还在进行，请稍候";
    if (!page.liveStatus.active)
    {
        return page.live.Ready() ? L"当前状态不能开始监控" : L"上一次监控还在收尾";
    }
    if (!ApiMode(page)) return L"监控正在进行";
    if (page.liveStopRequested) return L"监控正在停止";
    if (!page.live.ApiControlAvailable()) return L"当前监控还不能添加目标";
    if (!DisplayedApiSession(page)) return L"当前显示的是历史采样，先点“返回当前采样”";
    return L"当前状态不能开始监控";
}

// StopReason 返回“停止监控 / 重试收尾”灰显的原因。
std::wstring StopReason(const Page& page)
{
    if (page.retiring) return L"页面正在关闭";
    if (!page.liveStatus.active && !page.liveStatus.cleanupPending) return L"当前没有正在进行的监控";
    if (page.liveStopRequested) return L"监控正在停止";
    return L"当前状态不能停止";
}

// ApiControlReason 返回“暂停全部 / 继续全部”共同前提不满足的原因；前提都满足时返回空串。
std::wstring ApiControlReason(const Page& page)
{
    if (!page.liveStatus.api) return L"当前没有 API 监控";
    if (!page.liveStatus.active) return L"监控已经停止";
    if (page.liveStopRequested) return L"监控正在停止";
    if (!DisplayedApiSession(page)) return L"当前显示的不是正在监控的采样";
    if (!page.live.ApiControlAvailable()) return L"监控还没有就绪";
    return {};
}

// PauseReason 返回“暂停全部”灰显的原因。
std::wstring PauseReason(const Page& page)
{
    auto reason = ApiControlReason(page); // 共同前提。
    if (!reason.empty()) return reason;
    return page.liveStatus.api->pauseRequested ? L"已经暂停全部目标" : L"当前状态不能暂停";
}

// ResumeReason 返回“继续全部”灰显的原因。
std::wstring ResumeReason(const Page& page)
{
    auto reason = ApiControlReason(page); // 共同前提。
    if (!reason.empty()) return reason;
    return L"没有暂停的目标";
}

// FollowReason 返回“返回当前采样 / 返回最近采样 / 暂停刷新”灰显的原因。
std::wstring FollowReason(const Page& page)
{
    const bool apiFollow = ApiMode(page) || (!page.liveView && page.liveStatus.api.has_value()); // 返回采样的用法。
    if (!apiFollow) return L"还没有开始监控";
    if (page.retiring) return L"页面正在关闭";
    if (page.catalogBusy) return L"正在读取项目";
    return L"当前项目里没有正在进行或最近的监控采样";
}

// WindowReason 返回翻页按钮（更早 / 返回 / 最新）灰显的原因（对应 UpdateStatus 中的 canNavigate）。
// 入参 command：按钮编号（kPreviousWindow / kNextWindow / kLatestWindow）。
std::wstring WindowReason(const Page& page, int command)
{
    if (page.retiring) return L"页面正在关闭";
    if (page.catalogBusy) return L"正在读取项目";
    if (page.task && page.task->running()) return L"正在读取，请稍候";
    const auto* archive = page.liveView || page.samplePreview ? nullptr : DisplayedArchive(page); // 当前采样。
    if (!archive) return L"需要先打开一个采样";
    if (!archive->sample && (!archive->evidence.identity || archive->windowReadFailed))
    {
        return L"这份数据读取不完整，不能翻页";
    }
    if (command == kPreviousWindow) return L"已经是最早的事件";
    if (command == kNextWindow) return L"没有可以返回的页";
    return L"当前状态不能翻页";
}

// PayloadReason 返回“内存载荷…”灰显的原因。
std::wstring PayloadReason(const Page& page)
{
    if (page.retiring) return L"页面正在关闭";
    return page.liveView ? L"需要正在进行或最近一次监控的采样" : L"需要先打开项目里的采样";
}

// RetryReason 返回“重新读取”灰显的原因（对应 UpdateProjectControls）。
std::wstring RetryReason(const Page& page)
{
    if (page.catalogBusy) return L"正在读取项目";
    return L"还没有读取过项目或采样";
}

// ReplayReason 返回“查看采样”（采样目录草稿）灰显的原因。
std::wstring ReplayReason(const Page& page)
{
    if (page.catalogBusy) return L"正在读取项目";
    return L"先在列表中选择一个采样";
}

} // namespace

bool CreateActionReasons(Page& page)
{
    // 提示窗口创建失败时按钮照常可用，只是没有灰显原因提示，不影响页面创建。
    static_cast<void>(page.buttonTips.Create(page.hwnd));
    // 开始按钮旁的参数区状态行：只在 API 监控设置里显示，由 Layout 决定位置与显隐。
    page.startStatus = Ui::CreateParameterStatusLine(page.hwnd, kStartStatus);
    if (!page.startStatus)
    {
        return false;
    }
    ::ShowWindow(page.startStatus, SW_HIDE);
    return true;
}

void RefreshActionReasons(Page& page)
{
    // 开始监控：原因同时写进按钮旁的状态行。
    const std::wstring startReason = ReasonWhenDisabled(page.liveStart, [&page] { return StartReason(page); });
    page.buttonTips.SetReason(page.liveStart, startReason);
    if (page.startStatus)
    {
        Ui::SetParameterStatus(page.startStatus,
            startReason.empty() ? Ui::ParameterStatusKind::Hint : Ui::ParameterStatusKind::Blocked, startReason);
    }
    // 监控控制。
    page.buttonTips.SetReason(page.liveStop, ReasonWhenDisabled(page.liveStop, [&page] { return StopReason(page); }));
    page.buttonTips.SetReason(page.livePauseAll, ReasonWhenDisabled(page.livePauseAll, [&page] { return PauseReason(page); }));
    page.buttonTips.SetReason(page.liveResumeTransfer,
        ReasonWhenDisabled(page.liveResumeTransfer, [&page] { return ResumeReason(page); }));
    page.buttonTips.SetReason(page.liveFollow, ReasonWhenDisabled(page.liveFollow, [&page] { return FollowReason(page); }));
    // 翻页与内存载荷。
    for (const int command : {static_cast<int>(kPreviousWindow), static_cast<int>(kNextWindow), static_cast<int>(kLatestWindow)})
    {
        const HWND button = command == kPreviousWindow ? page.previousWindow :
            command == kNextWindow ? page.nextWindow : page.latestWindow; // 对应的翻页按钮。
        page.buttonTips.SetReason(button, ReasonWhenDisabled(button, [&page, command] { return WindowReason(page, command); }));
    }
    page.buttonTips.SetReason(page.memoryPayload, ReasonWhenDisabled(page.memoryPayload, [&page] { return PayloadReason(page); }));
    // 项目与采样目录。
    page.buttonTips.SetReason(page.retry, ReasonWhenDisabled(page.retry, [&page] { return RetryReason(page); }));
    for (const HWND button : {page.open, page.createProject, page.sampleChoice, page.cancelChoice})
    {
        page.buttonTips.SetReason(button, ReasonWhenDisabled(button, [] { return std::wstring(L"正在读取项目"); }));
    }
    page.buttonTips.SetReason(page.replaySample, ReasonWhenDisabled(page.replaySample, [&page] { return ReplayReason(page); }));
}

void RefreshActionReasonPlacement(Page& page)
{
    page.buttonTips.Refresh();
}

void DestroyActionReasons(Page& page)
{
    page.buttonTips.Destroy();
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
