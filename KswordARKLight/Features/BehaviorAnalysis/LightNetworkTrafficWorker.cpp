#include "LightNetworkTrafficWorker.h"
#include "LightProcessGroupMemory.h"
#include "NetworkReplayPresentation.h"
#include "../../Ui/TimeFormat.h"

namespace Ksword::Features::BehaviorAnalysis {
namespace project = Ksword::BehaviorAnalysis;
namespace archive = ks::cli::behavior_analysis::archive;
namespace {

// 底层诊断使用UTF-8，按实际编码输出，不做逐字节ANSI扩展。
std::wstring Wide(std::string_view text)
{
    if (text.empty()) {
        return {};
    }
    const int count = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(count > 0 ? static_cast<std::size_t>(count) : 0, L'\0'); // 拥有转换后的文字。
    if (count > 0) {
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), count);
    }
    return out;
}

// 项目结果写成中文原因，原始错误名与阶段放在末尾括号里；成功空结果不会写成失败。
std::wstring Issue(const project::ProjectResult& status)
{
    return LightProjectResultText(status) + L"\r\n";
}

// 抓包方式的中文名称。调用：BackendText(backend)。
const wchar_t* BackendText(project::NetworkTrafficBackend backend)
{
    return backend == project::NetworkTrafficBackend::RawSocket ? L"网卡抓包（不含本机回环）" : L"Windows 防火墙（WFP）记录";
}

// 结束原因：常见原因写中文，原始值放在括号里。调用：StopReasonText(reason)。
std::wstring StopReasonText(std::string_view reason)
{
    if (reason == "duration-elapsed") return L"到达设定时长（duration-elapsed）";
    if (reason == "cancelled" || reason == "canceled") return L"手动停止（" + Wide(reason) + L"）";
    return reason.empty() ? std::wstring(L"未记录") : Wide(reason);
}

// 是 / 否。调用：YesNo(value)。
const wchar_t* YesNo(bool value)
{
    return value ? L"是" : L"否";
}

// 从同一冻结结果构造完整正文（技术信息）；当前编辑框不能重写旧结果的归属身份。
std::wstring Present(const project::NetworkTrafficResult& result)
{
    // 先写结论与来源：项目、采样、操作。
    const auto& request = result.request; // 点击时复制的项目、采样与目标。
    std::wstring text = std::wstring(request.capture ? L"网络流量采集" : L"读取已保存的网络流量") +
        L"\r\n项目：" + request.projectPath + L"\r\n项目打开：" + Issue(result.opened) +
        L"项目 ID：" + Wide(result.projectId) + L"\r\n采样 ID：" + Wide(request.plan.sampleId) + L"\r\n";
    if (!result.opened) {
        return text;
    }

    // 采集结果：结束原因、是否就绪、收尾确认与计数；空归档不等同于目标没有通信。
    if (request.capture) {
        const auto& receipt = result.receipt; // 不以非零包数掩盖启动/排空失败。
        text += L"\r\n目标进程：PID " + std::to_wstring(request.plan.pid) + L" · " +
            Ui::FormatStartedAt(request.plan.creationFileTime) +
            L"\r\n抓包方式：" + BackendText(request.plan.backend) +
            L"\r\n采集时长：" + std::to_wstring(request.plan.durationMs / 1000) + L" 秒" +
            L"\r\n结束原因：" + StopReasonText(receipt.reason) +
            L"\r\n抓包已就绪：" + YesNo(receipt.sourceReady) +
            L"\r\n已确认收尾：" + YesNo(receipt.cleanupConfirmed) +
            L"\r\n已保存包数：" + std::to_wstring(receipt.packets) +
            L"\r\n已保存字节：" + std::to_wstring(receipt.capturedBytes) +
            L"\r\n队列丢弃：" + std::to_wstring(receipt.queueDropped) +
            L"\r\n来源缺口：" + std::to_wstring(receipt.sourceGap) +
            L"\r\n无法识别的包：" + std::to_wstring(receipt.unsupportedPackets) +
            L"\r\n覆盖率：未知\r\n保存结果：" + Issue(receipt.status);
        if (request.plan.backend == project::NetworkTrafficBackend::RawSocket) {
            text += L"网卡抓包只看到经过网卡的包，看不到本机回环通信；没有包也可能是目标只走了回环。\r\n";
        }
        for (const auto& message : receipt.diagnostics) {
            text += L"抓包诊断：" + Wide(message) + L"\r\n";
        }
        if (!receipt.checkpoint.ordinal) {
            return text; // 无本次提交时不把旧段的正文标为本次采集。
        }
    }

    // 读取结果：段号、记录数、丢包与校验信息。
    const auto& read = result.read; // 原网络检查点及其已校验正文。
    text += L"\r\n读取结果：" + Issue(read.status);
    if (!read.status) {
        return text;
    }
    text += L"段号：" + std::to_wstring(read.checkpoint.ordinal) +
        L"\r\n段内记录：" + std::to_wstring(read.totalRecords) + L" 条，显示 " + std::to_wstring(read.records.size()) + L" 条" +
        L"\r\n队列丢弃：" + std::to_wstring(read.checkpoint.loss.queueDropped) +
        L"\r\n来源缺口：" + std::to_wstring(read.checkpoint.loss.sourceLost) +
        L"\r\n存在无法计数的丢失：" + YesNo(read.checkpoint.loss.sourceLossUnquantified) +
        L"\r\n结束原因：" + StopReasonText(read.checkpoint.stopReason) +
        L"\r\n请求的进程：PID " + std::to_wstring(read.checkpoint.requestedPid) + L" · " +
        Ui::FormatStartedAt(read.checkpoint.requestedCreation) +
        L"\r\n\r\n技术信息\r\n段末偏移：" + std::to_wstring(read.checkpoint.endOffset) +
        L"\r\n末记录序号：" + std::to_wstring(read.checkpoint.lastSequence) +
        L"\r\nSHA-256：" + Wide(read.checkpoint.sha256) +
        L"\r\n来源 ID：" + Wide(read.checkpoint.source.sourceId) +
        L"\r\n来源时钟 ID：" + Wide(read.checkpoint.source.clockId) +
        L"\r\n启动 ID：" + Wide(read.checkpoint.source.bootId) + L"\r\n";

    // 采集目标窗口：每个目标进程被纳入与结束的时间，独立于单个包的 PID 线索。
    for (const auto& target : read.checkpoint.targetWindows) {
        text += L"\r\n采集目标：PID " + std::to_wstring(target.pid) + L" · " + Ui::FormatStartedAt(target.creationFileTime) +
            (target.root ? L" · 根目标" : L"") +
            L"\r\n纳入时间：" + Ui::FormatFileTimeLocalPrecise(target.startUtc) +
            L"\r\n结束时间：" + (target.endUtc ? Ui::FormatFileTimeLocalPrecise(target.endUtc) : std::wstring(L"尚未结束")) +
            L"\r\n结束原因：" + StopReasonText(target.endReason) + L"\r\n";
    }

    // 每条记录：序号、偏移、进程归属与详情。
    for (const auto& record : read.records) {
        const auto attribution = record.flow.observation.processAttribution; // 标签保留弱 PID 线索语义。
        text += L"\r\n记录序号：" + std::to_wstring(record.flow.recordSequence) + L"  偏移：" +
            std::to_wstring(record.flow.recordOffset) + L"\r\n进程归属：" +
            (attribution == archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance ? L"已确认进程" :
                attribution == archive::NetworkFlowMetadata::ProcessAttribution::NativePidHint ? L"PID 线索" : L"端点表线索") +
            L"\r\n来源标志：" + (record.flow.observation.packetSourceFlags ?
                std::to_wstring(*record.flow.observation.packetSourceFlags) : std::wstring(L"未知")) +
            L"\r\n" + NetworkReplayDetails(record) + L"\r\n";
    }
    return text;
}
} // namespace

// 通过本端后台任务调用真实采集后端；没有第二抓包器或共享会话宿主。
LightNetworkTrafficView RunLightNetworkTraffic(project::NetworkTrafficRequest request, const std::atomic_bool& cancelled)
{
    LightNetworkTrafficView view; // UI只接收此纯值回执。
    auto& result = view.result; // worker唯一结果对象。
    result.request = std::move(request);
    project::ProjectDocument document; // 原项目跨进程写租约，不复制运行目录。
    result.opened = document.Open(result.request.projectPath, result.request.capture ?
        project::ProjectAccess::ReadWrite : project::ProjectAccess::ReadOnly);
    if (result.opened) {
        result.projectId = document.Info()->projectId;
        if (result.request.capture) {
            result.request.plan.bootId = project::ReadNetworkTrafficBootId();
            result.receipt = project::CaptureNetworkTraffic(document, result.request.plan, cancelled);
            if (result.receipt.checkpoint.ordinal) {
                result.read = project::ReadNetworkTraffic(document, result.request.plan.sampleId,
                    result.receipt.checkpoint.ordinal);
            }
        } else {
            result.read = project::ReadNetworkTraffic(document, result.request.plan.sampleId,
                result.request.ordinal, result.request.recordSequence);
        }
    }
    view.text = Present(result);
    return view;
}

} // namespace Ksword::Features::BehaviorAnalysis
