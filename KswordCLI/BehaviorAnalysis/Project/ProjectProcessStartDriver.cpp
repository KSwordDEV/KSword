#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "ProjectProcessStartCorrelation.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"

#include <algorithm>
#include <array>
#include <utility>

namespace Ksword::BehaviorAnalysis {

// 输入同批ETW已知目标PID候选，输出既有监控会话内的原生事实；不取得或更改会话所有权。
ProcessCreateFactBatch ReadExistingProcessCreateFacts(std::span<const std::uint32_t> candidatePids)
{
    namespace Ark = ksword::ark;
    ProcessCreateFactBatch output; // 原worker拥有本批结果，不在UI或后台额外线程中保留设备句柄。
    Ark::DriverClient client; // 唯一驱动访问入口，不在业务归档代码中直接调用IOCTL。
    auto handle = client.openSilently(); // 只打开已存在的设备；失败不安装、加载或弹出管理窗口。
    if (!handle.isValid())
    {
        output.unavailable = "driver-unavailable";
        return output;
    }
    const auto epoch = client.readCallbackProcessCreateFact(handle, {}, 0); // 零序号仅核能力和原生代次。
    if (!epoch.io.ok || epoch.unsupported || epoch.header.availability == KSWORD_ARK_PROCESS_CREATE_NO_EPOCH)
    {
        output.unavailable = "driver-capability-unavailable";
        return output;
    }

    std::array<std::uint8_t, 16> expected{}; // 同批v2读取必须固定原代次，不借下一次重置后的环事件。
    std::copy(std::begin(epoch.header.captureEpoch), std::end(epoch.header.captureEpoch), expected.begin());
    const auto ceiling = epoch.header.latestSequence; // 固定本批上界，后来事件不延长本轮扫描。
    std::uint64_t after = 0; // v1环只选择原序号；不把v1弱PID本身当关联结论。
    while (after < ceiling)
    {
        const auto batch = client.readCallbackMonitor(handle, after, KSWORD_ARK_CALLBACK_MONITOR_MAX_READ_RECORDS);
        if (!batch.io.ok || batch.unsupported ||
            (batch.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))
        {
            output.unavailable = "callback-read-unavailable";
            output.facts.clear();
            return output;
        }
        if (batch.records.empty())
        {
            break;
        }
        for (const auto& event : batch.records)
        {
            if (event.sequence > ceiling)
            {
                break;
            }
            if (event.category != KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS ||
                std::find(candidatePids.begin(), candidatePids.end(), event.targetProcessId) == candidatePids.end())
            {
                continue;
            }
            auto fact = client.readCallbackProcessCreateFact(handle, expected, event.sequence); // 精确取回原命令行正文。
            if (fact.io.ok && !fact.unsupported && fact.header.availability == KSWORD_ARK_PROCESS_CREATE_FOUND)
            {
                output.facts.push_back({fact.header, std::move(fact.commandLineUtf16)});
            }
        }

        const auto next = (std::min)(batch.records.back().sequence, ceiling); // 原生环已过上界即结束本轮。
        if (next <= after)
        {
            output.unavailable = "callback-cursor-not-advancing";
            output.facts.clear();
            return output;
        }
        after = next;
    }
    return output;
}
} // namespace Ksword::BehaviorAnalysis
