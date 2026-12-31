#pragma once

#include "ApiMonitorLightConfig.h"
#include "../../Ui/VirtualListView.h"
#include "../../../shared/ApiMonitorCapture.h"

namespace Ksword::Features::Monitor {

// 事件原包和虚拟表一一对应；覆盖快照单独显示，不将安装计划当成实际Hook成功。
struct LightApiMonitorProjection {
    std::vector<ks::winapi_monitor::ApiMonitorEventPacket> packets; // 当前有界保留窗口。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> events = std::make_shared<const std::vector<Ui::VirtualListRow>>(); // 原事件目录。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> coverage = std::make_shared<const std::vector<Ui::VirtualListRow>>(); // 原完整覆盖快照投影。
    std::vector<std::size_t> visible; // 后置规则与文字查询的交集。
    std::vector<std::size_t> coverageVisible; // 覆盖目录的文字筛选，与事件隐藏规则独立。
    std::wstring status; // 本轮真实PID、运行和清退结果。
    std::wstring diagnostics; // 终态原错误与覆盖/丢包事实。
    bool active = false; // 原采集worker尚未返回。
    std::uint64_t generation = 0; // 避免无变化时重交整个事件窗口。
};

// HWND外的唯一采集会话；只调用shared captureApiMonitor，不实现管道或注入旁路。
class LightApiMonitorSession final {
public:
    ~LightApiMonitorSession(); // 页面析构只请求取消，worker继续持有原会话及清退职责。
    DWORD Start(ks::winapi_monitor::CaptureRequest request); // 冻结请求；错误不覆盖旧结果。
    void Stop(); // 原cancel令牌停止/排空，不能伪装成网络隔离。
    bool Active() const; // 纯值回读，不系统查询。
    bool Busy() const; // 捕获或停止后的后台投影尚未返回时为真。
    void RequestProjection(std::wstring query, bool clear = false); // 只更改查看窗口。
    std::shared_ptr<const LightApiMonitorProjection> Read() const; // 单次不可变结果快照。

private:
    struct Shared;
    std::shared_ptr<Shared> state_; // worker可以长于窗口，永远不借用UI指针。
};

} // namespace Ksword::Features::Monitor
