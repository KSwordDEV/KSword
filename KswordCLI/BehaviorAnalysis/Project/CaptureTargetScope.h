#pragma once

#include <Windows.h> // 通过SDK标准入口取得HANDLE及目标架构定义，不再引入Winsock2。
#include "../../../shared/evidence/EvidenceJson.h"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace ks::winapi_monitor { class CaptureThreadScope; }

namespace Ksword::BehaviorAnalysis {

// 纯值范围判定；Unknown表示身份或时间边界不足，不等同来源丢包。
enum class CaptureScopeDecision { Accepted, Filtered, Unknown };

// 同一强进程/线程的一段授权；from含端点，closed时end不含端点，through为已确认寿命上界。
struct CaptureScopeWindow {
    std::uint32_t pid = 0; // 已核验进程编号。
    std::uint32_t tid = 0; // 0表示全进程授权，否则为已核验线程编号。
    std::uint64_t processCreation = 0; // 真实进程创建FILETIME。
    std::uint64_t threadCreation = 0; // 线程授权对应的真实创建FILETIME，进程窗口为0。
    std::uint64_t fromUtc = 0; // 首次实际授权时刻，不回填到对象创建时刻。
    std::uint64_t throughUtc = 0; // 已从持有对象确认的寿命覆盖，含端点。
    std::uint64_t endUtc = 0; // 已撤销或已退出的排他上界，未知时为0。
    bool closed = false; // 授权已经关闭；历史窗口仍供原worker排空尾队列。
    bool excluded = false; // 线程排除优先于全部进程/线程授权，历史仍按UTC边界判断。
};

// 原worker发布的不可变值副本；事件消费只读此值，不查询句柄或现场历史。
struct CaptureScopeSnapshot {
    std::uint64_t revision = 0; // 身份、寿命或授权窗口实际变化时递增。
    std::uint64_t identityFailures = 0; // Pin失败及对象寿命刷新失败的独立累计次数。
    std::vector<CaptureScopeWindow> windows; // 本采样全部已生效授权区间，含关闭历史。

    // 输入事件身份、UTC及时间分辨率；creation=0允许仅用PID寿命，tid=0仅接受进程窗口。
    // 完整时间桶落入某一可信授权窗口才Accepted；无时间或边界不够为Unknown。
    CaptureScopeDecision Evaluate(std::uint32_t pid, std::uint64_t creation, std::uint32_t tid,
        std::uint64_t sourceUtc, std::uint32_t resolution100ns = 1) const;
    // 仅返回整桶唯一覆盖的真实线程授权窗；进程授权、单纯Pin、排除、身份缺口和复用矛盾均不补身份。
    // 不改变Evaluate的授权并集语义，也不访问现场；返回值可随原报告保留来源。
    std::optional<CaptureScopeWindow> AuthorizedThreadWindow(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t sourceUtc, std::uint32_t resolution100ns = 1) const;
    // 将当前纯值身份账序列化为无损JSON，不打开文件或查询对象；真实容量/分配失败抛给原worker。
    Evidence::JsonValue Json() const;
    // 输入Json()同版本的header-context快照；非法或真实容量/分配失败返回nullopt，无控制能力。
    static std::optional<CaptureScopeSnapshot> Read(const Evidence::JsonValue& value);
};

// 只由原采集worker持有/调用；持有原准入句柄的副本，不创建采集线程或新的目标准入。
class CaptureTargetScope final {
public:
    CaptureTargetScope(); // 创建空身份账，不访问任何目标。
    ~CaptureTargetScope(); // 仅关闭本账复制的句柄，不恢复/终止对象。

    // 输入原准入借用的query/sync句柄及强身份；复制并核验成功返回true，不授予范围。
    bool Pin(HANDLE process, HANDLE thread, std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid = 0, std::uint64_t threadCreation = 0);
    // 输入调用方已由真实来源准入的已pin身份；首次从now开观察窗口，重复幂等，不授执行资格。
    bool Authorize(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid = 0, std::uint64_t threadCreation = 0);
    // 关闭指定强scope的当前授权，保留旧窗口；调用者须先合并同scope所有授权者。
    void Revoke(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid = 0, std::uint64_t threadCreation = 0);
    // 撤销同一强进程的全部当前授权，不影响复用相同PID的其它创建代次。
    void RevokeProcess(std::uint32_t pid, std::uint64_t creation);
    // 原worker输入已Pin的双强线程；取消/恢复只开关排除区间，不删除其它授权及历史。
    bool SetThreadTracking(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation, bool tracking);
    bool ThreadTrackingAllowed(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation) const; // 无来源TID且存在排除时不放宽成进程资格。
    // 回读仍开放的正向授权并集；不改变排除，也不新授权，线程授权必须匹配完整创建代次。
    bool ThreadAuthorized(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation);
    // 仅查询原UTC的历史资格；已退出/已撤销的原强实例仍可匹配关闭窗口，不要求当前alive。
    // 只查已Pin的精确线程及同代进程窗口，按需刷新原柄；不重开TID、不复制全账。
    // Unknown表示身份/寿命/资源证明不足；Accepted不授予entry线程scope，当前stop/排除由调用者另核。
    CaptureScopeDecision ThreadWasAuthorized(std::uint32_t pid, std::uint64_t processCreation,
        std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t originalUtc);
    // handoff必须来自最近一次排除结束后发起的调用；无原始时间的旧协议不能跨停止间隙重放。
    bool ThreadHandoffAllowed(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t threadCreation, std::uint64_t requestedUtc) const;
    void Close(); // 全局停止新Pin/授权，刷新寿命并关闭窗口；原对象句柄留到本账销毁。
    // 原API worker按调用时刻读取授权历史；只在寿命水位不足时刷新匹配的原对象，
    // 不按当前Ready决定尾包，不重新OpenProcess/OpenThread，也不复制全体窗口。
    CaptureScopeDecision EvaluatePacket(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid, std::uint64_t sourceUtc);
    CaptureScopeSnapshot Snapshot(); // 按pin条目刷新寿命并返回完整副本；资源/计数溢出抛给原worker，不返回部分历史。
    // 原worker创建该强进程的值通道；Agent采集线程只读取通道，不读取本账或其句柄。
    std::shared_ptr<ks::winapi_monitor::CaptureThreadScope> AgentScope(std::uint32_t pid, std::uint64_t creation);
    // 已准入且已Pin的范围在Agent启动/附加冻结前准备发送，不授予历史窗口或成功ACK。
    bool PrepareAgentScope(std::uint32_t pid, std::uint64_t creation,
        std::uint32_t tid = 0, std::uint64_t threadCreation = 0);
    void RevokeAgentPreparation(std::uint32_t pid, std::uint64_t creation); // 仅自动Process准备，不撤同进程Thread准备。
    void SyncAgentScopes(); // 将当前授权并集及排除发布至同会话配置，历史水位变化不重发。

private:
    class Impl;
    std::unique_ptr<Impl> impl_; // 同worker私有句柄与授权历史，不向回调暴露。
};

} // namespace Ksword::BehaviorAnalysis
