#pragma once

#include "KernelThreadSource.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"

#include <vector>

namespace Ksword::BehaviorAnalysis {

// 原source worker内的真实驱动会话；复用同一设备文件，不创建另一个采集或调试owner。
class KernelThreadGate final {
public:
    // 返回原准入job实际Ready/等待/失败；不主动推进、附加或创建目标。
    using Admission = std::function<DWORD(const KSWORD_ARK_THREAD_NOTIFY_FACT&)>;
    // 检查当前原scope授权与暂停意图；四强身份为零线程时仅表示原Process根。
    using SourceAllowed = std::function<bool(std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t)>;
    KernelThreadGate(std::uint32_t rootPid, std::uint64_t rootCreation, bool wholeProcess,
        Admission admission, SourceAllowed sourceAllowed);
    void Start(ksword::ark::DriverHandle& device, const unsigned char* epoch); // 仅baseline后尝试一次QUERY/OPEN。
    void Track(const KSWORD_ARK_THREAD_NOTIFY_FACT& fact); // 只接受已选中的原事实，不制造源序号。
    bool Poll(const KernelThreadSource::Eligibility& eligible); // 同worker回读，Ready后只归还本方一次计数。
    void Close() noexcept; // 原文件STOP同步归还；IO失败后文件Cleanup仍承担最终恢复。
    bool Incomplete() const; // 仅实际启用后的缺口/超时/失败锁存。
    Evidence::JsonValue Describe() const; // 真实响应及原事实绑定，首次业务仍须现场核对。
private:
    struct Entry {
        KSWORD_ARK_THREAD_NOTIFY_FACT fact{}; // 原环正式事实，sequence与原raw坐标一致。
        KSWORD_ARK_THREAD_GATE_RECORD record{}; // 最新实际驱动响应，不从Ready推造。
        bool terminal = false; // 本次自有计数已结清或实际未取得。
        bool sourceAllowed = false; // 最后成功同步到驱动的精确线程资格。
    };
    bool Call(unsigned long operation, unsigned long reason, const KSWORD_ARK_THREAD_NOTIFY_FACT* fact,
        KSWORD_ARK_THREAD_GATE_RESPONSE& output); // 唯一client调用点，保留真实IO首错。
    ksword::ark::DriverClient client_; // 正式设备访问入口。
    ksword::ark::DriverHandle* device_ = nullptr; // 借原source文件，寿命由同worker保证。
    KSWORD_ARK_THREAD_GATE_REQUEST identity_{}; // OPEN根、epoch及内核会话，目标按原事实逐次填。
    Admission admission_; // 借原ExplicitTargets只读状态。
    SourceAllowed sourceAllowed_; // 原scope当前授权，撤权不因旧Ready复活。
    std::vector<Entry> entries_; // 最大原driver容量，不按系统线程扫描。
    DWORD error_ = ERROR_SUCCESS; // 首个IO/计数失败。
    long status_ = 0; // 最后真实operation NTSTATUS。
    unsigned long misses_ = 0; // 原driver缺口高水位。
    bool wholeProcess_ = false, started_ = false, supported_ = false, active_ = false; // 实际能力及会话状态。
    bool closed_ = false, incomplete_ = false, rootAllowed_ = false; // 真实关闭/失败/根同步责任。
};

} // namespace Ksword::BehaviorAnalysis
