#pragma once

#include "ProjectRawEvidence.h"
#include "ApiTargetAdmission.h"
#include "../../../shared/driver/KswordArkCallbackMonitorIoctl.h"

#include <functional>
#include <memory>

namespace Ksword::BehaviorAnalysis {

// 真实驱动事实的正式归档坐标；只描述已刷盘原source，不承载控制票据或API身份。
struct KernelThreadSourceRef {
    std::uint64_t segmentOrdinal = 0; // 本sample的raw-thread-notify正式段。
    std::uint64_t rawSequence = 0; // 本段Stored记录序号。
    std::uint64_t inlineOffset = 0; // 原事实在正式文件中的字节位置。
    std::string prefixSha256; // 同次完整回读的SHA256。
};

// 输入真实原环事实及其坐标；输出仅为之后的线程准入意图，不生成API operationId。
struct KernelThreadAdmission {
    KSWORD_ARK_THREAD_NOTIFY_HEADER source{}; // 原native epoch/游标/coverage/loss。
    KSWORD_ARK_THREAD_NOTIFY_FACT fact{}; // 系统回调内冻结的来源与目的双强身份。
    KernelThreadSourceRef evidence; // 必须先正式归档，再投交原owner处理。
};

// 原worker独占的只读源桥；没有采集线程、第二owner、旁路设备或全局监控控制权限。
class KernelThreadSource final {
public:
    // eligibility只核原sample历史授权；submit只进入已有线程准入，返回实际接纳/拒绝错误。
    using Eligibility = std::function<bool(const KSWORD_ARK_THREAD_NOTIFY_FACT&)>;
    using Submit = std::function<DWORD(const KernelThreadAdmission&)>;
    using AdmissionState = std::function<DWORD(const KSWORD_ARK_THREAD_NOTIFY_FACT&)>; // 原准入只读实际结果。
    using SourceAllowed = std::function<bool(std::uint32_t, std::uint64_t, std::uint32_t, std::uint64_t)>; // 当前scope来源资格。
    KernelThreadSource(ProjectDocument& project, std::string sample, Eligibility eligibility, Submit submit,
        std::uint32_t rootPid, std::uint64_t rootCreation, bool wholeProcess, AdmissionState admission, SourceAllowed sourceAllowed);
    ~KernelThreadSource(); // 仅归还原设备查询句柄，不写项目、不停止共享驱动监控。
    void Poll(); // 每轮最多检查64个原环槽；不阻塞等待目标、Agent或新事件。
    void Close() noexcept; // 原writer仍存活时封最后源状态；归档失败不阻止原owner继续清退。
    bool Incomplete() const; // 源不可用/覆盖/丢失/事实不完整/归档或准入失败锁存。
    bool Available() const; // 仅当前连续来源可推进尚未完成的准入；不会撤销已经独立Ready的目标。
    Evidence::JsonValue Describe() const; // 实际源与末端原坐标；明确post-notify，绝不声称执行。
private:
    class Impl;
    std::unique_ptr<Impl> impl_; // 原worker私有资源及连续性账。
};

// 正式读写同一项目raw归档；selected是响应中按原序号选出的子集，绝非合成新事件。
ProjectResult WriteKernelThreadSourceEvidence(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, const KSWORD_ARK_THREAD_NOTIFY_HEADER& header,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> selected, const Evidence::JsonValue& context,
    KernelThreadSourceRef& out);

} // namespace Ksword::BehaviorAnalysis
