#include "KernelThreadSource.h"
#include "ProjectStorage.h"
#include "KernelThreadGate.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace Ksword::BehaviorAnalysis {
namespace {
using V = Evidence::JsonValue;
namespace Ark = ksword::ark;

// 仅格式化原生代次原字节；不是新会话GUID，也不用于认证API producer。
std::string Epoch(const unsigned char* value)
{
    constexpr char digits[] = "0123456789abcdef"; // 原字节十六进制表示。
    std::string text;
    text.reserve(32);
    for (std::size_t index = 0; index < 16; ++index)
    {
        text.push_back(digits[value[index] >> 4]);
        text.push_back(digits[value[index] & 15]);
    }
    return text;
}
}

class KernelThreadSource::Impl {
public:
    ProjectDocument& project; // 借用原worker仍持写租约的项目。
    const std::string sample; // 本轮原sample，不创建子sample。
    Eligibility eligibility; // 原范围账与当前停止意图共同决定来源资格。
    Submit submit; // 原线程准入处理段，不借API Prepare入口。
    Ark::DriverClient client; // 唯一设备访问封装。
    Ark::DriverHandle device; // 只打开已存在设备，从不安装、加载或启动监控。
    KernelThreadGate gate; // 同文件持有控制；无独立owner、采集线程或发现旁路。
    KSWORD_ARK_THREAD_NOTIFY_HEADER last{}; // 最后真实IO响应；失败时仍保留此前原事实。
    std::uint64_t cursor = 0, baselineDropped = 0, categoryRevision = 0; // 原游标、初始争用与线程开关修订。
    std::uint64_t observedDropped = 0; // 已报告的原writer丢弃水位；缺口不使后续完整事实失效。
    std::uint64_t ordinal = 0, discovered = 0, admitted = 0, failed = 0; // 原归档端点与实际处理结果。
    std::uint64_t partialIdentities = 0; // 原回调未取得双强身份的实际次数，不按当前PID补代。
    KernelThreadSourceRef lastArchive; // 最后正式源记录，不保存可调用的owner票据。
    DWORD error = ERROR_SUCCESS; // 首次实际IO/源/归档/准入错误。
    bool initialized = false, halted = false, closed = false, incomplete = false; // 不可用不静默变空。
    bool archiveBlocked = false; // 写入失败后禁止重复同段或越过坏尾。
    const char* stage = "not-read"; // 实际源状态标签，不作为身份或控制条件。

    Impl(ProjectDocument& owner, std::string id, Eligibility allowed, Submit accept,
        std::uint32_t rootPid, std::uint64_t rootCreation, bool wholeProcess, AdmissionState admission, SourceAllowed sourceAllowed)
        : project(owner), sample(std::move(id)), eligibility(std::move(allowed)), submit(std::move(accept)),
          gate(rootPid, rootCreation, wholeProcess, std::move(admission), std::move(sourceAllowed)) {}

    // 元数据只保存事实处理状态；不产生API结果、范围ACK、执行或覆盖成功结论。
    V Context() const
    {
        return V::makeObject({{"sourceKind", V::makeString("kswordark-thread-notify")},
            {"stage", V::makeString(stage)}, {"error", V::makeUInt(error)},
            {"cursor", V::makeString(std::to_string(cursor))},
            {"nativeEpoch", V::makeString(Epoch(last.captureEpoch))},
            {"baselineDropped", V::makeString(std::to_string(baselineDropped))},
            {"categoryRevision", V::makeString(std::to_string(categoryRevision))},
            {"partialIdentities", V::makeString(std::to_string(partialIdentities))},
            {"discovered", V::makeString(std::to_string(discovered))},
            {"admitted", V::makeString(std::to_string(admitted))},
            {"rejected", V::makeString(std::to_string(failed))},
            {"incomplete", V::makeBool(incomplete || gate.Incomplete())},
            {"closed", V::makeBool(closed)},
            {"nativeGate", gate.Describe()},
            {"preExecutionBarrier", V::makeBool(false)}});
    }

    // 追加原来源事实/状态；归档错误停发现，保持原owner独立承担已接纳目标的恢复。
    bool Store(std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts)
    {
        if (archiveBlocked) return false;
        if (ordinal == (std::numeric_limits<std::uint64_t>::max)())
        {
            error = ERROR_ARITHMETIC_OVERFLOW;
            incomplete = halted = archiveBlocked = true;
            return false;
        }
        KernelThreadSourceRef receipt; // 同次原段刷盘回执。
        const auto result = WriteKernelThreadSourceEvidence(project, sample, ordinal + 1, last, facts, Context(), receipt);
        if (!result)
        {
            if (!error) error = result.nativeError ? result.nativeError : ERROR_WRITE_FAULT;
            incomplete = halted = archiveBlocked = true;
            stage = "source-archive-failed";
            return false;
        }
        ++ordinal;
        lastArchive = std::move(receipt);
        return true;
    }

    // 源连续性不可恢复时停止新发现并落真实诊断；不关闭其它源或伪造已发现对象退出。
    void Halt(const char* reason, DWORD code)
    {
        stage = reason;
        if (!error) error = code;
        halted = incomplete = true;
        gate.Close(); // 停止新发现前同步请求归还本文件所有自有计数。
        Store({});
        device = {}; // 本桥仅归还查询句柄，不停止共享原驱动监控。
    }

    // 一次原v3 READ；全部wire校验由ArkDriverClient完成，本层不直接访问设备。
    Ark::IoResult Read(bool probe, KSWORD_ARK_THREAD_NOTIFY_RESPONSE& out)
    {
        KSWORD_ARK_THREAD_NOTIFY_REQUEST request{}; // 原请求字节与游标明确绑定。
        request.version = KSWORD_ARK_THREAD_NOTIFY_VERSION;
        request.size = static_cast<unsigned long>(sizeof(request));
        request.afterSequence = probe ? 0 : cursor;
        request.maxRecords = probe ? 0 : KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS;
        if (!probe) std::memcpy(request.expectedEpoch, last.captureEpoch, sizeof(request.expectedEpoch));
        return client.readCallbackThreadNotify(device, request, out);
    }

    // 原采集worker轮询：不睡眠、不引入并发读取者、每轮最多一批64个原环槽。
    void Poll()
    {
        if (closed || halted) return;
        if (!initialized)
        {
            initialized = true;
            // 新鲜sample应没有本桥专用流；存在时拒绝接续未知上一采集游标，不覆盖或重放旧事实。
            ks::cli::behavior_analysis::archive::RawEvidenceScanResult existing;
            const auto* projectInfo = project.Info(); // 借用原项目稳定身份，避免临时string转view后悬空。
            const ProjectRawEvidenceRead check{projectInfo ? std::string_view(projectInfo->projectId) : std::string_view{}, sample, 1,
                std::nullopt, 0, {}, std::nullopt, ProjectEvidenceLane::CallbackThreadNotify};
            const auto prior = project.ReadRawEvidenceSegment(check, existing);
            if (prior || prior.error != ProjectError::NotFound)
            {
                archiveBlocked = halted = incomplete = true;
                error = ERROR_ALREADY_EXISTS;
                stage = "source-stream-already-present";
                return;
            }
            device = client.openSilently(); // 只打开现有设备，不尝试驱动加载。
            if (!device.isValid())
            {
                const auto openError = GetLastError(); // 保留原设备打开的实际错误。
                Halt("driver-unavailable", openError ? openError : ERROR_DEVICE_NOT_CONNECTED);
                return;
            }
            KSWORD_ARK_THREAD_NOTIFY_RESPONSE response{}; // 原IO完整响应，局部持有不跨worker共享。
            const auto io = Read(true, response);
            if (!io.ok) { Halt("thread-notify-capability-unavailable", io.win32Error); return; }
            last = response.header;
            if (last.state != KSWORD_ARK_THREAD_NOTIFY_READY)
            {
                Halt("thread-notify-not-capturing", ERROR_NOT_READY);
                return;
            }
            cursor = last.latestSequence; // 只从实际探测上界之后发现，不借监控前缀回放新目标。
            baselineDropped = last.droppedCount;
            observedDropped = last.droppedCount;
            categoryRevision = last.categoryRevision;
            gate.Start(device, last.captureEpoch); // baseline后仅以原根A与真实epoch开放，旧驱动继续post-notify。
            stage = "source-started-after-baseline";
            Store({}); // 原baseline同sample正式保留，不能冒此前完整覆盖。
            return;
        }

        if (gate.Poll(eligibility)) Store({}); // 保存真实计数变化；原last头与空选择子集沿既有语义保留。
        if (halted) return; // 上面的严格归档失败不能越过坏尾继续准入。
        KSWORD_ARK_THREAD_NOTIFY_RESPONSE response{}; // 每轮拥有本批原事实，不留原槽引用。
        const auto io = Read(false, response);
        if (!io.ok) { Halt("thread-notify-read-failed", io.win32Error); return; }
        last = response.header;
        if (last.state != KSWORD_ARK_THREAD_NOTIFY_READY)
        {
            Halt("thread-notify-source-ended-or-restarted", ERROR_BROKEN_PIPE);
            return;
        }
        if (last.lostBeforeFirst || last.droppedCount < observedDropped || last.categoryRevision != categoryRevision ||
            (last.responseFlags & (KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW | KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE)))
        {
            Halt("thread-notify-continuity-lost", ERROR_INVALID_DATA);
            return; // 不把gap之后的发现悄悄当连续来源；旧目标仍由原owner真实跟踪/清退。
        }
        // writer争用表明有事件未发布，但不否定本批已提交原槽的强身份。保留partial，继续处理真实事实。
        const bool newLoss = last.droppedCount != observedDropped;
        if (newLoss) {
            observedDropped = last.droppedCount;
            incomplete = true; // 此sample的连续覆盖永久保持缺口，不因后续成功而清除。
        }
        std::vector<KSWORD_ARK_THREAD_NOTIFY_FACT> selected; // 只存原sample范围内的跨进程建线程原事实。
        selected.reserve(last.returnedCount);
        for (std::size_t index = 0; index < last.returnedCount; ++index)
        {
            const auto& fact = response.records[index]; // 已由client严格验证原wire顺序。
            if (fact.operation != KSWORD_ARK_THREAD_NOTIFY_CREATE || fact.sourcePid == fact.targetPid) continue;
            if (fact.flags != (KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG | KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG))
            {
                incomplete = true; // 无法完整筛选的原事实不按当前PID重开补代次，也不授目标范围。
                ++partialIdentities;
                continue;
            }
            if (eligibility && eligibility(fact)) selected.push_back(fact);
        }
        const bool changed = cursor != last.nextSequence; // 没有源进展不按轮次反复落同一空状态。
        cursor = last.nextSequence;
        if (!changed && selected.empty() && !newLoss) return;
        stage = newLoss ? "post-notify-source-loss" : "post-notify-discovery";
        if (selected.empty()) {
            if (newLoss) Store({}); // 立即严格保存真实丢弃水位，绝不只在内存显示partial。
            return; // 其它系统回调不逐批建段；缺口与后续已授权事实分别落档。
        }
        discovered += selected.size();
        for (const auto& fact : selected) gate.Track(fact); // 只匹配原发现，不将gate自身作为发现来源。
        if (!Store(selected)) return;
        for (std::size_t index = 0; index < selected.size(); ++index)
        {
            KernelThreadAdmission admission; // 原事实与其独立原档坐标，不构造API请求。
            admission.source = last;
            admission.fact = selected[index];
            admission.evidence = lastArchive;
            admission.evidence.inlineOffset += sizeof(last) + index * sizeof(admission.fact); // 精确到正式文件中的本条事实。
            const auto result = submit ? submit(admission) : ERROR_NOT_SUPPORTED;
            if (result == ERROR_SUCCESS) ++admitted;
            else
            {
                ++failed;
                incomplete = true;
                if (!error) error = result;
            }
        }
        if (!selected.empty())
        {
            stage = "post-notify-admission-submitted";
            Store({}); // 保存实际投交结果；后续Ready/失败属于原线程准入回执。
        }
    }
};

KernelThreadSource::KernelThreadSource(ProjectDocument& project, std::string sample,
    Eligibility eligibility, Submit submit, std::uint32_t rootPid, std::uint64_t rootCreation, bool wholeProcess,
    AdmissionState admission, SourceAllowed sourceAllowed)
    : impl_(std::make_unique<Impl>(project, std::move(sample), std::move(eligibility), std::move(submit),
        rootPid, rootCreation, wholeProcess, std::move(admission), std::move(sourceAllowed))) {}
KernelThreadSource::~KernelThreadSource() = default;
void KernelThreadSource::Poll()
{
    try { impl_->Poll(); }
    catch (...)
    {
        impl_->halted = impl_->incomplete = impl_->archiveBlocked = true; // 实际资源/回调异常不越过未知归档尾。
        if (!impl_->error) impl_->error = ERROR_UNHANDLED_EXCEPTION;
        impl_->stage = "source-processing-exception";
        impl_->gate.Close(); // 异常先归还自有持有；关文件Cleanup仍是最后恢复路径。
        impl_->device = {}; // 原目标恢复仍由原worker继续，不让发现源异常夺走清退机会。
    }
}
void KernelThreadSource::Close() noexcept
{
    auto& self = *impl_; // writer仍有效时显式收尾；析构不写归档。
    if (self.closed) return;
    self.closed = true;
    if (!self.initialized) self.incomplete = true;
    self.gate.Close(); // 原writer仍有效，STOP和最后实际计数必须先于source终段保存。
    self.stage = self.halted ? self.stage : "source-closed";
    try { self.Store({}); }
    catch (...)
    {
        self.incomplete = self.archiveBlocked = true; // 收尾失败不能跳过Handoff已有恢复责任。
        if (!self.error) self.error = ERROR_UNHANDLED_EXCEPTION;
        self.stage = "source-close-exception";
    }
    self.device = {}; // 仅归还本桥query句柄，原driver会话继续由其真实owner管理。
}
bool KernelThreadSource::Incomplete() const { return impl_->incomplete || impl_->gate.Incomplete(); }
bool KernelThreadSource::Available() const { return impl_->initialized && !impl_->halted && !impl_->closed; }
Evidence::JsonValue KernelThreadSource::Describe() const
{
    const auto& self = *impl_; // 仅发布当前来源实际状态，历史正文从正式raw坐标读取。
    return V::makeObject({{"source", self.Context()},
        {"archiveOrdinal", V::makeString(std::to_string(self.lastArchive.segmentOrdinal))},
        {"archiveSha256", V::makeString(self.lastArchive.prefixSha256)},
        {"destinationExecutionProven", V::makeBool(false)},
        {"coverage", V::makeString("registered-thread-notifications-after-baseline")}});
}
} // namespace Ksword::BehaviorAnalysis
