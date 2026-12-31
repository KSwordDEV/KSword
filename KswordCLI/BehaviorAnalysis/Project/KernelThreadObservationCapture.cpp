#include "KernelThreadObservation.h"
#include "ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"

#include <cstring>
#include <limits>
#include <exception>
#include <new>

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
namespace A = ks::cli::behavior_analysis::archive;

// 一个同步请求的持有状态；只拥有查询句柄和writer，不拥有共享callback配置。
class Capture final {
public:
    ProjectDocument& project; // 本次持有原写租约的项目。
    const KernelThreadObservationPlan& plan; // 调用期间冻结的请求窗口。
    const std::atomic_bool& cancelled; // CLI Ctrl+C真实取消位。
    KernelThreadObservationReceipt receipt; // 原首错与已归档端点。
    ksword::ark::DriverClient client; // 唯一设备访问入口。
    ksword::ark::DriverHandle device; // 只打开现有驱动，不安装/启动。
    Handle process; // 可选退出条件的只查询强进程句柄。
    KSWORD_ARK_THREAD_NOTIFY_HEADER baseline{}; // 实际probe响应，缺时不发布。
    std::uint64_t cursor = 0, started = 0; // 原共享环cursor和本地请求计时起点。
    bool archiveFailed = false; // 坏尾不得重写或跳过。

    // 借用原请求/取消位构造一次采集，不创建线程或新collector。
    Capture(ProjectDocument& owner, const KernelThreadObservationPlan& request, const std::atomic_bool& cancel)
        : project(owner), plan(request), cancelled(cancel) {}

    // 冻结明确终止原因与原首错；后续归档错不覆盖已经发生的源错误。
    void Stop(const char* reason, ProjectResult error = {})
    {
        receipt.reason = reason;
        if (receipt.status && !error) receipt.status = error;
        if (!error && !receipt.loss.value_or(false)) receipt.loss.reset(); // 无响应首错保留未知，不冒false。
    }

    // 状态元数据只描述请求/本地终态，UTC/QPC来源仍只在原wire中。
    V Context(const char* phase) const
    {
        return Object({{"phase", Text(phase)}, {"reason", Text(receipt.reason)},
            {"durationMs", V::makeUInt(plan.durationMs)}, {"untilPid", V::makeUInt(plan.untilPid)},
            {"untilCreation", Number(plan.untilCreation)}, {"cursor", Number(cursor)},
            {"loss", receipt.loss ? V::makeBool(*receipt.loss) : V{}},
            {"sourcePending", receipt.sourcePending ? V::makeBool(*receipt.sourcePending) : V{}},
            {"error", Text(ProjectErrorName(receipt.status.error))}, {"detail", Text(receipt.status.detail)},
            {"win32Error", V::makeUInt(receipt.status.nativeError)},
            {"terminal", V::makeBool(std::string_view(phase) == "terminal")},
            {"events", Number(receipt.events)}, {"preExecutionBarrier", V::makeBool(false)}});
    }

    // 同一正式writer同步flush及strict回读；失败锁住尾部，不重试相同段。
    bool Store(const char* phase, const std::optional<KSWORD_ARK_THREAD_NOTIFY_HEADER>& header,
        std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts = {})
    {
        if (archiveFailed) return false;
        if (receipt.segments == (std::numeric_limits<std::uint64_t>::max)())
        {
            archiveFailed = true;
            Stop("archive-sequence-overflow", Failure(ProjectError::LimitExceeded, "threadNotifyOrdinal"));
            return false;
        }
        KernelThreadSourceRef stored; // 成功完整回读后才更新公开端点。
        const auto status = WriteKernelThreadObservation(project, plan.sampleId, receipt.segments + 1,
            header, facts, Context(phase), stored);
        if (!status)
        {
            archiveFailed = true;
            Stop("archive-failed", status);
            return false;
        }
        ++receipt.segments;
        receipt.lastArchive = std::move(stored);
        return true;
    }

    // 复用v3独立读游标；probe不消费旧事实，正式READ绑定原生epoch。
    ksword::ark::IoResult Read(bool probe, KSWORD_ARK_THREAD_NOTIFY_RESPONSE& response)
    {
        KSWORD_ARK_THREAD_NOTIFY_REQUEST request{}; // 唯一shared/driver协议。
        request.version = KSWORD_ARK_THREAD_NOTIFY_VERSION;
        request.size = sizeof(request);
        request.maxRecords = probe ? 0 : KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS;
        request.afterSequence = probe ? 0 : cursor;
        if (!probe) std::memcpy(request.expectedEpoch, baseline.captureEpoch, 16);
        return client.readCallbackThreadNotify(device, request, response);
    }

    // 参数和原sample核验完才打开只查询进程；身份不符明确失败，不补当前PID代次。
    bool Prepare()
    {
        const auto* info = project.Info(); // 本次project写租约。
        if (!info || info->access != ProjectAccess::ReadWrite || !plan.durationMs ||
            !IsUuid(plan.sampleId) || (!!plan.untilPid != !!plan.untilCreation))
        {
            Stop("invalid-request", Failure(ProjectError::InvalidArgument, "threadNotifyCapturePlan"));
            archiveFailed = true;
            return false;
        }
        SampleRecord sample; // 只使用已存在的sample，绝不偷换为新sample。
        if (const auto status = project.ReadSample(plan.sampleId, sample); !status)
        {
            Stop("sample-unavailable", status);
            archiveFailed = true;
            return false;
        }
        A::RawEvidenceScanResult existing; // 拒绝覆盖/续接未知旧cursor。
        const auto prior = project.ReadRawEvidenceSegment({info->projectId, plan.sampleId, 1, std::nullopt, 0,
            {}, std::nullopt, ProjectEvidenceLane::CallbackThreadNotify}, existing);
        if (prior || prior.error != ProjectError::NotFound)
        {
            Stop("source-stream-already-present", prior ? Failure(ProjectError::AlreadyExists, "threadNotifyLane") : prior);
            archiveFailed = true;
            return false;
        }
        if (!plan.untilPid) return true;
        const auto handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, plan.untilPid);
        if (!handle)
        {
            Stop("process-query-failed", WinFailure("threadNotifyUntilOpen", GetLastError()));
            return false;
        }
        process = Handle(handle);
        FILETIME created{}, exited{}, kernel{}, user{}; // 原强句柄实际创建身份。
        if (!GetProcessTimes(handle, &created, &exited, &kernel, &user))
        {
            Stop("process-query-failed", WinFailure("threadNotifyUntilTimes", GetLastError()));
            return false;
        }
        const auto creation = (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        if (creation != plan.untilCreation)
        {
            Stop("process-identity-conflict", Failure(ProjectError::InvalidArgument, "threadNotifyUntilIdentity"));
            return false;
        }
        return true;
    }

    // 有限请求窗内观察全部原通知；不调用Handoff、不授目的线程执行资格。
    void Run()
    {
        if (!Prepare()) return;
        started = GetTickCount64(); // 本地持续时间，不冒原通知UTC/QPC。
        if (cancelled.load())
        {
            Stop("cancelled");
            return;
        }
        device = client.openSilently();
        if (!device.isValid())
        {
            const auto error = GetLastError(); // 原设备打开错误，缺码时仍明确设备不可用。
            Stop("driver-unavailable", WinFailure("threadNotifyOpen", error ? error : ERROR_DEVICE_NOT_CONNECTED));
            return;
        }
        KSWORD_ARK_THREAD_NOTIFY_RESPONSE response{}; // 拥有本次完整原响应。
        const auto probe = Read(true, response);
        if (!probe.ok)
        {
            Stop("capability-or-version-failed", WinFailure("threadNotifyProbe", probe.win32Error));
            return;
        }
        baseline = response.header;
        cursor = baseline.latestSequence;
        const bool ready = baseline.state == KSWORD_ARK_THREAD_NOTIFY_READY; // 既有类别必须已就绪。
        if (ready)
        {
            receipt.loss = false; // 仅baseline之后的报告连续性，不承诺系统所有事件。
            receipt.sourcePending = false; // probe上界之前不消费，起点本身没有待读槽。
        }
        receipt.reason = ready ? "observing" : "source-not-ready";
        if (!ready) receipt.status = Failure(ProjectError::Unsupported, "threadNotifyNotReady", ERROR_NOT_READY);
        if (!Store("baseline", baseline) || !ready) return;
        for (;;)
        {
            if (cancelled.load())
            {
                Stop("cancelled");
                return;
            }
            if (process)
            {
                const auto waited = WaitForSingleObject(process.get(), 0); // 不等待/改变目标执行。
                if (waited == WAIT_OBJECT_0)
                {
                    Stop("process-exited");
                    return;
                }
                if (waited == WAIT_FAILED)
                {
                    Stop("process-query-failed", WinFailure("threadNotifyUntilWait", GetLastError()));
                    return;
                }
            }
            if (GetTickCount64() - started >= plan.durationMs)
            {
                Stop("duration-elapsed");
                return;
            }
            const auto io = Read(false, response);
            if (!io.ok)
            {
                Stop("read-or-version-failed", WinFailure("threadNotifyRead", io.win32Error));
                return;
            }
            const auto& header = response.header; // 原所有返回事实都在停止判定前保留。
            receipt.sourcePending = header.state == KSWORD_ARK_THREAD_NOTIFY_READY ?
                std::optional<bool>(header.nextSequence < header.latestSequence) : std::nullopt;
            const bool gap = header.state != KSWORD_ARK_THREAD_NOTIFY_READY ||
                header.droppedCount != baseline.droppedCount || header.categoryRevision != baseline.categoryRevision ||
                std::memcmp(header.captureEpoch, baseline.captureEpoch, 16) || header.lostBeforeFirst ||
                (header.responseFlags & (KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
                    KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE));
            const bool progress = header.nextSequence != cursor; // 空闲轮次不反复建立段。
            cursor = header.nextSequence;
            receipt.events += header.returnedCount;
            if (gap)
            {
                receipt.loss = true;
                Stop("source-continuity-lost", Failure(ProjectError::Corrupt, "threadNotifyContinuity", ERROR_INVALID_DATA));
            }
            if ((gap || progress || header.returnedCount) && !Store("batch", header,
                std::span(response.records, header.returnedCount))) return;
            if (gap) return;
            if (!(header.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE)) Sleep(10);
        }
    }
};
}

// 同步入口始终尝试在合法空lane保存终态；坏归档尾不继续写。返回仅观察回执。
KernelThreadObservationReceipt CaptureKernelThreadObservation(ProjectDocument& project,
    const KernelThreadObservationPlan& plan, const std::atomic_bool& cancelled)
{
    Capture capture(project, plan, cancelled); // 栈上唯一查询owner，离开时归还全部句柄。
    try
    {
        capture.Run();
    }
    catch (const std::bad_alloc&)
    {
        capture.Stop("resource-failed", Failure(ProjectError::LimitExceeded, "threadNotifyMemory", ERROR_NOT_ENOUGH_MEMORY));
    }
    catch (const std::exception&)
    {
        capture.Stop("processing-failed", Failure(ProjectError::IoError, "threadNotifyException", ERROR_UNHANDLED_EXCEPTION));
    }
    try
    {
        capture.receipt.terminalArchived = capture.Store("terminal", std::nullopt);
    }
    catch (const std::exception&)
    {
        capture.Stop("terminal-archive-failed", Failure(ProjectError::IoError, "threadNotifyTerminalException", ERROR_WRITE_FAULT));
    }
    return std::move(capture.receipt);
}
} // namespace Ksword::BehaviorAnalysis
