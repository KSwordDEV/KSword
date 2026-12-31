#include "KernelObjectObservation.h"
#include "ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"
#include <exception>
#include <limits>

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;
namespace A = ks::cli::behavior_analysis::archive;

// 单次有限观察请求只拥有设备查询句柄和原项目writer；没有目标控制或monitor配置所有权。
class Capture final {
public:
    ProjectDocument& project; // 原独占项目writer。
    std::string sample; // 本次固定sample，不接受来源外身份替换。
    std::uint32_t duration; // 用户请求的毫秒窗口。
    const std::atomic_bool& cancelled; // CLI真实取消位。
    KernelObjectObservationReceipt receipt; // 本次首错和最后strict端点。
    ksword::ark::DriverClient client; // 唯一KswordARK设备访问层。
    ksword::ark::DriverHandle device; // 已加载设备的查询句柄。
    KSWORD_ARK_OBJECT_HANDLE_HEADER baseline{}; // 原probe响应，未成功时不归档为源事实。
    std::uint64_t cursor = 0; // 原环独立游标。
    bool archiveFailed = false; // 坏尾后停止写入，禁止覆盖。

    // 输入既有项目、sample、有限时长和取消位；不启动采集线程。
    Capture(ProjectDocument& p, std::string_view s, std::uint32_t d, const std::atomic_bool& c)
        : project(p), sample(s), duration(d), cancelled(c) {}

    // 首错锁存；没有最后有效响应时保留未知，不宣称无丢失。
    void Stop(const char* reason, ProjectResult status = {})
    {
        receipt.reason = reason;
        if (receipt.status && !status) receipt.status = status;
        if (!status && !receipt.loss.value_or(false)) receipt.loss.reset();
    }

    // 正式段元数据仅描述本次请求及派生状态，不提供执行或迁移资格。
    V Context(const char* phase) const
    {
        return Object({{"phase", Text(phase)}, {"reason", Text(receipt.reason)}, {"durationMs", Number(duration)},
            {"cursor", Number(cursor)}, {"events", Number(receipt.events)},
            {"loss", receipt.loss ? V::makeBool(*receipt.loss) : V{}},
            {"sourcePending", receipt.sourcePending ? V::makeBool(*receipt.sourcePending) : V{}},
            {"error", Text(ProjectErrorName(receipt.status.error))}, {"detail", Text(receipt.status.detail)},
            {"win32Error", Number(receipt.status.nativeError)}, {"migrationEvidence", V::makeBool(false)}});
    }

    // 写一批真实响应或无头终态，成功flush/strict后才推进公开段坐标。
    bool Store(const char* phase, const std::optional<KSWORD_ARK_OBJECT_HANDLE_HEADER>& header,
        std::span<const KSWORD_ARK_OBJECT_HANDLE_FACT> facts = {})
    {
        if (archiveFailed) return false;
        if (receipt.segments == (std::numeric_limits<std::uint64_t>::max)())
        {
            archiveFailed = true;
            Stop("archive-sequence-overflow", Failure(ProjectError::LimitExceeded, "objectHandleOrdinal"));
            return false;
        }
        KernelObjectArchiveRef stored; // 成功之前不改变旧坐标。
        if (const auto status = WriteKernelObjectObservation(project, sample, receipt.segments + 1,
            header, facts, Context(phase), stored); !status)
        {
            archiveFailed = true;
            Stop("archive-failed", status);
            return false;
        }
        ++receipt.segments;
        receipt.lastArchive = std::move(stored);
        return true;
    }

    // 原READ显式v4：探测跳过历史，正式读取绑定此前真实代次。
    ksword::ark::IoResult Read(bool probe, KSWORD_ARK_OBJECT_HANDLE_RESPONSE& response)
    {
        KSWORD_ARK_OBJECT_HANDLE_REQUEST request{}; // 唯一shared/driver协议。
        request.version = KSWORD_ARK_OBJECT_HANDLE_VERSION;
        request.size = sizeof(request);
        request.afterSequence = probe ? 0 : cursor;
        request.maxRecords = probe ? 0 : KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS;
        if (!probe) std::memcpy(request.expectedEpoch, baseline.captureEpoch, 16);
        return client.readCallbackObjectHandle(device, request, response);
    }

    // 只观察已运行来源；发现可用权限也不自动附加目标或伪造APC/写入/Context事实。
    void Run()
    {
        const auto* info = project.Info(); // 原项目写租约及身份。
        if (!info || info->access != ProjectAccess::ReadWrite || !duration || !IsUuid(sample))
        {
            archiveFailed = true;
            Stop("invalid-request", Failure(ProjectError::InvalidArgument, "objectHandleCapture"));
            return;
        }
        SampleRecord description; // 已存在sample，不能隐式创建替代项。
        if (const auto status = project.ReadSample(sample, description); !status)
        {
            archiveFailed = true;
            Stop("sample-unavailable", status);
            return;
        }
        A::RawEvidenceScanResult existing; // 新请求不得覆盖未知旧游标。
        const auto prior = project.ReadRawEvidenceSegment({info->projectId, sample, 1, std::nullopt, 0,
            {}, std::nullopt, ProjectEvidenceLane::CallbackObjectHandle}, existing);
        if (prior || prior.error != ProjectError::NotFound)
        {
            archiveFailed = true;
            Stop("source-stream-already-present", prior ? Failure(ProjectError::AlreadyExists, "objectHandleLane") : prior);
            return;
        }
        const auto started = GetTickCount64(); // 本地请求持续时间，不当作原回调QPC。
        if (cancelled.load()) { Stop("cancelled"); return; }
        device = client.openSilently();
        if (!device.isValid())
        {
            const auto error = GetLastError(); // 原设备打开错误，不视为成功空事件。
            Stop("driver-unavailable", WinFailure("objectHandleOpen", error ? error : ERROR_DEVICE_NOT_CONNECTED));
            return;
        }
        KSWORD_ARK_OBJECT_HANDLE_RESPONSE response{}; // 本次原wire。
        if (const auto probe = Read(true, response); !probe.ok)
        {
            Stop("capability-or-version-failed", WinFailure("objectHandleProbe", probe.win32Error));
            return;
        }
        baseline = response.header;
        cursor = baseline.latestSequence;
        const bool ready = baseline.state == KSWORD_ARK_OBJECT_HANDLE_READY; // 不代替真实类别注册状态。
        if (ready) { receipt.loss = false; receipt.sourcePending = false; }
        receipt.reason = ready ? "observing" : "source-not-ready";
        if (!ready) receipt.status = Failure(ProjectError::Unsupported, "objectHandleNotReady", ERROR_NOT_READY);
        if (!Store("baseline", baseline) || !ready) return;
        for (;;)
        {
            if (cancelled.load()) { Stop("cancelled"); return; }
            if (GetTickCount64() - started >= duration) { Stop("duration-elapsed"); return; }
            if (const auto io = Read(false, response); !io.ok)
            {
                Stop("read-or-version-failed", WinFailure("objectHandleRead", io.win32Error));
                return;
            }
            const auto& h = response.header; // 原响应先保存，再判断来源缺口。
            receipt.sourcePending = h.state == KSWORD_ARK_OBJECT_HANDLE_READY ?
                std::optional<bool>(h.nextSequence < h.latestSequence) : std::nullopt;
            const bool halt = h.state != KSWORD_ARK_OBJECT_HANDLE_READY || h.categoryRevision != baseline.categoryRevision ||
                std::memcmp(h.captureEpoch, baseline.captureEpoch, 16) || h.lostBeforeFirst ||
                (h.responseFlags & (KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW | KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE)) ||
                h.droppedCount < baseline.droppedCount; // 跨代、覆盖及累计倒退停止本次链。
            const bool dropped = h.droppedCount != baseline.droppedCount; // writer缺口永久partial，但后续完整事实仍可读。
            const bool progress = h.nextSequence != cursor;
            if (halt || dropped) receipt.loss = true;
            cursor = h.nextSequence;
            receipt.events += h.returnedCount;
            if (halt) Stop("source-continuity-lost", Failure(ProjectError::Corrupt, "objectHandleContinuity", ERROR_INVALID_DATA));
            if ((halt || dropped || progress || h.returnedCount) &&
                !Store("batch", h, std::span(response.records, h.returnedCount))) return;
            if (halt) return;
            baseline.droppedCount = h.droppedCount; // 仅消除相同累计的重复写段，不复位receipt.loss。
            if (!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE)) Sleep(10);
        }
    }
};
}

// 公共同步入口始终尝试保存合法空lane的终态；析构自动释放查询设备句柄。
KernelObjectObservationReceipt CaptureKernelObjectObservation(ProjectDocument& project,
    std::string_view sample, std::uint32_t durationMs, const std::atomic_bool& cancelled)
{
    Capture capture(project, sample, durationMs, cancelled); // 唯一本次查询owner。
    try { capture.Run(); }
    catch (const std::bad_alloc&) { capture.Stop("resource-failed", Failure(ProjectError::LimitExceeded, "objectHandleMemory", ERROR_NOT_ENOUGH_MEMORY)); }
    catch (const std::exception&) { capture.Stop("processing-failed", Failure(ProjectError::IoError, "objectHandleException", ERROR_UNHANDLED_EXCEPTION)); }
    try { capture.receipt.terminalArchived = capture.Store("terminal", std::nullopt); }
    catch (const std::exception&) { capture.Stop("terminal-archive-failed", Failure(ProjectError::IoError, "objectHandleTerminal", ERROR_WRITE_FAULT)); }
    return std::move(capture.receipt);
}
} // namespace Ksword::BehaviorAnalysis
