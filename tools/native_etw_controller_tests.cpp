#include "../KswordCLI/BehaviorAnalysis/Project/CaptureTargetScope.h" // 范围纯值与原句柄接口；不引入采集来源。
#include "../shared/ApiMonitorInjectionProtocol.h" // 本轮独立分支直接调用正式共享控制读写协议。
#include "native_etw_controller_fake_api.h"
#include "behavior_analysis_validation/native_stack_mitigation_source_closure/process_scoped/fixture.h"
#include "../KswordARKLight/Ui/BackgroundWork.h"
#include "../shared/usermode/backend/monitor/PassiveEtwSource.h"
#include "../shared/usermode/backend/monitor/EtwRecordReplay.h"
#include <tdh.h>
#include <cstring>
#include "../KswordCLI/BehaviorAnalysis/Cli/Controller.h"
#include "../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../KswordCLI/BehaviorAnalysis/Project/ProjectProcessStartCorrelation.h" // 假后端适配直接使用已登记的创建事实接口。
#include "captured_process_names_tests.h" // 独立名称纯值用例，不进入原ETW/CLI套件。
#include "captured_process_names_tests/EtwCapturedProcessNameTests.h" // ETW名称单独入口，不连跑原23项。
#include "captured_process_names_tests/CreatedImageHandleTests.h" // 自身重复句柄身份保护独立入口。
#include "native_etw_controller_validation/PassivePredicateConcurrencyTests.h" // 本批谓词/队列锁独立入口。
#include "native_etw_controller_validation/KernelSyscallProfileTests.h" // 显式system profile专用差额，不进入旧矩阵。
#include "native_etw_controller_validation/KernelEventFactsTests.h"
#include "native_etw_controller_validation/KernelAttributionTests.h"
#include "native_etw_controller_validation/KernelAttributionArchiveTests.h"
#include "native_etw_controller_validation/KernelLifecycleDecodeTests.h"
#include "native_etw_controller_validation/EtwDrainSchedulingTests.h"
#include "behavior_analysis_validation/etw_archive_throughput/EtwArchiveThroughputFixture.h"
#include "behavior_analysis_validation/api_caller_anomaly/ApiCallerAnomalyDelta.h"
#include "behavior_analysis_validation/etw_append_single_read/EtwAppendSingleReadTests.h"
#include "behavior_analysis_validation/archive_sample_read/ArchiveSampleReadTests.h"
#include "behavior_analysis_validation/cli_archive_performance/CliArchiveReadReuseTests.h"

#include <array>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>

#ifdef NDEBUG
#error Native ETW regression assertions must be enabled.
#endif

namespace Ksword::BehaviorAnalysis {
// 原控制器假后端不连接驱动；只明确缺失，不虚构创建事实。
ProcessCreateFactBatch ReadExistingProcessCreateFacts(std::span<const std::uint32_t>) {
    ProcessCreateFactBatch batch; // 明确假后端能力边界。
    batch.unavailable = "driver-not-requested";
    return batch;
}
} // namespace Ksword::BehaviorAnalysis

namespace {
constexpr TRACEHANDLE kSessionHandle = 17;
constexpr TRACEHANDLE kConsumerHandle = 23;
constexpr GUID kProvider{0xda71e251, 0xd49e, 0x4a7d, {0xaa, 0xbe, 0x95, 0x5d, 0xf1, 0x79, 0x02, 0x13}};
struct Backend {
    std::mutex mutex;
    std::condition_variable changed;
    std::wstring identity;
    bool session = false, consumer = false, entered = false, endConsumer = false;
    unsigned failStop = 0, failClose = 0, starts = 0;
    bool holdOpen = false, openEntered = false, observeProcess = true;
    PEVENT_RECORD_CALLBACK eventCallback = nullptr;
    void* eventContext = nullptr;
    unsigned stopCalls = 0, closeCalls = 0;
    ULONG openError = ERROR_SUCCESS, closeResult = ERROR_SUCCESS;
    ULONG enableError = ERROR_SUCCESS, processError = ERROR_CANCELLED;
    ULONG stopResult = ERROR_SUCCESS; // logger 存在时，停止生效后的属性读取结果。
    bool deliverTail = false; // 仅在 logger 停止且消费者仍然打开时交付末条记录。
    std::function<void()> tailDelivery; // 新调度差额可从原ProcessTrace线程投递有界突发，旧用例仍走原单条。
    ULONG startFlags = 0, startMode = 0, clientContext = 0, consumerMode = 0;
    GUID sessionGuid{};
    unsigned enableCalls = 0;
} backend;
template<class Predicate> void Eventually(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!predicate()) {
        if (std::chrono::steady_clock::now() > deadline) throw std::runtime_error("fake controller timeout");
        std::this_thread::yield();
    }
}
void Reset() {
    std::lock_guard lock(backend.mutex);
    assert(!backend.session && !backend.consumer);
    backend.entered = backend.endConsumer = false;
    backend.failStop = backend.failClose = 0;
    backend.holdOpen = backend.openEntered = false;
    backend.observeProcess = true;
    backend.eventCallback = nullptr;
    backend.eventContext = nullptr;
    backend.stopCalls = backend.closeCalls = 0;
    backend.openError = backend.closeResult = ERROR_SUCCESS;
    backend.enableError = ERROR_SUCCESS;
    backend.processError = ERROR_CANCELLED;
    backend.stopResult = ERROR_SUCCESS;
    backend.deliverTail = false;
    backend.tailDelivery = {};
    backend.enableCalls = 0;
    backend.startFlags = backend.startMode = backend.clientContext = backend.consumerMode = 0;
    backend.sessionGuid = {};
}
ks::r3::monitor::EtwFilterState Filter() {
    ks::r3::monitor::EtwFilterState filter;
    filter.providers.push_back({L"fake provider", {}});
    return filter;
}
void WaitConsumer() { Eventually([] { std::lock_guard lock(backend.mutex); return backend.entered; }); }

// 由--target-scope-only调用；无外部输入，仅用值快照核对12组范围判据，全部成立返回0。
int VerifyTargetScopeOnly()
{
    using Scope = Ksword::BehaviorAnalysis::CaptureScopeSnapshot; // 被测纯值快照类型。
    using Decision = Ksword::BehaviorAnalysis::CaptureScopeDecision; // 接受、过滤与未知保持独立。
    using Json = Ksword::Evidence::JsonValue; // 沿现有无损JSON接口构造坏类型。
    constexpr std::uint32_t pid = 4201; // 合成进程编号，不查询真实对象。
    constexpr std::uint32_t tid = 81; // 合成授权线程编号。
    constexpr std::uint64_t creation = 1000; // 合成进程创建代次，单位为100ns。
    constexpr std::uint32_t millisecond = 10000; // 一个整毫秒包含的100ns数量。

    // 同一强进程的线程窗口与Process窗口；有效区间覆盖完整毫秒桶。
    const Ksword::BehaviorAnalysis::CaptureScopeWindow threadWindow{
        pid, tid, creation, 2000, 30000, 99999, 0, false}; // 含线程创建代次的授权。
    const Ksword::BehaviorAnalysis::CaptureScopeWindow processWindow{
        pid, 0, creation, 0, 30000, 99999, 0, false}; // 全进程授权不附带线程身份。
    Scope threadOnly; // 后续线程与边界判据使用的基准值。
    threadOnly.revision = 7;
    threadOnly.windows.push_back(threadWindow);
    auto combined = threadOnly; // 故意先放Thread，再放Process，不能因遍历次序缩窄并集。
    combined.windows.push_back(processWindow);

    // 1：Process并集覆盖同线程、其它线程以及没有TID的来源。
    assert(combined.Evaluate(pid, creation, tid, 50000) == Decision::Accepted &&
        combined.Evaluate(pid, creation, tid + 1, 50000) == Decision::Accepted &&
        combined.Evaluate(pid, creation, 0, 50000) == Decision::Accepted);
    // 2至4：Thread只接受正确TID；错误TID过滤，缺少TID保持Unknown。
    assert(threadOnly.Evaluate(pid, creation, tid, 50000) == Decision::Accepted);
    assert(threadOnly.Evaluate(pid, creation, tid + 1, 50000) == Decision::Filtered);
    assert(threadOnly.Evaluate(pid, creation, 0, 50000) == Decision::Unknown);

    // 5：桶起点早于授权from，即使桶内一部分已授权，也不能接受整桶。
    auto fromBoundary = threadOnly; // from落在30000至39999这个毫秒桶内部。
    fromBoundary.windows.front().fromUtc = 35000;
    assert(fromBoundary.Evaluate(pid, creation, tid, 30000, millisecond) == Decision::Unknown);
    // 6：桶末端越过已确认through，不能外推对象寿命。
    auto throughBoundary = threadOnly; // 已知寿命只到60000至69999桶的中间。
    throughBoundary.windows.front().throughUtc = 65000;
    assert(throughBoundary.Evaluate(pid, creation, tid, 60000, millisecond) == Decision::Unknown);

    // 7：关闭窗口end为排他上界，跨越该点的毫秒桶必须Unknown。
    auto closed = threadOnly; // 保留合法关闭历史，through严格早于end。
    closed.windows.front().throughUtc = 64999;
    closed.windows.front().endUtc = 65000;
    closed.windows.front().closed = true;
    assert(closed.Evaluate(pid, creation, tid, 60000, millisecond) == Decision::Unknown);
    // 8：完整50000至59999桶处于授权与寿命范围内，仍然接受。
    assert(threadOnly.Evaluate(pid, creation, tid, 50000, millisecond) == Decision::Accepted);

    // 9：关闭不抹掉过去授权，排他end之后的精确事件则过滤。
    assert(closed.Evaluate(pid, creation, tid, 64000) == Decision::Accepted &&
        closed.Evaluate(pid, creation, tid, 65000) == Decision::Filtered);
    // 10：后来追加的Process只从自己的from生效，不能补放早先其它线程事件。
    auto laterProcess = combined; // 原Thread授权从30000生效，Process延后到60000。
    laterProcess.windows.back().fromUtc = 60000;
    assert(laterProcess.Evaluate(pid, creation, tid, 50000) == Decision::Accepted &&
        laterProcess.Evaluate(pid, creation, tid + 1, 50000) == Decision::Filtered &&
        laterProcess.Evaluate(pid, creation, tid + 1, 60000) == Decision::Accepted);
    // 11：PID相同但进程创建代次不同，不能沿用旧授权。
    assert(combined.Evaluate(pid, creation + 1, tid, 50000) == Decision::Filtered);

    // 12：实际JSON编解码再Read保持完整值；坏字段类型和反向窗口均拒绝。
    const auto document = combined.Json(); // 正常快照的原JSON值。
    const auto parsed = Ksword::Evidence::ParseJson(Ksword::Evidence::WriteJson(document)); // 真实文本往返。
    const auto restored = Scope::Read(parsed.value); // 只读取纯值，不建立控制对象。
    auto badFields = *document.asObject(); // 复制顶层字段，避免修改正常原文。
    for (auto& field : badFields) // 定点将应为字符串的revision改成JSON数值。
    {
        if (field.first == "revision")
        {
            field.second = Json::makeUInt(7);
        }
    }
    auto reversed = threadOnly; // 反向授权窗口由Read拒绝，不能作为可信上下文发布。
    reversed.windows.front().throughUtc = reversed.windows.front().fromUtc - 1;
    assert(parsed.ok() && restored &&
        Ksword::Evidence::WriteJson(restored->Json()) == Ksword::Evidence::WriteJson(document) &&
        restored->Evaluate(pid, creation, tid + 1, 50000) == Decision::Accepted &&
        !Scope::Read(Json::makeObject(std::move(badFields))) && !Scope::Read(reversed.Json()));

    std::cout << "PASS: target-scope-only 12 pure-value checks\n";
    return 0;
}

void VerifyCliRetirement(const std::filesystem::path& root, std::string_view finishReason = {}) {
    using namespace ks::cli::behavior_analysis;
    using V = JsonValue;
    Controller cli(true);
    const auto object = [](JsonObject fields) { return V::makeObject(std::move(fields)); };
    const auto string = [](std::string text) { return V::makeString(std::move(text)); };
    const auto text = [](const V& value, const char* key) {
        std::string result;
        assert(value.find(key) && value.find(key)->tryGetString(result));
        return result;
    };
    const auto send = [&](std::string id, const char* method, V params, std::optional<RequestSession> session = {},
                          std::optional<V> expected = {}) {
        return cli.Dispatch({std::move(id), method, std::move(params), std::move(session), std::move(expected)}, false);
    };
    assert(!std::filesystem::exists(root)); // Cleanup belongs to the fixed-directory runner.
    const auto path = root.u8string();
    const auto project = send("project", "project.create", object({{"path", string({path.begin(), path.end()})},
        {"settings", object({{"title", string("ETW fixture")}, {"notes", string("")}})}}));
    assert(!project.error);
    const auto projectId = text(project.result, "projectId");
    FILETIME created{}, exited{}, kernel{}, user{};
    assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
    const auto start = static_cast<std::uint64_t>(created.dwHighDateTime) << 32 | created.dwLowDateTime;
    const auto opened = send("open", "session.open", object({{"projectId", string(projectId)},
        {"title", string("Owned ETW fixture")}, {"providerId", string("da71e251-d49e-4a7d-aabe-955df1900213")},
        {"pid", V::makeUInt(GetCurrentProcessId())}, {"creationFileTime", string(std::to_string(start))},
        {"durationMs", V::makeUInt(120000)}}), {}, object({{"revisionId", string(text(project.result, "revisionId"))}}));
    assert(!opened.error && text(opened.result, "capture") == "active");
    const auto* native = opened.result.find("session");
    assert(native);
    const RequestSession owner{text(*native, "id"), text(*native, "epoch")};
    WaitConsumer();

    const auto stop = [&](const char* id, const char* revision) {
        return send(id, "session.stop", object({}), owner, object({{"stateRevision", string(revision)}}));
    };
    if (!finishReason.empty()) {
        { std::lock_guard lock(backend.mutex); backend.failStop = backend.failClose = 2; }
        if (finishReason == "shutdown") assert(send("quit", "controller.shutdown", object({})).shutdown);
        const auto pending = cli.Finish(finishReason);
        assert(text(pending, "capture") == "cleanup-pending" && text(pending, "stopReason") == finishReason);
        assert(cli.CleanupPending() && cli.Incomplete() && text(*pending.find("archive"), "status") == "pending");
        // Release the simulated failure before fixture teardown without losing the pending receipt.
        assert(text(cli.Finish(finishReason), "capture") == "cleanup-pending");
        assert(text(cli.Finish(finishReason), "capture") != "cleanup-pending" && !cli.CleanupPending());
        return;
    }

    for (int index = 0; index < 4090; ++index) {
        assert(!send("fill-" + std::to_string(index), "controller.hello",
            object({{"acceptVersions", V::makeArray({V::makeUInt(1)})}})).error);
    }
    const auto overflow = send("full", "controller.hello", object({{"acceptVersions", V::makeArray({V::makeUInt(1)})}}));
    assert(overflow.error && std::string_view(overflow.error.id) == "request-ledger-full");
    { std::lock_guard lock(backend.mutex); backend.failStop = backend.failClose = 1; }
    const auto pending = stop("stop", "1");
    assert(!pending.error && text(pending.result, "capture") == "cleanup-pending");
    const auto replay = stop("stop", "1");
    assert(!replay.error && Ksword::Evidence::WriteJson(pending.result) == Ksword::Evidence::WriteJson(replay.result));
    { std::lock_guard lock(backend.mutex); assert(backend.stopCalls == 1 && backend.closeCalls == 1); }
    const auto stopped = stop("retry", text(pending.result, "stateRevision").c_str());
    assert(!stopped.error && !cli.CleanupPending() && text(*stopped.result.find("archive"), "status") == "raw-verified");
    const auto closed = send("close", "session.close", object({}), owner,
        object({{"stateRevision", string(text(stopped.result, "stateRevision"))}}));
    assert(!closed.error);
    assert(!send("project-close", "project.close", object({{"projectId", string(projectId)}})).error);
    assert(send("quit", "controller.shutdown", object({})).shutdown);
}
} // namespace

ULONG WINAPI NativeControllerStartTraceW(PTRACEHANDLE handle, LPCWSTR name, PEVENT_TRACE_PROPERTIES properties) {
    std::lock_guard lock(backend.mutex);
    assert(!backend.session);
    backend.session = true;
    backend.entered = backend.endConsumer = false;
    backend.identity = name;
    ++backend.starts;
    backend.startFlags = properties->EnableFlags;
    backend.startMode = properties->LogFileMode;
    backend.clientContext = properties->Wnode.ClientContext;
    backend.sessionGuid = properties->Wnode.Guid;
    *handle = kSessionHandle;
    return ERROR_SUCCESS;
}
// 模拟自有 logger 的 STOP，输出参数可以含有未承诺有效的统计字节。
ULONG WINAPI NativeControllerControlTraceW(TRACEHANDLE handle, LPCWSTR name, PEVENT_TRACE_PROPERTIES properties, ULONG action) {
    std::lock_guard lock(backend.mutex);
    assert(handle == kSessionHandle && name == backend.identity && action == EVENT_TRACE_CONTROL_STOP);
    ++backend.stopCalls;
    if (backend.failStop) { --backend.failStop; return ERROR_ACCESS_DENIED; }
    const bool existed = backend.session;
    backend.session = false;
    backend.changed.notify_all();
    if (existed && backend.stopResult == ERROR_MORE_DATA) {
        // 夹具放入不同哨兵值，检测产品是否误信不完整的输出。
        properties->EventsLost = 91;
        properties->LogBuffersLost = 92;
        properties->RealTimeBuffersLost = 93;
    }
    return existed ? backend.stopResult : ERROR_WMI_INSTANCE_NOT_FOUND;
}
ULONG WINAPI NativeControllerEnableTraceEx2(TRACEHANDLE, LPCGUID, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, PENABLE_TRACE_PARAMETERS) {
    std::lock_guard lock(backend.mutex);
    ++backend.enableCalls;
    return backend.enableError;
}
TRACEHANDLE WINAPI NativeControllerOpenTraceW(PEVENT_TRACE_LOGFILEW logfile) {
    std::unique_lock lock(backend.mutex);
    assert(backend.session && logfile->LoggerName == backend.identity);
    backend.openEntered = true;
    backend.changed.notify_all();
    backend.changed.wait(lock, [] { return !backend.holdOpen; });
    assert(backend.session);
    if (backend.openError != ERROR_SUCCESS) {
        ::SetLastError(backend.openError);
        return INVALID_PROCESSTRACE_HANDLE;
    }
    backend.consumer = true;
    backend.eventCallback = logfile->EventRecordCallback;
    backend.eventContext = logfile->Context;
    backend.consumerMode = logfile->ProcessTraceMode;
    return kConsumerHandle;
}
ULONG WINAPI NativeControllerCloseTrace(TRACEHANDLE handle) {
    std::lock_guard lock(backend.mutex);
    assert(handle == kConsumerHandle && backend.consumer);
    ++backend.closeCalls;
    if (backend.failClose) { --backend.failClose; return ERROR_GEN_FAILURE; }
    backend.consumer = false;
    backend.changed.notify_all();
    return backend.closeResult;
}
// 等待 logger 停止或消费者关闭，在允许排空时向调用方投递末条记录。
ULONG WINAPI NativeControllerProcessTrace(TRACEHANDLE* handle, ULONG count, LPFILETIME, LPFILETIME) {
    std::unique_lock lock(backend.mutex);
    assert(count == 1 && *handle == kConsumerHandle);
    if (backend.observeProcess) {
        assert(backend.eventCallback && backend.eventContext);
        EVENT_RECORD event{};
        event.UserContext = backend.eventContext;
        backend.eventCallback(&event);
    }
    backend.entered = true;
    backend.changed.notify_all();
    backend.changed.wait(lock, [] { return !backend.session || !backend.consumer || backend.endConsumer; });
    if (backend.deliverTail && !backend.session && backend.consumer) {
        if (backend.tailDelivery) {
            auto deliver = backend.tailDelivery;
            lock.unlock(); // 自定义尾批借原回调入口，不跨假后端锁等待生产者队列空间。
            deliver();
            lock.lock();
        } else {
            EVENT_RECORD tail{}; // 一条只在 logger 停止后可见的自有事件。
            tail.EventHeader.ProviderId = kProvider;
            tail.EventHeader.EventDescriptor.Id = 69;
            tail.UserContext = backend.eventContext;
            backend.eventCallback(&tail);
        }
    }
    return backend.processError;
}

// 仅构造归档值，经原检查点提交/读回；不启动目标，不调用ETW假后端或旧范围套件。
static int ProcessExitValuesOnly(const std::filesystem::path& root) {
    namespace aa = Ksword::BehaviorAnalysis;
    namespace ar = ks::cli::behavior_analysis::archive;
    using V = Ksword::Evidence::JsonValue;
    const auto text = [](std::string value) { return V::makeString(std::move(value)); };
    const auto object = [](Ksword::Evidence::JsonObject fields) { return V::makeObject(std::move(fields)); };
    const auto require = [](bool ok) { if (!ok) throw std::runtime_error("process exit value checkpoint failed"); };
    require(!std::filesystem::exists(root));
    aa::ProjectDocument document;
    require(static_cast<bool>(document.Create(root.wstring(), {"Process exit values", ""})));
    unsigned checks = 0;
    for (const int variant : {0, 259, -1, -2, -3, -4, -5}) {
        aa::SampleInfo info;
        require(static_cast<bool>(document.CreateSample("Exit value", info)));
        aa::SampleRecord sample;
        require(static_cast<bool>(document.ReadSample(info.sampleId, sample)));
        const auto plan = object({{"kind", text(aa::kApiFollowPlanKind)},
            {"checkpointRequired", V::makeBool(true)}, {"archiveSource", text("cooperative-pipe")},
            {"projectId", text(document.Info()->projectId)}, {"revisionId", text(info.revisionId)},
            {"snapshotId", text(info.snapshotId)}, {"revisionHash", text(sample.revisionHash)},
            {"configSemanticHash", text(sample.configSemanticHash)},
            {"sourceEpoch", text("11111111-1111-4111-8111-111111111111")},
            {"session", object({{"id", text(info.sampleId)},
                {"epoch", text("11111111-1111-4111-8111-111111111111")}})},
            {"durationMs", V::makeUInt(1000)}, {"readerPid", V::makeUInt(42)},
            {"readerCreation100ns", text("1000")}, {"sessionIdentity", text("1234")}});
        const auto exit = object({{"pid", V::makeUInt(variant == -3 ? 43 : 42)},
            {"creationFileTime", text("1000")}, {"exited", V::makeBool(variant != -4)},
            {"exitCode", variant >= 0 ? V::makeUInt(variant) :
                variant <= -3 ? V::makeUInt(259) : V::makeNull()},
            {"queryError", variant == -2 || variant == -5 ? V::makeUInt(ERROR_ACCESS_DENIED) : V::makeNull()}});
        Ksword::Evidence::JsonObject source{{"kind", text("cooperative-pipe")}, {"readerPid", V::makeUInt(42)},
            {"readerCreation100ns", text("1000")}, {"sessionIdentity", text("1234")},
            {"validatedRows", text("0")}, {"agentReportedDrops", text("0")},
            {"invalidPackets", text("0")}, {"state", text("pipe-eof")}};
        if (variant != -1) source.emplace_back("processExit", exit); // 原旧档缺字段保持null。
        const auto end = object({{"kind", text(aa::kApiFollowEndKind)},
            {"stopReason", text("target-exited")}, {"source", object(std::move(source))}});
        const auto planJson = Ksword::Evidence::WriteJson(plan);
        const auto endJson = Ksword::Evidence::WriteJson(end);
        const ar::RawEvidenceInput records[]{{planJson, {}}, {endJson, {}}};
        aa::ProjectApiCheckpoint checkpoint;
        ar::RawEvidenceReceipt receipt;
        const auto committed = aa::CommitApiCheckpoint(document, info.sampleId, records, checkpoint, receipt);
        if (variant <= -3) {
            require(!committed); // 错PID、未signaled携码或码/错误同时存在必须失败关闭。
        } else {
            require(static_cast<bool>(committed));
            aa::ProjectApiCheckpoint readback;
            require(static_cast<bool>(aa::ReadApiCheckpoint(document, info.sampleId, 1, nullptr, readback)));
            require(Ksword::Evidence::WriteJson(readback.processExit) ==
                (variant == -1 ? "null" : Ksword::Evidence::WriteJson(exit)));
        }
        ++checks;
        std::cout << "PASS process-exit-value " << variant << '\n';
    }
    std::cout << "PROCESS_EXIT_VALUES_ONLY checks=" << checks << '\n';
    return 0;
}

// 只调用正式transport读写/校验；不复制Agent线程准入或启动原ETW套件。
int VerifyThreadScopeProtocolOnly() {
    using namespace ks::winapi_monitor;
    auto mapping = std::make_unique<MonitorThreadScopeMapping>();
    auto value = std::make_unique<MonitorThreadScopeSnapshot>();
    auto read = std::make_unique<MonitorThreadScopeSnapshot>();
    unsigned checks = 0;
    const auto check = [&](bool ok, const char* name) {
        if (!ok) throw std::runtime_error(name);
        std::cout << "PASS: " << name << '\n'; ++checks;
    };
    value->pid = 4201; value->processCreation = 1000; value->revision = 1; value->valid = 1;
    wcscpy_s(value->session, L"thread-scope-protocol-only");
    WriteMonitorThreadScope(mapping.get(), *value);
    check(ReadMonitorThreadScope(mapping.get(), *read) &&
        ValidMonitorThreadScope(*read, 4201, 1000, L"thread-scope-protocol-only") &&
        !read->wholeProcess && !read->includedCount, "empty scope stays empty in coherent transport");
    value->revision = 2; value->includedCount = 1; value->included[0] = {81, 0, 2000};
    WriteMonitorThreadScope(mapping.get(), *value);
    check(ReadMonitorThreadScope(mapping.get(), *read) && read->revision == 2 &&
        read->includedCount == 1 && read->included[0].tid == 81 && read->included[0].creation == 2000,
        "new revision preserves strong thread tuple");
    check(!ValidMonitorThreadScope(*read, 4201, 1001, L"thread-scope-protocol-only"), "wrong process creation rejected");
    check(!ValidMonitorThreadScope(*read, 4202, 1000, L"thread-scope-protocol-only"), "wrong process ID rejected");
    check(!ValidMonitorThreadScope(*read, 4201, 1000, L"other-session"), "wrong session rejected");
    value->revision = 3; value->excludedCount = 1; value->excluded[0] = {81, 0, 2000};
    WriteMonitorThreadScope(mapping.get(), *value);
    check(ReadMonitorThreadScope(mapping.get(), *read) && read->revision == 3 &&
        read->includedCount == 1 && read->excludedCount == 1 && read->excluded[0].creation == 2000,
        "exclusion transported intact without testing a copied Agent decision");
    InterlockedIncrement(&mapping->sequence);
    check(!ReadMonitorThreadScope(mapping.get(), *read), "writer in progress rejected without stale allow");
    InterlockedIncrement(&mapping->sequence);
    value->valid = 0;
    WriteMonitorThreadScope(mapping.get(), *value);
    check(ReadMonitorThreadScope(mapping.get(), *read) &&
        !ValidMonitorThreadScope(*read, 4201, 1000, L"thread-scope-protocol-only"), "invalidated publication rejected");
    std::cout << "PASS: thread-scope-only " << checks << " production transport checks; Agent decisions require live evidence\n";
    return 0;
}

// 只核新的原模板身份读取；合成载荷不触发ETW、目标进程或旧套件。
int VerifyCapturedProcessStartIdentityOnly() {
    using namespace ks::r3::monitor;
    EtwRecordReplay replay;
    replay.headerMetadataComplete = replay.payloadComplete = replay.layoutKnown = true;
    auto& raw = replay.raw;
    raw.provider = kKernelProcessProviderGuid;
    raw.descriptor.id = 1;
    raw.headerPid = 999; // 故意不同于载荷PID，不能把来源报头当成新进程身份。
    raw.sourceEpoch = "11111111-1111-4111-8111-111111111111";
    raw.sourceFileTime100ns = 134408160000000019ULL;
    raw.originalPayloadBytes = 12;
    raw.payloadPrefix.resize(12);
    const auto write = [&](std::size_t offset, unsigned bytes, std::uint64_t value) {
        for (unsigned index = 0; index < bytes; ++index)
            raw.payloadPrefix[offset + index] = static_cast<std::uint8_t>(value >> (index * 8));
    };
    constexpr std::uint64_t creation = 134408160000000007ULL;
    write(0, 4, 42);
    write(4, 8, creation); // 末位100ns不能在显示时间转换中丢失。
    constexpr auto table = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray);
    constexpr auto names = table + 2 * sizeof(EVENT_PROPERTY_INFO);
    constexpr wchar_t first[] = L"ProcessID", second[] = L"CreateTime";
    raw.tdhSchema.resize(names + sizeof(first) + sizeof(second));
    TRACE_EVENT_INFO info{};
    info.ProviderGuid = raw.provider;
    info.EventDescriptor.Id = 1;
    info.DecodingSource = DecodingSourceXMLFile;
    info.PropertyCount = info.TopLevelPropertyCount = 2;
    std::memcpy(raw.tdhSchema.data(), &info, sizeof(info));
    EVENT_PROPERTY_INFO pid{}, time{};
    pid.NameOffset = static_cast<ULONG>(names);
    time.NameOffset = static_cast<ULONG>(names + sizeof(first));
    pid.count = time.count = 1;
    pid.nonStructType.InType = TDH_INTYPE_UINT32;
    time.nonStructType.InType = TDH_INTYPE_FILETIME;
    std::memcpy(raw.tdhSchema.data() + table, &pid, sizeof(pid));
    std::memcpy(raw.tdhSchema.data() + table + sizeof(pid), &time, sizeof(time));
    std::memcpy(raw.tdhSchema.data() + names, first, sizeof(first));
    std::memcpy(raw.tdhSchema.data() + names + sizeof(first), second, sizeof(second));
    raw.tdhSchemaStatus = ERROR_SUCCESS;
    const auto identity = ReadCapturedEtwProcessStartIdentity(replay);
    if (!identity || identity->processId != 42 || identity->creationFileTime100ns != creation ||
        identity->sourceEpoch != raw.sourceEpoch || identity->eventFileTime100ns != raw.sourceFileTime100ns) return 1;
    raw.tdhSchemaStatus.reset();
    if (ReadCapturedEtwProcessStartIdentity(replay)) return 1;
    raw.tdhSchemaStatus = ERROR_SUCCESS;
    raw.payloadPrefix.pop_back();
    if (ReadCapturedEtwProcessStartIdentity(replay)) return 1;
    raw.payloadPrefix.push_back(static_cast<std::uint8_t>(creation >> 56));
    time.nonStructType.InType = TDH_INTYPE_UINT64; // 无FILETIME语义的整数不能当创建时间。
    std::memcpy(raw.tdhSchema.data() + table + sizeof(pid), &time, sizeof(time));
    if (ReadCapturedEtwProcessStartIdentity(replay)) return 1;
    time.nonStructType.InType = TDH_INTYPE_FILETIME;
    std::memcpy(raw.tdhSchema.data() + table + sizeof(pid), &time, sizeof(time));
    raw.descriptor.version = 1;
    if (ReadCapturedEtwProcessStartIdentity(replay)) return 1;
    std::cout << "PASS: captured-process-start-identity-only (5 checks; synthetic values, no capture)\n";
    return 0;
}

// 仅组装已证v3前缀的合成归档值；返回Replay供共同生产decoder读取，不连接ETW或driver。
ks::r3::monitor::EtwRecordReplay CapturedProcessStartV3Fixture()
{
    using namespace ks::r3::monitor;
    EtwRecordReplay replay; // 自持有的原模板/载荷合成输入，不执行其中任何字节。
    replay.headerMetadataComplete = true;
    replay.payloadComplete = true;
    replay.layoutKnown = true;
    auto& raw = replay.raw; // 本格的事件描述、来源和完整payload。
    raw.provider = kKernelProcessProviderGuid;
    raw.descriptor.id = 1;
    raw.descriptor.version = 3;
    raw.descriptor.channel = 16;
    raw.descriptor.level = 4;
    raw.descriptor.opcode = 1;
    raw.descriptor.task = 1;
    raw.descriptor.keyword = 0x8000000000000010ULL;
    raw.headerPid = 7340; // 创建者报头与目标9892不同，防止把来源PID当目标。
    raw.sourceEpoch = "11111111-1111-4111-8111-111111111111";
    raw.sourceFileTime100ns = 134407714007460217ULL;
    raw.payloadPrefix.resize(24);
    raw.originalPayloadBytes = static_cast<std::uint16_t>(raw.payloadPrefix.size());

    // 输入字段偏移/宽度/原值，写入小端合成payload；100ns低位与序列号故意不同。
    const auto write = [&](std::size_t offset, unsigned width, std::uint64_t value) {
        for (unsigned index = 0; index < width; ++index)
        {
            raw.payloadPrefix[offset + index] = static_cast<std::uint8_t>(value >> (index * 8));
        }
    };
    write(0, 4, 9892);
    write(4, 8, 1624);
    write(12, 8, 134407714007459541ULL);
    write(20, 4, 7340);

    // 模板只保留本次需要的真实v3前四个平面字段，尾部业务字段不参与身份解析。
    constexpr std::array<std::wstring_view, 4> names{
        L"ProcessID", L"ProcessSequenceNumber", L"CreateTime", L"ParentProcessID"};
    constexpr std::array<USHORT, 4> types{
        TDH_INTYPE_UINT32, TDH_INTYPE_UINT64, TDH_INTYPE_FILETIME, TDH_INTYPE_UINT32};
    constexpr std::array<USHORT, 4> widths{4, 8, 8, 4};
    constexpr auto table = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray); // 属性表起点。
    constexpr auto namesBegin = table + names.size() * sizeof(EVENT_PROPERTY_INFO); // 完整名称存储起点。
    raw.tdhSchema.resize(namesBegin);
    TRACE_EVENT_INFO info{}; // 与同条原描述逐字段绑定的模板头。
    info.ProviderGuid = raw.provider;
    info.EventDescriptor.Id = raw.descriptor.id;
    info.EventDescriptor.Version = raw.descriptor.version;
    info.EventDescriptor.Channel = raw.descriptor.channel;
    info.EventDescriptor.Level = raw.descriptor.level;
    info.EventDescriptor.Opcode = raw.descriptor.opcode;
    info.EventDescriptor.Task = raw.descriptor.task;
    info.EventDescriptor.Keyword = raw.descriptor.keyword;
    info.DecodingSource = DecodingSourceXMLFile;
    info.PropertyCount = static_cast<ULONG>(names.size());
    info.TopLevelPropertyCount = info.PropertyCount;
    std::memcpy(raw.tdhSchema.data(), &info, sizeof(info));
    for (std::size_t index = 0; index < names.size(); ++index)
    {
        EVENT_PROPERTY_INFO property{}; // 当前字段的原名称、精确类型、单个计数与固定长度。
        property.NameOffset = static_cast<ULONG>(raw.tdhSchema.size());
        property.count = 1;
        property.length = widths[index];
        property.nonStructType.InType = types[index];
        const auto nameBytes = (names[index].size() + 1) * sizeof(wchar_t); // 包含名称终止零。
        raw.tdhSchema.resize(raw.tdhSchema.size() + nameBytes);
        std::memcpy(raw.tdhSchema.data() + property.NameOffset, names[index].data(), nameBytes);
        std::memcpy(raw.tdhSchema.data() + table + index * sizeof(property), &property, sizeof(property));
    }
    raw.tdhSchemaStatus = ERROR_SUCCESS;
    return replay;
}

// 独立v3纯值入口；每格只调用正式身份decoder，不重跑旧5项，不启动原假ETW后端。
int VerifyCapturedProcessStartIdentityV3Only()
{
    using namespace ks::r3::monitor;
    const auto base = CapturedProcessStartV3Fixture(); // 每个坏输入都从同一合法v3值独立复制。
    unsigned checks = 0; // 本次新增格数，失败仍返回非零。
    unsigned failures = 0; // 精确失败计数，不把拒绝结果转为默认成功。
    const auto check = [&](bool passed, const char* label) {
        ++checks;
        if (!passed)
        {
            ++failures;
            std::cerr << "FAIL: captured-process-start-identity-v3-only: " << label << '\n';
        }
    };
    constexpr auto table = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray); // 合成模板属性表偏移。
    // 输入被独立复制的Replay、属性索引和修改器，仅变更该属性并写回其原表位置。
    const auto editProperty = [&](EtwRecordReplay& value, std::size_t index, const auto& edit) {
        EVENT_PROPERTY_INFO property{}; // 修改前的独立属性值，避免未对齐指针写入。
        const auto offset = table + index * sizeof(property); // 当前属性的有界原表位置。
        std::memcpy(&property, value.raw.tdhSchema.data() + offset, sizeof(property));
        edit(property);
        std::memcpy(value.raw.tdhSchema.data() + offset, &property, sizeof(property));
    };
    const auto reject = [&](const char* label, const auto& edit) {
        auto value = base; // 每格保留其余完整原描述，精确证明一个拒绝边界。
        edit(value);
        check(!ReadCapturedEtwProcessStartIdentity(value), label);
    };

    // 实际v3前缀成功：必须读CreateTime@12，不能把SequenceNumber@4或创建者PID作为身份。
    const auto identity = ReadCapturedEtwProcessStartIdentity(base);
    check(identity && identity->processId == 9892 &&
        identity->creationFileTime100ns == 134407714007459541ULL &&
        identity->eventFileTime100ns == base.raw.sourceFileTime100ns &&
        identity->sourceEpoch == base.raw.sourceEpoch, "exact-v3-pid-time-and-source");
    auto implicitLengths = base; // 原TDH标量也允许length=0，由精确类型给出固定宽度。
    for (std::size_t index = 0; index < 3; ++index)
    {
        editProperty(implicitLengths, index, [](auto& property) { property.length = 0; });
    }
    const auto implicitIdentity = ReadCapturedEtwProcessStartIdentity(implicitLengths);
    check(implicitIdentity && implicitIdentity->creationFileTime100ns == 134407714007459541ULL,
        "v3-type-derived-scalar-widths");

    // 新插入字段的名称、类型、计数、长度与映射都必须精确，未知结构不能靠加8字节猜位置。
    reject("sequence-wrong-type", [&](auto& value) {
        editProperty(value, 1, [](auto& property) { property.nonStructType.InType = TDH_INTYPE_UINT32; });
    });
    reject("sequence-array", [&](auto& value) {
        editProperty(value, 1, [](auto& property) { property.count = 2; });
    });
    reject("sequence-wrong-width", [&](auto& value) {
        editProperty(value, 1, [](auto& property) { property.length = 4; });
    });
    reject("sequence-structure", [&](auto& value) {
        editProperty(value, 1, [](auto& property) { property.Flags = PropertyStruct; });
    });
    reject("sequence-map", [&](auto& value) {
        editProperty(value, 1, [](auto& property) { property.nonStructType.MapNameOffset = 2; });
    });
    reject("sequence-unknown-name", [&](auto& value) {
        editProperty(value, 1, [&](auto& property) {
            const wchar_t other = L'X'; // 原完整名称不再匹配已支持的插入字段。
            std::memcpy(value.raw.tdhSchema.data() + property.NameOffset, &other, sizeof(other));
        });
    });

    // CreateTime只有FILETIME语义才可返回；v3关键字段不能从缺失模板或短载荷中推导。
    reject("creation-integer-is-not-filetime", [&](auto& value) {
        editProperty(value, 2, [](auto& property) { property.nonStructType.InType = TDH_INTYPE_UINT64; });
    });
    reject("creation-name-out-of-range", [&](auto& value) {
        editProperty(value, 2, [&](auto& property) {
            property.NameOffset = static_cast<ULONG>(value.raw.tdhSchema.size());
        });
    });
    reject("v3-prefix-not-top-level", [&](auto& value) {
        const ULONG topLevel = 2; // 第三个身份字段不在已确认的顶层前缀中。
        std::memcpy(value.raw.tdhSchema.data() + offsetof(TRACE_EVENT_INFO, TopLevelPropertyCount),
            &topLevel, sizeof(topLevel));
    });
    reject("complete-but-too-short-v3-payload", [](auto& value) {
        value.raw.payloadPrefix.resize(19); // 声明长度也同步变短，仍必须拒绝未完整的CreateTime。
        value.raw.originalPayloadBytes = 19;
    });
    reject("truncated-v3-payload", [](auto& value) {
        value.raw.payloadPrefix.pop_back(); // 不改原始长度，完整性不成立。
    });
    reject("zero-creation-with-nonzero-sequence", [](auto& value) {
        for (std::size_t index = 12; index < 20; ++index)
        {
            value.raw.payloadPrefix[index] = 0;
        }
    });

    // 同名身份字段一律拒绝，不能取第一份来掩盖其它平面/嵌套属性的歧义。
    for (std::size_t identityIndex = 0; identityIndex < 3; ++identityIndex)
    {
        reject("duplicate-identity-or-sequence-name", [&](auto& value) {
            EVENT_PROPERTY_INFO original{}; // 被复制名称的真实属性描述。
            std::memcpy(&original, value.raw.tdhSchema.data() + table + identityIndex * sizeof(original), sizeof(original));
            editProperty(value, 3, [&](auto& property) { property.NameOffset = original.NameOffset; });
        });
    }
    reject("descriptor-mismatch", [](auto& value) {
        value.raw.descriptor.opcode = 2; // 冻结模板仍为原opcode，不能换成另一条描述。
    });
    reject("unknown-version-with-v3-prefix", [](auto& value) {
        value.raw.descriptor.version = 4;
        value.raw.tdhSchema[offsetof(TRACE_EVENT_INFO, EventDescriptor) + offsetof(EVENT_DESCRIPTOR, Version)] = 4;
    });
    reject("v3-with-legacy-prefix", [&](auto& value) {
        EVENT_PROPERTY_INFO time{}; // 即使第二字段改成合法FILETIME，也不能冒充已证v3的序列号字段。
        std::memcpy(&time, value.raw.tdhSchema.data() + table + 2 * sizeof(time), sizeof(time));
        std::memcpy(value.raw.tdhSchema.data() + table + sizeof(time), &time, sizeof(time));
    });
    std::cout << (failures ? "FAIL: " : "PASS: ") << "captured-process-start-identity-v3-only ("
        << checks << " checks; synthetic values, no capture)\n";
    return failures ? 1 : 0;
}

// 原controller/source配原假后端，验证实际调用参数和排队先后；不调用Windows ETW。
static int VerifyKernelSyscallProfileOnly()
{
    using namespace ks::r3::monitor;
    if (const auto result = RunKernelSyscallProfileValuesOnly()) return result;
    Reset();
    backend.observeProcess = false;
    backend.enableError = ERROR_ACCESS_DENIED; // system类别不应走EnableTraceEx2。
    PassiveEtwOptions options;
    ConfigureKernelSyscallEtwProfile(options);
    options.maxQueuedRecords = 1;
    options.acceptRecord = [](const EVENT_RECORD&) { return false; }; // 不可用显示谓词删支持事件。
    PassiveEtwSource source;
    assert(source.start(options));
    WaitConsumer();
    {
        const std::lock_guard lock(backend.mutex);
        assert(backend.starts == 1 && backend.enableCalls == 0 && backend.startFlags == kKernelSyscallEnableFlags &&
            (backend.startMode & EVENT_TRACE_SYSTEM_LOGGER_MODE) && backend.clientContext == 1 &&
            (backend.consumerMode & PROCESS_TRACE_MODE_RAW_TIMESTAMP) && !IsEqualGUID(backend.sessionGuid, GUID{}));
    }
    PEVENT_RECORD_CALLBACK callback = nullptr;
    EVENT_RECORD event{};
    {
        const std::lock_guard lock(backend.mutex);
        callback = backend.eventCallback;
        event.UserContext = backend.eventContext;
    }
    assert(callback && event.UserContext);
    std::array<std::uint8_t, 24> bytes{};
    event.EventHeader.ProviderId = kSystemThreadGuid;
    event.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER | EVENT_HEADER_FLAG_PROCESSOR_INDEX;
    event.EventHeader.ProcessId = 4; // 报告者绝非被观察目标，不据此删除。
    event.EventHeader.EventDescriptor.Opcode = 36;
    event.EventHeader.EventDescriptor.Version = 255;
    event.EventHeader.TimeStamp.QuadPart = 1000;
    event.BufferContext.ProcessorIndex = 513;
    event.BufferContext.LoggerId = 77;
    event.UserData = bytes.data();
    event.UserDataLength = static_cast<USHORT>(bytes.size());
    callback(&event);
    event.EventHeader.ProviderId = kSystemProcessGuid;
    event.EventHeader.EventDescriptor.Opcode = 1;
    event.EventHeader.TimeStamp.QuadPart = 900; // 更早来源时间，队列满：不能排序后掩盖丢失。
    callback(&event);
    auto first = source.drain(1);
    assert(first.size() == 1 && first.front().bufferContext && first.front().bufferContext->processorData == 513 &&
        first.front().captureContext && first.front().captureContext->sourceSequence == 1 &&
        first.front().captureContext->sourceTimestamp == 1000 && first.front().captureContext->queueDroppedBefore == 0);
    event.EventHeader.ProviderId = kSystemPerfInfoGuid;
    event.EventHeader.EventDescriptor.Opcode = 51;
    event.EventHeader.TimeStamp.QuadPart = 950;
    event.UserDataLength = 8;
    callback(&event);
    auto third = source.drain(1);
    assert(third.size() == 1 && third.front().captureContext && third.front().captureContext->sourceSequence == 3 &&
        third.front().captureContext->queueDroppedBefore == 1 && third.front().captureContext->sourceTimestamp == 950 &&
        third.front().sourceEpoch == first.front().sourceEpoch && !third.front().sourceEpoch.empty());
    auto status = source.status();
    assert(status.enqueued == 2 && status.queueDropped == 1 && status.systemSupportReceived == 3 &&
        status.headerFiltered == 0 && status.preFiltered == 0 && status.headerPidFilters.empty());
    assert(source.stop());
    status = source.status();
    assert(status.native.providers.size() == 3 && status.native.providers.front().systemEnableFlags &&
        status.native.profile == EtwTraceProfile::KernelSyscallV1 && status.native.statisticsKnown);
    Reset();
    options.headerPid = 42;
    PassiveEtwSource invalid;
    assert(!invalid.start(options) && invalid.status().inputError == ERROR_INVALID_PARAMETER && backend.starts == 1);
    std::cout << "kernel-syscall-profile source=fake-only checks=8 failed=0; no native capture\n";
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--process-mitigation-archive-only") {
        if (argc != 2) {
            std::cerr << "usage: --process-mitigation-archive-only\n";
            return 2;
        }
        try {
            std::wstring executable(32768, L'\0');
            const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
            if (!length || length >= executable.size()) throw std::runtime_error("fixture executable path unavailable");
            executable.resize(length);
            const auto directory = std::filesystem::path(executable).parent_path() / L"ProcessMitigationArchiveValidation";
            return RunProcessMitigationArchiveFixture(directory, std::cout);
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--cli-archive-read-reuse-only") {
        if (argc != 3) {
            std::cerr << "usage: --cli-archive-read-reuse-only OUTPUT\n";
            return 2;
        }
        return Ksword::Validation::RunCliArchiveReadReuseTests(std::filesystem::path(argv[2]), std::cout);
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--archive-sample-read-only") {
        if (argc != 3) {
            std::cerr << "usage: --archive-sample-read-only OUTPUT\n";
            return 2;
        }
        return Ksword::Validation::RunArchiveSampleReadTests(std::filesystem::path(argv[2]), std::cout);
    }
    // 仅本批纯文件归档差额，先于旧套件及假后端初始化返回；错参数也不落入旧组。
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--etw-append-single-read-only") {
        if (argc != 3) {
            std::cerr << "usage: --etw-append-single-read-only OUTPUT\n";
            return 2;
        }
        return Ksword::Validation::RunEtwAppendSingleReadTests(std::filesystem::path(argv[2]), std::cout);
    }
    // 仅新增调用点候选的合成归档与正式规则消费，不进入旧ETW组或启动采集。
    if (argc == 4 && std::wstring_view(argv[1]) == L"--api-caller-anomaly-only") {
        try {
            return RunApiCallerAnomalyDelta(std::filesystem::path(argv[2]), std::filesystem::path(argv[3]));
        } catch (const std::exception& error) {
            std::cerr << "FAIL: api-caller-anomaly-only: " << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 2 && std::wstring_view(argv[1]) == L"--etw-local-drop-reasons-only")
        return Ksword::Validation::RunEtwLocalDropReasonTests(std::cout);
    if (argc == 2 && (std::wstring_view(argv[1]) == L"--etw-drain-scheduling-only" ||
        std::wstring_view(argv[1]) == L"--etw-stop-refill-only")) {
        Reset();
        backend.observeProcess = false;
        const auto run = std::wstring_view(argv[1]) == L"--etw-stop-refill-only" ?
            Ksword::Validation::RunEtwStopRefillTests : Ksword::Validation::RunEtwDrainSchedulingTests;
        return run(std::cout,
            [](EVENT_RECORD& event) {
                PEVENT_RECORD_CALLBACK callback = nullptr;
                {
                    const std::lock_guard lock(backend.mutex);
                    callback = backend.eventCallback;
                    event.UserContext = backend.eventContext;
                }
                assert(callback && event.UserContext);
                callback(&event);
            }, [] { WaitConsumer(); }, [](std::function<void()> tail) {
                const std::lock_guard lock(backend.mutex);
                backend.deliverTail = static_cast<bool>(tail);
                backend.tailDelivery = std::move(tail);
            });
    }
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-lifecycle-only")
        return Ksword::Validation::RunKernelLifecycleDecodeTests(std::cout);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-archive-throughput-only")
        return RunEtwArchiveThroughputFixture();
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-cswitch-v4-only")
        return Ksword::Validation::RunKernelEventFactsCSwitchV4Tests(std::cout);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-attribution-archive-only")
        return Ksword::Validation::RunKernelAttributionArchiveTests(std::cout);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-attribution-only")
        return Ksword::Validation::RunKernelAttributionTests(std::cout);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-event-facts-only")
        return Ksword::Validation::RunKernelEventFactsTests(std::cout);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--kernel-syscall-profile-only")
        return VerifyKernelSyscallProfileOnly();
    // 新v3单独入口在旧后端初始化前返回，不连跑原5项或其它已过套件。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--captured-process-start-identity-v3-only")
        return VerifyCapturedProcessStartIdentityV3Only();
    if (argc == 2 && std::wstring_view(argv[1]) == L"--captured-process-start-identity-only")
        return VerifyCapturedProcessStartIdentityOnly();
    if (argc == 2 && std::wstring_view(argv[1]) == L"--thread-scope-only")
        return VerifyThreadScopeProtocolOnly();
    // 只复用假后端回调指针注入三条合成记录，不进入旧ETW/CLI套件或真实采集。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--passive-predicate-concurrency-only")
    {
        Reset();
        backend.observeProcess = false; // 本用例的记录顺序由现有回调入口显式控制。
        return Ksword::Validation::RunPassivePredicateConcurrencyTests(std::cout, kProvider,
            [](EVENT_RECORD& event) {
                PEVENT_RECORD_CALLBACK callback = nullptr; // 复制已有假consumer回调，不持后端锁调用。
                {
                    const std::lock_guard lock(backend.mutex);
                    callback = backend.eventCallback;
                    event.UserContext = backend.eventContext;
                }
                assert(callback && event.UserContext);
                callback(&event);
            });
    }
    // 仅检查自身真实重复句柄，独立返回，不创建目标或运行原名称/ETW套件。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--created-image-handles-only")
    {
        return Ksword::Validation::RunCreatedImageHandleTests(std::cout);
    }
    // ETW名称入口最先返回；只调用六项纯值断言，不进入其它名称或控制器套件。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--etw-names-only")
    {
        return Ksword::Validation::RunEtwCapturedProcessNameTests(std::cout);
    }
    // 原23项名称入口同样提前返回；只读合成值，不启动ETW控制器、目标或产品。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--names-only")
    {
        return VerifyCapturedProcessNamesOnly();
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--process-exit-values-only")
        return ProcessExitValuesOnly(argv[2]);
    // 专用纯值入口必须先返回，不构造下方ETW控制器或进入原CLI目录测试。
    if (argc == 2 && std::wstring_view(argv[1]) == L"--target-scope-only")
    {
        return VerifyTargetScopeOnly();
    }
    using namespace ks::r3::monitor;
    {
        EtwSessionController idle;
        assert(idle.stopChecked() && !idle.evidence().consumerJoined);
    }
    {
        // Begin with both native resources live, then fail each retirement API once.
        EtwSessionController controller;
        assert(controller.start(Filter()));
        WaitConsumer();
        const auto name = controller.evidence().sessionName;
        { std::lock_guard lock(backend.mutex); backend.failStop = 1; backend.failClose = 1; }
        assert(!controller.stopChecked());
        const auto pending = controller.evidence();
        assert(controller.cleanupPending() && !pending.sessionStopped && !pending.processCompleted && !pending.consumerJoined);
        assert(pending.sessionName == name && pending.stopStatuses == std::vector<ULONG>{ERROR_ACCESS_DENIED});
        assert(pending.closeAttempted && pending.closeStatus == ERROR_GEN_FAILURE);
        {
            std::lock_guard lock(backend.mutex);
            assert(backend.session && backend.consumer && backend.identity == name);
            assert(backend.stopCalls == 1 && backend.closeCalls == 1);
        }
        assert(controller.stopChecked());
        const auto retired = controller.evidence();
        assert(!controller.cleanupPending() && retired.sessionStopped && retired.processCompleted && retired.consumerJoined);
        assert(retired.sessionName == name && retired.closeStatus == ERROR_SUCCESS);
        assert((retired.stopStatuses == std::vector<ULONG>{ERROR_ACCESS_DENIED, ERROR_SUCCESS}));
        {
            std::lock_guard lock(backend.mutex);
            assert(!backend.session && !backend.consumer && backend.identity == name);
            assert(backend.stopCalls == 2 && backend.closeCalls == 2);
        }
    }
    Reset();
    for (const ULONG openError : {ERROR_SUCCESS, ERROR_INVALID_PARAMETER}) {
        // Hold the native open call before publishing its result. Request stop
        // and release it only after the controller has published stop intent.
        EtwSessionController controller;
        {
            std::lock_guard lock(backend.mutex);
            backend.holdOpen = true;
            backend.openError = openError;
        }
        assert(controller.start(Filter()));
        Eventually([] { std::lock_guard lock(backend.mutex); return backend.openEntered; });
        bool stopped = false;
        std::thread stopper([&] { stopped = controller.stopChecked(); });
        Eventually([&] { return !controller.running(); });
        {
            std::lock_guard lock(backend.mutex);
            assert(backend.stopCalls == 0);
            backend.holdOpen = false;
            backend.changed.notify_all();
        }
        stopper.join();
        const auto receipt = controller.evidence();
        assert(stopped && receipt.sessionStopped && receipt.openAttempted && receipt.openStatus == openError);
        assert(!receipt.processAttempted && !receipt.processCompleted && receipt.consumerJoined);
        assert(receipt.startupAbort == (openError == ERROR_SUCCESS ?
            EtwStartupAbort::BeforeProcessTrace : EtwStartupAbort::None));
        { std::lock_guard lock(backend.mutex); assert(!backend.entered); }
        Reset();
    }
    for (const ULONG result : {ERROR_INVALID_PARAMETER, ERROR_CANCELLED}) {
        PassiveEtwSource source;
        PassiveEtwOptions options;
        options.provider = kProvider;
        assert(source.start(options));
        WaitConsumer();
        { std::lock_guard lock(backend.mutex); backend.processError = result; }
        assert(source.stop());
        const auto terminal = source.status();
        assert(terminal.state == PassiveEtwState::Failed && terminal.native.sessionStopped);
        assert(terminal.native.processCompleted && terminal.native.processStatus == result);
        assert(terminal.native.startupAbort == EtwStartupAbort::None);
        Reset();
    }
    for (const bool observed : {true, false}) {
        PassiveEtwSource source;
        PassiveEtwOptions options;
        options.provider = kProvider;
        {
            std::lock_guard lock(backend.mutex);
            backend.processError = ERROR_SUCCESS;
            backend.observeProcess = observed;
        }
        assert(source.start(options));
        WaitConsumer();
        assert(source.stop());
        const auto terminal = source.status();
        assert(terminal.state == (observed ? PassiveEtwState::Stopped : PassiveEtwState::Failed));
        assert(terminal.native.sessionStopped && terminal.native.receivedEvents == (observed ? 1U : 0U));
        assert(terminal.native.processCompleted && terminal.native.processStatus == ERROR_SUCCESS);
        assert(terminal.native.statisticsKnown && terminal.native.tailDeliveryUnconfirmed == !observed);
        Reset();
    }
    {
        // STOP 已生效，但属性未完整回读。让消费者正常排空，并阻止重复 STOP。
        PassiveEtwSource source; // 使用实际产品的队列与原生清退代码。
        PassiveEtwOptions options; // 冻结本次自有 provider 的采集范围。
        options.provider = kProvider;
        {
            const std::lock_guard lock(backend.mutex); // 启动前冻结本例的替身行为。
            backend.stopResult = ERROR_MORE_DATA;
            backend.processError = ERROR_SUCCESS;
            backend.deliverTail = true;
        }
        assert(source.start(options));
        WaitConsumer();
        assert(source.status().queued == 0);
        assert(source.stop());
        const auto terminal = source.status(); // 清退完成后采样者可读取尾部和未知丢失状态。
        assert(terminal.state == PassiveEtwState::Stopped && terminal.native.sessionStopped);
        assert(terminal.native.consumerJoined && !terminal.native.tailDeliveryUnconfirmed);
        assert(terminal.native.stopStatuses == std::vector<ULONG>{ERROR_MORE_DATA});
        assert(!terminal.native.statisticsKnown && terminal.native.eventsLost == 0 &&
            terminal.native.logBuffersLost == 0 && terminal.native.realTimeBuffersLost == 0);
        assert(terminal.native.receivedEvents == 2 && terminal.providerEvents == 1 && terminal.enqueued == 1);
        const auto tail = source.drain(1); // 最后一次缓冲区交付被真实入队，仍可在 STOP 后取出。
        assert(terminal.queued == 1 && tail.size() == 1 && tail.front().descriptor.id == 69);
        assert(source.stop()); // 相同所有者重复停止不得再接触已经清退的 logger。
        const std::lock_guard lock(backend.mutex);
        assert(!backend.session && !backend.consumer && backend.stopCalls == 1 && backend.closeCalls == 1);
    }
    Reset();
    {
        // Close can be accepted before the logger is stopped. A clean retry
        // and ProcessTrace=0 still cannot establish complete tail delivery.
        PassiveEtwSource source;
        PassiveEtwOptions options;
        options.provider = kProvider;
        assert(source.start(options));
        WaitConsumer();
        {
            std::lock_guard lock(backend.mutex);
            backend.failStop = 1;
            backend.processError = ERROR_SUCCESS;
            backend.closeResult = ERROR_CTX_CLOSE_PENDING;
        }
        assert(source.stop());
        const auto terminal = source.status();
        assert(terminal.state == PassiveEtwState::Failed && terminal.native.sessionStopped);
        assert(terminal.native.processCompleted && terminal.native.processStatus == ERROR_SUCCESS);
        assert(terminal.native.closeStatus == ERROR_CTX_CLOSE_PENDING && terminal.native.statisticsKnown);
        assert(terminal.native.tailDeliveryUnconfirmed);
    }
    Reset();
    {
        EtwSessionController controller;
        assert(controller.start(Filter()));
        WaitConsumer();
        unsigned before = 0;
        { std::lock_guard lock(backend.mutex); backend.failStop = 8; before = backend.starts; }
        assert(!controller.stopChecked());
        assert(!controller.evidence().sessionStopped && controller.cleanupPending());
        assert(!controller.start(Filter()));
        { std::lock_guard lock(backend.mutex); assert(backend.starts == before && backend.session); backend.failStop = 0; }
        assert(controller.stopChecked());
        assert(controller.evidence().sessionStopped && !controller.cleanupPending());
    }
    Reset();
    {
        // STOP succeeds but both final consumer-close attempts fail. The old
        // sessionStopped-only completion predicate must not report readiness.
        EtwSessionController controller;
        assert(controller.start(Filter()));
        WaitConsumer();
        { std::lock_guard lock(backend.mutex); backend.failClose = 2; }
        assert(!controller.stopChecked());
        assert(controller.evidence().sessionStopped && controller.evidence().closeStatus == ERROR_GEN_FAILURE && controller.cleanupPending());
        assert(controller.stopChecked());
    }
    Reset();
    {
        auto controller = std::make_shared<EtwSessionController>();
        const std::weak_ptr<EtwSessionController> weak = controller;
        assert(controller->start(Filter()));
        WaitConsumer();
        { std::lock_guard lock(backend.mutex); backend.failStop = 1; backend.failClose = 1; }
        Ksword::Ui::BackgroundWorkRegistry registry;
        registry.beginClosing();
        auto cleanup = registry.retire([controller] { return controller->stopChecked(); });
        controller.reset();
        Eventually([&] { return cleanup->failure() == Ksword::Ui::BackgroundWorkRegistry::Failure::Operation; });
        registry.cancelClosing();
        assert(!weak.expired() && registry.pending() == 1);
        { std::lock_guard lock(backend.mutex); assert(backend.session && backend.consumer); }
        registry.retry(true);
        Eventually([&] { return cleanup->complete(); });
        assert(weak.expired() && registry.pending() == 0);
    }
    Reset();
    {
        EtwSessionController controller;
        assert(controller.start(Filter()));
        WaitConsumer();
        { std::lock_guard lock(backend.mutex); backend.failStop = 8; backend.endConsumer = true; backend.processError = ERROR_INVALID_PARAMETER; backend.changed.notify_all(); }
        Eventually([&] { return !controller.running(); });
        const auto failed = controller.evidence();
        assert(failed.processCompleted && failed.processStatus == ERROR_INVALID_PARAMETER);
        assert(failed.startupAbort == EtwStartupAbort::None && failed.tailDeliveryUnconfirmed);
        assert(!controller.stopChecked());
        { std::lock_guard lock(backend.mutex); backend.failStop = 0; }
        assert(controller.stopChecked());
    }
    Reset();
    {
        EtwSessionController controller;
        { std::lock_guard lock(backend.mutex); backend.enableError = ERROR_NOT_SUPPORTED; backend.failStop = 2; }
        assert(!controller.start(Filter()));
        assert(controller.evidence().startSucceeded && !controller.evidence().sessionStopped);
        assert(controller.stopChecked());
    }
    Reset();
    std::cout << "PASS: fast stop, native status, tail coverage, STOP+Close ownership and retry, natural exit, provider compensation\n";
    if (argc == 2) {
        const std::filesystem::path output(argv[1]);
        VerifyCliRetirement(output / L"full-ledger");
        Reset();
        VerifyCliRetirement(output / L"eof", "eof");
        Reset();
        VerifyCliRetirement(output / L"shutdown", "shutdown");
        Reset();
        std::cout << "PASS: CLI full ledger stop and retry, pending EOF and shutdown\n";
    }
}
