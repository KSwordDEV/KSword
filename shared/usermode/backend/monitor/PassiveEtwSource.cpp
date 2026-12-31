#include "PassiveEtwSource.h"
#include "PassiveEtwDrainBudget.h"

#include <objbase.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <limits>
#include <type_traits>
#include <utility>

#pragma comment(lib, "Ole32.lib")

namespace ks::r3::monitor {
namespace {

constexpr std::uint16_t kRead = 15;                  // Kernel-File Read。
constexpr std::uint16_t kWrite = 16;                 // Kernel-File Write。
constexpr std::uint16_t kOperationEnd = 24;          // Kernel-File OperationEnd。
constexpr std::size_t kExtendedItemsToScan = 32;     // 仅检查前 32 个扩展项的关联活动。

// 把原生 GUID 转为规范的小写形式，失败返回空字符串。
std::string CanonicalGuid(const GUID& guid)
{
    const auto guidText = GuidToString(guid); // 共享格式化入口返回大写带括号的 GUID。
    if (guidText.size() != 38) {
        return {};
    }
    std::string value; // 归档使用的小写无括号表示。
    value.reserve(36);
    for (std::size_t i = 1; i + 1 < guidText.size(); ++i) {
        const auto ch = guidText[i]; // GUID 字符在 ASCII 范围内无损转换。
        value.push_back(static_cast<char>(ch >= L'A' && ch <= L'F' ? ch + (L'a' - L'A') : ch));
    }
    return value;
}

// 创建本端实际拥有的新来源代次。失败返回空串。
std::string NewEpoch()
{
    GUID guid{}; // 新生成的代次身份。
    return SUCCEEDED(CoCreateGuid(&guid)) ? CanonicalGuid(guid) : std::string{};
}

// 只按原生 Enable 状态判定不可用。启用成功而零事件时仍保留未知生产者状态。
PassiveEtwState EnableFailure(ULONG status)
{
    if (status == ERROR_ACCESS_DENIED) {
        return PassiveEtwState::AccessDenied;
    }
    if (status == ERROR_WMI_GUID_NOT_FOUND || status == ERROR_NOT_FOUND ||
        status == ERROR_FILE_NOT_FOUND || status == ERROR_NOT_SUPPORTED) {
        return PassiveEtwState::ProviderUnavailable;
    }
    return PassiveEtwState::Failed;
}

// 从本次源的控制阶段与原生回执计算状态。
PassiveEtwState SessionState(const EtwSessionEvidence& native, bool running, bool stopped)
{
    if (native.startStatus == ERROR_ACCESS_DENIED || native.openStatus == ERROR_ACCESS_DENIED ||
        native.processStatus == ERROR_ACCESS_DENIED) {
        return PassiveEtwState::AccessDenied;
    }
    if (native.startAttempted && !native.startSucceeded) {
        return PassiveEtwState::Failed;
    }
    const bool enabledAny = std::any_of(native.providers.begin(), native.providers.end(),
        [](const EtwProviderEvidence& provider) { return provider.status == ERROR_SUCCESS; }); // 部分失败仍排空已启用来源。
    if (!native.providers.empty() && !enabledAny) {
        return EnableFailure(native.providers.front().status);
    }
    if (native.threadStartFailed || native.callbackFailed ||
        (native.openAttempted && native.openStatus != ERROR_SUCCESS)) {
        return PassiveEtwState::Failed;
    }
    if (native.tailDeliveryUnconfirmed ||
        (native.processCompleted && native.processStatus != ERROR_SUCCESS)) {
        return PassiveEtwState::Failed;
    }
    if (stopped) {
        return PassiveEtwState::Stopped;
    }
    if (native.processCompleted || !running) {
        return PassiveEtwState::Failed;
    }
    // Running admits a producer once dispatch is committed. Native callbacks and
    // the terminal result provide the separate evidence for delivery coverage.
    return native.processAttempted ? PassiveEtwState::Running : PassiveEtwState::Starting;
}

// 已确认总长度后按小端读取无符号整数。ETW 负载不保证自然对齐。
template <typename T>
T ReadLittleEndian(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    static_assert(std::is_unsigned_v<T> && sizeof(T) <= sizeof(std::uint64_t));
    std::uint64_t value = 0; // 移位累加先在 u64 中进行。
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        value |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8);
    }
    return static_cast<T>(value);
}

// 只接受自描述头给出的明确 32/64 位。冲突或缺失时保持未知。
std::size_t PointerBytes(std::uint16_t flags)
{
    const bool bits32 = (flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0; // 生产者头部标记。
    const bool bits64 = (flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0; // 生产者头部标记。
    if (bits32 == bits64) {
        return 0;
    }
    return bits32 ? 4 : 8;
}

// 在已验证范围内读取一个指针字段，只返回数值线索，不解引用。
std::uint64_t ReadPointer(const PassiveEtwRecord& record, std::size_t offset, std::size_t pointerBytes)
{
    if (pointerBytes == 4) {
        return ReadLittleEndian<std::uint32_t>(record.payloadPrefix, offset);
    }
    return ReadLittleEndian<std::uint64_t>(record.payloadPrefix, offset);
}

// 只复制类型与长度明确的关联活动。扩展负载有单独预算，不读取未知项。
std::optional<GUID> CopyRelatedActivity(const EVENT_RECORD& record)
{
    if (!record.ExtendedData || record.ExtendedDataCount > kExtendedItemsToScan) {
        return std::nullopt;
    }
    std::optional<GUID> related; // 该条观察唯一的有效关联活动。
    for (std::size_t i = 0; i < record.ExtendedDataCount; ++i) {
        const auto& item = record.ExtendedData[i]; // 仅在回调期间借用扩展项。
        if (item.ExtType != EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID) {
            continue;
        }
        if (related || item.DataSize != sizeof(GUID) || !item.DataPtr) {
            return std::nullopt;
        }
        GUID value{}; // 关联 ID 独立于头部 ActivityId。
        std::memcpy(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(item.DataPtr)), sizeof(value));
        related = value;
    }
    return related;
}

// 对队列实际持有的独立记录计费；容量而非有效长度覆盖已分配但未使用的负载空间。
std::size_t QueuedRecordBytes(const PassiveEtwRecord& record)
{
    return sizeof(PassiveEtwRecord) + record.sourceEpoch.capacity() + 1 + record.payloadPrefix.capacity() + record.tdhSchema.capacity() +
        (record.headerProcessName ? record.headerProcessName->name.capacity() + 1 : 0);
}

} // namespace

void ConfigureKernelSyscallEtwProfile(PassiveEtwOptions& options)
{
    options.traceProfile = EtwTraceProfile::KernelSyscallV1;
    options.provider = kSystemPerfInfoGuid; // 兼容既有计划的唯一provider锚点，完整目录以下列三项为准。
    options.headerPid.reset();
    options.level = TRACE_LEVEL_VERBOSE;
    options.matchAnyKeyword = 0;
    options.providers = {{L"System-PerfInfo", kSystemPerfInfoGuid, true, TRACE_LEVEL_VERBOSE, 0},
        {L"System-Thread", kSystemThreadGuid, true, TRACE_LEVEL_VERBOSE, 0},
        {L"System-Process", kSystemProcessGuid, true, TRACE_LEVEL_VERBOSE, 0}};
    options.acceptRecord = {};
    options.acceptPayloadLayout = {};
}

bool IsKernelSyscallSupportRecord(const PassiveEtwRecord& record)
{
    return IsKernelSyscallEventCategory(record.provider, record.descriptor.opcode);
}

PassiveEtwRecord CopyPassiveEtwRecord(const EVENT_RECORD& record, std::size_t maxPayloadBytes,
    std::optional<std::uint64_t> receivedQpc, std::uint64_t qpcFrequencyHz, EtwTraceProfile profile)
{
    const auto& header = record.EventHeader; // 回调借用的头部。
    const auto& descriptor = header.EventDescriptor; // 原生描述符的原值。
    PassiveEtwRecord result; // 所有字段在返回前完成复制。
    result.provider = header.ProviderId;
    result.descriptor = {descriptor.Id, descriptor.Version, descriptor.Channel, descriptor.Level,
        descriptor.Opcode, descriptor.Task, descriptor.Keyword};
    result.headerFlags = header.Flags;
    result.headerPid = header.ProcessId;
    result.headerTid = header.ThreadId;
    result.sourceFileTime100ns = static_cast<std::uint64_t>(header.TimeStamp.QuadPart);
    Ksword::Evidence::EtwBufferContext buffer;
    static_assert(sizeof(record.BufferContext) == 4);
    std::memcpy(&buffer.processorData, &record.BufferContext, sizeof(buffer.processorData));
    buffer.loggerId = record.BufferContext.LoggerId;
    buffer.processorIndexLayout = (header.Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
    result.bufferContext = buffer;
    if (profile == EtwTraceProfile::KernelSyscallV1)
    {
        result.captureContext = Ksword::Evidence::EtwCaptureContext{0, 0, result.sourceFileTime100ns,
            qpcFrequencyHz ? std::optional{qpcFrequencyHz} : std::nullopt};
        result.sourceFileTime100ns = 0; // QPC不是FILETIME，writer将本字段写null，不伪造换算。
    }

    // 时钟、活动与扩展项均与报头 PID/TID 各自独立。
    if (receivedQpc && qpcFrequencyHz) {
        result.receivedQpc = receivedQpc;
        result.qpcFrequencyHz = qpcFrequencyHz;
    }
    result.activityId = header.ActivityId;
    result.relatedActivityId = CopyRelatedActivity(record);
    result.extendedDataCount = record.ExtendedDataCount;
    result.originalPayloadBytes = record.UserDataLength;
    result.malformedPayload = record.UserDataLength != 0 && !record.UserData;

    // 只复制回调借用字节中满足上限的前缀，空指针不参与地址运算。
    const auto count = (std::min)({maxPayloadBytes, kPassiveEtwMaxPayloadBytes,
        static_cast<std::size_t>(record.UserDataLength)}); // 实际可采字节数。
    if (count && record.UserData) {
        const auto* bytes = static_cast<const std::uint8_t*>(record.UserData); // 当前借用的负载首字节。
        result.payloadPrefix.assign(bytes, bytes + count);
    }
    return result;
}

PassiveKernelFileDecode DecodePassiveKernelFileRecord(const PassiveEtwRecord& record)
{
    PassiveKernelFileDecode decoded; // 默认只交付原始记录。
    if (!IsEqualGUID(record.provider, kKernelFileProviderGuid)) {
        return decoded;
    }
    const auto& d = record.descriptor; // 布局身份来自原生描述符，不用显示名猜测。
    if (d.id != kRead && d.id != kWrite && d.id != kOperationEnd) {
        return decoded;
    }
    const bool completion = d.id == kOperationEnd; // 完成布局与请求独立。
    const auto pointerBytes = PointerBytes(record.headerFlags); // 布局声明给出的指针宽度。
    constexpr auto incompatibleFlags = EVENT_HEADER_FLAG_CLASSIC_HEADER |
        EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY; // 排除其它 ETW 编码。
    if (!pointerBytes || (record.headerFlags & incompatibleFlags) || d.task != d.id ||
        d.channel != 16 || d.level != TRACE_LEVEL_INFORMATION || d.opcode != 0 ||
        (completion ? d.version != 0 : d.version > 1)) {
        decoded.status = PassiveEtwDecodeStatus::UnsupportedLayout;
        return decoded;
    }

    // Windows manifest 的 Read/Write v0/v1 与 OperationEnd v0 定长模板。
    const auto expected = completion ? 2 * pointerBytes + 4 :
        (d.version == 0 ? 16 + 4 * pointerBytes : 24 + 3 * pointerBytes); // 模板总负载字节数。
    if (record.malformedPayload || record.originalPayloadBytes != expected || record.payloadPrefix.size() > expected) {
        decoded.status = PassiveEtwDecodeStatus::Malformed;
        return decoded;
    }
    if (record.payloadPrefix.size() < expected) {
        decoded.status = PassiveEtwDecodeStatus::Truncated;
        return decoded;
    }

    // v0 的 ThreadId 指针字段没有线程实例证明，保留在原始负载中。
    decoded.status = PassiveEtwDecodeStatus::Decoded;
    if (completion) {
        decoded.kind = KernelFileObservationKind::OperationEnd;
        decoded.irp = ReadPointer(record, 0, pointerBytes);
        decoded.ntStatus = ReadLittleEndian<std::uint32_t>(record.payloadPrefix, 2 * pointerBytes);
        return decoded;
    }
    decoded.kind = d.id == kRead ? KernelFileObservationKind::ReadRequest : KernelFileObservationKind::WriteRequest;
    decoded.byteOffset = ReadLittleEndian<std::uint64_t>(record.payloadPrefix, 0);
    decoded.irp = ReadPointer(record, 8, pointerBytes);
    const auto fileObjectOffset = 8 + (d.version == 0 ? 2 : 1) * pointerBytes; // v0 跳过 ThreadId。
    decoded.fileObject = ReadPointer(record, fileObjectOffset, pointerBytes);
    decoded.fileKey = ReadPointer(record, fileObjectOffset + pointerBytes, pointerBytes);
    const auto afterPointers = fileObjectOffset + 2 * pointerBytes; // 后续字段均为 u32。
    if (d.version == 1) {
        decoded.issuingThreadId = ReadLittleEndian<std::uint32_t>(record.payloadPrefix, afterPointers);
    }
    decoded.requestedBytes = ReadLittleEndian<std::uint32_t>(record.payloadPrefix,
        afterPointers + (d.version == 1 ? 4 : 0));
    return decoded;
}

KernelFileProjection ProjectPassiveKernelFileRecord(const PassiveEtwRecord& record,
    const KernelFileSourceView& source, std::string_view receiveClockId)
{
    using Status = KernelFileProjectionStatus;
    if (!IsEqualGUID(record.provider, kKernelFileProviderGuid)) {
        return {Status::UnsupportedProvider, std::nullopt};
    }
    if (!record.sourceEpoch.empty() && record.sourceEpoch != source.sourceEpoch) {
        return {Status::InvalidSource, std::nullopt};
    }
    const auto decoded = DecodePassiveKernelFileRecord(record); // 可信模板或显式原始回退状态。
    switch (decoded.status) {
    case PassiveEtwDecodeStatus::Decoded: break;
    case PassiveEtwDecodeStatus::Truncated: return {Status::TruncatedPayload, std::nullopt};
    case PassiveEtwDecodeStatus::Malformed: return {Status::MalformedPayload, std::nullopt};
    default: return {Status::UnsupportedEvent, std::nullopt};
    }

    // 投影接口只借用本次记录，返回的原始及规范字段各自拥有内存。
    const auto activity = CanonicalGuid(record.activityId); // 头部活动，保留零 GUID。
    const auto related = record.relatedActivityId ? CanonicalGuid(*record.relatedActivityId) : std::string{};
    KernelFileObservationView view; // 已验证的单条记录字段视图。
    view.providerId = kKernelFileProviderId;
    view.source = source;
    view.descriptor = record.descriptor;
    view.sourceFileTime100ns = record.sourceFileTime100ns;
    view.headerPid = record.headerPid;
    view.headerTid = record.headerTid;
    view.originalPayloadBytes = record.originalPayloadBytes;
    view.payloadPrefix = record.payloadPrefix;
    view.irp = decoded.irp;
    view.fileObject = decoded.fileObject;
    view.fileKey = decoded.fileKey;
    view.byteOffset = decoded.byteOffset;
    view.requestedBytes = decoded.requestedBytes;
    view.ntStatus = decoded.ntStatus;
    view.issuingThreadId = decoded.issuingThreadId;
    view.headerFlags = record.headerFlags;
    view.extendedDataCount = record.extendedDataCount;
    view.activityId = activity;
    if (!related.empty()) {
        view.relatedActivityId = related;
    }
    if (record.receivedQpc) {
        view.receiveQpc = KernelFileReceiveQpcView{receiveClockId, *record.receivedQpc, record.qpcFrequencyHz};
    }
    return ProjectKernelFileObservation(view);
}

PassiveEtwSource::PassiveEtwSource()
{
    controller_.setNativeRecordCallback([this](const EVENT_RECORD& record) {
        accept(record);
    });
}

PassiveEtwSource::~PassiveEtwSource()
{
    releaseQueueWait(); // controller_随后先析构/join，不能等待已不存在的消费者。
}

bool PassiveEtwSource::start(const PassiveEtwOptions& options)
{
    const std::lock_guard lifecycle(lifecycleMutex_); // 本次启动独占原生会话控制。
    {
        const std::lock_guard lock(dataMutex_); // 有未提交的旧接纳记录时保留原代次。
        if (!queue_.empty() || controller_.cleanupPending() || controller_.running()) {
            return false;
        }
        counts_ = {};
        counts_.localQueueDiagnosticsKnown = true;
        counts_.native.profile = options.traceProfile;
        queuedBytes_ = 0; // 只有原队列已排空才允许新一轮启动，不跨来源继承容量账。
        nativeAttempted_ = false;
        stopRequested_ = false;
        cleanupOnly_ = false; // 同一对象合法新启动沿既有start准入，封段状态不泄漏到下一轮。
        stopInFlight_ = false;
        cleanupFailed_ = false;
        queueWaitEnabled_ = false;
        queueWaitReleased_ = false;
        stopPumpFallbackActive_ = false;

        // 输入预算为各端在调用点冻结，不允许隐式扩大采样范围。
        const bool validProviders = options.providers.empty() ? !IsEqualGUID(options.provider, GUID{}) :
            std::any_of(options.providers.begin(), options.providers.end(), [](const EtwProviderPreset& provider) {
                return provider.enabled && !IsEqualGUID(provider.providerGuid, GUID{});
            }); // 多来源必须至少有一个实际启用的Provider。
        const bool payloadRouting = std::any_of(options.providers.begin(), options.providers.end(),
            [](const auto& provider) { return provider.enabled && provider.payloadTargetRouting; });
        if (!validProviders || (options.traceProfile == EtwTraceProfile::KernelSyscallV1 && options.headerPid) ||
            (payloadRouting && !options.acceptPayloadLayout) || options.maxPayloadBytes > kPassiveEtwMaxPayloadBytes ||
            options.maxQueuedRecords == 0 || options.maxQueuedRecords > kPassiveEtwMaxQueuedRecords ||
            (options.waitForQueueSpace && (options.traceProfile != EtwTraceProfile::KernelSyscallV1 || !options.queueReady))) {
            counts_.inputError = ERROR_INVALID_PARAMETER;
            return false;
        }
        counts_.sourceEpoch = NewEpoch();
        if (counts_.sourceEpoch.empty()) {
            counts_.inputError = ERROR_GEN_FAILURE;
            return false;
        }
        LARGE_INTEGER frequency{}; // 接收时钟校准，失败时记录仍可使用 FILETIME。
        frequencyHz_ = QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0 ?
            static_cast<std::uint64_t>(frequency.QuadPart) : 0;
        options_ = options;
        queueWaitEnabled_ = options.waitForQueueSpace;
        headerPids_.clear();
        if (options_.headerPid) {
            headerPids_.insert(*options_.headerPid);
        }
        counts_.state = PassiveEtwState::Starting;
    }

    // 既有控制器管理原生 ETW 会话，逐条原生报头范围由本源记录抑制计数。
    EtwFilterState filter; // 使用同一个原生会话订阅本次冻结目录。
    filter.minimumLevel = 0;
    filter.providers = options.providers;
    if (filter.providers.empty()) {
        filter.providers.push_back({GuidToString(options.provider), options.provider, true,
            options.level, options.matchAnyKeyword});
    }
    // 单PID范围先交Windows过滤；不支持的Provider沿旧订阅回退，accept仍核对同一报头范围。
    // 显式PID0保持本端过滤，不能把它误当“未设置范围”或依赖Provider的系统进程特殊处理。
    const auto nativePids = options.headerPid && *options.headerPid != 0 ?
        std::span<const std::uint32_t>(&*options.headerPid, 1) : std::span<const std::uint32_t>{};
    {
        const std::lock_guard lock(dataMutex_); // 原生启动抛出时也必须沿同一控制器执行stop。
        nativeAttempted_ = true;
    }
    const bool started = controller_.start(filter, nativePids, options.traceProfile); // 同一控制器的显式system模式。
    const std::lock_guard lock(dataMutex_); // 将本次原生回执交给状态查询。
    cleanupFailed_ = !started && controller_.cleanupPending();
    return started;
}

bool PassiveEtwSource::appendHeaderPid(std::uint32_t pid)
{
    const std::lock_guard lifecycle(lifecycleMutex_); // 与启动/停止串行，不在来源锁内等待原生Provider更新。
    std::vector<std::uint32_t> members; // 冻结这次实际软件范围，原生最多接受Windows规定的前8个以内集合。
    {
        const std::lock_guard lock(dataMutex_); // 与报头筛选及生命周期状态发布使用同一边界。
        if (pid == 0 || !nativeAttempted_ || stopRequested_ || stopInFlight_ || cleanupFailed_ ||
            counts_.inputError != ERROR_SUCCESS) {
            return false;
        }
        const auto state = SessionState(controller_.evidence(), controller_.running(), false);
        if (state != PassiveEtwState::Starting && state != PassiveEtwState::Running) {
            return false;
        }
        // 全量来源保持全量；限定来源重复追加也需核对原生范围，不能掩盖上次更新失败。
        if (!options_.headerPid) {
            return true;
        }
        try
        {
            members.assign(headerPids_.begin(), headerPids_.end());
            if (!headerPids_.contains(pid))
            {
                members.push_back(pid); // 首次纳入才增加成员，重复恢复不制造重复PID描述符。
            }
            std::sort(members.begin(), members.end()); // 顺序固定，重复调用不因hash桶顺序触发无效更新。
            headerPids_.insert(pid);
        }
        catch (...)
        {
            return false; // 新成员分配失败不撤销原来源，也不向调用前原生接管抛异常。
        }
    }
    // 本端先允许新成员，原生扩大后才返回给接续控制器；既有PID没有收窄窗口。
    // 更新失败保留已发布的软件成员及各Provider原码，不能撤成员令已收队列与计划不一致。
    // 控制器仅在范围已真正一致时快速返回；上次部分失败会在显式重试时重用同一logger修复。
    return controller_.setHeaderPidFilter(members);
}

bool PassiveEtwSource::stop(const std::function<void()>& pump)
{
    if (!pump) releaseQueueWait(); // 无消费者的join不能等待队列腾空。
    const std::lock_guard lifecycle(lifecycleMutex_); // 与启动及重复恢复串行。
    {
        const std::lock_guard lock(dataMutex_); // 立即发布清退状态，同时允许回调排空。
        if (!nativeAttempted_) {
            return true;
        }
        stopRequested_ = true;
        stopInFlight_ = true;
    }
    bool stopped = false; // 原生STOP与消费join真正完成后的结果。
    std::exception_ptr failure; // 回调或清退异常必须在原生线程join后才向外传播。
    if (!pump)
    {
        stopped = controller_.stopChecked(); // 不需要边停边排空的旧调用保持原同步路径。
    }
    else
    {
        std::atomic_bool complete = false; // 用于唤醒原worker，绝不提前发布来源Stopped。
        std::mutex wakeMutex; // 仅等待原生清退完成，不与来源队列或项目writer共享。
        std::condition_variable wake;
        std::thread finalizer; // 仅清退阶段的一次性线程，不创建另一采集会话或写入者。
        try
        {
            finalizer = std::thread([&]
            {
                try
                {
                    stopped = controller_.stopChecked();
                }
                catch (...)
                {
                    failure = std::current_exception();
                }
                complete.store(true, std::memory_order_release);
                wake.notify_one();
            });
        }
        catch (...)
        {
            // 线程资源不足时仍执行既有清退，队列损失照实计数，不能遗留运行中的logger。
            {
                const std::lock_guard lock(dataMutex_);
                ++counts_.stopPumpFallbacks;
                stopPumpFallbackActive_ = true;
            }
            releaseQueueWait();
            try { stopped = controller_.stopChecked(); }
            catch (...) {
                const std::lock_guard lock(dataMutex_);
                stopPumpFallbackActive_ = false;
                throw;
            }
            const std::lock_guard lock(dataMutex_);
            stopPumpFallbackActive_ = false;
        }
        if (finalizer.joinable())
        {
            std::exception_ptr pumpFailure; // 与清退线程的failure独立写入，避免共享异常槽竞争。
            while (!complete.load(std::memory_order_acquire))
            {
                PassiveEtwQueueProgress beforePump;
                {
                    const std::lock_guard lock(dataMutex_);
                    beforePump = {counts_.enqueued, queue_.size()}; // 累计入队减当前队列才是真正移出数。
                }
                if (!pumpFailure)
                {
                    try
                    {
                        pump(); // 原调用线程仍是唯一队列消费者和项目writer。
                    }
                    catch (...)
                    {
                        pumpFailure = std::current_exception();
                        releaseQueueWait(); // writer已不能消费，先解除回调等待再join。
                    }
                }
                bool drainProgress = false;
                {
                    const std::lock_guard lock(dataMutex_);
                    drainProgress = PassiveEtwQueueProgress{counts_.enqueued, queue_.size()}.HasPendingDrainSince(beforePump);
                }
                if (!pumpFailure && drainProgress) continue;
                // 生产者补回同样/更多记录不抹掉排空进展；失败/未移出/已空仍有等待，不能忙轮询。
                std::unique_lock wait(wakeMutex);
                wake.wait_for(wait, std::chrono::milliseconds(5), [&]
                {
                    return complete.load(std::memory_order_acquire);
                });
            }
            finalizer.join(); // 即使消费失败，也先结束原生回调并归还线程资源。
            if (!failure)
            {
                failure = pumpFailure;
            }
        }
    }
    {
        const std::lock_guard lock(dataMutex_); // 原生清退完成后才发布来源终态。
        stopInFlight_ = false;
        cleanupFailed_ = !stopped;
    }
    if (failure)
    {
        std::rethrow_exception(failure);
    }
    return stopped;
}

// 输入无；同步等待正在执行的筛选完成，保证宿主栈销毁后不再调用它。
void PassiveEtwSource::sealCleanup() noexcept
{
    releaseQueueWait(); // 先解除持有acceptMutex_的回调，再等待借用谓词退出。
    const std::lock_guard accepting(acceptMutex_); // 等待借用谓词退出，避免清退销毁其宿主时仍在解码。
    const std::lock_guard lock(dataMutex_); // 按accept相同顺序取锁，不与drain/status形成反向等待。
    cleanupOnly_ = true;
    options_.acceptRecord = {};
    options_.acceptPayloadLayout = {};
}

std::vector<PassiveEtwRecord> PassiveEtwSource::drain(std::size_t maxRecords, std::size_t maxPayloadBytes)
{
    std::vector<PassiveEtwRecord> batch; // 返回拥有内存的队首片段。
    std::size_t count = 0; // 冻结首次取锁时的条数，不把分配期间新增事件扩大为无界排空。
    {
        const std::lock_guard lock(dataMutex_); // 只取深度，vector大块分配不占住生产者入队锁。
        count = (std::min)(maxRecords, queue_.size());
    }
    if (!count)
    {
        return batch;
    }
    batch.reserve(count);
    {
        const std::lock_guard lock(dataMutex_); // 仅在已有容量内移动完整队首记录，不分配vector存储。
        PassiveEtwDrainBudget budget(count, maxPayloadBytes); // 保留原条数/实存字节两条边界。
        while (!queue_.empty() && budget.TryConsume(queue_.front().payloadPrefix.size(), queue_.front().tdhSchema.size()))
        {
            queuedBytes_ -= QueuedRecordBytes(queue_.front()); // 在移动拥有型缓冲前扣除其原容量。
            batch.push_back(std::move(queue_.front()));
            queue_.pop_front();
        }
    }
    if (!batch.empty()) queueSpace_.notify_one(); // 移出完整记录后才允许生产者重新核算容量。
    return batch;
}

void PassiveEtwSource::releaseQueueWait() noexcept
{
    {
        const std::lock_guard lock(dataMutex_);
        if (queueWaitEnabled_) queueWaitReleased_ = true;
        queueWaitEnabled_ = false;
    }
    queueSpace_.notify_all();
}

// 输入无，返回同步队列深度；不查询控制器，不取得生命周期或原生回执锁。
std::size_t PassiveEtwSource::queuedRecords() const
{
    const std::lock_guard lock(dataMutex_); // 深度与真正入队/移出共用同一个边界。
    return queue_.size();
}

PassiveEtwStatus PassiveEtwSource::status() const
{
    const std::lock_guard lock(dataMutex_); // 同步本端计数和当前队列深度。
    auto result = counts_; // 返回给宿主的只读状态副本。
    result.queued = queue_.size();
    result.queuedBytes = queuedBytes_;
    result.headerPidFilters.assign(headerPids_.begin(), headerPids_.end());
    std::sort(result.headerPidFilters.begin(), result.headerPidFilters.end());
    if (result.inputError != ERROR_SUCCESS) {
        result.state = PassiveEtwState::Failed;
    } else if (nativeAttempted_) {
        result.native = controller_.evidence();
        if (stopInFlight_) {
            result.state = PassiveEtwState::Stopping;
        } else if (cleanupFailed_) {
            result.state = PassiveEtwState::CleanupPending;
        } else {
            result.state = SessionState(result.native, controller_.running(), stopRequested_);
        }
    }
    return result;
}

void PassiveEtwSource::accept(const EVENT_RECORD& record)
{
    LARGE_INTEGER qpc{}; // 在等待队列锁之前读取本端接收时钟。
    const bool hasQpc = QueryPerformanceCounter(&qpc) && qpc.QuadPart >= 0; // 零刻度有效。
    std::unique_lock lock(dataMutex_); // 仅检查报头、更新计数和入队时占用队列锁。
    if (cleanupOnly_) return; // 终段后只保留原来源清退，晚到记录不再触发借用规则。
    const bool subscribed = options_.providers.empty() ? IsEqualGUID(record.EventHeader.ProviderId, options_.provider) :
        std::any_of(options_.providers.begin(), options_.providers.end(), [&](const EtwProviderPreset& provider) {
            return provider.enabled && IsEqualGUID(record.EventHeader.ProviderId, provider.providerGuid);
        }); // 只接受当前原会话显式登记的Provider，不扩大至系统全局。
    if (!subscribed) {
        return;
    }
    ++counts_.providerEvents;
    const bool systemProfile = options_.traceProfile == EtwTraceProfile::KernelSyscallV1;
    const bool systemSupport = systemProfile && IsKernelSyscallEventCategory(record.EventHeader.ProviderId,
        record.EventHeader.EventDescriptor.Opcode);
    if (systemProfile && !systemSupport) {
        ++counts_.payloadUnrelatedFiltered; // 不在本profile类别内的事件，不假装来源丢包。
        return;
    }
    if (systemSupport) {
        if (counts_.systemSupportReceived == (std::numeric_limits<std::uint64_t>::max)()) {
            counts_.systemSequenceExhausted = true;
            counts_.inputError = ERROR_ARITHMETIC_OVERFLOW;
            return;
        }
        ++counts_.systemSupportReceived; // 在队列准入/丢弃之前计数，缺口和尾丢失由回执保留。
    }
    const bool payloadRouting = std::any_of(options_.providers.begin(), options_.providers.end(), [&](const auto& provider) {
        return provider.enabled && provider.payloadTargetRouting && IsEqualGUID(record.EventHeader.ProviderId, provider.providerGuid);
    });
    const bool headerAccepted = systemSupport || headerPids_.empty() || headerPids_.contains(record.EventHeader.ProcessId);
    if (!headerAccepted && !payloadRouting) {
        ++counts_.headerFiltered;
        return;
    }
    // 范围外的高频事件到此已经返回，不为它们取得前置解码保护锁。
    // 先放开队列锁再取acceptMutex_，保持与sealCleanup相同的取锁顺序。
    lock.unlock();
    const std::lock_guard accepting(acceptMutex_); // 保护冻结谓词的借用寿命，sealCleanup等待整次调用。
    lock.lock();
    if (cleanupOnly_) return; // 等待解码保护锁时可能已经封存，不再调用已解除的谓词。
    // 来源运行期间选项固定；sealCleanup也持acceptMutex_，不能在解码期间释放谓词。
    // 不持dataMutex_执行可能调用TDH的原前置规则，让归档消费者和状态读取继续排空队列。
    lock.unlock();
    const auto ticks = hasQpc ? std::optional<std::uint64_t>(static_cast<std::uint64_t>(qpc.QuadPart)) : std::nullopt;
    std::optional<PassiveEtwRecord> payloadCopy;
    bool layoutAccepted = false;
    if (payloadRouting)
    {
        payloadCopy = CopyPassiveEtwRecord(record, options_.maxPayloadBytes, ticks, frequencyHz_);
        payloadCopy->tdhSchemaStatus = FreezeEtwRecordSchema(record, payloadCopy->tdhSchema);
        const auto layout = options_.acceptPayloadLayout ? options_.acceptPayloadLayout(*payloadCopy) : PassiveEtwPayloadLayout::Unknown;
        if (layout == PassiveEtwPayloadLayout::Unrelated)
        {
            lock.lock();
            ++counts_.payloadUnrelatedFiltered;
            return;
        }
        layoutAccepted = layout == PassiveEtwPayloadLayout::Complete;
    }
    if (payloadRouting && !layoutAccepted)
    {
        lock.lock();
        ++counts_.payloadLayoutUnknown;
        lock.unlock();
    }
    if (!headerAccepted && !layoutAccepted)
    {
        lock.lock();
        ++counts_.headerFiltered; // 未知布局/schema/截断没有报头过滤例外。
        return;
    }
    const bool accepted = systemSupport || !options_.acceptRecord || options_.acceptRecord(record); // 支持事件不按报告者PID/前置显示规则删除。
    if (accepted && !payloadCopy && IsEqualGUID(record.EventHeader.ProviderId, kKernelProcessProviderGuid) &&
        record.EventHeader.EventDescriptor.Id == 1)
    {
        // 只给已准入的真实进程启动保存同条模板；不持dataMutex调用TDH，不改报头或范围准入。
        payloadCopy = CopyPassiveEtwRecord(record, options_.maxPayloadBytes, ticks, frequencyHz_);
        payloadCopy->tdhSchemaStatus = FreezeEtwRecordSchema(record, payloadCopy->tdhSchema);
    }
    lock.lock();
    if (!accepted) {
        ++counts_.preFiltered; // 用户前置拒收不是来源丢包，不对后置显示规则执行此动作。
        return;
    }
    const auto payloadBytes = record.UserData ? (std::min)(options_.maxPayloadBytes,
        static_cast<std::size_t>(record.UserDataLength)) : 0; // 入队前估算，不为已满队列分配负载。
    const auto minimumBytes = sizeof(PassiveEtwRecord) + counts_.sourceEpoch.size() + 1 + payloadBytes;
    if (!queueWaitEnabled_ && (queue_.size() >= options_.maxQueuedRecords ||
        minimumBytes > kPassiveEtwMaxQueuedPayloadBytes - queuedBytes_)) {
        counts_.RecordQueueDrop(queue_.size() >= options_.maxQueuedRecords,
            minimumBytes > kPassiveEtwMaxQueuedPayloadBytes,
            queueWaitReleased_ ? PassiveEtwQueueDropPhase::Released : PassiveEtwQueueDropPhase::NoWait,
            stopPumpFallbackActive_);
        return;
    }

    // 前次容量检查拒绝已满队列后，放开队列锁再分配载荷及来源字符串；acceptMutex_仍保护本次回调。
    const auto epochBytes = counts_.sourceEpoch.size(); // 先冻结所需字符串容量，不在锁外借用counts_内存。
    lock.unlock();
    auto copy = payloadCopy ? std::move(*payloadCopy) :
        CopyPassiveEtwRecord(record, options_.maxPayloadBytes, ticks, frequencyHz_, options_.traceProfile);
    copy.sourceEpoch.reserve(epochBytes); // 当前来源代次的分配在锁外完成，重新加锁后只复制固定UUID字节。
    lock.lock();
    copy.sourceEpoch.assign(counts_.sourceEpoch);
    if (systemSupport && copy.captureContext) {
        copy.captureContext->sourceSequence = counts_.systemSupportReceived;
        copy.captureContext->queueDroppedBefore = counts_.queueDropped;
    }
    const auto allocatedBytes = QueuedRecordBytes(copy); // 按实际分配容量核算，不能只用UserDataLength估计。
    const auto hasSpace = [&] {
        return queue_.size() < options_.maxQueuedRecords &&
            allocatedBytes <= kPassiveEtwMaxQueuedPayloadBytes - queuedBytes_;
    };
    bool waitTimedOut = false;
    if (!hasSpace() && queueWaitEnabled_ && allocatedBytes <= kPassiveEtwMaxQueuedPayloadBytes)
    {
        // 等待释放dataMutex_，原worker可继续移出；始终有限，原生缓冲丢失仍由原回执报告。
        waitTimedOut = !queueSpace_.wait_for(lock, std::chrono::milliseconds(50), [&] { return !queueWaitEnabled_ || hasSpace(); });
    }
    if (!hasSpace()) {
        counts_.RecordQueueDrop(queue_.size() >= options_.maxQueuedRecords,
            allocatedBytes > kPassiveEtwMaxQueuedPayloadBytes,
            queueWaitReleased_ ? PassiveEtwQueueDropPhase::Released :
                waitTimedOut ? PassiveEtwQueueDropPhase::TimedOut : PassiveEtwQueueDropPhase::NoWait,
            stopPumpFallbackActive_);
        return;
    }
    queue_.push_back(std::move(copy));
    queuedBytes_ += allocatedBytes; // push成功后才计费，异常不留下不存在的队列占用。
    const auto& queued = queue_.back(); // 刚迁入队列的完整证据值。
    ++counts_.enqueued;
    if (queued.malformedPayload) {
        ++counts_.malformedPayload;
    } else if (queued.payloadPrefix.size() < queued.originalPayloadBytes) {
        ++counts_.payloadTruncated;
    }
    const bool notify = queue_.size() == (std::min)(kPassiveEtwDrainNotifyRecords, options_.maxQueuedRecords);
    lock.unlock();
    if (notify && options_.queueReady) options_.queueReady(); // 不跨队列锁调用宿主，不逐事件唤醒。
}

} // namespace ks::r3::monitor
