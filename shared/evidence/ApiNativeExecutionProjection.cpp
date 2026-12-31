#include "ApiNativeExecutionProjection.h"
#include "ExceptionCallPeriod.h"
#include "NativeStackHistoricalProjection.h"
#include "../../KswordCLI/BehaviorAnalysis/Archive/SegmentInspection.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeStackInstruction.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/NativeStorePropagationHistory.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include <filesystem>
#include <algorithm>
#include <array>

namespace Ksword::BehaviorAnalysis {
// 只读适配器借用项目已固定的目录，与 API/网络检查点的访问规则一致。
struct ProjectNativeExecutionAccess {
    static const ProjectStorage::Directory* Root(const ProjectDocument& project)
    {
        return project.RootForRead(); // 仅供当前后台读取调用，不转交 UI。
    }
};
}

namespace Ksword::Evidence {

// 只读pin在原段第一次核验前取得并保留：禁止后续写入/替换，沿用该段已验证SHA。
// 每个pin只拥有一个系统句柄；store完整分析快照共享原只读正文，展示窗口不限制分析范围。
struct NativeExecutionHistoryCursor::State {
    std::string projectId, sampleId; // 已提交前缀所属项目/采样。
    std::wstring path; // 固定raw-native目录路径，与原目录pin一起核对代次。
    DWORD volume = 0, indexHigh = 0, indexLow = 0; // 原目录的真实文件身份。
    std::uint64_t ordinal = 0, sequence = 0; // 只有成功完整段才能推进。
    NativeStackHistoricalProjection stackHistory; // 各完整owner的纯回放状态。
    BehaviorAnalysis::NativeStoreHistorySnapshot storeHistory; // 同一成功前缀的不可变store分析，追加失败不改旧快照。
    BehaviorAnalysis::Detection::NativeImageWriteAssociationSnapshot imageWriteAssociationHistory; // 与store和Replay共用提交水位，失败时不推进。
    std::shared_ptr<const BehaviorAnalysis::Detection::NativeDestinationEntryHistory::State> destinationEntryHistory;
    std::shared_ptr<BehaviorAnalysis::ProjectStorage::Directory> directory; // 保留原目录链，防同路径替换后借旧pin。
    std::vector<std::shared_ptr<BehaviorAnalysis::ProjectStorage::Handle>> pins; // 封段禁止写入/删除，资源失败明确返回错误。
};

// 只允许本模块按事务读取/替换不透明state；桌面只复制caller-owned游标。
struct NativeExecutionHistoryCursorAccess {
    static std::shared_ptr<NativeExecutionHistoryCursor::State> Get(const NativeExecutionHistoryCursor& cursor)
    {
        return cursor.state_;
    }
    static void Commit(NativeExecutionHistoryCursor& cursor,
        std::shared_ptr<NativeExecutionHistoryCursor::State> state)
    {
        cursor.state_ = std::move(state);
    }
};

namespace {

// 输入真实API引用及该引用所属段的已核验摘要，输出无损坐标；缺摘要为null，sourceSequence不冒充raw序号。
JsonValue Reference(const BehaviorAnalysis::Detection::EvidenceRef& reference, std::string_view sha256)
{
    return JsonValue::makeObject({
        {"projectId", JsonValue::makeString(reference.projectId)},
        {"sampleId", JsonValue::makeString(reference.sampleId)},
        {"sourceId", JsonValue::makeString(reference.sourceId)},
        {"sourceEpoch", JsonValue::makeString(reference.sourceEpoch)},
        {"sha256", sha256.empty() ? JsonValue{} : JsonValue::makeString(std::string(sha256))},
        {"segmentOrdinal", JsonValue::makeString(std::to_string(reference.raw->segmentOrdinal))},
        {"recordSequence", JsonValue::makeString(std::to_string(reference.raw->sequence))},
        {"sourceSequence", reference.sourceSequence
            ? JsonValue::makeString(std::to_string(*reference.sourceSequence)) : JsonValue{}}
    });
}

// 后台读取传入项目、采样及取消来源；count输出从1连续的实际段数，返回目录核对状态。
// 缺中间段不能当作成功空尾，取消由上层转换成独立Canceled状态。
BehaviorAnalysis::ProjectResult NativeSegmentCount(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, std::uint64_t& count, const std::function<bool()>& canceled,
    BehaviorAnalysis::ProjectStorage::Directory* keptDirectory = nullptr)
{
    namespace storage = BehaviorAnalysis::ProjectStorage;
    count = 0;
    const auto* root = BehaviorAnalysis::ProjectNativeExecutionAccess::Root(project); // 本次后台固定的项目目录。
    if (!root)
    {
        return storage::Failure(BehaviorAnalysis::ProjectError::NotOpen, "nativeHistoryProject");
    }
    if (!storage::IsUuid(sample))
    {
        return storage::Failure(BehaviorAnalysis::ProjectError::InvalidArgument, "nativeHistorySample");
    }
    storage::Directory directory; // 枚举期间固定完整目录链，不使用 UI 提供的任意路径。
    const auto opened = storage::OpenDirectory(*root, {L"samples", storage::WideAscii(sample), L"raw-native"}, directory);
    if (opened.error == BehaviorAnalysis::ProjectError::NotFound)
    {
        return {};
    }
    if (!opened)
    {
        return opened;
    }
    std::error_code error; // 文件系统枚举错误，不能解释为零记录。
    std::filesystem::directory_iterator entry(directory.path, error), end;
    std::uint64_t maximum = 0; // 文件名对应的最高原生段号。
    if (error)
    {
        return storage::WinFailure("nativeHistoryDirectory", static_cast<DWORD>(error.value()));
    }
    for (; entry != end; entry.increment(error))
    {
        if (canceled && canceled())
        {
            return {}; // 由调用方发布取消态，不把取消解释为成功空链。
        }
        if (error)
        {
            break;
        }
        const auto name = entry->path().filename().wstring(); // 原生链只允许规范20位段名。
        if (name.size() != 27 || name.substr(20) != L".ksaseg")
        {
            return storage::Failure(BehaviorAnalysis::ProjectError::Corrupt, "nativeHistorySegmentName");
        }
        std::uint64_t ordinal = 0; // 溢出或非数字文件名不进入链。
        for (std::size_t index = 0; index < 20; ++index)
        {
            const auto digit = name[index]; // 当前规范十进制位。
            if (digit < L'0' || digit > L'9' || ordinal > (UINT64_MAX - (digit - L'0')) / 10)
            {
                return storage::Failure(BehaviorAnalysis::ProjectError::Corrupt, "nativeHistorySegmentName");
            }
            ordinal = ordinal * 10 + (digit - L'0');
        }
        if (!ordinal)
        {
            return storage::Failure(BehaviorAnalysis::ProjectError::Corrupt, "nativeHistorySegmentName");
        }
        maximum = (std::max)(maximum, ordinal);
        ++count;
    }
    if (error)
    {
        return storage::WinFailure("nativeHistoryDirectory", static_cast<DWORD>(error.value()));
    }
    if (count != maximum)
    {
        return storage::Failure(BehaviorAnalysis::ProjectError::Corrupt, "nativeHistorySegmentGap");
    }
    if (keptDirectory)
    {
        *keptDirectory = std::move(directory); // 同次目录核对结果供封段pin使用，不再枚举第二遍。
    }
    return {};
}
}

namespace {
// 只读归档可信前缀的相邻PC模式；与原stackBehavior.recursivePattern分别保留，绝不重算旧规则。
JsonValue RepeatedExceptionCallSequence(const JsonValue& document, const JsonValue& stack)
{
    namespace storage = BehaviorAnalysis::ProjectStorage;
    namespace native = ks::cli::behavior_analysis::control;
    const auto number = [](const JsonValue& object, std::string_view key, std::uint64_t& out) {
        const auto* value = object.find(key); // 正式PID/TID为UInt，其余无损数值为十进制字符串。
        return value && (value->type() == JsonType::UInt ? value->tryGetU64(out) : storage::GetNumber(object, key, out));
    };
    const auto boolean = [](const JsonValue& object, std::string_view key, bool expected) {
        bool actual = false; const auto* value = object.find(key);
        return value && value->tryGetBool(actual) && actual == expected;
    };
    const auto uuid = [](const JsonValue& object, std::string_view key) {
        const auto* value = object.find(key); return value && storage::IsUuid(value->textView());
    };
    std::uint64_t count = 0;
    bool trusted = false, complete = false;
    static_assert(native::NativeExceptionUnwindFrames == ExceptionCallFrameLimit);
    ExceptionCallPeriod measurement;
    std::array<std::uint64_t, native::NativeExceptionUnwindFrames> pcs{}, sps{};
    const auto result = [&](std::string_view truth, std::string_view reason) {
        const auto& [first, matched, period, stackSpanBytes] = measurement;
        const auto n = [](std::uint64_t value) { return JsonValue::makeString(std::to_string(value)); };
        return JsonValue::makeObject({
            {"kind", JsonValue::makeString("native-exception-repeated-call-sequence-v1")},
            {"source", JsonValue::makeString("readback-derived/same-event-trusted-unwind-prefix")},
            {"truth", JsonValue::makeString(std::string(truth))}, {"reason", JsonValue::makeString(std::string(reason))},
            {"minimumCompletePeriods", n(MinimumExceptionCallPeriods)}, {"trustedFrames", trusted ? n(count) : JsonValue{}},
            {"prefixComplete", trusted ? JsonValue::makeBool(complete) : JsonValue{}},
            {"sequenceKind", matched ? JsonValue::makeString(period == 1 ? "direct-repeat" : "multi-frame-cycle") : JsonValue{}},
            {"firstFrameIndex", matched ? n(first) : JsonValue{}},
            {"lastFrameIndex", matched ? n(first + matched - 1) : JsonValue{}},
            {"periodFrames", matched ? n(period) : JsonValue{}},
            {"completePeriods", matched ? n(matched / period) : JsonValue{}},
            {"matchedFrames", matched ? n(matched) : JsonValue{}},
            {"firstFrameSp", matched ? n(sps[first]) : JsonValue{}},
            {"lastFrameSp", matched ? n(sps[first + matched - 1]) : JsonValue{}},
            {"observedSpSpanBytes", matched ? n(stackSpanBytes) : JsonValue{}}
        });
    };
    const auto* unwind = stack.find("unwind");
    if (!unwind || unwind->isNull()) return result("unknown", "trusted-unwind-receipt-unavailable");
    const auto* event = document.find("event"); const auto* target = document.find("target");
    const auto* thread = document.find("thread"); const auto* exception = document.find("exception");
    const auto* stackEvent = stack.find("event"); const auto* stackThread = stack.find("thread");
    const auto* behavior = document.find("stackBehavior");
    if (!event || !target || !thread || !exception || !stackEvent || !stackThread || !behavior ||
        !storage::IsString(document, "source", "native-debug-owner") || !boolean(document, "historical", true) ||
        !uuid(document, "projectId") || !uuid(document, "sampleId") || !uuid(document, "sessionId") || !uuid(document, "epoch") ||
        !uuid(*event, "backendInstanceId") || !uuid(*target, "processInstanceId") || !uuid(*stackThread, "threadId") ||
        !boolean(*behavior, "strongIdentity", true)) return result("unknown", "strong-archived-event-identity-unavailable");
    // Keep an original failed context distinct from a malformed unwind receipt.
    std::uint64_t captureError = 0, contextError = 0;
    if (!number(*exception, "contextError", contextError) || contextError ||
        !number(document, "stackCaptureError", captureError) || captureError)
        return result("unknown", "same-event-thread-or-context-unavailable");
    if (!number(stack, "count", count) || !count || count > native::NativeExceptionUnwindFrames)
        return result("unknown", "trusted-prefix-count-or-source-unavailable");
    // A count and a plausible stop label alone cannot establish a trusted
    // prefix. Verify the original time/read budgets, stop, architecture and
    // frame evidence using the same parser as the archive's strict reader.
    const auto decoded = BehaviorAnalysis::ReadNativeExceptionHistoryPrefix(document);
    if (!decoded) return result("unknown", "unwind-receipt-inconsistent");
    const auto& receipt = *decoded->exceptionUnwind;
    if (!boolean(*exception, "stackBoundsAttempted", true) ||
        !receipt.stackLower || !receipt.stackUpper || !*receipt.stackLower || *receipt.stackLower >= *receipt.stackUpper)
        return result("unknown", "original-stack-bounds-unavailable");
    if (receipt.stop == native::NativeExceptionUnwindStop::ContextUnavailable)
        return result("unknown", "unwind-completion-unavailable");
    complete = decoded->complete;
    for (std::size_t i = 0; i < decoded->frames.size(); ++i) {
        pcs[i] = decoded->frames[i].address;
        sps[i] = decoded->frames[i].stackAddress;
    }
    const auto measured = MeasureExceptionCallPeriod(std::span{pcs}.first(decoded->frames.size()),
        std::span{sps}.first(decoded->frames.size()), *receipt.stackLower, *receipt.stackUpper, receipt.pointerBytes);
    if (!measured) return result("unknown", "invalid-pc-sp-or-prefix-boundary");
    trusted = true;
    measurement = *measured;
    // 未见这种相邻序列不否定递归，散布重复也不能被转换成确定否。
    return measurement.matched ? result("true", "at-least-four-adjacent-complete-periods") : complete ?
        result("unknown", "no-four-period-sequence-in-complete-unwind") : result("unknown", "no-four-period-sequence-in-partial-prefix");
}
} // namespace

// 三端复用已核验异常原文的摘要；仅相邻调用序列明确标为读回派生，不查询目标或重算原分析。
JsonValue NativeExceptionHistorySummary(const JsonValue& document)
{
    const auto* kind = document.find("kind");
    std::string kindText;
    if (kind && kind->tryGetString(kindText) && kindText == "native-image-execution-end-v1") {
        JsonObject fields;
        for (const auto* name : {"kind", "recordSequence", "event", "target", "reason", "budget", "sources", "pages",
            "writeProtectionRestored", "claims"})
            if (const auto* value = document.find(name)) fields.emplace_back(name, *value);
        return JsonValue::makeObject(std::move(fields));
    }
    if (kind && kind->tryGetString(kindText) && kindText == "native-image-write-continuity-v1") {
        JsonObject fields;
        for (const auto* name : {"kind", "observation", "recordSequence", "event", "target", "imageWriteFollow",
            "watch", "write", "entryRead", "status", "claims"})
            if (const auto* value = document.find(name)) fields.emplace_back(name, *value);
        return JsonValue::makeObject(std::move(fields));
    }
    if (kind && kind->tryGetString(kindText) && kindText == "native-image-entry-verification-failure-v1") {
        JsonObject fields;
        // 失败观察仅透传实际保存的字段，不生成执行、栈深或继续状态。
        for (const auto* name : {"kind", "observation", "recordSequence", "event", "target", "thread",
            "exception", "imageEntryRead", "validation"})
            if (const auto* value = document.find(name)) fields.emplace_back(name, *value);
        return JsonValue::makeObject(std::move(fields));
    }
    if (!IsNativeExceptionDocument(document))
    {
        return {}; // 未分型的执行或映像写原文不能借异常摘要改变类型。
    }
    JsonObject fields; // 摘要仅复制定稿原键，完整正文仍在native中。
    for (const auto* name : {"kind", "observation", "recordSequence", "event", "target", "thread",
        "exception", "stackCaptureError", "observedQpc", "qpcFrequency", "continuation"})
    {
        const auto* value = document.find(name); // 缺失值保持null，不从其它停点补齐。
        fields.emplace_back(name, value ? *value : JsonValue{});
    }
    // 三端历史摘要显式透传新采集来源；旧档无字段时不填null或猜目标架构。
    const auto* exception = document.find("exception"); // 已经strict核验的原异常正文。
    const auto* capture = exception ? exception->find("capture") : nullptr; // 原修订上下文/TEB来源。
    if (capture)
        fields.emplace_back("exceptionCapture", *capture);
    const auto* stack = document.find("stack"); // 原栈状态与单列读回派生，不复制帧数组。
    JsonObject stackFields;
    for (const auto* name : {"count", "depth", "attempted", "failed", "complete", "walkWin32Error", "symbolWin32Error"})
    {
        const auto* value = stack ? stack->find(name) : nullptr;
        stackFields.emplace_back(name, value ? *value : JsonValue{});
    }
    // 新增摘要键只在原档存在时透传；旧档不补预算、截断或可信帧数。
    for (const auto* name : {"captureLimit", "budgetKnown", "truncated"})
        if (const auto* value = stack ? stack->find(name) : nullptr) stackFields.emplace_back(name, *value);
    const auto unwindSummary = [](const JsonValue& unwind) {
        if (unwind.isNull()) return JsonValue{};
        JsonObject selected;
        // NativeExceptionUnwindDocument 的固定诊断字段；wow64Frames 是逐帧证明，仍只在原文保存。
        for (const auto* name : {"kind", "source", "machine", "pointerBytes", "stopReason", "trustedFrames",
            "frameLimit", "readLimitBytes", "timeLimitMs", "requestedBytes", "transferredBytes",
            "stackLower", "stackUpper", "beginQpc", "endQpc", "qpcFrequency", "scanFallback",
            "returnIntegrityCertified", "step"})
            if (const auto* value = unwind.find(name)) selected.emplace_back(name, *value);
        return JsonValue::makeObject(std::move(selected));
    };
    if (const auto* unwind = stack ? stack->find("unwind") : nullptr)
        stackFields.emplace_back("unwind", unwindSummary(*unwind));
    if (stack && !stack->isNull())
        stackFields.emplace_back("repeatedCallSequence", RepeatedExceptionCallSequence(document, *stack));
    fields.emplace_back("stack", stack && !stack->isNull() ? JsonValue::makeObject(std::move(stackFields)) : JsonValue{});
    if (const auto* behavior = document.find("stackBehavior"))
    {
        if (behavior->isNull()) fields.emplace_back("stackBehavior", JsonValue{});
        else
        {
            JsonObject selected;
            // 仅投影原事实诊断。stack 内的 state/value 质量、同事件递归及 exceptionContext 修订边界
            // 都保留原值；不执行分析器，不复制 findings、规则结果、gaps 或帧证明数组。
            for (const auto* name : {"kind", "source", "event", "target", "strongIdentity", "exception", "stack",
                "exhaustion", "guardPage", "protectionFailure", "returnSlotWrite", "invalidTransfer",
                "exploitAttribution", "continuousWriteCoverage", "exceptionContext"})
                if (const auto* value = behavior->find(name)) selected.emplace_back(name, *value);
            if (const auto* unwind = behavior->find("unwind"))
                selected.emplace_back("unwind", unwindSummary(*unwind));
            fields.emplace_back("stackBehavior", JsonValue::makeObject(std::move(selected)));
        }
    }
    return JsonValue::makeObject(std::move(fields));
}

// 兼容需要完整原文集合的旧调用；桌面流式入口不再使用该全量容器。
NativeExecutionHistory ReadNativeExecutionHistory(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const std::function<bool()>& canceled)
{
    return ReadNativeExecutionHistoryPage(project, sample, 0, UINT64_MAX, canceled);
}

namespace {
enum class CursorUse { Session, SavePage, ResumePage };

// 整批、分页与流式共用唯一核验循环；retainRecords仅控制本页正文持有，不限制采集或核验范围。
// visitor在当前段全部校验通过后同步调用；返回前仍须由调用方核对整次结果状态。
NativeExecutionHistory ReadNativeExecutionHistoryImpl(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, std::uint64_t after, std::uint64_t limit, const std::function<bool()>& canceled,
    const NativeExecutionProjectedVisitor& visitor, bool retainRecords,
    NativeExecutionHistoryCursor* callerOwned = nullptr,
    const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules = nullptr,
    const NativeExecutionHistoryVisitor& verifiedPrefix = {}, CursorUse cursorUse = CursorUse::Session)
{
    if (callerOwned && cursorUse == CursorUse::SavePage) callerOwned->Reset();
    NativeExecutionHistory result; // 独立原生状态，不修改调用方 API 读回执。
    if (!limit)
    {
        result.state = NativeHistoryState::Failed;
        result.problem = BehaviorAnalysis::ProjectStorage::Failure(BehaviorAnalysis::ProjectError::InvalidArgument, "nativeHistoryPageLimit");
        return result;
    }
    std::uint64_t count = 0; // 本轮固定目录中实际存在且连续的段数。
    if (canceled && canceled())
    {
        result.state = NativeHistoryState::Canceled;
        return result;
    }
    BehaviorAnalysis::ProjectStorage::Directory directory; // 原循环同次目录pin，用于校验游标身份和新封段。
    const auto directoryStatus = NativeSegmentCount(project, sample, count, canceled,
        callerOwned ? &directory : nullptr); // 目录只枚举一次，不重读已验证正文。
    if (canceled && canceled())
    {
        result.state = NativeHistoryState::Canceled;
        return result;
    }
    if (!directoryStatus)
    {
        result.state = NativeHistoryState::Failed;
        result.problem = directoryStatus;
        return result;
    }
    result.totalRecords = count;
    BehaviorAnalysis::SampleRecord sampleRecord; // 读取真实冻结采样摘要，不补造machine或boot身份。
    const auto sampleStatus = project.ReadSample(sample, sampleRecord);
    if (!sampleStatus)
    {
        result.state = NativeHistoryState::Failed;
        result.problem = sampleStatus;
        return result;
    }
    if (after > count)
    {
        result.state = NativeHistoryState::Failed;
        result.problem = BehaviorAnalysis::ProjectStorage::Failure(BehaviorAnalysis::ProjectError::InvalidArgument, "nativeHistoryPageAfter");
        return result;
    }
    result.firstOrdinal = after == UINT64_MAX ? after : after + 1;
    const auto end = after + (std::min)(count - after, limit); // 先减后加，避免after+limit溢出。
    if (cursorUse == CursorUse::SavePage && (end > NativePagePrefixLimit || after == end || (!after && end == count)))
        callerOwned = nullptr; // 不为完整单页或超界前缀持有句柄。
    std::optional<std::uint64_t> previous = 0; // 每次请求仍从真实链零水位核验。
    NativeStackHistoricalProjection stackHistory; // 在同一原循环持有各完整owner状态，从第一段空帧开始。
    std::shared_ptr<NativeExecutionHistoryCursor::State> staged; // 只有本请求Complete才交回caller。
    std::uint64_t start = 0; // 默认显式完整读取仍从首段开始。
    if (callerOwned)
    {
        BY_HANDLE_FILE_INFORMATION identity{}; // 核对原目录文件身份，不以path相同认同源。
        const bool haveIdentity = !directory.pins.empty() &&
            GetFileInformationByHandle(directory.pins.back().get(), &identity);
        if (!haveIdentity && !directory.pins.empty() && cursorUse == CursorUse::Session)
        {
            result.state = NativeHistoryState::Failed;
            result.problem = BehaviorAnalysis::ProjectStorage::WinFailure("nativeHistoryCursorDirectory", GetLastError());
            callerOwned->Reset();
            return result;
        }
        auto committed = NativeExecutionHistoryCursorAccess::Get(*callerOwned); // 只借用成功的旧状态。
        const bool same = committed && committed->projectId == project.Info()->projectId &&
            committed->sampleId == sample && committed->path == directory.path && committed->ordinal <= count &&
            (cursorUse != CursorUse::ResumePage || (haveIdentity && committed->ordinal <= NativePagePrefixLimit &&
                committed->storeHistory && committed->storeHistory->totalRecords == count &&
                committed->storeHistory->descriptionHash == sampleRecord.info.descriptionHash)) &&
            committed->volume == identity.dwVolumeSerialNumber && committed->indexHigh == identity.nFileIndexHigh &&
            committed->indexLow == identity.nFileIndexLow;
        if (same)
        {
            // 同目录且没有新封段时，旧pin已经固定全部成功前缀；无需复制句柄表与各owner帧账。
            // 仍以上方本轮目录枚举和取消结果为准，不能把目录失败当作缓存命中。
            if (committed->ordinal == end)
            {
                result.firstOrdinal = end == UINT64_MAX ? end : end + 1;
                result.reusedRecords = end;
                result.verifiedRecords = end;
                if (canceled && canceled())
                {
                    result.state = NativeHistoryState::Canceled;
                    return result; // 保留caller旧状态，不发布本轮取消的投影。
                }
                result.nextAfter = end;
                result.hasMore = end < count;
                result.state = NativeHistoryState::Complete;
                result.storePropagationHistory = committed->storeHistory;
                result.imageWriteAssociationHistory = committed->imageWriteAssociationHistory;
                result.destinationEntryHistory = committed->destinationEntryHistory;
                return result;
            }
            staged = std::make_shared<NativeExecutionHistoryCursor::State>(*committed);
            start = staged->ordinal;
            result.reusedRecords = start;
            previous = staged->sequence;
            stackHistory = std::move(staged->stackHistory); // 工作副本已独占帧账，追加前不再复制第二遍。
        }
        else if (cursorUse == CursorUse::ResumePage || (!haveIdentity && cursorUse == CursorUse::SavePage))
        {
            callerOwned->Reset(); // 无法证明同一页时，全读仍用原逐段路径。
        }
        else
        {
            callerOwned->Reset(); // 换项目/目录身份/段被移除时丢弃旧资格，重新从首段核验。
            staged = std::make_shared<NativeExecutionHistoryCursor::State>();
            staged->projectId = project.Info()->projectId;
            staged->sampleId = std::string(sample);
            staged->path = directory.path;
            staged->volume = identity.dwVolumeSerialNumber;
            staged->indexHigh = identity.nFileIndexHigh;
            staged->indexLow = identity.nFileIndexLow;
        }
        if (staged) staged->directory = std::make_shared<BehaviorAnalysis::ProjectStorage::Directory>(std::move(directory));
        if (cursorUse != CursorUse::SavePage) result.firstOrdinal = start == UINT64_MAX ? start : start + 1;
        result.verifiedRecords = start; // 复用的只是同一封段pin下此前已验的水位。
    }
    auto storeHistory = BehaviorAnalysis::NativeStorePropagationHistoryBuilder::Begin(
        project.Info()->projectId, std::string(sample), sampleRecord.info.descriptionHash,
        staged ? staged->storeHistory : BehaviorAnalysis::NativeStoreHistorySnapshot{});
    auto imageWriteHistory = BehaviorAnalysis::Detection::NativeImageWriteAssociationBuilder::Begin(
        project.Info()->projectId, std::string(sample),
        staged ? staged->imageWriteAssociationHistory : BehaviorAnalysis::Detection::NativeImageWriteAssociationSnapshot{});
    BehaviorAnalysis::Detection::NativeDestinationEntryHistory destinationEntryHistory(
        staged ? staged->destinationEntryHistory : nullptr); // 原封段pin确认前缀后复用，失败不提交。
    for (std::uint64_t index = start; index < end; ++index)
    {
        const auto ordinal = index + 1; // 零起循环可覆盖UINT64_MAX末段而不回绕。
        if (canceled && canceled())
        {
            result.state = NativeHistoryState::Canceled;
            result.records.clear();
            result.stackReplay.clear();
            return result;
        }
        std::shared_ptr<BehaviorAnalysis::ProjectStorage::Handle> sealedPin; // 在Read之前固定同一路径的封段字节。
        if (staged && cursorUse != CursorUse::ResumePage)
        {
            namespace archive = ks::cli::behavior_analysis::archive;
            const auto name = archive::NameInspectionSegment({archive::StreamKind::Raw, ordinal});
            if (!name)
            {
                result.state = NativeHistoryState::Failed;
                result.problem = BehaviorAnalysis::ProjectStorage::Failure(
                    BehaviorAnalysis::ProjectError::Corrupt, "nativeHistorySegmentName");
                result.failedOrdinal = ordinal;
                return result;
            }
            sealedPin = std::make_shared<BehaviorAnalysis::ProjectStorage::Handle>();
            const auto pin = BehaviorAnalysis::ProjectStorage::OpenFile(*staged->directory,
                name->fileName, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, *sealedPin);
            if (!pin && cursorUse == CursorUse::SavePage)
            {
                staged.reset(); // 附加只读固定失败时仍让正式读取决定原错误和顺序。
                sealedPin.reset();
            }
            else if (!pin)
            {
                result.state = NativeHistoryState::Failed;
                result.problem = pin;
                result.failedOrdinal = ordinal;
                return result;
            }
        }
        BehaviorAnalysis::ArchivedNativeExecution execution; // 当前待核验段，不提前加入输出。
        const auto status = BehaviorAnalysis::ReadNativeExecution(project, sample, ordinal, previous, execution);
        // 首个坏段令整页失败；前缀核验不能伪装为本页或后续段成功。
        if (!status)
        {
            result.state = NativeHistoryState::Failed;
            result.problem = status;
            result.failedOrdinal = ordinal;
            result.records.clear();
            result.stackReplay.clear();
            return result;
        }
        JsonValue stackReplay; // 本段独立可信投影，借用已核验正文及SHA，不重新扫描文件。
        if (!stackHistory.Consume(execution, ordinal, stackReplay, ordinal > after ? currentRules : nullptr))
        {
            result.state = NativeHistoryState::Failed;
            result.problem = BehaviorAnalysis::ProjectStorage::Failure(
                BehaviorAnalysis::ProjectError::Corrupt, "nativeStackOrderedReplay");
            result.failedOrdinal = ordinal;
            result.stackReplayProblem = stackReplay; // 明确保留Rejected，不改成成功空页。
            result.records.clear();
            result.stackReplay.clear();
            return result;
        }
        storeHistory.Consume(execution, ordinal); // 每段strict及有序栈核验成功后消费，分页前缀同样保留真实边界。
        destinationEntryHistory.Consume(execution, ordinal, storeHistory.LastConsumedRecord().local); // 不重复store语义求值。
        imageWriteHistory.Consume(execution, ordinal); // 只借同段原正文和已验坐标，不再读取或散列历史。
        previous = execution.end.lastSequence;
        result.verifiedRecords = ordinal;
        if (staged && cursorUse != CursorUse::ResumePage)
        {
            staged->pins.push_back(std::move(sealedPin)); // 本段原SHA/正文/回放全通过才保留pin。
            staged->ordinal = ordinal;
            staged->sequence = execution.end.lastSequence;
        }
        if (canceled && canceled())
        {
            result.state = NativeHistoryState::Canceled;
            result.records.clear();
            result.stackReplay.clear();
            return result; // 单段读取期间收到的取消也不能进入投影或发布本页。
        }
        if (ordinal <= after && verifiedPrefix) verifiedPrefix(execution, ordinal);
        if (ordinal > after)
        {
            if (visitor)
            {
                visitor(execution, ordinal, stackReplay); // 状态与正文来自同一原始段，不经第二次读取。
            }
            if (retainRecords)
            {
                result.records.push_back(std::move(execution)); // 仅兼容整批/分页调用保留所请求正文。
                result.stackReplay.push_back(std::move(stackReplay)); // 与保留页一一对应，不缓存全链JSON。
            }
        }
    }
    if (canceled && canceled())
    {
        result.state = NativeHistoryState::Canceled;
        result.records.clear();
        result.stackReplay.clear();
        return result;
    }
    result.nextAfter = end;
    result.hasMore = end < count;
    result.state = NativeHistoryState::Complete; // 本页成功与后续是否存在分别报告，不把分页称为未采。
    const auto nextStoreHistory = storeHistory.Finalize(result, canceled); // 两份分析均成功前不向结果发布新快照。
    if (!nextStoreHistory)
    {
        result.state = canceled && canceled() ? NativeHistoryState::Canceled : NativeHistoryState::Failed;
        if (result.state == NativeHistoryState::Failed)
            result.problem = BehaviorAnalysis::ProjectStorage::Failure(
                BehaviorAnalysis::ProjectError::Corrupt, "nativeStoreHistoryTransaction");
        result.records.clear();
        result.stackReplay.clear();
        return result; // 不发布分析失败前已消费的部分链，也不推进caller游标。
    }
    const auto nextImageWriteHistory = imageWriteHistory.Finalize(
        result.verifiedRecords, true, canceled && canceled());
    if (!nextImageWriteHistory || (canceled && canceled()))
    {
        result.state = canceled && canceled() ? NativeHistoryState::Canceled : NativeHistoryState::Failed;
        if (result.state == NativeHistoryState::Failed)
            result.problem = BehaviorAnalysis::ProjectStorage::Failure(
                BehaviorAnalysis::ProjectError::Corrupt, "nativeImageWriteAssociationTransaction");
        result.records.clear();
        result.stackReplay.clear();
        return result; // 映像分析失败或取消不能单独提交store或Replay的新水位。
    }
    const auto nextDestinationHistory = destinationEntryHistory.Finalize(result.verifiedRecords);
    if (canceled && canceled()) {
        result.state = NativeHistoryState::Canceled;
        result.records.clear();
        result.stackReplay.clear();
        return result; // 第三份分析也必须与原store/Replay一同原子发布。
    }
    result.destinationEntryHistory = nextDestinationHistory;
    result.storePropagationHistory = nextStoreHistory;
    result.imageWriteAssociationHistory = nextImageWriteHistory;
    if (staged && cursorUse != CursorUse::ResumePage)
    {
        staged->stackHistory = std::move(stackHistory);
        staged->storeHistory = result.storePropagationHistory;
        staged->imageWriteAssociationHistory = result.imageWriteAssociationHistory;
        staged->destinationEntryHistory = result.destinationEntryHistory;
        NativeExecutionHistoryCursorAccess::Commit(*callerOwned, std::move(staged)); // 取消/失败不会抵达这里。
    }
    return result;
}
} // namespace

// 显式分页仍从首段核验到本页末尾；旧页界、真实坐标及正文集合保持兼容。
NativeExecutionHistory ReadNativeExecutionHistoryPage(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, std::uint64_t after, std::uint64_t limit, const std::function<bool()>& canceled,
    const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase* currentRules,
    const NativeExecutionHistoryVisitor& verifiedPrefix, NativeExecutionHistoryCursor* pagePrefix)
{
    return ReadNativeExecutionHistoryImpl(project, sample, after, limit, canceled, {}, true,
        pagePrefix, currentRules, verifiedPrefix, CursorUse::SavePage);
}

// 完整前链逐段核验并同步消费，records不收集正文；完整store快照与512展示窗口各自持有。
NativeExecutionHistory VisitNativeExecutionHistory(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const NativeExecutionHistoryVisitor& visitor, const std::function<bool()>& canceled,
    NativeExecutionHistoryCursor* pagePrefix)
{
    const NativeExecutionProjectedVisitor adapted = [&](const auto& record, std::uint64_t ordinal, const JsonValue&) {
        if (visitor) visitor(record, ordinal); // 旧借用接口同样先完成回放，只是不接收新增状态。
    };
    return ReadNativeExecutionHistoryImpl(project, sample, 0, UINT64_MAX, canceled, adapted, false,
        pagePrefix, nullptr, {}, CursorUse::ResumePage);
}

// 三端流式适配器获得同一循环的原文与状态；旧visitor不需要重复核验前缀。
NativeExecutionHistory VisitNativeExecutionHistoryProjected(const BehaviorAnalysis::ProjectDocument& project,
    std::string_view sample, const NativeExecutionProjectedVisitor& visitor, const std::function<bool()>& canceled,
    NativeExecutionHistoryCursor* callerOwned)
{
    return ReadNativeExecutionHistoryImpl(project, sample, 0, UINT64_MAX, canceled, visitor, false, callerOwned);
}

// 输入同轮成功快照和原来源文档，仅替换其分析成员；JSON子节点继续共享原只读数据。
JsonValue WithNativeStorePropagationHistory(const JsonValue& source,
    const std::shared_ptr<const BehaviorAnalysis::NativeStorePropagationHistory>& history, std::uint64_t ordinal)
{
    const auto* fields = source.asObject(); // 非来源对象或缺快照时保持原值，不生成半成功分析。
    if (!fields || !history)
        return source;
    auto updated = *fields; // 只复制顶层字段，完整native正文不重新解析或序列化。
    const auto analysis = BehaviorAnalysis::DescribeNativeStorePropagationHistoryRecord(*history, ordinal);
    const auto found = std::find_if(updated.begin(), updated.end(), [](const auto& field) {
        return field.first == "storePropagationAnalysis";
    });
    if (found != updated.end())
        found->second = analysis;
    else
        updated.emplace_back("storePropagationAnalysis", analysis);
    return JsonValue::makeObject(std::move(updated));
}

// 输入已核验原生段及真实段号，生成没有API依赖的来源文档；保留完整绑定和寄存器。
NativeExecutionHistoryEntry NativeExecutionHistorySource(
    const BehaviorAnalysis::ArchivedNativeExecution& execution, std::uint64_t ordinal, const JsonValue& stackReplay)
{
    const auto count = [](std::uint64_t value) { // 协议计数用十进制字符串保留64位精度。
        return JsonValue::makeString(std::to_string(value));
    };
    NativeExecutionHistoryEntry entry; // 当前独立历史叶的值，不拥有任何活owner。
    entry.nativeOrdinal = ordinal;
    entry.nativeSequence = execution.end.lastSequence;
    entry.nativeRecordOffset = execution.recordOffset;
    entry.nativeSha256 = execution.sha256;
    const bool stack = BehaviorAnalysis::IsNativeStackInstructionRecordDocument(execution.document); // 新类型只作历史证据。
    const bool imageLoadJournal = BehaviorAnalysis::IsNativeImageLoadJournalDocument(execution.document);
    const bool debugThreadEntry = BehaviorAnalysis::IsNativeDebugThreadEntryDocument(execution.document);
    const bool selectedStack = BehaviorAnalysis::IsNativeSelectedStackDocument(execution.document);
    const bool selectedEvidence = BehaviorAnalysis::IsNativeSelectedStackEvidenceDocument(execution.document);
    const auto* analysis = stack ? execution.document.find("behaviorAnalysis") : nullptr; // 原分析数组始终原样保留。
    const auto trusted = stack || selectedStack || selectedEvidence ? (stackReplay.isNull() ? NativeStackSingleSegmentReadback(execution.document) : stackReplay) : JsonValue{};
    const auto* available = trusted.find("behaviorAnalysisAvailable"); // 可信状态只保存资格，不重复整个分析数组。
    bool analysisAvailable = false; // Unknown和无状态包装始终不发布可用分析。
    if (available) available->tryGetBool(analysisAvailable);
    JsonObject fields{
        {"kind", JsonValue::makeString("native-execution-history")},
        {"historyType", stack ? JsonValue::makeString("native-stack-instruction-history") :
            imageLoadJournal ? JsonValue::makeString("native-image-load-history") :
            debugThreadEntry ? JsonValue::makeString("native-debug-thread-entry-history") :
            selectedStack ? JsonValue::makeString("native-selected-stack-watch-history") :
            selectedEvidence ? JsonValue::makeString("native-selected-stack-evidence-history") : JsonValue{}},
        {"historical", JsonValue::makeBool(true)},
        {"nativeSegmentOrdinal", count(ordinal)},
        {"nativeRecordSequence", count(execution.end.lastSequence)},
        {"nativeRecordOffset", count(execution.recordOffset)},
        {"nativeBlockOrdinal", count(execution.blockOrdinal)},
        {"nativeEndOffset", count(execution.end.byteOffset)},
        {"nativeSha256", JsonValue::makeString(execution.sha256)},
        {"exceptionSummary", NativeExceptionHistorySummary(execution.document)},
        {"stackReplay", trusted},
        {"behaviorAnalysis", analysisAvailable && analysis ? *analysis : JsonValue{}},
        {"destinationEntryWitness", BehaviorAnalysis::IsNativeExecutionDocument(execution.document) ?
            BehaviorAnalysis::Detection::NativeDestinationEntryWitness(execution.document) : JsonValue{}},
        {"native", execution.document}
    };
    // 只扩展真正的新历史类型；旧档缺声明时不制造selected字段或默认肯定结论。
    if (selectedStack) {
        fields.emplace_back("selectedStackConstraint", analysisAvailable ? *execution.document.find("analysis") : JsonValue{});
        const auto* behavior = trusted.find("selectedStackBehavior");
        fields.emplace_back("selectedStackBehavior", analysisAvailable && behavior ? *behavior : JsonValue{});
    }
    entry.sourceDocument = JsonValue::makeObject(std::move(fields));
    return entry;
}

// 三端在用户显式准备时调用；只消费原读端已核验的来源，旧档不补造私有绑定资格。
std::optional<NativeExecutionSiteDraft> PrepareNativeExecutionSiteDraft(const JsonValue& source, bool range)
{
    namespace storage = BehaviorAnalysis::ProjectStorage;
    const auto* native = source.find("native"); // 唯一原生文档，不从请求IP或下一RIP替代实际指令。
    if (!native || IsNativeExceptionDocument(*native) || !BehaviorAnalysis::IsNativeExecutionDocument(*native))
    {
        return {};
    }
    const auto* target = native->find("target"); // 原进程强实例字段。
    const auto* binding = native->find("binding"); // v3保留的原停点绑定；v1/v2保持不可准备。
    const auto* pid = target ? target->find("pid") : nullptr; // PID使用原UInt形状。
    NativeExecutionSiteDraft draft; // 所有字段成功后才返回，不产生部分可执行草稿。
    std::uint64_t process = 0, module = 0, writeBytes = 0; // 原PID、模块基址及写关注宽度。
    std::uint64_t instruction = 0; // 原生真实指令起点，步进完成也不使用下一RIP。
    if (!binding || !pid || pid->type() != JsonType::UInt || !pid->tryGetU64(process) ||
        !process || process > UINT32_MAX || !storage::GetNumber(*target, "creationFileTime", draft.creationFileTime) ||
        !draft.creationFileTime || !storage::GetNumber(*binding, "moduleBase", module) || module ||
        !storage::GetNumber(*binding, "writeWatchBytes", writeBytes) || writeBytes ||
        !storage::GetNumber(*native, "instructionAddress", instruction) || !instruction ||
        !storage::GetString(*native, "projectId", draft.projectId) || !storage::IsUuid(draft.projectId) ||
        !storage::GetString(*native, "sampleId", draft.sampleId) || !storage::IsUuid(draft.sampleId) ||
        !storage::GetNumber(source, "nativeSegmentOrdinal", draft.nativeOrdinal) || !draft.nativeOrdinal ||
        !storage::GetString(source, "nativeSha256", draft.nativeSha256) || !storage::IsHash(draft.nativeSha256))
    {
        return {};
    }
    draft.pid = static_cast<std::uint32_t>(process);
    draft.address = instruction;
    if (range)
    {
        const auto* ranges = binding->find("executionRanges"); // 只使用该事件实际纳入的原范围。
        if (!ranges || !ranges->asArray())
        {
            return {};
        }
        bool found = false; // 没有包含实际指令的范围时不回退为单页或单地址。
        for (const auto& item : *ranges->asArray())
        {
            std::uint64_t base = 0, bytes = 0; // 每个原范围独立核对，不合并相邻分配。
            if (storage::GetNumber(item, "base", base) && storage::GetNumber(item, "bytes", bytes) &&
                base && bytes && base % 4096 == 0 && bytes % 4096 == 0 &&
                base <= UINT64_MAX - bytes && instruction >= base && instruction - base < bytes)
            {
                draft.address = base;
                draft.rangeBytes = bytes;
                found = true;
                break;
            }
        }
        if (!found)
        {
            return {};
        }
    }
    return draft;
}

// 保持原站点文件协议的UInt PID和无损十进制字符串；不输出任何旧控制令牌。
JsonValue NativeExecutionDraftSites(const NativeExecutionSiteDraft& draft)
{
    JsonObject site{{"pid", JsonValue::makeUInt(draft.pid)},
        {"creationFileTime", JsonValue::makeString(std::to_string(draft.creationFileTime))},
        {"address", JsonValue::makeString(std::to_string(draft.address))},
        {"rangeBytes", JsonValue::makeString(std::to_string(draft.rangeBytes))}}; // 原ReadSites四字段私有地址形状，零范围也须显式。
    return JsonValue::makeObject({{"schemaVersion", JsonValue::makeUInt(1)},
        {"sites", JsonValue::makeArray({JsonValue::makeObject(std::move(site))})}});
}

// 输入原恢复字段和精确返回，输出同一规范原文，供未匹配原包与匹配详情共同使用。
JsonValue ApiThreadResumeSourceDocument(const ApiThreadResumeFieldsV1& fields, ApiThreadResumeOutcome outcome)
{
    const auto count = [](std::uint64_t value) { return JsonValue::makeString(std::to_string(value)); }; // 无损原整数。
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
        return (fields.flags & flag) ? count(value) : JsonValue::makeNull();
    }; // 缺位不把默认零值发布成已采到的数据。
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString("api-thread-resume-fields-v1")},
        {"flags", count(fields.flags)},
        {"actorCreationFileTime", optional(ApiThreadResumeActorIdentity, fields.actorCreationFileTime)},
        {"targetPid", optional(ApiThreadResumeTargetIdentity, fields.targetPid)},
        {"targetCreationFileTime", optional(ApiThreadResumeTargetIdentity, fields.targetCreationFileTime)},
        {"targetTid", optional(ApiThreadResumeThreadIdentity, fields.targetTid)},
        {"targetThreadCreationFileTime", optional(ApiThreadResumeThreadIdentity, fields.targetThreadCreationFileTime)},
        {"targetStable", JsonValue::makeBool((fields.flags & ApiThreadResumeTargetStable) != 0)},
        {"observedIp", optional(ApiThreadResumeControlIp, fields.observedIp)},
        {"contextArchitecture", count(fields.contextArchitecture)},
        {"targetMachine", fields.targetMachine ? count(fields.targetMachine) : JsonValue::makeNull()},
        {"contextTargetMatched", fields.contextStatus == ApiThreadResumeContextStatus::NotRecorded ? JsonValue::makeNull() :
            JsonValue::makeBool(ApiThreadResumeHasMatchedControlIp(fields))},
        {"contextStatus", JsonValue::makeString(std::string(ApiThreadResumeContextStatusName(fields.contextStatus)))},
        {"contextError", fields.contextStatus == ApiThreadResumeContextStatus::NotRecorded ? JsonValue::makeNull() : count(fields.contextError)},
        {"previousSuspendCount", optional(ApiThreadResumePreviousSuspendCount, fields.previousSuspendCount)},
        {"inputThreadHandle", count(fields.inputThreadHandle)},
        {"enterQpc", count(fields.enterQpc)}, {"returnQpc", count(fields.returnQpc)},
        {"resumeOutcome", JsonValue::makeString(outcome == ApiThreadResumeOutcome::Succeeded ? "succeeded" :
            outcome == ApiThreadResumeOutcome::Failed ? "failed" : "unknown")},
        {"addressMeaning", JsonValue::makeString("pre-resume-observed-ip")},
        {"execution", JsonValue::makeNull()}, {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

// 原AACT1字段与结果共用一份文档；请求结构位宽不覆盖caller位宽。
JsonValue ApiContextSourceDocument(const ApiContextFieldsV1& fields, ApiContextOutcome outcome)
{
    const auto number = [](std::uint64_t value) { return JsonValue::makeString(std::to_string(value)); };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
        return fields.flags & flag ? number(value) : JsonValue::makeNull();
    };
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString("api-context-fields-v1")},
        {"actorCreationFileTime", optional(ApiContextActorIdentity, fields.actorCreationFileTime)},
        {"targetPid", optional(ApiContextTargetIdentity, fields.targetPid)},
        {"targetCreationFileTime", optional(ApiContextTargetIdentity, fields.targetCreationFileTime)},
        {"targetTid", optional(ApiContextThreadIdentity, fields.targetTid)},
        {"targetThreadCreationFileTime", optional(ApiContextThreadIdentity, fields.targetThreadCreationFileTime)},
        {"targetStable", JsonValue::makeBool((fields.flags & ApiContextTargetStable) != 0)},
        {"contextFlags", optional(ApiContextFlags, fields.contextFlags)},
        {"requestedIp", optional(ApiContextControlRegisters, fields.requestedIp)},
        {"requestedSp", optional(ApiContextControlRegisters, fields.requestedSp)},
        {"contextArchitecture", number(fields.contextArchitecture)},
        {"callerArchitecture", number(ApiContextCallerArchitecture(fields))},
        {"wow64Request", JsonValue::makeBool((fields.flags & ApiContextWow64Request) != 0)},
        {"targetMachine", fields.targetMachine ? number(fields.targetMachine) : JsonValue::makeNull()},
        {"contextTargetMatched", JsonValue::makeBool((fields.flags & ApiContextTargetMatched) != 0)},
        {"contextStatus", JsonValue::makeString(std::string(ApiContextTargetStatusName(fields.contextStatus)))},
        {"contextError", fields.contextStatus == ApiContextTargetStatus::NotRecorded ? JsonValue::makeNull() : number(fields.contextError)},
        {"enterQpc", number(fields.enterQpc)}, {"returnQpc", number(fields.returnQpc)},
        {"inputThreadHandle", number(fields.inputThreadHandle)},
        {"inputContextAddress", number(fields.inputContextAddress)},
        {"requestOutcome", JsonValue::makeString(outcome == ApiContextOutcome::Accepted ? "accepted" :
            outcome == ApiContextOutcome::Failed ? "failed" : "unknown")},
        {"contextApplied", JsonValue::makeNull()}, {"execution", JsonValue::makeNull()}});
}

// 输入严格解析的AACR1，输出三端共用原字段；null保留不可读输入和缺失时钟，不补造调用结果。
JsonValue ApiContextRestoreSourceDocument(const ApiContextRestoreFieldsV1& fields)
{
    const auto number = [](std::uint64_t value) {
        return JsonValue::makeString(std::to_string(value));
    }; // 句柄位模式、编号和时钟均使用无损十进制。
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) {
        return (fields.flags & flag) ? number(value) : JsonValue::makeNull();
    }; // 有效位来自原请求，零值仅在有效位已置时保留为原输入。
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString("api-context-restore-request-fields-v1")},
        {"operation", JsonValue::makeString(fields.operation == ApiContextRestoreOperation::NtContinue
            ? "NtContinue" : "RtlRestoreContext")},
        {"flags", number(fields.flags)},
        {"currentPid", number(fields.currentPid)},
        {"currentProcessCreationFileTime", number(fields.currentProcessCreationFileTime)},
        {"currentTid", number(fields.currentTid)},
        {"currentThreadCreationFileTime", number(fields.currentThreadCreationFileTime)},
        {"contextArchitecture", number(fields.contextArchitecture)},
        {"contextFlags", optional(ApiContextRestoreContextFlags, fields.contextFlags)},
        // 输入CONTEXT中的IP/SP与独立原生事件分开，RtlRestoreContext可在内部改写最终恢复位置。
        {"requestedIp", optional(ApiContextRestoreControlRegisters, fields.requestedIp)},
        {"requestedSp", optional(ApiContextRestoreControlRegisters, fields.requestedSp)},
        {"inputContextAddress", number(fields.inputContextAddress)},
        {"requestedUtc", optional(ApiContextRestoreRequestedUtc, fields.requestedUtc)},
        {"enterQpc", optional(ApiContextRestoreEnterQpc, fields.enterQpc)},
        {"operationId", number(fields.operationId)},
        {"phase", JsonValue::makeString("entry-only")},
        {"entryOnly", JsonValue::makeBool(true)},
        {"requestOutcome", JsonValue::makeString("unknown")},
        {"returnValue", JsonValue::makeNull()},
        {"returnQpc", JsonValue::makeNull()},
        {"duration100ns", JsonValue::makeNull()},
        {"noDuration", JsonValue::makeBool(true)},
        {"addressMeaning", JsonValue::makeString("input-context-requested-ip")},
        {"finalRestoredIp", JsonValue::makeNull()},
        {"execution", JsonValue::makeNull()},
        {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

// 输入已核验APC1与原返回结果，输出三端共用的无损字段；缺身份位不发布默认零值。
JsonValue ApiProcessCreateSourceDocument(const ApiProcessCreateFieldsV1& fields, bool succeeded)
{
    const auto number = [](std::uint64_t value) {
        return JsonValue::makeString(std::to_string(value));
    }; // 原句柄、标志和FILETIME均保留无损十进制字符串。
    const auto optional = [&](std::uint32_t flag, std::uint64_t value) {
        return (fields.flags & flag) ? number(value) : JsonValue::makeNull();
    }; // 身份有效位只解释同包字段，不从当前现场补采。
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString("api-process-create-fields-v1")},
        {"flags", number(fields.flags)},
        {"creationFlags", number(fields.creationFlags)},
        {"actorCreationFileTime", optional(ApiProcessCreateActorIdentity, fields.actorCreationFileTime)},
        {"targetPid", optional(ApiProcessCreateTargetIdentity, fields.targetPid)},
        {"targetCreationFileTime", optional(ApiProcessCreateTargetIdentity, fields.targetCreationFileTime)},
        {"targetTid", optional(ApiProcessCreateThreadIdentity, fields.targetTid)},
        {"targetThreadCreationFileTime", optional(ApiProcessCreateThreadIdentity, fields.targetThreadCreationFileTime)},
        // 句柄只是原返回位模式，创建成功不证明Ready、初始线程调度或入口执行。
        {"inputProcessHandle", number(fields.inputProcessHandle)},
        {"inputThreadHandle", number(fields.inputThreadHandle)},
        {"succeeded", JsonValue::makeBool(succeeded)},
        {"ready", JsonValue::makeNull()},
        {"execution", JsonValue::makeNull()},
        {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

// 输出包含匹配类型、原包坐标和完整原生文档；历史来源不转换为活停点或放行票据。
JsonValue NativeExecutionSourceDocument(int kind, const BehaviorAnalysis::Detection::EvidenceRef* write,
    const BehaviorAnalysis::Detection::EvidenceRef& request,
    const BehaviorAnalysis::ArchivedNativeExecution& execution, std::uint64_t ordinal,
    const BehaviorAnalysis::Detection::ArchivedGraphRecord& requestRecord, std::optional<std::uint64_t> writeOffset,
    std::string_view mappingSha256, std::string_view writeSha256, std::string_view requestSha256,
    std::optional<std::pair<std::uint64_t, std::uint64_t>> writtenRange)
{
    // 旧范围/独立入口调用只传mapping摘要，它属于request；普通双端链分别传各自段摘要。
    const auto requestHash = requestSha256.empty() ? mappingSha256 : requestSha256; // 同一请求引用的兼容摘要。
    const auto count = [](std::uint64_t value) { return JsonValue::makeString(std::to_string(value)); }; // 无损计数。
    const char* kinds[]{"thread-create", "apc-queue", "thread-context", "section-map", "thread-resume",
        "context-restore-request", "callback-entry", "window-hook"}; // 新类型只追加，不改旧候选身份。
    const bool memoryRange = kind == 3 && requestRecord.apiMemoryLifecycle.has_value(); // kind3共用范围树，来源类型仍精确区分。
    JsonValue memory = JsonValue::makeNull(); // 非AAIM1关联不添加假输出。
    if (memoryRange)
    {
        const auto& fields = *requestRecord.apiMemoryLifecycle; // 核心已核对成功输出，仍保留请求和有效位供回查。
        memory = JsonValue::makeObject({{"operation", JsonValue::makeString(fields.operation == ApiMemoryOperation::Allocate ? "allocate" : "protect")},
            {"flags", count(fields.flags)}, {"targetPid", count(fields.targetPid)}, {"targetCreationFileTime", count(fields.targetCreationFileTime)},
            {"outputBase", count(fields.outputBase)}, {"outputBytes", count(fields.outputBytes)},
            {"requestedBase", (fields.flags & ApiMemoryRequestedBase) ? count(fields.requestedBase) : JsonValue{}},
            {"requestedBytes", (fields.flags & ApiMemoryRequestedBytes) ? count(fields.requestedBytes) : JsonValue{}},
            {"actorCreationFileTime", count(fields.actorCreationFileTime)}, {"pointerBits", count(fields.pointerBits)},
            {"inputProcessHandle", count(fields.inputProcessHandle)}, {"allocationType", count(fields.allocationType)},
            {"oldProtection", (fields.flags & ApiMemoryOldProtection) ? count(fields.oldProtection) : JsonValue{}},
            {"newProtection", count(fields.newProtection)}, {"enterQpc", count(fields.enterQpc)}, {"returnQpc", count(fields.returnQpc)}});
    }
    JsonValue entry = JsonValue::makeNull(); // 各类入口独立保留原包；没有写入也不借请求构造执行事实。
    const auto fields = BehaviorAnalysis::Detection::ReadNativeExecutionRequest(requestRecord); // 同一归一值供详情及作用域共用。
    if (fields)
    {
        const auto& context = requestRecord.apiContext; // AACT1可选请求寄存器，非原生实际现场。
        const auto& apc = requestRecord.apiApc; // AAAP1原参数，不表示已投递。
        const auto& resumed = requestRecord.apiThreadResume; // AATR1原恢复前读取值，与请求设置的上下文分开。
        const auto& restore = requestRecord.apiContextRestore; // AACR1只有当前线程调用前输入，无输入线程句柄或返回。
        const auto inputHandle = fields->entryOnly || fields->kind == 7 ? std::uint64_t{0} : fields->kind == 0 ? requestRecord.apiInjection->inputHandle :
            fields->kind == 1 ? apc->inputThreadHandle : fields->kind == 4 ? resumed->inputThreadHandle :
                context->inputThreadHandle; // 仅显示原位模式，不作对象身份。
        entry = JsonValue::makeObject({
            {"operation", JsonValue::makeString(requestRecord.operation)},
            {"sameProcess", JsonValue::makeBool(fields->sameProcess)},
            {"flags", count(fields->flags)},
            {"actorPid", count(fields->actorPid)},
            {"actorCreationFileTime", count(fields->actorCreationFileTime)},
            {"targetPid", count(fields->targetPid)},
            {"targetCreationFileTime", count(fields->targetCreationFileTime)},
            {"tid", count(fields->tid)},
            {"threadCreationFileTime", count(fields->threadCreationFileTime)},
            {"requestedAddress", fields->kind == 7 ? JsonValue{} : count(fields->requestedAddress)},
            {"addressMeaning", JsonValue::makeString(fields->kind == 7 ? "independent-target-load-rva-binding" : fields->kind == 6 ? "original-user-callback-address" : fields->kind == 5 ? "input-context-requested-ip" :
                fields->kind == 4 ? "pre-resume-observed-ip" : "requested-entry")},
            {"inputHandle", fields->entryOnly || fields->kind == 7 ? JsonValue{} : count(inputHandle)},
            {"enterQpc", count(fields->enterQpc)},
            {"returnQpc", fields->entryOnly ? JsonValue{} : count(fields->returnQpc)},
            {"entryOnly", JsonValue::makeBool(fields->entryOnly)},
            {"phase", JsonValue::makeString(fields->kind == 6 ? "pre-entry-observation" : fields->entryOnly ? "entry-only" : "returned")},
            {"requestOutcome", fields->entryOnly ? JsonValue::makeString("unknown") : JsonValue{}},
            {"noDuration", fields->entryOnly ? JsonValue::makeBool(true) : JsonValue{}},
            {"duration100ns", JsonValue::makeNull()},
            {"operationId", fields->entryOnly || fields->kind == 7 ? count(fields->operationId) : JsonValue{}},
            {"contextFlags", restore ? count(restore->contextFlags) : context ? count(context->contextFlags) : JsonValue{}},
            {"contextArchitecture", restore ? count(restore->contextArchitecture) : context ? count(context->contextArchitecture) : JsonValue{}},
            {"contextTargetMachine", context ? count(context->targetMachine) : JsonValue{}},
            {"contextTargetMatched", context ? JsonValue::makeBool(ApiContextHasMatchedControlRequest(*context)) : JsonValue{}},
            {"observedIp", resumed ? count(resumed->observedIp) : JsonValue{}},
            {"resumeContextArchitecture", resumed ? count(resumed->contextArchitecture) : JsonValue{}},
            {"previousSuspendCount", resumed && (resumed->flags & ApiThreadResumePreviousSuspendCount)
                ? count(resumed->previousSuspendCount) : JsonValue{}},
            {"requestedSp", restore ? count(restore->requestedSp) : context ? count(context->requestedSp) : JsonValue{}},
            {"inputContextAddress", restore ? count(restore->inputContextAddress) : context ? count(context->inputContextAddress) : JsonValue{}},
            {"argument1", apc ? count(apc->argument1) : JsonValue{}},
            {"argument2", apc ? count(apc->argument2) : JsonValue{}},
            {"argument3", apc ? count(apc->argument3) : JsonValue{}},
            {"reserveHandle", apc ? count(apc->reserveHandle) : JsonValue{}},
            {"queueFlags", apc && (apc->flags & ApiApcQueueFlags) ? count(apc->queueFlags) : JsonValue{}}
        });
    }
    return JsonValue::makeObject({
        {"kind", JsonValue::makeString("api-native-consistency-candidate")},
        {"candidateType", JsonValue::makeString(memoryRange ? "memory-range" : kinds[kind])},
        {"sameProcess", fields ? JsonValue::makeBool(fields->sameProcess) : JsonValue{}},
        {"memoryRange", std::move(memory)},
        {"apiSectionMap", requestRecord.apiSectionMap ? ApiSectionMapSourceDocument(
            *requestRecord.apiSectionMap, requestRecord.apiSectionMapReturn, requestRecord.sectionMapOutcome,
            requestRecord.apiSectionMapPacket) : JsonValue{}},
        {"entryRequest", std::move(entry)},
        {"apiThreadResume", requestRecord.apiThreadResume
            ? ApiThreadResumeSourceDocument(*requestRecord.apiThreadResume, requestRecord.threadResumeOutcome) : JsonValue{}},
        {"apiContextRestore", requestRecord.apiContextRestore
            ? ApiContextRestoreSourceDocument(*requestRecord.apiContextRestore) : JsonValue{}},
        {"apiCallbackEntry", requestRecord.apiCallbackEntry
            ? ApiCallbackEntrySourceDocument(*requestRecord.apiCallbackEntry) : JsonValue{}},
        {"apiWindowHook", requestRecord.apiWindowHook ? ApiWindowHookSourceDocument(*requestRecord.apiWindowHook) : JsonValue{}},
        {"writeObserved", JsonValue::makeBool(write != nullptr)},
        {"write", write ? Reference(*write, writeSha256) : JsonValue{}},
        {"writeRecordOffset", writeOffset ? count(*writeOffset) : JsonValue{}},
        {"request", Reference(request, requestHash)},
        {"requestRecordOffset", count(requestRecord.recordOffset)},
        {"mappingSha256", mappingSha256.empty() ? JsonValue{} : JsonValue::makeString(std::string(mappingSha256))},
        {"writeSha256", write && !writeSha256.empty() ? JsonValue::makeString(std::string(writeSha256)) : JsonValue{}},
        {"requestSha256", requestHash.empty() ? JsonValue{} : JsonValue::makeString(std::string(requestHash))},
        {"nativeSegmentOrdinal", count(ordinal)},
        {"nativeRecordSequence", count(execution.end.lastSequence)},
        {"nativeRecordOffset", count(execution.recordOffset)},
        {"nativeBlockOrdinal", count(execution.blockOrdinal)},
        {"nativeEndOffset", count(execution.end.byteOffset)},
        {"nativeSha256", JsonValue::makeString(execution.sha256)},
        {"native", execution.document},
        {"destinationEntryWitness", BehaviorAnalysis::Detection::NativeDestinationEntryWitness(execution.document, writtenRange)},
        {"commonClockVerified", JsonValue::makeBool(false)},
        {"sourceAuthenticated", JsonValue::makeBool(false)},
        {"regionVersionVerified", JsonValue::makeBool(false)},
        {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

} // namespace Ksword::Evidence
