#include "NativeExecutionCommand.h"

#include "NativeExecutionJournal.h"
#include "../Detection/NativeExecutionMemory.h"
#include "../Detection/NativeExceptionContextAnalysis.h"
#include "../Detection/PassiveImageContent.h"
#include "../Detection/PassiveImageBehaviorRules.h"
#include "../Detection/NativeImageWriteExecutionAssociation.h"
#include "../Detection/NativeTransferAssociation.h"
#include "../Detection/StackBehaviorRules.h"
#include "../Project/MemorySnapshotReader.h"
#include "../Project/NativeImageLoadDocument.h"
#include "../Project/ProjectNativeException.h"
#include "../Project/NativeStorePropagationHistory.h"
#include "../Project/ProjectStorage.h"
#include "../../CommandRegistry.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

#include <algorithm>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <stdexcept>
#include <tuple>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
namespace detection = project::Detection;

Json Document(const JsonValue& value)
{
    const auto bytes = Ksword::Evidence::WriteJson(value);
    if (bytes.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
        throw std::length_error("Native execution document exceeds the Windows UTF-8 conversion size");
    const auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (!size) throw std::runtime_error("Invalid native execution document UTF-8");
    std::wstring wide(size, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), wide.data(), size))
        throw std::runtime_error("Invalid native execution document UTF-8");
    return {wide, wide};
}

Result Failed(const project::ProjectResult& status, const JsonValue* stackReplay = nullptr)
{
    if (stackReplay && !stackReplay->isNull())
    {
        // 坏派生不能缩成空成功；错误回执保留同次核对的Rejected状态供定位。
        return {3, Json::object({{L"error", Json::string(storage::WideAscii(project::ProjectErrorName(status.error)))},
            {L"stage", Json::string(storage::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)},
            {L"stackReplay", Document(*stackReplay)}}), {}};
    }
    return {3, Json::object({{L"error", Json::string(storage::WideAscii(project::ProjectErrorName(status.error)))},
        {L"stage", Json::string(storage::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}}), {}};
}

// 无固定总段数门槛；实际正文/容器分配失败返回查询错误，不输出部分成功页。
template<Result (*Run)(const Args&)>
Result ResourceChecked(const Args& args)
{
    try { return Run(args); }
    catch (const std::bad_alloc&) {
        return Failed(storage::Failure(project::ProjectError::LimitExceeded, "nativeHistoryReadResource", ERROR_NOT_ENOUGH_MEMORY));
    }
    catch (const std::length_error&) {
        return Failed(storage::Failure(project::ProjectError::LimitExceeded, "nativeHistoryReadCapacity", ERROR_NOT_ENOUGH_MEMORY));
    }
}

std::string Sample(const Args& args)
{
    std::string sample;
    for (const auto ch : args.require(L"--sample")) {
        if (ch > 127) throw std::invalid_argument("--sample must be a canonical UUID");
        sample.push_back(static_cast<char>(ch));
    }
    if (!storage::IsUuid(sample)) throw std::invalid_argument("--sample must be a canonical UUID");
    return sample;
}

Result Read(const Args& args)
{
    const auto sample = Sample(args);
    const auto ordinal = args.has(L"--ordinal") ? args.integer(L"--ordinal") : 1;
    if (!ordinal) throw std::invalid_argument("--ordinal must be a positive uint64");
    project::ProjectDocument document;
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !status) return Failed(status);
    const auto currentRules = args.has(L"--current-stack-rules")
        ? detection::LoadStackBehaviorRuleDatabase() : std::shared_ptr<const detection::StackBehaviorRuleDatabase>{};
    // 与history/桌面复用唯一strict循环及store成功快照，所选段之前的全部记录仍参与分析。
    const auto history = Ksword::Evidence::ReadNativeExecutionHistoryPage(
        document, sample, ordinal - 1, 1, {}, currentRules.get());
    if (history.state != Ksword::Evidence::NativeHistoryState::Complete)
        return Failed(history.problem, &history.stackReplayProblem);
    if (history.records.size() != 1 || history.firstOrdinal != ordinal)
        return Failed(storage::Failure(project::ProjectError::NotFound, "nativeExecutionOrdinal"));
    const auto& archived = history.records.front(); // 同一成功事务中保留的所选原记录。
    const auto stackReplay = history.stackReplay.empty() ? JsonValue{} : history.stackReplay.front();
    const auto source = Ksword::Evidence::NativeExecutionHistorySource(archived, ordinal, stackReplay);
    const auto sourceDocument = detection::NativeDestinationEntryHistory::WithComparison(detection::WithNativeImageWriteExecutionAssociation(
        Ksword::Evidence::WithNativeStorePropagationHistory(source.sourceDocument, history.storePropagationHistory, ordinal),
        history.imageWriteAssociationHistory, ordinal), history.destinationEntryHistory, ordinal); // 同一strict循环，不另扫历史。
    const auto* storeAnalysis = sourceDocument.find("storePropagationAnalysis");
    const auto* imageAssociation = sourceDocument.find("imageWriteExecutionAssociation");
    return {0, Json::object({{L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sample))}, {L"stream", Json::string(L"raw-native")},
        {L"ordinal", Json::count(ordinal)}, {L"segmentVerified", Json::boolean(true)},
        {L"sha256", Json::string(storage::WideAscii(archived.sha256))},
        {L"endOffset", Json::count(archived.end.byteOffset)}, {L"blockOrdinal", Json::count(archived.end.blockOrdinal)},
        {L"lastSequence", Json::count(archived.end.lastSequence)}, {L"historical", Json::boolean(true)},
        {L"stackReplay", Document(stackReplay)},
        {L"storePropagationAnalysis", Document(storeAnalysis ? *storeAnalysis : JsonValue{})},
        {L"imageWriteExecutionAssociation", Document(imageAssociation ? *imageAssociation : JsonValue{})},
        {L"sourceDocument", Document(sourceDocument)}, {L"document", Document(archived.document)}}), {}};
}

// 输入项目、采样、原生段和可选范围模式；输出可保存为--sites的纯参数，不附加进程。
Result Draft(const Args& args)
{
    const auto sample = Sample(args); // 旧采样只定位来源，不复用其活会话身份。
    const auto ordinal = args.has(L"--ordinal") ? args.integer(L"--ordinal") : 1; // 来源raw-native段。
    if (!ordinal)
    {
        throw std::invalid_argument("--ordinal must be a positive uint64");
    }
    project::ProjectDocument document; // 本命令只读原项目，与现场owner完全分开。
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !status)
    {
        return Failed(status);
    }
    project::ArchivedNativeExecution archived; // 先沿原读端核验完整前缀，再生成来源。
    if (const auto status = ReadNativeExecutionChain(document, sample, ordinal, archived); !status)
    {
        return Failed(status);
    }
    const auto source = Ksword::Evidence::NativeExecutionHistorySource(archived, ordinal); // 与桌面树同源。
    const auto draft = Ksword::Evidence::PrepareNativeExecutionSiteDraft(source.sourceDocument, args.has(L"--range"));
    if (!draft)
    {
        return Failed(storage::Failure(project::ProjectError::InvalidArgument, "nativeExecutionDraftUnavailable"));
    }
    if (args.has(L"--sites-only"))
    {
        return {0, Document(Ksword::Evidence::NativeExecutionDraftSites(*draft)), {}}; // v1对象可直接保存作站点文件。
    }
    return {0, Json::object({
        {L"projectId", Json::string(storage::WideAscii(draft->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(draft->sampleId))},
        {L"nativeOrdinal", Json::count(draft->nativeOrdinal)},
        {L"nativeSha256", Json::string(storage::WideAscii(draft->nativeSha256))},
        {L"historical", Json::boolean(true)}, {L"liveValidated", Json::boolean(false)},
        {L"sitesFile", Document(Ksword::Evidence::NativeExecutionDraftSites(*draft))}}), {}};
}

// Page-local counts only. A continuation carries the original snapshot again,
// so only observation rows contribute to the period and exhaustion totals.
struct ExceptionStackCoverage {
    std::uint64_t observations = 0, continuations = 0, other = 0;
    std::uint64_t complete = 0, partial = 0, missingStack = 0, missingReceipt = 0, unusable = 0;
    std::uint64_t repeatComplete = 0, repeatPartial = 0;
    std::uint64_t exhausted = 0, notExhausted = 0, exhaustionUnknown = 0;
    std::uint64_t exhaustedWithRepeat = 0, exhaustedCompleteUnseen = 0, exhaustedPartialUnseen = 0, exhaustedUnavailable = 0;
    using Counts = std::map<std::string, std::uint64_t>;
    Counts stops, unavailable, positions, exhaustionPositions;
    std::uint64_t allocationMeasured = 0;

    // A verified initial context can be present even when no caller was found.
    // Keep this dimension independent of both prefix completeness and recursion.
    struct CallerUnwind {
        std::uint64_t contextOnly = 0, withCaller = 0, unavailable = 0;
        Counts wow64LookupStops;

        void Add(const JsonValue* behavior, const JsonValue* stack, const JsonValue* receipt,
                 const JsonValue* sequence)
        {
            const auto* strong = behavior ? behavior->find("strongIdentity") : nullptr;
            const auto* evidence = behavior ? behavior->find("stack") : nullptr;
            const auto* sameEvent = evidence ? evidence->find("sameEventUnwind") : nullptr;
            const auto* quality = sequence ? sequence->find("prefixComplete") : nullptr;
            bool identified = false, hasCaller = false, completePrefix = false;
            std::uint64_t frames = 0, trusted = 0, prefixFrames = 0;
            if (!strong || !strong->tryGetBool(identified) || !identified ||
                !sameEvent || !sameEvent->tryGetBool(hasCaller) ||
                !quality || !quality->tryGetBool(completePrefix) ||
                !stack || !storage::GetNumber(*stack, "count", frames) || !frames ||
                !receipt || !storage::GetNumber(*receipt, "trustedFrames", trusted) ||
                !storage::GetNumber(*sequence, "trustedFrames", prefixFrames) ||
                frames != trusted || frames != prefixFrames || hasCaller != (frames >= 2)) {
                ++unavailable;
                return;
            }
            if (hasCaller) ++withCaller;
            else ++contextOnly;
            const auto* step = receipt->find("step");
            std::string reason;
            if (step && storage::IsString(*receipt, "machine", "332") &&
                storage::GetString(*step, "wow64LookupStop", reason) && !reason.empty())
                ++wow64LookupStops[reason];
        }
    };
    CallerUnwind observationCallers, exhaustionCallers;

    // 已严格读回的同一条原始异常。TIB 边界、分配查询、SP 各有独立的读取质量。
    // 不使用展开的最后一帧估算栈深，也不把地址间距称为可用空间。
    struct StackRun {
        std::uint64_t steps = 0, ordinal = 0, serial = 0, observed = 0, sp = 0, limit = 0;
        std::string sha;
        std::uint64_t lowerLimits = 0;
    };
    struct Reading {
        std::uint64_t ordinal = 0, serial = 0, observed = 0, frequency = 0;
        std::uint64_t base = 0, limit = 0, allocation = 0, sp = 0;
        std::string sha;
        bool strong = false, bounds = false, located = false, allocated = false, exhaustion = false;
        StackRun approach, descent;
        bool Inside() const { return located && sp >= limit && sp < base; }
    };
    // Same project/sample is guaranteed by the history reader. Session, epoch
    // and backend prevent joining independent observation streams.
    using ThreadKey = std::tuple<std::string, std::string, std::string, std::string,
        std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t>;
    std::map<ThreadKey, Reading> latest;
    Counts movementStates, limitDirections, spDirections, approachStates, descentStates;
    std::uint64_t exhaustionWithLowerLimit = 0;
    std::uint64_t sustainedEndpoints = 0, exhaustedAfterApproach = 0;
    std::uint64_t sustainedDescents = 0, descentsWithLowerLimit = 0;
    std::uint64_t exhaustionDuringDescent = 0, exhaustionFollowingDescent = 0;

    static std::optional<ThreadKey> Identity(const JsonValue& original)
    {
        const auto* target = original.find("target");
        const auto* thread = original.find("thread");
        const auto* event = original.find("event");
        const auto* pid = target ? target->find("pid") : nullptr;
        const auto* tid = thread ? thread->find("tid") : nullptr;
        ThreadKey key;
        auto& [session, epoch, backend, process, processId, processTime, threadId, threadTime] = key;
        if (!event || !pid || !tid || !pid->tryGetU64(processId) || !tid->tryGetU64(threadId) ||
            !processId || !threadId || !storage::GetNumber(*target, "creationFileTime", processTime) ||
            !storage::GetNumber(*thread, "creationFileTime", threadTime) || !processTime || threadTime < processTime ||
            !storage::GetString(original, "sessionId", session) || session.empty() ||
            !storage::GetString(original, "epoch", epoch) || epoch.empty() ||
            !storage::GetString(*event, "backendInstanceId", backend) || backend.empty() ||
            !storage::GetString(*target, "processInstanceId", process) || process.empty()) return std::nullopt;
        return key;
    }

    static Reading Measure(const project::ArchivedNativeExecution& record, std::uint64_t ordinal)
    {
        const auto& original = record.document;
        Reading result;
        result.ordinal = ordinal;
        result.sha = record.sha256;
        if (const auto* key = original.find("event")) storage::GetNumber(*key, "serial", result.serial);
        storage::GetNumber(original, "observedQpc", result.observed);
        storage::GetNumber(original, "qpcFrequency", result.frequency);
        const auto* behavior = original.find("stackBehavior");
        const auto* stack = behavior ? behavior->find("stack") : nullptr;
        const auto* event = original.find("exception");
        const auto yes = [](const JsonValue* value) {
            bool flag = false;
            return value && value->tryGetBool(flag) && flag;
        };
        const auto known = [&](const char* name, const char* raw, std::uint64_t& value) {
            const auto* field = stack ? stack->find(name) : nullptr;
            std::uint64_t recorded = 0;
            return field && storage::IsString(*field, "state", "known") &&
                storage::GetNumber(*field, "value", value) && value &&
                event && storage::GetNumber(*event, raw, recorded) && value == recorded;
        };
        std::uint64_t error = 0;
        result.strong = behavior && yes(behavior->find("strongIdentity"));
        result.exhaustion = behavior && storage::IsString(*behavior, "exhaustion", "true");
        result.bounds = result.strong && event && yes(event->find("stackBoundsAttempted")) && stack &&
            storage::IsString(*stack, "rangeSource", "teb-at-native-exception") &&
            known("base", "stackBase", result.base) && known("limit", "stackLimit", result.limit) && result.limit < result.base;
        result.located = result.bounds && storage::GetNumber(*event, "contextError", error) && !error &&
            known("sp", "stackPointer", result.sp);
        result.allocated = result.bounds && storage::GetNumber(*event, "stackBoundsError", error) && !error &&
            known("allocationBase", "stackAllocationBase", result.allocation) && result.allocation <= result.limit;
        return result;
    }

    // A skipped sample cannot be replaced with a more convenient older one.
    // Keep just the latest observation per thread, including failed measurements.
    void Prefix(const project::ArchivedNativeExecution& record, std::uint64_t ordinal)
    {
        if (!storage::IsString(record.document, "kind", "native-exception-v1")) return;
        if (auto key = Identity(record.document)) {
            auto now = Measure(record, ordinal);
            const auto found = latest.find(*key);
            if (found != latest.end() && !MovementIssue(now, &found->second, true))
                AdvanceRuns(now, found->second);
            latest.insert_or_assign(std::move(*key), std::move(now));
        }
    }

    static const char* MovementIssue(const Reading& now, const Reading* before, bool identified)
    {
        if (!identified || !now.strong || (before && !before->strong)) return "identity-unavailable";
        if (!before) return "no-prior-observation";
        if (!before->serial || now.serial <= before->serial || now.ordinal <= before->ordinal) return "event-order-invalid";
        if (!now.observed || !before->observed || !now.frequency || !before->frequency) return "clock-unavailable";
        if (now.frequency != before->frequency) return "clock-frequency-changed";
        if (now.observed <= before->observed) return "clock-order-invalid";
        if (!now.bounds || !before->bounds) return "bounds-unavailable";
        if (!now.allocated || !before->allocated) return "allocation-unavailable";
        if (now.base != before->base || now.allocation != before->allocation) return "stack-range-changed";
        return nullptr;
    }

    // A falling limit can mask a sustained descent in SP. Keep independent
    // starts for the two comparisons. Never bridge an unmeasured step.
    static void AdvanceRuns(Reading& now, const Reading& before)
    {
        if (!now.Inside() || !before.Inside() || now.sp >= before.sp) return;
        const auto advance = [&](StackRun& run, const StackRun& prior) {
            if (prior.steps) run = prior;
            else run = {0, before.ordinal, before.serial, before.observed, before.sp, before.limit, before.sha};
            ++run.steps;
            if (now.limit < before.limit) ++run.lowerLimits;
        };
        advance(now.descent, before.descent);
        if (now.sp - now.limit < before.sp - before.limit)
            advance(now.approach, before.approach);
    }

    JsonValue DescentDocument(const Reading& now, const Reading* before, const char* issue)
    {
        const bool priorValid = !issue && before->Inside();
        const bool comparable = priorValid && now.Inside();
        const char* state = issue ? "not-compared" : !before->located || !now.located ? "sp-unavailable" :
            !comparable ? "sp-outside-range" : now.descent.steps ? "descending" : "not-descending";
        ++descentStates[state];
        if (now.descent.steps >= 2) {
            ++sustainedDescents;
            if (now.descent.lowerLimits) ++descentsWithLowerLimit;
            if (now.exhaustion) ++exhaustionDuringDescent;
        }
        // A terminal record can have no usable SP. Link only the run ending
        // at the preceding observation. Do not extend it into the missing SP.
        if (now.exhaustion && priorValid && before->descent.steps >= 2)
            ++exhaustionFollowingDescent;
        const auto number = [](std::uint64_t n) { return storage::Text(std::to_string(n)); };
        const auto describe = [&](const Reading& end) {
            const auto& run = end.descent;
            return JsonValue::makeObject({
                {"steps", number(run.steps)},
                {"startOrdinal", run.steps ? number(run.ordinal) : JsonValue{}},
                {"startSha256", run.steps ? storage::Text(run.sha) : JsonValue{}},
                {"endOrdinal", number(end.ordinal)},
                {"endSha256", storage::Text(end.sha)},
                {"spDropBytes", run.steps ? number(run.sp - end.sp) : JsonValue{}},
                {"limitLoweringSteps", number(run.lowerLimits)},
                {"elapsedQpcTicks", run.steps ? number(end.observed - run.observed) : JsonValue{}},
                {"qpcFrequency", number(end.frequency)}
            });
        };
        return JsonValue::makeObject({
            {"state", storage::Text(state)},
            {"current", comparable ? describe(now) : JsonValue{}},
            {"prior", priorValid ? describe(*before) : JsonValue{}}
        });
    }

    JsonValue ApproachDocument(const Reading& now, const Reading* before, const char* issue)
    {
        const auto& run = now.approach;
        const bool comparable = !issue && before->Inside() && now.Inside();
        const char* state = issue ? "not-compared" : !before->located || !now.located ? "sp-unavailable" :
            !comparable ? "sp-outside-range" : run.steps ? "approaching" : "not-approaching";
        ++approachStates[state];
        if (run.steps >= 2) {
            ++sustainedEndpoints;
            if (now.exhaustion) ++exhaustedAfterApproach;
        }
        const auto number = [](std::uint64_t n) { return storage::Text(std::to_string(n)); };
        const auto gap = [](const Reading& point) { return point.sp - point.limit; };
        return JsonValue::makeObject({
            {"state", storage::Text(state)},
            {"consecutiveSteps", comparable ? number(run.steps) : JsonValue{}},
            {"previousGapBytes", comparable ? number(gap(*before)) : JsonValue{}},
            {"currentGapBytes", now.Inside() ? number(gap(now)) : JsonValue{}},
            {"startOrdinal", run.steps ? number(run.ordinal) : JsonValue{}},
            {"startSha256", run.steps ? storage::Text(run.sha) : JsonValue{}},
            {"startEventSerial", run.steps ? number(run.serial) : JsonValue{}},
            {"startObservedQpc", run.steps ? number(run.observed) : JsonValue{}},
            {"startSp", run.steps ? number(run.sp) : JsonValue{}},
            {"startStackLimit", run.steps ? number(run.limit) : JsonValue{}},
            {"gapReductionBytes", run.steps ? number((run.sp - run.limit) - gap(now)) : JsonValue{}},
            {"elapsedQpcTicks", run.steps ? number(now.observed - run.observed) : JsonValue{}},
            {"qpcFrequency", run.steps ? number(now.frequency) : JsonValue{}}
        });
    }

    JsonValue Movement(const JsonValue& original, Reading now)
    {
        auto key = Identity(original);
        const auto found = key ? latest.find(*key) : latest.end();
        const auto* before = found == latest.end() ? nullptr : &found->second;
        const char* issue = MovementIssue(now, before, key.has_value());
        const char* state = issue ? issue : "compared";
        ++movementStates[state];
        const auto number = [](std::uint64_t value) { return storage::Text(std::to_string(value)); };
        const auto direction = [](std::uint64_t current, std::uint64_t prior) {
            return current < prior ? "lower" : current > prior ? "higher" : "same";
        };
        const auto delta = [&](std::uint64_t current, std::uint64_t prior) {
            return number(current < prior ? prior - current : current - prior);
        };
        const bool compareSp = !issue && before->located && now.located;
        const auto* limitDirection = issue ? nullptr : direction(now.limit, before->limit);
        const auto* spDirection = compareSp ? direction(now.sp, before->sp) : nullptr;
        if (limitDirection) {
            ++limitDirections[limitDirection];
            if (now.exhaustion && now.limit < before->limit) ++exhaustionWithLowerLimit;
        }
        if (spDirection) ++spDirections[spDirection];
        if (!issue) AdvanceRuns(now, *before);
        auto value = JsonValue::makeObject({
            {"state", storage::Text(state)},
            {"approach", ApproachDocument(now, before, issue)},
            {"descent", DescentDocument(now, before, issue)},
            {"beforeOrdinal", before ? number(before->ordinal) : JsonValue{}},
            {"beforeSha256", before ? storage::Text(before->sha) : JsonValue{}},
            {"beforeEventSerial", before && before->serial ? number(before->serial) : JsonValue{}},
            {"beforeObservedQpc", before && before->observed ? number(before->observed) : JsonValue{}},
            {"beforeStackLimit", before && before->bounds ? number(before->limit) : JsonValue{}},
            {"beforeSp", before && before->located ? number(before->sp) : JsonValue{}},
            {"limitDirection", limitDirection ? storage::Text(limitDirection) : JsonValue{}},
            {"limitDeltaBytes", issue ? JsonValue{} : delta(now.limit, before->limit)},
            {"spDirection", spDirection ? storage::Text(spDirection) : JsonValue{}},
            {"spDeltaBytes", compareSp ? delta(now.sp, before->sp) : JsonValue{}}
        });
        if (key) latest.insert_or_assign(std::move(*key), std::move(now));
        return value;
    }

    JsonValue Boundary(const Reading& reading)
    {
        const auto bytes = [](bool valid, std::uint64_t high, std::uint64_t low) {
            return valid && high >= low ? storage::Text(std::to_string(high - low)) : JsonValue{};
        };
        const auto base = reading.base, limit = reading.limit, allocation = reading.allocation, sp = reading.sp;
        const bool strong = reading.strong, bounds = reading.bounds, located = reading.located, allocated = reading.allocated;
        const bool inside = located && sp >= limit && sp < base;
        const auto position = !located ? "unknown" : inside ? "in-range" :
            allocated && sp < allocation ? "below-allocation" : sp < limit ? "below-limit" : "at-or-above-base";
        ++positions[position];
        if (reading.exhaustion) ++exhaustionPositions[position];
        if (allocated) ++allocationMeasured;
        return JsonValue::makeObject({
            {"source", storage::Text("verified-exception/recorded-stack-bounds")},
            {"spPosition", storage::Text(position)},
            {"positionIssue", located ? JsonValue{} : storage::Text(!strong ? "weak-or-missing-identity" :
                !bounds ? "bounds-unavailable" : "context-or-sp-unavailable")},
            {"limitToBaseBytes", bytes(bounds, base, limit)},
            {"allocationToLimitBytes", bytes(allocated, limit, allocation)},
            {"spToBaseBytes", bytes(inside, base, sp)},
            {"spAboveLimitBytes", bytes(inside, sp, limit)},
            {"spBelowLimitBytes", bytes(located && sp < limit, limit, sp)}
        });
    }

    void Add(const JsonValue& original, const JsonValue* summary)
    {
        if (storage::IsString(original, "kind", "native-exception-continuation-v1")) { ++continuations; return; }
        if (!storage::IsString(original, "kind", "native-exception-v1")) { ++other; return; }
        ++observations;
        const auto* behavior = original.find("stackBehavior");
        const bool exhaustion = behavior && storage::IsString(*behavior, "exhaustion", "true");
        if (exhaustion) ++exhausted;
        else if (behavior && storage::IsString(*behavior, "exhaustion", "false")) ++notExhausted;
        else ++exhaustionUnknown;

        const auto* stack = summary ? summary->find("stack") : nullptr;
        const auto* receipt = stack ? stack->find("unwind") : nullptr;
        const auto* sequence = stack ? stack->find("repeatedCallSequence") : nullptr;
        observationCallers.Add(behavior, stack, receipt, sequence);
        if (exhaustion) exhaustionCallers.Add(behavior, stack, receipt, sequence);
        const auto* quality = sequence ? sequence->find("prefixComplete") : nullptr;
        const auto* stop = receipt ? receipt->find("stopReason") : nullptr;
        if (stop && !stop->textView().empty()) ++stops[std::string(stop->textView())];
        bool full = false;
        if (quality && quality->tryGetBool(full)) {
            if (full) ++complete; else ++partial;
            const bool seen = storage::IsString(*sequence, "truth", "true");
            if (seen) {
                if (full) ++repeatComplete; else ++repeatPartial;
            }
            if (exhaustion) {
                if (seen) ++exhaustedWithRepeat;
                else if (full) ++exhaustedCompleteUnseen;
                else ++exhaustedPartialUnseen;
            }
            return;
        }
        if (exhaustion) ++exhaustedUnavailable;
        if (!stack || stack->isNull()) ++missingStack;
        else if (!receipt || receipt->isNull()) ++missingReceipt;
        else ++unusable;
        const auto* reason = sequence ? sequence->find("reason") : nullptr;
        ++unavailable[reason ? std::string(reason->textView()) : "stack-unavailable"];
    }

    static Json Frequencies(const Counts& counters)
    {
        std::vector<std::pair<std::wstring, Json>> fields;
        for (const auto& [key, count] : counters) fields.emplace_back(storage::WideAscii(key), Json::count(count));
        return Json::object(fields);
    }

    static Json CallerCounts(const CallerUnwind& counters)
    {
        return Json::object({{L"contextOnly", Json::count(counters.contextOnly)},
            {L"withCaller", Json::count(counters.withCaller)}, {L"unavailable", Json::count(counters.unavailable)},
            {L"wow64LookupStops", Frequencies(counters.wow64LookupStops)}});
    }

    Json Describe() const
    {
        return Json::object({
            {L"scope", Json::string(L"returned-page/exception-observations")},
            {L"exceptionObservations", Json::count(observations)}, {L"continuationRecords", Json::count(continuations)},
            {L"otherRecords", Json::count(other)},
            {L"callerUnwind", Json::object({{L"observations", CallerCounts(observationCallers)},
                {L"exhaustion", CallerCounts(exhaustionCallers)}})},
            {L"prefix", Json::object({{L"complete", Json::count(complete)}, {L"partial", Json::count(partial)},
                {L"missingStack", Json::count(missingStack)}, {L"missingReceipt", Json::count(missingReceipt)},
                {L"unusable", Json::count(unusable)}})},
            {L"adjacentRepeat", Json::object({{L"seenComplete", Json::count(repeatComplete)},
                {L"seenPartial", Json::count(repeatPartial)}, {L"unseenComplete", Json::count(complete - repeatComplete)},
                {L"unseenPartial", Json::count(partial - repeatPartial)},
                {L"unavailable", Json::count(missingStack + missingReceipt + unusable)}})},
            {L"exhaustion", Json::object({{L"observed", Json::count(exhausted)},
                {L"notObserved", Json::count(notExhausted)}, {L"unknown", Json::count(exhaustionUnknown)},
                {L"withAdjacentRepeat", Json::count(exhaustedWithRepeat)},
                {L"unseenComplete", Json::count(exhaustedCompleteUnseen)},
                {L"unseenPartial", Json::count(exhaustedPartialUnseen)},
                {L"unavailable", Json::count(exhaustedUnavailable)}})},
            {L"stackBoundary", Json::object({{L"positions", Frequencies(positions)},
                {L"exhaustionPositions", Frequencies(exhaustionPositions)},
                {L"allocationMeasured", Json::count(allocationMeasured)}})},
            {L"stackMovement", Json::object({{L"states", Frequencies(movementStates)},
                {L"limitDirections", Frequencies(limitDirections)}, {L"spDirections", Frequencies(spDirections)},
                {L"approach", Json::object({{L"states", Frequencies(approachStates)},
                    {L"sustainedEndpoints", Json::count(sustainedEndpoints)},
                    {L"exhaustionAtSustainedEndpoint", Json::count(exhaustedAfterApproach)}})},
                {L"descent", Json::object({{L"states", Frequencies(descentStates)},
                    {L"sustainedEndpoints", Json::count(sustainedDescents)},
                    {L"sustainedWithLowerLimit", Json::count(descentsWithLowerLimit)},
                    {L"exhaustionAtSustainedEndpoint", Json::count(exhaustionDuringDescent)},
                    {L"exhaustionAfterSustainedEndpoint", Json::count(exhaustionFollowingDescent)}})},
                {L"exhaustionWithLowerLimit", Json::count(exhaustionWithLowerLimit)}})},
            {L"unwindStops", Frequencies(stops)}, {L"unavailableReasons", Frequencies(unavailable)}});
    }
};

// The archive validates each record and its embedded predecessor separately.
// Join to the actual observation and continuation segments here. A continuation
// alone says nothing about whether the thread ran again or recovered.
struct AfterExhaustion {
    using Reading = ExceptionStackCoverage::Reading;
    struct DistancePoint {
        Reading observation;
        std::optional<Reading> beforeExhaustion;
    };
    struct CallerSnapshot {
        std::uint64_t exceptionAddress = 0, machine = 0;
        bool complete = false;
        std::vector<std::uint64_t> addresses;
    };
    struct PageFields {
        const JsonValue* summary;
        JsonValue recurrence, distance, callers;
        std::uint64_t receiptFor = 0;
    };
    // Only the first and latest first-chance exhaustions survive intervening
    // observations. Each intervening receipt still has to verify in sequence.
    struct Series {
        std::uint64_t firstOrdinal, lastOrdinal, lastObserved, occurrence, between;
        std::string firstSha, lastSha;
        std::uint64_t receiptOrdinal = 0;
        std::string receiptSha;
        CallerSnapshot callers;
    };
    struct Pending {
        std::uint64_t ordinal, serial, observed, frequency, address, sequence;
        bool firstChance;
        std::string sha;
        std::uint64_t receiptOrdinal = 0;
        std::string receiptSha;
        std::uint64_t code = EXCEPTION_STACK_OVERFLOW;
        std::optional<Series> series;
        std::unique_ptr<DistancePoint> distance;
    };
    std::map<ExceptionStackCoverage::ThreadKey, Pending> pending;
    ExceptionStackCoverage::Counts outcomes;
    std::uint64_t linked = 0;
    bool trackSeries = false;
    bool trackCallers = false;
    ExceptionStackCoverage::Counts exceptionAddresses, callerAddresses, callerReasons;
    bool trackDistance = false;
    std::uint64_t acceptedFirstChance = 0, laterNonExhaustions = 0;
    ExceptionStackCoverage::Counts distanceStates, priorRangeStates;
    std::uint64_t lastUnknownThread = 0;
    std::uint64_t recurrences = 0, afterIntervening = 0, maximumOccurrence = 0;

    // Use the same strict, bounded prefix validation as repeatedCallSequence,
    // including for an exhaustion on an earlier page. Frame zero is context.
    static CallerSnapshot ReadCallers(const JsonValue& doc, std::uint64_t address, const JsonValue* summary)
    {
        CallerSnapshot result;
        result.exceptionAddress = address;
        const auto prefixSummary = summary ? JsonValue{} : Ksword::Evidence::NativeExceptionHistorySummary(doc);
        const auto* stack = (summary ? *summary : prefixSummary).find("stack");
        const auto* repeated = stack ? stack->find("repeatedCallSequence") : nullptr;
        const auto* complete = repeated ? repeated->find("prefixComplete") : nullptr;
        const auto* receipt = stack ? stack->find("unwind") : nullptr;
        const auto* source = doc.find("stack");
        const auto* frames = source ? source->find("frames") : nullptr;
        const auto* list = frames ? frames->asArray() : nullptr;
        std::uint64_t trusted = 0, machine = 0, width = 0;
        if (!complete || !complete->tryGetBool(result.complete) ||
            !storage::GetNumber(*repeated, "trustedFrames", trusted) || !trusted || !list || list->size() != trusted ||
            !receipt || !storage::GetNumber(*receipt, "machine", machine) || !storage::GetNumber(*receipt, "pointerBytes", width) ||
            !((machine == IMAGE_FILE_MACHINE_AMD64 && width == 8) || (machine == IMAGE_FILE_MACHINE_I386 && width == 4)))
            return result;
        result.addresses.reserve(list->size() - 1);
        for (std::size_t i = 1; i < list->size(); ++i) {
            std::uint64_t pc = 0;
            if (!storage::GetNumber((*list)[i], "address", pc) || !pc) return result;
            result.addresses.push_back(pc);
        }
        result.machine = machine;
        return result;
    }

    JsonValue CompareCallers(const CallerSnapshot& a, const CallerSnapshot& b)
    {
        const auto number = [](std::size_t value) { return storage::Text(std::to_string(value)); };
        const auto* location = !a.exceptionAddress || !b.exceptionAddress ? "unknown" :
            a.exceptionAddress == b.exceptionAddress ? "same" : "different";
        const char* comparison = "unknown";
        const char* reason = nullptr;
        JsonValue matched, difference;
        if (!a.machine || !b.machine) reason = "unwind-unavailable";
        else if (a.machine != b.machine) reason = "architecture-changed";
        else if (a.addresses.empty() || b.addresses.empty()) reason = "context-only";
        else {
            const auto common = (std::min)(a.addresses.size(), b.addresses.size());
            std::size_t i = 0;
            while (i < common && a.addresses[i] == b.addresses[i]) ++i;
            matched = number(i);
            if (i < common) difference = number(i + 1); // Original zero-based frame index, excluding context.
            if (!a.complete || !b.complete) reason = "partial-unwind";
            else if (i < common || a.addresses.size() != b.addresses.size()) {
                comparison = "different";
                reason = i < common ? "address-mismatch" : "length-mismatch";
            } else {
                comparison = "same";
                reason = "complete-match";
            }
        }
        ++exceptionAddresses[location];
        ++callerAddresses[comparison];
        ++callerReasons[reason];
        return JsonValue::makeObject({
            {"exceptionAddress", storage::Text(location)}, {"callerAddresses", storage::Text(comparison)},
            {"reason", storage::Text(reason)}, {"previousCallerCount", a.machine ? number(a.addresses.size()) : JsonValue{}},
            {"currentCallerCount", b.machine ? number(b.addresses.size()) : JsonValue{}},
            {"matchingPrefixCallers", std::move(matched)}, {"firstDifferenceFrameIndex", std::move(difference)}});
    }

    Json DescribeCallers() const
    {
        return Json::object({{L"exceptionAddress", ExceptionStackCoverage::Frequencies(exceptionAddresses)},
            {L"callerAddresses", ExceptionStackCoverage::Frequencies(callerAddresses)},
            {L"reasons", ExceptionStackCoverage::Frequencies(callerReasons)}});
    }

    // A larger gap can result from a lower StackLimit alone. Compare each SP
    // with its own limit and separately with the pre-exhaustion interval.
    JsonValue Distance(const Pending& prior, const Reading& later)
    {
        const auto& at = prior.distance->observation;
        const auto& before = prior.distance->beforeExhaustion;
        const auto issueFor = [](const Reading& a, const Reading& b) -> const char* {
            if (const auto* issue = ExceptionStackCoverage::MovementIssue(b, &a, true)) return issue;
            if (!a.located || !b.located) return "sp-unavailable";
            return a.Inside() && b.Inside() ? nullptr : "sp-outside-range";
        };
        const char* issue = issueFor(at, later);
        const char* range = issue ? issue : !before ? "no-linked-prior-non-exhaustion" : issueFor(*before, at);
        if (!range) {
            const bool atInside = at.sp >= before->limit; // All three have the same exclusive upper bound.
            const bool laterInside = later.sp >= before->limit;
            range = atInside ? (laterInside ? "inside-both" : "inside-then-outside") :
                (laterInside ? "outside-then-inside" : "outside-both");
        }
        const auto number = [](std::uint64_t n) { return storage::Text(std::to_string(n)); };
        const auto gap = [&](const Reading& p) { return p.Inside() ? number(p.sp - p.limit) : JsonValue{}; };
        JsonValue direction, delta;
        if (!issue) {
            const auto a = at.sp - at.limit, b = later.sp - later.limit;
            direction = storage::Text(b > a ? "larger" : b < a ? "smaller" : "same");
            delta = number(b > a ? b - a : a - b);
        }
        const auto* state = issue ? issue : "compared";
        ++laterNonExhaustions;
        ++distanceStates[state];
        ++priorRangeStates[range];
        return JsonValue::makeObject({
            {"state", storage::Text(state)}, {"applicationRecovered", storage::Text("unknown")},
            {"exhaustionOrdinal", number(at.ordinal)}, {"exhaustionSha256", storage::Text(at.sha)},
            {"continuationOrdinal", number(prior.receiptOrdinal)}, {"continuationSha256", storage::Text(prior.receiptSha)},
            {"elapsedQpcTicks", number(later.observed - at.observed)}, {"qpcFrequency", number(at.frequency)},
            {"exhaustionGapBytes", gap(at)}, {"laterGapBytes", gap(later)},
            {"gapDirection", std::move(direction)}, {"gapDeltaBytes", std::move(delta)},
            {"priorRangePosition", storage::Text(range)},
            {"priorOrdinal", before ? number(before->ordinal) : JsonValue{}},
            {"priorSha256", before ? storage::Text(before->sha) : JsonValue{}},
            {"priorStackLimit", before && before->bounds ? number(before->limit) : JsonValue{}},
            {"priorStackBase", before && before->bounds ? number(before->base) : JsonValue{}}});
    }

    Json DescribeDistance() const
    {
        return Json::object({{L"acceptedFirstChanceExhaustionContinuations", Json::count(acceptedFirstChance)},
            {L"laterFirstChanceNonExhaustions", Json::count(laterNonExhaustions)},
            {L"states", ExceptionStackCoverage::Frequencies(distanceStates)},
            {L"priorRangePositions", ExceptionStackCoverage::Frequencies(priorRangeStates)}});
    }

    std::optional<JsonValue> Visit(const project::ArchivedNativeExecution& record,
        std::uint64_t ordinal, PageFields* page = nullptr)
    {
        const bool returned = page != nullptr;
        const auto& doc = record.document;
        const bool observation = storage::IsString(doc, "kind", "native-exception-v1");
        if (!observation && !storage::IsString(doc, "kind", "native-exception-continuation-v1")) return {};
        auto key = ExceptionStackCoverage::Identity(doc);
        if (!key) {
            // No reliable thread to invalidate. Never bridge a gap of unknown ownership.
            if (trackSeries || trackDistance) lastUnknownThread = ordinal;
            return {};
        }
        // Any intervening observation or mismatched receipt consumes the candidate.
        auto previous = pending.extract(*key);
        if (previous && previous.mapped().series && previous.mapped().series->firstOrdinal <= lastUnknownThread)
            previous.mapped().series.reset();
        if (previous && previous.mapped().ordinal <= lastUnknownThread)
            previous.mapped().distance.reset();
        const auto* behavior = doc.find("stackBehavior");
        const auto* identity = behavior ? behavior->find("strongIdentity") : nullptr;
        const auto* context = behavior ? behavior->find("exceptionContext") : nullptr;
        const auto* event = doc.find("event");
        const auto* exception = doc.find("exception");
        const auto* chance = exception ? exception->find("firstChance") : nullptr;
        bool strong = false, first = false;
        std::uint64_t serial = 0, observed = 0, frequency = 0, address = 0, code = 0, sequence = 0;
        if (!identity || !identity->tryGetBool(strong) || !strong || !context ||
            !event || !storage::GetNumber(*event, "serial", serial) || !serial ||
            !storage::GetNumber(doc, "observedQpc", observed) || !observed ||
            !storage::GetNumber(doc, "qpcFrequency", frequency) || !frequency ||
            !storage::GetNumber(doc, "recordSequence", sequence) || !sequence ||
            !chance || !chance->tryGetBool(first) || !storage::GetNumber(*exception, "address", address) ||
            !storage::GetNumber(*exception, "code", code)) return {};
        const bool exhausted = code == EXCEPTION_STACK_OVERFLOW && storage::IsString(*behavior, "exhaustion", "true");
        if (!observation) {
            if (!previous) return {};
            auto& prior = previous.mapped();
            const auto* receipt = doc.find("continuation");
            std::uint64_t disposition = 0;
            if (prior.receiptOrdinal || prior.ordinal >= ordinal || prior.sequence >= sequence ||
                prior.serial != serial || prior.observed != observed || prior.frequency != frequency ||
                prior.code != code || (code == EXCEPTION_STACK_OVERFLOW && !exhausted) ||
                prior.address != address || prior.firstChance != first || !receipt ||
                !storage::GetNumber(*receipt, "disposition", disposition) || disposition != DBG_EXCEPTION_NOT_HANDLED)
                return {};
            // A failed receipt belongs to this event too, but cannot start a new link.
            if (page && exhausted) page->receiptFor = prior.ordinal;
            if (!storage::IsString(*context, "continuationAccepted", "true")) return {};
            prior.receiptOrdinal = ordinal;
            prior.receiptSha = record.sha256;
            prior.sequence = sequence;
            if (prior.distance) {
                // The receipt repeats the same snapshot. Never substitute a
                // different measurement from it for the archived observation.
                const auto receiptPoint = ExceptionStackCoverage::Measure(record, ordinal);
                const auto geometry = [](const Reading& p) {
                    return std::tie(p.bounds, p.allocated, p.located, p.base, p.limit, p.allocation, p.sp);
                };
                if (geometry(receiptPoint) != geometry(prior.distance->observation))
                    prior.distance.reset();
                else if (returned && exhausted) ++acceptedFirstChance;
            }
            if (prior.series && exhausted) {
                prior.series->receiptOrdinal = ordinal;
                prior.series->receiptSha = record.sha256;
            }
            pending.insert(std::move(previous));
            return {};
        }
        // Build the next candidate before checking the predecessor. An invalid
        // predecessor must not erase an independently observed new exhaustion.
        Pending* current = nullptr;
        const bool measure = trackDistance && first && (exhausted ||
            (code != EXCEPTION_STACK_OVERFLOW && storage::IsString(*behavior, "exhaustion", "false")));
        if (measure || exhausted || (trackSeries && first && code != EXCEPTION_STACK_OVERFLOW &&
            previous && previous.mapped().series)) {
            current = &pending.emplace(std::move(*key), Pending{
                ordinal, serial, observed, frequency, address, sequence, first, record.sha256, 0, {}, code, {}, {}}).first->second;
            if (measure) {
                current->distance = std::make_unique<DistancePoint>();
                current->distance->observation = ExceptionStackCoverage::Measure(record, ordinal);
            }
            if (trackSeries && exhausted && first) {
                current->series = Series{ordinal, ordinal, observed, 1, 0, record.sha256, record.sha256, 0, {}, {}};
                if (trackCallers) current->series->callers = ReadCallers(doc, address, page ? page->summary : nullptr);
            }
        }
        if ((!returned && !trackSeries && !trackDistance) || !previous || !storage::IsString(*context, "sameThreadAfterAcceptedContinuation", "true"))
            return {};
        const auto& prior = previous.mapped();
        std::optional<detection::NativeExceptionContinuationSource> source;
        if (!prior.receiptOrdinal || prior.receiptOrdinal >= ordinal || prior.sequence >= sequence ||
            prior.serial >= serial || prior.frequency != frequency || prior.observed >= observed ||
            !detection::ReadNativeExceptionContextPredecessor(*context, source) || !source ||
            source->event.serial != prior.serial || source->recordSequence != prior.sequence ||
            source->exceptionCode != prior.code || source->exceptionAddress != prior.address ||
            source->firstChance != prior.firstChance) return {};
        if (current && current->distance && prior.distance) {
            if (exhausted && !prior.distance->observation.exhaustion)
                current->distance->beforeExhaustion = std::move(prior.distance->observation);
            else if (!exhausted && prior.distance->observation.exhaustion && page)
                page->distance = Distance(prior, current->distance->observation);
        }
        const auto number = [](std::uint64_t value) { return storage::Text(std::to_string(value)); };
        if (first && current && prior.series && prior.series->receiptOrdinal) {
            auto& earlier = *previous.mapped().series;
            if (!exhausted) {
                ++earlier.between;
                current->series = std::move(earlier);
            } else {
                auto& next = *current->series;
                next.firstOrdinal = earlier.firstOrdinal;
                next.firstSha = earlier.firstSha;
                next.occurrence = earlier.occurrence + 1;
                if (page) {
                    ++recurrences;
                    if (earlier.between) ++afterIntervening;
                    maximumOccurrence = (std::max)(maximumOccurrence, next.occurrence);
                    if (trackCallers) page->callers = CompareCallers(earlier.callers, next.callers);
                    page->recurrence = JsonValue::makeObject({
                        {"firstOrdinal", number(earlier.firstOrdinal)}, {"firstSha256", storage::Text(earlier.firstSha)},
                        {"previousOrdinal", number(earlier.lastOrdinal)}, {"previousSha256", storage::Text(earlier.lastSha)},
                        {"previousContinuationOrdinal", number(earlier.receiptOrdinal)},
                        {"previousContinuationSha256", storage::Text(earlier.receiptSha)},
                        {"occurrence", number(next.occurrence)}, {"interveningObservations", number(earlier.between)},
                        {"elapsedQpcTicks", number(observed - earlier.lastObserved)}, {"qpcFrequency", number(frequency)}});
                }
            }
        }
        if (!returned || prior.code != EXCEPTION_STACK_OVERFLOW) return {};
        const char* outcome = first ? (exhausted ? "another-first-chance-exhaustion" : "other-first-chance") :
            (storage::IsString(*context, "repeatedSecondChance", "true") ? "second-chance-match" : "other-second-chance");
        ++outcomes[outcome];
        ++linked;
        return JsonValue::makeObject({
            {"outcome", storage::Text(outcome)},
            {"exhaustionOrdinal", number(prior.ordinal)}, {"exhaustionSha256", storage::Text(prior.sha)},
            {"continuationOrdinal", number(prior.receiptOrdinal)}, {"continuationSha256", storage::Text(prior.receiptSha)},
            {"elapsedQpcTicks", number(observed - prior.observed)}, {"qpcFrequency", number(frequency)}});
    }

    Json Describe() const
    {
        return Json::object({{L"linked", Json::count(linked)}, {L"outcomes", ExceptionStackCoverage::Frequencies(outcomes)}});
    }
    Json DescribeSeries() const
    {
        return Json::object({{L"recurrences", Json::count(recurrences)},
            {L"afterInterveningObservations", Json::count(afterIntervening)},
            {L"maximumOccurrence", Json::count(maximumOccurrence)}});
    }
};

// Index only requested observations on the current page. Receipts, later
// exceptions and the final event journal may be on different pages.
struct ExceptionHistoryIndex {
    using Archive = project::ArchivedNativeExecution;
    using Owner = std::tuple<std::string, std::string, std::string, std::uint64_t, std::uint64_t>;
    struct Event {
        Owner key;
        std::string process;
        std::uint64_t serial = 0;
        bool journal = false, observation = false;
    };
    struct Session {
        std::string process;
        std::uint64_t lastSerial = 0;
        bool journalSeen = false, conflict = false;
        JsonValue terminal, exit;

        void Advance(const Event& event)
        {
            if (event.journal) {
                if (journalSeen) conflict = true;
                journalSeen = true;
                return;
            }
            if (journalSeen || process != event.process || !event.serial ||
                (event.observation ? event.serial <= lastSerial : event.serial != lastSerial)) conflict = true;
            if (event.observation) lastSerial = event.serial;
        }
    };
    struct Observation {
        Session* session = nullptr;
        std::uint64_t serial = 0, tid = 0, nextSerial = 0;
        JsonValue continuation, next;
        bool covered = false;
    };
    struct FirstFrame {
        Session* session = nullptr;
        std::uint64_t serial = 0, tid = 0, pc = 0, addressLimit = 0;
        const char* state = nullptr;
        JsonValue load;

        void Match(const control::NativeImageLoadEvidence& evidence)
        {
            // A closed observer marks the end of observation. An actual
            // unload, replacement or exit has its own event in the stream.
            const control::NativeImageLoadObservation* found = nullptr;
            bool uncertain = false;
            for (const auto& item : evidence.Loads()) {
                const auto& source = item.load;
                if (source.source.event.serial >= serial || (item.endedBy && item.endedBy->serial <= serial)) continue;
                if (item.state == control::NativeImageLoadRecordState::StreamUncertain ||
                    (!item.endedBy && item.state != control::NativeImageLoadRecordState::ObserverEnded) ||
                    !source.imageBase) return;
                const auto base = *source.imageBase;
                if (base > pc || pc - base >= UINT32_MAX) continue;
                // A missing declaration might contain this PC. It cannot
                // silently turn a second candidate into a unique result.
                const auto size = source.fileDeclaredSizeOfImage;
                if (!size || !*size || *size > addressLimit - base) {
                    uncertain = true;
                    continue;
                }
                if (pc - base >= *size) continue;
                if (found) { state = "ambiguous-range"; return; }
                found = &source;
            }
            if (uncertain) { state = "range-unavailable"; return; }
            if (!found) { state = "outside-declared-ranges"; return; }
            state = "declared-range-match";
            load = storage::Object({
                {"kind", storage::Text(found->kind == control::NativeImageLoadKind::ProcessCreate ? "process-create" : "module-load")},
                {"serial", storage::Number(found->source.event.serial)}, {"imageBase", storage::Number(*found->imageBase)},
                {"fileDeclaredSizeOfImage", JsonValue::makeUInt(*found->fileDeclaredSizeOfImage)},
                {"offset", storage::Number(pc - *found->imageBase)}});
        }
    };
    std::map<Owner, Session> sessions;
    std::map<std::uint64_t, Observation> rows;
    std::map<std::uint64_t, FirstFrame> frames;
    ExceptionStackCoverage::Counts frameStates;
    std::uint64_t matchedFrames = 0;
    AfterExhaustion follow;

    void Index(const Archive& record, std::uint64_t ordinal, bool showOutcomes, bool showFrames)
    {
        const auto& doc = record.document;
        const auto* behavior = doc.find("stackBehavior");
        if (!storage::IsString(doc, "kind", "native-exception-v1")) return;
        auto* frame = showFrames ? &frames[ordinal] : nullptr;
        auto* row = showOutcomes && behavior && storage::IsString(*behavior, "exhaustion", "true") ? &rows[ordinal] : nullptr;
        if (!behavior || (!frame && !row)) return;
        const auto key = ExceptionStackCoverage::Identity(doc);
        const auto* strong = behavior->find("strongIdentity");
        const auto* exception = doc.find("exception");
        std::uint64_t code = 0, serial = 0;
        bool verified = false;
        if (!key || !strong || !strong->tryGetBool(verified) || !verified ||
            !exception || !storage::GetNumber(*doc.find("event"), "serial", serial) || !serial) return;
        if (row && (!storage::GetNumber(*exception, "code", code) || code != EXCEPTION_STACK_OVERFLOW)) row = nullptr;
        if (frame) {
            // Revalidate the archived same-event unwind and context binding.
            // An exception address alone cannot stand in for the first PC.
            const auto stack = project::ReadNativeExceptionHistoryPrefix(doc);
            std::uint64_t error = 0;
            if (!stack || stack->frames.empty() || !storage::GetNumber(doc, "stackCaptureError", error) || error ||
                stack->exceptionUnwind->stop == control::NativeExceptionUnwindStop::ContextUnavailable) frame = nullptr;
            else {
                const auto limit = stack->exceptionUnwind->pointerBytes == 4 ? 0x100000000ULL : 0x0000800000000000ULL;
                const auto pc = stack->frames.front().address;
                if (!pc || pc >= limit) frame = nullptr;
                else { frame->pc = pc; frame->addressLimit = limit; }
            }
        }
        if (!row && !frame) return;
        const auto& [session, epoch, backend, process, pid, created, tid, threadCreated] = *key;
        auto& owner = sessions[{session, epoch, backend, pid, created}];
        if (!owner.process.empty() && owner.process != process) owner.conflict = true;
        owner.process = process;
        if (row) { row->session = &owner; row->tid = tid; row->serial = serial; }
        if (frame) { frame->session = &owner; frame->tid = tid; frame->serial = serial; }
    }

    void Journal(Session& session, const Archive& record, std::uint64_t ordinal,
        std::string_view projectId, std::string_view sample)
    {
        if (session.conflict || !session.lastSerial) return;
        // ReadNativeExecution validated the optional outer sampling scope.
        // The strict loader replay takes only the original journal document.
        auto fields = *record.document.asObject();
        std::erase_if(fields, [](const auto& field) { return field.first == "samplingScope"; });
        std::shared_ptr<const control::NativeImageLoadEvidence> evidence;
        if (!project::ValidateNativeImageLoadJournalDocument(storage::Object(std::move(fields)), projectId, sample, &evidence) ||
            !evidence || !evidence->Closed() || !evidence->JournalComplete()) return;
        const auto through = evidence->ObservedThrough();
        if (!through || through->serial < session.lastSerial) return;
        std::uint64_t last = 0;
        const auto& entries = evidence->Journal();
        for (const auto& entry : entries) {
            if (entry.kind == control::NativeImageLoadJournalKind::Close && &entry == &entries.back()) break;
            if (entry.kind != control::NativeImageLoadJournalKind::Events || !entry.observation ||
                !entry.firstSerial || entry.firstSerial - 1 != last) return;
            const auto& event = *entry.observation;
            last = event.source.event.serial;
            if (last < entry.firstSerial) return;
            if (event.kind == control::NativeImageLoadKind::ProcessExit) {
                if (event.debugEventCode != EXIT_PROCESS_DEBUG_EVENT || !event.exitCode ||
                    last != entry.firstSerial || last != through->serial || last <= session.lastSerial) return;
                session.exit = storage::Object({{"serial", storage::Number(last)},
                    {"tid", JsonValue::makeUInt(event.tid)}, {"exitCode", JsonValue::makeUInt(*event.exitCode)}});
            }
        }
        if (last != through->serial) return;
        // Only Other runs of the same debug event code and TID are coalesced.
        // They carry neither exception details nor thread creation time.
        const auto matches = [&](std::uint64_t serial, std::uint64_t tid) {
            const auto it = std::lower_bound(entries.begin(), entries.end(), serial,
                [](const auto& entry, std::uint64_t value) {
                    return entry.observation && entry.observation->source.event.serial < value;
                });
            return it != entries.end() && it->observation && it->firstSerial <= serial &&
                it->observation->kind == control::NativeImageLoadKind::Other &&
                it->observation->debugEventCode == EXCEPTION_DEBUG_EVENT && it->observation->tid == tid;
        };
        for (auto& [origin, row] : rows)
            if (row.session == &session)
                row.covered = matches(row.serial, row.tid) && (!row.nextSerial || matches(row.nextSerial, row.tid));
        if (!frames.empty()) {
            const auto& invalidations = evidence->MappingInvalidations();
            const bool uncertain = std::any_of(invalidations.begin(), invalidations.end(),
                [](const auto& fact) { return fact.qualificationRevoked || fact.conflict; }) ||
                std::any_of(evidence->Loads().begin(), evidence->Loads().end(), [](const auto& item) {
                    return item.load.kind == control::NativeImageLoadKind::ProcessCreate && item.load.source.event.serial != 1;
                });
            if (!uncertain) for (auto& [origin, frame] : frames)
                if (frame.session == &session && matches(frame.serial, frame.tid)) frame.Match(*evidence);
        }
        session.terminal = storage::Object({{"ordinal", storage::Number(ordinal)}, {"sha256", storage::Text(record.sha256)},
            {"observerClosed", JsonValue::makeBool(true)}, {"observedThroughSerial", storage::Number(last)}});
    }

    static std::optional<Event> Identify(const JsonValue& doc)
    {
        Event result;
        result.journal = project::IsNativeImageLoadJournalDocument(doc);
        if (!result.journal && !Ksword::Evidence::IsNativeExceptionDocument(doc)) return {};
        const auto* event = doc.find("event");
        const auto* target = doc.find("target");
        const auto* pid = target ? target->find("pid") : nullptr;
        auto& [session, epoch, backend, processId, creation] = result.key;
        if ((!result.journal && !event) || !pid || !pid->tryGetU64(processId) || !storage::GetNumber(*target, "creationFileTime", creation) ||
            !storage::GetString(doc, "sessionId", session) || !storage::GetString(doc, "epoch", epoch) ||
            !storage::GetString(result.journal ? doc : *event, "backendInstanceId", backend)) return {};
        if (!result.journal) {
            storage::GetString(*target, "processInstanceId", result.process);
            if (!storage::GetNumber(*event, "serial", result.serial)) result.serial = 0;
            result.observation = storage::IsString(doc, "kind", "native-exception-v1");
        }
        return result;
    }

    void Visit(const Archive& record, std::uint64_t ordinal, std::string_view projectId, std::string_view sample)
    {
        const auto& doc = record.document;
        const auto event = Identify(doc);
        if (!event) return;
        const auto found = sessions.find(event->key);
        if (found == sessions.end()) return;
        auto& owner = found->second;
        owner.Advance(*event);
        if (event->journal) return Journal(owner, record, ordinal, projectId, sample);
        if (rows.empty()) return;
        const auto thread = ExceptionStackCoverage::Identity(doc);
        if (!thread) {
            // A gap in one session must not change outcomes for another page owner.
            std::erase_if(follow.pending, [&](const auto& item) {
                const auto& [s, e, b, process, pidValue, created, tid, threadTime] = item.first;
                return std::tie(s, e, b, pidValue, created) == event->key;
            });
            return;
        }
        // Reuse the exact predecessor and receipt checks of --after-exhaustion.
        // Only page origins can become pending, even during a long suffix scan.
        const bool origin = rows.contains(ordinal);
        if (!origin && !follow.pending.contains(*thread)) return;
        AfterExhaustion::PageFields fields{};
        auto link = follow.Visit(record, ordinal, &fields);
        if (event->observation && !origin) follow.pending.erase(*thread);
        if (fields.receiptFor) {
            const auto& receipt = *doc.find("continuation");
            rows.at(fields.receiptFor).continuation = storage::Object({
                {"ordinal", storage::Number(ordinal)}, {"sha256", storage::Text(record.sha256)},
                {"continued", *receipt.find("continued")}, {"disposition", *receipt.find("disposition")},
                {"error", *receipt.find("error")}});
        }
        std::uint64_t previous = 0;
        if (link && storage::GetNumber(*link, "exhaustionOrdinal", previous)) {
            auto& row = rows.at(previous);
            row.nextSerial = event->serial;
            row.next = storage::Object({{"ordinal", storage::Number(ordinal)}, {"sha256", storage::Text(record.sha256)},
                {"outcome", *link->find("outcome")}});
        }
    }

    std::uint64_t accepted = 0, failed = 0, later = 0, second = 0, closed = 0, exited = 0;
    JsonValue DescribeFrame(const FirstFrame& frame)
    {
        // A conflicting suffix, including a second terminal journal, revokes
        // any result provisionally computed while visiting the first one.
        const bool verified = frame.session && frame.state && !frame.session->conflict && !frame.session->terminal.isNull();
        const auto* state = !frame.pc ? "frame-unavailable" : verified ? frame.state : "journal-unverified";
        ++frameStates[state];
        if (verified && !frame.load.isNull()) ++matchedFrames;
        return storage::Object({{"state", storage::Text(state)}, {"framePc", frame.pc ? storage::Number(frame.pc) : JsonValue{}},
            {"terminalJournal", verified ? frame.session->terminal : JsonValue{}}, {"load", verified ? frame.load : JsonValue{}},
            {"actualMappingVerified", JsonValue{}}, {"callerRecovery", JsonValue{}}});
    }

    Json FrameSummary() const
    {
        return Json::object({{L"observations", Json::count(frames.size())}, {L"matched", Json::count(matchedFrames)},
            {L"states", ExceptionStackCoverage::Frequencies(frameStates)}});
    }

    JsonValue Describe(const Observation& row)
    {
        bool continued = false;
        if (const auto* value = row.continuation.find("continued"); value && value->tryGetBool(continued))
            continued ? ++accepted : ++failed;
        if (!row.next.isNull()) {
            ++later;
            if (storage::IsString(row.next, "outcome", "second-chance-match")) ++second;
        }
        const bool terminal = row.session && row.covered && !row.session->conflict && !row.session->terminal.isNull();
        if (terminal) {
            ++closed;
            if (!row.session->exit.isNull()) ++exited;
        }
        return storage::Object({{"continuation", row.continuation}, {"nextException", row.next},
            {"terminalJournal", terminal ? row.session->terminal : JsonValue{}},
            {"processExit", terminal ? row.session->exit : JsonValue{}},
            {"applicationRecovery", JsonValue{}}, {"exceptionCausedExit", JsonValue{}}});
    }

    Json Summary() const
    {
        return Json::object({{L"observations", Json::count(rows.size())}, {L"acceptedContinuations", Json::count(accepted)},
            {L"failedContinuations", Json::count(failed)}, {L"laterSameThreadExceptions", Json::count(later)},
            {L"secondChanceMatches", Json::count(second)}, {L"observersClosed", Json::count(closed)},
            {L"processExits", Json::count(exited)}});
    }
};

// 输入项目、采样和段号游标，分页列出原生观察摘要；完整原文沿execution read读取。
Result History(const Args& args)
{
    const auto sample = Sample(args); // 规范采样UUID，禁止把当前进程身份当采样身份。
    const auto after = args.has(L"--after") ? args.integer(L"--after") : 0; // 已消费的原生段号。
    const auto limit = args.has(L"--limit") ? args.integer(L"--limit") : 32; // 单页摘要数量。
    if (!limit || limit > 128)
    {
        throw std::invalid_argument("--after must be a uint64; --limit must be 1..128");
    }
    project::ProjectDocument document; // 当前命令独占只读项目，不启动任何实时会话。
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !status)
    {
        return Failed(status);
    }
    project::SampleRecord frozen; // 空历史也必须属于已登记采样，随机UUID不冒充成功空结果。
    if (const auto status = document.ReadSample(sample, frozen); !status)
    {
        return Failed(status);
    }
    const auto currentRules = args.has(L"--current-stack-rules")
        ? detection::LoadStackBehaviorRuleDatabase() : std::shared_ptr<const detection::StackBehaviorRuleDatabase>{};
    std::optional<ExceptionStackCoverage> coverage;
    if (args.has(L"--stack-coverage")) coverage.emplace();
    std::optional<AfterExhaustion> follow;
    const bool afterExhaustion = args.has(L"--after-exhaustion");
    const bool callers = args.has(L"--exhaustion-callers");
    const bool series = callers || args.has(L"--exhaustion-series");
    const bool distance = args.has(L"--exhaustion-distance");
    if (afterExhaustion || series || distance) {
        follow.emplace().trackSeries = series;
        follow->trackCallers = callers;
        follow->trackDistance = distance;
    }
    const bool showOutcomes = args.has(L"--exhaustion-outcomes");
    const bool showFrames = args.has(L"--first-frame-module");
    Ksword::Evidence::NativeExecutionHistoryCursor pageCursor;
    auto* pagePrefix = (showOutcomes || showFrames) && after < Ksword::Evidence::NativePagePrefixLimit ? &pageCursor : nullptr;
    std::vector<ExceptionHistoryIndex::Event> prefixEvents;
    Ksword::Evidence::NativeExecutionHistoryVisitor prefix;
    if ((coverage || follow || pagePrefix) && after) prefix = [&](const auto& record, std::uint64_t ordinal) {
        if (coverage) coverage->Prefix(record, ordinal);
        if (follow) follow->Visit(record, ordinal);
        if (pagePrefix) {
            if (auto event = ExceptionHistoryIndex::Identify(record.document)) prefixEvents.push_back(std::move(*event));
        }
    };
    const auto history = Ksword::Evidence::ReadNativeExecutionHistoryPage(document, sample, after, limit,
        {}, currentRules.get(), prefix, pagePrefix);
    if (history.state == Ksword::Evidence::NativeHistoryState::Failed)
    {
        return Failed(history.problem, &history.stackReplayProblem);
    }
    std::optional<ExceptionHistoryIndex> outcomes;
    if (showOutcomes || showFrames) {
        outcomes.emplace();
        for (std::size_t i = 0; i < history.records.size(); ++i)
            outcomes->Index(history.records[i], history.firstOrdinal + i, showOutcomes, showFrames);
        if (!outcomes->sessions.empty()) {
            const auto visit = [&](const auto& record, std::uint64_t ordinal) {
                outcomes->Visit(record, ordinal, document.Info()->projectId, sample);
            };
            const auto consumePage = [&] {
                // Before the first page origin no receipt can be pending. Only
                // owner order and an earlier journal can invalidate a terminal.
                for (const auto& event : prefixEvents)
                    if (auto it = outcomes->sessions.find(event.key); it != outcomes->sessions.end())
                        it->second.Advance(event);
                for (std::size_t i = 0; i < history.records.size(); ++i)
                    visit(history.records[i], history.firstOrdinal + i);
            };
            if (!after && !history.hasMore) {
                consumePage();
            } else {
                // The reader rechecks the directory and sample. An unbroken
                // read-only pin from before each strict read protects the page
                // hashes. Otherwise it starts at 1 and we compare every page hash.
                bool samePage = true, started = false;
                const auto scan = Ksword::Evidence::VisitNativeExecutionHistory(document, sample,
                    [&](const auto& record, std::uint64_t ordinal) {
                        if (!started && ordinal > 1) consumePage();
                        started = true;
                        if (ordinal >= history.firstOrdinal && ordinal - history.firstOrdinal < history.records.size() &&
                            record.sha256 != history.records[ordinal - history.firstOrdinal].sha256) samePage = false;
                        if (samePage) visit(record, ordinal);
                    }, {}, pagePrefix);
                if (scan.state == Ksword::Evidence::NativeHistoryState::Failed)
                    return Failed(scan.problem, &scan.stackReplayProblem);
                if (!samePage || scan.state != Ksword::Evidence::NativeHistoryState::Complete ||
                    (scan.reusedRecords && scan.reusedRecords != history.verifiedRecords) ||
                    scan.totalRecords != history.totalRecords || scan.verifiedRecords != history.totalRecords)
                    return Failed(storage::Failure(project::ProjectError::Corrupt,
                        showOutcomes ? "nativeExhaustionHistoryChanged" : "nativeFirstFrameHistoryChanged"));
                if (!started && scan.reusedRecords) consumePage(); // Terminal page, no suffix.
            }
        }
    }
    pageCursor.Reset();
    std::vector<Json> records; // 单页只保存摘要；不重复输出18寄存器和全部NX范围。
    for (std::size_t index = 0; index < history.records.size(); ++index)
    {
        const auto& record = history.records[index]; // 本页已核验原记录，索引不充当raw-native段号。
        const auto ordinal = history.firstOrdinal + static_cast<std::uint64_t>(index); // 分页后的真实物理段号。
        const auto source = Ksword::Evidence::NativeExecutionHistorySource(record, ordinal,
            index < history.stackReplay.size() ? history.stackReplay[index] : JsonValue{}); // 同循环的状态随原文一起交三端。
        const auto sourceDocument = detection::NativeDestinationEntryHistory::WithComparison(detection::WithNativeImageWriteExecutionAssociation(
            Ksword::Evidence::WithNativeStorePropagationHistory(source.sourceDocument, history.storePropagationHistory, ordinal),
            history.imageWriteAssociationHistory, ordinal), history.destinationEntryHistory, ordinal); // 同次历史成功快照。
        const auto* exceptionSummary = source.sourceDocument.find("exceptionSummary");
        if (coverage) coverage->Add(record.document, exceptionSummary);
        auto fields = *sourceDocument.asObject(); // 复制来源坐标后只替换native为摘要，原记录不变。
        if (outcomes) {
            if (const auto it = outcomes->rows.find(ordinal); it != outcomes->rows.end())
                fields.emplace_back("exhaustionOutcome", outcomes->Describe(it->second));
            if (const auto it = outcomes->frames.find(ordinal); it != outcomes->frames.end())
                fields.emplace_back("firstFrameModule", outcomes->DescribeFrame(it->second));
        }
        if (follow) {
            AfterExhaustion::PageFields page{exceptionSummary, {}, {}, {}};
            if (auto link = follow->Visit(record, ordinal, &page); afterExhaustion && link)
                fields.emplace_back("afterExhaustion", std::move(*link));
            if (!page.recurrence.isNull()) fields.emplace_back("exhaustionSeries", std::move(page.recurrence));
            if (!page.callers.isNull()) fields.emplace_back("exhaustionCallers", std::move(page.callers));
            if (!page.distance.isNull()) fields.emplace_back("exhaustionDistance", std::move(page.distance));
        }
        std::erase_if(fields, [](const auto& field) { return field.first == "native" || field.first == "kind"; });
        fields.emplace_back("sourceKind", JsonValue::makeString("native-execution-history")); // 包装类型与原文kind不同名，不产生重复JSON键。
        const auto* kind = record.document.find("kind"); // 原始协议类型独立于包装类型。
        fields.emplace_back("kind", kind ? *kind : JsonValue{});
        if (const auto* policies = record.document.find("processMitigations"))
        {
            fields.emplace_back("processMitigations", *policies); // history摘要也保留原绑定快照，旧档缺项不补查。
        }
        const auto* stackFacts = record.document.find("facts"); // 新stack独立类型不进入旧execution字段摘要。
        const auto* stackKind = record.document.find("kind");
        std::string nativeKind; // 精确协议分型，不以存在同名facts字段猜测类型。
        const bool stackRecord = stackKind && stackKind->tryGetString(nativeKind) &&
            nativeKind == "native-stack-instruction-record-v1" || nativeKind == "native-stack-instruction-record-v2";
        if (stackRecord)
        {
            fields.emplace_back("facts", stackFacts ? *stackFacts : JsonValue{});
            fields.emplace_back("native", record.document); // 包括完整原behaviorAnalysis，Unknown另由stackReplay隔离。
        }
        else if (project::IsNativeSelectedStackDocument(record.document))
        {
            for (const auto* name : {"observation", "sequence", "target", "thread", "event", "binding", "declaration", "lease",
                "qualified", "reason", "error", "streamLoss", "recoveryPending"})
                fields.emplace_back(name, *record.document.find(name));
            fields.emplace_back("native", record.document); // 全部字节与nullable分析保留；不投影成执行或可用stopToken。
        }
        else if (project::IsNativeSelectedStackEvidenceDocument(record.document))
        {
            for (const auto* name : {"observation", "sequence", "operationId", "target", "timing", "anchor", "recovery", "ack", "cleanupComplete"})
                fields.emplace_back(name, *record.document.find(name));
            fields.emplace_back("native", record.document);
        }
        else if (project::IsNativeDebugThreadContinueDocument(record.document))
        {
            for (const auto* name : {"observation", "target", "thread", "event", "stop", "release", "continuation", "timing", "createEvidence"})
                fields.emplace_back(name, *record.document.find(name));
            fields.emplace_back("native", record.document); // 后置Continue结果不是取指或新的活停止票据。
        }
        else if (project::IsNativeDebugThreadEntryDocument(record.document))
        {
            for (const auto* name : {"observation", "target", "thread", "event", "stop", "reportedStartAddress",
                "mappingGeneration", "memoryType", "disposition", "admissionError", "timing"})
                fields.emplace_back(name, *record.document.find(name));
            if (const auto* relationship = record.document.find("establishedRelationship"))
                fields.emplace_back("establishedRelationship", *relationship);
            fields.emplace_back("native", record.document); // 原样历史事实，不借通用执行摘要生成IP/已执行。
        }
        else if (project::IsNativeImageLoadJournalDocument(record.document))
        {
            // 独立loader终态不经过执行摘要，不填造thread/IP/imageWrite。
            for (const auto* name : {"observation", "target", "event", "observerClosed", "journalComplete", "imageLoads", "imageWriteRestoration"})
            {
                const auto* value = record.document.find(name);
                fields.emplace_back(name, value ? *value : JsonValue{});
            }
            fields.emplace_back("native", record.document);
        }
        else if (Ksword::Evidence::IsNativeExceptionDocument(record.document))
        {
            // NativeExecutionHistorySource already derived this exact summary.
            if (!exceptionSummary || !exceptionSummary->asObject())
                throw std::logic_error("verified exception history summary missing");
            for (const auto& field : *exceptionSummary->asObject())
            {
                if (field.first != "kind")
                {
                    fields.push_back(field); // 原kind已独立加入，避免重复键。
                }
            }
            if (coverage && storage::IsString(record.document, "kind", "native-exception-v1"))
            {
                auto reading = coverage->Measure(record, ordinal);
                fields.emplace_back("stackBoundary", coverage->Boundary(reading));
                fields.emplace_back("stackMovement", coverage->Movement(record.document, std::move(reading)));
            }
            fields.emplace_back("native", record.document); // 格式作者正文完整保留，异常元数据不被执行摘要字段丢弃。
        }
        else
        {
            for (const auto* name : {"observation", "target", "thread", "instructionAddress", "imageWrite"})
            {
                const auto* value = record.document.find(name); // 执行和页写沿原摘要；异常不补造这些字段。
                fields.emplace_back(name, value ? *value : JsonValue{});
            }
        }
        records.push_back(Document(JsonValue::makeObject(std::move(fields))));
    }
    std::vector<std::pair<std::wstring, Json>> result{
        {L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sample))},
        {L"stream", Json::string(L"raw-native")}, {L"historical", Json::boolean(true)},
        {L"verifiedRecords", Json::count(history.verifiedRecords)},
        {L"totalRecords", Json::count(history.totalRecords)},
        {L"historyLimited", Json::boolean(history.state == Ksword::Evidence::NativeHistoryState::Limited)},
        {L"firstUnreadOrdinal", Json::count(history.failedOrdinal)},
        {L"after", Json::count(after)}, {L"nextAfter", Json::count(history.nextAfter)},
        {L"hasMore", Json::boolean(history.hasMore)},
        {L"records", Json::array(records)}};
    if (coverage) result.emplace_back(L"stackCoverage", coverage->Describe());
    if (afterExhaustion) result.emplace_back(L"afterExhaustion", follow->Describe());
    if (showOutcomes) result.emplace_back(L"exhaustionOutcomes", outcomes->Summary());
    if (showFrames) result.emplace_back(L"firstFrameModules", outcomes->FrameSummary());
    if (series) result.emplace_back(L"exhaustionSeries", follow->DescribeSeries());
    if (callers) result.emplace_back(L"exhaustionCallers", follow->DescribeCallers());
    if (distance) result.emplace_back(L"exhaustionDistance", follow->DescribeDistance());
    return {0, Json::object(result), {}};
}

// 显式完整store分析与普通分页分开；复用原Visit的一次核验及成功快照，无展示条数上限。
Result StoreHistory(const Args& args)
{
    const auto sample = Sample(args); // 仍定位已登记原采样，不使用当前进程/机器作为来源。
    project::ProjectDocument document; // 全程只读项目，没有目标或原writer访问。
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !status)
        return Failed(status);
    const auto history = Ksword::Evidence::VisitNativeExecutionHistory(document, sample, {});
    if (history.state != Ksword::Evidence::NativeHistoryState::Complete)
        return Failed(history.problem, &history.stackReplayProblem);
    if (!history.storePropagationHistory)
        return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeStoreHistorySnapshotUnavailable"));
    return {0, Document(project::DescribeNativeStorePropagationHistory(*history.storePropagationHistory)), {}};
}

// Two original passive snapshots and their saved stops, followed by one original
// entry RPM. All acquisition and archiving remain with their existing owners.
Result ImageContent(const Args& args)
{
    const auto sample = Sample(args);
    const detection::PassiveImageContentRequest request{
        args.integer(L"--baseline-native-ordinal"), args.integer(L"--baseline-memory-ordinal"),
        args.integer(L"--changed-native-ordinal"), args.integer(L"--changed-memory-ordinal"),
        args.integer(L"--entry-native-ordinal")};
    project::ProjectDocument document;
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadOnly); !status)
        return Failed(status);
    JsonValue report;
    if (const auto status = detection::ReadPassiveImageContent(document, sample, request, report); !status)
        return Failed(status);
    // Current read-side rules form a versioned optional extension. The strict
    // report, stored history and original entry/future qualifications stay intact.
    const auto rules = detection::LoadCurrentPassiveImageBehaviorRules();
    return {0, Document(detection::WithCurrentPassiveImageBehaviorRules(report, rules)), {}};
}

// 两条独立 lane 各自从首段核验，不能从旧实时快照回退拼接证据。
project::ProjectResult ReadMemoryChain(const project::ProjectDocument& document,
    std::string_view sample, std::uint64_t ordinal, project::ArchivedMemorySnapshot& out)
{
    out = {};
    if (!ordinal)
        return storage::Failure(project::ProjectError::InvalidArgument, "memorySnapshotOrdinal");
    std::optional<std::uint64_t> previous = 0;
    for (std::uint64_t index = 1;; ++index) {
        if (const auto status = project::ReadMemorySnapshot(document, sample, index, previous, out); !status) {
            out = {};
            return status;
        }
        previous = out.boundary.lastSequence;
        if (index == ordinal) break; // UINT64_MAX也是有效读取段号，不递增至0。
    }
    if (!out.imageFollowIndex.isNull()) return storage::Failure(project::ProjectError::Unsupported, "imageFollowIndexHasNoMemoryBytes");
    return {};
}

std::wstring BytesHex(std::string_view bytes)
{
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    result.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

Result ExecutionMemory(const Args& args)
{
    try {
        const auto sample = Sample(args);
        const auto nativeOrdinal = args.integer(L"--native-ordinal");
        const auto memoryOrdinal = args.integer(L"--memory-ordinal");
        const auto byteCount = args.has(L"--bytes") ? args.integer(L"--bytes") : 1;
        if (!nativeOrdinal || !memoryOrdinal ||
            !byteCount || byteCount > 15) {
            return Failed(storage::Failure(project::ProjectError::InvalidArgument,
                "nativeExecutionMemoryReadRequest"));
        }

        project::ProjectDocument document;
        if (const auto status = document.Open(args.require(L"--project")); !status) {
            return Failed(status);
        }
        project::ArchivedNativeExecution execution;
        if (const auto status = ReadNativeExecutionChain(document, sample, nativeOrdinal, execution); !status) {
            return Failed(status);
        }
        project::ArchivedMemorySnapshot memory;
        if (const auto status = ReadMemoryChain(document, sample, memoryOrdinal, memory); !status) {
            return Failed(status);
        }

        // 核心只接已核验的历史输入，并核对同一停点完整令牌及实际范围。
        // 不使用 nextInstructionAddress，也不访问目标或比较两路 QPC。
        detection::NativeExecutionMemoryMatch match;
        const auto associated = detection::AssociateNativeExecutionMemory(
            document.Info()->projectId, sample, execution, memory, byteCount, match);
        if (!associated) {
            return Failed(associated);
        }

        std::vector<Json> pageSequences;
        pageSequences.reserve(match.memoryRecordSequences.size());
        for (const auto sequence : match.memoryRecordSequences) {
            pageSequences.push_back(Json::count(sequence));
        }
        const auto nativeSource = Json::object({
            {L"stream", Json::string(L"raw-native")},
            {L"ordinal", Json::count(nativeOrdinal)},
            {L"segmentVerified", Json::boolean(true)},
            {L"sha256", Json::string(storage::WideAscii(execution.sha256))},
            {L"recordSequence", Json::count(execution.end.lastSequence)},
            {L"endOffset", Json::count(execution.end.byteOffset)},
            {L"blockOrdinal", Json::count(execution.end.blockOrdinal)},
            {L"document", Document(execution.document)}
        });
        const auto memorySource = Json::object({
            {L"stream", Json::string(L"raw-memory")},
            {L"ordinal", Json::count(memoryOrdinal)},
            {L"segmentVerified", Json::boolean(true)},
            {L"sha256", Json::string(storage::WideAscii(memory.sha256))},
            {L"recordSequences", Json::array(pageSequences)},
            {L"endOffset", Json::count(memory.boundary.byteOffset)},
            {L"lastSequence", Json::count(memory.boundary.lastSequence)},
            {L"blockOrdinal", Json::count(memory.boundary.blockOrdinal)},
            {L"plan", Document(memory.plan)}
        });
        return {0, Json::object({
            {L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
            {L"sampleId", Json::string(storage::WideAscii(sample))},
            {L"historical", Json::boolean(true)},
            {L"observation", Json::string(storage::WideAscii(match.observation))},
            {L"instructionAddress", Json::count(match.instructionAddress)},
            {L"byteCount", Json::count(match.bytes.size())},
            {L"bytesHex", Json::string(BytesHex(match.bytes))},
            {L"native", nativeSource},
            {L"memory", memorySource},
            {L"heldAtBothChecks", Json::boolean(match.heldAtBothChecks)},
            {L"bytesAtExecutionVerified", Json::boolean(match.bytesAtExecutionVerified)},
            {L"allocationGenerationVerified", Json::boolean(match.allocationGenerationVerified)},
            {L"sourceAuthenticated", Json::boolean(match.sourceAuthenticated)},
            {L"instructionDecoded", Json::boolean(false)},
            {L"limitations", Json::string(L"Bytes were read while the same historical native stop was held. They do not establish CPU fetch-time bytes or a decoded complete instruction; QPC values are not compared.")}
        }), {}};
    } catch (const std::invalid_argument&) {
        // 参数失败同样不发布局部字节，沿用该查询的失败退出码。
        return Failed(storage::Failure(project::ProjectError::InvalidArgument,
            "nativeExecutionMemoryReadRequest"));
    }
}

Json Reference(const detection::EvidenceRef& source)
{
    return Json::object({{L"stream", Json::string(L"raw")},
        {L"projectId", Json::string(storage::WideAscii(source.projectId))},
        {L"sampleId", Json::string(storage::WideAscii(source.sampleId))},
        {L"segmentOrdinal", Json::count(source.raw->segmentOrdinal)}, {L"recordSequence", Json::count(source.raw->sequence)},
        {L"sourceId", Json::string(storage::WideAscii(source.sourceId))},
        {L"sourceEpoch", Json::string(storage::WideAscii(source.sourceEpoch))},
        {L"sourceSequence", source.sourceSequence ? Json::count(*source.sourceSequence) : Json{}}});
}

Json Association(const detection::NativeTransferAssociation& match,
    const detection::ArchivedGraphRecord& creation, const project::ArchivedNativeExecution& execution)
{
    const auto& transfer = match.transfer;
    const auto* frequency = execution.document.find("qpcFrequency");
    return Json::object({{L"kind", Json::string(L"native-transfer-consistency-candidate")},
        {L"observation", Json::string(storage::WideAscii(match.observation))},
        {L"write", Reference(transfer.write)}, {L"threadCreate", Reference(transfer.threadCreate)},
        {L"native", Json::object({{L"stream", Json::string(L"raw-native")},
            {L"segmentOrdinal", Json::count(match.nativeSegmentOrdinal)},
            {L"recordSequence", Json::count(match.nativeRecordSequence)},
            {L"sha256", Json::string(storage::WideAscii(match.nativeSha256))},
            {L"endOffset", Json::count(execution.end.byteOffset)}, {L"blockOrdinal", Json::count(execution.end.blockOrdinal)}})},
        {L"actorPid", Json::number(transfer.actorPid)}, {L"actorCreationFileTime", Json::count(transfer.actorCreationFileTime)},
        {L"targetPid", Json::number(transfer.targetPid)}, {L"targetCreationFileTime", Json::count(transfer.targetCreationFileTime)},
        {L"tid", Json::number(match.tid)}, {L"threadCreationFileTime", Json::count(match.threadCreationFileTime)},
        {L"writtenAddress", Json::count(transfer.writtenAddress)}, {L"writtenBytes", Json::count(transfer.writtenBytes)},
        {L"apiWriteByteComparison", Document(detection::CompareApiWriteDestination(
            {transfer.write.projectId, transfer.write.sampleId, {}, {}}, transfer.write, transfer.threadCreate, transfer.content, creation, execution))},
        {L"destinationEntryWitness", Document(detection::NativeDestinationEntryWitness(execution.document,
            std::pair{transfer.writtenAddress, transfer.writtenBytes}))},
        {L"requestedStartAddress", Json::count(transfer.requestedStartAddress)},
        {L"instructionAddress", Json::count(match.instructionAddress)},
        {L"apiClock", Json::object({{L"createEnterQpc", Json::count(match.createEnterQpc)},
            {L"createReturnQpc", Json::count(creation.apiInjection->returnQpc)}, {L"qpcFrequency", Json{}}})},
        {L"nativeClock", Json::object({{L"observedQpc", match.observedQpc ? Json::count(*match.observedQpc) : Json{}},
            {L"qpcFrequency", frequency ? Document(*frequency) : Json{}}})},
        {L"sourceAuthenticated", Json::boolean(match.sourceAuthenticated)},
        {L"regionVersionVerified", Json::boolean(match.regionVersionVerified)},
        {L"causalityConfirmed", Json::boolean(match.causalityConfirmed)},
        {L"commonClockVerified", Json::boolean(match.commonClockVerified)}});
}

// 公开APC请求与实际执行的三份原坐标，队列接受状态不转换成投递结论。
Json ApcAssociation(const detection::NativeApcTransferAssociation& match,
    const detection::ArchivedGraphRecord& queue, const project::ArchivedNativeExecution& execution)
{
    const auto& transfer = match.transfer; // 同来源写入到请求例程的已核验候选。
    const auto* frequency = execution.document.find("qpcFrequency"); // 保留原生时钟的原频率。
    return Json::object({{L"kind", Json::string(L"native-apc-consistency-candidate")},
        {L"observation", Json::string(storage::WideAscii(match.observation))},
        {L"write", Reference(transfer.write)}, {L"apcQueue", Reference(transfer.queue)},
        {L"native", Json::object({{L"stream", Json::string(L"raw-native")},
            {L"segmentOrdinal", Json::count(match.nativeSegmentOrdinal)},
            {L"recordSequence", Json::count(match.nativeRecordSequence)},
            {L"sha256", Json::string(storage::WideAscii(match.nativeSha256))},
            {L"endOffset", Json::count(execution.end.byteOffset)},
            {L"blockOrdinal", Json::count(execution.end.blockOrdinal)}})},
        {L"actorPid", Json::number(transfer.actorPid)},
        {L"actorCreationFileTime", Json::count(transfer.actorCreationFileTime)},
        {L"targetPid", Json::number(transfer.targetPid)},
        {L"targetCreationFileTime", Json::count(transfer.targetCreationFileTime)},
        {L"tid", Json::number(transfer.targetTid)},
        {L"threadCreationFileTime", Json::count(transfer.targetThreadCreationFileTime)},
        {L"writtenAddress", Json::count(transfer.writtenAddress)},
        {L"writtenBytes", Json::count(transfer.writtenBytes)},
        {L"apiWriteByteComparison", Document(detection::CompareApiWriteDestination(
            {transfer.write.projectId, transfer.write.sampleId, {}, {}}, transfer.write, transfer.queue, transfer.content, queue, execution))},
        {L"destinationEntryWitness", Document(detection::NativeDestinationEntryWitness(execution.document,
            std::pair{transfer.writtenAddress, transfer.writtenBytes}))},
        {L"requestedRoutineAddress", Json::count(transfer.requestedRoutineAddress)},
        {L"instructionAddress", Json::count(match.instructionAddress)},
        {L"queueOutcome", Json::string(L"accepted")}, {L"delivery", Json{}},
        {L"apiClock", Json::object({{L"queueEnterQpc", Json::count(queue.apiApc->enterQpc)},
            {L"queueReturnQpc", Json::count(queue.apiApc->returnQpc)}, {L"qpcFrequency", Json{}}})},
        {L"nativeClock", Json::object({{L"observedQpc", match.observedQpc ? Json::count(*match.observedQpc) : Json{}},
            {L"qpcFrequency", frequency ? Document(*frequency) : Json{}}})},
        {L"sourceAuthenticated", Json::boolean(match.sourceAuthenticated)},
        {L"regionVersionVerified", Json::boolean(match.regionVersionVerified)},
        {L"causalityConfirmed", Json::boolean(match.causalityConfirmed)},
        {L"commonClockVerified", Json::boolean(match.commonClockVerified)}});
}

// 上下文请求与实际执行分别投影，不把请求IP或API接受结果解释为已应用上下文。
Json ContextAssociation(const detection::NativeContextTransferAssociation& match,
    const detection::ArchivedGraphRecord& context, const project::ArchivedNativeExecution& execution)
{
    const auto& transfer = match.transfer; // 已核验写入和上下文请求的原坐标及请求值。
    const auto& request = *context.apiContext; // 核心匹配成功的同页原始上下文记录。
    const auto* frequency = execution.document.find("qpcFrequency"); // 仅保留原生时钟频率，不跨源比较。
    return Json::object({
        {L"kind", Json::string(L"native-context-consistency-candidate")},
        {L"observation", Json::string(storage::WideAscii(match.observation))},
        {L"write", Reference(transfer.write)},
        {L"context", Reference(transfer.context)},
        {L"native", Json::object({
            {L"stream", Json::string(L"raw-native")},
            {L"segmentOrdinal", Json::count(match.nativeSegmentOrdinal)},
            {L"recordSequence", Json::count(match.nativeRecordSequence)},
            {L"sha256", Json::string(storage::WideAscii(match.nativeSha256))},
            {L"endOffset", Json::count(execution.end.byteOffset)},
            {L"blockOrdinal", Json::count(execution.end.blockOrdinal)}
        })},
        {L"actorPid", Json::number(transfer.actorPid)},
        {L"actorCreationFileTime", Json::count(transfer.actorCreationFileTime)},
        {L"targetPid", Json::number(transfer.targetPid)},
        {L"targetCreationFileTime", Json::count(transfer.targetCreationFileTime)},
        {L"tid", Json::number(transfer.targetTid)},
        {L"threadCreationFileTime", Json::count(transfer.targetThreadCreationFileTime)},
        {L"writtenAddress", Json::count(transfer.writtenAddress)},
        {L"writtenBytes", Json::count(transfer.writtenBytes)},
        {L"apiWriteByteComparison", Document(detection::CompareApiWriteDestination(
            {transfer.write.projectId, transfer.write.sampleId, {}, {}}, transfer.write, transfer.context, transfer.content, context, execution))},
        {L"destinationEntryWitness", Document(detection::NativeDestinationEntryWitness(execution.document,
            std::pair{transfer.writtenAddress, transfer.writtenBytes}))},
        {L"requestedIp", Json::count(transfer.requestedIp)},
        {L"requestedSp", Json::count(transfer.requestedSp)},
        {L"contextArchitecture", Json::count(transfer.contextArchitecture)},
        {L"contextTargetMachine", Json::count(request.targetMachine)},
        {L"contextTargetMatched", Json::boolean(Ksword::Evidence::ApiContextHasMatchedControlRequest(request))},
        {L"instructionAddress", Json::count(match.instructionAddress)},
        {L"contextOutcome", Json::string(L"accepted")},
        {L"contextApplied", Json{}},
        {L"apiClock", Json::object({
            {L"contextEnterQpc", Json::count(request.enterQpc)},
            {L"contextReturnQpc", Json::count(request.returnQpc)},
            {L"qpcFrequency", Json{}}
        })},
        {L"nativeClock", Json::object({
            {L"observedQpc", match.observedQpc ? Json::count(*match.observedQpc) : Json{}},
            {L"qpcFrequency", frequency ? Document(*frequency) : Json{}}
        })},
        {L"sourceAuthenticated", Json::boolean(match.sourceAuthenticated)},
        {L"regionVersionVerified", Json::boolean(match.regionVersionVerified)},
        {L"causalityConfirmed", Json::boolean(match.causalityConfirmed)},
        {L"commonClockVerified", Json::boolean(match.commonClockVerified)}
    });
}

Result Correlate(const Args& args)
{
    const auto sample = Sample(args);
    const auto apiOrdinal = args.integer(L"--api-ordinal");
    const auto nativeOrdinal = args.integer(L"--native-ordinal");
    const auto after = args.has(L"--after") ? args.integer(L"--after") : 0;
    const auto limit = args.has(L"--limit") ? args.integer(L"--limit") : detection::kArchivedGraphDefaultRows;
    if (!apiOrdinal || !nativeOrdinal ||
        !limit || limit > detection::kArchivedGraphMaxRows)
        throw std::invalid_argument("Require positive uint64 --api-ordinal/--native-ordinal and --limit 1..4096");
    project::ProjectDocument document;
    if (const auto status = document.Open(args.require(L"--project")); !status) return Failed(status);
    detection::ArchivedGraphPage page;
    const detection::ArchivedGraphRequest request{sample, apiOrdinal, after, static_cast<std::size_t>(limit), {}};
    if (const auto status = detection::ReadArchivedEvidenceGraph(document, request, page); !status) return Failed(status);
    if (page.source != detection::ArchivedGraphSource::ImportedApi && page.source != detection::ArchivedGraphSource::CommittedApiFollow)
        return Failed(storage::Failure(project::ProjectError::Unsupported, "nativeTransferApiSource"));
    // 原生关联和字节比较共用一个strict前缀，不为新比较另扫第二遍历史。
    const auto nativeHistory = Ksword::Evidence::ReadNativeExecutionHistoryPage(document, sample, nativeOrdinal - 1, 1);
    if (nativeHistory.state != Ksword::Evidence::NativeHistoryState::Complete) return Failed(nativeHistory.problem);
    if (nativeHistory.records.size() != 1) return Failed(storage::Failure(project::ProjectError::NotFound, "nativeExecutionOrdinal"));
    const auto& execution = nativeHistory.records.front(); // 本轮成功链的原文/物理坐标。
    std::vector<Json> candidates;
    for (const auto& transfer : page.transferCandidates) {
        if (!transfer.threadCreate.raw || !transfer.write.raw)
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeTransferCandidateCoordinate"));
        const auto creation = std::find_if(page.records.begin(), page.records.end(), [&](const auto& row) {
            return row.segmentOrdinal == transfer.threadCreate.raw->segmentOrdinal &&
                row.recordSequence == transfer.threadCreate.raw->sequence;
        });
        if (creation == page.records.end())
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeTransferCreationCoordinate"));
        if (const auto match = detection::AssociateNativeTransfer(page.graph.scope, transfer, *creation, execution, nativeOrdinal))
            candidates.push_back(Association(*match, *creation, execution));
    }
    std::vector<Json> apcCandidates; // 独立窗口保留APC候选，已有线程创建输出的含义不变。
    for (const auto& transfer : page.apcTransferCandidates) {
        if (!transfer.queue.raw || !transfer.write.raw) {
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeApcCandidateCoordinate"));
        }
        const auto queue = std::find_if(page.records.begin(), page.records.end(), [&](const auto& row) {
            return row.segmentOrdinal == transfer.queue.raw->segmentOrdinal &&
                row.recordSequence == transfer.queue.raw->sequence;
        }); // 候选请求端必须落在本次已核验API观察页。
        if (queue == page.records.end()) {
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeApcQueueCoordinate"));
        }
        if (const auto match = detection::AssociateNativeApcTransfer(page.graph.scope, transfer, *queue, execution, nativeOrdinal)) {
            apcCandidates.push_back(ApcAssociation(*match, *queue, execution));
        }
    }
    std::vector<Json> contextCandidates; // 上下文候选窗口独立，不改变创建或APC候选的计数语义。
    for (const auto& transfer : page.contextTransferCandidates) {
        if (!transfer.context.raw || !transfer.write.raw) {
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeContextCandidateCoordinate"));
        }
        const auto context = std::find_if(page.records.begin(), page.records.end(), [&](const auto& row) {
            return row.segmentOrdinal == transfer.context.raw->segmentOrdinal &&
                row.recordSequence == transfer.context.raw->sequence;
        }); // 请求端必须精确对应本次已核验页中的原始记录，不从旧页补取。
        if (context == page.records.end() || !context->apiContext) {
            return Failed(storage::Failure(project::ProjectError::Corrupt, "nativeContextRequestCoordinate"));
        }
        const auto match = detection::AssociateNativeContextTransfer(
            page.graph.scope, transfer, *context, execution, nativeOrdinal);
        if (match) {
            contextCandidates.push_back(ContextAssociation(*match, *context, execution));
        }
    }
    const auto comparisonSource = detection::NativeDestinationEntryHistory::WithComparison(
        JsonValue::makeObject({}), nativeHistory.destinationEntryHistory, nativeOrdinal); // 只查当前入口的已提交快照。
    const auto* comparison = comparisonSource.find("destinationStoreByteComparison");
    return {0, Json::object({{L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sample))}, {L"historical", Json::boolean(true)},
        {L"apiOrdinal", Json::count(apiOrdinal)}, {L"nativeOrdinal", Json::count(nativeOrdinal)},
        {L"destinationStoreByteComparison", Document(comparison ? *comparison : JsonValue{})},
        {L"apiSha256", Json::string(storage::WideAscii(page.sha256))},
        {L"nativeSha256", Json::string(storage::WideAscii(execution.sha256))},
        {L"after", Json::count(after)}, {L"limit", Json::count(limit)},
        {L"nextAfter", page.nextAfterSequence ? Json::count(*page.nextAfterSequence) : Json{}},
        {L"apiObservationCount", Json::count(page.observationCount)},
        {L"transferCandidateCount", Json::count(page.transferCandidateCount)},
        {L"retainedTransferCandidates", Json::count(page.transferCandidates.size())},
        {L"evictedTransferWrites", Json::count(page.evictedTransferWrites)},
        {L"transferCandidatesTruncated", Json::boolean(page.transferCandidates.size() < page.transferCandidateCount)},
        {L"candidateCount", Json::count(candidates.size())}, {L"candidates", Json::array(candidates)},
        {L"apcTransferCandidateCount", Json::count(page.apcTransferCandidateCount)},
        {L"retainedApcTransferCandidates", Json::count(page.apcTransferCandidates.size())},
        {L"apcTransferCandidatesTruncated", Json::boolean(page.apcTransferCandidates.size() < page.apcTransferCandidateCount)},
        {L"apcCandidateCount", Json::count(apcCandidates.size())}, {L"apcCandidates", Json::array(apcCandidates)},
        {L"contextTransferCandidateCount", Json::count(page.contextTransferCandidateCount)},
        {L"retainedContextTransferCandidates", Json::count(page.contextTransferCandidates.size())},
        {L"contextTransferCandidatesTruncated", Json::boolean(page.contextTransferCandidates.size() < page.contextTransferCandidateCount)},
        {L"contextCandidateCount", Json::count(contextCandidates.size())},
        {L"contextCandidates", Json::array(contextCandidates)},
        {L"sourceAuthenticated", Json::boolean(false)}, {L"regionVersionVerified", Json::boolean(false)},
        {L"causalityConfirmed", Json::boolean(false)}, {L"commonClockVerified", Json::boolean(false)},
        {L"limitations", Json::string(L"Identity and half-open write-range consistency only. API and native clocks are preserved separately without cross-source ordering. Source authentication, region/content version and causality remain unverified.")}}), {}};
}
} // namespace

void RegisterNativeExecutionCommands()
{
    Command read;
    read.path = L"analyze execution read";
    read.syntax = L"KswordCLI.exe analyze execution read --project PATH --sample UUID [--ordinal N] [--current-stack-rules] [--json]";
    read.summary = L"Read a verified historical native execution, image-page write, exception or continuation receipt from a project sample.";
    read.options = L"Requires --project and --sample. --ordinal defaults to 1 and must be a positive uint64. --current-stack-rules loads the current executable-adjacent stack rule profile once and returns independent current analysis after verified ordered replay.";
    read.options += L" native-selected-stack-watch-v1 is a distinct register/observed-write/retire history type. Complete ordered replay checks the original owner, strong target/thread, declaration, expected baseline and finite lease. stackReplay.selectedStackBehavior exposes the shared declaration rule consumer; --current-stack-rules supplies its frozen current rule package. Unordered single-segment wrappers keep selectedStackConstraint null. actualWriteRange, semanticObjectAlive, actualOverflow and otherThreadsCovered remain null; old records without this declaration remain absent/Unknown and never become live stop tokens.";
    read.options += L" native-selected-stack-evidence-v1 separately archives original recovery, exact ACK and cleanup completion. Ordered replay checks the original anchor identity, independent evidence sequence, retained failed responsibility, and ACK ordinal/SHA/end boundary against the prior strict segment. Missing actual readback stays null; a complete cleanup fact never rewrites retire.recoveryPending. These history records grant no live control.";
    read.notes = L"Verifies every raw-native segment from 1 through the requested ordinal. Accepts legacy native-execution-v1/v2/v3/v4 and current native-execution-v5 with event-thread registers, the original binding, nullable threadEnrollment and nullable stack. Stack frames are captured once from the same native stop without a fixed frame-count cutoff: captureLimit=0 declares no fixed frame limit, while positive legacy limits retain their original validation. Walking stops at the natural stack end, a read/decode error, repeated PC/SP or resource failure; the 256 KiB read budget remains explicit. Addresses, local symbols, completeness and errors retain their original values. Historical reads do not unwind or query a live target. Enrollment comes from the same owner's event-time ledger: exact thread instance, enrolledAfterStop (zero is known) and enrolledThreads. Missing legacy fields remain unknown. The binding retains admitted NX ranges and measured image SHA256. Returns the historical document, SHA-256 and raw-native boundary. Historical binding and stop IDs cannot grant live control.";
    read.notes += L" The same lane also accepts strictly validated native-image-write-v1 documents, independently of execution types. image-page-write-before and image-page-write-completed retain separate event/stop identities; imageWrite.sequence links the transaction within its original owner/session. before/after bytes, support and decode errors retain recorded values; absent values remain null. These documents cannot produce execution associations or execution site drafts.";
    read.notes += L" native-exception-v1, native-exception-continuation-v1 and native-image-entry-verification-failure-v1 are separate historical types. Their complete original documents are preserved without requiring execution observation fields. They cannot produce execution associations or execution site drafts.";
    read.notes += L" binding.memoryType and executionRanges[].memoryType retain the recorded MEM_PRIVATE, MEM_MAPPED or MEM_IMAGE value; missing legacy fields remain unknown. Mapped copy-on-write execution ranges are explicitly rejected by live admission. Stack symbols and module names have no fixed name-length cutoff. Actual allocation, container or conversion-size failures return an error without a partial success document.";
    read.notes += L" --current-stack-rules adds stackReplay.currentBehaviorAnalysis only for a verified native-stack-instruction record. It uses this command's frozen profiles/stack-behavior-rules.json and the ordered replay facts; rule source hashes and load/evaluation failures remain explicit. The original document and its captured behaviorAnalysis are unchanged. Missing prefixes, replay gaps and other record kinds do not produce a current analysis or live control.";
    read.notes += L" storePropagationAnalysis and sourceDocument use the shared ordered history analysis consumed during that same strict prefix scan. Scalar MOV and image-page stores can report archived controlled completion, complete before/after operand bytes and original MOV source operands without an in-memory receipt. prepareCapture/dispatchCapture/postCapture retain actual recorded RPM QPC windows and frequency; missing capture stays null. Producer authentication, machine/boot scope and independent mapping/content witnesses remain unknown when absent; content propagation and destination-content execution are not inferred from local completion. Vector propagation remains unsupported. No target access or live control is granted.";
    read.notes += L" behaviorAnalysisRevision=3 includes one independent slotContent analysis per original CALL address, with complete dispatch/post bytes, savedAddressContentChanged and returnSlotContentChanged. ISA Unsupported does not hide comparable bytes. Only original lifetime certification permits return-slot wording; historical-address changes stay historical. Equal bytes do not prove no intervening write. Existing raw/strict/ordered-prefix requirements and control permissions are unchanged. --current-stack-rules can analyze an older verified slotObservation without rewriting its captured analysis.";
    read.run = ResourceChecked<Read>;
    read.notes += L" New held-entry RPM receipts retain mappingQueries.before/after from the same strong process handle, with actual query results, errors and QPC windows. Image entry-byte qualification requires both original queries to bracket the read, cover its returned bytes and agree on committed MEM_IMAGE allocation and attributes. Byte counts survive query failure or changed attributes; legacy missing queries remain unavailable. Control-source linkage is separate from image-byte qualification. These observations certify neither mapping continuity nor CPU fetch.";
    addCommand(std::move(read));
    Command draft; // 归档参数准备独立于实时execution-group控制。
    draft.path = L"analyze execution draft";
    draft.syntax = L"KswordCLI.exe analyze execution draft --project PATH --sample UUID [--ordinal N] [--range] [--sites-only] [--json]";
    draft.summary = L"Prepare an explicit execution-group site draft from verified private execution history.";
    draft.options = L"Requires --project and --sample. --ordinal defaults to 1 (positive uint64, no fixed segment-count cutoff). --range selects the original admitted NX range containing the observed instruction; default is the actual instruction address. --sites-only returns the v1 single-member sites file object.";
    draft.notes = L"Uses the same draft conversion as Qt and Light. Requires a v3/v4/v5 private execution binding, original process PID/creation FILETIME and source hash. Module, write-watch and legacy unknown bindings are unavailable. Does not align, enlarge or guess ranges. Save --sites-only --json output as UTF-8 without BOM for execution-group --sites or members-append. This is a new draft: it does not attach, authorize, continue or rebind the historical stop. The live owner must verify the same process instance, committed MEM_PRIVATE memory and all native admission requirements.";
    draft.run = ResourceChecked<Draft>;
    addCommand(std::move(draft));
    Command history; // 历史列表按raw-native游标分页，不依赖API流存在。
    history.path = L"analyze execution history";
    history.syntax = L"KswordCLI.exe analyze execution history --project PATH --sample UUID [--after N --limit N] [--current-stack-rules] [--stack-coverage] [--after-exhaustion] [--exhaustion-outcomes] [--first-frame-module] [--exhaustion-series] [--exhaustion-callers] [--exhaustion-distance] [--json]";
    history.summary = L"Page verified native execution, image-page write, exception and continuation history independently of API transfer candidates.";
    history.options = L"Requires --project and --sample. --after is the last consumed raw-native ordinal (default 0, uint64). --limit defaults to 32 (1..128). --current-stack-rules evaluates this page's verified stack records using one frozen current rule database.";
    history.options += L" --stack-coverage adds stackCoverage for this returned page only. Only original exception observations enter prefix, adjacent-repeat, stop and exhaustion counts. Continuations and other records are counted separately. Complete and partial refer to the trusted unwind prefix. Unseen repeat does not rule out recursion. Exhaustion uses the archived fact, independent of the readback-derived repeat.";
    history.options += L" callerUnwind distinguishes an initial context alone, a verified caller and unavailable evidence for all observations and for the exhaustion subset. wow64LookupStops counts only recorded reasons from eligible WOW64 observations.";
    history.options += L" stackBoundary compares the recorded SP to [StackLimit, StackBase) on the same observation, independent of caller unwinding. Byte distances do not measure safe remaining space or prove a cause.";
    history.options += L" stackMovement compares StackLimit and recorded SP to the preceding verified exception observation of the same thread, including earlier pages. It requires matching stack base and allocation, ordered events and comparable clocks. Address differences describe two observations only. Missing SP does not prevent a boundary comparison.";
    history.options += L" stackMovement.approach counts consecutive observations where SP descends and its distance above StackLimit strictly shrinks. Both SPs must be in range. Sustained endpoints require at least two such steps. Only the original exception establishes an exhaustion observation.";
    history.options += L" stackMovement.descent also tracks descending in-range SP across changes in StackLimit. Its prior run ends at the preceding verified observation. Exhaustion at and after sustained endpoints may overlap.";
    history.options += L" --after-exhaustion links a later exception to the preceding stack exhaustion and accepted continuation on the same thread. Counts cover endpoints on this page only. A second-chance match uses code and address. A later exception alone does not prove recovery.";
    history.options += L" --exhaustion-outcomes checks the full stream for receipts, linked exceptions and a matching final observer journal for exhaustion observations on this page. Counts are per observation. Observer closure alone does not prove process exit. An exit code does not establish cause. Application recovery remains unknown.";
    history.options += L" --first-frame-module compares each original exception's verified first frame PC with active file-declared SizeOfImage ranges in the same owner's final journal. A unique match returns the load event and byte offset from its base. Missing or ambiguous ranges cannot identify a load. The result does not verify an actual mapping or recover a caller.";
    history.options += L" --exhaustion-series follows recurring first-chance exhaustion across verified same-thread first-chance observations and their accepted application continuations. A second chance or broken link ends the series. Counts cover returned recurrences only. Occurrence includes the verified prefix and elapsedQpcTicks starts at the previous exhaustion. Recovery and caller identity are not inferred.";
    history.options += L" --exhaustion-callers includes --exhaustion-series and compares adjacent linked exhaustions. Exception addresses and ordered caller PCs are separate. Full comparisons require two complete trusted unwinds with callers on the same architecture. Partial prefixes can show observed matches or differences. firstDifferenceFrameIndex uses the original frame index, starting at 1 after context. Equal addresses do not establish module identity or a common cause.";
    history.options += L" --exhaustion-distance compares SP minus each recorded StackLimit at first-chance exhaustion and the next linked first-chance non-exhaustion. priorRangePosition locates both SPs in the immediately preceding linked non-exhaustion [StackLimit, StackBase). Receipt and later observation counts are separate and page-local. Address gaps do not establish available capacity or application recovery.";
    history.options += L" Selected stack address leases use historyType=native-selected-stack-watch-history and preserve full native register/observed-write/retire records. The shared prefix reader checks declaration/lease continuity and recomputes nullable byte constraints; selectedStackBehavior uses the same formal rule consumer. No instruction completion, object lifetime, actual overflow or control authority is inferred.";
    history.options += L" native-selected-stack-evidence-v1 retains original recovery/ACK/complete records as historyType=native-selected-stack-evidence-history. The same prefix pass verifies anchor identity, retained recovery debts, independent evidence order and exact ACK source coordinates. Readback stays null when absent; later cleanup completion never rewrites the original retire fact.";
    history.notes = L"Verifies the continuous raw-native chain from segment 1 through the requested page. Original page documents and the full checked store-analysis prefix have separate lifetimes; the page limit is not an analysis limit. There is no fixed segment-count cutoff. Returns original coordinates, hashes, observation phase, process/thread identities and instruction address. Empty history is distinct from read failure. nextAfter/hasMore continue the actual directory range; totalRecords is the directory snapshot count and verifiedRecords is the checked prefix count. historyLimited remains false and firstUnreadOrdinal is zero on success. kind is the original document type; sourceKind is the history wrapper type. Use execution read --ordinal N for the complete historical document. Reads no target process and grants no live control.";
    history.notes += L" kind separates native-image-write-v1 from native-execution-v1..v5; imageWrite preserves the recorded write facts without promoting a write AV or internal completion TF to execution evidence.";
    history.notes += L" Exception and continuation entries retain their exact kind and full native document, without execution-only summary fields or live control qualification.";
    history.notes += L" The exception writer drains independent event and continuation queues, acknowledges only after flush and readback, and retains the original writer until close drains pending records. Failed transactions remain locked until an explicit retry; idle polling never retries failed disk writes. Query resource failures return an error, not an empty or truncated success page.";
    history.notes += L" --current-stack-rules adds stackReplay.currentBehaviorAnalysis for each verified native-stack-instruction record in the requested page, during the same ordered prefix scan. The native document and captured behaviorAnalysis remain unchanged. The current rule source and load/evaluation state are explicit in each analysis; missing prefixes or replay gaps cannot acquire positive facts. Each command freezes its own current rule database; later pages may identify a different rule hash.";
    history.notes += L" Each row's storePropagationAnalysis comes from the same shared strict-loop snapshot as Qt/Light. Archived scalar MOV/image-page completion, complete before/after bytes, MOV source operands and actual RPM capture windows survive offline reopen without an opaque process receipt. Every original record remains in analysis order, including exceptions and unsupported boundaries. Local completion does not authenticate an external producer or supply missing machine/boot, mapping/content versions, propagation or destination-content execution. Missing evidence stays unknown; vector propagation is unsupported. Paging does not rescan the chain for each row.";
    history.notes += L" destinationStoreByteComparison reuses the same strict loop and already computed local store effects. It preserves every native store/entry source and compares actual after bytes with the held-entry RPM prefix in the same owner and strong process. Later overlapping stores supersede old candidates without deleting historical comparisons. Byte equality does not certify continuous mapping/content versions or CPU fetch-time bytes.";
    history.notes += L" Every slotObservation address is analyzed in original order; the page limit does not cap slots or the verified CALL prefix. Revision 3 separates saved-address-content-changed from certified return-slot-content-changed and retains full endpoint bytes, CALL/event identities and original gaps. Equal endpoints do not prove no intervening write. No writer, maliciousness, OS mapping generation or semantic slotWrites are inferred. --current-stack-rules uses the same classifier for verified older observations.";
    history.run = ResourceChecked<History>;
    history.notes += L" Image entry-byte comparisons consume the same original mappingQueries carried by imageEntryRead/executionEntryRead; no history-time process query is made. Missing, failed, unordered or changed bracketing queries withdraw image-byte qualification while retaining archived sources and intersection counts. An explicit follow/control relation alone cannot supply those mapping observations.";
    addCommand(std::move(history));
    Command stores; // 完整有序分析独立命令，不能把请求页或512展示窗口称为全历史。
    stores.path = L"analyze execution store-history";
    stores.syntax = L"KswordCLI.exe analyze execution store-history --project PATH --sample UUID [--json]";
    stores.summary = L"Read complete ordered archived store analysis with full native documents and operand bytes.";
    stores.options = L"Requires --project and --sample. Reads the complete continuous raw-native directory snapshot once; no page or fixed record-count limit.";
    stores.notes = L"Uses the same strict-loop storePropagationHistory snapshot and canonical analysis as execution history/read and Qt/Light. Returns all original records in archive order, physical source coordinates, SHA, original native documents, local controlled store completion, full before/after bytes, MOV source operands and actual RPM capture windows. Non-store, exception and unsupported records remain analysis boundaries. Offline reopening needs no process-local receipt. Missing producer authentication, machine/boot, mapping/content certificates, propagation and destination-content execution remain unknown; vector propagation stays unsupported. A read/replay/resource failure returns an error without partial success. This is a read-only analysis and grants no live control.";
    stores.run = ResourceChecked<StoreHistory>;
    addCommand(std::move(stores));
    Command imageContent;
    imageContent.path = L"analyze execution image-content";
    imageContent.syntax = L"KswordCLI.exe analyze execution image-content --project PATH --sample UUID --baseline-native-ordinal N --baseline-memory-ordinal N --changed-native-ordinal N --changed-memory-ordinal N --entry-native-ordinal N [--json]";
    imageContent.summary = L"Compare two archived passive image byte observations with a subsequent original held-entry read.";
    imageContent.options = L"All five ordinals are required positive uint64 values. Baseline memory must precede changed memory; native anchors must be ordered. Reads the complete existing raw-native directory snapshot once and the raw-memory prefix through changed memory, without a fixed record or changed-range count limit.";
    imageContent.notes = L"Uses original strict raw-memory decoding and ordered native history replay. Both equal-range MEM_IMAGE snapshots must belong to the exact original held stops, full owner and strong process. Preserves actual page read windows, source hashes/coordinates, all observed changed ranges and the original loader event. Requires a common frozen machine/boot clock and ordered original entry read. Reports match/mismatch only for the actual byte intersection, with changed-byte coverage and partial-read state. Unload, replacement, conflicting loader prefixes, mapping invalidation or missing evidence withdraw relation qualification while retaining historical byte differences. Later terminal loader observations revoke future observation qualification without deleting an earlier entry comparison. This is passive read-only historical analysis: no continuous pre-write capture, writer attribution, independent image/content generation, mapping continuity, maliciousness, CPU fetch bytes or live control is established. Unknown is a successful evidence query, not a detection PASS; corrupt/read/resource failures exit 3 without a partial report. Existing memory and native archives remain unchanged.";
    imageContent.run = ResourceChecked<ImageContent>;
    imageContent.notes += L" Entry image qualification uses the actual mappingQueries before and after the original RPM. A binding moduleBase or a reused image read does not substitute for these queries. Both query windows must bracket the read and record the same committed MEM_IMAGE allocation/attributes covering the returned prefix. Missing legacy queries, query failure or changed attributes keep actual difference/intersection counts but leave the image-entry relation unqualified. No new target query is performed by this command.";
    addCommand(std::move(imageContent));
    Command correlate;
    correlate.path = L"analyze execution correlate";
    correlate.syntax = L"KswordCLI.exe analyze execution correlate --project PATH --sample UUID --api-ordinal N --native-ordinal N [--after N --limit N] [--json]";
    correlate.summary = L"Compare archived API transfer candidates with one verified native execution observation.";
    correlate.options = L"Requires --project, --sample, --api-ordinal (positive uint64, no fixed segment-count cutoff), --native-ordinal (positive uint64, no fixed segment-count cutoff). --after defaults to 0; --limit defaults to 100 (max 4096 observations per page).";
    correlate.notes = L"Reads and verifies both chains without accessing processes. Matches target PID/creation FILETIME, returned thread TID/creation FILETIME and actual instruction address in the half-open actual write range. APC candidates additionally require the queued thread identity and the exact requested routine entry. Returns separate candidates/apcCandidates and nextAfter using API raw observation pagination. An accepted APC queue request does not prove delivery or causality. Source authentication, region version, causality and common clock remain unverified; no partial candidates are returned after a read failure.";
    correlate.notes += L" Context consistency results use a separate contextCandidates array and window counts with the same after/limit cursor. Native context matching requires a queried AMD64 target matching the request CONTROL ABI and stable original process/thread identities; legacy AACT1 without this verification remains readable but produces no native context association. Query failure or architecture mismatch retains original API outcomes and request observations. Original write/context/native coordinates and clocks are preserved; contextApplied remains null. A requested IP does not establish execution or grant live control, and no cross-source QPC ordering is inferred.";
    correlate.notes += L" destinationEntryWitness separates actual native entry from instruction completion and preserves the same-event executionEntryRead, strong identities, stop revision, actual RPM bytes and read failure. overlapBytes is coverage of the API-reported write range. Optional AWC1 retains up to 12 actual bytes read from the original target handle after a successful write, actual transferred bytes, read status/error and read-completion QPC/frequency; it is not the input buffer. apiWriteByteComparison compares only the intersection with this entry's actual RPM bytes after original source/session, strong process/thread and common frozen machine/boot clock checks. Overlapping writes, Free, Unmap, target exit and capture loss withdraw later eligibility while retaining original sources. Legacy AAIP1 without AWC1 has no content to compare. Byte equality does not verify content or mapping continuity, CPU fetch bytes or instruction completion.";
    correlate.notes += L" destinationStoreByteComparison separately reports actual archived native-store after bytes versus the held-entry read, including match/mismatch counts, partial coverage and superseding store ordinals. Those native stores remain separate sources from the API write request; equality grants no content-version continuity.";
    correlate.run = ResourceChecked<Correlate>;
    addCommand(std::move(correlate));

    Command memory;
    memory.path = L"analyze execution memory";
    memory.syntax = L"KswordCLI.exe analyze execution memory --project PATH --sample UUID --native-ordinal N --memory-ordinal N [--bytes N] [--json]";
    memory.summary = L"Read archived bytes at an execution observation's instruction address from the same held native stop.";
    memory.options = L"Requires --project, --sample, --native-ordinal and --memory-ordinal (both positive uint64, no fixed segment-count cutoff). --bytes defaults to 1 and must be 1..15.";
    memory.notes = L"Verifies both independent segment chains from ordinal 1, then matches project/sample, process identity and the complete held-event tokens. Returns bytesHex, native and memory source hashes/coordinates, the original execution document and memory plan. No live-read or changed-stop fallback. Does not access processes, compare QPC, establish CPU fetch-time bytes or decode a complete instruction. Failure exits 3 without partial bytes.";
    memory.run = ResourceChecked<ExecutionMemory>;
    addCommand(std::move(memory));
}
} // namespace ks::cli::behavior_analysis
