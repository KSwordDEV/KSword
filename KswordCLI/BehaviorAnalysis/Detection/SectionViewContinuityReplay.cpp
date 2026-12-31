#include "SectionViewContinuityReplay.h"

#include "../Project/ProjectStorage.h"
#include "../Project/ApiSectionReferencePresentation.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"

#include <algorithm>
#include <iterator>
#include <set>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using V = Evidence::JsonValue; // 原无损JSON类型，不经过double解析身份或地址。
using State = ApiSectionReferenceState; // 生产receiver的原状态枚举。
using ObjectTruth = ApiSectionAliasObjectTruth; // 原引用比较三值，Unknown不转换成false。

// 输入对象/键并读取无损整数；返回false时不把缺字段当零。
bool Number(const V& object, const char* name, std::uint64_t& value)
{
    const auto* field = object.find(name); // 当前字段，生命周期由只读原正文持有。
    return field && field->tryGetU64(value);
}

// 输入对象/键读取严格BOOL；不接收整数或字符串替代。
bool Boolean(const V& object, const char* name, bool& value)
{
    const auto* field = object.find(name); // 原布尔字段。
    return field && field->tryGetBool(value);
}

// 输入对象/键读取非空文本；输出拥有型副本，不能借空机器/启动期补身份。
bool Text(const V& object, const char* name, std::string& value)
{
    const auto* field = object.find(name); // 原文本字段。
    return field && field->tryGetString(value) && !value.empty();
}

// 对固定协议词精确匹配，不按摘要或相似名称选择生产分支。
bool Is(const V& object, const char* name, const char* expected)
{
    return ProjectStorage::IsString(object, name, expected);
}

// 输入字段读取DWORD，拒绝溢出；输出仍保留原错误域的位值。
bool Dword(const V& object, const char* name, DWORD& value)
{
    std::uint64_t parsed = 0; // 未截断的原数值。
    if (!Number(object, name, parsed) || parsed > MAXDWORD)
    {
        return false;
    }
    value = static_cast<DWORD>(parsed);
    return true;
}

// 输入生产KeyDocument，输出完整强来源键；操作号只在原会话中解释。
bool ReadKey(const V& document, ApiSectionAliasMapKey& key)
{
    std::uint64_t pid = 0; // 原来源PID，非OpenProcess参数。
    if (!Number(document, "sourcePid", pid) || !pid || pid >= MAXDWORD ||
        !Number(document, "sourceCreationFileTime", key.sourceCreationFileTime) || !key.sourceCreationFileTime ||
        !Number(document, "sourceSessionIdentity", key.sourceSession) || !key.sourceSession ||
        !Number(document, "operationId", key.mapOperationId) || !key.mapOperationId)
    {
        return false;
    }
    key.sourcePid = static_cast<std::uint32_t>(pid);
    return true;
}

// 输入完整EvidenceDocument，输出原writer定位；可选字段必须显式null或合法非零整数。
bool ReadEvidence(const V& document, EvidenceRef& evidence)
{
    const auto* raw = document.find("raw"); // 原raw坐标，不用sourceSequence替代。
    const auto* event = document.find("eventOrdinal"); // 可空原事件定位。
    const auto* source = document.find("sourceSequence"); // 可空源序号。
    RawLocator locator; // 本次严格读回的实际段号和记录序号。
    if (!Text(document, "projectId", evidence.projectId) || !Text(document, "sampleId", evidence.sampleId) ||
        !Text(document, "sourceId", evidence.sourceId) || !Text(document, "sourceEpoch", evidence.sourceEpoch) ||
        !Text(document, "sourceGroup", evidence.sourceGroup) || !raw ||
        !Number(*raw, "segmentOrdinal", locator.segmentOrdinal) || !locator.segmentOrdinal ||
        !Number(*raw, "sequence", locator.sequence) || !locator.sequence || !event || !source)
    {
        return false;
    }
    evidence.raw = locator;
    std::uint64_t value = 0; // 可选定位的原数值，零不能充当有效坐标。
    if (!event->isNull())
    {
        if (!event->tryGetU64(value) || !value)
        {
            return false;
        }
        evidence.eventOrdinal = value;
    }
    if (!source->isNull())
    {
        if (!source->tryGetU64(value) || !value)
        {
            return false;
        }
        evidence.sourceSequence = value;
    }
    return true;
}

// 输入map引用原文，输出同一键和writer定位；二者均不能从其它观察借值。
bool ReadMap(const V& document, ApiSectionAliasMapReference& map)
{
    const auto* key = document.find("key"); // 本map的强来源键。
    const auto* evidence = document.find("evidence"); // 本map对应的实际原档位置。
    return key && evidence && ReadKey(*key, map.key) && ReadEvidence(*evidence, map.evidence);
}

// 读取原三值枚举；只接受生产者实际写出的三个固定词。
bool ReadTruth(const V& document, const char* name, ObjectTruth& truth)
{
    if (Is(document, name, "unknown"))
    {
        truth = ObjectTruth::Unknown;
    }
    else if (Is(document, name, "yes"))
    {
        truth = ObjectTruth::Yes;
    }
    else if (Is(document, name, "no"))
    {
        truth = ObjectTruth::No;
    }
    else
    {
        return false;
    }
    return true;
}

// 输入顶层value/Compare端点的原值；绝不读取registration.recordedValue来恢复资格。
bool ReadValue(const V& document, ApiSectionAliasObjectValue& value)
{
    const auto* map = document.find("map"); // 原独立pin绑定的map，不是裸句柄。
    return map && ReadMap(*map, value.map) && Text(document, "referenceDomain", value.referenceDomain) &&
        Number(document, "referenceId", value.referenceId) && value.referenceId &&
        Number(document, "sectionObjectId", value.sectionObjectId) && value.sectionObjectId &&
        ReadTruth(document, "viewBindingQuality", value.viewBindingQuality) &&
        ReadTruth(document, "viewContinuityQuality", value.viewContinuityQuality) &&
        Boolean(document, "conflict", value.conflict) &&
        Boolean(document, "conflictDetailsIncomplete", value.conflictDetailsIncomplete);
}

// 比较两个拥有型纯值的全部身份和质量字段，不以objectId相等充当系统比较。
bool SameValue(const ApiSectionAliasObjectValue& first, const ApiSectionAliasObjectValue& second)
{
    return first.map == second.map && first.referenceDomain == second.referenceDomain &&
        first.referenceId == second.referenceId && first.sectionObjectId == second.sectionObjectId &&
        first.viewBindingQuality == second.viewBindingQuality &&
        first.viewContinuityQuality == second.viewContinuityQuality && first.conflict == second.conflict &&
        first.conflictDetailsIncomplete == second.conflictDetailsIncomplete;
}

// 输入生产association正文，输出分析器需要的原状态；冲突原正文另由result.history完整保留。
bool ReadAssociation(const V& document, ApiSectionAliasMapKey& key, ApiSectionReferenceAssociation& association)
{
    const auto* encodedKey = document.find("key"); // 本观察显式声明的来源键。
    const auto* value = document.find("value"); // 只有Associated允许非空。
    const auto* first = document.find("firstMap"); // 首次writer坐标，不被冲突版本覆盖。
    const auto* conflict = document.find("conflictingMap"); // 可空的冲突坐标。
    const auto* pin = document.find("conflictingPinId"); // 没有冲突票据时生产者显式输出null。
    bool packetConflict = false; // 生产者是否保留冲突包；不制造其缺失正文。
    bool referenceConflict = false; // 生产者是否保留冲突引用请求。
    if (!Is(document, "kind", "api-section-reference-association-v1") || !encodedKey ||
        !ReadKey(*encodedKey, key) || !Dword(document, "error", association.error) || !value || !first || !conflict ||
        !Boolean(document, "conflictingPacketRetained", packetConflict) ||
        !Boolean(document, "conflictingReferenceRetained", referenceConflict) || !pin ||
        !Boolean(document, "conflictDetailsIncomplete", association.conflictDetailsIncomplete))
    {
        return false;
    }
    if (!pin->isNull() && (!pin->tryGetU64(association.conflictingPinId) || !association.conflictingPinId))
    {
        return false;
    }
    // 固定状态表只翻译生产原值，不按登记诊断猜测曾经Associated。
    const std::pair<const char*, State> states[]{ // 协议词与原receiver枚举的一一对应。
        {"associated", State::Associated}, {"waiting-reference", State::WaitingReference},
        {"held", State::Held}, {"unknown", State::Unknown}, {"conflict", State::Conflict},
        {"cancelled", State::Cancelled}, {"not-found", State::NotFound}
    };
    const auto state = std::find_if(std::begin(states), std::end(states), [&](const auto& item) {
        return Is(document, "state", item.first);
    }); // 当前正文对应的唯一枚举项。
    if (state == std::end(states))
    {
        return false;
    }
    association.state = state->second;

    // 可空map各自解析；正文声称Associated却携带冲突/错误时拒绝，不恢复旧positive。
    if (!first->isNull())
    {
        association.firstMap.emplace();
        if (!ReadMap(*first, *association.firstMap) || association.firstMap->key != key)
        {
            return false;
        }
    }
    if (!conflict->isNull())
    {
        association.conflictingMap.emplace();
        if (!ReadMap(*conflict, *association.conflictingMap))
        {
            return false;
        }
    }
    if (association.state != State::Associated)
    {
        return value->isNull();
    }
    association.value.emplace();
    if (!ReadValue(*value, *association.value) || association.error || !association.firstMap ||
        association.value->map != *association.firstMap || association.value->map.key != key ||
        association.value->conflict || association.value->conflictDetailsIncomplete ||
        association.conflictingMap || packetConflict || referenceConflict || association.conflictingPinId ||
        association.conflictDetailsIncomplete)
    {
        return false;
    }
    // registration只用于拒绝矛盾状态；其recordedValue从未成为本模块的资格来源。
    const auto* registration = document.find("registration"); // 原登记诊断必须与Associated状态相容。
    bool latched = false; // 原登记的冲突锁存。
    bool incomplete = false; // 原登记的冲突详情缺失标记。
    return registration && (Is(*registration, "status", "accepted") || Is(*registration, "status", "duplicate")) &&
        Boolean(*registration, "conflictLatched", latched) && !latched &&
        Boolean(*registration, "conflictDetailsIncomplete", incomplete) && !incomplete;
}

// 输入实际Compare原文；BOOL/LastError/声明三值须一致，不能仅相信sameObjectVerified。
bool ReadComparison(const V& document, ApiSectionAliasObjectComparison& comparison)
{
    const auto* returned = document.find("returned"); // 未调用时必须null。
    const auto* error = document.find("lastError"); // 只有attempted才解释原Win32错误。
    const auto* reference = document.find("comparedReferenceId"); // 未给出的原比较引用ID保持零。
    if (!ReadTruth(document, "sameObjectVerified", comparison.sameObjectVerified) ||
        !Boolean(document, "apiAvailable", comparison.apiAvailable) ||
        !Dword(document, "resolveError", comparison.resolveError) ||
        !Boolean(document, "attempted", comparison.attempted) || !returned || !error || !reference)
    {
        return false;
    }
    if (!reference->isNull() && !reference->tryGetU64(comparison.comparedReferenceId))
    {
        return false;
    }
    if (!comparison.attempted)
    {
        return returned->isNull() && error->isNull() && comparison.sameObjectVerified == ObjectTruth::Unknown;
    }
    bool succeeded = false; // 原CompareObjectHandles的BOOL，不由对象ID相等补造。
    if (!comparison.apiAvailable || comparison.resolveError || !returned->tryGetBool(succeeded) ||
        !Dword(document, "lastError", comparison.lastError))
    {
        return false;
    }
    comparison.returned = succeeded ? TRUE : FALSE;
    const auto truth = succeeded ? ObjectTruth::Yes : comparison.lastError == ERROR_NOT_SAME_OBJECT
        ? ObjectTruth::No : ObjectTruth::Unknown; // 真实失败与无法判定分开。
    return comparison.sameObjectVerified == truth;
}

// 输入原pair文档，输出真实比较及两端快照；不按opaque ID生成缺失的pair。
bool ReadPair(const V& document, ApiSectionAliasMapKey& firstKey, ApiSectionAliasMapKey& secondKey,
    ApiSectionReferencePair& pair)
{
    const auto* first = document.find("first"); // 比较调用时的第一独立引用。
    const auto* second = document.find("second"); // 比较调用时的第二独立引用。
    const auto* firstId = document.find("firstKey"); // 原调用参数顺序。
    const auto* secondId = document.find("secondKey"); // 不用排序后的候选键覆盖原方向。
    const auto* comparison = document.find("comparison"); // 实际系统API返回。
    if (!Is(document, "kind", "api-section-reference-pair-v1") || !first || !second || !firstId || !secondId ||
        !ReadKey(*firstId, firstKey) || !ReadKey(*secondId, secondKey) || firstKey == secondKey ||
        !Boolean(document, "eligible", pair.eligible) || !comparison || !ReadComparison(*comparison, pair.objects.comparison))
    {
        return false;
    }
    if (!pair.eligible)
    {
        // 生产者的非eligible回执仍完整保留，但不交给分析器作肯定对象证据。
        return true;
    }
    pair.objects.status = ApiSectionAliasObjectStatus::Accepted;
    pair.objects.first.emplace();
    pair.objects.second.emplace();
    return Is(document, "status", "accepted") && ReadValue(*first, *pair.objects.first) &&
        ReadValue(*second, *pair.objects.second) && pair.objects.first->map.key == firstKey &&
        pair.objects.second->map.key == secondKey && !pair.objects.first->conflict && !pair.objects.second->conflict &&
        !pair.objects.first->conflictDetailsIncomplete && !pair.objects.second->conflictDetailsIncomplete &&
        pair.objects.first->referenceDomain == pair.objects.second->referenceDomain &&
        pair.objects.first->referenceId != pair.objects.second->referenceId;
}

// 对同一原包重新生成唯一source文档后逐字节比对；缺字段/篡改返回值不能升级Validated。
bool SourceMatches(const V& source, const SectionViewMapObservation& mapping)
{
    const auto fields = Evidence::ReadApiSectionMapEvidence(mapping.packet); // 原严格AASM2解码。
    return fields.common && fields.returned && fields.packet &&
        Evidence::WriteJson(source) == Evidence::WriteJson(Evidence::ApiSectionMapSourceDocument(
            *fields.common, fields.returned, fields.outcome, fields.packet));
}

// 输入同一原包和原scope，核对已认证来源身份；目标身份仍由分析器按自身有效位独立判断。
bool HasBoundMapIdentity(const SampleScope& scope, const SectionViewMapObservation& mapping)
{
    const auto fields = Evidence::ReadApiSectionMapEvidence(mapping.packet); // 只使用原严格V2解码。
    if (!fields.common || !fields.returned || !HasEvidenceLocation(scope, mapping.map.evidence))
    {
        return false;
    }
    const auto& common = *fields.common; // 原来源创建代次，不从history内其它map补齐。
    return (common.flags & Evidence::ApiSectionMapActorIdentity) && common.actorCreationFileTime &&
        common.actorCreationFileTime == mapping.map.key.sourceCreationFileTime &&
        mapping.packet.pid && mapping.packet.pid < MAXDWORD && mapping.packet.sessionIdentity &&
        mapping.packet.operationId;
}

// 查找原Associated观察的完整值，保证Compare端点来自本次已核验原档及同一真实引用。
bool HasValue(const std::vector<SectionViewMapObservation>& mappings, const ApiSectionAliasObjectValue& value)
{
    return std::any_of(mappings.begin(), mappings.end(), [&](const auto& mapping) {
        return mapping.trust == InputTrust::Validated && mapping.reference &&
            mapping.reference->state == State::Associated && mapping.reference->value &&
            SameValue(*mapping.reference->value, value);
    });
}

// 输入纯值分析三值，输出明确词；Unknown不被序列化成否定事实。
const char* TruthName(SectionViewTruth truth)
{
    switch (truth)
    {
    case SectionViewTruth::Yes: return "yes";
    case SectionViewTruth::No: return "no";
    default: return "unknown";
    }
}

// 输入分析器状态，输出固定协议词；资源失败不冒称空结果。
const char* ViewStatusName(SectionViewStatus status)
{
    switch (status)
    {
    case SectionViewStatus::Projected: return "projected";
    case SectionViewStatus::NotFound: return "not-found";
    case SectionViewStatus::InvalidInput: return "invalid-input";
    case SectionViewStatus::Conflict: return "conflict";
    default: return "resource-failure";
    }
}

// 输入原返回数值范围，输出无损地址/长度；没有实际输出时保持null。
V RangeDocument(const std::optional<SectionViewRange>& range)
{
    if (!range)
    {
        return V::makeNull();
    }
    return V::makeObject({{"base", section_reference_presentation::Number(range->base)},
        {"bytes", section_reference_presentation::Number(range->bytes)}});
}

// 输入typed原因，输出固定schema词；失败/缺范围/缺序不合并成一个模糊Unknown。
const char* InvalidationReasonName(SectionViewInvalidationReason reason)
{
    switch (reason) {
    case SectionViewInvalidationReason::UnmapReturned: return "unmap-returned";
    case SectionViewInvalidationReason::ProcessExited: return "process-exited";
    case SectionViewInvalidationReason::FreeActualRangeUnavailable: return "free-actual-range-unavailable";
    case SectionViewInvalidationReason::FreeDoesNotUnmapView: return "free-does-not-unmap-view";
    case SectionViewInvalidationReason::UnmapFlagsUnsupported: return "unmap-flags-unsupported";
    case SectionViewInvalidationReason::NotAnEndOperation: return "not-an-end-operation";
    case SectionViewInvalidationReason::FailedOperation: return "failed-operation";
    case SectionViewInvalidationReason::UnverifiedSource: return "unverified-source";
    case SectionViewInvalidationReason::DifferentTarget: return "different-target";
    case SectionViewInvalidationReason::DifferentSourceSession: return "different-source-session";
    case SectionViewInvalidationReason::OrderUnknown: return "order-unknown";
    case SectionViewInvalidationReason::BeforeOrOverlappingMap: return "before-or-overlapping-map";
    case SectionViewInvalidationReason::OutsideReturnedView: return "outside-returned-view";
    case SectionViewInvalidationReason::ConflictingEvidence: return "conflicting-evidence";
    case SectionViewInvalidationReason::MapUnavailable: return "map-unavailable";
    default: return "invalid-evidence";
    }
}

// 单一机器schema投影供views、canonical sources及pair端点共用；不再生成另一份来源正文。
V InvalidationDocument(const SectionViewReplayResult& history, const EvidenceRef& mapping)
{
    namespace p = section_reference_presentation;
    const SectionViewInvalidationResult* result = nullptr;
    if (history.status == SectionViewReplayStatus::Projected) {
        for (const auto& item : history.invalidations) {
            if (std::any_of(item.mapping.mapHistory.begin(), item.mapping.mapHistory.end(),
                [&](const auto& row) { return row.map.evidence == mapping; })) {
                result = &item;
                break;
            }
        }
    }
    Evidence::JsonArray impacts; // 每条原AAIM1的资格原因与来源定位，不按成功版本过滤矛盾材料。
    if (result) for (const auto& impact : result->impacts) {
        impacts.push_back(V::makeObject({{"evidence", p::EvidenceDocument(impact.evidence)},
            {"reason", p::Text(InvalidationReasonName(impact.reason))},
            {"operationId", impact.operationId ? p::Number(*impact.operationId) : V::makeNull()},
            {"effectiveAfterReturnQpc", impact.effectiveAfterReturnQpc ?
                p::Number(*impact.effectiveAfterReturnQpc) : V::makeNull()},
            {"withdrawnReturnedRange", RangeDocument(impact.withdrawnReturnedRange)}}));
    }
    const char* status = !result ? "unavailable" :
        result->status == SectionViewInvalidationStatus::Projected ? "projected" :
        result->status == SectionViewInvalidationStatus::ConflictingEvidence ? "conflicting-evidence" : "map-unavailable";
    return V::makeObject({{"kind", p::Text("section-view-invalidation-v1")}, {"status", p::Text(status)},
        {"mapKey", result ? p::KeyDocument(result->mapping.key) : V::makeNull()},
        {"mapping", p::EvidenceDocument(mapping)}, {"historicalOnly", V::makeBool(true)},
        {"controlAuthority", p::Text("none")}, {"laterUseDisqualified", V::makeBool(result && result->laterUseDisqualified)},
        {"impacts", V::makeArray(std::move(impacts))}, {"orderBasis", p::Text("same-source-session-original-qpc")},
        {"freeActualRange", V::makeNull()}, {"processExitOrder", V::makeNull()},
        {"currentViewBinding", V::makeNull()}, {"viewContinuity", V::makeNull()}, {"sharedBacking", V::makeNull()},
        {"copyOnWrite", V::makeNull()}, {"sameContentVersion", V::makeNull()},
        {"contentPropagation", V::makeNull()}, {"destinationExecution", V::makeNull()}});
}

// 输入一个实际map投影，输出其独立事实；返回范围不是原子view绑定。
V ViewDocument(const SectionViewProjection& view)
{
    namespace p = section_reference_presentation; // 复用原map键和EvidenceRef唯一格式。
    Evidence::JsonArray evidence; // 所有参与版本的实际回查坐标，不隐去冲突观察。
    for (const auto& item : view.mapHistory)
    {
        evidence.push_back(p::EvidenceDocument(item.map.evidence));
    }
    return V::makeObject({{"key", p::KeyDocument(view.key)}, {"status", p::Text(ViewStatusName(view.status))},
        {"evidence", V::makeArray(std::move(evidence))}, {"apiSucceeded", p::Text(TruthName(view.apiSucceeded))},
        {"referenceAssociated", p::Text(TruthName(view.referenceAssociated))},
        {"target", view.target ? V::makeObject({{"machineId", p::Text(view.target->machineId.c_str())},
            {"bootId", p::Text(view.target->bootId.c_str())}, {"pid", V::makeUInt(view.target->pid)},
            {"creationFileTime", p::Number(view.target->creationFileTime)}}) : V::makeNull()},
        {"returnedView", RangeDocument(view.returnedView)}, {"sectionSpan", RangeDocument(view.sectionSpan)},
        {"viewBinding", p::Text(TruthName(view.viewBinding))}, {"viewContinuity", p::Text(TruthName(view.viewContinuity))},
        {"gaps", p::Number(view.gaps)}});
}

// 输入已分析pair，输出同一规范历史正文；候选详情和整份回放共享此格式。
V PairProjectionDocument(const SectionViewPairProjection& pair)
{
    namespace p = section_reference_presentation; // 复用原无损数值和三值格式。
    return V::makeObject({{"firstKey", p::KeyDocument(pair.first.key)},
        {"secondKey", p::KeyDocument(pair.second.key)}, {"status", p::Text(ViewStatusName(pair.status))},
        {"firstView", ViewDocument(pair.first)}, {"secondView", ViewDocument(pair.second)},
        {"sameObject", p::Text(TruthName(pair.sameObject))}, {"offsetsOverlap", p::Text(TruthName(pair.offsetsOverlap))},
        {"sectionIntersection", RangeDocument(pair.sectionIntersection)},
        {"firstVirtualIntersection", RangeDocument(pair.firstVirtualIntersection)},
        {"secondVirtualIntersection", RangeDocument(pair.secondVirtualIntersection)},
        {"comparison", pair.comparison ? p::ComparisonDocument(pair.comparison->objects.comparison) : V::makeNull()},
        {"viewBinding", p::Text(TruthName(pair.viewBinding))}, {"viewContinuity", p::Text(TruthName(pair.viewContinuity))},
        {"sourceToTargetContent", p::Text(TruthName(pair.sourceToTargetContent))},
        {"execution", p::Text(TruthName(pair.execution))}, {"gaps", p::Number(pair.gaps)}});
}
} // namespace

Evidence::JsonValue SectionViewReplayDocument(const SectionViewReplayResult& result)
{
    namespace p = section_reference_presentation; // 原生产纯值格式，不序列化任何活句柄。
    const char* status = "unavailable"; // 当前读侧状态，对旧档不补造成功。
    switch (result.status)
    {
    case SectionViewReplayStatus::AwaitingFinal:
        status = "awaiting-final";
        break;
    case SectionViewReplayStatus::Projected:
        status = "projected";
        break;
    case SectionViewReplayStatus::InvalidHistory:
        status = "invalid-history";
        break;
    case SectionViewReplayStatus::IncompleteHistory:
        status = "incomplete-history";
        break;
    default:
        break;
    }
    Evidence::JsonArray views; // 原map投影，不改变普通graph的强进程/线程节点。
    for (const auto& view : result.views)
    {
        auto document = ViewDocument(view);
        auto fields = *document.asObject();
        fields.emplace_back("invalidation", view.mapHistory.empty() ? V::makeNull() :
            InvalidationDocument(result, view.mapHistory.front().map.evidence));
        views.push_back(V::makeObject(std::move(fields)));
    }
    Evidence::JsonArray pairs; // 只输出实际比较过的pair及其条件区间投影。
    for (const auto& pair : result.pairs)
    {
        pairs.push_back(PairProjectionDocument(pair));
    }
    Evidence::JsonArray sources; // 空包终段仍可消费原前缀map；不改变selected ordinal的rows或分页。
    if (result.status == SectionViewReplayStatus::Projected)
    {
        for (const auto& source : result.sources)
        {
            sources.push_back(V::makeObject({{"map", p::MapDocument(source.map)},
                {"sourceDocument", WithSectionViewMigrationCandidates(
                    source.sourceDocument, result, source.map.evidence)}})); // 与原详情共用唯一候选投影。
        }
    }
    // 独立时钟始终取协议原值null；原始history包括未被消费的否定/失败/冲突回执。
    return V::makeObject({{"kind", p::Text("section-view-continuity-replay-v1")}, {"status", p::Text(status)},
        {"historicalOnly", V::makeBool(true)}, {"controlAuthority", p::Text("none")},
        {"scope", result.status == SectionViewReplayStatus::Projected ? V::makeObject({
            {"projectId", V::makeString(result.scope.projectId)}, {"sampleId", V::makeString(result.scope.sampleId)},
            {"machineId", V::makeString(result.scope.machineId)}, {"bootId", V::makeString(result.scope.bootId)}}) : V::makeNull()},
        {"independentClock", V::makeNull()}, {"history", result.history},
        {"views", V::makeArray(std::move(views))}, {"pairs", V::makeArray(std::move(pairs))},
        {"sources", V::makeArray(std::move(sources))}});
}

Evidence::JsonValue WithSectionViewMigrationCandidates(const V& document,
    const SectionViewReplayResult& history, const EvidenceRef& mapping)
{
    namespace p = section_reference_presentation; // 原sourceDocument只追加派生字段，不修改原持久文档。
    const auto* original = document.asObject(); // 非对象来源不伪造外壳。
    if (!original)
    {
        return document;
    }
    Evidence::JsonArray candidates; // 只保留本map参与的真实跨强进程正向区间，未匹配不补任意pair。
    if (history.status == SectionViewReplayStatus::Projected && HasEvidenceLocation(history.scope, mapping))
    {
        for (const auto& pair : history.pairs)
        {
            constexpr auto conflicts = SectionViewMapConflict | SectionViewReferenceConflict;
            if (pair.status != SectionViewStatus::Projected || (pair.gaps & conflicts) ||
                pair.sameObject != SectionViewTruth::Yes || pair.offsetsOverlap != SectionViewTruth::Yes ||
                !pair.sectionIntersection || !pair.firstVirtualIntersection || !pair.secondVirtualIntersection ||
                !pair.first.target || !pair.second.target || *pair.first.target == *pair.second.target ||
                !pair.comparison || !pair.comparison->objects.first || !pair.comparison->objects.second)
            {
                continue;
            }
            const auto& first = pair.comparison->objects.first->map; // 实际Compare第一端原map及EvidenceRef。
            const auto& second = pair.comparison->objects.second->map; // 实际Compare第二端，不用同PID或同raw槽近似。
            if (mapping != first.evidence && mapping != second.evidence)
            {
                continue;
            }
            candidates.push_back(V::makeObject({{"kind", p::Text("shared-section-returned-range-candidate-v1")},
                {"firstMap", p::MapDocument(first)}, {"secondMap", p::MapDocument(second)},
                {"rangeCorrespondence", PairProjectionDocument(pair)},
                {"firstViewInvalidation", InvalidationDocument(history, first.evidence)},
                {"secondViewInvalidation", InvalidationDocument(history, second.evidence)},
                {"comparisonBasis", p::Text("recorded-compare-object-handles")},
                {"currentViewBinding", V::makeNull()}, {"viewContinuity", V::makeNull()},
                {"sharedBacking", V::makeNull()}, {"copyOnWrite", V::makeNull()},
                {"sameContentVersion", V::makeNull()}, {"contentPropagation", V::makeNull()},
                {"destinationExecution", V::makeNull()}}));
        }
    }
    // 失败/旧档与完整无匹配分开显示；原行的source和成功快照身份不被派生关系重写。
    const char* status = "unavailable"; // 原回放的状态，不按候选数量猜测历史是否完整。
    switch (history.status)
    {
    case SectionViewReplayStatus::Projected:
        status = candidates.empty() ? "no-matching-range-pair" : "observed-range-pair";
        break;
    case SectionViewReplayStatus::AwaitingFinal:
        status = "awaiting-final";
        break;
    case SectionViewReplayStatus::InvalidHistory:
        status = "invalid-history";
        break;
    case SectionViewReplayStatus::IncompleteHistory:
        status = "incomplete-history";
        break;
    default:
        break;
    }
    auto fields = *original; // 仅在成功构造完整新投影后返回；调用方原成功快照不变。
    std::erase_if(fields, [](const auto& field) { return field.first == "sectionViewMigration"; });
    fields.emplace_back("sectionViewMigration", V::makeObject({{"kind", p::Text("section-view-migration-candidates-v1")},
        {"status", p::Text(status)}, {"historicalOnly", V::makeBool(true)}, {"controlAuthority", p::Text("none")},
        {"mapping", p::EvidenceDocument(mapping)}, {"invalidation", InvalidationDocument(history, mapping)},
        {"candidates", V::makeArray(std::move(candidates))}}));
    return V::makeObject(std::move(fields));
}

SectionViewContinuityReplay::SectionViewContinuityReplay(SampleScope scope)
    : scope_(std::move(scope))
{
}

void SectionViewContinuityReplay::Observe(const EvidenceRef& evidence, const Evidence::ArchivedApiMonitorClue& packet)
{
    // 声明AAIM1的坏正文也保留同raw/operation冲突材料；未完成整个checkpoint前不授来源信任。
    if (Evidence::DeclaresApiMemoryLifecycle(packet.packet)) {
        lifecycles_.push_back({{evidence, packet.packet, InputTrust::RawOnly}, packet.readerCreation});
    }
    // 即使AASM2正文损坏也保留writer路由键，避免坏包被跳过后同键旧成功继续生效。
    if (!Evidence::DeclaresApiSectionMapReturn(packet.packet))
    {
        return;
    }
    SectionViewMapObservation mapping; // 未消费历史回执前始终RawOnly。
    mapping.map = {{packet.packet.pid, packet.readerCreation, packet.packet.sessionIdentity,
        packet.packet.operationId}, evidence};
    mapping.packet = packet.packet;
    mappings_.push_back(std::move(mapping));
}

SectionViewReplayResult SectionViewContinuityReplay::Finish(const ProjectApiCheckpoint& checkpoint,
    const Evidence::JsonValue& terminal) const
{
    SectionViewReplayResult result; // 失败返回空typed投影，不复用旧结果。
    if (!checkpoint.finalSegment)
    {
        result.status = SectionViewReplayStatus::AwaitingFinal;
        return result;
    }
    const auto* handoff = terminal.find("transferHandoff"); // 同一已核验终段中的原worker回执。
    const auto* history = handoff ? handoff->find("sectionReferenceObservedHistory") : nullptr;
    if (!history || history->isNull())
    {
        return result; // 旧档没有新流，维持原Unknown。
    }
    result.history = *history;
    result.status = SectionViewReplayStatus::InvalidHistory;
    const auto* scope = history->find("scope"); // 原Initialize实际范围，只绑定当前项目/采样。
    const auto* observations = history->find("observations"); // 原串行worker状态序列，不冒共同钟。
    const auto* comparisons = history->find("comparisons"); // 生产者实际执行过的稀疏比较序列。
    const auto* clock = history->find("independentClock"); // 当前协议没有独立时钟证明。
    SampleScope bound; // 本次历史流的完整身份，不改变普通归档图的旧信任语义。
    bool complete = false; // 原历史存储完整性，不代表采集覆盖完整。
    bool historicalOnly = false; // 原正文明确仅历史，不授现场资格。
    DWORD error = 0; // 原历史存储失败错误，不代表采集覆盖完整。
    std::string machine; // 原Handoff发布的Initialize机器身份。
    std::string boot; // 原Handoff发布的Initialize启动期。
    if (checkpoint.source != Evidence::ApiMonitorArchiveSource::CooperativePipe || checkpoint.sampleId != scope_.sampleId ||
        !Is(terminal, "kind", kApiFollowEndKind) || !Is(*handoff, "kind", "api-transfer-handoff-v1") ||
        !Is(*history, "kind", "api-section-reference-history-v1") || !scope ||
        !Text(*scope, "projectId", bound.projectId) || bound.projectId != scope_.projectId ||
        !Text(*scope, "sampleId", bound.sampleId) || bound.sampleId != scope_.sampleId ||
        !Text(*scope, "machineId", bound.machineId) || !Text(*scope, "bootId", bound.bootId) ||
        (!scope_.machineId.empty() && bound.machineId != scope_.machineId) ||
        (!scope_.bootId.empty() && bound.bootId != scope_.bootId) ||
        !Text(*handoff, "sectionReferenceMachineId", machine) || machine != bound.machineId ||
        !Text(*handoff, "sectionReferenceBootId", boot) || boot != bound.bootId ||
        !Boolean(*history, "complete", complete) || !Dword(*history, "error", error) ||
        !Boolean(*history, "historicalOnly", historicalOnly) || !historicalOnly ||
        !Is(*history, "controlAuthority", "none") || !Is(*history, "order", "capture-worker-call-order") ||
        !clock || !clock->isNull() || !observations || !observations->asArray() || !comparisons || !comparisons->asArray())
    {
        return result;
    }
    if (!complete || error)
    {
        result.status = SectionViewReplayStatus::IncompleteHistory;
        return result;
    }

    auto mappings = mappings_; // 原整包及后续历史回执的拥有型工作副本，不修改调用方输入。
    for (const auto& item : *observations->asArray())
    {
        const auto* observation = item.find("observation"); // 本次Append保存的唯一观察。
        const auto* association = observation ? observation->find("association") : nullptr;
        const auto* evidence = observation ? observation->find("evidence") : nullptr;
        const auto* source = observation ? observation->find("source") : nullptr;
        ApiSectionAliasMapKey key; // 本次原回执的强来源键。
        ApiSectionReferenceAssociation reply; // 不含活HANDLE的原状态值。
        if ((!Is(item, "origin", "archived-bind") && !Is(item, "origin", "reference-receive")) ||
            !association || !evidence || !source || !ReadAssociation(*association, key, reply))
        {
            return result;
        }
        if (evidence->isNull())
        {
            if (!source->isNull() || reply.state == State::Associated)
            {
                return result;
            }
            continue; // 引用先到未有原包，不获得map验证资格。
        }
        EvidenceRef location; // 历史原文声明的writer位置，必须能在已读前缀精确找回。
        if (!ReadEvidence(*evidence, location))
        {
            return result;
        }
        const auto actual = std::find_if(mappings_.begin(), mappings_.end(), [&](const auto& mapping) {
            return mapping.map.key == key && mapping.map.evidence == location;
        });
        if (actual == mappings_.end())
        {
            return result;
        }
        if (source->isNull())
        {
            const auto decoded = Evidence::ReadApiSectionMapEvidence(actual->packet); // 正常正文不能被删成null后继续沿用旧值。
            if (reply.state == State::Associated || decoded.common)
            {
                return result;
            }
            continue; // 坏AASM2只保留RawOnly原包，不由失败回执生成成功来源。
        }
        if (!SourceMatches(*source, *actual) || (reply.firstMap && reply.firstMap->evidence != location &&
                reply.state != State::Conflict))
        {
            return result;
        }
        auto verified = *actual; // 仅同scope/同坐标/同原文经原认证worker实际保存的map可升级。
        verified.trust = HasBoundMapIdentity(bound, verified) ? InputTrust::Validated : InputTrust::RawOnly;
        verified.reference = std::move(reply);
        mappings.push_back(std::move(verified));
    }

    // 只有实际回执比较过且两端都能绑定原Associated观察时，才调用现成pair分析器。
    std::vector<SectionViewPairProjection> pairs; // 所有校验完成前不发布部分肯定结果。
    for (const auto& document : *comparisons->asArray())
    {
        ApiSectionAliasMapKey first; // 该次实际Compare的第一键。
        ApiSectionAliasMapKey second; // 该次实际Compare的第二键。
        ApiSectionReferencePair comparison; // 原BOOL/错误码及两端拥有型快照。
        if (!ReadPair(document, first, second, comparison))
        {
            return result;
        }
        if (!comparison.eligible)
        {
            continue;
        }
        if (!HasValue(mappings, *comparison.objects.first) || !HasValue(mappings, *comparison.objects.second))
        {
            return result;
        }
        auto projected = ProjectSectionViewPair(bound, first, second, mappings, {}, {}, comparison); // 仍保留完整撤销/冲突历史。
        // 上面的ReadPair与HasValue已将本次真实Compare两端绑定到原Associated值和实际原包。
        // 后续Cancel撤销当前引用资格，不能撤销已发生的系统对象比较；不恢复reference或view资格。
        constexpr auto conflicts = SectionViewMapConflict | SectionViewReferenceConflict; // 原包/引用矛盾仍阻止此补充。
        if (projected.status == SectionViewStatus::Projected && projected.sameObject == SectionViewTruth::Unknown &&
            !(projected.gaps & conflicts))
        {
            const auto& observed = comparison.objects.comparison; // 仅原系统API的三值、BOOL和错误码，不读opaque对象ID。
            if (observed.apiAvailable && observed.attempted)
            {
                if (observed.sameObjectVerified == ObjectTruth::Yes && observed.returned != FALSE)
                {
                    projected.sameObject = SectionViewTruth::Yes;
                }
                else if (observed.sameObjectVerified == ObjectTruth::No && observed.returned == FALSE &&
                    observed.lastError == ERROR_NOT_SAME_OBJECT)
                {
                    projected.sameObject = SectionViewTruth::No;
                }
            }
            // 只纠正历史对象比较这一事实的缺口；连续性、传播、执行及退休引用状态均保持原投影。
            if (projected.sameObject != SectionViewTruth::Unknown)
            {
                projected.gaps &= ~SectionViewComparisonUnavailable;
            }
        }
        // 真实Compare端点已在本次原档核验；退休只撤当前资格，历史范围对应仍复用原计算。
        ProjectSectionViewPairIntersections(projected);
        pairs.push_back(std::move(projected));
    }
    std::set<ApiSectionAliasMapKey> keys; // 仅本次实际raw里的键，不从比较结果反造map。
    for (const auto& mapping : mappings_)
    {
        keys.insert(mapping.map.key);
    }
    std::vector<SectionViewInvalidationApi> lifecycles; // 同次严格读侧的拥有型原包，不访问外部状态。
    lifecycles.reserve(lifecycles_.size());
    for (const auto& observed : lifecycles_) {
        auto row = observed.value;
        const auto fields = Evidence::ReadApiMemoryLifecycleFields(row.packet);
        // 只有原strict成功callback的元数据与正文actor一致才升级；map仍须原worker历史另行认证。
        if (HasEvidenceLocation(bound, row.evidence) && fields && observed.readerCreation &&
            (fields->flags & Evidence::ApiMemoryActorIdentity) && fields->actorCreationFileTime == observed.readerCreation)
            row.trust = InputTrust::Validated;
        lifecycles.push_back(std::move(row));
    }
    std::vector<SectionViewProjection> views; // 原map发生历史，与新资格同时成功发布。
    std::vector<SectionViewInvalidationResult> invalidations; // 仅沿这些原map键消费，不产生新的view身份。
    views.reserve(keys.size());
    invalidations.reserve(keys.size());
    for (const auto& key : keys)
    {
        auto invalidation = ProjectSectionViewInvalidation(bound, key, mappings, lifecycles);
        if (invalidation.status == SectionViewInvalidationStatus::ResourceFailure)
            throw std::runtime_error("section-view-invalidation-resource-failure"); // 原调用方丢弃草稿，不发布半笔或假空成功。
        views.push_back(invalidation.mapping);
        invalidations.push_back(std::move(invalidation));
    }
    std::vector<SectionViewReplaySource> sources; // 原Observe已拥有整包，无需增加缓存源或另读前缀。
    sources.reserve(mappings_.size());
    for (const auto& mapping : mappings_)
    {
        const auto decoded = Evidence::ReadApiSectionMapEvidence(mapping.packet); // 只从原包解码，不能从view补返回值。
        if (decoded.common && decoded.returned && decoded.packet)
        {
            sources.push_back({mapping.map, Evidence::ApiSectionMapSourceDocument(
                *decoded.common, decoded.returned, decoded.outcome, decoded.packet)});
        }
    }
    result.scope = std::move(bound);
    result.views = std::move(views);
    result.pairs = std::move(pairs);
    result.sources = std::move(sources);
    result.invalidations = std::move(invalidations);
    result.status = SectionViewReplayStatus::Projected;
    return result;
}

} // namespace Ksword::BehaviorAnalysis::Detection
