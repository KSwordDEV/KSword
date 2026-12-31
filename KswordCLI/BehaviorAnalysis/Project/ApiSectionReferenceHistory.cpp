#include "ApiSectionReferenceHistory.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"
#include <new>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace p = section_reference_presentation;
using V = Evidence::JsonValue;

// 输入实际Compare返回的纯值，只序列化真实调用，不把相同opaque ID解释成成功比较。
V PairDocument(const ApiSectionAliasMapKey& first, const ApiSectionAliasMapKey& second,
    const ApiSectionReferencePair& pair)
{
    const auto& objects = pair.objects; // 保留该次比较时两个独立引用的原值。
    return V::makeObject({{"kind", p::Text("api-section-reference-pair-v1")},
        {"firstKey", p::KeyDocument(first)}, {"secondKey", p::KeyDocument(second)},
        {"eligible", V::makeBool(pair.eligible)}, {"status", p::Text(p::StatusName(objects.status))},
        {"first", objects.first ? p::ValueDocument(*objects.first) : V::makeNull()},
        {"second", objects.second ? p::ValueDocument(*objects.second) : V::makeNull()},
        {"comparison", p::ComparisonDocument(objects.comparison)},
        {"viewBinding", V::makeNull()}, {"viewContinuity", V::makeNull()},
        {"contentPropagation", V::makeNull()}, {"execution", V::makeNull()}});
}
} // namespace

void ApiSectionReferenceHistory::Append(const char* origin, const ApiSectionAliasMapKey& key,
    const ApiSectionReferenceAssociation& association, const ArchivedPacket* archived,
    const ApiSectionReferenceReceiver& receiver)
{
    auto source = V::makeNull(); // 仅从原writer包读取返回字段；缺失时不补造来源正文。
    auto evidence = V::makeNull(); // 原归档坐标与包一起保存，不能引用尚未落盘的计划位置。
    if (archived)
    {
        const auto fields = Evidence::ReadApiSectionMapEvidence(archived->packet); // 同一原包的严格字段解析。
        evidence = p::EvidenceDocument(archived->evidence);
        if (fields.common)
        {
            source = Evidence::ApiSectionMapSourceDocument(*fields.common,
                fields.returned, fields.outcome, fields.packet);
        }
    }
    auto observed = V::makeObject({{"association", ApiSectionReferenceAssociationDocument(key, association)},
        {"evidence", std::move(evidence)}, {"source", std::move(source)}}); // 本次真实回执及原包身份。
    auto encoded = Evidence::WriteJson(observed); // 每键只比较本次与前次，避免重序列化全历史。
    auto previous = lastObservation_.find(key); // 同一键的相邻幂等重发不会增加历史规模。
    if (previous != lastObservation_.end() && previous->second == encoded)
    {
        return;
    }
    observations_.push_back(V::makeObject({{"origin", p::Text(origin)}, {"observation", std::move(observed)}}));
    lastObservation_.insert_or_assign(key, std::move(encoded));

    // 只有原receiver当前Associated的值参与候选分组；分组相等不提供对象比较结论。
    if (association.state != ApiSectionReferenceState::Associated || !association.value)
    {
        return;
    }
    const auto& value = *association.value; // 包含本map独立引用ID及原registry域。
    const auto object = std::make_pair(value.referenceDomain, value.sectionObjectId); // 仅缩小候选集合。
    auto head = comparisonHeads_.find(object); // 每个对象只比较一个已有候选，不做全map笛卡尔扫描。
    if (head != comparisonHeads_.end() && head->second != key)
    {
        const auto first = head->second < key ? head->second : key; // 归一化去重键，不改变实际比较参数。
        const auto second = head->second < key ? key : head->second;
        const auto comparisonKey = std::make_pair(first, second); // 不同map各自独立的强来源键。
        if (!compared_.contains(comparisonKey))
        {
            const auto pair = receiver.Compare(head->second, key); // receiver重核双方当前资格并实际调用Compare。
            comparisons_.push_back(PairDocument(head->second, key, pair));
            compared_.insert(comparisonKey); // 只在回执已保存后登记，资源失败由整体不完整标记保留。
        }
    }
    comparisonHeads_.insert_or_assign(object, key); // 已退休旧head不会被当作当前Associated重用。
}

void ApiSectionReferenceHistory::Archived(const ApiSectionAliasMapKey& key,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, const Detection::EvidenceRef& evidence,
    const ApiSectionReferenceAssociation& association, const ApiSectionReferenceReceiver& receiver) noexcept
{
    document_.reset(); // 新原回执使旧最终投影失效；不影响已保存的历史记录。
    try
    {
        ArchivedPacket original{packet, evidence}; // 先冻结同次实际writer输入，保留矛盾包的独立观察。
        archives_.try_emplace(key, original); // 首份坐标不被后到矛盾覆盖。
        Append("archived-bind", key, association, &original, receiver);
    }
    catch (const std::bad_alloc&)
    {
        if (!error_) error_ = ERROR_NOT_ENOUGH_MEMORY;
    }
    catch (const std::length_error&)
    {
        if (!error_) error_ = ERROR_BUFFER_OVERFLOW;
    }
    catch (...)
    {
        if (!error_) error_ = ERROR_GEN_FAILURE;
    }
}

void ApiSectionReferenceHistory::Received(const ApiSectionAliasMapKey& key,
    const ApiSectionReferenceAssociation& association, const ApiSectionReferenceReceiver& receiver) noexcept
{
    document_.reset(); // 引用先到或撤销均保留新状态，不能复用上一份终态投影。
    try
    {
        const auto original = archives_.find(key); // 引用先到时允许缺包，随后Bind回执补上真实原档。
        const auto* archived = original == archives_.end() ? nullptr : &original->second;
        // 没有与本回执firstMap一致的实际坐标时，不把缓存的另一版本原包借给它。
        if (archived && (!association.firstMap || association.firstMap->evidence != archived->evidence))
        {
            archived = nullptr;
        }
        Append("reference-receive", key, association, archived, receiver);
    }
    catch (const std::bad_alloc&)
    {
        if (!error_) error_ = ERROR_NOT_ENOUGH_MEMORY;
    }
    catch (const std::length_error&)
    {
        if (!error_) error_ = ERROR_BUFFER_OVERFLOW;
    }
    catch (...)
    {
        if (!error_) error_ = ERROR_GEN_FAILURE;
    }
}

Evidence::JsonValue ApiSectionReferenceHistory::Document(const Detection::SampleScope& scope) const
{
    // 仅在原receiver退休且管道关闭后调用；当前控制资格仍由原Lookup单独输出。
    if (document_)
    {
        return *document_;
    }
    auto document = V::makeObject({{"kind", p::Text("api-section-reference-history-v1")},
        {"scope", V::makeObject({{"projectId", V::makeString(scope.projectId)},
            {"sampleId", V::makeString(scope.sampleId)}, {"machineId", V::makeString(scope.machineId)},
            {"bootId", V::makeString(scope.bootId)}})},
        {"complete", V::makeBool(error_ == ERROR_SUCCESS)}, {"error", V::makeUInt(error_)},
        {"historicalOnly", V::makeBool(true)}, {"controlAuthority", p::Text("none")},
        {"order", p::Text("capture-worker-call-order")}, {"independentClock", V::makeNull()},
        {"observations", V::makeArray(observations_)}, {"comparisons", V::makeArray(comparisons_)}});
    document_ = std::move(document); // 完整构造成功后才发布，资源失败不留下半份缓存。
    return *document_;
}

} // namespace Ksword::BehaviorAnalysis
