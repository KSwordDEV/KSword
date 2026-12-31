#include "ExecutionGroupImageLoadArchive.h"

namespace Ksword::BehaviorAnalysis {
namespace {
using V = Evidence::JsonValue;
}

bool ExecutionGroupImageLoadArchive::Fail(const char* stage) noexcept
{
    failed_ = true;
    result_ = {ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, stage};
    return false;
}

bool ExecutionGroupImageLoadArchive::ResumePending(ProjectDocument* project, std::string_view sample,
    std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous, bool retry, bool laneBlocked)
{
    if (failed_ && !retry) return false;
    if (retry) failed_ = false;
    if (!pending_) return true;
    try {
        auto& entry = owners_.at(*pending_);
        const bool saved = entry.archive.Drain(project, sample, nextOrdinal, previous, entry.finalSource,
            entry.retired, retry, laneBlocked);
        if (!saved) { failed_ = true; return false; }
        entry.terminalDrained = entry.archive.ReadyToRelease();
        pending_.reset();
        result_ = {};
        return true;
    } catch (...) { return Fail("executionGroupImageLoadResumeFailed"); }
}

bool ExecutionGroupImageLoadArchive::DrainSources(ProjectDocument* project, std::string_view sample,
    std::uint64_t& nextOrdinal, std::optional<std::uint64_t>& previous,
    const std::vector<ks::cli::behavior_analysis::control::ExecutionGroupImageLoadSource>& sources,
    bool retry, bool laneBlocked)
{
    // 先核对完整目录；单个worker读失败或来源owner不符不发布“空目录已清”。
    for (const auto& source : sources) {
        const auto& owner = source.owner;
        const bool empty = owner.sampleId.empty() && owner.sessionId.empty() && owner.epoch.empty() && owner.backendInstanceId.empty();
        if (empty && !source.source) continue; // Start在创建owner前拒绝；明确无原生来源，不造身份。
        if (owner.sampleId.empty() || owner.sessionId.empty() || owner.epoch.empty() || owner.backendInstanceId.empty() ||
            (!sample.empty() && owner.sampleId != sample) ||
            (source.source && source.source->Identity().owner != owner))
            return Fail("executionGroupImageLoadOwnerMismatch");
    }
    for (const auto& source : sources) {
        if (source.owner.backendInstanceId.empty()) continue;
        const auto& owner = source.owner;
        const Key key{owner.sampleId, owner.sessionId, owner.epoch, owner.backendInstanceId};
        auto [found, inserted] = owners_.try_emplace(key, Entry{owner, {}, {}, false, false}); // 身份在插入前完整构造。
        auto& entry = found->second;
        (void)inserted;
        if (!entry.retired && source.retired) {
            entry.finalSource = source.source; // 真正clean&&!attached后只冻结一次；null同样保真。
            entry.retired = true;
        }
        if (entry.terminalDrained) continue; // 活期ReadyToRelease不等于终态已写；仅真实retired调用成功后置位。
        if (entry.retired) pending_ = key; // 在可能写盘前先取得lane责任；抛异常也不丢原事务。
        const bool saved = entry.archive.Drain(project, sample, nextOrdinal, previous,
            entry.retired ? entry.finalSource : source.source, entry.retired, retry, laneBlocked);
        if (!saved) { failed_ = true; return false; }
        if (entry.retired) {
            entry.terminalDrained = entry.archive.ReadyToRelease();
            pending_.reset();
        }
    }
    observed_ = true;
    result_ = {};
    return true;
}

bool ExecutionGroupImageLoadArchive::ReadyToRelease() const noexcept
{
    if (!observed_ || failed_ || pending_) return false;
    for (const auto& [key, entry] : owners_) {
        (void)key;
        if (!entry.retired || !entry.terminalDrained || !entry.archive.ReadyToRelease()) return false;
    }
    return true;
}

Evidence::JsonValue ExecutionGroupImageLoadArchive::Describe() const
{
    Evidence::JsonArray owners;
    for (const auto& [key, entry] : owners_) {
        (void)key;
        owners.push_back(V::makeObject({{"sampleId", V::makeString(entry.owner.sampleId)},
            {"sessionId", V::makeString(entry.owner.sessionId)}, {"epoch", V::makeString(entry.owner.epoch)},
            {"backendInstanceId", V::makeString(entry.owner.backendInstanceId)}, {"retired", V::makeBool(entry.retired)},
            {"archive", entry.archive.Describe()}}));
    }
    return V::makeObject({{"observed", V::makeBool(observed_)}, {"failed", V::makeBool(failed_)},
        {"pendingTransaction", V::makeBool(HasPendingTransaction())}, {"readyToRelease", V::makeBool(ReadyToRelease())},
        {"error", result_ ? V::makeNull() : V::makeObject({{"stage", V::makeString(result_.detail)},
            {"win32Error", V::makeUInt(result_.nativeError)}})}, {"owners", V::makeArray(std::move(owners))}});
}

} // namespace Ksword::BehaviorAnalysis
