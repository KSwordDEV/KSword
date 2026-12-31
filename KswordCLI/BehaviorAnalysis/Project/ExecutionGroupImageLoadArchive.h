#pragma once

#include "../Control/OwnedExecutionGroup.h"
#include "../../../shared/evidence/NativeImageLoadArchive.h"

#include <map>
#include <tuple>

namespace Ksword::BehaviorAnalysis {

// 集合和Handoff复用的逐原owner终态归档；不持writer、不创建owner，不改变异常/栈/恢复策略。
class ExecutionGroupImageLoadArchive final {
public:
    // 原终态事务优先于任何新raw-native段。普通轮询不重试失败；显式retry仍使用原冻结source和坐标。
    bool ResumePending(ProjectDocument* project, std::string_view sample, std::uint64_t& nextOrdinal,
        std::optional<std::uint64_t>& previous, bool retry = false, bool laneBlocked = false);

    template<class Group>
    bool DrainGroup(ProjectDocument* project, std::string_view sample, std::uint64_t& nextOrdinal,
        std::optional<std::uint64_t>& previous, Group& group, bool retry = false, bool laneBlocked = false, bool published = false)
    {
        if (!ResumePending(project, sample, nextOrdinal, previous, retry, laneBlocked)) return false;
        try {
            // 读取异常绝不转null；整目录读取成功后才处理新owner。原retired来源由group持有。
            return DrainSources(project, sample, nextOrdinal, previous, group.ReadImageLoadSources(published), retry, laneBlocked);
        } catch (...) {
            return Fail("executionGroupImageLoadSourceReadFailed");
        }
    }

    bool HasPendingTransaction() const noexcept { return pending_.has_value(); }
    bool Failed() const noexcept { return failed_; }
    bool ReadyToRelease() const noexcept;
    Evidence::JsonValue Describe() const;

private:
    using Owner = ks::cli::behavior_analysis::control::OwnerIdentity;
    using Source = ks::cli::behavior_analysis::control::NativeImageLoadEvidence;
    using Key = std::tuple<std::string, std::string, std::string, std::string>;
    struct Entry {
        Owner owner;
        Evidence::NativeImageLoadArchive archive;
        std::shared_ptr<const Source> finalSource;
        bool retired = false, terminalDrained = false;
    };
    bool DrainSources(ProjectDocument* project, std::string_view sample, std::uint64_t& nextOrdinal,
        std::optional<std::uint64_t>& previous,
        const std::vector<ks::cli::behavior_analysis::control::ExecutionGroupImageLoadSource>& sources,
        bool retry, bool laneBlocked);
    bool Fail(const char* stage) noexcept;
    std::map<Key, Entry> owners_; // 完整sample/session/epoch/backend；不同owner的serial不合并。
    std::optional<Key> pending_; // 单一共享lane上的终态事务；失败后禁止另一个owner先占下个段号。
    bool observed_ = false, failed_ = false;
    ProjectResult result_;
};

} // namespace Ksword::BehaviorAnalysis
