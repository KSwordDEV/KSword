#pragma once

#include "Protocol.h"

#include <memory>
#include <span>
#include <functional>
#include <utility>

namespace Ksword::BehaviorAnalysis { class ProjectDocument; }

namespace ks::cli::behavior_analysis {

struct Reply;

enum class LiveMethod { Open, Query, Findings, Stop, Close, OpenApi, TargetInput, AddTarget, ReleaseTarget };

struct LiveCommand {
    LiveMethod method;
    std::string_view name;
    std::string_view repl;
    std::string_view syntax;
    std::string_view summary;
};

// Existing controller owns one lease; passive sources run on it, active API borrows it on one joined worker.
class LiveSession final {
public:
    LiveSession();
    ~LiveSession();
    static std::span<const LiveCommand> Catalog() noexcept;

    bool HasSample() const noexcept;
    bool WriterBorrowed() const noexcept; // API原worker仍独占ProjectDocument，控制线程不得同时访问。
    // 高频只读来源的状态查询不占用有界请求账本。
    bool UncachedQuery() const noexcept;
    bool NeedsTick() const noexcept;
    bool HasPendingDrain() const;
    void SetTickNotifier(std::function<void()> notify) { tickNotifier_ = std::move(notify); }
    bool CleanupPending() const noexcept;
    bool Incomplete() const noexcept;
    int ExitCode() const noexcept;
    bool CanFinalize(LiveMethod method, const Request& request) const;
    void Tick(Ksword::BehaviorAnalysis::ProjectDocument& project);
    JsonValue Finish(Ksword::BehaviorAnalysis::ProjectDocument& project, std::string_view reason);
    JsonValue BeginFinish(Ksword::BehaviorAnalysis::ProjectDocument& project, std::string_view reason);
    Reply Dispatch(LiveMethod method, const Request& request, Ksword::BehaviorAnalysis::ProjectDocument& project);
    Reply DispatchRepl(LiveMethod method, const JsonArray& args, Ksword::BehaviorAnalysis::ProjectDocument& project);

private:
    std::function<void()> tickNotifier_; // 来源持有弱Transport通知，不访问writer。
    // 校验 JSONL 授权与冻结身份，绑定单一只读来源并创建项目采样。
    Reply OpenApiArchive(const Request& request, Ksword::BehaviorAnalysis::ProjectDocument& project);
    Reply OpenApiLive(const Request& request, Ksword::BehaviorAnalysis::ProjectDocument& project);
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ks::cli::behavior_analysis
