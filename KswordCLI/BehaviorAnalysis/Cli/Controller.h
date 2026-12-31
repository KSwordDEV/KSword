#pragma once

#include "Protocol.h"
#include "ProjectCommands.h"
#include "LiveSession.h"

#include <map>

namespace ks::cli::behavior_analysis {

struct Reply {
    JsonValue result;
    std::string text;
    Fault error;
    bool shutdown = false;
    bool observed = false;
};

// 两种输入共用项目和派发器。实时方法仅在明确选择 R3 时登记。
class Controller {
public:
    explicit Controller(bool live = false, const std::filesystem::path& sourceRules = {})
        : project_(sourceRules), live_(live) {}
    static JsonValue Capabilities(bool live = false);
    static std::string CapabilitiesText(bool live = false);
    static std::string Help(std::string_view command = {}, bool live = false);
    Reply Dispatch(Request request, bool repl);
    bool NeedsTick() const noexcept { return session_.NeedsTick(); }
    bool HasPendingDrain() const { return session_.HasPendingDrain(); }
    void SetTickNotifier(std::function<void()> notify) { session_.SetTickNotifier(std::move(notify)); }
    void Tick() { session_.Tick(project_.Document()); }
    JsonValue Finish(std::string_view reason);
    JsonValue BeginFinish(std::string_view reason) { return session_.BeginFinish(project_.Document(), reason); }
    bool CleanupPending() const noexcept { return session_.CleanupPending(); }
    bool Incomplete() const noexcept { return session_.Incomplete(); }
    int ExitCode() const noexcept { return session_.ExitCode(); }

private:
    struct Cached {
        std::string method;
        std::string params;
        std::string result;
        Fault error;
        bool observed = false;
    };
    std::map<std::string, Cached> replies_;
    std::optional<std::pair<std::string, Cached>> historyPage_; // 只读rule-history只保留最后成功页，不累计历史正文。
    std::size_t replayBytes_ = 0;
    ProjectCommands project_;
    LiveSession session_;
    bool live_;
};

} // namespace ks::cli::behavior_analysis
