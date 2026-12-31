#pragma once

#include "ApiMonitorEvidenceCommand.h"
#include "../Project/ApiTransferControl.h"
#include <memory>

namespace ks::cli::behavior_analysis {

// 现有LiveSession的API来源worker：借用其唯一writer，原采集器及清退守卫继续拥有现场资源。
class LiveSessionApi final {
public:
    LiveSessionApi(Ksword::BehaviorAnalysis::ProjectDocument& document, Args args, std::string mode,
        std::string id, std::string epoch, std::string projectId, std::function<void()> notify);
    ~LiveSessionApi();
    void Start();
    void Stop() noexcept;
    void Wait(); // 结束/析构不得比原worker和原writer借用更早返回。
    bool Complete() const noexcept;
    bool CleanupPending() const noexcept;
    bool Incomplete() const noexcept;
    int ExitCode() const noexcept;
    std::uint64_t Revision() const noexcept;
    const std::string& Id() const noexcept;
    const std::string& Epoch() const noexcept;
    JsonValue Identity() const;
    JsonValue Report(const JsonValue& params = JsonValue::makeObject({}));
    bool Input(std::string bytes, bool eof);
    bool AddTarget(Ksword::BehaviorAnalysis::ApiTargetRequest request);
    bool ReleaseTarget(std::uint64_t request);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// 同一CLI参数解析进入生产CaptureEvidence；duration错误在调用前可独立报告。
Args ApiSessionArgs(const JsonValue& params, std::string& mode);

} // namespace ks::cli::behavior_analysis
