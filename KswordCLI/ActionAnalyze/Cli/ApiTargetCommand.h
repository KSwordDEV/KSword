#pragma once
#include "../../CommandRegistry.h"
#include "../Project/CooperativeApiCapture.h"

namespace ks::cli::action_analyze {

// 初始目标和运行中追加共用拥有型请求；只解析输入，现场动作由原worker完成。
// 仅显式attach调用：无起点选项也返回原Process只观察请求；不改变合作驻留或bound native入口。
std::optional<Ksword::ActionAnalyze::ApiTargetRequest> LoadInitialApiTarget(const Args& args);
void RegisterApiTargetCommands();
Ksword::Evidence::JsonParseResult ParseApiTargetControlDocument(std::string_view text);

// 沿采集原onControl回调读取，不创建另一线程、owner或项目写者。
class ApiTargetControlInput final {
public:
    ApiTargetControlInput(std::wstring path, std::shared_ptr<Ksword::ActionAnalyze::ApiTransferControl> control);
    void Poll(const Ksword::ActionAnalyze::CooperativeApiControlProgress& progress);
    bool HasErrors() const { return errors_ != 0; }
    Json Report() const;
private:
    std::wstring path_;
    std::shared_ptr<Ksword::ActionAnalyze::ApiTransferControl> control_;
    std::string sample_;
    std::string lastInput_;
    std::map<std::uint64_t, std::string> submitted_;
    std::uint64_t nextPoll_ = 0;
    std::uint64_t accepted_ = 0;
    std::uint64_t errors_ = 0;
    std::wstring lastError_;
};

} // namespace ks::cli::action_analyze
