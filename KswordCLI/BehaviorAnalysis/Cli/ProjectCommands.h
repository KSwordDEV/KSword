#pragma once

#include "Protocol.h"
#include "../Project/ProjectDocument.h"
#include "../Rules/BehaviorPresets.h"
#include "FullHistoryRuleTraversal.h"

#include <span>

namespace ks::cli::behavior_analysis {

struct Reply;

// 项目方法稳定追加；InspectApi只读同一采样中的原API记录，不操作现场。
enum class ProjectMethod {
    Open, Query, Close, Create, Save, ListSamples, QuerySample, CreateSample, InspectArchive, InspectApi,
    QuerySampleNotes, SaveSampleNotes // 单条备注沿原项目文档读取与原子保存，不改变冻结采样。
};

struct ProjectCommand {
    ProjectMethod method;
    std::string_view name;
    std::string_view repl;
    std::string_view syntax;
    std::string_view summary;
    bool effect;
};

// CLI 方法与项目文档的适配层。控制器串行持有一个项目快照。
class ProjectCommands {
public:
    explicit ProjectCommands(const std::filesystem::path& sourceRules = {}) : ruleHistory_(sourceRules) {}
    static std::span<const ProjectCommand> Catalog() noexcept;
    Reply Dispatch(ProjectMethod method, const JsonValue& params);
    Reply DispatchRepl(ProjectMethod method, const JsonArray& args);
    bool CanClose(const JsonValue& params) const;
    void Close() noexcept { document_.Close(); graphRules_ = {}; ruleHistory_.Reset(); }
    Ksword::BehaviorAnalysis::ProjectDocument& Document() noexcept { return document_; }

private:
    // 主分发核对打开项目后转交；备注模块复用原存储错误映射，不另建写入器。
    Reply DispatchSampleNotes(ProjectMethod method, const JsonValue& params);
    static Reply ProjectErrorReply(const Ksword::BehaviorAnalysis::ProjectResult& result);
    Ksword::BehaviorAnalysis::ProjectDocument document_;
    // 串行项目适配器持有准备结果；每页仍读取真实规则字节，不缓存归档、事件或规则判断。
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache graphRules_;
    FullHistoryRuleTraversal ruleHistory_;
};

} // namespace ks::cli::behavior_analysis
