#pragma once

#include "SourceRules.h"

namespace Ksword::BehaviorAnalysis::Rules {

// 供Rules两个只读入口调用：输入原文件路径，返回同一目标的Windows本地I/O路径。
// 普通路径先按原工作目录转绝对路径；超MAX_PATH时使用扩展DOS/UNC表示。
// 不修改descriptor/manifest中的相对路径、资料身份或包内路径校验，解析失败原样抛出。
std::filesystem::path SourceRuleFileReadPath(const std::filesystem::path& path);

// 从原应用描述符解析本地正式发布包；输入已解析描述符、入口路径和旧冻结库。
// 成功返回已核manifest/notice/默认IR的库；失败抛异常交原LoadSourceRuleDatabase错误出口。
// 逐条绑定唯一归属审核清单；未审/未定项不进入默认集合。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleRelease(
    const std::filesystem::path& path, const Evidence::JsonValue& descriptor,
    const std::shared_ptr<const SourceRuleDatabase>& previous);

} // namespace Ksword::BehaviorAnalysis::Rules
