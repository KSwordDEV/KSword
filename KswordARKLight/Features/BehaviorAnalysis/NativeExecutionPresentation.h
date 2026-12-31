#pragma once

#include "../../../shared/evidence/EvidenceJson.h"
#include <memory>
#include <string>

namespace ks::cli::behavior_analysis::control { struct NativeStopStack; } // 只声明后端同停点不可变栈，不引入现场查询。

namespace Ksword::Features::BehaviorAnalysis {
// 输入两端共用的规范来源文档，输出 Light 既有详情文本；不读取文件或解释为活控制状态。
std::wstring NativeExecutionDetails(const Evidence::JsonValue& source);
// 输入已采栈，输出原回执文本容器可直接追加的规范JSON；包含缺失、失败、预算和原始帧字段。
std::wstring NativeStopStackDetails(const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack);
}
