#pragma once

#include <string>

namespace Ksword::BehaviorAnalysis::Rules {

// 纯声明节点。准备阶段绑定字段并编译一次模式；运行阶段只借用已准备程序。
// any=false仅接受完整文本字段；any=true对同次快照中的文本集合逐项判断。
struct RegexTest {
    std::string field; // 准备阶段绑定的当前来源canonical字段ID。
    std::string pattern; // 准备一次的原模式，不在命中时重新编译。
    bool any = false; // true对文本集合做存在匹配，false只匹配完整文本。
};

} // namespace Ksword::BehaviorAnalysis::Rules
