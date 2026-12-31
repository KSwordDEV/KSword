#pragma once

#include <algorithm>
#include <span>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Rules {

// 借用同次已采快照中的文本集合，不拥有名称、不复制栈，也不查询现场。
// 空元素表示该位置的名称未知；调用方不能用空串代替已确认的空名称。
// complete只说明集合范围完整，每个元素是否已知仍由其自身是否为空决定。
// 集合没有固定项数门槛；消费方逐项扣除同一谓词工作预算，不能先截取名称前缀。
struct TextCollection {
    std::span<const std::string_view> values; // 原快照名称，空元素表示该位置缺名称。
    bool complete = false; // 已观察完整集合范围；不替代每个元素的已知性。

    friend bool operator==(const TextCollection& left, const TextCollection& right)
    {
        return left.complete == right.complete &&
            std::equal(left.values.begin(), left.values.end(), right.values.begin(), right.values.end());
    }
};

} // namespace Ksword::BehaviorAnalysis::Rules
