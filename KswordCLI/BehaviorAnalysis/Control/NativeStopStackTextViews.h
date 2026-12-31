#pragma once

#include "NativeDebugOwner.h"
#include "../Rules/TextCollection.h"

#include <new>
#include <stdexcept>
#include <vector>

namespace ks::cli::behavior_analysis::control {

// 调用方先核对事件及线程实例，再为同次求值建立覆盖全部已采帧的借用视图。
// 名称仍归原不可变快照所有；仅动态分配名称索引，不复制字符串，也不访问目标。
class NativeStopStackTextViews final {
public:
    explicit NativeStopStackTextViews(const NativeStopStack& stack) noexcept
        : complete_(stack.complete && !stack.failed && !stack.truncated)
    {
        try
        {
            symbols_.resize(stack.frames.size()); // 每个原帧保留一个位置，缺名称保持空元素。
            modules_.resize(stack.frames.size()); // 模块与符号索引使用同一原帧顺序。
            for (std::size_t index = 0; index < stack.frames.size(); ++index)
            {
                const auto& frame = stack.frames[index]; // 本停点原帧，不从地址重新解析名称。
                if (frame.symbol)
                {
                    symbols_[index] = *frame.symbol;
                }
                if (frame.module)
                {
                    modules_[index] = *frame.module;
                }
            }
        }
        catch (const std::bad_alloc&)
        {
            Fail(); // 真实资源不足使名称集合未知，不让异常越过原调试owner。
        }
        catch (const std::length_error&)
        {
            Fail(); // 索引无法表示完整范围时也不能发布一个成功的名称前缀。
        }
    }

    // 索引仅由本次求值持有；禁止隐式复制产生未受构造边界保护的新分配，移动不分配内存。
    NativeStopStackTextViews(const NativeStopStackTextViews&) = delete;
    NativeStopStackTextViews& operator=(const NativeStopStackTextViews&) = delete;
    NativeStopStackTextViews(NativeStopStackTextViews&&) noexcept = default;
    NativeStopStackTextViews& operator=(NativeStopStackTextViews&&) noexcept = default;

    // 调用方据此发布ReadFailed；空失败集合不能被解释为完整的零帧集合。
    bool Failed() const noexcept { return failed_; }

    // 输出借用本对象索引的函数名集合；本对象和原快照须覆盖整个求值调用。
    Ksword::BehaviorAnalysis::Rules::TextCollection Symbols() const
    {
        return {std::span(symbols_), complete_};
    }

    // 输出同一组帧对应的模块名集合；缺失保持空元素，不填当前模块名。
    Ksword::BehaviorAnalysis::Rules::TextCollection Modules() const
    {
        return {std::span(modules_), complete_};
    }

private:
    // 输入无；清除不完整索引并标记失败，保留原始栈快照及其标量字段。
    void Fail() noexcept
    {
        symbols_.clear();
        modules_.clear();
        complete_ = false;
        failed_ = true;
    }
    std::vector<std::string_view> symbols_; // 全帧函数名索引，不拥有字符串。
    std::vector<std::string_view> modules_; // 全帧模块名索引，与函数帧顺序一致。
    bool complete_ = false; // 展开成功、未截断且所有帧都在保存范围。
    bool failed_ = false; // 动态索引分配失败，与原始展开失败分别保留。
};

} // namespace ks::cli::behavior_analysis::control
