#pragma once

#include "NativeDebugOwner.h"
#include "NativeStopStackTextViews.h"
#include "../Rules/RuleExpression.h"

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace ks::cli::behavior_analysis::control {

// 输入两类原生会话的求值阶段，输出排序后的字段目录；保持各端既有阶段语义。
inline constexpr auto NativeStopConditionFields(Ksword::BehaviorAnalysis::Rules::Phase phase)
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    std::array<rules::FieldBinding, 39 + NativeStopRegisterFields.size()> fields{}; // 标量、映像写观察与同停点名称集合。
    fields[0] = {"stop.address", rules::FieldType::U64, phase};
    fields[1] = {"stop.data.changedByteMask", rules::FieldType::U64, phase};
    fields[2] = {"stop.data.enrolledAfterStop", rules::FieldType::U64, phase};
    fields[3] = {"stop.data.watchedBytes", rules::FieldType::U64, phase};
    fields[4] = {"stop.exceptionCode", rules::FieldType::U64, phase};
    fields[5] = {"stop.firstChance", rules::FieldType::Bool, phase};
    fields[6] = {"stop.pid", rules::FieldType::U64, phase};
    fields[7] = {"stop.thread.creationFileTime", rules::FieldType::U64, phase};
    // 先填写固定目录，再统一按字段ID排序；登记字段不能破坏编译器和样本查找的排序契约。
    for (std::size_t index = 0; index < NativeStopRegisterFields.size(); ++index)
    {
        fields[8 + index] = {NativeStopRegisterFields[index].conditionField, rules::FieldType::U64, phase};
    }
    fields[8 + NativeStopRegisterFields.size()] = {"stop.tid", rules::FieldType::U64, phase};
    fields[9 + NativeStopRegisterFields.size()] = {"stop.thread.enrolledAfterStop", rules::FieldType::U64, phase};
    fields[10 + NativeStopRegisterFields.size()] = {"stop.thread.enrolledThreads", rules::FieldType::U64, phase};
    // 与API同包栈使用相同canonical字段和完整性语义，不在求值器里访问目标或解析符号。
    constexpr std::array<std::string_view, 9> stackNumbers{{"stack.count", "stack.depth", "stack.captureLimit",
        "stack.firstIP", "stack.lastIP", "stack.frame0", "stack.frame1", "stack.frame2", "stack.frame3"}};
    constexpr std::array<std::string_view, 5> stackBools{{"stack.attempted", "stack.failed", "stack.budgetKnown",
        "stack.truncated", "stack.complete"}};
    std::size_t stackIndex = 11 + NativeStopRegisterFields.size(); // 追加后统一排序，既有寄存器定位不变。
    for (const auto id : stackNumbers)
    {
        fields[stackIndex++] = {id, rules::FieldType::U64, phase};
    }
    for (const auto id : stackBools)
    {
        fields[stackIndex++] = {id, rules::FieldType::Bool, phase};
    }
    fields[stackIndex++] = {"stack.symbols", rules::FieldType::TextList, phase};
    fields[stackIndex++] = {"stack.modules", rules::FieldType::TextList, phase};
    constexpr std::array<std::string_view, 10> writeNumbers{{"stop.imageWrite.sequence",
        "stop.imageWrite.instructionAddress", "stop.imageWrite.faultAddress", "stop.imageWrite.writeAddress",
        "stop.imageWrite.tid", "stop.imageWrite.threadCreationFileTime", "stop.imageWrite.width",
        "stop.imageWrite.before", "stop.imageWrite.after", "stop.imageWrite.decodeError"}};
    for (const auto id : writeNumbers)
    {
        fields[stackIndex++] = {id, rules::FieldType::U64, phase};
    }
    fields[stackIndex++] = {"stop.imageWrite.advanceSupported", rules::FieldType::Bool, phase};
    fields[stackIndex++] = {"stop.imageWrite.completed", rules::FieldType::Bool, phase};
    std::sort(fields.begin(), fields.end(), [](const auto& left, const auto& right)
    {
        return left.id < right.id;
    });
    return fields;
}

// 原生条件只绑定原生停点目录；普通 API 文本规则不能通过此入口取得额外字段。
// 新草稿使用 v3，读取冻结条件时由调用方明确传入保存的 v1/v2/v3 profile。
[[nodiscard]] inline Ksword::BehaviorAnalysis::Rules::ExpressionPreparation PrepareNativeStopCondition(
    std::string_view source, Ksword::BehaviorAnalysis::Rules::Phase phase,
    std::string_view profile = Ksword::BehaviorAnalysis::Rules::PredicateExpressionProfile)
{
    const auto fields = NativeStopConditionFields(phase);
    return Ksword::BehaviorAnalysis::Rules::PreparePredicateExpression(source, phase, fields, profile);
}

// 桌面端使用同一条件编译器。未填写条件时，谓词保持未绑定并沿用原停点行为。
struct DataWatchConditionPreparation {
    Ksword::BehaviorAnalysis::Rules::PreparedPredicate predicate; // 启动时已校验的类型化条件。
    const char* diagnostic = nullptr; // 稳定错误标识；空表示可启动。
    std::optional<Ksword::BehaviorAnalysis::Rules::ExpressionLocation> location; // UTF-8 源位置，若可定位。
};

// 编译单次启动的条件草稿；传入 UTF-16 原文，返回已验证的谓词或错误位置。
[[nodiscard]] inline DataWatchConditionPreparation PrepareDataWatchCondition(std::wstring_view source)
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    if (source.empty()) {
        return {}; // 空输入表示不设条件，保留本模式的每次真实命中。
    }
    // 先限制 UTF-16 长度，再检查真实 UTF-8 字节数；非法编码不替换字符。
    if (source.size() > rules::MaxPredicateExpressionBytes) {
        return {{}, "expression-byte-limit", std::nullopt};
    }
    const auto length = static_cast<int>(source.size()); // 已限制到表达式上限，可安全转换。
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(), length, nullptr, 0, nullptr, nullptr);
    if (!bytes) {
        return {{}, "expression-invalid-unicode", std::nullopt};
    }
    if (static_cast<std::size_t>(bytes) > rules::MaxPredicateExpressionBytes) {
        return {{}, "expression-byte-limit", std::nullopt};
    }
    std::string text(static_cast<std::size_t>(bytes), '\0'); // 编译器使用的完整 UTF-8 原文。
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, source.data(), length, text.data(), bytes, nullptr, nullptr) != bytes) {
        return {{}, "expression-invalid-unicode", std::nullopt};
    }
    auto prepared = PrepareNativeStopCondition(text, rules::Phase::Observation); // 原生目录、类型、位置和预算由同一入口核对。
    if (prepared.error == rules::ExpressionError::None) {
        return {std::move(prepared.predicate), nullptr, std::nullopt};
    }
    // 已识别的字段/类型错误保留更具体的诊断，位置始终来自共享编译器。
    const char* diagnostic = rules::ExpressionErrorId(prepared.error).data();
    switch (prepared.preparationError) {
    case rules::PrepareError::UnknownField: diagnostic = "unknown-field"; break;
    case rules::PrepareError::FieldNotInPhase: diagnostic = "field-not-in-phase"; break;
    case rules::PrepareError::TypeMismatch:
        // 三元条件与分支错误保留各自诊断 ID，避免丢失 bool/u64 不兼容的具体原因。
        if (prepared.error != rules::ExpressionError::ExpectedBooleanCondition &&
            prepared.error != rules::ExpressionError::ConditionalBranchTypeMismatch) {
            diagnostic = "type-mismatch";
        }
        break;
    case rules::PrepareError::UnsupportedOperator: diagnostic = "unsupported-operator"; break;
    default: break;
    }
    return {{}, diagnostic, prepared.location};
}

// 输入原生冻结快照，输出拥有固定字段名的值数组。调用者负责控制资格；不查询线程或执行Continue。
inline auto NativeStopConditionSamples(const NativeControlResult& state,
    const NativeStopStackTextViews* textViews = nullptr)
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    constexpr auto fields = NativeStopConditionFields(rules::Phase::Observation); // 只取字段名，求值阶段由调用者提供。
    std::array<rules::FieldSample, fields.size()> samples{}; // 未取得的值统一保持NotCollected。
    for (std::size_t index = 0; index < fields.size(); ++index)
    {
        samples[index] = {fields[index].id, rules::Quality::NotCollected, std::monostate{}};
    }
    // 将已采集的原始值与Known一起发布；零、false不表示缺失。
    const auto known = [&](std::string_view id, auto value,
        Ksword::BehaviorAnalysis::Rules::Quality quality = Ksword::BehaviorAnalysis::Rules::Quality::Known)
    {
        const auto sample = std::lower_bound(samples.begin(), samples.end(), id,
            [](const rules::FieldSample& item, std::string_view key)
            {
                return item.id < key;
            }); // 按稳定字段ID定位，不让新增目录项改写旧寄存器或数据字段的值。
        if (sample != samples.end() && sample->id == id)
        {
            sample->quality = quality;
            sample->value = value;
        }
    };
    if (state.breakpointHit)
    {
        known("stop.address", state.breakpointHit->address);
        if (const auto& data = state.breakpointHit->dataChange)
        {
            known("stop.data.changedByteMask", std::uint64_t{data->changedByteMask});
            known("stop.data.enrolledAfterStop", data->enrolledAfterStop);
            known("stop.data.watchedBytes", std::uint64_t{data->watchedBytes});
        }
    }
    if (!state.pending)
    {
        return samples;
    }
    const auto& event = *state.pending; // 精确原生事件，不从最近一次命中推断本轮异常。
    if (event.exceptionCode)
    {
        known("stop.exceptionCode", std::uint64_t{*event.exceptionCode});
    }
    if (event.exceptionFirstChance)
    {
        known("stop.firstChance", *event.exceptionFirstChance);
    }
    known("stop.pid", std::uint64_t{event.pid});
    known("stop.tid", std::uint64_t{event.tid});
    if (!state.responsibility || state.responsibility->event != event.event)
    {
        return samples;
    }
    // 只有同一事件线程的强身份匹配，才发布创建时间和寄存器。
    const auto thread = std::find_if(state.frozenThreads.begin(), state.frozenThreads.end(), [&](const auto& member) {
        return member.identity == state.responsibility->actualEventThread && member.tid == event.tid && member.creationTime;
    });
    if (thread == state.frozenThreads.end())
    {
        return samples;
    }
    known("stop.thread.creationFileTime", thread->creationTime);
    // 页写异常与写后TF均使用原owner冻结的观察；转换后仍可保留原观察，不依赖当前binding模式。
    // 其它线程、手动暂停以及历史事件不能借最近一次写入给条件补值。
    if (state.breakpoint && state.breakpoint->imageWrite)
    {
        const auto& write = *state.breakpoint->imageWrite;
        if (write.sequence && write.tid == thread->tid && write.threadCreation == thread->creationTime)
        {
            known("stop.imageWrite.sequence", write.sequence);
            known("stop.imageWrite.instructionAddress", write.instructionAddress);
            known("stop.imageWrite.faultAddress", write.faultAddress);
            known("stop.imageWrite.tid", std::uint64_t{write.tid});
            known("stop.imageWrite.threadCreationFileTime", write.threadCreation);
            known("stop.imageWrite.decodeError", std::uint64_t{write.decodeError});
            known("stop.imageWrite.advanceSupported", write.advanceSupported);
            known("stop.imageWrite.completed", write.completed);
            if (write.advanceSupported && !write.before.empty())
            {
                known("stop.imageWrite.writeAddress", write.writeAddress);
                known("stop.imageWrite.width", static_cast<std::uint64_t>(write.before.size()));
                // before/after字段为u64；SIMD完整字节保留在原档，不能截低8字节冒充标量。
                if (write.before.size() <= sizeof(std::uint64_t))
                {
                    const auto scalar = [](const std::vector<std::uint8_t>& bytes) {
                        std::uint64_t value = 0;
                        for (std::size_t index = 0; index < bytes.size(); ++index)
                            value |= std::uint64_t{bytes[index]} << (index * 8);
                        return value;
                    };
                    known("stop.imageWrite.before", scalar(write.before));
                    if (write.completed && write.after.size() == write.before.size())
                        known("stop.imageWrite.after", scalar(write.after));
                }
            }
        }
    }
    // 与本次真实事件线程完整实例一致才发布登记账；0是首次停点前登记，缺来源继续Unknown。
    if (const auto& enrollment = state.threadEnrollment; enrollment &&
        enrollment->thread.identity == thread->identity && enrollment->thread.tid == thread->tid &&
        enrollment->thread.creationTime == thread->creationTime)
    {
        known("stop.thread.enrolledAfterStop", enrollment->enrolledAfterStop);
        known("stop.thread.enrolledThreads", enrollment->enrolledThreads);
    }
    if (state.registers && state.registers->thread == thread->identity)
    {
        for (std::size_t index = 0; index < NativeStopRegisterFields.size(); ++index)
        {
            known(NativeStopRegisterFields[index].conditionField,
                (*state.registers).*(NativeStopRegisterFields[index].value));
        }
    }
    if (const auto& stack = state.stack; stack && stack->event == event.event &&
        stack->thread.identity == thread->identity && stack->thread.tid == thread->tid &&
        stack->thread.creationTime == thread->creationTime)
    {
        known("stack.count", static_cast<std::uint64_t>(stack->frames.size()));
        known("stack.captureLimit", static_cast<std::uint64_t>(NativeStopStackFrameLimit));
        known("stack.attempted", stack->attempted);
        known("stack.failed", stack->failed);
        known("stack.budgetKnown", true);
        known("stack.truncated", stack->truncated);
        known("stack.complete", stack->complete);
        if (textViews)
        {
            const auto symbols = textViews->Symbols(); // 借用名称范围，未展开尾部仍标记Truncated。
            const auto modules = textViews->Modules(); // 名称缺失由各元素单独保留未知。
            if (textViews->Failed())
            {
                // ReadFailed字段必须没有值；失败空索引不能变成完整空集合或类型错误。
                known("stack.symbols", std::monostate{}, rules::Quality::ReadFailed);
                known("stack.modules", std::monostate{}, rules::Quality::ReadFailed);
            }
            else
            {
                const auto quality = symbols.complete ? rules::Quality::Known : rules::Quality::Truncated;
                known("stack.symbols", symbols, quality);
                known("stack.modules", modules, quality);
            }
        }
        if (stack->complete && !stack->failed && !stack->truncated)
        {
            known("stack.depth", static_cast<std::uint64_t>(stack->frames.size()));
        }
        if (!stack->frames.empty())
        {
            known("stack.firstIP", stack->frames.front().address);
            known("stack.lastIP", stack->frames.back().address);
            constexpr std::array<std::string_view, 4> frameIds{{"stack.frame0", "stack.frame1", "stack.frame2", "stack.frame3"}};
            for (std::size_t index = 0; index < frameIds.size() && index < stack->frames.size(); ++index)
            {
                known(frameIds[index], stack->frames[index].address);
            }
        }
    }
    return samples;
}

// 仅消费调用方已取得的冻结快照；条件分支沿用已准备 AST 的三值和短路语义。
// 这不是停点资格检查，不查询目标、不读指针，也不提交继续或其它原生控制请求。
[[nodiscard]] inline Ksword::BehaviorAnalysis::Rules::Evaluation EvaluateNativeStopCondition(
    const Ksword::BehaviorAnalysis::Rules::PreparedPredicate& predicate,
    Ksword::BehaviorAnalysis::Rules::Phase phase, const NativeControlResult& state,
    std::size_t workLimit = Ksword::BehaviorAnalysis::Rules::MaxPredicateWork)
{
    const auto views = state.stack ? std::optional<NativeStopStackTextViews>{*state.stack} : std::nullopt;
    const auto samples = NativeStopConditionSamples(state, views ? &*views : nullptr);
    return Ksword::BehaviorAnalysis::Rules::EvaluatePredicate(predicate, phase, samples, workLimit);
}

} // namespace ks::cli::behavior_analysis::control
