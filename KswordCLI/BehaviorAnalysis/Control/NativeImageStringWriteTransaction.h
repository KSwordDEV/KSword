#pragma once

#include "NativeImageStringWriteInstruction.h"
#include "NativeStepRuntime.h"

namespace ks::cli::behavior_analysis::control {

// 原页事务的单元素适配；不持句柄、不建队列、不执行Continue或恢复上下文。
// Owner在系统Continue前和每个原事件恢复前分别交付真实现场，第二次继续/其它事件不可补证。
class NativeImageStringWriteTransaction final {
public:
    [[nodiscard]] DWORD Prepare(const NativeInstructionFetch& fetch, const CONTEXT& pre,
        const DEBUG_EVENT& fault, std::uint64_t threadCreation, std::uint64_t eventSerial) noexcept;
    [[nodiscard]] bool MatchesPre(const CONTEXT& current) const noexcept;
    [[nodiscard]] bool Open() noexcept;
    [[nodiscard]] bool BeginContinue(const DEBUG_EVENT& event, std::uint64_t serial, DWORD disposition,
        const CONTEXT* armed, bool ownerTf) noexcept;
    // 本次Continue检查的纯值结果；失败stage不随后续Invalidate清退丢失，不执行日志或系统调用。
    [[nodiscard]] const char* ContinueStage() const noexcept { return continueStage_; }
    void ObserveEvent(const DEBUG_EVENT& event, std::uint64_t serial,
        std::uint64_t threadCreation, const CONTEXT* post) noexcept;
    void Invalidate() noexcept;
    [[nodiscard]] NativeImageStringWriteValidation Validate(bool ownerTfPost) const noexcept;
    [[nodiscard]] static NativeImageStringWriteRegisters Registers(const CONTEXT& context) noexcept;

private:
    [[nodiscard]] const char* PreMismatchStage(const CONTEXT& current) const noexcept;
    enum class State { Prepared, Opened, Running, Post, Unknown };
    State state_ = State::Unknown;
    NativeInstructionFetch fetch_{};
    CONTEXT pre_{};
    CONTEXT armed_{}; // 原TF及调试槽在唯一Continue之前的实际读回，post不得换用竞争槽配置。
    NativeImageStringWritePost post_{};
    DWORD pid_ = 0, tid_ = 0;
    std::uint64_t creation_ = 0, serial_ = 0, faultAddress_ = 0;
    const char* continueStage_ = "image-write-continue-not-checked";
};

} // namespace ks::cli::behavior_analysis::control
