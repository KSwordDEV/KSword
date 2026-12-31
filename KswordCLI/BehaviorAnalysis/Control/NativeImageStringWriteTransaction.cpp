#include "NativeImageStringWriteTransaction.h"

#include <limits>

namespace ks::cli::behavior_analysis::control {
namespace {
constexpr DWORD Tf = 0x100, Rf = 0x10000;
constexpr std::uint64_t Btf = 2;
constexpr std::uint64_t DebugCauses = 0xf | (std::uint64_t{1} << 13) |
    (std::uint64_t{1} << 14) | (std::uint64_t{1} << 15);

bool CompleteContext(const CONTEXT& context) noexcept
{
    constexpr DWORD required = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    return (context.ContextFlags & required) == required;
}
}

NativeImageStringWriteRegisters NativeImageStringWriteTransaction::Registers(const CONTEXT& context) noexcept
{
#if defined(_M_X64)
    return {context.Rip, context.Rdi, context.Rsi, context.Rcx, context.EFlags};
#else
    (void)context;
    return {};
#endif
}

DWORD NativeImageStringWriteTransaction::Prepare(const NativeInstructionFetch& fetch, const CONTEXT& pre,
    const DEBUG_EVENT& fault, std::uint64_t threadCreation, std::uint64_t eventSerial) noexcept
{
    state_ = State::Unknown;
    continueStage_ = "image-write-continue-not-checked";
#if !defined(_M_X64)
    (void)fetch; (void)pre; (void)fault; (void)threadCreation; (void)eventSerial;
    return ERROR_NOT_SUPPORTED;
#else
    if (!CompleteContext(pre) || !threadCreation || !eventSerial ||
        eventSerial == (std::numeric_limits<std::uint64_t>::max)()) return ERROR_INVALID_DATA;
    const auto plan = PlanNativeImageStringWrite(fetch, Registers(pre));
    // REP的单步不能保证开页后仅一次迭代；包括RCX=1也不绕过现有Runtime的REP拒绝。
    // RCX=0没有写AV：只属于纯值helper，不制造事务或观察。
    if (plan.gap != NativeImageStringWriteGap::None || plan.repeat || !plan.writeBytes ||
        plan.instructionBytes != fetch.length) return ERROR_NOT_SUPPORTED;
    if (fault.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !fault.u.Exception.dwFirstChance ||
        fault.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        fault.u.Exception.ExceptionRecord.NumberParameters < 2 ||
        fault.u.Exception.ExceptionRecord.ExceptionInformation[0] != 1 ||
        reinterpret_cast<std::uintptr_t>(fault.u.Exception.ExceptionRecord.ExceptionAddress) != pre.Rip)
        return ERROR_INVALID_DATA;
    const auto address = fault.u.Exception.ExceptionRecord.ExceptionInformation[1];
    if (address < plan.writeAddress || address - plan.writeAddress >= plan.writeBytes) return ERROR_INVALID_DATA;
    fetch_ = fetch; pre_ = pre; post_ = {};
    pid_ = fault.dwProcessId; tid_ = fault.dwThreadId;
    creation_ = threadCreation; serial_ = eventSerial; faultAddress_ = address;
    state_ = State::Prepared;
    return ERROR_SUCCESS;
#endif
}

bool NativeImageStringWriteTransaction::MatchesPre(const CONTEXT& current) const noexcept
{
    return PreMismatchStage(current) == nullptr;
}

const char* NativeImageStringWriteTransaction::PreMismatchStage(const CONTEXT& current) const noexcept
{
#if defined(_M_X64)
    // 除原调试链独占的TF/RF外，控制和全部整数现场必须仍是同一次写前现场。
    if (!CompleteContext(current)) return "image-write-armed-context-incomplete";
    if (current.Rip != pre_.Rip) return "image-write-armed-rip-changed";
    if (current.Rsp != pre_.Rsp) return "image-write-armed-rsp-changed";
    if (current.Rax != pre_.Rax) return "image-write-armed-rax-changed";
    if (current.Rbx != pre_.Rbx) return "image-write-armed-rbx-changed";
    if (current.Rcx != pre_.Rcx) return "image-write-armed-rcx-changed";
    if (current.Rdx != pre_.Rdx) return "image-write-armed-rdx-changed";
    if (current.Rsi != pre_.Rsi) return "image-write-armed-rsi-changed";
    if (current.Rdi != pre_.Rdi) return "image-write-armed-rdi-changed";
    if (current.Rbp != pre_.Rbp) return "image-write-armed-rbp-changed";
    if (current.R8 != pre_.R8) return "image-write-armed-r8-changed";
    if (current.R9 != pre_.R9) return "image-write-armed-r9-changed";
    if (current.R10 != pre_.R10) return "image-write-armed-r10-changed";
    if (current.R11 != pre_.R11) return "image-write-armed-r11-changed";
    if (current.R12 != pre_.R12) return "image-write-armed-r12-changed";
    if (current.R13 != pre_.R13) return "image-write-armed-r13-changed";
    if (current.R14 != pre_.R14) return "image-write-armed-r14-changed";
    if (current.R15 != pre_.R15) return "image-write-armed-r15-changed";
    if (current.SegCs != pre_.SegCs || current.SegSs != pre_.SegSs) return "image-write-armed-segments-changed";
    if ((current.EFlags ^ pre_.EFlags) & ~(Tf | Rf)) return "image-write-armed-flags-changed";
    return nullptr;
#else
    (void)current;
    return "image-write-armed-amd64-required";
#endif
}

bool NativeImageStringWriteTransaction::Open() noexcept
{
    if (state_ != State::Prepared) { Invalidate(); return false; }
    state_ = State::Opened;
    return true;
}

bool NativeImageStringWriteTransaction::BeginContinue(const DEBUG_EVENT& event, std::uint64_t serial,
    DWORD disposition, const CONTEXT* armed, bool ownerTf) noexcept
{
    // 逐项保留原合取的严格判据；未取得完整armed现场时禁止解引用或猜测TF/DR状态。
    const auto reject = [&](const char* stage) {
        continueStage_ = stage;
        Invalidate();
        return false;
    };
    if (state_ != State::Opened) return reject("image-write-continue-state-not-open");
    if (serial != serial_) return reject("image-write-continue-event-serial-changed");
    if (event.dwProcessId != pid_ || event.dwThreadId != tid_) return reject("image-write-continue-event-thread-changed");
    if (disposition != DBG_CONTINUE) return reject("image-write-continue-disposition-unproven");
    if (!ownerTf) return reject("image-write-continue-owner-tf-unproven");
    if (!armed) return reject("image-write-armed-context-missing");
    if (const auto mismatch = PreMismatchStage(*armed)) return reject(mismatch);
    if (event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
        event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        event.u.Exception.ExceptionRecord.NumberParameters < 2 ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[0] != 1 ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[1] != faultAddress_)
        return reject("image-write-continue-original-fault-changed");
#if defined(_M_X64)
    if (!(armed->EFlags & Tf)) return reject("image-write-armed-tf-missing");
    if (armed->DebugControl & Btf) return reject("image-write-armed-btf-active");
    if (armed->Dr6 & DebugCauses) return reject("image-write-armed-debug-cause-active");
#endif
    armed_ = *armed;
    state_ = State::Running;
    continueStage_ = "image-write-continue-ready";
    return true;
}

void NativeImageStringWriteTransaction::ObserveEvent(const DEBUG_EVENT& event, std::uint64_t serial,
    std::uint64_t threadCreation, const CONTEXT* post) noexcept
{
    if (state_ == State::Unknown) return;
    if (state_ != State::Running || serial != serial_ + 1 || event.dwProcessId != pid_ ||
        event.dwThreadId != tid_ || threadCreation != creation_ || !post || !CompleteContext(*post) ||
        event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT || !event.u.Exception.dwFirstChance ||
        event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP) {
        Invalidate();
        return;
    }
    post_.registers = Registers(*post);
    post_.registersComplete = true;
#if defined(_M_X64)
    auto preserved = *post; // 字符串仅改变索引/REP计数/IP；其它整数和控制值仍须与原pre一致。
    preserved.Rip = pre_.Rip;
    preserved.Rdi = pre_.Rdi;
    preserved.Rsi = pre_.Rsi;
    preserved.Rcx = pre_.Rcx;
    if (!MatchesPre(preserved) || post->Dr0 != armed_.Dr0 || post->Dr1 != armed_.Dr1 ||
        post->Dr2 != armed_.Dr2 || post->Dr3 != armed_.Dr3 || post->Dr7 != armed_.Dr7) {
        Invalidate();
        return;
    }
    post_.observedDr6 = post->Dr6;
    // 归属来自Continue前原TF读回及本次#DB/DR6；不要求Windows交付post时仍保留TF位。
    post_.originalTfPostVerified = (armed_.EFlags & Tf) && !(armed_.DebugControl & Btf) && !(post->DebugControl & Btf);
#endif
    post_.uninterruptedWindowVerified = true; // 唯一Continue后的首原事件；中间任何事件均使本对象Unknown。
    state_ = State::Post;
}

void NativeImageStringWriteTransaction::Invalidate() noexcept
{
    state_ = State::Unknown;
    post_ = {};
}

NativeImageStringWriteValidation NativeImageStringWriteTransaction::Validate(bool ownerTfPost) const noexcept
{
    if (state_ != State::Post || !ownerTfPost) return {};
    return ValidateNativeImageStringWrite(fetch_, Registers(pre_), post_);
}

} // namespace ks::cli::behavior_analysis::control
