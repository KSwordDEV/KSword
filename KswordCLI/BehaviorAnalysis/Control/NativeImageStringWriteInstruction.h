#pragma once

#include <cstdint>

namespace ks::cli::behavior_analysis::control {

struct NativeInstructionFetch; // 原owner冻结的取指字节；此模块不负责读取或认证来源。

// 仅描述本模块支持的AMD64隐式字符串存储，不扩充原写事务状态机。
enum class NativeImageStringWriteKind { Unsupported, Movs, Stos };

// None只表示对应纯值检查通过；任何其它值都禁止发布Known完成范围。
enum class NativeImageStringWriteGap {
    None, IncompleteFetch, InstructionAddressMismatch, UnsupportedOpcode,
    UnsupportedPrefix, UnsupportedAddress, IncompletePost, CompletionUnproven,
    RegisterMismatch
};

// 调用者提供原生AMD64的完整原寄存器值；不接受WOW64或补零的部分现场。
// RAX及目标/源字节不参与范围判断，继续由原capture和写事务持有、读回和验证。
struct NativeImageStringWriteRegisters {
    std::uint64_t rip = 0;    // 原指令地址或原TF停点地址。
    std::uint64_t rdi = 0;    // 当前目的元素的起始地址；DF不将它改为元素末地址。
    std::uint64_t rsi = 0;    // MOVS源元素地址；STOS必须保持原值。
    std::uint64_t rcx = 0;    // 仅F3 REP消费计数；无REP时必须保持原值。
    std::uint64_t rflags = 0; // 只比较指令不修改的DF；TF/RF由原调试控制链负责。
};

// 成功计划至多一个元素，绝不是RCX乘宽度的开放区间或页保护授权。
// 即使计划成功也不能推断已执行，不能推断CPU/调试器必然只推进一次REP迭代。
struct NativeImageStringWritePlan {
    NativeImageStringWriteGap gap = NativeImageStringWriteGap::IncompleteFetch; // 拒绝原因。
    NativeImageStringWriteKind kind = NativeImageStringWriteKind::Unsupported; // 原编码种类。
    bool repeat = false;       // 是否有唯一F3前缀。
    bool backwards = false;    // 原DF，决定下一元素指针的加减方向。
    bool zeroIterations = false; // 仅REP且原RCX=0；没有数据访问和写范围。
    bool repeatPending = false; // 恰好完成计划元素后是否仍需执行原REP。
    std::uint32_t instructionBytes = 0; // 实际消费的指令长度，不是fetch跨度。
    std::uint32_t elementBytes = 0; // 编码确定的1/2/4/8字节；零迭代仍保留操作数宽度。
    std::uint64_t writeAddress = 0; // 本元素原RDI；零迭代为0。
    std::uint32_t writeBytes = 0;   // 最多elementBytes；零迭代为0。
    std::uint64_t sourceAddress = 0; // 仅非零迭代MOVS有意义；不读取该地址。
    std::uint32_t sourceBytes = 0;   // 仅非零迭代MOVS等于elementBytes。
    NativeImageStringWriteRegisters expectedPost; // 恰好一个元素或明确零迭代的预期值。
};

// 这些证明只能来自原owner的真实原TF窗口，不能从RIP/计数相等倒推出它们为真。
struct NativeImageStringWritePost {
    NativeImageStringWriteRegisters registers; // 原线程原post现场。
    bool registersComplete = false; // 所列寄存器均已完整采集。
    bool originalTfPostVerified = false; // 原线程原请求的指令级TF #DB；已排除BTF分支单步和DR/DR1替代。
    bool uninterruptedWindowVerified = false; // 原执行期间无中断转交、应用异常、额外继续或第二次推进。
    std::uint64_t observedDr6 = 0; // 原始DR6；必须有BS且无B0..B3、BD、BT竞争原因。
};

// 默认Unknown；只有known=true时，其余完成字段才可归入原写事务的实际结果。
// Known仅证明原指令的迭代/范围，不证明字节内容、变化、映像归属或其它线程未写。
struct NativeImageStringWriteValidation {
    bool known = false; // 不凭成功plan、普通TF假设或目标字节相同推断执行。
    NativeImageStringWriteGap gap = NativeImageStringWriteGap::CompletionUnproven; // Unknown原因。
    std::uint32_t completedElements = 0; // Known时只能为0或1，不冒充整串完成。
    std::uint64_t writeAddress = 0; // Known的本轮实际元素；零迭代为0。
    std::uint32_t writeBytes = 0;   // Unknown或零迭代均为0。
    std::uint64_t nextRip = 0;      // Known的真实后继；REP尚未结束时仍为原RIP。
    bool repeatPending = false;    // Known的一次迭代之后是否仍有REP余量。
};

// 仅解A4/A5/AA/AB、唯一66/F3及最后一个REX；拒绝LOCK/F2/67/段前缀及歧义组合。
// fetch.length是可用跨度，允许其后还有下一条指令；只消费到唯一字符串opcode。
// 保守限定48位canonical访问范围；不要求零迭代的未访问RSI/RDI为canonical。
[[nodiscard]] NativeImageStringWritePlan PlanNativeImageStringWrite(
    const NativeInstructionFetch& fetch, const NativeImageStringWriteRegisters& pre) noexcept;

// 从同一冻结fetch和原pre重新解码，避免把外部改写的plan当作执行证明。
// 仅真实原TF post且RCX/RSI/RDI/RIP/DF完全符合单元素或零迭代结果才返回Known。
[[nodiscard]] NativeImageStringWriteValidation ValidateNativeImageStringWrite(
    const NativeInstructionFetch& fetch, const NativeImageStringWriteRegisters& pre,
    const NativeImageStringWritePost& post) noexcept;

} // namespace ks::cli::behavior_analysis::control
