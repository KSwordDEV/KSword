#include "NativeImageWriteInstruction.h"
#include "NativeStepRuntime.h"

namespace ks::cli::behavior_analysis::control {

DWORD DecodeNativeImageWrite(HANDLE process, const CONTEXT& context,
    std::uint64_t faultAddress, NativeInstructionFetch& fetch,
    std::uint64_t& writeAddress, std::uint32_t& writeBytes, NativeImageStringWritePlan* stringPlan,
    NativeImageWriteDecodeEvidence* evidence)
{
    fetch = {}; writeAddress = 0; writeBytes = 0;
    if (stringPlan) *stringPlan = {};
    if (evidence) { *evidence = {}; evidence->stage = "image-write-architecture-unsupported"; }
#if !defined(_M_X64)
    (void)process; (void)context; (void)faultAddress;
    return ERROR_NOT_SUPPORTED;
#else
    if (evidence) {
        evidence->ip = context.Rip; evidence->flags = context.EFlags;
        evidence->gpr = {context.Rax, context.Rcx, context.Rdx, context.Rbx, context.Rsp, context.Rbp,
            context.Rsi, context.Rdi, context.R8, context.R9, context.R10, context.R11,
            context.R12, context.R13, context.R14, context.R15};
        evidence->stage = "image-write-address-invalid";
    }
    // 保持原顺序：先核真实fault/IP，再原取指，最后核fault属于成功解出的唯一写范围。
    const auto canonical = [](std::uint64_t address) {
        return address <= 0x00007fffffffffffULL || address >= 0xffff800000000000ULL;
    };
    if (!canonical(context.Rip) || !canonical(faultAddress)) return ERROR_INVALID_ADDRESS;
    const auto fetchError = NativeStepRuntime::DecodeInstructionFetch(process, context.Rip, fetch);
    if (evidence) {
        evidence->fetchAddress = fetch.address; evidence->instruction = fetch.bytes;
        evidence->fetchedBytes = static_cast<std::uint32_t>(fetch.fetchedBytes);
        evidence->instructionLength = static_cast<std::uint32_t>(fetch.length);
        evidence->stage = fetchError ? fetchError.stage : "image-write-decode-rejected";
    }
    if (fetchError) return fetchError.code;
    const auto decoded = ConsumeFrozenInstruction(context, fetch, stringPlan);
    if (evidence) {
        evidence->decodeAttempted = true; evidence->gap = decoded.gap;
        if (!decoded.error) {
            evidence->candidateAddress = decoded.writeAddress; evidence->candidateBytes = decoded.writeBytes;
            evidence->stage = "image-write-fault-outside-operand";
        }
    }
    if (decoded.error) return decoded.error;
    if (faultAddress < decoded.writeAddress || faultAddress - decoded.writeAddress >= decoded.writeBytes)
        return ERROR_INVALID_DATA;
    writeAddress = decoded.writeAddress; writeBytes = decoded.writeBytes;
    if (evidence) evidence->stage = "image-write-decoded";
    return ERROR_SUCCESS;
#endif
}

} // namespace ks::cli::behavior_analysis::control
