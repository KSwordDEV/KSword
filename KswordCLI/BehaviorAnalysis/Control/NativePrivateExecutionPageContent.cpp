#include "NativePrivateExecutionPage.h"
#include "NativeImageContentExecution.h"

#include <algorithm>
#include <new>

namespace ks::cli::behavior_analysis::control {
namespace {
bool Overlaps(NativeMappingSpan a, NativeMappingSpan b) noexcept
{
    return a.base < b.base + b.bytes && b.base < a.base + a.bytes;
}
DWORD ReadBytes(HANDLE process, std::uint64_t address, std::vector<std::uint8_t>& bytes)
{
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<const void*>(address), bytes.data(), bytes.size(), &read))
        return GetLastError() ? GetLastError() : ERROR_GEN_FAILURE;
    return read == bytes.size() ? ERROR_SUCCESS : ERROR_PARTIAL_COPY;
}
}

void NativePrivateExecutionPage::InvalidateContentHistory(NativeMappingSpan range) noexcept
{
    rangeContentHistory_.Invalidate(range);
    std::erase_if(codeWrites_, [&](const auto& source) {
        return Overlaps(range, {source.write.writeAddress, source.write.after.size()});
    });
    if (contentExecution_ && Overlaps(range, {contentExecution_->sourceWrite.writeAddress,
        contentExecution_->sourceWrite.after.size()})) contentExecution_.reset();
}

void NativePrivateExecutionPage::ClearContentHistory() noexcept
{
    rangeContentHistory_.Clear();
    codeWrites_.clear();
    contentExecution_.reset();
    contentExecutionAdvance_ = false;
    // Invalidating content never clears an outstanding NX observation/recovery debt.
}

void NativePrivateExecutionPage::EndContentExecutionAdvance() noexcept
{
    contentExecutionAdvance_ = false;
    contentExecution_.reset();
}

DWORD NativePrivateExecutionPage::RefreshContentExecutionPages(HANDLE process)
{
    if (!imageWrites_ || !collectContentExecution_) return ERROR_SUCCESS;
    if (contentExecutionEnd_) return ERROR_BUSY;
    for (auto& page : pages_) {
        if (!page.active || page.mappingRevoked || page.pendingImageWrite || page.retiredImageWrite) continue;
        bool needed = false;
        for (const auto& source : codeWrites_) {
            if (source.write.rangeContent->mappingGeneration != page.mappingGeneration ||
                source.write.rangeContent->allocationBase != page.site.site.allocationBase) continue;
            // The operand may be anywhere in this page, not just its first instruction.
            const auto analysis = AnalyzeNativeImageStoreValues(source.write);
            for (const auto& change : analysis.changedRanges)
                if (change.sectionExecutable == true && Overlaps(change.range, {page.site.site.address, 4096})) needed = true;
            if (needed) break;
        }
        DWORD desired = page.writeReadonly;
        if (needed && !NativeImageExecutionNxProtection(MEM_IMAGE, page.writeReadonly, desired)) return ERROR_NOT_SUPPORTED;
        if (needed && !contentExecutionArmed_) {
            contentExecutionStartedTick_ = GetTickCount64();
            contentExecutionAdvances_ = 0;
            contentExecutionArmed_ = true; // 首次改NX前持有预算责任，部分失败不能丢账。
        }
        page.contentNxDrain = page.contentNxDrain || page.contentNx;
        page.contentNx = needed;
        page.nonExecutable = desired;
        if (const auto error = Change(process, page, desired)) return error;
        page.writeWindow = page.executionWindow = false;
    }
    return ERROR_SUCCESS;
}

const char* NativePrivateExecutionPage::ContentExecutionBudgetReason() const noexcept
{
    if (!contentExecutionArmed_) return nullptr;
    if (codeWrites_.empty()) return "sources-exhausted";
    if (contentExecutionAdvances_ >= 64) return "advance-budget";
    if (GetTickCount64() - contentExecutionStartedTick_ >= 50) return "elapsed-budget";
    return nullptr;
}

bool NativePrivateExecutionPage::ContentExecutionRequiresCleanup() const noexcept
{
    if (mappingAdmissionClosed_) return true;
    for (const auto& page : pages_) {
        if (!page.contentNx && !page.contentNxDrain) continue;
        if (!page.active || page.mappingRevoked || page.pendingImageWrite || page.retiredImageWrite ||
            (mappingLedger_ && mappingIdentity_ && !mappingLedger_->Check(*mappingIdentity_, page.mappingGeneration,
                {page.site.site.address, 4096}).executionAuthorized)) return true;
    }
    return false;
}

DWORD NativePrivateExecutionPage::EndContentExecutionTracking(HANDLE process, const char* reason,
    std::uint64_t eventSerial, std::shared_ptr<const NativeImageExecutionEnd>& receipt, bool processExited)
{
    receipt.reset();
    if (contentExecutionEnd_ && (contentExecutionEnd_->writeProtectionRestored || contentExecutionEnd_->endedByCleanup ||
        contentExecutionEnd_->endedByProcessExit)) {
        if (!ValidNativeImageExecutionEnd(*contentExecutionEnd_)) return ERROR_INVALID_DATA;
        receipt = contentExecutionEnd_; return ERROR_SUCCESS; // 发布重试只使用原凭据。
    }
    if (!contentExecutionArmed_ && !contentExecutionEnd_) return ERROR_SUCCESS;
    const bool cleanup = processExited || ContentExecutionRequiresCleanup();
    if (!reason || !eventSerial || (instruction_ && !cleanup)) return ERROR_INVALID_STATE;
    // 未完成写的保护凭据已在原写前事件冻结。普通预算结束不得在开窗前
    // 改写它的重设防目标；owner必须先结束NX，再接纳新的写前事实。最终清退仍可恢复。
    if (write_ && !write_->completed && !cleanup) return ERROR_BUSY;
    try {
        auto end = contentExecutionEnd_ ? contentExecutionEnd_ : std::make_shared<NativeImageExecutionEnd>();
        if (contentExecutionEnd_ && end->eventSerial != eventSerial) return ERROR_INVALID_STATE;
        if (!contentExecutionEnd_) {
            end->reason = reason; end->eventSerial = eventSerial;
            end->startedTick = contentExecutionStartedTick_; end->endedTick = GetTickCount64();
            end->advances = contentExecutionAdvances_;
            for (const auto& source : codeWrites_) {
                const auto& w = source.write;
                if (!w.rangeContent) return ERROR_INVALID_DATA;
                const auto& c = *w.rangeContent;
                end->sources.push_back({w.sequence, source.completedEventSerial, c.range,
                    c.allocationBase, c.mappingGeneration, NativeImageRangeBeforeVersion(c, w.before) + 1});
            }
            if (!cleanup) if (const auto error = Verify(process)) return error;
            for (const auto& page : pages_) {
                if (!page.contentNx && !page.contentNxDrain) continue;
                if (!cleanup && (!page.active || page.mappingRevoked || page.pendingImageWrite || page.writeWindow || page.executionWindow))
                    return ERROR_INVALID_STATE;
                end->pages.push_back({page.site.site.address, page.site.site.allocationBase, page.mappingGeneration,
                    page.expected, page.writeReadonly});
            }
            // Validate the planned coordinates/reason before any native change;
            // this flag is published only after the actual restoration verifies.
            end->writeProtectionRestored = !cleanup;
            end->endedByCleanup = cleanup && !processExited;
            end->endedByProcessExit = processExited;
            const bool valid = ValidNativeImageExecutionEnd(*end);
            end->writeProtectionRestored = false;
            end->endedByCleanup = end->endedByProcessExit = false;
            if (!valid) return ERROR_INVALID_DATA;
            contentExecutionEnd_ = end; // 所有分配先于恢复；失败重试保留首次页保护和原事件。
        }
        if (processExited) {
            ProcessExited(); // Only the owner's exact EXIT_PROCESS event authorizes this path.
            end->endedTick = GetTickCount64();
            end->endedByProcessExit = true;
            receipt = end;
            return ERROR_SUCCESS;
        }
        if (cleanup) {
            // Execution admission is gone. Use the existing debt-aware final
            // restorer, including its exact MEM_FREE/replacement checks. Never
            // let the ordinary Verify gate prevent this cleanup from running.
            if (const auto error = Restore(process)) return error;
            end->endedTick = GetTickCount64();
            end->endedByCleanup = true;
            receipt = end;
            return ERROR_SUCCESS;
        }
        // Prepare the receipt before native changes. Keep each page's existing
        // remove-W baseline; a failed change leaves its original restoration debt.
        DWORD firstError = ERROR_SUCCESS;
        for (auto& page : pages_) {
            if (!page.contentNx && !page.contentNxDrain) continue;
            // A successful native change followed by a failed readback keeps
            // pendingProtection. Retry only that exact requested remove-W value
            // on the original mapping; never adopt an unrelated protection.
            if (page.indeterminate && !page.conflict && page.pendingProtection == page.writeReadonly &&
                !mappingAdmissionClosed_ && !page.mappingRevoked && page.active && mappingLedger_ && mappingIdentity_ &&
                mappingLedger_->Check(*mappingIdentity_, page.mappingGeneration,
                    {page.site.site.address, 4096}).executionAuthorized) {
                DWORD actual = 0;
                const auto error = ReadProtection(process, page, actual);
                if (!error && actual == page.writeReadonly) {
                    page.expected = actual;
                    page.indeterminate = false;
                    page.pendingProtection = 0;
                }
            }
            if (const auto error = Change(process, page, page.writeReadonly)) {
                if (!firstError) firstError = error;
                continue; // 一页失败不把其余页的NX留到下次恢复。
            }
            page.contentNxDrain = true; // previously queued own NX may still arrive
            page.contentNx = false;
            page.nonExecutable = page.writeReadonly;
        }
        if (firstError) return firstError;
        if (const auto error = Verify(process)) return error;
        end->endedTick = GetTickCount64();
        end->writeProtectionRestored = true;
        if (!ValidNativeImageExecutionEnd(*end)) { end->writeProtectionRestored = false; return ERROR_INVALID_DATA; }
        EndContentExecutionAdvance();
        // A write handoff closes only the interrupted execution attempt. Remove-W
        // remains armed while the same held event enters CaptureWriteFault.
        // Completion retires changed/overlapping sources and rearms survivors;
        // an interrupted write invalidates the history through InvalidateWriteWindow.
        // Other endings deliberately retire all sources and stop observing execute.
        if (end->reason != "execution-to-write") codeWrites_.clear();
        contentExecutionArmed_ = false;
        receipt = end;
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::RetainCompletedCodeWrite(HANDLE process, std::uint64_t eventSerial)
{
    if (!imageWrites_ || !write_ || !write_->completed || !eventSerial) return ERROR_INVALID_STATE;
    if (!collectContentExecution_) return ERROR_SUCCESS; // 默认不保留执行源，不因代码变化撤X。
    try {
        const NativeMappingSpan range{write_->writeAddress, write_->after.size()};
        // An exact same-value store keeps the old observed content and version.
        // Any different operand or changed bytes retires overlapping qualification.
        std::erase_if(codeWrites_, [&](const auto& source) {
            if (!Overlaps(range, {source.write.writeAddress, source.write.after.size()})) return false;
            return range.base != source.write.writeAddress || range.bytes != source.write.after.size() ||
                write_->before != write_->after || write_->after != source.write.after || !write_->rangeContent ||
                write_->rangeContent->mappingGeneration != source.write.rangeContent->mappingGeneration ||
                write_->rangeContent->allocationBase != source.write.rangeContent->allocationBase;
        });
        const auto analysis = AnalyzeNativeImageStoreValues(*write_);
        if (write_->rangeContent && analysis.changedExecutableSectionBytes) {
            auto frozen = *write_;
            frozen.protection = writeProtection_;
            codeWrites_.push_back({std::move(frozen), eventSerial});
        }
        return RefreshContentExecutionPages(process);
    } catch (const std::bad_alloc&) { ClearContentHistory(); return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::CaptureContentExecutionFault(HANDLE process, HANDLE thread,
    const DEBUG_EVENT& event, std::uint64_t eventSerial)
{
    if (!imageWrites_ || !collectContentExecution_ || !eventSerial || event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        event.u.Exception.ExceptionRecord.NumberParameters < 2 ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[0] != 8 || (write_ && !write_->completed))
        return ERROR_INVALID_STATE;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessIdOfThread(thread) != GetProcessId(process) || GetThreadId(thread) != event.dwThreadId)
        return ERROR_INVALID_HANDLE;
    if (!GetThreadContext(thread, &context) || !GetThreadTimes(thread, &created, &exited, &kernel, &user)) return GetLastError();
    const auto ip = static_cast<std::uint64_t>(context.Rip);
    if (!IsExecuteFault(event, ip)) return ERROR_INVALID_DATA;
    if (const auto error = VerifyFaultSpan(process, event, ip)) return error;
    NativeInstructionFetch fetch;
    if (const auto error = NativeStepRuntime::DecodeInstructionFetch(process, ip, fetch); error) return error.code;
    contentExecution_.reset();
    contentExecutionAdvance_ = true; // Also advance unrelated instructions on an owned NX page internally.
    if (contentExecutionArmed_) ++contentExecutionAdvances_; // owner checks the bound before opening a new window
    try {
        for (auto it = codeWrites_.begin(); it != codeWrites_.end();) {
            const auto& source = it->write;
            const auto& content = *source.rangeContent;
            auto intersections = NativeImageContentIntersections(source, ip, fetch.length);
            if (intersections.empty()) { ++it; continue; }
            if (!HasMappingGeneration(content.range, content.mappingGeneration)) return ERROR_INVALID_STATE;
            auto readback = source.after;
            if (const auto error = ReadBytes(process, source.writeAddress, readback)) return error;
            if (readback != source.after) { it = codeWrites_.erase(it); continue; }
            auto execution = std::make_shared<NativeImageContentExecution>();
            execution->sourceWrite = source;
            execution->writeCompletedEventSerial = it->completedEventSerial;
            execution->faultEventSerial = eventSerial;
            execution->instructionAddress = ip;
            execution->tid = event.dwThreadId;
            execution->threadCreation = (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
            execution->instructionBytes.assign(fetch.bytes.begin(), fetch.bytes.begin() + fetch.length);
            execution->operandReadback = std::move(readback);
            execution->changedIntersections = std::move(intersections);
            contentExecution_ = std::move(execution);
            break;
        }
        return ERROR_SUCCESS;
    } catch (const std::bad_alloc&) { ClearContentHistory(); return ERROR_NOT_ENOUGH_MEMORY; }
}

DWORD NativePrivateExecutionPage::DeferContentExecutionToWrite(HANDLE process, HANDLE thread, const DEBUG_EVENT& event)
{
    if (!contentExecutionAdvance_ || !instruction_ || !IsExecuteFault(event, instruction_->address) ||
        event.u.Exception.ExceptionRecord.ExceptionInformation[0] != 1) return ERROR_INVALID_STATE;
    if (GetProcessIdOfThread(thread) != GetProcessId(process) || GetThreadId(thread) != event.dwThreadId)
        return ERROR_INVALID_HANDLE;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(thread, &context)) return GetLastError();
    if (context.Rip != instruction_->address) return ERROR_INVALID_DATA;
    if (const auto error = VerifyInstruction(process, context.Rip)) return error;
    // The instruction faulted before its store completed. End this attempt without
    // publishing execution; the write path now owns its actual before/after. The
    // closed remove-W window means other retained operands did not lose coverage.
    EndContentExecutionAdvance();
    return ERROR_SUCCESS;
}

DWORD NativePrivateExecutionPage::CompleteContentExecution(HANDLE process, HANDLE thread,
    std::uint64_t eventSerial, std::shared_ptr<const NativeImageContentExecution>& completed)
{
    completed.reset();
    if (!contentExecutionAdvance_) return ERROR_INVALID_STATE;
    if (const auto error = Verify(process)) return error;
    for (const auto& page : pages_)
        if (!page.retiredImageWrite && page.expected != page.nonExecutable) return ERROR_INVALID_STATE;
    std::shared_ptr<const NativeImageContentExecution> verified;
    if (contentExecution_) {
        auto& execution = *contentExecution_;
        FILETIME created{}, exited{}, kernel{}, user{};
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadId(thread) != execution.tid || GetProcessIdOfThread(thread) != GetProcessId(process)) return ERROR_INVALID_HANDLE;
        if (!GetThreadTimes(thread, &created, &exited, &kernel, &user) || !GetThreadContext(thread, &context)) return GetLastError();
        if (((std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) != execution.threadCreation)
            return ERROR_INVALID_HANDLE;
        const auto& content = *execution.sourceWrite.rangeContent;
        if (!HasMappingGeneration(content.range, content.mappingGeneration)) return ERROR_INVALID_STATE;
        if (const auto error = ReadBytes(process, content.range.base, execution.operandReadback)) return error;
        auto instructionReadback = execution.instructionBytes;
        if (const auto error = ReadBytes(process, execution.instructionAddress, instructionReadback)) return error;
        if (instructionReadback != execution.instructionBytes) return ERROR_INVALID_DATA;
        execution.nextInstructionAddress = context.Rip;
        execution.completedEventSerial = eventSerial;
        if (!NativeImageContentExecutionMatches(execution)) return ERROR_INVALID_DATA;
        verified = contentExecution_;
        std::erase_if(codeWrites_, [&](const auto& source) { return source.write.sequence == execution.sourceWrite.sequence; });
    }
    EndContentExecutionAdvance();
    if (const auto error = RefreshContentExecutionPages(process)) return error;
    completed = std::move(verified); // Publish only after every remaining page was rearmed.
    return ERROR_SUCCESS;
}

} // namespace ks::cli::behavior_analysis::control
