#pragma once

#include "NativeExplicitMemorySite.h"
#include "NativeDebugOwner.h"
#include "NativeStepRuntime.h"
#include "NativeImageStringWriteTransaction.h"
#include "NativeImageWriteProtection.h"
#include <map>
#include <vector>

namespace ks::cli::behavior_analysis::control {

struct NativeImageProtectionWatchReceipt {
    std::uint64_t overlappingPages = 0;
    std::uint64_t verifiedPages = 0;
    std::uint64_t unverifiedPages = 0;
    std::uint64_t firstUnverifiedAddress = 0;
    DWORD firstUnverifiedExpected = 0;
    DWORD firstUnverifiedActual = 0;
    bool firstUnverifiedActualKnown = false;
    bool requestedProtectionAllowsWrite = false;
    DWORD verificationError = ERROR_SUCCESS;
    bool coverageLost = false;
};

// 无固定页数上限；普通私有/映射执行范围及独立映像策略各自保留真实类型和逐页保护责任。
class NativePrivateExecutionPage final {
public:
    [[nodiscard]] DWORD Resolve(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes);
    [[nodiscard]] DWORD ResolveImageWrites(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
        bool collectContentExecution = false);
    // Initial resolution is atomic and does not alter target protections. Each span must
    // be page aligned, disjoint, and belong to one actual MEM_IMAGE allocation.
    [[nodiscard]] DWORD ResolveImageWriteRanges(HANDLE process, DWORD pid, const std::vector<NativeMappingSpan>& ranges,
        bool collectContentExecution = false, bool processCodeRanges = false);
    // Stage only while the original debug owner holds a frozen event. Admit each staged
    // range in its mapping ledger and assign its real generation before Commit.
    [[nodiscard]] DWORD StageImageWriteRanges(HANDLE process, DWORD pid, const std::vector<NativeMappingSpan>& ranges,
        DWORD applicationProtection = 0, std::uint64_t operationId = 0, std::uint64_t eventSerial = 0);
    // Called only with the original owner holding a complete stop, for an authenticated
    // successful protect return. Replaces that caller's restoration baseline, then
    // rearms existing pages; new writable pages still require staged mapping admission.
    [[nodiscard]] DWORD ApplyImageProtection(HANDLE process, NativeMappingSpan range, DWORD protection,
        std::uint64_t operationId, std::uint64_t eventSerial);
    // The original owner records an authenticated hook before the native call.
    // Verification still checks mapping identity and accepts only the armed value
    // or this exact call's requested value; this interval is a coverage gap.
    [[nodiscard]] DWORD BeginImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request);
    [[nodiscard]] DWORD CancelImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request);
    [[nodiscard]] DWORD ValidateImageProtectionCall(HANDLE process, const NativeImageProtectionRequest& request) const;
    void CompleteImageProtectionCall(const NativeImageProtectionRequest& request) noexcept;
    [[nodiscard]] std::vector<NativeImageProtectionRequest> ImageProtectionCalls() const;
    [[nodiscard]] DWORD CommitImageWriteRanges(HANDLE process, bool& rollbackComplete);
    [[nodiscard]] const std::vector<NativeExecutionRange>& StagedImageWriteRanges() const noexcept { return stagedImageRanges_; }
    void AbortImageWriteRanges() noexcept;
    [[nodiscard]] DWORD RetireImageWriteRange(HANDLE process, NativeMappingSpan range, std::uint64_t generation);
    // After original lifecycle revocation, retire only pages actually confirmed
    // MEM_FREE. Unresolved/replaced mappings retain debt and report failure.
    [[nodiscard]] DWORD RetireRevokedImageWritePages(HANDLE process);
    [[nodiscard]] bool WatchesImageWrites() const noexcept { return imageWrites_; }
    [[nodiscard]] DWORD RetainProcessImageLayout(const NativeImageWriteLayout& layout);
    void ForgetProcessImageLayout(std::uint64_t allocation) noexcept { processImageLayouts_.erase(allocation); }
    [[nodiscard]] DWORD CaptureWriteFault(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
        std::uint64_t eventSerial);
    [[nodiscard]] DWORD CompleteWrite(HANDLE process, HANDLE thread, bool ownerTfPost);
    [[nodiscard]] DWORD RetainCompletedCodeWrite(HANDLE process, std::uint64_t eventSerial);
    [[nodiscard]] DWORD CaptureContentExecutionFault(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
        std::uint64_t eventSerial);
    [[nodiscard]] DWORD CompleteContentExecution(HANDLE process, HANDLE thread, std::uint64_t eventSerial,
        std::shared_ptr<const NativeImageContentExecution>& completed);
    [[nodiscard]] DWORD DeferContentExecutionToWrite(HANDLE process, HANDLE thread, const DEBUG_EVENT& event);
    [[nodiscard]] bool ContentExecutionAdvance() const noexcept { return contentExecutionAdvance_; }
    void EndContentExecutionAdvance() noexcept;
    [[nodiscard]] const char* ContentExecutionBudgetReason() const noexcept;
    [[nodiscard]] bool ContentExecutionTracking() const noexcept { return contentExecutionArmed_ || bool(contentExecutionEnd_); }
    [[nodiscard]] bool ContentExecutionEndPending() const noexcept { return bool(contentExecutionEnd_); }
    [[nodiscard]] bool ContentExecutionRequiresCleanup() const noexcept;
    [[nodiscard]] DWORD EndContentExecutionTracking(HANDLE process, const char* reason,
        std::uint64_t eventSerial, std::shared_ptr<const NativeImageExecutionEnd>& receipt, bool processExited = false);
    void AcknowledgeContentExecutionEnd(const std::shared_ptr<const NativeImageExecutionEnd>& receipt) noexcept {
        if (contentExecutionEnd_ == receipt && receipt &&
            (receipt->writeProtectionRestored || receipt->endedByCleanup || receipt->endedByProcessExit)) contentExecutionEnd_.reset();
    }
    // 仅原owner调用：Continue之前核对原TF现场；每个收到的原事件必须在任何恢复前冻结post。
    [[nodiscard]] DWORD BeginWriteContinue(HANDLE process, HANDLE thread, const DEBUG_EVENT& event,
        std::uint64_t eventSerial, DWORD disposition, bool ownerTf) noexcept;
    // 原owner可将本次精确拒绝stage放入既有错误回执；本页不记录日志或扩展协议。
    [[nodiscard]] const char* WriteContinueStage() const noexcept { return writeContinueStage_; }
    void ObserveWriteEvent(HANDLE thread, const DEBUG_EVENT& event, std::uint64_t eventSerial) noexcept;
    void InvalidateWriteWindow() noexcept;
    [[nodiscard]] const std::optional<NativeImageWriteObservation>& WriteObservation() const noexcept { return write_; }
    // 只借用当前写序号的保护事实；原owner须在冻结该停点时按值复制，不能历史查询时晚读。
    [[nodiscard]] const std::optional<NativeImageWriteProtectionObservation>& WriteProtectionObservation() const noexcept { return writeProtection_; }
    [[nodiscard]] DWORD AddRange(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
        bool& rollbackComplete, bool automaticThreadEntry = false);
    // 首个映像入口也可建立NX目录，后续保留全部映像/私有范围与原保护恢复责任。
    [[nodiscard]] DWORD AddImageEntry(HANDLE process, std::uint64_t address, std::uint64_t revision,
        const std::vector<std::uint8_t>& entryBytes, bool& rollbackComplete,
        const NativeExecutionRange* scopedEntry = nullptr, bool automaticThreadEntry = false);
    // 仅撤一个真实临时入口；最后引用仍保留原NX排空/恢复债，不能把已排队AV交回应用。
    [[nodiscard]] DWORD RemoveImageEntry(HANDLE process, std::string_view requestId,
        std::vector<NativeExecutionRange>& published, bool& protectionRetained);
    // 原CREATE主线程首次入口的正常Continue；只消费该精确普通入口，不撤其它引用。
    [[nodiscard]] DWORD ConsumeColdImageEntry(HANDLE process, std::uint64_t address,
        std::vector<NativeExecutionRange>& published, bool& protectionRestored);
    [[nodiscard]] bool IsRestoredEntryFault(const DEBUG_EVENT& event, std::uint64_t rip) const noexcept;
    [[nodiscard]] DWORD VerifyRestoredEntryFault(HANDLE process, const DEBUG_EVENT& event, std::uint64_t rip) const;
    [[nodiscard]] bool OwnsProtectionAt(std::uint64_t base, std::uint64_t generation) const noexcept;
    [[nodiscard]] DWORD OwnedImageOriginalProtection(std::uint64_t address) const noexcept;
    // 输入原owner持有的process句柄；只在debug事件冻结目标期间调用。返回逐页重设NX的Win32错误。
    // 地址/大小取原页目录，输出不另建范围；映像写关注只核对既有撤写账，不接管外改保护。
    [[nodiscard]] DWORD RearmExecutablePages(HANDLE process);
    [[nodiscard]] DWORD Verify(HANDLE process) const;
    [[nodiscard]] const std::optional<NativePageMappingFailure>& LastMappingFailure() const noexcept { return lastMappingFailure_; }
    struct MappingPage { NativeMappingSpan span; std::uint64_t generation; };
    // 包括已撤入口仍有恢复债的私有页；不把此目录当执行准入范围。
    [[nodiscard]] std::vector<MappingPage> MappingPages() const;
    // 原debug事件内确认整页MEM_FREE后撤掉过期执行目录；不恢复已消失内存，不接管替代分配。
    [[nodiscard]] DWORD RetireReleasedPages(HANDLE process, std::vector<NativeExecutionRange>& bindingRanges);
    [[nodiscard]] DWORD SetExecutable(HANDLE process, bool executable, std::uint64_t address = 0, std::size_t instructionBytes = 1);
    // 原事件冻结线程RIP；可能跨页时精确解码，最多开放该指令涉及的两张登记页。
    [[nodiscard]] DWORD OpenInstruction(HANDLE process, HANDLE thread, bool& opened);
    [[nodiscard]] DWORD VerifyInstruction(HANDLE process, std::uint64_t rip) const;
    [[nodiscard]] const std::optional<NativeInstructionFetch>& Instruction() const noexcept { return instruction_; }
    [[nodiscard]] DWORD Restore(HANDLE process);
    [[nodiscard]] std::optional<NativeImageWriteRestoration> ImageWriteRestoration() const;
    void ProcessExited() noexcept; // 仅精确EXIT_PROCESS事件允许免除已消失地址空间的保护责任。
    [[nodiscard]] bool OwnsProtection() const noexcept;
    [[nodiscard]] bool Contains(std::uint64_t address) const noexcept;
    [[nodiscard]] bool IsExecuteFault(const DEBUG_EVENT& event, std::uint64_t rip) const noexcept;
    [[nodiscard]] DWORD VerifyFaultSpan(HANDLE process, const DEBUG_EVENT& event, std::uint64_t rip) const;
    [[nodiscard]] const NativeExplicitMemorySite& Site() const noexcept { return site_; }
    // Borrow the already-admitted active image page's original frozen site;
    // invalidated on directory mutation, never a fresh target query.
    [[nodiscard]] const NativeExplicitMemorySite* ImageWriteSite(std::uint64_t address) const noexcept;
    [[nodiscard]] const std::vector<NativeExecutionRange>& Ranges() const noexcept { return ranges_; }
    // 输入登记地址，输出该页实际冻结Type；未登记或失败批次退役页返回0，不查询/猜测现场类型。
    [[nodiscard]] DWORD MemoryType(std::uint64_t address) const noexcept;
    // 原owner唯一账本为借用引用，随owner串行存活；本页只把代次附到既有目录。
    void BindMappingLedger(const NativeMappingAdmissionLedger* ledger, const NativeMappingLedgerIdentity* identity) noexcept;
    void SetMappingGeneration(NativeMappingSpan range, std::uint64_t generation,
        std::optional<NativeMappingSpan> allocationExtent) noexcept;
    [[nodiscard]] bool HasMappingGeneration(NativeMappingSpan range, std::uint64_t generation) const noexcept;
    [[nodiscard]] bool RevokeMapping(const NativeMappingLifecycleFact& fact) noexcept;
    [[nodiscard]] NativeImageProtectionWatchReceipt ObserveProtectionChange(HANDLE process,
        NativeMappingSpan range, DWORD requestedProtection) const noexcept;
    void CloseMappingAdmission() noexcept; // 分配/容量失败先关资格，绝不清保护恢复债。
    [[nodiscard]] DWORD MappingAdmissionError() const noexcept { return mappingAdmissionError_; }
    [[nodiscard]] DWORD VerifyMappingRange(HANDLE process, NativeMappingSpan range) const;
    [[nodiscard]] static bool LifecycleTouches(const NativeMappingLifecycleFact& fact, NativeMappingSpan range,
        std::uint64_t allocationBase, std::optional<NativeMappingSpan> allocationExtent,
        std::uint64_t pageSize) noexcept;

private:
    struct Page {
        NativeExplicitMemorySite site{}; // 每页保存实际Type、AllocationBase及AllocationProtect，禁止按模式冒充私有页。
        DWORD original = 0; // Current application baseline; COW never rewrites it.
        DWORD nonExecutable = 0;
        DWORD writeReadonly = 0; // Remove-W independently of optional NX. Execution windows retain this value.
        bool contentNx = false, contentNxDrain = false;
        DWORD expected = 0; // 本端最近回读的实际保护，可与映像VirtualProtectEx请求不同。
        DWORD pendingProtection = 0; // Set成功但回读未确认时，保留本端唯一待核对请求。
        bool owned = false;
        bool indeterminate = false;
        bool conflict = false;
        bool pendingImageWrite = false; // Staged for owner-ledger admission, not yet published or armed.
        bool retiredImageWrite = false; // Original generation ended; retain any recovery receipt/debt.
        bool active = true; // 新增失败但恢复未完成的页仅供Close，不发布为关注范围。
        bool writeWindow = false; // 原owner只开放本次单目标写涉及的页，单步后必须重新撤销写权限。
        bool executionWindow = false; // Restore X for one decoded instruction while remove-W remains armed.
        bool imageExecution = false; // 与映像撤写模式独立；本页只撤X，恢复原读写属性。
        std::uint64_t mappingGeneration = 0;
        bool mappingRevoked = false; // 生命周期/来源不确定时禁止再写替代映射，owned独立保留。
        std::optional<NativeMappingSpan> mappingAllocationExtent;
        std::vector<NativeImageWriteRestoreAttempt> restoreAttempts;
        bool restoreProcessExited = false;
        std::uint64_t restoreBaselineRevision = 1;
        std::optional<NativeImageWriteApplicationProtection> applicationProtection;
        std::vector<NativeImageWriteRestorePage> restoreHistory;
    };
    [[nodiscard]] DWORD ParseRange(HANDLE process, DWORD pid, std::uint64_t address, std::uint64_t bytes,
        std::vector<Page>& resolved) const;
    [[nodiscard]] DWORD ParseImageWriteRanges(HANDLE process, DWORD pid, const std::vector<NativeMappingSpan>& spans,
        std::vector<Page>& pages, std::vector<NativeExecutionRange>& ranges) const;
    [[nodiscard]] DWORD OpenWrite(HANDLE process, HANDLE thread, bool& opened);
    [[nodiscard]] DWORD RefreshContentExecutionPages(HANDLE process);
    void InvalidateContentHistory(NativeMappingSpan range) noexcept;
    void ClearContentHistory() noexcept;
    [[nodiscard]] DWORD FreezeWriteProtections(DWORD pid, std::uint64_t eventSerial) noexcept;
    [[nodiscard]] NativeImageWriteProtectionChange* BeginWriteProtectionChange(const Page& page, DWORD desired) noexcept;
    [[nodiscard]] const Page* FindPage(std::uint64_t address) const noexcept;
    [[nodiscard]] NativePageMappingFailure MappingObservation(const Page& page) const noexcept;
    [[nodiscard]] DWORD ReadProtection(HANDLE process, const Page& page, DWORD& protection,
        NativePageMappingFailure* observation = nullptr) const;
    [[nodiscard]] bool IsOwnedCopyOnWrite(const Page& page, DWORD protection) const noexcept;
    [[nodiscard]] bool MatchesProtectionChange(DWORD requested, DWORD observed) const noexcept;
    [[nodiscard]] DWORD VerifyPage(HANDLE process, const Page& page) const;
    [[nodiscard]] DWORD Change(HANDLE process, Page& page, DWORD desired,
        NativeImageWriteProtectionChange* restoration = nullptr);
    [[nodiscard]] DWORD RestorePage(HANDLE process, Page& page);
    [[nodiscard]] DWORD RestoreImageWritePage(HANDLE process, Page& page);
    [[nodiscard]] static NativeImageWriteRestorePage FreezeImageRestorePage(const Page& page, std::uint64_t pageRecord);
    NativeExplicitMemorySite site_{};
    std::vector<Page> pages_; // 全部解析后才改保护；每页先记责任再Set，失败独立保留。
    std::vector<Page> restoredEntryPages_; // 已归还X，无保护债；仅核验此前排队的NX，生命周期撤权后失效。
    std::vector<NativeExecutionRange> ranges_;
    std::vector<NativeExecutionRange> stagedImageRanges_; // Not visible through Ranges until armed.
    struct ImageProtectionCall {
        NativeImageProtectionRequest request;
        struct Region {
            NativeMappingSpan range;
            std::uint64_t allocationBase;
            DWORD allocationProtection, beforeProtection;
        };
        std::vector<Region> regions; // Original queried MEM_IMAGE identity, including currently unwatched pages.
        bool mappingRevoked = false;
    };
    std::vector<ImageProtectionCall> imageProtectionCalls_;
    std::size_t stagedImageStart_ = 0;
    std::optional<NativeInstructionFetch> instruction_;
    struct ExternalFetchPage { std::uint64_t address; MEMORY_BASIC_INFORMATION mapping; };
    std::optional<ExternalFetchPage> externalFetchPage_; // 未监控取指页只冻结和核验，不写保护。
    bool imageWrites_ = false;
    // The original process owner selects code using its frozen load/layout facts.
    // Empty is a valid waiting directory; selected-address callers retain strict PE checks.
    bool processCodeRanges_ = false;
    std::map<std::uint64_t, NativeImageWriteLayout> processImageLayouts_;
    bool collectContentExecution_ = false; // 不随内容历史失效改变；只由初始显式请求决定。
    std::optional<NativeImageWriteObservation> write_;
    NativeImageRangeContentHistory rangeContentHistory_;
    struct CodeWrite { NativeImageWriteObservation write; std::uint64_t completedEventSerial; };
    std::vector<CodeWrite> codeWrites_;
    std::shared_ptr<NativeImageContentExecution> contentExecution_;
    bool contentExecutionAdvance_ = false;
    bool contentExecutionArmed_ = false;
    std::uint64_t contentExecutionStartedTick_ = 0;
    std::uint32_t contentExecutionAdvances_ = 0;
    std::shared_ptr<NativeImageExecutionEnd> contentExecutionEnd_; // 原事件结束事务；部分恢复及入队失败均保留。
    std::optional<NativeImageWriteProtectionObservation> writeProtection_;
    std::optional<NativeInstructionFetch> writeInstruction_;
    std::optional<NativeImageStringWriteTransaction> stringWrite_;
    const char* writeContinueStage_ = "image-write-continue-not-checked";
    const NativeMappingAdmissionLedger* mappingLedger_ = nullptr;
    const NativeMappingLedgerIdentity* mappingIdentity_ = nullptr;
    bool mappingAdmissionClosed_ = false; // 真实资源失败锁存，普通Verify/Rearm不能洗掉。
    bool restoringProtection_ = false; // 仅原RestorePage栈内允许核对/归还自己的原保护债。
    std::uint64_t writeMappingGeneration_ = 0; // 写前观察绑定的原代，不能借新查询重放旧窗口。
    DWORD mappingAdmissionError_ = ERROR_SUCCESS;
    DWORD restoreReceiptError_ = ERROR_SUCCESS;
    mutable std::optional<NativePageMappingFailure> lastMappingFailure_; // 只保存原调用值，Snapshot不回读现场。
};

} // namespace ks::cli::behavior_analysis::control
