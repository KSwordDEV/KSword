#pragma once

#include "NativeDebugAdmission.h"

#include <list>

namespace ks::cli::behavior_analysis::control::native_owner_detail {

// 仅由原NativeDebugOwner的Invoke/Receive线程调用。不在析构中Resume或隐式结清债。
class NativeDeferredExecution final {
public:
    struct Entry {
        NativeDeferredExecutionReceipt receipt;
        NativeDebugHandle thread; // 独立复制的原强对象，slot移除或TID复用不能改变该债。
        DEBUG_EVENT original{};
        NativeEventKey replayKey; // backend字符串在取得挂起债前预分配。
    };

    [[nodiscard]] Entry& Prepare(NativeDeferredExecutionKey key, HANDLE thread, const DEBUG_EVENT& event);
    [[nodiscard]] Entry* Find(const NativeDeferredExecutionKey& key) noexcept;
    [[nodiscard]] bool HasThread(DWORD pid, DWORD tid, std::uint64_t creation) const noexcept;
    [[nodiscard]] NativeDebugError Suspend(Entry& entry) noexcept;
    void Deferred(Entry& entry) noexcept;
    void Failed(Entry& entry, NativeDebugError error) noexcept;
    // 同一原句柄至多Resume一次成功；失败保债，Close可显式重试。rollback不等待重投递。
    [[nodiscard]] NativeDebugError Release(Entry& entry, bool rollback = false) noexcept;
    [[nodiscard]] NativeDebugError ReleaseAll() noexcept;
    // EXIT_THREAD借用原owner在移除slot前保留的事件线程对象；不打开同号线程、不等待退出信号。
    [[nodiscard]] NativeDebugError Observe(const DEBUG_EVENT& event, const NativePendingEvent& actual,
        const OwnerIdentity& owner, HANDLE process, HANDLE lifecycleThread) noexcept;
    [[nodiscard]] bool HasObligations() const noexcept;
    [[nodiscard]] bool Replayed(const NativeEventKey& event) const noexcept;
    void Snapshot(NativeControlResult& result) const;

private:
    void Retire(Entry& entry) noexcept;
    std::list<Entry> entries_; // 活债不受停点历史64项窗口限制；终态保留幂等键，句柄显式释放。
    Entry* last_ = nullptr;
};

[[nodiscard]] NativeDebugError CheckReplyLaterSupport() noexcept;
[[nodiscard]] bool MatchesDeferredExecutionStop(const OwnerIdentity& owner,
    const NativeControlResult& displayed, const NativeControlResult& current) noexcept;

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
