#pragma once

#include "NativeDebugAdmission.h"

namespace ks::cli::behavior_analysis::control::native_owner_detail {

// 原owner的强辅助线程对象目录；系统助手与控制器装载器分别持有一份，来源由调用者核验。
// 消费INT3后仍保持对象身份，直到真实退出事件；TID和入口地址均不能单独授予排除资格。
class NativeDebugHelperThreads final {
public:
    [[nodiscard]] NativeDebugError Remember(DWORD tid, HANDLE thread)
    {
        if (!thread || GetThreadId(thread) != tid)
            return {"debug-helper-thread-object-mismatch", ERROR_INVALID_HANDLE};
        if (const auto found = threads_.find(tid); found != threads_.end())
        {
            if (CompareObjectHandles(found->second.thread.Get(), thread)) return {};
            if (WaitForSingleObject(found->second.thread.Get(), 0) != WAIT_OBJECT_0)
                return {"debug-helper-thread-object-conflict", ERROR_INVALID_DATA};
            threads_.erase(found);
        }
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(thread, &created, &exited, &kernel, &user))
            return {"identify-debug-helper-thread", GetLastError()};
        const auto creation = FileTime(created);
        if (!creation) return {"debug-helper-thread-instance-missing", ERROR_INVALID_DATA};
        HANDLE retained = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &retained,
            0, FALSE, DUPLICATE_SAME_ACCESS))
            return {"retain-debug-helper-thread", GetLastError()};
        NativeDebugHandle owned(retained);
        threads_.emplace(tid, Entry{std::move(owned), creation});
        return {};
    }

    [[nodiscard]] bool Contains(HANDLE thread) const noexcept
    {
        if (!thread) return false;
        const auto found = threads_.find(GetThreadId(thread));
        return found != threads_.end() && CompareObjectHandles(found->second.thread.Get(), thread);
    }

    [[nodiscard]] bool Contains(DWORD tid, std::uint64_t creation) const noexcept
    {
        const auto found = threads_.find(tid);
        return creation && found != threads_.end() && found->second.creation == creation;
    }

    void Retire(DWORD tid) { threads_.erase(tid); }

private:
    struct Entry {
        NativeDebugHandle thread;
        std::uint64_t creation;
    };
    std::map<DWORD, Entry> threads_;
};

} // namespace ks::cli::behavior_analysis::control::native_owner_detail
