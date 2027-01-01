#pragma once

// ============================================================
// hook/HookEngine.h
// 作用：
// 1) 提供 x64 Inline Hook 的基础安装与卸载能力；
// 2) 负责为目标函数构造 trampoline 并保存原始字节；
// 3) 供 HookTargets 层批量安装 WinAPI detour 时复用。
// ============================================================

#include "pch.h"

namespace apimon
{
    // The callback is scoped to the installing thread. Removal must remain
    // possible after cancellation; no cancellation callback is used there.
    using HookInstallStopCheck = bool(*)();
    bool HookInstallationCancelled();
    class ScopedHookInstallCancellation {
    public:
        explicit ScopedHookInstallCancellation(HookInstallStopCheck check);
        ~ScopedHookInstallCancellation();
    private:
        HookInstallStopCheck previous;
    };
    class InlineHookInstallBatch {
    public:
        InlineHookInstallBatch();
        ~InlineHookInstallBatch();
        bool commit();
        InlineHookInstallBatch(const InlineHookInstallBatch&) = delete;
        InlineHookInstallBatch& operator=(const InlineHookInstallBatch&) = delete;
    private:
        struct State;
        std::unique_ptr<State> state;
    };
    // InlineHookEngineLock 作用：
    // - 输入：无；
    // - 处理：构造时取得 Inline Hook 引擎锁，析构时释放；引擎锁可重入，同一线程已持有时不会阻塞；
    // - 用法：模块自己的互斥量内会调用安装/卸载（进而取引擎锁）时，必须先声明本对象再取模块锁。
    // - 原因：批量安装（InlineHookInstallBatch）全程持有引擎锁，并在其中取扩展表、剪贴板等模块锁；
    //   全组件统一按“引擎锁 → 模块锁”的顺序加锁，避免目标线程与 Agent 工作线程反序加锁而互相等死。
    class InlineHookEngineLock {
    public:
        InlineHookEngineLock();
        ~InlineHookEngineLock();
        InlineHookEngineLock(const InlineHookEngineLock&) = delete;
        InlineHookEngineLock& operator=(const InlineHookEngineLock&) = delete;
    };
    bool RestoreAllInlineHookEntries(std::wstring* failure = nullptr);
    bool HasActiveInlineHookEntries();
    // IsInlineHookInternalBypassActive 作用：
    // - 输入：无；
    // - 处理：查询当前线程是否处于 HookEngine 自身安装/卸载 inline hook 的内部区间；
    // - 返回：true 表示 HookedXXX wrapper 应直接调用原始 trampoline，避免安装阶段自触发递归。
    bool IsInlineHookInternalBypassActive();
    // Called at the start of DLL_PROCESS_DETACH, before CRT/static cleanup can
    // reenter patched APIs. Never unpatches code or waits under the loader lock.
    void BeginInlineHookProcessDetach() noexcept;
    // 不访问TLS getter的入口资格；Resume诊断区分TLS已退休与真实内部旁路。
    enum class InlineHookBypassReason { None, StorageUnavailable, Internal };
    InlineHookBypassReason CurrentInlineHookBypassReason() noexcept;

    // Raw policy follows forwarders and jump stubs so aliases cannot bypass the ntdll exclusion.
    bool IsNativeRuntimeHookTarget(void* exportAddress);
    // Same resolved patch address used by installation, including ENDBR and active entries.
    // No hook is installed. Callers retaining the address must retain its image lifetime.
    void* ResolveInlineHookTarget(void* exportAddress);

    class ScopedInlineHookInternalBypass final
    {
    public:
        // ScopedInlineHookInternalBypass 构造：
        // - 输入：无；
        // - 处理：递增当前线程 HookEngine 内部 bypass 深度；
        // - 返回：无返回值。
        ScopedInlineHookInternalBypass();

        // ScopedInlineHookInternalBypass 析构：
        // - 输入：无；
        // - 处理：递减当前线程 HookEngine 内部 bypass 深度；
        // - 返回：无返回值。
        ~ScopedInlineHookInternalBypass();

        ScopedInlineHookInternalBypass(const ScopedInlineHookInternalBypass&) = delete;
        ScopedInlineHookInternalBypass& operator=(const ScopedInlineHookInternalBypass&) = delete;

    private:
        bool m_entered = false; // m_entered：记录构造是否成功进入 bypass，防止异常路径下错误递减。
    };

    // 仅包装产品自己的错误槽访问。旁路在叶函数返回前结束，绝不跨原API或用户callback。
    // guard只读TEB/TLS并改本线程深度，不调用WinAPI，进入/退出不会改写待保存的错误。
    inline DWORD ReadHookLastError() noexcept
    {
        const ScopedInlineHookInternalBypass bypass;
        return ::GetLastError();
    }
    inline int ReadHookWsaError() noexcept
    {
        const ScopedInlineHookInternalBypass bypass;
        return ::WSAGetLastError();
    }
    inline void WriteHookLastError(DWORD error) noexcept
    {
        const ScopedInlineHookInternalBypass bypass;
        ::SetLastError(error);
    }
    inline void WriteHookWsaError(int error) noexcept
    {
        const ScopedInlineHookInternalBypass bypass;
        ::WSASetLastError(error);
    }

    enum class InlineHookInstallResult
    {
        Installed,
        RetryableFailure,
        PermanentFailure
    };

    struct InlineHookRecord
    {
        void* targetAddress = nullptr;                       // targetAddress：最终被打补丁的目标地址。
        void* detourAddress = nullptr;                       // detourAddress：Detour 函数地址。
        void* trampolineAddress = nullptr;                   // trampolineAddress：原始指令跳板地址。
        std::array<unsigned char, 32> originalBytes = {};   // originalBytes：被覆盖前的原始字节。
        std::size_t patchSize = 0;                          // patchSize：当前覆盖的前导字节数。
        void* sharedPatchContext = nullptr;
        bool sharedEntry = false;
        std::size_t failureOffset = 0;
        std::wstring lastFailure;
        bool installed = false;                             // installed：当前 Hook 是否已生效。
        bool removed = false;                               // Only an actually active entry can be reported removed.
        bool permanentlyDisabled = false;                   // permanentlyDisabled：是否因不可安全安装而永久禁用。
    };

    InlineHookInstallResult InstallInlineHook(
        const wchar_t* moduleName,
        const char* procName,
        void* detourAddress,
        InlineHookRecord* hookOut,
        void** originalOut,
        std::wstring* errorTextOut);

    InlineHookInstallResult InstallInlineHookAtAddress(void* address, void* detour,
        InlineHookRecord* hookOut, void** originalOut, std::wstring* errorTextOut);

    bool UninstallInlineHook(InlineHookRecord* hookValue);
}
