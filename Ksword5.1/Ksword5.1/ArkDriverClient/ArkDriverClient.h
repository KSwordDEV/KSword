#pragma once

#include "ArkDriverCapabilities.h"
#include "ArkDriverTypes.h"
#include "ArkStructureSampling.h"
#include "ArkThreadStackCapture.h"
#include "../../../shared/driver/KswordArkObjectHandleIoctl.h" // 原READ v4唯一通信声明。
#include "../../../shared/driver/KswordArkThreadGateIoctl.h" // 首次执行持有仅使用这份共享wire。

#include <functional>
#include <array>

namespace ksword::ark
{
    struct BugcheckVerdictBitmap
    {
        std::uint32_t language = 0;
        std::uint32_t classification = 0;
        std::uint32_t width = 0;
        std::uint32_t height = 0;
        std::uint32_t stride = 0;
        std::vector<std::uint8_t> bgraPixels;
    };

    // Format the immutable R0 evidence packet as a stable diagnostic block.
    // UI layers may prepend localized context, but should not reinterpret a
    // present certificate table as a successful trust-chain validation.
    std::string formatImageSignatureEvidence(const ImageSignatureQueryResult& result);

    // DriverClient centralizes all KswordARK control-device access. Docks should
    // call this class instead of opening \\.\KswordARKLog or invoking
    // DeviceIoControl directly.
    class DriverClient
    {
    public:
        // 在任何工作线程/设备句柄创建前选择本进程纯R3模式；不可重新开启，也不改变系统驱动状态。
        static void disableR0ForProcess() noexcept;
        static bool r0DisabledForProcess() noexcept;

        WindowBandResult controlWindowBand(KSWORD_ARK_WINDOW_BAND_REQUEST request) const;
        // setR0UnavailableHandler：
        // - 为整个 R0 客户端注册一个“控制设备不存在”的 UI 通知入口；
        // - handler 可能从工作线程调用，接收方必须自行切回 UI 线程；
        // - 仅用于驱动未启用，不把旧驱动/业务 IOCTL 失败误报为“请启用 R0”。
        using R0UnavailableHandler = std::function<void(unsigned long win32Error)>;
        static void setR0UnavailableHandler(R0UnavailableHandler handler);

        // setR0PermissionRequiredHandler：
        // - 统一通知“驱动已存在，但当前用户无权执行该 R0 IOCTL”的情况；
        // - handler 可能从工作线程调用，接收方必须自行切回 UI 线程。
        using R0PermissionRequiredHandler = std::function<void(unsigned long win32Error)>;
        static void setR0PermissionRequiredHandler(R0PermissionRequiredHandler handler);

        // clearR0NotificationHandlersAndWait：
        // - 同时停止两类 R0 全局通知，并等待已经复制到工作线程的回调执行完毕；
        // - 主窗口析构必须先调用本函数，保证返回后不再有回调向该窗口投递事件；
        // - 不得从上述 handler 内部调用，否则调用线程会等待自身结束。
        static void clearR0NotificationHandlersAndWait();

        DriverClient() = default;

        // Best-effort branding upload for the VMware-only bugcheck panel.
        // The driver silently discards a valid packet when that feature is inactive.
        IoResult setBugcheckBitmap(
            std::uint32_t width,
            std::uint32_t height,
            std::uint32_t stride,
            std::uint32_t brandColorRgb,
            const std::vector<std::uint8_t>& bgraPixels) const;

        // Install the complete bilingual BGP verdict-card resource set.
        IoResult setBugcheckVerdictResources(
            const std::vector<BugcheckVerdictBitmap>& resources) const;
        // 根据配置按需安装、查询或切换蓝屏模式；QUERY 不改变模式，默认保留诊断面板。
        BugcheckDiagnosticsResult configureBugcheckDiagnostics(
            unsigned long action,
            unsigned long renderMode = KSWORD_ARK_BUGCHECK_RENDER_MODE_DIAGNOSTIC) const;

        // Confirmation-gated control/status path for the one-shot KeBugCheckEx delay guard.
        BugcheckGuardResult configureBugcheckGuard(
            unsigned long action,
            unsigned long delaySeconds = 0UL,
            bool uiConfirmed = false,
            bool tryIgnoreError = false,
            DriverHandle* existingHandle = nullptr) const;
        // Open one synchronous control handle. The returned handle owns CloseHandle.
        DriverHandle open(unsigned long desiredAccess = GENERIC_READ | GENERIC_WRITE) const;

        // Open a synchronous control handle without invoking the global R0 UI
        // notification handlers.  Passive polling paths use this to determine
        // whether the driver is ready before issuing an optional IOCTL.
        DriverHandle openSilently(unsigned long desiredAccess = GENERIC_READ | GENERIC_WRITE) const;

        // Open one overlapped control handle for wait-style callback receivers.
        DriverHandle openOverlapped(unsigned long desiredAccess = GENERIC_READ | GENERIC_WRITE) const;

        // Low-level synchronous IOCTL helper used by narrow advanced UI paths.
        IoResult deviceIoControl(
            unsigned long ioControlCode,
            void* inputBuffer,
            unsigned long inputBytes,
            void* outputBuffer,
            unsigned long outputBytes,
            DriverHandle* existingHandle = nullptr) const;

        // Low-level overlapped IOCTL helper for callback event waiting.
        AsyncIoResult deviceIoControlAsync(
            DriverHandle& handle,
            unsigned long ioControlCode,
            void* inputBuffer,
            unsigned long inputBytes,
            void* outputBuffer,
            unsigned long outputBytes,
            OVERLAPPED* overlapped) const;

        IoResult terminateProcess(
            std::uint32_t processId,
            long exitStatus,
            std::uint64_t expectedCreateTime100ns = 0) const;
        IoResult terminateProcess(
            DriverHandle& handle,
            std::uint32_t processId,
            long exitStatus,
            std::uint64_t expectedCreateTime100ns = 0) const;
        IoResult terminateThread(std::uint32_t threadId, std::uint32_t processId, long exitStatus) const;
        IoResult terminateThread(DriverHandle& handle, std::uint32_t threadId, std::uint32_t processId, long exitStatus) const;
        IoResult setThreadSuspended(std::uint32_t threadId, std::uint32_t processId, bool suspended) const;
        IoResult setThreadSuspended(DriverHandle& handle, std::uint32_t threadId, std::uint32_t processId, bool suspended) const;
        IoResult controlDriverThread(std::uint32_t threadId, std::uint64_t expectedStartAddress, std::uint64_t expectedCreateTime100ns, unsigned long action, unsigned long terminateMethod, bool uiConfirmed) const;
        IoResult controlDriverThread(DriverHandle& handle, std::uint32_t threadId, std::uint64_t expectedStartAddress, std::uint64_t expectedCreateTime100ns, unsigned long action, unsigned long terminateMethod, bool uiConfirmed) const;
        IoResult experimentalReturnToFirmware() const;
        IoResult suspendProcess(std::uint32_t processId) const;
        // resumeProcess：挂起的逆操作，与它成对出现。
        // 没有它的时候，R0 挂起之后只能靠 R3 恢复——而 R3 恢复在 R0 挂起能成功
        // 的那些目标上往往也是失败的，于是目标会永久卡在挂起态。
        IoResult resumeProcess(std::uint32_t processId) const;
        IoResult setProcessProtection(std::uint32_t processId, std::uint8_t protectionLevel) const;
        ProcessVisibilityResult setProcessVisibility(std::uint32_t processId, unsigned long action, unsigned long flags = 0UL) const;
        // setProcessIntegrity：
        // - 输入：PID 和 S-1-16-* mandatory label RID；
        // - 处理：封装 R0 进程完整性 IOCTL；驱动端先走 Zw* token API，
        //   必要时由 R0 DynData/PDB 私有 Token 字段兜底；
        // - 返回：ProcessIntegrityResult；io.ok 与 status/lastStatus 分别表示通信和语义结果。
        ProcessIntegrityResult setProcessIntegrity(std::uint32_t processId, unsigned long integrityRid) const;
        // Both creation identities are mandatory; only verified readback reports completion.
        ProcessTokenCopyResult copyProcessToken(std::uint32_t sourceProcessId,
            std::uint64_t sourceCreationTime100ns, std::uint32_t targetProcessId,
            std::uint64_t targetCreationTime100ns) const;
        // queryProcessTokenPrivileges：通过 R0 查询目标主令牌的完整 LUID/属性列表。
        ProcessTokenPrivilegeResult queryProcessTokenPrivileges(
            std::uint32_t processId,
            std::uint64_t expectedCreateTime100ns = 0) const;
        // adjustProcessTokenPrivileges：通过 R0 按顺序批量调整目标主令牌特权。
        ProcessTokenPrivilegeResult adjustProcessTokenPrivileges(
            std::uint32_t processId,
            std::uint64_t expectedCreateTime100ns,
            const std::vector<ProcessTokenPrivilegeEntry>& edits,
            bool allowRemove) const;

        // legacy compatibility entry points for old query/adjust IOCTLs.
        ProcessTokenPrivilegeQueryResult queryProcessTokenPrivileges(
            std::uint32_t processId,
            DriverHandle* existingHandle) const;
        ProcessTokenPrivilegeAdjustResult adjustProcessTokenPrivilege(
            std::uint32_t processId,
            std::uint32_t luidLowPart,
            std::int32_t luidHighPart,
            bool enabled,
            DriverHandle* existingHandle = nullptr) const;
        ProcessSpecialFlagsResult setProcessSpecialFlags(
            std::uint32_t processId,
            unsigned long action,
            unsigned long flags = 0UL,
            std::uint64_t expectedCreateTime100ns = 0) const;
        ProcessDkomResult dkomProcess(std::uint32_t processId, unsigned long action, unsigned long flags = 0UL) const;
        ProcessInjectResult injectProcessDll(
            std::uint32_t processId,
            const std::wstring& dllPath,
            unsigned long flags = KSWORD_ARK_PROCESS_INJECT_FLAG_UI_CONFIRMED | KSWORD_ARK_PROCESS_INJECT_FLAG_WAIT_THREAD) const;
        // Caller must resolve this address in the target process and verify its
        // architecture and identity. The v1 IOCTL does not bind PID creation time.
        ProcessInjectResult injectProcessDllAt(
            std::uint32_t processId,
            const std::wstring& dllPath,
            std::uint64_t targetLoadLibraryAddress,
            unsigned long flags = KSWORD_ARK_PROCESS_INJECT_FLAG_UI_CONFIRMED | KSWORD_ARK_PROCESS_INJECT_FLAG_WAIT_THREAD) const;
        ProcessInjectResult injectProcessShellcode(
            std::uint32_t processId,
            const std::vector<std::uint8_t>& shellcode,
            unsigned long flags = KSWORD_ARK_PROCESS_INJECT_FLAG_UI_CONFIRMED) const;

        ProcessEnumResult enumerateProcesses(unsigned long flags) const;
        ProcessEnumResult enumerateProcesses(unsigned long flags, DriverHandle* existingHandle) const;
        // enumerateProcessModules：按协议读取一页进程 MEM_IMAGE 映像，并返回续扫游标。
        // 输入为 PID、期望创建时间、源类型、游标和本页最大条目；输出保留 R0 原始条目与状态。
        ProcessModuleEnumResult enumerateProcessModules(
            std::uint32_t processId,
            std::uint64_t expectedCreateTime100ns = 0,
            std::uint64_t cursor = 0,
            unsigned long maxRows = KSWORD_ARK_MODULE_DEFAULT_ROWS,
            unsigned long source = KSWORD_ARK_MODULE_SOURCE_PROCESS_IMAGE_MAP) const;
        ThreadEnumResult enumerateThreads(unsigned long flags, std::uint32_t processId = 0) const;
        WorkQueueEnumResult enumerateWorkQueues(
            unsigned long flags = KSWORD_ARK_WORK_QUEUE_FLAG_INCLUDE_ALL,
            unsigned long maxEntries = KSWORD_ARK_WORK_QUEUE_DEFAULT_MAX_ENTRIES) const;
        HandleEnumResult enumerateProcessHandles(std::uint32_t processId, unsigned long flags = KSWORD_ARK_ENUM_HANDLE_FLAG_INCLUDE_ALL) const;
        // Close the enumerated PID/creation-time/object identity; never fall back to R3.
        IoResult closeHandle(std::uint32_t processId, std::uint64_t handleValue, std::uint64_t expectedCreateTime100ns, std::uint64_t expectedObjectAddress) const;
        HandleCloseResult closeHandleDetailed(std::uint32_t processId, std::uint64_t handleValue, std::uint64_t expectedCreateTime100ns, std::uint64_t expectedObjectAddress) const;
        HandleObjectQueryResult queryHandleObject(std::uint32_t processId, std::uint64_t handleValue, unsigned long flags = KSWORD_ARK_QUERY_OBJECT_FLAG_INCLUDE_ALL, unsigned long requestedAccess = 0) const;
        AlpcPortQueryResult queryAlpcPort(std::uint32_t processId, std::uint64_t handleValue, unsigned long flags = KSWORD_ARK_ALPC_QUERY_FLAG_INCLUDE_ALL) const;
        ProcessSectionQueryResult queryProcessSection(std::uint32_t processId, unsigned long flags = KSWORD_ARK_SECTION_QUERY_FLAG_INCLUDE_ALL, unsigned long maxMappings = KSWORD_ARK_SECTION_MAPPING_LIMIT_DEFAULT) const;
        // 注入痕迹检查的 R0 扫描后端。两者都是只读、可续扫的独立视图。
        ProcessVadEnumResult enumerateProcessVad(
            std::uint32_t processId,
            std::uint64_t startAddress = 0,
            std::uint64_t endAddress = 0,
            std::uint64_t cursorVpn = 0,
            unsigned long maxEntries = KSWORD_ARK_INJECTION_VAD_LIMIT_DEFAULT,
            unsigned long flags = 0) const;
        ProcessExecutablePteScanResult scanProcessExecutablePte(
            std::uint32_t processId,
            std::uint64_t startAddress = 0,
            std::uint64_t endAddress = 0,
            std::uint64_t cursorAddress = 0,
            unsigned long maxEntries = KSWORD_ARK_INJECTION_PTE_LIMIT_DEFAULT,
            unsigned long maxTableReads = KSWORD_ARK_INJECTION_PTE_TABLE_READS_DEFAULT,
            unsigned long flags = 0) const;
        // 映像节对象参考页：拿“这个映像本来该是什么样”的第二个来源（不是磁盘文件）。
        ImageSectionPagesResult readImageSectionPages(
            std::uint32_t processId,
            std::uint64_t rangeStart,
            std::uint64_t rangeEnd,
            std::uint64_t cursorVa = 0,
            unsigned long maxPages = KSWORD_ARK_INJECTION_SECTION_PAGES_DEFAULT,
            unsigned long flags = 0) const;
        FileSectionMappingsQueryResult queryFileSectionMappings(const std::wstring& ntPath, unsigned long flags = KSWORD_ARK_FILE_SECTION_QUERY_FLAG_INCLUDE_ALL, unsigned long maxMappings = KSWORD_ARK_SECTION_MAPPING_LIMIT_DEFAULT) const;
        VirtualMemoryQueryResult queryVirtualMemory(
            std::uint32_t processId,
            std::uint64_t baseAddress,
            unsigned long flags = 0UL,
            DriverHandle* existingHandle = nullptr) const;
        VirtualMemoryReadResult readVirtualMemory(
            std::uint32_t processId,
            std::uint64_t baseAddress,
            std::uint32_t bytesToRead,
            unsigned long flags = KSWORD_ARK_MEMORY_READ_FLAG_ZERO_FILL_UNREADABLE,
            DriverHandle* existingHandle = nullptr) const;
        // 独立协议在驱动引用的 EPROCESS 上验证真实创建时间，旧驱动不回退。
        VirtualMemoryReadResult readVirtualMemoryVerified(
            std::uint32_t processId,
            std::uint64_t expectedCreationTime100ns,
            std::uint64_t baseAddress,
            std::uint32_t bytesToRead,
            unsigned long flags = 0UL,
            DriverHandle* existingHandle = nullptr) const;
        VirtualMemoryWriteResult writeVirtualMemory(
            std::uint32_t processId,
            std::uint64_t baseAddress,
            const std::vector<std::uint8_t>& bytes,
            unsigned long flags = 0UL,
            DriverHandle* existingHandle = nullptr) const;
        // readPhysicalMemory：
        // - 输入：physicalAddress 为起始物理地址，上限 0x000FFFFFFFFFFFFF 且区间不得回绕；
        //   bytesToRead 为本次读取长度，上限 KSWORD_ARK_MEMORY_PHYSICAL_READ_MAX_BYTES(64KB)；
        //   flags 必须为 0，驱动对任何非 0 位直接返回 STATUS_INVALID_PARAMETER，
        //   本函数会在发出 IOCTL 之前本地拒绝；existingHandle 可复用已打开的控制句柄。
        // - 处理：按“驱动认定的响应头长度 + bytesToRead”分配输出缓冲，发出
        //   IOCTL_KSWORD_ARK_READ_PHYSICAL_MEMORY，再从 data 成员的真实偏移解析负载。
        //   驱动计算可用空间用的是 sizeof-sizeof(data)，写负载却用 offsetof(data)，
        //   两个数字不相等，因此分配长度和解析偏移必须分别取值，不能互相替代。
        // - 返回：PhysicalMemoryReadResult；io.ok 只表示 IOCTL 通信成功，
        //   数据是否有效要看 readStatus 与 bytesRead。
        PhysicalMemoryReadResult readPhysicalMemory(
            std::uint64_t physicalAddress,
            std::uint32_t bytesToRead,
            unsigned long flags = 0UL,
            DriverHandle* existingHandle = nullptr) const;
        // writePhysicalMemory：
        // - 输入：physicalAddress 为起始物理地址，上限 0x000FFFFFFFFFFFFF 且区间不得回绕；
        //   bytes 为待写入负载，长度必须非 0 且不超过
        //   KSWORD_ARK_MEMORY_PHYSICAL_WRITE_MAX_BYTES(4KB)；flags 只允许
        //   KSWORD_ARK_PHYSICAL_WRITE_FLAG_UI_CONFIRMED 与 KSWORD_ARK_PHYSICAL_WRITE_FLAG_FORCE
        //   的组合，其余位由本函数本地拒绝；existingHandle 可复用已打开的控制句柄。
        // - 处理：按“物理写请求头 + bytes.size()”分配输入缓冲，负载通过 request->data
        //   成员拷贝，发出 IOCTL_KSWORD_ARK_WRITE_PHYSICAL_MEMORY；R0 侧先
        //   MmMapIoSpaceEx 映射目标页，再在 __try 内拷贝，映射与拷贝分别有独立状态。
        // - 返回：PhysicalMemoryWriteResult；io.ok 只表示 IOCTL 通信成功。
        //   特别注意：未带 KSWORD_ARK_PHYSICAL_WRITE_FLAG_FORCE 时驱动不会写入任何字节，
        //   而是返回 writeStatus=KSWORD_ARK_MEMORY_PHYSICAL_WRITE_STATUS_FORCE_REQUIRED
        //   并且 io.ok 仍为 true，调用方必须检查 writeStatus 才能判断是否真的写成功。
        PhysicalMemoryWriteResult writePhysicalMemory(
            std::uint64_t physicalAddress,
            const std::vector<std::uint8_t>& bytes,
            unsigned long flags = KSWORD_ARK_PHYSICAL_WRITE_FLAG_UI_CONFIRMED,
            DriverHandle* existingHandle = nullptr) const;
        // ====================================================
        // VA → PA 翻译与 DDMA（磁盘直接内存访问）后端
        // ====================================================

        // translateVirtualAddress：
        // - 输入：目标 PID 与虚拟地址；processId 为 0 时按内核地址空间解析。
        // - 处理：封装 IOCTL_KSWORD_ARK_TRANSLATE_VIRTUAL_ADDRESS，复用 R0 既有的
        //   只读页表游走后端（memory_pagetable.c），不新增任何页表解析实现。
        // - 返回：VirtualAddressTranslateResult。physicalAddress 只有在
        //   resolved 为真时才有意义——走到 not-present 表项时该字段是残留值，
        //   只看 io.ok 会拿到一个看起来合法、实际无意义的物理地址。
        VirtualAddressTranslateResult translateVirtualAddress(
            std::uint32_t processId,
            std::uint64_t virtualAddress,
            DriverHandle* existingHandle = nullptr) const;

        // queryDdmaCapability：
        // - 输入：probeTransfer 决定是否对每块盘真的发一次 ATA DMA 读命令；
        //   scratchLba/scratchLbaValid 给出探测用的暂存扇区，不声明就只枚举
        //   设备不发命令；maxDisks 限制回传条数。
        // - 处理：封装 IOCTL_KSWORD_ARK_DDMA_QUERY_CAPABILITY。
        // - 返回：DdmaCapabilityResult。调用方必须先看 kernelDebuggerEnabled()：
        //   开着内核调试的机器上 DDMA 会命中 MiShowBadMapper 蓝屏，此时不应
        //   放行任何 DDMA 读写。
        DdmaCapabilityResult queryDdmaCapability(
            bool probeTransfer,
            std::uint64_t scratchLba,
            bool scratchLbaValid,
            unsigned long maxDisks = KSWORD_ARK_DDMA_DISK_LIMIT_DEFAULT,
            DriverHandle* existingHandle = nullptr) const;

        // ddmaReadPhysicalMemory：
        // - 输入：diskIndex 取自能力查询；physicalAddress 与 bytesToRead 必须
        //   落在同一个 4KB 物理页内（DMA 传输粒度就是一页，跨页由调用方切片）；
        //   scratchLba 为暂存扇区起始 LBA；flags 必须同时带
        //   SCRATCH_LBA_VALID 与 SCRATCH_ACKNOWLEDGED，本函数会本地拦截。
        // - 处理：R0 侧把目标物理页 DMA 写到暂存扇区，再 DMA 读回工作缓冲，
        //   最后还原暂存扇区。整条路径 CPU 从未解引用过目标物理页。
        // - 返回：DdmaReadResult；io.ok 只表示 IOCTL 往返成功，数据是否有效看
        //   readStatus，磁盘是否干净看 scratchRestored()。
        DdmaReadResult ddmaReadPhysicalMemory(
            std::uint32_t diskIndex,
            std::uint64_t physicalAddress,
            std::uint32_t bytesToRead,
            std::uint64_t scratchLba,
            unsigned long flags,
            DriverHandle* existingHandle = nullptr) const;

        // ddmaWritePhysicalMemory：
        // - 输入：同上，另需 KSWORD_ARK_DDMA_FLAG_FORCE，缺失时驱动返回
        //   FORCE_REQUIRED 且一个字节都不会写。
        // - 处理：请求不是"页对齐且恰好一页"时，R0 会先 DMA 读回整页再整页写
        //   回，也就是 read-modify-write；这中间存在 4KB 粒度的 lost update
        //   窗口，结果里的 readModifyWriteUsed() 会如实上报。
        // - 返回：DdmaWriteResult；必须检查 writeStatus 才能判断是否真的写成功。
        DdmaWriteResult ddmaWritePhysicalMemory(
            std::uint32_t diskIndex,
            std::uint64_t physicalAddress,
            const std::vector<std::uint8_t>& bytes,
            std::uint64_t scratchLba,
            unsigned long flags,
            DriverHandle* existingHandle = nullptr) const;

        // queryKernelMemoryEvidence：
        // - 输入：只读采集 flags、行数/字节预算和可选地址半开区间。
        // - 处理：封装 IOCTL_KSWORD_ARK_SCAN_KERNEL_MEMORY_EVIDENCE，解析变长 evidence rows。
        // - 返回：KernelMemoryEvidenceResult；旧驱动/能力缺失时 unsupported=true，调用方显示 graceful message。
        KernelMemoryEvidenceResult queryKernelMemoryEvidence(
            unsigned long flags = KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_ALL,
            unsigned long maxRows = KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_MAX_ROWS,
            std::uint64_t startAddress = 0,
            std::uint64_t endAddress = 0,
            std::uint64_t maxBytes = KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_MAX_BYTES,
            unsigned long maxBigPoolRows = KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_BIGPOOL_ROWS,
            unsigned long sampleBytes = KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_SAMPLE_BYTES) const;
        FileInfoQueryResult queryFileInfo(const std::wstring& ntPath, unsigned long flags = KSWORD_ARK_QUERY_FILE_INFO_FLAG_INCLUDE_ALL) const;
        FileInfoQueryResult queryFileInfo(DriverHandle& handle, const std::wstring& ntPath, unsigned long flags = KSWORD_ARK_QUERY_FILE_INFO_FLAG_INCLUDE_ALL) const;
        // enumerateDirectory：分页调用 R0 ZwQueryDirectoryFile，并合并为有明确总行预算的只读快照。
        DirectoryEnumerationResult enumerateDirectory(
            const std::wstring& ntPath,
            unsigned long maxEntries = 16384UL) const;
        // enumerateDirectoryByIrp：
        // - 输入：驱动可打开的 NT 目录路径、目标栈层与 R3 总行预算；
        // - 处理：R0 自建 IRP_MJ_DIRECTORY_CONTROL 直发指定层，分页合并结果；
        // - 返回：行格式与 enumerateDirectory 一致，另含实际生效层与接收驱动名，
        //   调用方据此判断本次是否真的绕过了过滤层。
        FileIrpDirectoryResult enumerateDirectoryByIrp(
            const std::wstring& ntPath,
            unsigned long targetLayer = KSWORD_ARK_FILE_IRP_LAYER_BASE_FS,
            unsigned long maxEntries = 16384UL) const;
        // submitFileIrp：
        // - 输入：完整的 IRP 构造参数；写语义与危险 major 必须由调用方置
        //   uiConfirmed/allowDangerous，客户端只负责补齐确认令牌；
        // - 处理：一次 IOCTL 完成"打开 → 发送目标 major → 收尾"；
        // - 返回：各阶段 NTSTATUS、目标设备栈信息与输出数据。
        FileIrpSubmitResult submitFileIrp(
            const FileIrpSubmitRequestParams& params) const;
        // Read Authenticode PE certificate-table structure and cached Code
        // Integrity state through the driver. No WinTrust API is used.
        ImageSignatureQueryResult queryImageSignature(
            const std::wstring& ntPath,
            std::uint64_t expectedModuleBase = 0,
            unsigned long flags = KSWORD_ARK_IMAGE_SIGNATURE_QUERY_FLAG_DEFAULT) const;
        // setFileIntegrity：
        // - 输入：驱动可打开的 NT 路径、目录标志和 S-1-16-* mandatory label RID；
        // - 处理：封装 R0 文件 Mandatory Label IOCTL，驱动端只调用 ZwCreateFile/ZwSetSecurityObject；
        // - 返回：FileIntegrityResult；io.ok 与 status/lastStatus 分别表示通信和语义结果。
        FileIntegrityResult setFileIntegrity(const std::wstring& ntPath, bool isDirectory, unsigned long integrityRid) const;
        IoResult controlFileMonitor(unsigned long action, unsigned long operationMask = KSWORD_ARK_FILE_MONITOR_OPERATION_ALL, unsigned long processId = 0UL, unsigned long flags = 0UL) const;
        FileMonitorStatusResult queryFileMonitorStatus() const;
        FileMonitorDrainResult drainFileMonitor(unsigned long maxEvents = 128UL, unsigned long flags = 0UL) const;
        // controlDebugOutput：注册、注销或查询 DbgSetDebugPrintCallback 捕获状态。
        DebugOutputControlResult controlDebugOutput(unsigned long action) const;
        DebugOutputControlResult controlDebugOutput(DriverHandle& handle, unsigned long action) const;
        // drainDebugOutput：使用单调游标增量读取 R0 固定环形缓冲区。
        DebugOutputDrainResult drainDebugOutput(std::uint64_t afterSequence, unsigned long maxRecords = KSWORD_ARK_DEBUG_OUTPUT_DEFAULT_DRAIN_RECORDS) const;
        DebugOutputDrainResult drainDebugOutput(DriverHandle& handle, std::uint64_t afterSequence, unsigned long maxRecords = KSWORD_ARK_DEBUG_OUTPUT_DEFAULT_DRAIN_RECORDS) const;
        // callback monitor：全局控制状态，读取端使用各自 afterSequence 游标。
        CallbackMonitorStatusResult controlCallbackMonitor(unsigned long action, unsigned long categoryMask) const;
        CallbackMonitorStatusResult controlCallbackMonitor(DriverHandle& handle, unsigned long action, unsigned long categoryMask) const;
        CallbackMonitorStatusResult queryCallbackMonitorStatus() const;
        CallbackMonitorStatusResult queryCallbackMonitorStatus(DriverHandle& handle) const;
        CallbackMonitorReadResult readCallbackMonitor(std::uint64_t afterSequence, unsigned long maxRecords = KSWORD_ARK_CALLBACK_MONITOR_DEFAULT_READ_RECORDS) const;
        CallbackMonitorReadResult readCallbackMonitor(DriverHandle& handle, std::uint64_t afterSequence, unsigned long maxRecords = KSWORD_ARK_CALLBACK_MONITOR_DEFAULT_READ_RECORDS) const;
        // sequence=0先读真实源代次；正序号须传回同代次，保留旧驱动unsupported及原生缺失状态。
        CallbackProcessCreateFactResult readCallbackProcessCreateFact(const std::array<std::uint8_t, 16>& expectedEpoch, std::uint64_t sequence) const;
        CallbackProcessCreateFactResult readCallbackProcessCreateFact(DriverHandle& handle, const std::array<std::uint8_t, 16>& expectedEpoch, std::uint64_t sequence) const;
        // 原已打开设备的只读v3线程事实；不启动监控、不加载驱动，输出只在完整wire校验后发布。
        IoResult readCallbackThreadNotify(DriverHandle& handle, const KSWORD_ARK_THREAD_NOTIFY_REQUEST& request,
            KSWORD_ARK_THREAD_NOTIFY_RESPONSE& output) const;
        // 操作原文件绑定的持有会话；输出真实原生计数/NTSTATUS，不自动加载驱动或重试OPEN。
        IoResult controlThreadGate(DriverHandle& handle, const KSWORD_ARK_THREAD_GATE_REQUEST& request,
            KSWORD_ARK_THREAD_GATE_RESPONSE& output) const;
        // 已打开设备的只读v4句柄完成事实；不改变类别或加载驱动，只输出完整有效响应。
        IoResult readCallbackObjectHandle(DriverHandle& handle, const KSWORD_ARK_OBJECT_HANDLE_REQUEST& request,
            KSWORD_ARK_OBJECT_HANDLE_RESPONSE& output) const;
        RegistryReadResult readRegistryValue(const std::wstring& kernelKeyPath, const std::wstring& valueName, unsigned long maxDataBytes = KSWORD_ARK_REGISTRY_DATA_MAX_BYTES) const;
        RegistryEnumResult enumerateRegistryKey(const std::wstring& kernelKeyPath, unsigned long flags = KSWORD_ARK_REGISTRY_ENUM_FLAG_INCLUDE_SUBKEYS | KSWORD_ARK_REGISTRY_ENUM_FLAG_INCLUDE_VALUES) const;
        RegistryOperationResult setRegistryValue(const std::wstring& kernelKeyPath, const std::wstring& valueName, std::uint32_t valueType, const std::vector<std::uint8_t>& data) const;
        RegistryOperationResult deleteRegistryValue(const std::wstring& kernelKeyPath, const std::wstring& valueName) const;
        RegistryOperationResult createRegistryKey(const std::wstring& kernelKeyPath) const;
        RegistryOperationResult deleteRegistryKey(const std::wstring& kernelKeyPath) const;
        RegistryOperationResult renameRegistryValue(const std::wstring& kernelKeyPath, const std::wstring& oldValueName, const std::wstring& newValueName) const;
        RegistryOperationResult renameRegistryKey(const std::wstring& kernelKeyPath, const std::wstring& newKeyName) const;
        IoResult deletePath(const std::wstring& ntPath, bool isDirectory) const;
        IoResult deletePath(DriverHandle& handle, const std::wstring& ntPath, bool isDirectory) const;
        // deletePathEx：
        // - 输入：驱动可打开的 NT 路径、目录标志、是否在 R0 内递归展开、单点失败是否继续，
        //   backend 显式选择底层 Zw*、IRP 或 POSIX 删除；
        // - 处理：封装带响应包的删除 IOCTL；recursive=true 时目录树完全由 R0 后序删除，
        //   不再依赖 R3 枚举，因此目录 DACL 拒绝列举也能删干净；
        // - 返回：DeletePathResult；unsupported=true 表示旧驱动，调用方需回退 R3 展开。
        DeletePathResult deletePathEx(
            const std::wstring& ntPath,
            bool isDirectory,
            bool recursive,
            bool continueOnError = true,
            FileDeleteBackend backend = FileDeleteBackend::Native) const;
        DeletePathResult deletePathEx(
            DriverHandle& handle,
            const std::wstring& ntPath,
            bool isDirectory,
            bool recursive,
            bool continueOnError = true,
            FileDeleteBackend backend = FileDeleteBackend::Native) const;

        SsdtEnumResult enumerateSsdt(unsigned long flags) const;
        SsdtEnumResult enumerateShadowSsdt(unsigned long flags = KSWORD_ARK_ENUM_SSDT_FLAG_INCLUDE_UNRESOLVED) const;
        // queryProcessCrossView：
        // - 输入：进程 cross-view 采集 flags、PID 半开/闭合过滤和节点预算。
        // - 处理：只通过 ArkDriverClient 调用 R0，不让 Dock 直接 DeviceIoControl。
        // - existingHandle：可复用已打开的设备句柄，批量只读查询时避免重复打开驱动。
        // - 返回：ProcessCrossViewResult，包含 source matrix、anomaly flags 和 DynData 缺口。
        ProcessCrossViewResult queryProcessCrossView(
            unsigned long flags = KSWORD_ARK_PROCESS_CROSSVIEW_FLAG_INCLUDE_ALL,
            std::uint32_t startPid = 0,
            std::uint32_t endPid = 0,
            unsigned long maxNodes = KSWORD_ARK_CROSSVIEW_DEFAULT_MAX_NODES,
            DriverHandle* existingHandle = nullptr) const;
        // queryThreadCrossView：
        // - 输入：线程 cross-view 采集 flags、可选 PID/TID 过滤和节点预算。
        // - 处理：解析 ETHREAD/KTHREAD 来源矩阵，只读展示线程 DKOM 证据。
        // - 返回：ThreadCrossViewResult；不返回可用于写操作的对象凭据。
        ThreadCrossViewResult queryThreadCrossView(
            unsigned long flags = KSWORD_ARK_THREAD_CROSSVIEW_FLAG_INCLUDE_ALL,
            std::uint32_t processId = 0,
            std::uint32_t startTid = 0,
            std::uint32_t endTid = 0,
            unsigned long maxNodes = KSWORD_ARK_CROSSVIEW_DEFAULT_MAX_NODES) const;
        // query*RuntimeDetail：
        // - 输入：PID/TID 和只读字段组 flags。
        // - 处理：封装 R0 PDB/DynData detail IOCTL，失败时返回 unsupported/unavailable。
        // - existingHandle：可选共享设备句柄；为空时保持原有按调用打开行为。
        // - 返回：固定响应结构；不把对象地址作为后续写操作凭据。
        ProcessRuntimeDetailResult queryProcessRuntimeDetail(
            std::uint32_t processId,
            unsigned long flags = KSWORD_ARK_PROCESS_DETAIL_FLAG_INCLUDE_ALL,
            DriverHandle* existingHandle = nullptr) const;
        ThreadRuntimeDetailResult queryThreadRuntimeDetail(std::uint32_t threadId, std::uint32_t processId = 0, unsigned long flags = KSWORD_ARK_THREAD_DETAIL_FLAG_INCLUDE_ALL) const;
        // 同步采集冻结目标的 APC 时态内核帧；不得把部分帧或不可用回执描述为完整回溯。
        ThreadStackCaptureResult captureThreadStack(const KSWORD_ARK_THREAD_STACK_REQUEST& request) const;
        // 同步读取精确内核保存上下文；只接受身份与预算，不接受内核地址或用户偏移。
        ThreadStackSnapshotResult snapshotThreadStack(const KSWORD_ARK_THREAD_STACK_SNAPSHOT_REQUEST& request) const;
        // 输入冻结身份与可选本地符号目录；持有原对象句柄到投影完成，返回真实部分帧或明确拒绝。
        VerifiedThreadStackCaptureResult captureVerifiedThreadStack(
            const KSWORD_ARK_THREAD_STACK_REQUEST& request,
            const std::wstring& localSymbolPath = std::wstring(),
            ThreadStackCaptureMethod method = ThreadStackCaptureMethod::Auto) const;
        // 输入精确符号布局及对象身份；返回有界只读快照和逐行有效性，不接受地址或偏移。
        StructureSampleResult queryStructureSample(const ks::threadlayout::Profile& profile,
            const KSWORD_ARK_STRUCTURE_SAMPLE_REQUEST& request) const;
        // query*RuntimeFieldSamples：
        // - 输入：deep PDB catalog 选出的字段 offset/size 列表。
        // - 处理：封装只读小字段采样 IOCTL，R0 不接受对象地址。
        // - 返回：每字段状态、字节样本和 U64 摘要，旧驱动返回 unsupported。
        RuntimeFieldSampleResult queryProcessRuntimeFieldSamples(std::uint32_t processId, const std::vector<RuntimeFieldSampleRequestItem>& items, unsigned long flags = 0UL) const;
        RuntimeFieldSampleResult queryThreadRuntimeFieldSamples(std::uint32_t threadId, std::uint32_t processId, const std::vector<RuntimeFieldSampleRequestItem>& items, unsigned long flags = 0UL) const;
        KernelInlineHookScanResult scanInlineHooks(unsigned long flags = 0UL, unsigned long maxEntries = KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES, const std::wstring& moduleName = std::wstring()) const;
        // scanKernelExecutableMemory：
        // - 作用：调用 Prompt 1 定义的内核可执行页扫描 IOCTL，并解析变长响应为 R3 模型。
        // - 参数 flags：扫描开关位，通常由 UI 传入 INCLUDE_ALL。
        // - 参数 maxEntries：单次最大返回条数，0 表示使用默认值。
        // - 参数 modulePathFilter：R3 预留筛选参数，当前由 UI 在本地完成过滤。
        // - 返回：KernelExecutableMemoryScanResult，io.ok 表示传输和协议解析成功。
        KernelExecutableMemoryScanResult scanKernelExecutableMemory(unsigned long flags = 0UL, unsigned long maxEntries = 4096UL, const std::wstring& modulePathFilter = std::wstring()) const;
        KernelInlinePatchResult patchInlineHook(std::uint64_t functionAddress, unsigned long mode, unsigned long patchBytes, const std::vector<std::uint8_t>& expectedCurrentBytes, const std::vector<std::uint8_t>& restoreBytes = std::vector<std::uint8_t>(), unsigned long flags = 0UL) const;
        KernelIatEatHookScanResult enumerateIatEatHooks(unsigned long flags = KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS, unsigned long maxEntries = KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES, const std::wstring& moduleName = std::wstring()) const;
        // enumerateKernelTimerDpc：只读查询每 CPU TimerTable，返回 KTIMER/KDPC 快照及 partial/corrupt 诊断。
        KernelTimerDpcEnumResult enumerateKernelTimerDpc(
            unsigned long maxEntries = KSWORD_ARK_TIMER_DPC_DEFAULT_MAX_ENTRIES,
            unsigned long maxEntriesPerBucket = KSWORD_ARK_TIMER_DPC_DEFAULT_BUCKET_BUDGET) const;
        DriverObjectModuleSnapshot captureDriverObjectModules() const;
        DriverObjectQueryResult queryDriverObject(const std::wstring& driverName, unsigned long flags = KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_ALL, unsigned long maxDevices = KSWORD_ARK_DRIVER_DEVICE_LIMIT_DEFAULT, unsigned long maxAttachedDevices = KSWORD_ARK_DRIVER_ATTACHED_LIMIT_DEFAULT, const DriverObjectModuleSnapshot* modules = nullptr) const;
        // controlIoTimer：R0 按名称重新引用 DriverObject，用带引用设备快照
        // 核对 DriverObject/DeviceObject/PIO_TIMER 三重身份后，调用公开 IoStartTimer/IoStopTimer。
        IoTimerControlResult controlIoTimer(
            unsigned long action,
            const std::wstring& driverName,
            std::uint64_t expectedDriverObjectAddress,
            std::uint64_t expectedDeviceObjectAddress,
            std::uint64_t expectedTimerAddress,
            bool uiConfirmed) const;
        // queryIoctlRegistry：查询 KswordARK 统一 dispatch 注册表，只读返回元数据。
        IoctlRegistryQueryResult queryIoctlRegistry(unsigned long flags = KSWORD_ARK_IOCTL_REGISTRY_FLAG_INCLUDE_HANDLER, unsigned long maxEntries = KSWORD_ARK_IOCTL_REGISTRY_MAX_ENTRIES) const;

        // queryResearchTopic：查询一个内核知识专题的版本化 R0 现场证据与来源映射。
        ResearchTopicQueryResult queryResearchTopic(
            unsigned long topicId,
            unsigned long maxEntries = KSWORD_ARK_RESEARCH_DEFAULT_MAX_ENTRIES) const;
        // queryDriverIntegrity：
        // - 输入：可选 DriverObject 名称、模块基址和采集预算。
        // - 处理：调用统一驱动完整性 IOCTL，聚合 DriverObject/LDR/FastIo/CPU/IDT 证据。
        // - 返回：DriverIntegrityResult；unsupported=true 表示 R0 尚未集成或驱动过旧。
        DriverIntegrityResult queryDriverIntegrity(
            const std::wstring& driverName = std::wstring(),
            std::uint64_t targetModuleBase = 0,
            unsigned long flags = KSWORD_ARK_DRIVER_INTEGRITY_FLAG_DEFAULT,
            unsigned long maxRows = KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_MAX_ROWS,
            unsigned long maxIdtVectorsPerCpu = KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS) const;
        // queryUnloadedDrivers：
        // - 输入：MmUnloadedDrivers、PiDDBCacheTable 或 g_KernelHashBucketList 来源及行数预算；
        // - 处理：调用统一只读 IOCTL，并按 HAS_* 标志保留各来源真实支持的列；
        // - 返回：UnloadedDriverQueryResult；不会删除、清理或修改任何内核缓存。
        UnloadedDriverQueryResult queryUnloadedDrivers(
            std::uint32_t source,
            unsigned long maxRows = KSWORD_ARK_UNLOADED_DRIVER_DEFAULT_ROWS) const;
        // queryKernelCpuIntegrity：
        // - 输入：CPU/IDT 采集 flags 与预算。
        // - 处理：复用 queryDriverIntegrity 的协议，只请求 CPU entry evidence。
        // - 返回：DriverIntegrityResult；不执行任何 MSR/IDT/GDT 写操作。
        DriverIntegrityResult queryKernelCpuIntegrity(
            unsigned long flags = KSWORD_ARK_DRIVER_INTEGRITY_FLAG_CPU | KSWORD_ARK_DRIVER_INTEGRITY_FLAG_IDT_ENTRIES,
            unsigned long maxRows = KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_MAX_ROWS,
            unsigned long maxIdtVectorsPerCpu = KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS) const;
        // restoreIdtBaseline：对指定 CPU/向量执行不可变启动期基线的只读预检或原子恢复。
        // force=false 只返回 FORCE_REQUIRED/当前状态；force=true 时调用方还必须显式传入 uiConfirmed。
        IdtBaselineRestoreResult restoreIdtBaseline(
            std::uint16_t processorGroup,
            std::uint8_t processorNumber,
            std::uint8_t vector,
            std::uint64_t expectedRawLow,
            std::uint64_t expectedRawHigh,
            bool force,
            bool uiConfirmed) const;
        PiDdbQueryResult queryPiDdb(
            unsigned long maxRows = KSWORD_ARK_PIDDB_DEFAULT_ROWS) const;
        PiDdbDeleteResult deletePiDdbEntry(
            const PiDdbEntry& expectedEntry,
            bool force,
            bool uiConfirmed) const;
        // queryHvmStatus/controlHvm：读取 VT-x/EPT 能力并执行准备、自检、
        // 一次性 VMCALL 来宾、VM-exit 采集或资源释放。
        HvmStatusResult queryHvmStatus() const;
        HvmMetricsResult queryHvmMetrics() const;
        HvmControlResult controlHvm(
            unsigned long command,
            unsigned long expectedGeneration,
            bool force,
            bool allowNested,
            bool uiConfirmed,
            bool enableEptEvents = false,
            bool enableNestedVmx = false,
            bool enableEvmcs = false,
            // enableVe：把 EPT violation 反射成 guest 的 #VE(向量 20)。
            // 危险且默认关闭：guest 就是正在跑的 Windows，它没有 #VE 处理程序。
            // 驱动侧有两道保险（所有叶项 suppress-#VE、信息区出厂即 busy），
            // 硬件不支持时驱动直接拒绝启动而不是静默降级。
            bool enableVe = false,
            // enableVmFunc：武装 VMFUNC 与 EPTP 切换。默认关闭。
            // VMFUNC 不做 CPL 检查，所以武装它等于把 EPTP list 里的每个域都
            // 发布给任意 ring 3 代码。域只能被减权限，因此这不是提权路径，
            // 但确实是一个 guest 可见、驱动无法观测的切换接口。
            bool enableVmFunc = false,
            // enableLocalEpt：给每个处理器一份私有 EPT 层次。
            // 它不放开任何新能力，而是让已有的 EPT 视图与 allow-once 授权在
            // 多核上也安全——翻转只落在取到 exit 的那个处理器上。代价是每核
            // 若干页，以及与 VMFUNC、嵌套 VMX 互斥。
            bool enableLocalEpt = false,
            // enableEptpSwitch：改用 EPTP 切换后端来装分离视图。默认关闭，
            // 关着时行为与默认后端（写叶 + Monitor Trap Flag）逐字节相同。
            // 它不放开任何新能力，换的是所需的硬件条件：默认后端要 MTF，而
            // 嵌套 Hyper-V 客户机拿不到 MTF；这套只要 execute-only EPT 叶。
            // 所以缺 MTF 的机器上只有它能装上视图——这是选它的唯一理由。
            // 【只能随 PREPARE 发出】：驱动在 prepare 里决定武装与否，
            // START_RESIDENT 的白名单不接受这一位，发过去会被判 INVALID_REQUEST。
            // 这里刻意不按 command 过滤，让发错命令响亮地失败，而不是被悄悄
            // 丢掉后让调用方以为自己换了后端。
            // 与 enableLocalEpt、enableVmFunc 互斥，驱动在任何分配之前就拒绝。
            bool enableEptpSwitch = false,
            // soakMilliseconds：仅 KSWORD_ARK_HVM_CONTROL_SOAK 读取，
            // 表示常驻保持时长；驱动侧会把它夹到协议规定的上下界之间。
            unsigned long soakMilliseconds = 0,
            bool hideHypervisor = false,
            bool enableNestedSvm = false) const;
        HvmEptRuleResult controlHvmEptRule(
            unsigned long operation,
            unsigned long expectedGeneration,
            unsigned long ruleId,
            unsigned long deniedAccess,
            std::uint64_t physicalAddress,
            std::uint64_t pageCount,
            bool log,
            bool allowOnce,
            bool uiConfirmed,
            // enforce：持久拒绝（命中注入 #PF 并继续常驻），与 allowOnce 互斥；
            // 驱动侧在存储规则时会丢弃同时给出的 allowOnce。
            bool enforce = false) const;

        // HvmEptWatchRequest：一次 R-1 首次访问归因（Memory Watch）操作。
        //
        // 与 controlHvmEptRule 分开而不是再加六个形参：watch 用的是同一条
        // IOCTL 和同一张规则表（处置语义是新增的 WATCH_ONCE 标志），但它的输入
        // 是另一组——用户请求的地址与长度、地址种类——而那三项对其余处置一律
        // 无意义。挤进同一个十参数函数里，每个调用点都要为自己用不到的参数写
        // 一串零，而"哪个零是哪一项"正是最容易写错又最难看出来的地方。
        struct HvmEptWatchRequest
        {
            // KSWORD_ARK_HVM_EPT_RULE_ADD / _REARM / _REMOVE / _WATCH_QUERY。
            unsigned long operation = 0;
            unsigned long expectedGeneration = 0;
            // REARM / REMOVE 用；ADD 时由驱动分配并回填。
            unsigned long watchId = 0;
            // 用户勾选的访问类型，未经架构归一化。
            unsigned long requestedAccess = 0;
            // KSWORD_ARK_HVM_WATCH_ADDRESS_*，仅作回显。
            unsigned long addressKind = 0;
            // 实际监视的 4 KiB 物理页，必须页对齐。
            std::uint64_t physicalPage = 0;
            // 用户真正关心的那一段，用来判断命中是否落在范围内。
            std::uint64_t requestedAddress = 0;
            std::uint64_t requestedLength = 0;
        };

        // controlHvmEptWatch：执行一次 watch 操作。
        // 查询不需要确认令牌；其余操作一律带上，与规则路径同一道门。
        HvmEptRuleResult controlHvmEptWatch(
            const HvmEptWatchRequest& request) const;
        // controlHvmCrPolicy：配置、清除或查询控制寄存器策略。
        // 掩码与 CR3/DR 拦截开关都在建 VMCS 时消费，所以必须在常驻启动前设置。
        HvmCrPolicyResult controlHvmCrPolicy(
            unsigned long operation,
            std::uint64_t cr0PinnedMask,
            std::uint64_t cr4PinnedMask,
            bool trackCr3,
            bool interceptDr,
            bool log,
            bool uiConfirmed) const;
        // controlHvmMsrPolicy：安装、移除或查询 MSR 策略。
        // - action 为 LOG 时不能带写方向，驱动会拒绝（root 里重放 WRMSR 无退路）；
        // - 只有 bitmap 覆盖的两段索引可以设策略。
        HvmMsrPolicyResult controlHvmMsrPolicy(
            unsigned long operation,
            unsigned long policyId,
            unsigned long msrIndex,
            unsigned long access,
            unsigned long action,
            std::uint64_t fakeValue,
            bool uiConfirmed) const;
        // controlHvmDomain：创建、限制、重置或查询 EPT 执行域。
        // - 域发布在 EPTP list 里，guest 用一条 VMFUNC 即可切过去，而 VMFUNC
        //   不做 CPL 检查——任何 ring 3 线程都能切。所以这个接口只提供「减权限」
        //   一个方向：域出生时与默认视图完全一致，之后只能被拿掉权限；
        // - RESTRICT 的 deniedAccess 用 EPT_ACCESS 位；拿掉读权限需要处理器支持
        //   execute-only 翻译，否则驱动拒绝；
        // - 常驻期间不能改域：正在跑的 VCPU 可能就在这些表里。
        HvmDomainResult controlHvmDomain(
            unsigned long operation,
            unsigned long domainIndex,
            unsigned long expectedGeneration,
            std::uint64_t physicalAddress,
            std::uint64_t byteCount,
            unsigned long deniedAccess,
            bool uiConfirmed) const;
        // controlHvmView：安装、移除或查询 EPT 分离视图。
        // - shadow 只在 ADD 且未指定 seed 标志时使用，必须是整页；
        // - 视图与 EPT 规则不能覆盖同一页，驱动会拒绝冲突安装。
        HvmViewResult controlHvmView(
            unsigned long operation,
            unsigned long kind,
            unsigned long viewId,
            unsigned long expectedGeneration,
            std::uint64_t physicalAddress,
            const unsigned char* shadow,
            bool seedFromTarget,
            bool seedZero,
            bool log,
            bool uiConfirmed) const;
        // controlHvmProcess：R-1 层的进程处置——在目标地址空间里拒绝执行。
        // - 冻结注 #PF、结束注 #UD；冻结可逆，结束不可逆；
        // - guestLinearAddress 指定"要拒绝执行的那一页"，不能为 0：驱动不猜
        //   哪一页代表这个进程，猜错就是拒绝落在一页永不执行的地址上，而那从
        //   外面看和成功完全一样；
        // - 前提三条：CR3 追踪已开、EPTP 切换后端已武装、**安装时常驻停着**。
        //   撤销不受最后一条限制（它只改记录里的一个字段）。
        HvmProcessResult controlHvmProcess(
            unsigned long operation,
            unsigned long processId,
            std::uint64_t guestLinearAddress,
            bool uiConfirmed) const;
        // resolveHvmDirectoryBase：把一个观测到的 CR3 归到一个 PID 上。
        // - 唯一的来源是内存监视命中现场里的 guestCr3，界面靠它把"哪个地址
        //   空间"翻译成"哪个进程"；
        // - 判据是驱动 attach 进去读回来的那个寄存器值，用户态问不出来，所以
        //   这件事只能在 R0 做；
        // - 结果必然是 best-effort：PID 会被回收、地址空间会在命中与查询之间
        //   消失、内核工作线程借别人的地址空间跑、KVA Shadow 下用户态与内核态
        //   用的不是同一个 CR3。响应里的 resolvedScannedProcesses 把"扫过都不是
        //   它"与"一个都没扫成"分开，界面必须照着这两种分别措辞。
        HvmProcessResult resolveHvmDirectoryBase(
            std::uint64_t directoryBase) const;
        // controlHvmInject：R-1 层的进程注入——分离视图 + 线程劫持。
        // - 与 R0 注入（ZwAllocateVirtualMemory + ZwCreateThreadEx）是两条不同的
        //   通路：这一条一个内核 API 都不调，目标里也不会多出线程或内存区域；
        // - guestLinearAddress 必填，且要指向一个**会被执行到**的地址。驱动从
        //   它所在的页开始往前找空隙，找不到就报 NO_CAVE；
        // - loadLibraryAddress 只有 DLL 类型用。同一次启动内 kernel32 对所有进程
        //   同基址，所以本进程解析出来的值对目标同样成立；
        // - 载荷跑在一个被借用的线程上，必须位置无关、可重入、短。
        HvmInjectResult controlHvmInject(
            unsigned long operation,
            unsigned long processId,
            unsigned long injectType,
            std::uint64_t guestLinearAddress,
            std::uint64_t loadLibraryAddress,
            const unsigned char* payload,
            unsigned long payloadBytes,
            bool uiConfirmed) const;
        // hvmPlatform：只读平台标定（CR4.CET / IA32_S_CET / IA32_U_CET /
        // FS/GS/KERNEL_GS base / EFER / CPUID.(7,0)）。
        //
        // 驱动侧一直有这个 IOCTL，客户端一直没有对应函数 —— 于是这三个量
        // （CET、KVA shadow、GS base）在 GUI 里完全不可见，而它们各自都能
        // **独立否决**「退虚拟化返回用户态」这条路。
        //
        // 零风险：不进 VMX、不分配、不加锁，任何生命周期状态下都能调。
        // 判读一律先看 response.validMask，八位不全就是没标定完。
        HvmPlatformResult hvmPlatform() const;
        // hvmMemory：执行一次 R-1 内存操作（物理/虚拟读写、翻译、窗口查询）。
        // - payload 只在写操作时使用，长度必须与 length 一致；
        // - processId 非零时按该进程的页表解析，directoryBase 被忽略。驱动内部
        //   attach 进程读 CR3，从不把 CR3 回传——那等于直接把页表遍历的能力交给
        //   用户态；
        // - processId 为 0 且 directoryBase 为 0 时按当前进程页表解析；
        // - requireWindow 为 true 时拒绝回退到 MmCopyMemory 路径；
        // - processId 与 existingHandle 都加在参数表末尾并带默认值：中间插参数
        //   会让既有调用点静默错位（unsigned long 能隐式转成 bool）。
        HvmMemoryResult hvmMemory(
            unsigned long operation,
            std::uint64_t address,
            std::uint64_t directoryBase,
            unsigned long length,
            const unsigned char* payload,
            bool requireWindow,
            bool uiConfirmed,
            unsigned long processId = 0UL,
            DriverHandle* existingHandle = nullptr) const;
        // querySlatIommuAudit：只读采集 EPT/NPT 交叉视图、DMAR/IVRS
        // 与公开 IOMMU 接口证据；includeMmio 仅增加只读寄存器采样。
        SlatIommuAuditResult querySlatIommuAudit(bool includeMmio) const;
        // querySystemTime/controlSystemTime：
        // - 查询或控制全系统性能计数器的连续倍率映射；
        // - UI 只传命令、倍率、计时后端、解析模式、期望代次与确认状态，不直接访问设备。
        SystemTimeQueryResult querySystemTime() const;
        SystemTimeControlResult controlSystemTime(
            unsigned long command,
            unsigned long factor,
            unsigned long backend,
            unsigned long resolutionMode,
            unsigned long expectedGeneration,
            bool uiConfirmed) const;
        HvmEventResult queryHvmEvents(
            std::uint64_t afterSequence = 0,
            unsigned long maxRows = KSWORD_ARK_HVM_MAX_EVENT_ROWS,
            bool clear = false) const;
        // queryCpuHardwareSnapshot：
        // - 输入：无；R0 只执行 CPUID 与处理器数量查询。
        // - 处理：封装 IOCTL_KSWORD_ARK_QUERY_CPU_HARDWARE，解析 vendor/brand/family/model/feature mask。
        // - 返回：CpuHardwareSnapshotResult；旧驱动未注册 IOCTL 时 unsupported=true。
        CpuHardwareSnapshotResult queryCpuHardwareSnapshot() const;
        // queryPhysicalMemoryLayout：
        // - 输入：无；R0 只读取 MmGetPhysicalMemoryRanges 聚合结果。
        // - 处理：封装 IOCTL_KSWORD_ARK_QUERY_PHYSICAL_MEMORY_LAYOUT，解析物理内存范围统计。
        // - 返回：PhysicalMemoryLayoutResult；不返回任何内存内容。
        PhysicalMemoryLayoutResult queryPhysicalMemoryLayout() const;
        DriverForceUnloadResult forceUnloadDriver(const std::wstring& driverName, unsigned long flags = 0UL, unsigned long timeoutMilliseconds = 3000UL) const;
        DriverForceUnloadResult forceUnloadDriverByModuleBase(std::uint64_t moduleBase, const std::wstring& fallbackDriverName = std::wstring(), unsigned long flags = 0UL, unsigned long timeoutMilliseconds = 3000UL) const;
        // controlDriverCommunication：
        // - 输入：精确模块基址、canonical 名称、证据扫描返回的 DriverObject 地址和 action；
        // - 处理：统一封装独立通信控制 IOCTL，Dock UI 不直接访问 KswordARK 设备；
        // - 返回：状态、MajorFunction 掩码、冲突信息和 canonical DriverObject 名称。
        DriverCommunicationControlResult controlDriverCommunication(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long action,
            std::uint64_t expectedDriverObjectAddress = 0U) const;
        DriverCommunicationControlResult queryDriverCommunication(
            std::uint64_t moduleBase,
            const std::wstring& displayName = std::wstring()) const;
        DriverCommunicationControlResult blindDriverCommunication(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            std::uint64_t expectedDriverObjectAddress) const;
        DriverCommunicationControlResult restoreDriverCommunication(
            std::uint64_t moduleBase,
            const std::wstring& displayName = std::wstring()) const;
        // 通用 MajorFunction 编辑只封装身份/CAS 协议，不施加目标或地址策略。
        DriverDispatchControlResult controlDriverDispatch(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long action,
            unsigned long majorFunction,
            std::uint64_t expectedDriverObjectAddress = 0U,
            std::uint64_t expectedCurrentDispatchAddress = 0U,
            std::uint64_t desiredDispatchAddress = 0U,
            std::uint32_t expectedGeneration = 0U,
            bool uiConfirmed = false) const;
        DriverDispatchControlResult queryDriverDispatch(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long majorFunction,
            std::uint64_t expectedDriverObjectAddress = 0U) const;
        DriverDispatchControlResult applyDriverDispatch(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long majorFunction,
            std::uint64_t expectedDriverObjectAddress,
            std::uint64_t expectedCurrentDispatchAddress,
            std::uint64_t desiredDispatchAddress,
            std::uint32_t expectedGeneration) const;
        DriverDispatchControlResult restoreDriverDispatch(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long majorFunction,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration) const;
        DriverDispatchControlResult abandonDriverDispatch(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long majorFunction,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration) const;
        // Driver image 控制只传输显式身份、期望快照和用户确认；不限制驱动类别或地址值。
        DriverImageControlResult controlDriverImage(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long action,
            unsigned long fieldMask,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration,
            const DriverImageValues& expectedValues,
            const DriverImageValues& desiredValues,
            std::uint64_t expectedLinkFlink = 0U,
            std::uint64_t expectedLinkBlink = 0U,
            bool restoreLink = false,
            bool uiConfirmed = false) const;
        // queryDriverImage：获取五个字段、加载器链、记录归属和冲突的同锁快照。
        DriverImageControlResult queryDriverImage(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            std::uint64_t expectedDriverObjectAddress = 0U) const;
        // applyDriverImageFields：按 fieldMask 对期望值执行原子 CAS 批量修改。
        DriverImageControlResult applyDriverImageFields(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long fieldMask,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration,
            const DriverImageValues& expectedValues,
            const DriverImageValues& desiredValues) const;
        // hideDriverImage：仅在 Flink/Blink 精确匹配时从 PsLoadedModuleList 摘链。
        DriverImageControlResult hideDriverImage(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration,
            std::uint64_t expectedLinkFlink,
            std::uint64_t expectedLinkBlink) const;
        // restoreDriverImage：恢复所选字段，并可按原邻居或当前尾部重新插入加载链。
        DriverImageControlResult restoreDriverImage(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            unsigned long fieldMask,
            bool restoreLink,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration) const;
        // abandonDriverImage：保持所有当前危险值/链状态，仅永久丢弃恢复记录。
        DriverImageControlResult abandonDriverImage(
            std::uint64_t moduleBase,
            const std::wstring& canonicalDriverName,
            std::uint64_t expectedDriverObjectAddress,
            std::uint32_t expectedGeneration) const;
        // prepareMutation / commitMutation / rollbackMutation / queryMutationAudit：
        // - 输入：受控 transaction 参数或只读 audit 查询参数。
        // - 处理：仅在 ArkDriverClient 内封装 mutation IOCTL；Dock UI 不直接调用 DeviceIoControl。
        // - 返回：固定响应或 audit rows；UI 只能展示 dry-run/audit/rollback，不暴露任意写按钮。
        MutationResponseResult prepareMutation(const MutationPrepareInput& input) const;
        MutationResponseResult commitMutation(std::uint64_t transactionId, unsigned long flags = KSWORD_ARK_MUTATION_FLAG_DRY_RUN) const;
        MutationResponseResult rollbackMutation(std::uint64_t transactionId, unsigned long flags = KSWORD_ARK_MUTATION_FLAG_DRY_RUN) const;
        MutationAuditResult queryMutationAudit(unsigned long flags = 0, unsigned long maxEntries = KSWORD_ARK_MUTATION_AUDIT_RING_CAPACITY, std::uint64_t startSequence = 0) const;
        IoResult setCallbackRules(const void* blobBytes, unsigned long blobSize) const;
        AsyncIoResult waitCallbackEventAsync(
            DriverHandle& handle,
            KSWORD_ARK_CALLBACK_WAIT_REQUEST& request,
            KSWORD_ARK_CALLBACK_EVENT_PACKET& eventPacket,
            OVERLAPPED* overlapped) const;
        CallbackRuntimeResult queryCallbackRuntimeState() const;
        IoResult setMinifilterBypassPids(const std::vector<std::uint32_t>& processIds) const;
        MinifilterBypassPidResult queryMinifilterBypassPids() const;
        // 基于对象管理器句柄回调的进程保护：配置是一次性全量替换，
        // 未出现在 rules 里的进程立即失去保护。
        IoResult setProcessProtectConfig(
            unsigned long globalFlags,
            const std::vector<KSWORD_ARK_PROCESS_PROTECT_RULE>& rules,
            const std::vector<KSWORD_ARK_PROCESS_PROTECT_TRUSTED>& trustedEntries,
            unsigned long scanIntervalMs = KSWORD_ARK_PROCESS_PROTECT_SCAN_INTERVAL_DEFAULT_MS) const;
        ProcessProtectStateResult queryProcessProtectState() const;
        // 剪贴板访问策略：同样是一次性全量替换。驱动只存表、不判定拦截，
        // 真正的拦截发生在被注入目标进程的用户态 Agent DLL 里。
        IoResult setClipboardPolicy(
            unsigned long globalFlags,
            const std::vector<KSWORD_ARK_CLIPBOARD_POLICY_RULE>& rules) const;
        ClipboardPolicyStateResult queryClipboardPolicyState() const;
        IoResult answerCallbackEvent(const KSWORD_ARK_CALLBACK_ANSWER_REQUEST& request) const;
        IoResult cancelAllPendingCallbackDecisions() const;
        CallbackRemoveResult removeExternalCallback(const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_REQUEST& request) const;
        CallbackRemoveExResult removeExternalCallbackEx(const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST& request) const;
        bool supportsExternalCallbackExperimentalUnlink() const;
        CallbackEnumResult enumerateCallbacks(unsigned long flags = KSWORD_ARK_ENUM_CALLBACK_FLAG_INCLUDE_ALL) const;
        KeyboardHotkeyEnumResult enumerateKeyboardHotkeys(std::uint32_t processId = 0, unsigned long flags = KSWORD_ARK_KEYBOARD_ENUM_FLAG_INCLUDE_SYSTEM | KSWORD_ARK_KEYBOARD_ENUM_FLAG_INCLUDE_DIAGNOSTICS, unsigned long maxEntries = 2048UL) const;
        KeyboardHotkeyMutationResult mutateKeyboardHotkey(
            const KSWORD_ARK_KEYBOARD_HOTKEY_ENTRY& entry,
            unsigned long operation,
            unsigned long newModifiers = 0UL,
            unsigned long newVirtualKey = 0UL) const;

        KeyboardHookEnumResult enumerateKeyboardHooks(std::uint32_t processId = 0, unsigned long flags = KSWORD_ARK_KEYBOARD_ENUM_FLAG_INCLUDE_THREAD_HOOKS | KSWORD_ARK_KEYBOARD_ENUM_FLAG_INCLUDE_GLOBAL_HOOKS | KSWORD_ARK_KEYBOARD_ENUM_FLAG_INCLUDE_DIAGNOSTICS, unsigned long maxEntries = 2048UL) const;
        DriverCapabilitiesQueryResult queryDriverCapabilities() const;
        DynDataStatusResult queryDynDataStatus() const;
        DynDataFieldsResult queryDynDataFields() const;
        DynDataCapabilitiesResult queryDynDataCapabilities() const;
        DynDataProfileApplyResult applyDynDataProfile(const DynDataProfileApplyInput& profile) const;
        DynDataProfileApplyExResult applyDynDataProfileEx(const DynDataProfileApplyExInput& profile) const;
        // applyDynDataProfileV4 / queryDynDataV4*：
        // - 输入：PDB extractor 生成的 v4 profile 或只读查询预算；
        // - 处理：封装 DynData v4 IOCTL，验证固定/变长响应头；
        // - 返回：R3 友好结果；unsupported=true 表示旧驱动未注册 v4 IOCTL。
        DynDataV4ApplyResult applyDynDataProfileV4(const DynDataV4ApplyInput& profile) const;
        DynDataV4ModulesResult queryDynDataV4Modules(unsigned long maxRows = KSW_DYN_V4_MAX_MODULES) const;
        DynDataV4CapabilityGroupsResult queryDynDataV4CapabilityGroups(unsigned long maxRows = KSW_DYN_V4_MAX_MODULES * KSW_DYN_V4_MAX_CAPABILITY_GROUPS_PER_MODULE) const;
        DynDataV4MissingItemsResult queryDynDataV4MissingItems(unsigned long maxRows = KSW_DYN_V4_MAX_MISSING_SUMMARY) const;
        DynDataV4ItemsResult queryDynDataV4Items(unsigned long maxRows = KSW_DYN_V4_MAX_MODULES * KSW_DYN_V4_MAX_ITEMS_PER_MODULE) const;
        // queryNetwork*：
        // - 输入：只读网络审计 flags 和最大行数；
        // - 处理：封装 TCP/UDP/WFP/NDIS PDB-backed 审计 IOCTL；
        // - 返回：变长审计行；不执行断连、禁用、detach 或规则修改。
        NetworkEndpointAuditResult queryNetworkTcpEndpoints(unsigned long flags = KSWORD_ARK_NETWORK_AUDIT_QUERY_FLAG_INCLUDE_ALL, unsigned long maxRows = KSWORD_ARK_NETWORK_AUDIT_MAX_REQUESTED_ROWS) const;
        NetworkEndpointAuditResult queryNetworkUdpEndpoints(unsigned long flags = KSWORD_ARK_NETWORK_AUDIT_QUERY_FLAG_INCLUDE_ALL, unsigned long maxRows = KSWORD_ARK_NETWORK_AUDIT_MAX_REQUESTED_ROWS) const;
        NetworkWfpInventoryResult queryNetworkWfpInventory(unsigned long flags = KSWORD_ARK_NETWORK_AUDIT_QUERY_FLAG_INCLUDE_ALL, unsigned long maxRows = KSWORD_ARK_NETWORK_AUDIT_MAX_REQUESTED_ROWS) const;
        NetworkWfpEventResult queryNetworkWfpEvents(std::uint64_t afterSequence, unsigned long maxRows = KSWORD_ARK_NETWORK_WFP_EVENT_DEFAULT_REQUESTED_ROWS) const;
        NetworkTrafficCaptureControlResult controlNetworkTrafficCapture(bool enabled) const;
        NetworkTrafficPacketResult queryNetworkTrafficPackets(std::uint64_t afterSequence, unsigned long maxRows = KSWORD_ARK_NETWORK_TRAFFIC_DEFAULT_REQUESTED_ROWS) const;
        NetworkNdisChainResult queryNetworkNdisChain(unsigned long flags = KSWORD_ARK_NETWORK_AUDIT_QUERY_FLAG_INCLUDE_ALL, unsigned long maxRows = KSWORD_ARK_NETWORK_AUDIT_MAX_REQUESTED_ROWS) const;
        // File/filter/storage audit wrappers：
        // - 输入：只读 flags、预算和可选卷路径；
        // - 处理：封装 Minifilter/Storage/BitLocker/MountMgr/Filesystem integrity IOCTL；
        // - 返回：协议行数组；BitLocker wrapper 不返回密钥材料。
        MinifilterInventoryResult queryMinifilterInventory(unsigned long flags = KSWORD_ARK_MINIFILTER_INVENTORY_FLAG_INCLUDE_ALL, unsigned long maxRows = 256UL) const;
        StorageVolumeStackAuditResult queryVolumeStackAudit(const std::wstring& volumePath = std::wstring(), unsigned long flags = KSWORD_ARK_STORAGE_AUDIT_FLAG_INCLUDE_DEFAULT, unsigned long maxRows = KSWORD_ARK_STORAGE_DEFAULT_MAX_ROWS, unsigned long maxDepth = KSWORD_ARK_STORAGE_DEFAULT_STACK_DEPTH) const;
        StorageBitlockerFveAuditResult queryBitlockerFveAudit(const std::wstring& volumePath = std::wstring(), unsigned long flags = KSWORD_ARK_STORAGE_AUDIT_FLAG_INCLUDE_DEFAULT, unsigned long maxRows = KSWORD_ARK_STORAGE_DEFAULT_MAX_ROWS, unsigned long maxDepth = KSWORD_ARK_STORAGE_DEFAULT_STACK_DEPTH) const;
        StorageMountMgrMappingAuditResult queryMountMgrMappingAudit(const std::wstring& volumePath = std::wstring(), unsigned long flags = KSWORD_ARK_STORAGE_AUDIT_FLAG_INCLUDE_DEFAULT, unsigned long maxRows = KSWORD_ARK_STORAGE_DEFAULT_MAX_ROWS, unsigned long maxDepth = KSWORD_ARK_STORAGE_DEFAULT_STACK_DEPTH) const;
        StorageFilesystemIntegrityAuditResult queryFilesystemIntegrityAudit(const std::wstring& volumePath = std::wstring(), unsigned long flags = KSWORD_ARK_STORAGE_AUDIT_FLAG_INCLUDE_DEFAULT, unsigned long maxRows = KSWORD_ARK_STORAGE_DEFAULT_MAX_ROWS, unsigned long maxDepth = KSWORD_ARK_STORAGE_DEFAULT_STACK_DEPTH) const;
        // query/read/writeRawDisk：
        // - 输入：物理磁盘号、显式后端、对齐偏移/长度和安全确认标志；
        // - 处理：只在 ArkDriverClient 内封装三层磁盘 IOCTL，不在 Dock 中直接访问控制设备；
        // - 返回：R0 能力、读取字节或安全策略审计后的写入结果。
        RawDiskBackendResult queryRawDiskBackend(
            unsigned long diskNumber,
            unsigned long requestedBackend = 0UL,
            unsigned long flags = 0UL) const;
        RawDiskReadResult readRawDisk(
            unsigned long diskNumber,
            unsigned long backend,
            std::uint64_t offset,
            unsigned long length,
            unsigned long flags = 0UL) const;
        // 捕获读不自行回退旧版本；GUID改变必须报告来源改变，不能冒充同源数据。
        RawDiskReadResult readCapturedRawDisk(unsigned long diskNumber, unsigned long backend,
            std::uint64_t offset, unsigned long length, const std::array<std::uint8_t, 16>& nativeGuid,
            unsigned long flags = 0UL) const;
        RawDiskWriteResult writeRawDisk(
            unsigned long diskNumber,
            unsigned long backend,
            std::uint64_t offset,
            const std::vector<std::uint8_t>& bytes,
            unsigned long flags) const;
        // 捕获写：设备 GUID 与原字节由驱动在同一已打开对象上复核，失败绝不降级 V1。
        RawDiskWriteResult writeCapturedRawDisk(
            unsigned long diskNumber,
            unsigned long backend,
            std::uint64_t offset,
            const std::vector<std::uint8_t>& original,
            const std::vector<std::uint8_t>& bytes,
            const std::array<std::uint8_t, 16>& nativeGuid,
            unsigned long flags) const;
        // Security audit wrappers：
        // - 输入：只读 flags 或行预算；
        // - 处理：封装 Security/CI/VBS/Hyper-V/AppControl IOCTL；
        // - 返回：固定或变长结果，不修改任何安全策略。
        SecurityStatusAuditResult querySecurityStatus(unsigned long flags = 0UL) const;
        DriverTrustViewAuditResult queryDriverTrustView(unsigned long flags = KSWORD_ARK_DRIVER_TRUST_QUERY_FLAG_DEFAULT, unsigned long maxEntries = KSWORD_ARK_SECURITY_AUDIT_DEFAULT_DRIVER_ROWS) const;
        HyperVSummaryAuditResult queryHyperVSummary() const;
        AppControlStatusAuditResult queryAppControlStatus() const;
        // Win32K GUI audit wrappers：
        // - 输入：session/pid/tid 过滤和最大行数；
        // - 处理：封装 win32k PDB 只读快照 IOCTL；
        // - 返回：窗口、GUI 线程、hotkey、hook 诊断行；不安装或移除 hook。
        Win32kProfileStatusResult queryWin32kProfileStatus(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kWindowsResult queryWin32kWindows(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kGuiThreadsResult queryWin32kGuiThreads(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kHotkeysPdbResult queryWin32kHotkeysPdb(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kHooksPdbResult queryWin32kHooksPdb(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_MESSAGE_HOOK_DEFAULT_MAX_ENTRIES) const;
        Win32kTimersResult queryWin32kTimers(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kEventHooksResult queryWin32kEventHooks(unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_ALL, unsigned long sessionId = 0UL, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long maxEntries = KSWORD_ARK_WIN32K_DEFAULT_MAX_ENTRIES) const;
        Win32kWindowRuntimeDetailResult queryWin32kWindowDetail(std::uint64_t hwnd, unsigned long processId = 0UL, unsigned long threadId = 0UL, unsigned long flags = KSWORD_ARK_WIN32K_QUERY_FLAG_INCLUDE_DIAGNOSTICS) const;
        // Device/kernel-object audit wrappers：
        // - 输入：只读 profile、目标名或 CID/IPC 参数；
        // - 处理：封装 DeviceAudit、CID、KernelObjectSummary、IPCSummary IOCTL；
        // - 返回：诊断行或固定摘要，不执行 DKOM/卸载/解绑。
        DeviceAuditResult queryDeviceStackAudit(const std::wstring& targetName = std::wstring(), unsigned long maxRows = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ROWS, unsigned long maxAttachedDepth = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ATTACHED_DEPTH) const;
        DeviceAuditResult queryInputStackAudit(const std::wstring& targetName = std::wstring(), unsigned long maxRows = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ROWS, unsigned long maxAttachedDepth = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ATTACHED_DEPTH) const;
        DeviceAuditResult queryUsbTopologyAudit(const std::wstring& targetName = std::wstring(), unsigned long maxRows = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ROWS, unsigned long maxAttachedDepth = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ATTACHED_DEPTH) const;
        DeviceAuditResult queryGpuDisplayWatchdogAudit(const std::wstring& targetName = std::wstring(), unsigned long maxRows = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ROWS, unsigned long maxAttachedDepth = KSWORD_ARK_DEVICE_AUDIT_DEFAULT_MAX_ATTACHED_DEPTH) const;
        // queryPlatformAudit：
        // - 输入：HAL/WDF scope 和最大行数；
        // - 处理：只通过受控 IOCTL 获取结构签名与模块边界验证后的证据；
        // - 返回：未知系统布局显式 unsupported/partial，不尝试裸偏移扫描。
        PlatformAuditResult queryPlatformAudit(unsigned long scopeMask = KSWORD_ARK_PLATFORM_AUDIT_SCOPE_ALL, unsigned long maxRows = KSWORD_ARK_PLATFORM_DEFAULT_MAX_ROWS) const;
        // editPlatformAuditEntry：
        // - 输入：查询快照中的 scope/index/table/current 与新的非零函数地址；
        //   scope 只接受四个 HAL 子表与 WDF_FUNCTIONS，WDF_CALLBACKS 无可写槽；
        // - 处理：只通过 FILE_WRITE_ACCESS 控制协议请求 R0 重新定位并原子替换；
        // - 返回：表/槽/前值/当前值证据；不暴露任意内核地址写入。
        PlatformAuditControlResult editPlatformAuditEntry(unsigned long scope, unsigned long entryIndex, std::uint64_t tableAddress, std::uint64_t expectedValue, std::uint64_t newValue, bool uiConfirmed) const;
        // queryI8042Audit：
        // - 输入：最大行预算；
        // - 处理：通过专用只读 IOCTL 获取精确版本描述符验证后的键鼠端点；
        // - 返回：未知 i8042prt 映像显式 unsupported，不回退到 CallbackEnum。
        I8042AuditResult queryI8042Audit(unsigned long maxRows = KSWORD_ARK_I8042_DEFAULT_MAX_ROWS) const;
        // queryHwidDispatchState / controlHwidDispatch：
        // - 输入：无输入查询或完整 HWID Dispatch 控制包；
        // - 处理：只通过 ArkDriverClient 访问新增 IOCTL，Dock 不直接 DeviceIoControl；
        // - 返回：HwidDispatchResult，保留 R0 原始状态和 unsupported 标记。
        HwidDispatchResult queryHwidDispatchState() const;
        HwidDispatchResult controlHwidDispatch(const KSWORD_ARK_HWID_DISPATCH_CONTROL_REQUEST& request) const;
        // queryCpuPowerState / controlCpuPower：
        // - 查询 Intel RAPL/HWP/Turbo 白名单能力，或提交带 expected snapshot 的结构化控制包；
        // - Dock 不直接打开设备，也不暴露任意 MSR 写入入口。
        CpuPowerResult queryCpuPowerState() const;
        CpuPowerResult controlCpuPower(const KSWORD_ARK_CPU_POWER_CONTROL_REQUEST& request) const;
        CidTableAuditResult enumCidTable(unsigned long flags = KSWORD_ARK_CID_ENUM_FLAG_INCLUDE_ALL, unsigned long maxEntries = 4096UL, unsigned long maxVisitCount = 65536UL, unsigned long startCid = 0UL, unsigned long endCid = 0UL) const;
        ObjectTypeTableAuditResult enumObjectTypeTable(unsigned long flags = KSWORD_ARK_OBJECT_TYPE_TABLE_FLAG_INCLUDE_ALL, unsigned long maxEntries = KSWORD_ARK_OBJECT_TYPE_TABLE_MAX_SLOTS, unsigned long startIndex = 0UL) const;
        // enumObjectTypeProcedures：
        // - 输入：flags（协议暂未定义查询位，传 0）、startIndex（续读起点：上一页响应的 nextIndex，
        //   是 \ObjectTypes 命名空间的枚举序号，不经过 ObTypeIndexTable）、
        //   maxEntries（每页最多多少个类型，0 = 用驱动默认上限）；
        // - 处理：单个类型的八行永远同页返回；内部按 nextIndex 翻页取完，设页数上限防驱动异常死循环；
        // - 返回：ObjectTypeProceduresResult，layoutState 不是 VALIDATED 时行仅供参考，truncated 标明是否被截断。
        ObjectTypeProceduresResult enumObjectTypeProcedures(unsigned long flags = 0UL, unsigned long startIndex = 0UL, unsigned long maxEntries = 0UL) const;
        KernelObjectSummaryAuditResult queryKernelObjectSummary(unsigned long targetKind, unsigned long cidValue = 0UL, std::uint64_t expectedObjectAddress = 0ULL, unsigned long flags = KSWORD_ARK_OBJECT_SUMMARY_FLAG_INCLUDE_ALL) const;
        IpcSummaryAuditResult queryIpcSummary(unsigned long processId = 0UL, std::uint64_t handleValue = 0ULL, unsigned long flags = KSWORD_ARK_IPC_QUERY_FLAG_INCLUDE_ALL, unsigned long maxEntries = 64UL) const;
    };
}
