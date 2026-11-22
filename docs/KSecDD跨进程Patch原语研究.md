# KSecDD 直达跨进程内存 Patch：原语可行性核对

状态：**源码、公开资料与本机 `ksecdd.sys` 静态分析；没有执行 KSecDD IOCTL、写入目标进程、加载驱动或进行 VM 实测。** 本文讨论的是首版“仅 KSecDD、通用目标进程 VA Patch”的前置原语，不将后续写入宽度设为理论上限。

## 结论

当前 KSword 的 KExecDD/KExecDDPlus 实现**尚不能作为通用跨进程 VA 写入后端**。它已实现的 `SET_FUNCTION_RETURN` 写入路径，通过 `mov dword ptr [rcx], edx; ret` 修改一个指定内核地址的 4 字节。本机 `ksecdd.sys` 静态分析还发现内置的 `COPY_VM` 跨进程复制入口，但它在复制前要求目标进程及完整目标范围已登记在 `KsecValidVm`；全部三个观察到的登记调用路径只登记新分配的受保护进程区域或当前调用进程的区域。因而**内置 CopyVm 也不是任意目标进程、任意已有 VA 的通用 Patch**。这都是已检查实现的能力边界，不是 KSecDD 将来无法承载更宽写入的证明。[本仓协议](../shared/driver/KsecDdProtocol.h#L1-L110)、[执行接口](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdExecutor.h#L8-L27)、[原始 KExecDD PoC](https://github.com/floesen/KExecDD/blob/main/dllmain.c)；本机二进制静态证据见下节。

“找到更宽的写 gadget”也不足以单独解决跨进程问题。Windows 每个进程有自己的用户态虚拟地址空间；KExecDD 在 LSASS 内发送请求，Plus 在 Silo 子进程内发送请求，而这两个调用上下文并不是任意目标进程。把目标的用户 VA 直接交给当前 `mov [rcx], edx`，没有证据表明会映射到目标进程的同一个页面。[Microsoft 虚拟地址空间说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces)、[本仓 LSASS 路径](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdExecutor.cpp#L864-L1068)、[本仓 Silo 路径](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdSiloPath.cpp#L1424-L1460)。

## 本机 `ksecdd.sys` 静态核对（仅 10.0.26100.9711）

- 样本：本机 `C:\Windows\System32\drivers\ksecdd.sys`，文件版本 `10.0.26100.9711`，SHA-256 `C55837AB2FA9A40B40A34B646C2291D1483CFDD8A0796453F771F526277E4177`；`Get-FileHash -Algorithm SHA256` 与文件 VersionInfo 已在本轮读回。IDA 从相同哈希的工作区临时副本分析，会话名 `ksecdd-26100-9711-crossprocess`；分析后已关闭会话并清理临时副本。下面地址是该映像的 VA（映像基址 `0x180000000`），**不得迁移到别的 build**。
- IDA `decompile(0x18000335e)`：`KsecFastIoDeviceControl` 将 `3735663`（`0x39006F`）且输入长度**恰好 16** 的请求交给 `KsecIoctlHandleFunctionReturn`；同一 switch 将 `3735636`（`0x390054`）交给 `KsecIoctlCopyVm`。两组十进制/十六进制对应关系已用 IDA `int_convert` 复核。此处是静态路由，不证明任何实机调用成功。
- IDA `decompile(0x1800046a0)` 与 `decompile(0x18002a040)`：`KsecIoctlHandleFunctionReturn` 调用 `CallInProgressCompleted(request, request, 16)`；后者调用请求内的函数指针时，以 `[functionReturn+8]` 作第 1 参数、`uint32(request+8)` 作第 2 参数、请求指针作第 3 参数、输入长度 16 作第 4 参数、`[functionReturn+16]` 作第 5 参数。按 [x64 调用约定](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)，这对应 RCX、EDX、R8、R9D 和栈上第 5 参数。**R8/R9 不是任意自由寄存器输入**；第 5 参数还读取了本仓仅声明为 16 字节的 `FunctionReturn` 结构之外的内存，不能把它当作已验证、可依赖的扩展 ABI。
- IDA `decompile(0x180003a30)`：`KsecIoctlCopyVm` 接受 32 字节描述符，引用请求进程句柄对应的 EPROCESS，并在复制前调用 `KsecFindValidVm`。IDA `decompile(0x180006128)`：该查找逐项比较 EPROCESS 身份及请求起止范围是否完全落在已登记范围内；未命中返回 `0xFFFFFFFF`，CopyVm 路径拒绝复制。
- IDA `xrefs_to(0x180005f88)` 对 `KsecInsertValidVm` 找到三个代码调用点：`0x18000429b`、`0x18000452b`、`0x1800052f6`。`decompile(0x180004028)` 显示 `KsecIoctlAllocVm` 先要求目标是受保护进程，再为它分配新区域并登记；`decompile(0x1800044a0)` 显示 `KsecIoctlInsertProtectedProcessAddress` 用 `PsGetCurrentProcess()` 登记当前调用进程；`decompile(0x1800052f6)` 显示 `KsecInsertValidAddress` 在保护/私有区域检查后，也只用 `PsGetCurrentProcess()` 作为 `KsecInsertValidVm` 的 EPROCESS。三个调用点均未提供任意目标既有 VA 的登记路径。
- IDA `decompile(0x180007820)`：`KsecCopyVirtualMemory` 把参数转给 `MmCopyVirtualMemory(..., 1, &localBytesCopied)`，但返回值仅是 `NTSTATUS`；`KsecIoctlCopyVm` 同样只回传状态，未把实际复制字节数返回调用者。因此即使目标范围已登记，**状态也不能代替独立读回的完整性证据**。
- IDA `decompile(0x1800078f4)`：另一条 `KsecIoctlCopyPool` 虽接受 32 字节描述符，但先用 `KsecValidateAddress` 校验所涉内核地址；IDA `decompile(0x18000e33c)` 表明 `KsecIoctlAllocPool` 仅将自身新分配的池区域交给 `KsecInsertValidAddress` 登记。因此 CopyPool 不能直接当作任意内核地址复制来绕过上述目标 VA 问题。

## 证据与边界

| 问题 | 已有证据 | 本轮判定 |
| --- | --- | --- |
| IOCTL 调用者能控制什么 | 本仓 16 字节请求包含 `functionReturn*` 和 32 位 `value`；前者指向 64 位 `function` 与 64 位 `argument`。原始 PoC 也只向请求放入函数地址、第一参数及 EDX 值。精确二进制显示 R8 是请求指针、R9D 是 16，第 5 参数读 `functionReturn+16`。[协议](../shared/driver/KsecDdProtocol.h#L27-L69)、[KExecDD 源码](https://github.com/floesen/KExecDD/blob/main/dllmain.c)、本机 IDA `0x18002a040` | 当前写 gadget 可用的值是 32 位 EDX。R8/R9 有确定来源，不是自由输入；越过声明结构的第 5 参数仅属静态观察，未验证为安全接口。 |
| 宽度 | 本仓扫描 `89 11 C3`，即 dword 写；上游 PoC 注释称 qword gadget，但其请求只设置 EDX 的值，不能据此推导任意 64 位写值。[本仓模式](../shared/driver/KsecDdProtocol.h#L73-L110)、[本仓扫描器](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdExecutor.cpp#L286-L356)、[上游源码](https://github.com/floesen/KExecDD/blob/main/dllmain.c) | **当前已实现：每调用 4 字节内核写。** 更宽或变长写需要独立识别、校验并实测新的原语；研究没有给它设理论上限。 |
| 直接调用现成复制函数 | Microsoft 公开 `RtlCopyMemory` 的 `Destination`、`Source`、`Length` 三参数；x64 ABI 依次使用 RCX、RDX、R8。KSword 驱动现有的跨进程复制声明还包含源/目标 EPROCESS、两个 VA、长度、访问模式和完成量等七个参数。当前 KSecDD 请求未提供这些完整参数。[RtlCopyMemory](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/content/wdm/nf-wdm-rtlcopymemory)、[x64 调用约定](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)、[本仓跨进程复制声明](../KswordARKDriver/src/features/process/process_memory.c#L43-L57) | 不能将现有 IOCTL 直接视为一次任意长度 `memcpy` 或现成的跨进程复制调用；尤其完整源指针、目标进程与长度均未由当前 ABI 明确提供。 |
| 目标进程地址空间 | Microsoft 明确每个用户进程有私有 VA 空间；`KeStackAttachProcess` 可以切换当前线程地址空间，但需要目标进程对象与调用者提供的 `KAPC_STATE`，且每次 attach 必须 detach。[虚拟地址空间](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces)、[attach](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess)、[detach](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keunstackdetachprocess) | 本仓当前调用没有受控、成对的进程上下文切换。不能把“调用内核代码”直接等同“能够解释任意进程的用户 VA”。 |
| 内置跨进程复制 | 本机 `KsecIoctlCopyVm` 确实转到 `MmCopyVirtualMemory`，但调用前必须通过 `KsecFindValidVm` 的 EPROCESS＋完整范围校验。三处观察到的登记调用点覆盖受保护进程的新分配区和当前调用进程的区域，均非任意目标既有 VA。见上述 IDA 地址。 | 可作为**已登记区域**的候选能力继续研究；不能称为任意进程、任意现有地址的通用 Patch。复制量不在返回状态中，需另做读回。 |
| 目标身份与生存期 | 官方 `PsLookupProcessByProcessId` 返回带引用的 EPROCESS，使用后必须 `ObDereferenceObject`；EPROCESS 本身是 opaque。[查询接口](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupprocessbyprocessid)、[opaque 结构](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/eprocess) | 单靠 PID 或一次泄漏的裸对象地址，不能证明写入时仍是同一个进程实例。需要写前/写后身份及对象生存期证据。 |
| Plus 调用预算 | Plus 原作者把同一启动周期最多安全执行 4 次的 Bug Check 风险归于 `SET_FUNCTION_RETURN` IOCTL；本仓的 Silo 执行器用 volatile 注册表与跨进程互斥体计该调用。[上游 README](https://github.com/scrt/KexecDDPlus#disclaimer)、[本仓预算](../shared/driver/KsecDdProtocol.h#L199-L208)、[本仓计数器](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdSiloPath.cpp#L165-L290) | 每个研究性 `SET_FUNCTION_RETURN` 查询/写入都须计入同一预算。不能擅自把这项限制推广到 `COPY_VM` 等其它 IOCTL，也不能据此判定那些 IOCTL 安全。按 4 字节逐块写无法成为 Plus 的通用 Patch 方案。 |
| 读回与恢复 | 协议保留了一个读 gadget 字节模式，但生产扫描和公开执行接口只定位/调用写 gadget；DSE 页主要用姿态变化判断效果，原值缺少 R0 读回时会推断。[模式](../shared/driver/KsecDdProtocol.h#L112-L125)、[公开接口](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/KsecDdExecutor.h#L56-L84)、[DSE 页面](../Ksword5.1/Ksword5.1/MiscDock/DisableDse/DisableDsePageKsec.cpp#L164-L191) | 不能把未接入的读模式当作已验证的通用内核读；也不能把 IOCTL 成功当作目标字节写后回读。 |

## 候选方向的研究门槛

优先研究本机**内置 CopyVm 的已登记范围边界**，明确三个已观察登记调用点各自的调用者限制，并验证是否还有未覆盖的合法路径。当前静态证据仅支持受保护进程新分配区或调用者自身区域；不能用未经证实的登记绕过假设进入产品。若另寻 `SET_FUNCTION_RETURN` 的候选入口，它须在精确 build 上完整承载目标身份、目标 VA、源数据和长度，并证明描述符可安全访问、对象生命周期可保持、进程上下文可恢复、部分写与实际回读可报告；不能把固定的 R8/R9 或越过结构边界的第 5 参数当作稳定 ABI。这里是待验证的接口需求，**尚未识别出满足通用任意 VA Patch 的现成路径**。[x64 调用约定](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)、[KeStackAttachProcess](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess)、[WriteProcessMemory 的跨进程契约（对照）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory)。

## 后续最小实测次序

1. 在**精确 OS build 的隔离 VM**中先核实 KSecDD 调用现场、参数寄存器和调用者进程上下文；记录符号/PDB 与目标映像身份。只读定位不计 IOCTL；每个 `SET_FUNCTION_RETURN` 探针都计入 Plus 4 次预算，`COPY_VM` 等其它 IOCTL 分别核验其自身限制。
2. 对选定候选先做**受控自有进程**的小缓冲区写前值、实际写入、写后回读与恢复回读；每个阶段记录目标 PID＋创建时间、目标 VA、实际完成字节及状态。失败或无法回读时不得报成功。
3. 若候选需要进程附加或对象引用，核对异常/超时/进程退出路径的 detach、dereference 和清理；验证目标刚退出、PID 复用、跨页与不可写页。任何未成对附加的路径不得进入产品。
4. 在上述证据成立后再测不同长度、页面边界和 Windows build。此时才能确定**该候选原语**的实际写入宽度与可靠性；不从 4 字节现状推导理论上限。

生产接入门槛：目标身份、比较写入、实际回读、恢复与 Plus 调用预算全部可验证；否则保持当前 DSE 专用能力，不新增“R3 强制 Patch”可执行入口。
