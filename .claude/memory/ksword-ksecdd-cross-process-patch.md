# KSecDD 跨进程 Patch 原语静态研究

- 完整证据、IDA 函数地址和后续实测门槛见 [研究记录](../../docs/KSecDD跨进程Patch原语研究.md)。结论限于本仓现有代码及本机 `ksecdd.sys` 10.0.26100.9711（SHA-256 `C55837AB2FA9A40B40A34B646C2291D1483CFDD8A0796453F771F526277E4177`）。
- 当前 KExecDD/KExecDDPlus 的 `SET_FUNCTION_RETURN` 配合 `mov [rcx], edx; ret`，是一次 4 字节内核写；这不是未来写入宽度的理论上限。本机静态反汇编显示 R8 是请求指针、R9D 是 16，栈上第 5 参数来自声明的 `FunctionReturn` 结构以外，不能视为稳定扩展 ABI。
- 本机内置 `KsecIoctlCopyVm`（IOCTL `0x390054`）确实调用 `MmCopyVirtualMemory`，但先按目标 EPROCESS 和完整范围通过 `KsecFindValidVm`。观察到的三个登记调用点只覆盖受保护进程的新分配区或当前调用进程区域；尚无任意目标既有 VA 的合法登记路径证据。CopyVm 不回传实际复制字节数，必须另做读回。
- Plus 的每次启动 4 次调用风险只按已知证据归于 `SET_FUNCTION_RETURN`，不能直接推广到 CopyVm 等其它 IOCTL。当前研究未运行 IOCTL、目标写入或 VM 实测；不要把此静态发现接成生产“R3 强制 Patch”。
