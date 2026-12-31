// 模块自己的WDF缓冲适配；dispatcher仅登记本handler，不承载持有业务。
#include "thread_gate.h"

C_ASSERT(sizeof(KSWORD_ARK_THREAD_GATE_REQUEST) == 80U); // 固定x64/Win32共享wire，不含指针。
C_ASSERT(sizeof(KSWORD_ARK_THREAD_GATE_RECORD) == 144U); // 原96字节事实及实际计数/时间。
C_ASSERT(sizeof(KSWORD_ARK_THREAD_GATE_RESPONSE) == 184U); // 固定完整响应，拒绝截断。

// 输入原WDF请求及派发器长度；输出完整响应字节数，业务结果在response.status。
NTSTATUS KswThreadGateIoctl(WDFDEVICE Device, WDFREQUEST Request, size_t InputBytes, size_t OutputBytes, size_t* Returned)
{
    KSWORD_ARK_THREAD_GATE_REQUEST copy; // BUFFERED原输入先复制，避免清响应覆盖自身。
    PVOID input = NULL; // WDF验证后的原系统输入缓冲。
    PVOID output = NULL; // WDF验证后的完整输出缓冲。
    size_t inputSize = 0U; // 实际WDF输入长度。
    size_t outputSize = 0U; // 实际WDF输出长度。
    NTSTATUS status; // 保留缓冲或身份校验的真实错误。
    PIRP irp; // 只从原始IRP取发起者，不信任当前工作线程。
    WDFFILEOBJECT file; // 精确控制文件归属，Cleanup负责同步撤销。
    UNREFERENCED_PARAMETER(Device); // 业务不在本适配中操作设备配置。
    if (Returned == NULL) { // 完成计数必须可写。
        return STATUS_INVALID_PARAMETER; // 派发器不发布半条响应。
    }
    *Returned = 0U; // 所有缓冲拒绝默认零返回。
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || WdfRequestGetRequestorMode(Request) != UserMode) { // 不在高IRQL解析或调用计数。
        return STATUS_ACCESS_DENIED; // 内核旁路请求不允许伪造用户owner。
    }
    file = WdfRequestGetFileObject(Request); // 原文件对象，禁止按owner PID合并。
    irp = WdfRequestWdmGetIrp(Request); // WDF拥有本次IRP寿命。
    if (file == WDF_NO_HANDLE || irp == NULL || IoGetRequestorProcess(irp) == NULL) { // 真实文件和请求方必须存在。
        return STATUS_INVALID_HANDLE; // 不回退当前PsGetCurrentProcess。
    }
    status = WdfRequestRetrieveInputBuffer(Request, sizeof(copy), &input, &inputSize); // 框架先验证输入。
    if (!NT_SUCCESS(status)) { // 不读取不足一整个请求的成员。
        return status; // 保留原WDF错误。
    }
    if (InputBytes != sizeof(copy) || inputSize < sizeof(copy)) { // 未知尾部不能偷偷解释。
        return STATUS_INFO_LENGTH_MISMATCH; // 固定版本必须完整一致。
    }
    RtlCopyMemory(&copy, input, sizeof(copy)); // 保存原输入后才允许清输出。
    status = WdfRequestRetrieveOutputBuffer(Request, sizeof(KSWORD_ARK_THREAD_GATE_RESPONSE), &output, &outputSize); // 完整响应。
    if (!NT_SUCCESS(status)) { // 不发生任何持有变更。
        return status; // 原错误返回统一派发器。
    }
    if (OutputBytes < sizeof(KSWORD_ARK_THREAD_GATE_RESPONSE) || outputSize < sizeof(KSWORD_ARK_THREAD_GATE_RESPONSE)) { // 双长度核对。
        return STATUS_BUFFER_TOO_SMALL; // 不接受截断计数记录。
    }
    KswThreadGateControl(&copy, (KSWORD_ARK_THREAD_GATE_RESPONSE*)output, IoGetRequestorProcess(irp), file); // 原身份进入feature。
    *Returned = sizeof(KSWORD_ARK_THREAD_GATE_RESPONSE); // 固定完整wire。
    return STATUS_SUCCESS; // 传输与真实operation NTSTATUS分开解释。
}
