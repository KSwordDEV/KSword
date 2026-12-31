/* 复用no-attach原会话及不可变bank，不新增通信结构。 */
#include "hvm_noattach.h"
/* 复用逐CPU安全物理窗口，不在root引用用户VA。 */
#include "hvm_phys_window.h"

/* 输入当前CPU和不可变活动bank，输出当前来宾页表是否仍指向原站点PFN；仅由主线程用户取指边界调用。 */
BOOLEAN KswordARKHvmNoAttachVerifyRootMappings(KSW_HVM_RESIDENT_VCPU *Context, KSW_NA_BANK *Bank)
{
    /* 遍历公开容量内的原站点，避免在VMX root扫描地址空间。 */
    ULONG index;
    /* 累积各行核验结果，单行失败仍让其它失效行保留自己的身份。 */
    BOOLEAN valid = TRUE;
    /* bank在全核屏障前不复用；只对禁用/失效位作原子修改。 */
    for (index = 0UL; index < Bank->Count; ++index)
    {
        /* 位号只从已发布的有界站点索引生成。 */
        LONG bit = 1L << index;
        /* 两次原生走表各自保留实际GPA，不从旧MDL或用户PE头推断。 */
        ULONGLONG first = 0ULL;
        /* 第二次实际走表用于发现本轮读取期间已可见的变化。 */
        ULONGLONG second = 0ULL;
        /* 缺失物理窗口是不可核验，不把零PFN当成成功观察。 */
        NTSTATUS status = STATUS_DEVICE_NOT_READY;
        /* 一次性已消费行无需授权；STALE行必须先按ID显式删除。 */
        if ((InterlockedCompareExchange(&Bank->Disabled, 0L, 0L) & bit) != 0L)
        {
            /* 已失效站点仍使本轮执行动作不可放行。 */
            if ((InterlockedCompareExchange(&Bank->Stale, 0L, 0L) & bit) != 0L)
            {
                /* 不在root静默退休旧站点。 */
                valid = FALSE;
            }
            /* 不为已消费的一次性地址读取新映射。 */
            continue;
        }
        /* 复用逐CPU物理窗口，root不调用VirtualQuery、内存管理器或分配器。 */
        if (Context->PhysWindow != NULL)
        {
            /* 当前VMCS的CR3和四级页表提供实际运行地址空间。 */
            status = KswordARKHvmTranslateGuestLinear(Context->PhysWindow, Bank->Rows[index].address, &first);
            /* 首次读取失败不再解读未初始化的第二个输出。 */
            if (NT_SUCCESS(status))
            {
                /* 再走一遍可发现读取期间可见的backing变化，不宣称建立原子映射代次。 */
                status = KswordARKHvmTranslateGuestLinear(Context->PhysWindow, Bank->Rows[index].address, &second);
            }
        }
        /* COW、卸载或重映射不能沿原PFN继续消费停点。 */
        if (!NT_SUCCESS(status) || first != second ||
            (first & ~0xFFFULL) != Bank->Rows[index].physicalPage)
        {
            /* 先公布失效原因，查询端不能将此位当作普通一次性消费。 */
            InterlockedOr(&Bank->Stale, bit);
            /* 原backing pin仍由全核退出后统一释放。 */
            InterlockedOr(&Bank->Disabled, bit);
            /* 调用方保持UserGate和原停止现场，不回退到正常映射放行。 */
            valid = FALSE;
        }
    }
    /* 仅表示本执行边界读到的映射，不构成运行期间持续写前屏障。 */
    return valid;
}
