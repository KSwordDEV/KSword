#include "TermGlossary.h"

#include "../Internationalization/LanguageManager.h"

namespace ks::ui
{
    const QVector<TermGlossaryEntry>& TermGlossaryEntries()
    {
        // 每条：id / 术语 / 中文源释义 / 相关 Dock / 相关页 id。
        static const QVector<TermGlossaryEntry> entries{
            {"r0", "R0", "内核态。KSword 通过 KswordARK 驱动在这一层读取和处理系统对象。", "driver", "self_driver"},
            {"r3", "R3", "用户态。普通程序运行的权限层，不需要驱动。", "process", "list"},
            {"r_minus_1", "R-1", "虚拟化层。用硬件虚拟化在内核之下观察系统。", "hvm", ""},
            {"driver", "KswordARK", "KSword 的内核驱动，深度检查和内核操作都依赖它。", "driver", "self_driver"},
            {"hvm", "HVM", "硬件虚拟化监控，启用后可在 R-1 观察内存和执行。", "hvm", ""},
            {"ddma", "DDMA", "借助磁盘 DMA 读写物理内存的后端。", "memory", "ddma"},
            {"rxpf", "RXPF", "内核页执行保护的模拟实验，属于实验室功能。", "misc", "misc.rxpf"},
            {"cks", "CKS", "自定义内核签名者：让系统信任指定的内核签名证书。", "misc", "misc.cks"},
            {"dse", "DSE", "驱动签名强制。关闭后系统会加载未签名的驱动。", "misc", "misc.dse"},
            {"hvci", "VBS/HVCI", "基于虚拟化的安全与内存完整性，阻止内核运行未签名代码。", "kernel", "misc.vbs"},
            {"ppl", "PPL", "受保护进程，管理员也不能直接结束或读取它。", "process", "list"},
            {"ssdt", "SSDT", "系统服务分发表，内核钩子的常见位置。", "kernel", "io.ssdt"},
            {"inline_hook", "Inline Hook", "改写函数开头指令实现的钩子。", "kernel", "audit.inline"},
            {"iat_eat", "IAT/EAT", "模块的导入、导出表；被改写说明调用被劫持。", "kernel", "audit.iat"},
            {"callback", "Callback", "驱动登记的通知函数，可监视或拦截进程、文件等操作。", "kernel", "audit.callbacks"},
            {"minifilter", "Minifilter", "文件系统过滤驱动，可拦截文件读写。", "kernel", "audit.callbacks"},
            {"cross_view", "Cross-View", "用多种方法枚举同一对象再比较，差异可能意味着隐藏。", "process", "cross_view"},
            {"dyndata", "DynData", "按系统版本记录的内核结构偏移，部分内核功能依赖它。", "driver", "self_driver"},
            {"pdb_profile", "PDB Profile", "从微软符号文件提取的内核布局，用来补全 DynData。", "driver", "self_driver"},
            {"etw", "ETW", "Windows 事件追踪，记录进程、文件、网络等事件。", "monitor", "etw"},
            {"wfp", "WFP", "Windows 筛选平台，防火墙和网络过滤在这一层工作。", "network", "audit.wfp"},
            {"patchguard", "PatchGuard", "内核补丁保护。改写受保护的内核结构会导致蓝屏。", "", ""}
        };
        return entries;
    }

    QString TermDefinitionText(const TermGlossaryEntry& entry)
    {
        // 释义以中文源文登记，按当前语言取 source_translations。
        return ks::i18n::sourceText(QString::fromUtf8(entry.definition));
    }

    QString TermDefinition(const QString& id)
    {
        for (const TermGlossaryEntry& entry : TermGlossaryEntries())
        {
            if (id == QLatin1String(entry.id))
            {
                return TermDefinitionText(entry);
            }
        }
        return QString();
    }
}
