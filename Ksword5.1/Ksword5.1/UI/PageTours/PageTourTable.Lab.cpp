#include "PageTourTables.h"

// ============================================================
// PageTourTable.Lab.cpp
// 作用：逐页首次引导步骤表——实验页（杂项、内存中的实验功能与虚拟化 Dock）。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：实验页只放“这页做什么”一步（目标留空，光圈落在整个 Dock 内容上），
//      用途文字沿用功能目录里的说明，不指向页面内部的具体控件。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& LabRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 杂项 › 禁用签名验证 ----
            {"misc", "misc.dse", 2, "", "禁用签名验证", "关闭驱动签名检查，会降低系统安全性"},
            // ---- 杂项 › CKS 管理 ----
            {"misc", "misc.cks", 2, "", "CKS 管理", "让系统信任指定的内核签名证书"},
            // ---- 杂项 › DWM / Win32k 注入 ----
            {"misc", "misc.injection", 2, "", "注入实验", "向桌面合成或图形子系统注入代码的实验"},
            // ---- 杂项 › HVCI 绕过 ----
            {"misc", "misc.hvci", 2, "", "HVCI 绕过", "验证内存完整性保护能否被绕过的实验"},
            // ---- 杂项 › RXPF 模拟 ----
            {"misc", "misc.rxpf", 2, "", "RXPF 模拟", "在禁止执行的页面上模拟执行指令的实验"},
            // ---- 内存 › 内存工作台（及其子页） ----
            {"memory", "workbench", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            {"memory", "workbench.hex", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            {"memory", "workbench.disasm", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            {"memory", "workbench.text", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            {"memory", "workbench.compare", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            {"memory", "workbench.pseudocode", 1, "", "内存工作台", "以十六进制和反汇编方式查看、修改内存"},
            // ---- 内存 › 内存调试（及其子页） ----
            {"memory", "memory_debug", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            {"memory", "memory_debug.hex", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            {"memory", "memory_debug.disasm", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            {"memory", "memory_debug.text", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            {"memory", "memory_debug.compare", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            {"memory", "memory_debug.pseudocode", 1, "", "内存调试", "不附加调试器，控制进程运行并查看内存"},
            // ---- 内存 › DDMA（及其子页） ----
            {"memory", "ddma", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            {"memory", "ddma.hex", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            {"memory", "ddma.disasm", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            {"memory", "ddma.text", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            {"memory", "ddma.compare", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            {"memory", "ddma.pseudocode", 2, "", "DDMA", "借助磁盘 DMA 读写物理内存"},
            // ---- 内存 › HVCI 绕过 ----
            {"memory", "hvci_bypass", 2, "", "HVCI 绕过", "验证内存完整性保护能否被绕过的实验"},
            // ---- 内存 › RXPF 模拟 ----
            {"memory", "rxpf", 2, "", "RXPF 模拟", "在禁止执行的页面上模拟执行指令的实验"},
            // ---- 虚拟化 › 跑第三方虚拟机 ----
            {"hvm", "hvm.guest", 2, "", "跑第三方虚拟机", "在虚拟化之上运行第三方虚拟机的实验"},
            // ---- 虚拟化 › 控制 ----
            {"hvm", "hvm.control", 2, "", "虚拟化", "启用硬件虚拟化，在内核之下观察系统"},
            // ---- 虚拟化 › 内存监视 ----
            {"hvm", "hvm.watch", 2, "", "内存监视", "监视指定内存的访问情况"},
            // ---- 虚拟化 › 状态详情 ----
            {"hvm", "hvm.state", 1, "", "状态详情", "查看虚拟化当前的运行状态和详细数据"},
            // ---- 虚拟化 › 硬件虚拟化证据 ----
            {"hvm", "hvm.evidence", 1, "", "硬件虚拟化证据", "查看本机硬件虚拟化支持情况的证据"},
        };
        return rows;
    }
}
