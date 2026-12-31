#pragma once

// ============================================================
// PageTourTables.h
// 作用：逐页首次引导的数据表入口。每个分组一个 .cpp，只放静态步骤表，按 Dock 分文件以免单文件过长。
// 表格式（每行一个步骤，一行写完）：
//   {宿主键, 页 id, 版本, 目标名, 标题中文源串, 正文中文源串},
// 规则：
// - 同一页的行连续排列，行序即步骤顺序；第一步目标留空表示“这一页做什么”的说明；
// - 目标名用小写下划线（如 "ks_driver_integrity_refresh"），在页面代码里
//   setProperty("ks_tour_target", QStringLiteral("ks_...")) 登记；已有 objectName 的控件可直接写它的 objectName；
// - 标题不超过 8 字，正文不超过 40 字；每个中文源串都要在 zh-CN / en-US 语言包里有条目；
// - 新增或修改某页步骤时把该页所有行的版本号加一，已看过的用户会再看一次。
// ============================================================

#include "../PageTour.h"

#include <QVector>

namespace ks::ui::page_tours
{
    // 以下函数各返回一个分组的静态步骤表（进程生命周期内有效），只在 GUI 线程调用。
    const QVector<PageTourRow>& ProcessRows();                  // 进程 Dock 与进程详情窗。
    const QVector<PageTourRow>& KernelRows();                   // 内核 Dock。
    const QVector<PageTourRow>& FileRegistryHandleRows();       // 文件、注册表、句柄 Dock 及其对话框。
    const QVector<PageTourRow>& MonitorScannerMinidumpRows();   // 监控、扫描器、转储分析。
    const QVector<PageTourRow>& BehaviorAnalysisRows();         // 监控 › 行为分析的七个子页。
    const QVector<PageTourRow>& NetworkServicePrivilegeRows();  // 网络、服务、权限 Dock 及其对话框。
    const QVector<PageTourRow>& StartupDriverHardwareRows();    // 启动项、驱动、硬件、窗口、设置等。
    const QVector<PageTourRow>& MiscRows();                     // 杂项 Dock（磁盘编辑与实验页除外）。
    const QVector<PageTourRow>& DiskEditorRows();               // 杂项 › 磁盘编辑。
    const QVector<PageTourRow>& MemoryRows();                   // 内存 Dock（实验页除外）。
    const QVector<PageTourRow>& LabRows();                      // 实验页（杂项、内存中的实验功能与虚拟化 Dock）。
}
