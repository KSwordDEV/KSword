#pragma once

// ============================================================
// MainWindowNavigation.h
// 作用：
// - 给各 Dock 页面提供“从结果跳到另一个页面”的统一入口；
// - 页面不需要包含 MainWindow.h，也不需要持有主窗口指针；
// - 实现方式：遍历顶层窗口，按名字排队调用 MainWindow 的同名公开槽。
// 调用方式：
// - 在右键菜单或双击处理里直接调用下面的函数；
// - 返回 true 表示已经找到主窗口并排队了跳转请求，跳转本身异步完成；
// - 返回 false 表示没有找到可接收的主窗口，调用方可以退回旧做法或写日志。
// ============================================================

#include <QString>
#include <QtGlobal>

namespace ks::ui
{
    // RequestOpenFileDetailByPath：
    // - 作用：置顶“文件”Dock 并打开该文件的详情窗口；
    // - 入参 filePath：文件完整路径；空路径直接返回 false；
    // - 返回：是否已排队跳转请求。
    bool RequestOpenFileDetailByPath(const QString& filePath);

    // RequestOpenFileInScanner：
    // - 作用：置顶“杂项”Dock，切到“扫描器”子页并把文件路径填进扫描器；
    // - 只预填路径，用户点“扫描”后才开始分析；扫描器正忙时由扫描器弹窗说明；
    // - 入参 filePath：本地文件完整路径；空路径直接返回 false；
    // - 返回：是否已排队跳转请求。
    bool RequestOpenFileInScanner(const QString& filePath);

    // RequestLocateFileInFileDock：
    // - 作用：置顶“文件”Dock，在文件管理页进入文件所在目录并选中该文件；
    // - 用来替代“用 Windows 资源管理器打开文件位置”，结果留在 KSword 里继续分析；
    // - 入参 filePath：文件或目录完整路径；空路径直接返回 false；
    // - 返回：是否已排队跳转请求。
    bool RequestLocateFileInFileDock(const QString& filePath);

    // RequestOpenProcessDetail：
    // - 作用：打开目标进程的独立详情窗口，不切换当前 Dock；
    // - 入参 pid：目标进程 PID，0 直接返回 false；
    // - 入参 creationTime100ns：结果采集时冻结的进程创建时间。非 0 时按 PID+创建时间打开，
    //   进程已退出或 PID 被复用时由进程页拒绝；为 0（来源没有记录创建时间）时按 PID 打开当前占用该 PID 的进程，
    //   详情窗口只读，调用方应在菜单说明里写明“按 PID 打开”；
    // - 返回：是否已排队跳转请求。
    bool RequestOpenProcessDetail(quint32 pid, quint64 creationTime100ns);

    // RequestFocusServiceByName：
    // - 作用：置顶“服务”Dock 并按服务短名定位到对应行；
    // - 入参 serviceName：服务短名（不是显示名）；空名直接返回 false；
    // - 返回：是否已排队跳转请求。
    bool RequestFocusServiceByName(const QString& serviceName);

    // RequestFocusRegistryPath：
    // - 作用：置顶 KSword 自己的“注册表”Dock 并定位到指定键；
    // - 入参 registryPath：注册表键路径，接受 HKEY_LOCAL_MACHINE\... 与 HKLM\... 两种写法；
    // - 返回：是否已排队跳转请求。
    // viewBits：-1 沿用当前视图，0 为本机视图，32/64 为显式视图。
    bool RequestFocusRegistryPath(const QString& registryPath, int viewBits = -1);

    // RequestFocusRegisteredPage：
    // - 作用：置顶指定 Dock 并切到它在页面目录里登记的某一页；
    // - 入参 dockKey：Dock 布局键，例如 kernel、driver、process、monitor；
    // - 入参 pageId：页面目录里的页 id，例如 audit.inline、kernel_modules；
    // - 返回：是否已排队跳转请求。
    bool RequestFocusRegisteredPage(const QString& dockKey, const QString& pageId);

    // RequestOpenProcessAddressInWorkbench：
    // - 作用：让“内存”Dock 附加目标进程，并在内存工作台定位到用户态地址；
    // - 入参 pid：目标进程 PID；
    // - 入参 creationTime100ns：进程创建时间，用于防止 PID 复用；传 0 时主窗口拒绝跳转；
    // - 入参 address：要查看的用户态地址；
    // - 返回：是否已排队跳转请求。
    bool RequestOpenProcessAddressInWorkbench(
        quint32 pid,
        quint64 creationTime100ns,
        quint64 address);

    // RequestFocusDriverKernelModule：
    // - 作用：置顶“驱动”Dock，切到“内核模块”页，并把模块名填进该页的过滤框；
    // - 入参 moduleText：模块名或路径（取文件名部分作为过滤词）；
    // - 返回：是否已排队跳转请求。
    bool RequestFocusDriverKernelModule(const QString& moduleText);

    // IsKernelAddress：
    // - 作用：判断地址是否落在 x64 内核虚拟地址半区；
    // - 调用方式：决定“反汇编此处”走内核反汇编窗口，还是走内存工作台；
    // - 入参 address：待判断的地址；
    // - 返回：地址不小于 0xFFFF800000000000 时为 true。
    bool IsKernelAddress(quint64 address);
}
