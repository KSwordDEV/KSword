// ============================================================
// MainWindow.ResultNavigation.cpp
// 作用：
// - 实现 MainWindow 的四个“结果跳转”公开槽；
// - 页面通过 UI/MainWindowNavigation.h 按名字排队调用这些槽，
//   让风险中心、审计页、调用栈、监控页等结果能直接走到下一步要用的页面。
// ============================================================

#include "MainWindow.h"

#include "DriverDock/DriverDock.h"
#include "Framework.h"
#include "MemoryDock/MemoryDock.h"
#include "RegistryDock/RegistryDock.h"
#include "UI/PageNavigationCatalog.h"

// ADS 的 CDockManager / CDockWidget 已由 MainWindow.h 经 include/ads/ 引入，这里不重复包含。
#include <cstdint>
#include <string>

void MainWindow::focusRegistryDockAtPath(const QString& registryPath)
{
    // normalizedPath：去掉首尾空白的目标键路径，根键写法由注册表页自己归一化。
    const QString normalizedPath = registryPath.trimmed();
    kLogEvent navigationEvent;
    info << navigationEvent
        << "[MainWindow] focusRegistryDockAtPath: path="
        << normalizedPath.toStdString()
        << eol;
    if (normalizedPath.isEmpty() || m_dockRegistry == nullptr)
    {
        return;
    }

    // 注册表页是惰性创建的：先确保内容控件存在，再定位，最后把 Dock 置顶。
    ensureDockContentInitialized(m_dockRegistry);
    activateDockForSearchNavigation(m_dockRegistry);
    if (m_registryWidget != nullptr)
    {
        m_registryWidget->focusRegistryPath(normalizedPath);
    }
}

void MainWindow::focusRegisteredPage(const QString& dockKey, const QString& pageId)
{
    // normalizedKey / normalizedPageId：去掉首尾空白后的 Dock 布局键与页 id。
    const QString normalizedKey = dockKey.trimmed();
    const QString normalizedPageId = pageId.trimmed();
    kLogEvent navigationEvent;
    info << navigationEvent
        << "[MainWindow] focusRegisteredPage: dock="
        << normalizedKey.toStdString()
        << ", page="
        << normalizedPageId.toStdString()
        << eol;
    if (normalizedKey.isEmpty() || normalizedPageId.isEmpty() || m_pDockManager == nullptr)
    {
        return;
    }

    // targetDock：布局键与请求一致的 Dock；布局键在创建 Dock 时写入 ks_dock_layout_key 属性。
    ads::CDockWidget* targetDock = nullptr;
    for (ads::CDockWidget* dockWidget : m_pDockManager->dockWidgetsMap().values())
    {
        if (dockWidget != nullptr
            && dockWidget->property("ks_dock_layout_key").toString() == normalizedKey)
        {
            targetDock = dockWidget;
            break;
        }
    }
    if (targetDock == nullptr)
    {
        warn << navigationEvent
            << "[MainWindow] focusRegisteredPage: 找不到 Dock, dock="
            << normalizedKey.toStdString()
            << eol;
        return;
    }

    // 与全局搜索的页面跳转走同一顺序：创建内容 → 置顶 Dock → 切到登记的页面。
    ensureDockContentInitialized(targetDock);
    activateDockForSearchNavigation(targetDock);
    QWidget* const content = navigationContentForDock(targetDock);
    if (ks::ui::NavigateRegisteredPageNavigationCatalog(normalizedKey, content, normalizedPageId) == nullptr)
    {
        warn << navigationEvent
            << "[MainWindow] focusRegisteredPage: 页面不存在或当前不可见, page="
            << normalizedPageId.toStdString()
            << eol;
    }
}

void MainWindow::openProcessAddressInWorkbench(
    const quint32 pid,
    const quint64 creationTime100ns,
    const quint64 address)
{
    kLogEvent navigationEvent;
    info << navigationEvent
        << "[MainWindow] openProcessAddressInWorkbench: pid="
        << pid
        << ", address=0x"
        << QString::number(address, 16).toStdString()
        << eol;
    if (pid == 0U || address == 0U || m_dockMemory == nullptr)
    {
        return;
    }

    // effectiveCreationTime：用于核对进程实例的创建时间；调用方不知道时按 PID 现查，
    // 内存页会拒绝创建时间不一致的进程，避免 PID 复用后附加到别的进程上。
    std::uint64_t effectiveCreationTime = creationTime100ns;
    if (effectiveCreationTime == 0U)
    {
        // queryDetail：现查失败时的诊断文字，只写入日志。
        std::string queryDetail;
        if (!ks::process::QueryProcessCreationTimeByPid(pid, &effectiveCreationTime, &queryDetail)
            || effectiveCreationTime == 0U)
        {
            warn << navigationEvent
                << "[MainWindow] openProcessAddressInWorkbench: 读取进程创建时间失败, pid="
                << pid
                << ", detail="
                << queryDetail
                << eol;
            return;
        }
    }

    // 内存页惰性创建：先确保内容控件存在并置顶，再交给内存页附加进程并定位工作台。
    ensureDockContentInitialized(m_dockMemory);
    activateDockForSearchNavigation(m_dockMemory);
    if (m_memoryWidget != nullptr)
    {
        m_memoryWidget->openProcessMemoryRange(
            pid,
            effectiveCreationTime,
            address,
            1U,
            MemoryDock::ProcessMemoryDestination::Workbench);
    }
}

void MainWindow::focusDriverKernelModule(const QString& moduleText)
{
    // normalizedText：去掉首尾空白后的模块名，作为“内核模块”页的过滤词。
    const QString normalizedText = moduleText.trimmed();
    kLogEvent navigationEvent;
    info << navigationEvent
        << "[MainWindow] focusDriverKernelModule: module="
        << normalizedText.toStdString()
        << eol;
    if (normalizedText.isEmpty() || m_dockDriver == nullptr)
    {
        return;
    }

    // 驱动页惰性创建：先确保内容控件存在并置顶，再切页并写入过滤词。
    ensureDockContentInitialized(m_dockDriver);
    activateDockForSearchNavigation(m_dockDriver);
    if (m_driverWidget != nullptr)
    {
        m_driverWidget->focusKernelModuleByText(normalizedText);
    }
}
