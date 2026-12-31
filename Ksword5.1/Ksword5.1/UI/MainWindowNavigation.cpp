#include "MainWindowNavigation.h"

#include "../Framework.h"

#include <QApplication>
#include <QFileInfo>
#include <QMetaObject>
#include <QWidget>

// ============================================================
// MainWindowNavigation.cpp
// 作用：
// - 实现 MainWindowNavigation.h 里的跳转入口；
// - 每个入口都遍历顶层窗口，找到拥有同名公开槽的主窗口后排队调用一次；
// - 用排队调用而不是直接调用：右键菜单还没关闭时就切换 Dock，
//   容易让菜单所在的表格在重建过程中被访问。
// ============================================================

namespace
{
    // kKernelAddressFloor：x64 内核虚拟地址半区的起点（规范地址的高半区）。
    constexpr quint64 kKernelAddressFloor = 0xFFFF800000000000ULL;

    // invokeOnMainWindow：
    // - 作用：遍历顶层窗口，对第一个拥有 slotName 槽的窗口排队调用；
    // - 调用方式：下面各入口把槽名和参数包装成 invoker 传进来；
    // - 入参 slotName：MainWindow 公开槽的名字，只用于日志；
    // - 入参 invoker：对单个候选窗口执行 QMetaObject::invokeMethod 的函数，返回是否调用成功；
    // - 返回：找到并排队调用成功为 true，否则为 false。
    template <typename Invoker>
    bool invokeOnMainWindow(const char* slotName, Invoker&& invoker)
    {
        // topLevelWidget：当前遍历到的顶层窗口；只有主窗口拥有这些槽，其它窗口调用会失败。
        for (QWidget* topLevelWidget : QApplication::topLevelWidgets())
        {
            if (topLevelWidget != nullptr && invoker(topLevelWidget))
            {
                return true;
            }
        }

        // 走到这里说明主窗口不存在或槽名不匹配，记一条日志便于排查。
        kLogEvent navigationEvent;
        warn << navigationEvent
            << "[MainWindowNavigation] 找不到可接收跳转的主窗口, slot="
            << slotName
            << eol;
        return false;
    }
}

namespace ks::ui
{
    // RequestOpenFileDetailByPath：见头文件说明。
    bool RequestOpenFileDetailByPath(const QString& filePath)
    {
        // normalizedPath：去掉首尾空白后的路径；空路径没有可打开的目标。
        const QString normalizedPath = filePath.trimmed();
        if (normalizedPath.isEmpty())
        {
            return false;
        }
        return invokeOnMainWindow("openFileDetailDockByPath",
            [&normalizedPath](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "openFileDetailDockByPath",
                    Qt::QueuedConnection,
                    Q_ARG(QString, normalizedPath));
            });
    }

    // RequestOpenFileInScanner：见头文件说明。
    bool RequestOpenFileInScanner(const QString& filePath)
    {
        // normalizedPath：去掉首尾空白后的文件路径；空路径没有可交给扫描器的目标。
        const QString normalizedPath = filePath.trimmed();
        if (normalizedPath.isEmpty())
        {
            return false;
        }

        // 排队调用：右键菜单关闭后再切 Dock，避免菜单所在的视图在切页过程中被访问。
        return invokeOnMainWindow("openFileInScanner",
            [&normalizedPath](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "openFileInScanner",
                    Qt::QueuedConnection,
                    Q_ARG(QString, normalizedPath));
            });
    }

    // RequestLocateFileInFileDock：见头文件说明。
    bool RequestLocateFileInFileDock(const QString& filePath)
    {
        // normalizedPath：去掉首尾空白后的路径；空路径没有可定位的目标。
        const QString normalizedPath = filePath.trimmed();
        if (normalizedPath.isEmpty())
        {
            return false;
        }
        return invokeOnMainWindow("locateFileInFileDock",
            [&normalizedPath](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "locateFileInFileDock",
                    Qt::QueuedConnection,
                    Q_ARG(QString, normalizedPath));
            });
    }

    // RequestOpenProcessDetail：见头文件说明。
    bool RequestOpenProcessDetail(const quint32 pid, const quint64 creationTime100ns)
    {
        // PID 0 是系统空闲进程，没有可打开的详情。
        if (pid == 0U)
        {
            return false;
        }

        // 有创建时间：按 PID+创建时间打开，进程页负责拒绝已退出或 PID 已复用的目标。
        if (creationTime100ns != 0U)
        {
            return invokeOnMainWindow("openProcessDetailByIdentity",
                [pid, creationTime100ns](QWidget* candidate)
                {
                    return QMetaObject::invokeMethod(
                        candidate,
                        "openProcessDetailByIdentity",
                        Qt::QueuedConnection,
                        Q_ARG(quint32, pid),
                        Q_ARG(quint64, creationTime100ns));
                });
        }

        // 没有创建时间：来源本身不记录，只能按 PID 打开当前占用它的进程（详情窗口只读）。
        return invokeOnMainWindow("openProcessDetailByPid",
            [pid](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "openProcessDetailByPid",
                    Qt::QueuedConnection,
                    Q_ARG(quint32, pid));
            });
    }

    // RequestFocusServiceByName：见头文件说明。
    bool RequestFocusServiceByName(const QString& serviceName)
    {
        // trimmedName：去掉首尾空白后的服务短名。
        const QString trimmedName = serviceName.trimmed();
        if (trimmedName.isEmpty())
        {
            return false;
        }
        return invokeOnMainWindow("focusServiceDockByName",
            [&trimmedName](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "focusServiceDockByName",
                    Qt::QueuedConnection,
                    Q_ARG(QString, trimmedName));
            });
    }

    // RequestFocusRegistryPath：见头文件说明。
    bool RequestFocusRegistryPath(const QString& registryPath, const int viewBits)
    {
        // normalizedPath：去掉首尾空白后的注册表路径；根键缩写由注册表页自己识别。
        const QString normalizedPath = registryPath.trimmed();
        if (normalizedPath.isEmpty() || (viewBits != -1 && viewBits != 0 && viewBits != 32 && viewBits != 64))
        {
            return false;
        }
        return invokeOnMainWindow("focusRegistryDockAtPath",
            [&normalizedPath, viewBits](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "focusRegistryDockAtPath",
                    Qt::QueuedConnection,
                    Q_ARG(QString, normalizedPath),
                    Q_ARG(int, viewBits));
            });
    }

    // RequestFocusRegisteredPage：见头文件说明。
    bool RequestFocusRegisteredPage(const QString& dockKey, const QString& pageId)
    {
        // Dock 键和页 id 缺一个都无法定位到具体页面。
        if (dockKey.trimmed().isEmpty() || pageId.trimmed().isEmpty())
        {
            return false;
        }
        return invokeOnMainWindow("focusRegisteredPage",
            [&dockKey, &pageId](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "focusRegisteredPage",
                    Qt::QueuedConnection,
                    Q_ARG(QString, dockKey.trimmed()),
                    Q_ARG(QString, pageId.trimmed()));
            });
    }

    // RequestOpenProcessAddressInWorkbench：见头文件说明。
    bool RequestOpenProcessAddressInWorkbench(
        const quint32 pid,
        const quint64 creationTime100ns,
        const quint64 address)
    {
        // PID 为 0 是系统空闲进程，地址为 0 没有可看的内容，两者都直接拒绝。
        if (pid == 0U || address == 0U)
        {
            return false;
        }
        return invokeOnMainWindow("openProcessAddressInWorkbench",
            [pid, creationTime100ns, address](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "openProcessAddressInWorkbench",
                    Qt::QueuedConnection,
                    Q_ARG(quint32, pid),
                    Q_ARG(quint64, creationTime100ns),
                    Q_ARG(quint64, address));
            });
    }

    // RequestFocusDriverKernelModule：见头文件说明。
    bool RequestFocusDriverKernelModule(const QString& moduleText)
    {
        // moduleName：路径只取文件名部分，过滤框按模块名匹配更稳定。
        const QString trimmedText = moduleText.trimmed();
        const QString moduleName = QFileInfo(trimmedText).fileName().isEmpty()
            ? trimmedText
            : QFileInfo(trimmedText).fileName();
        if (moduleName.isEmpty())
        {
            return false;
        }
        return invokeOnMainWindow("focusDriverKernelModule",
            [&moduleName](QWidget* candidate)
            {
                return QMetaObject::invokeMethod(
                    candidate,
                    "focusDriverKernelModule",
                    Qt::QueuedConnection,
                    Q_ARG(QString, moduleName));
            });
    }

    // IsKernelAddress：见头文件说明。
    bool IsKernelAddress(const quint64 address)
    {
        return address >= kKernelAddressFloor;
    }
}
