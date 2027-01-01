#include "ProcessScannerEntry.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h" // ks::ui::RequestOpenFileInScanner：把文件交给杂项“扫描器”页的统一入口。

#include <QAction>
#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QMenu>
#include <QWidget>

// ============================================================
// ProcessScannerEntry.cpp
// 作用：
// - 实现 ProcessScannerEntry.h 声明的三个函数；
// - 进程列表右键与进程详情“模块”页右键共用这一份判定和跳转逻辑，
//   两处的灰显原因、悬停说明和跳转行为保持一致；
// - 跳转日志由 MainWindow::openFileInScanner 和跳转入口自己写，菜单分发处另有动作日志，这里不重复记录。
// ============================================================

namespace
{
    // bringMainWindowForward 作用：
    // - 把主窗口带到前台；按类名识别主窗口，不需要包含 MainWindow.h（与 DisableDsePage 的做法一致）；
    // - 隐藏的主窗口（例如收进托盘）保持隐藏，只处理最小化和被其它窗口遮挡的情况；
    // - 调用方式：跳转请求排队成功后调用一次；
    // - 入参/返回：无。
    void bringMainWindowForward()
    {
        // 遍历顶层窗口，找到第一个可见的主窗口。
        for (QWidget* topLevelWidget : QApplication::topLevelWidgets())
        {
            if (topLevelWidget == nullptr || !topLevelWidget->isVisible())
            {
                continue;
            }
            if (!topLevelWidget->inherits("MainWindow"))
            {
                continue;
            }

            // 最小化时先还原（保留原有的最大化状态），再置顶并激活。
            if (topLevelWidget->isMinimized())
            {
                topLevelWidget->setWindowState(
                    (topLevelWidget->windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
            }
            topLevelWidget->raise();
            topLevelWidget->activateWindow();
            return;
        }
    }
}

namespace process_scanner_entry
{
    // ResolveScannerMenuTarget：见头文件说明。
    ScannerMenuTarget ResolveScannerMenuTarget(const QString& filePath, const int selectionCount)
    {
        // target：返回给调用方的冻结结果，默认不可用。
        ScannerMenuTarget target;

        // 扫描器一次只分析一个文件：多选时直接说明原因。
        if (selectionCount > 1)
        {
            target.unavailableReason = ks::i18n::sourceText(
                QStringLiteral("扫描器一次只分析一个文件，只选中一项后再试。"));
            return target;
        }

        // trimmedPath：去掉首尾空白后的候选路径；为空说明列表还没读到路径。
        const QString trimmedPath = filePath.trimmed();
        if (trimmedPath.isEmpty())
        {
            target.unavailableReason = ks::i18n::sourceText(
                QStringLiteral("没有读到文件路径，刷新列表后重试。"));
            return target;
        }

        // fileInfo：候选路径的文件信息；占位文字（如仅内核枚举可见的行）和已删除的文件在这里被拦下。
        const QFileInfo fileInfo(trimmedPath);
        if (!fileInfo.isFile())
        {
            target.unavailableReason = ks::i18n::sourceText(
                QStringLiteral("文件不存在或无法访问，扫描器只能分析磁盘上的文件。"));
            return target;
        }

        // 可用：冻结为本机分隔符路径，点击后只读这个值，不再读取当前选中行。
        target.filePath = QDir::toNativeSeparators(trimmedPath);
        return target;
    }

    // AddScannerMenuAction：见头文件说明。
    QAction* AddScannerMenuAction(
        QMenu* const menu,
        const QIcon& icon,
        const ScannerMenuTarget& target,
        const QString& availableToolTip)
    {
        if (menu == nullptr)
        {
            return nullptr;
        }

        // scannerAction：追加到菜单当前位置的“用扫描器分析映像”动作。
        QAction* const scannerAction = menu->addAction(
            icon,
            ks::i18n::sourceText(QStringLiteral("用扫描器分析映像")));

        // available：是否有可交给扫描器的冻结路径；不可用时灰显并在悬停说明里写原因。
        const bool available = !target.filePath.isEmpty();
        scannerAction->setEnabled(available);
        scannerAction->setToolTip(available ? availableToolTip : target.unavailableReason);
        return scannerAction;
    }

    // OpenFileInScannerFromMenu：见头文件说明。
    bool OpenFileInScannerFromMenu(const QString& filePath)
    {
        if (filePath.trimmed().isEmpty())
        {
            return false;
        }

        // queued：主窗口是否已排队切到扫描器页；跳转本身异步完成，只预填路径不自动扫描。
        // 找不到主窗口时跳转入口自己写日志。
        const bool queued = ks::ui::RequestOpenFileInScanner(filePath);

        // 详情窗口是独立顶层窗口：排队成功后把主窗口带到前台，用户才能看到扫描器页。
        if (queued)
        {
            bringMainWindowForward();
        }
        return queued;
    }
}
