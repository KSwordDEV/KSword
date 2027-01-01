#include "../UI/AsyncOperation.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressRun.h"
#include "ServiceDock.Internal.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../UI/MainWindowNavigation.h"
#include "../OnlineScan/SandboxUploadActions.h" // ks::online_scan::addVirusTotalSandboxMenu：右键“上传到沙箱”
#include "../theme.h"

#include <chrono>
#include <QCoreApplication>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRunnable>
#include <QSaveFile>
#include <QSet>
#include <QStringConverter>
#include <QTextStream>
#include <QThreadPool>

#include <Shellapi.h>

using namespace service_dock_detail;

namespace
{
    // kServiceActionTimeoutMs 作用：
    // - 服务启停/暂停动作等待目标状态的最长毫秒数；
    // - 这段轮询等待已经搬到后台线程，UI 线程不再被它阻塞。
    constexpr std::uint32_t kServiceActionTimeoutMs = 6000;

    // pendingServiceOperationKeySet 作用：
    // - 记录“已经派发到后台、尚未回投结果”的服务操作；
    // - ServiceDock.h 不在本次可改范围内，因此这份在途状态收敛到文件级；
    // - 只在 UI 线程读写（派发点与回投点都在 UI 线程），无需额外加锁。
    // 入参：无。
    // 返回：在途操作键集合引用。
    QSet<QString>& pendingServiceOperationKeySet()
    {
        static QSet<QString> pendingKeySet;
        return pendingKeySet;
    }

    // buildServiceOperationKey 作用：为“操作类型 + 服务”生成在途去重键。
    // 入参：operationTagText 为操作标识；serviceNameText 为服务短名。
    // 返回：大小写无关的去重键。
    QString buildServiceOperationKey(const QString& operationTagText, const QString& serviceNameText)
    {
        return operationTagText + QLatin1Char('|') + serviceNameText.trimmed().toLower();
    }

    // buildServiceRegistryPath 作用：生成服务对应注册表路径文本。
    QString buildServiceRegistryPath(const QString& serviceNameText)
    {
        return QStringLiteral("HKLM\\SYSTEM\\CurrentControlSet\\Services\\%1").arg(serviceNameText);
    }

    // openFilePropertiesByPath 作用：打开 Windows 自带的文件属性对话框（菜单“Windows 文件属性”）。
    // 入参 filePathText：目标文件路径；入参 errorTextOut：失败原因输出，可为空。
    // 返回：true 表示属性窗口已经打开。
    bool openFilePropertiesByPath(const QString& filePathText, QString* errorTextOut)
    {
        if (filePathText.trimmed().isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("文件路径为空。");
            }
            return false;
        }

        const HINSTANCE shellResult = ::ShellExecuteW(
            nullptr,
            L"properties",
            reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(filePathText).utf16()),
            nullptr,
            nullptr,
            SW_SHOW);
        if (reinterpret_cast<INT_PTR>(shellResult) <= 32)
        {
            if (errorTextOut != nullptr)
            {
                // 返回值不大于 32 表示属性窗口没有打开，常见原因是文件已被删除或移动；返回值放在末尾括号里。
                *errorTextOut = ks::i18n::sourceText(QStringLiteral("确认文件仍然存在后重试（返回值 %1）"))
                    .arg(reinterpret_cast<INT_PTR>(shellResult));
            }
            return false;
        }
        return true;
    }

    // requestLocateServiceFile：
    // - 作用：请求主窗口在 KSword 文件页进入文件所在目录并选中文件；
    // - 调用：右键菜单“在文件页定位 BinaryPath / ServiceDll”触发，入参是弹菜单前冻结的路径；
    // - 文件已删除时文件页只打开所在目录，这里不访问磁盘；
    // - 传入 filePathText：服务程序文件或 ServiceDll 的完整路径；
    // - 传出：true 表示已排队跳转；false 表示没有找到主窗口（已写日志）。
    bool requestLocateServiceFile(const QString& filePathText)
    {
        if (ks::ui::RequestLocateFileInFileDock(filePathText))
        {
            return true;
        }

        kLogEvent locateEvent; // locateEvent：本次文件页跳转失败的日志事件。
        warn << locateEvent
            << "[ServiceDock] 文件页跳转不可用, path="
            << filePathText.toStdString()
            << eol;
        return false;
    }
}



void ServiceDock::showServiceContextMenu(const QPoint& localPos)
{
    if (m_serviceTable == nullptr)
    {
        return;
    }

    QTableWidgetItem* clickedItem = m_serviceTable->itemAt(localPos);
    if (clickedItem == nullptr)
    {
        return;
    }
    if (clickedItem->row() >= 0)
    {
        m_serviceTable->selectRow(clickedItem->row());
    }

    QMenu contextMenu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* refreshAction = contextMenu.addAction(createBlueIcon(":/Icon/process_refresh.svg"), QStringLiteral("刷新当前服务"));
    QAction* startAction = contextMenu.addAction(createBlueIcon(":/Icon/process_start.svg"), QStringLiteral("启动服务"));
    QAction* stopAction = contextMenu.addAction(createBlueIcon(":/Icon/process_terminate.svg"), QStringLiteral("停止服务"));
    QAction* pauseAction = contextMenu.addAction(createBlueIcon(":/Icon/process_pause.svg"), QStringLiteral("暂停服务"));
    QAction* continueAction = contextMenu.addAction(createBlueIcon(":/Icon/process_resume.svg"), QStringLiteral("继续服务"));
    contextMenu.addSeparator();
    QAction* deleteServiceAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_clear.svg"),
        QStringLiteral("删除服务"));
    QAction* deleteServiceAndFileAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_clear.svg"),
        QStringLiteral("删除服务并删除其文件"));
    deleteServiceAction->setToolTip(QStringLiteral("删除 SCM 服务注册；SCM 不可见时删除对应注册表服务键"));
    deleteServiceAndFileAction->setToolTip(QStringLiteral("复核停止状态和文件独占引用后，删除服务注册与服务文件"));
    contextMenu.addSeparator();
    QAction* jumpProcessAction = contextMenu.addAction(createBlueIcon(":/Icon/process_details.svg"), QStringLiteral("转到进程详细信息"));
    QAction* jumpHandleAction = contextMenu.addAction(createBlueIcon(":/Icon/process_list.svg"), QStringLiteral("跳转句柄筛选"));
    contextMenu.addSeparator();
    QAction* copyNameAction = contextMenu.addAction(createBlueIcon(":/Icon/log_copy.svg"), QStringLiteral("复制服务名"));
    QAction* openRegistryAction = contextMenu.addAction(createBlueIcon(":/Icon/file_find.svg"), QStringLiteral("打开服务注册表位置"));
    // locateBinaryAction / locateServiceDllAction：首选入口，在 KSword 文件页继续查看属性、签名、哈希和占用。
    QAction* locateBinaryAction = contextMenu.addAction(createBlueIcon(":/Icon/window_picker_target.svg"), QStringLiteral("在文件页定位 BinaryPath"));
    QAction* locateServiceDllAction = contextMenu.addAction(createBlueIcon(":/Icon/window_picker_target.svg"), QStringLiteral("在文件页定位 ServiceDll"));
    // 原有 Windows 资源管理器入口保留，文案与 KSword 文件页区分开。
    QAction* openBinaryLocationAction = contextMenu.addAction(createBlueIcon(":/Icon/process_open_folder.svg"), QStringLiteral("在资源管理器中显示 BinaryPath"));
    QAction* openServiceDllLocationAction = contextMenu.addAction(createBlueIcon(":/Icon/process_open_folder.svg"), QStringLiteral("在资源管理器中显示 ServiceDll"));
    // 文件属性统一成两种：KSword 文件属性（签名、哈希、PE、占用，留在 KSword 里继续分析）
    // 和 Windows 文件属性（系统自带的属性窗口），与启动项菜单同名同去向。
    // jumpFileDockBinaryAction / jumpFileDockServiceDllAction：打开 KSword 文件属性。
    QAction* jumpFileDockBinaryAction = contextMenu.addAction(createBlueIcon(":/Icon/file_find.svg"), QStringLiteral("KSword 文件属性（BinaryPath）"));
    QAction* jumpFileDockServiceDllAction = contextMenu.addAction(createBlueIcon(":/Icon/file_find.svg"), QStringLiteral("KSword 文件属性（ServiceDll）"));
    // openBinaryPropertiesAction：打开 Windows 文件属性窗口。
    QAction* openBinaryPropertiesAction = contextMenu.addAction(createBlueIcon(":/Icon/process_details.svg"), QStringLiteral("Windows 文件属性（BinaryPath）"));

    // uploadServiceNameText / uploadImagePathText：弹菜单前冻结的服务名和映像路径，
    // 供“上传到沙箱”使用；点击时 resolver 只读这两个值，不再读取当前选中行。
    const QString uploadServiceNameText = selectedServiceName();
    // uploadServiceIndex：冻结服务在 m_serviceList 中的下标，越界时视为没有映像路径。
    const int uploadServiceIndex = findServiceIndexByName(uploadServiceNameText);
    const QString uploadImagePathText =
        (uploadServiceIndex >= 0 && uploadServiceIndex < static_cast<int>(m_serviceList.size()))
        ? m_serviceList[static_cast<std::size_t>(uploadServiceIndex)].imagePathText.trimmed()
        : QString();

    // 上传到沙箱：复用各页共用的 VirusTotal 入口（上传前的同意确认在入口内部）。
    ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [uploadServiceNameText, uploadImagePathText]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：弹菜单前冻结的服务名和映像路径。
            // 处理：没有映像路径时给出原因；有路径时原样交给统一入口，
            //       入口会去掉引号和命令行参数，并核对文件存在、可读和大小。
            // 返回：待上传路径和结果窗口顶部的来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            if (uploadImagePathText.isEmpty())
            {
                uploadTarget.errorText = ks::i18n::sourceText(QStringLiteral(
                    "这个服务没有找到程序文件，无法上传。\n可以打开服务注册表位置查看它的程序路径。"));
                return uploadTarget;
            }
            uploadTarget.filePath = uploadImagePathText;
            uploadTarget.sourceText = ks::i18n::sourceText(QStringLiteral("服务 %1"))
                .arg(uploadServiceNameText);
            return uploadTarget;
        });
    contextMenu.addSeparator();
    QAction* exportListAction = contextMenu.addAction(createBlueIcon(":/Icon/log_export.svg"), QStringLiteral("导出当前列表 TSV"));
    QAction* exportServiceJsonAction = contextMenu.addAction(createBlueIcon(":/Icon/log_export.svg"), QStringLiteral("导出当前服务 JSON"));

    startAction->setEnabled(m_startButton != nullptr && m_startButton->isEnabled());
    stopAction->setEnabled(m_stopButton != nullptr && m_stopButton->isEnabled());
    pauseAction->setEnabled(m_pauseButton != nullptr && m_pauseButton->isEnabled());
    continueAction->setEnabled(m_continueButton != nullptr && m_continueButton->isEnabled());
    refreshAction->setEnabled(m_refreshCurrentButton != nullptr && m_refreshCurrentButton->isEnabled());
    copyNameAction->setEnabled(!selectedServiceName().isEmpty());
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    const bool hasSelectedEntry = selectedIndex >= 0
        && selectedIndex < static_cast<int>(m_serviceList.size());
    deleteServiceAction->setEnabled(hasSelectedEntry);
    deleteServiceAndFileAction->setEnabled(
        hasSelectedEntry
        && !m_serviceList[static_cast<std::size_t>(selectedIndex)].imagePathText.trimmed().isEmpty());
    openRegistryAction->setEnabled(!selectedServiceName().isEmpty());
    jumpProcessAction->setEnabled(!selectedServiceName().isEmpty());
    jumpHandleAction->setEnabled(!selectedServiceName().isEmpty());
    // 程序文件与 ServiceDll 相关的各项按冻结路径是否为空决定能不能点，见下方悬停说明一段。
    exportListAction->setEnabled(m_serviceTable != nullptr && m_visibleServiceCount > 0 && !m_exportOperation->isBusy());
    exportServiceJsonAction->setEnabled(!selectedServiceName().isEmpty());

    // locateBinaryPathText / locateServiceDllPathText：弹菜单前冻结的程序文件与 ServiceDll 路径，
    // 点击“在文件页定位”时只用这两个值，不再回头读取当前选中行。
    const QString locateBinaryPathText = hasSelectedEntry
        ? m_serviceList[static_cast<std::size_t>(selectedIndex)].imagePathText.trimmed()
        : QString();
    const QString locateServiceDllPathText = hasSelectedEntry
        ? m_serviceList[static_cast<std::size_t>(selectedIndex)].serviceDllPathText.trimmed()
        : QString();
    // locateTipText：可定位时的悬停说明，提前说明文件已删除时只打开所在目录。
    const QString locateTipText = QStringLiteral("在 KSword 文件页打开所在目录并选中文件；文件已删除时只打开目录");
    // explorerTipText：Windows 资源管理器入口的悬停说明，与 KSword 文件页区分开。
    const QString explorerTipText = QStringLiteral("用 Windows 资源管理器打开所在目录");
    // kswordPropertiesTipText / windowsPropertiesTipText：两种文件属性入口的悬停说明，写明各自打开什么。
    const QString kswordPropertiesTipText = QStringLiteral("在 KSword 中查看签名、哈希、PE 信息和占用");
    const QString windowsPropertiesTipText = QStringLiteral("打开 Windows 自带的文件属性窗口");
    // binaryMissingTipText / serviceDllMissingTipText：对应文件不存在时的灰显原因。
    const QString binaryMissingTipText = QStringLiteral("这个服务没有程序文件路径");
    const QString serviceDllMissingTipText = QStringLiteral("这个服务没有配置 ServiceDll");
    // hasBinaryPath / hasServiceDllPath：程序文件、ServiceDll 是否有路径，决定各自的几项能不能点。
    const bool hasBinaryPath = !locateBinaryPathText.isEmpty();
    const bool hasServiceDllPath = !locateServiceDllPathText.isEmpty();

    // 悬停说明：程序文件与 ServiceDll 的各项在没有路径时直接灰显并写明原因，可用时写明去向。
    contextMenu.setToolTipsVisible(true);
    locateBinaryAction->setEnabled(hasBinaryPath);
    locateBinaryAction->setToolTip(hasBinaryPath ? locateTipText : binaryMissingTipText);
    locateServiceDllAction->setEnabled(hasServiceDllPath);
    locateServiceDllAction->setToolTip(hasServiceDllPath ? locateTipText : serviceDllMissingTipText);
    openBinaryLocationAction->setEnabled(hasBinaryPath);
    openBinaryLocationAction->setToolTip(hasBinaryPath ? explorerTipText : binaryMissingTipText);
    openServiceDllLocationAction->setEnabled(hasServiceDllPath);
    openServiceDllLocationAction->setToolTip(hasServiceDllPath ? explorerTipText : serviceDllMissingTipText);
    jumpFileDockBinaryAction->setEnabled(hasBinaryPath);
    jumpFileDockBinaryAction->setToolTip(hasBinaryPath ? kswordPropertiesTipText : binaryMissingTipText);
    jumpFileDockServiceDllAction->setEnabled(hasServiceDllPath);
    jumpFileDockServiceDllAction->setToolTip(hasServiceDllPath ? kswordPropertiesTipText : serviceDllMissingTipText);
    openBinaryPropertiesAction->setEnabled(hasBinaryPath);
    openBinaryPropertiesAction->setToolTip(hasBinaryPath ? windowsPropertiesTipText : binaryMissingTipText);

    QAction* selectedAction = contextMenu.exec(m_serviceTable->viewport()->mapToGlobal(localPos));
    if (selectedAction == refreshAction)
    {
        refreshSelectedService();
    }
    else if (selectedAction == startAction)
    {
        startSelectedService();
    }
    else if (selectedAction == stopAction)
    {
        stopSelectedService();
    }
    else if (selectedAction == pauseAction)
    {
        pauseSelectedService();
    }
    else if (selectedAction == continueAction)
    {
        continueSelectedService();
    }
    else if (selectedAction == deleteServiceAction)
    {
        deleteSelectedService();
    }
    else if (selectedAction == deleteServiceAndFileAction)
    {
        deleteSelectedServiceAndFile();
    }
    else if (selectedAction == jumpProcessAction)
    {
        jumpToSelectedProcessDetail();
    }
    else if (selectedAction == jumpHandleAction)
    {
        jumpToSelectedHandleFilter();
    }
    else if (selectedAction == copyNameAction)
    {
        copySelectedServiceName();
    }
    else if (selectedAction == openRegistryAction)
    {
        openSelectedServiceRegistryPath();
    }
    else if (selectedAction == locateBinaryAction)
    {
        // 只使用弹菜单前冻结的程序文件路径。
        requestLocateServiceFile(locateBinaryPathText);
    }
    else if (selectedAction == locateServiceDllAction)
    {
        // 只使用弹菜单前冻结的 ServiceDll 路径。
        requestLocateServiceFile(locateServiceDllPathText);
    }
    else if (selectedAction == openBinaryLocationAction)
    {
        openSelectedBinaryLocation();
    }
    else if (selectedAction == openServiceDllLocationAction)
    {
        openSelectedServiceDllLocation();
    }
    else if (selectedAction == openBinaryPropertiesAction)
    {
        openSelectedBinaryProperties();
    }
    else if (selectedAction == jumpFileDockBinaryAction)
    {
        jumpToFileDockBinaryDetail();
    }
    else if (selectedAction == jumpFileDockServiceDllAction)
    {
        jumpToFileDockServiceDllDetail();
    }
    else if (selectedAction == exportListAction)
    {
        exportCurrentListAsTsv();
    }
    else if (selectedAction == exportServiceJsonAction)
    {
        exportSelectedServiceAsJson();
    }
}

void ServiceDock::refreshSelectedService()
{
    const QString serviceNameText = selectedServiceName();
    if (serviceNameText.isEmpty())
    {
        return;
    }

    // 单条刷新会做 WinVerifyTrust 数字签名校验（目录签名要搜 CatRoot 并哈希文件），
    // 单个文件几十到数百毫秒，必须和全量刷新一样走后台线程。
    const QString operationKeyText = buildServiceOperationKey(QStringLiteral("refresh"), serviceNameText);
    if (pendingServiceOperationKeySet().contains(operationKeyText))
    {
        return;
    }

    const kLogEvent refreshEvent;
    info << refreshEvent
        << "[ServiceDock] 刷新单服务详情, service="
        << serviceNameText.toStdString()
        << eol;

    const int progressPid = kPro.add(this, "服务管理", "刷新单服务详情");
    // 单条刷新没有可报告的总量：任务卡片显示忙碌滑块，不写固定百分比。
    kPro.set(progressPid, "读取服务配置", 0, kProgress::kIndeterminateProgress);
    pendingServiceOperationKeySet().insert(operationKeyText);
    // refreshStrip / refreshRun：服务动作进度行及本次单条刷新的轮次；结果回投时只结束本轮。
    const QPointer<ks::ui::InlineProgressStrip> refreshStrip(serviceActionProgressStrip(this));
    const quint64 refreshRun = ks::ui::BeginInlineProgressRun(
        refreshStrip.data(),
        QStringLiteral("service_refresh_one"),
        QStringLiteral("正在刷新服务详情"),
        0);

    const int selectedIndex = findServiceIndexByName(serviceNameText);
    const bool sourceScmRecordPresent = selectedIndex >= 0
        && selectedIndex < static_cast<int>(m_serviceList.size())
        ? m_serviceList[static_cast<std::size_t>(selectedIndex)].scmRecordPresent
        : true;
    const bool sourceRegistryScanCompleted = selectedIndex >= 0
        && selectedIndex < static_cast<int>(m_serviceList.size())
        ? m_serviceList[static_cast<std::size_t>(selectedIndex)].registryScanCompleted
        : true;

    // guardedSelf 用途：后台采集可能晚于页面销毁，回投前必须验证生命周期。
    const QPointer<ServiceDock> guardedSelf(this);
    QRunnable* const refreshTask = QRunnable::create(
        [guardedSelf,
            serviceNameText,
            operationKeyText,
            progressPid,
            refreshEvent,
            sourceScmRecordPresent,
            sourceRegistryScanCompleted,
            refreshStrip,
            refreshRun]()
        {
            // 后台只做纯数据采集，产出值类型 ServiceEntry / QString。
            ServiceEntry updatedEntry;
            QString errorText;
            const bool querySucceeded = service_dock_detail::querySingleServiceSnapshot(
                serviceNameText,
                sourceScmRecordPresent,
                sourceRegistryScanCompleted,
                &updatedEntry,
                &errorText);

            QCoreApplication* const appInstance = QCoreApplication::instance();
            if (appInstance == nullptr)
            {
                return;
            }

            QMetaObject::invokeMethod(
                appInstance,
                [guardedSelf,
                    serviceNameText,
                    operationKeyText,
                    progressPid,
                    refreshEvent,
                    querySucceeded,
                    updatedEntry,
                    errorText,
                    refreshStrip,
                    refreshRun]()
                {
                    // 无论页面是否仍存活，都要先摘掉在途标记，避免残留导致后续刷新被永久拒绝。
                    pendingServiceOperationKeySet().remove(operationKeyText);
                    // 先结束本轮进度行；轮次已被其它服务动作取代时该调用不生效。
                    if (!refreshStrip.isNull())
                    {
                        ks::ui::FinishInlineProgressRun(refreshStrip.data(), refreshRun);
                    }
                    if (guardedSelf == nullptr)
                    {
                        return;
                    }

                    if (!querySucceeded)
                    {
                        kPro.finish(progressPid, kProgressState::Failure, "刷新失败");
                        err << refreshEvent
                            << "[ServiceDock] 刷新单服务详情失败, service="
                            << serviceNameText.toStdString()
                            << ", error="
                            << errorText.toStdString()
                            << eol;
                        QMessageBox::warning(
                            guardedSelf.data(),
                            QStringLiteral("服务管理"),
                            QStringLiteral("刷新服务详情失败：\n%1").arg(errorText));
                        return;
                    }

                    guardedSelf->applyServiceUpdateToCache(updatedEntry);
                    guardedSelf->rebuildServiceTable();
                    kPro.finish(progressPid, kProgressState::Success, "刷新完成");
                },
                Qt::QueuedConnection);
        });
    refreshTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(refreshTask);
}

void ServiceDock::startSelectedService()
{
    controlSelectedService(
        SERVICE_START,
        QStringLiteral("启动服务"),
        0,
        true,
        SERVICE_RUNNING,
        false);
}

void ServiceDock::stopSelectedService()
{
    controlSelectedService(
        SERVICE_STOP,
        QStringLiteral("停止服务"),
        SERVICE_CONTROL_STOP,
        false,
        SERVICE_STOPPED,
        true);
}

void ServiceDock::pauseSelectedService()
{
    controlSelectedService(
        SERVICE_PAUSE_CONTINUE,
        QStringLiteral("暂停服务"),
        SERVICE_CONTROL_PAUSE,
        false,
        SERVICE_PAUSED,
        false);
}

void ServiceDock::continueSelectedService()
{
    controlSelectedService(
        SERVICE_PAUSE_CONTINUE,
        QStringLiteral("继续服务"),
        SERVICE_CONTROL_CONTINUE,
        false,
        SERVICE_RUNNING,
        false);
}

bool ServiceDock::controlSelectedService(
    const DWORD desiredAccess,
    const QString& actionText,
    const DWORD controlCode,
    const bool useStartService,
    const DWORD expectedState,
    const bool highRiskAction)
{
    const QString serviceNameText = selectedServiceName();
    if (serviceNameText.isEmpty())
    {
        return false;
    }

    const int selectedIndex = findServiceIndexByName(serviceNameText);
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return false;
    }

    const ServiceEntry& selectedEntry = m_serviceList[static_cast<std::size_t>(selectedIndex)];
    if (isServiceStatePending(selectedEntry.currentState))
    {
        QMessageBox::information(
            this,
            QStringLiteral("服务管理"),
            QStringLiteral("当前服务处于状态切换中，请稍后再试。"));
        return false;
    }

    // 控制动作现在异步执行，同一个服务在结果回投前不允许重复下发。
    const QString operationKeyText = buildServiceOperationKey(QStringLiteral("control"), serviceNameText);
    if (pendingServiceOperationKeySet().contains(operationKeyText))
    {
        QMessageBox::information(
            this,
            QStringLiteral("服务管理"),
            QStringLiteral("当前服务处于状态切换中，请稍后再试。"));
        return false;
    }

    if (highRiskAction)
    {
        const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
            this,
            QStringLiteral("高风险动作确认"),
            QStringLiteral("确认执行“%1”？\n\n服务：%2").arg(actionText).arg(serviceNameText),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (confirmButton != QMessageBox::Yes)
        {
            return false;
        }
    }

    const kLogEvent actionEvent;
    info << actionEvent
        << "[ServiceDock] 开始执行服务动作, action="
        << actionText.toStdString()
        << ", service="
        << serviceNameText.toStdString()
        << eol;

    const int progressPid = kPro.add(this, "服务管理", actionText.toStdString() + std::string(" - ") + serviceNameText.toStdString());
    // 下发与等待状态稳定都没有可报告的总量：任务卡片显示忙碌滑块，不写固定百分比。
    kPro.set(progressPid, "下发服务控制指令", 0, kProgress::kIndeterminateProgress);
    pendingServiceOperationKeySet().insert(operationKeyText);
    // controlStrip / controlRun：服务动作进度行及本次控制的轮次；控制指令已下发后无法撤回，不提供取消。
    const QPointer<ks::ui::InlineProgressStrip> controlStrip(serviceActionProgressStrip(this));
    const quint64 controlRun = ks::ui::BeginInlineProgressRun(
        controlStrip.data(),
        QStringLiteral("service_control"),
        QStringLiteral("正在执行服务控制并等待状态稳定"),
        0);

    // 下发期间先把控制按钮置灰，给出“正在执行”的直观反馈；
    // 结果回投时统一用 syncToolbarStateWithSelection() 依据最新状态重算可用性。
    if (m_startButton != nullptr) { m_startButton->setEnabled(false); }
    if (m_stopButton != nullptr) { m_stopButton->setEnabled(false); }
    if (m_pauseButton != nullptr) { m_pauseButton->setEnabled(false); }
    if (m_continueButton != nullptr) { m_continueButton->setEnabled(false); }
    if (m_generalStartButton != nullptr) { m_generalStartButton->setEnabled(false); }
    if (m_generalStopButton != nullptr) { m_generalStopButton->setEnabled(false); }
    if (m_generalPauseButton != nullptr) { m_generalPauseButton->setEnabled(false); }
    if (m_generalContinueButton != nullptr) { m_generalContinueButton->setEnabled(false); }

    // UI layer only selects the action; ks::service owns SCM handles and Start/ControlService calls.
    // ks::service 内部会按 180ms 粒度轮询到期望状态或 kServiceActionTimeoutMs 超时，
    // 停 spooler/WSearch 这类服务经常打满超时，因此整段下发 + 等待都放到后台线程。
    // guardedSelf 用途：后台任务可能晚于页面销毁，回投前必须验证生命周期。
    const QPointer<ServiceDock> guardedSelf(this);
    const std::wstring serviceNameWide = serviceNameText.toStdWString();
    QRunnable* const controlTask = QRunnable::create(
        [guardedSelf,
            serviceNameText,
            serviceNameWide,
            actionText,
            operationKeyText,
            progressPid,
            actionEvent,
            desiredAccess,
            controlCode,
            useStartService,
            expectedState,
            controlStrip,
            controlRun]()
        {
            // 后台只做 SCM 下发与状态轮询，产出值类型结果。
            ks::service::ServiceStatus finalStatus;
            std::string errorText;
            std::uint32_t errorCode = 0;
            const bool actionOk = useStartService
                ? ks::service::StartServiceByName(
                    serviceNameWide,
                    kServiceActionTimeoutMs,
                    expectedState,
                    &finalStatus,
                    &errorText,
                    &errorCode)
                : ks::service::ControlServiceByName(
                    serviceNameWide,
                    desiredAccess,
                    controlCode,
                    kServiceActionTimeoutMs,
                    expectedState,
                    &finalStatus,
                    &errorText,
                    &errorCode);

            const DWORD finalStateValue = static_cast<DWORD>(finalStatus.currentState);

            QCoreApplication* const appInstance = QCoreApplication::instance();
            if (appInstance == nullptr)
            {
                return;
            }

            QMetaObject::invokeMethod(
                appInstance,
                [guardedSelf,
                    serviceNameText,
                    actionText,
                    operationKeyText,
                    progressPid,
                    actionEvent,
                    expectedState,
                    actionOk,
                    finalStateValue,
                    errorText,
                    errorCode,
                    controlStrip,
                    controlRun]()
                {
                    // 无论页面是否仍存活，都要先摘掉在途标记，避免残留导致后续动作被永久拒绝。
                    pendingServiceOperationKeySet().remove(operationKeyText);
                    // 先结束本轮进度行；随后的列表刷新使用自己的刷新进度行。
                    if (!controlStrip.isNull())
                    {
                        ks::ui::FinishInlineProgressRun(controlStrip.data(), controlRun);
                    }
                    if (guardedSelf == nullptr)
                    {
                        return;
                    }

                    if (!actionOk)
                    {
                        // privilegePromptHandled：权限恢复提示已展示时不再弹出通用服务失败框。
                        const bool privilegePromptHandled = ks::ui::promptForPrivilegeFailure(
                            guardedSelf.data(),
                            actionText,
                            errorCode);
                        err << actionEvent
                            << "[ServiceDock] 服务动作执行失败, action="
                            << actionText.toStdString()
                            << ", service="
                            << serviceNameText.toStdString()
                            << ", error="
                            << errorCode
                            << ", detail="
                            << errorText
                            << eol;
                        kPro.finish(progressPid, kProgressState::Failure, "执行失败");
                        guardedSelf->syncToolbarStateWithSelection();
                        if (!privilegePromptHandled)
                        {
                            QMessageBox::warning(
                                guardedSelf.data(),
                                QStringLiteral("服务管理"),
                                QStringLiteral("操作失败：\n%1").arg(QString::fromUtf8(errorText.c_str())));
                        }
                        return;
                    }

                    kPro.set(progressPid, "等待状态稳定", 0, kProgress::kIndeterminateProgress);
                    const bool waitOk = (expectedState == 0) || (finalStateValue == expectedState);
                    if (!waitOk)
                    {
                        warn << actionEvent
                            << "[ServiceDock] 服务动作已下发但状态未在超时内到达期望, action="
                            << actionText.toStdString()
                            << ", service="
                            << serviceNameText.toStdString()
                            << ", finalState="
                            << finalStateValue
                            << eol;
                    }
                    else
                    {
                        info << actionEvent
                            << "[ServiceDock] 服务动作执行成功, action="
                            << actionText.toStdString()
                            << ", service="
                            << serviceNameText.toStdString()
                            << eol;
                    }

                    kPro.set(progressPid, "刷新列表", 0, kProgress::kIndeterminateProgress);
                    guardedSelf->syncToolbarStateWithSelection();
                    guardedSelf->requestAsyncRefresh(true);
                    kPro.finish(progressPid, kProgressState::Success, "执行完成");
                },
                Qt::QueuedConnection);
        });
    controlTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(controlTask);

    // 返回值语义从“动作已完成”收敛为“动作已受理并派发到后台”。
    return true;
}


void ServiceDock::applySelectedStartType()
{
    reconcileConfigReceipt();
    if (m_configOperation->isInFlight()) return;
    const QString serviceNameText = selectedServiceName();
    if (serviceNameText.isEmpty())
    {
        return;
    }

    const int selectedIndex = findServiceIndexByName(serviceNameText);
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const ServiceEntry selectedEntry = m_serviceList[static_cast<std::size_t>(selectedIndex)];
    const auto detailRevision = m_detailRevision;
    if (isServiceStatePending(selectedEntry.currentState))
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务处于过渡态，请稍后再改启动类型。"));
        return;
    }

    const DWORD targetStartType = static_cast<DWORD>(m_startTypeCombo->currentData(Qt::UserRole).toULongLong());
    const bool targetDelayedAutoStart = m_startTypeCombo->currentData(Qt::UserRole + 1).toBool();
    const QString targetStartTypeText = m_startTypeCombo->currentText();

    if (targetStartType == SERVICE_DISABLED)
    {
        const QPointer<ServiceDock> guarded(this);
        const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
            this,
            QStringLiteral("高风险动作确认"),
            QStringLiteral("确认将服务“%1”设置为禁用吗？").arg(serviceNameText),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (!guarded || confirmButton != QMessageBox::Yes)
        {
            return;
        }
    }

    const kLogEvent changeEvent;
    info << changeEvent
        << "[ServiceDock] 开始修改启动类型, service="
        << serviceNameText.toStdString()
        << ", target="
        << targetStartTypeText.toStdString()
        << eol;

    const int progressPid = kPro.add(this, "服务管理", "修改启动类型");
    // 写入与回读没有可报告的总量：任务卡片显示忙碌滑块，不写固定百分比。
    kPro.set(progressPid, "写入启动类型", 0, kProgress::kIndeterminateProgress);

    ConfigWriteRequest request;
    request.entry = selectedEntry;
    request.detailRevision = detailRevision;
    request.kind = ConfigWriteKind::StartType;
    request.payload = std::make_shared<ConfigWritePayload>();
    request.payload->update.changeStartType = true;
    request.payload->update.startType = targetStartType;
    request.delayedAuto = targetStartType == SERVICE_AUTO_START && targetDelayedAutoStart;
    request.failureText = ks::i18n::sourceText(QStringLiteral("修改启动类型失败：\n%1"));
    request.progressPid = progressPid;
    submitConfigWrite(std::move(request));
}


void ServiceDock::copySelectedServiceName()
{
    const QString serviceNameText = selectedServiceName();
    if (serviceNameText.isEmpty())
    {
        return;
    }

    QApplication::clipboard()->setText(serviceNameText);
}

void ServiceDock::openSelectedServiceRegistryPath()
{
    const QString serviceNameText = selectedServiceName();
    if (serviceNameText.isEmpty())
    {
        return;
    }

    const QString registryPathText = buildServiceRegistryPath(serviceNameText);
    // 优先在 KSword 自己的“注册表”页定位到服务键，不再复制路径再让用户去 regedit 里粘贴。
    if (ks::ui::RequestFocusRegistryPath(registryPathText))
    {
        kLogEvent openEvent; // openEvent：本次跳转注册表页的日志事件。
        info << openEvent
            << "[ServiceDock] 跳转注册表页, path="
            << registryPathText.toStdString()
            << eol;
        return;
    }

    // 找不到主窗口时才退回旧做法：复制路径并打开 regedit，再提示用户粘贴。
    kLogEvent fallbackEvent; // fallbackEvent：退回 regedit 时的日志事件。
    warn << fallbackEvent
        << "[ServiceDock] 注册表页跳转不可用，改为复制路径并打开 regedit, path="
        << registryPathText.toStdString()
        << eol;
    QApplication::clipboard()->setText(registryPathText);
    QProcess::startDetached(QStringLiteral("regedit.exe"), {});
    QMessageBox::information(
        this,
        QStringLiteral("服务管理"),
        QStringLiteral("已复制注册表路径到剪贴板：\n%1\n\n并尝试打开 regedit。").arg(registryPathText));
}

void ServiceDock::openSelectedBinaryLocation()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const QString filePathText = m_serviceList[static_cast<std::size_t>(selectedIndex)].imagePathText.trimmed();
    if (filePathText.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务没有可定位的 BinaryPath 文件。"));
        return;
    }

    QProcess::startDetached(
        QStringLiteral("explorer.exe"),
        { QStringLiteral("/select,%1").arg(QDir::toNativeSeparators(filePathText)) });
}

void ServiceDock::openSelectedServiceDllLocation()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const QString filePathText = m_serviceList[static_cast<std::size_t>(selectedIndex)].serviceDllPathText.trimmed();
    if (filePathText.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务未配置 ServiceDll。"));
        return;
    }

    QProcess::startDetached(
        QStringLiteral("explorer.exe"),
        { QStringLiteral("/select,%1").arg(QDir::toNativeSeparators(filePathText)) });
}

void ServiceDock::openSelectedBinaryProperties()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const QString filePathText = m_serviceList[static_cast<std::size_t>(selectedIndex)].imagePathText.trimmed();
    if (filePathText.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务没有可查看属性的 BinaryPath 文件。"));
        return;
    }

    QString errorText;
    if (!openFilePropertiesByPath(filePathText, &errorText))
    {
        QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("打开文件属性失败：\n%1").arg(errorText));
    }
}

void ServiceDock::jumpToSelectedProcessDetail()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const std::uint32_t processIdValue = m_serviceList[static_cast<std::size_t>(selectedIndex)].processId;
    if (processIdValue == 0)
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务没有关联运行中 PID。"));
        return;
    }

    QWidget* mainWindowWidget = window();
    if (mainWindowWidget == nullptr)
    {
        return;
    }

    QMetaObject::invokeMethod(
        mainWindowWidget,
        "openProcessDetailByPid",
        Qt::QueuedConnection,
        Q_ARG(quint32, static_cast<quint32>(processIdValue)));
}

void ServiceDock::jumpToSelectedHandleFilter()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const std::uint32_t processIdValue = m_serviceList[static_cast<std::size_t>(selectedIndex)].processId;
    if (processIdValue == 0)
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务没有关联运行中 PID。"));
        return;
    }

    QWidget* mainWindowWidget = window();
    if (mainWindowWidget == nullptr)
    {
        return;
    }

    QMetaObject::invokeMethod(
        mainWindowWidget,
        "focusHandleDockByPid",
        Qt::QueuedConnection,
        Q_ARG(quint32, static_cast<quint32>(processIdValue)));
}

void ServiceDock::exportCurrentListAsTsv()
{
    const QPointer<ServiceDock> guarded(this);
    reconcileExportReceipt();
    if (!guarded || m_exportOperation->isInFlight()) return;
    const QString outputPath = QFileDialog::getSaveFileName(
        this,
        QStringLiteral("导出服务列表"),
        QStringLiteral("ServiceList.tsv"),
        QStringLiteral("TSV Files (*.tsv);;All Files (*.*)"));
    if (!guarded || outputPath.trimmed().isEmpty())
    {
        return;
    }

    reconcileExportReceipt();
    if (!guarded) return;
    if (m_exportOperation->isInFlight())
    {
        QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("写入导出文件失败。"));
        return;
    }
    struct Request { QString path; std::vector<ServiceEntry> entries; } request;
    request.path = outputPath;
    request.entries.reserve(static_cast<std::size_t>(m_visibleServiceCount));
    for (int row = 0; row < m_serviceTable->rowCount(); ++row)
    {
        if (ks::ui::IsTableRowExcludedByFilter(m_serviceTable, row)) continue;
        const auto* item = m_serviceTable->item(row, toServiceColumn(ServiceColumn::Name));
        if (!item) continue;
        const int index = findServiceIndexByName(item->data(kServiceNameRole).toString());
        if (index >= 0 && index < static_cast<int>(m_serviceList.size()))
            request.entries.push_back(m_serviceList[static_cast<std::size_t>(index)]);
    }
    struct Result { bool opened = false; bool committed = false; QString error; };
    m_exportPendingReceipt = true;
    // exportRun：导出服务列表的进度轮次；文件写入事务提交后不可撤回，不提供取消。
    const quint64 exportRun = ks::ui::BeginInlineProgressRun(
        serviceActionProgressStrip(this),
        QStringLiteral("service_export"),
        QStringLiteral("正在导出服务列表"),
        0);
    const auto ticket = m_exportOperation->submitTransaction<Request, Result>(std::move(request),
        [](const Request& input) {
            Result result;
            QSaveFile file(input.path);
            if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) { result.error = file.errorString(); return result; }
            result.opened = true;
            QTextStream stream(&file);
            stream.setEncoding(QStringConverter::Utf8);
            stream << "服务名\t显示名\t状态\t启动类型\tPID\t账户\tBinaryPath\tServiceDll\t来源\t风险\n";
            for (const auto& entry : input.entries)
                stream << entry.serviceNameText << '\t' << entry.displayNameText << '\t'
                    << entry.stateText << '\t' << entry.startTypeText << '\t' << entry.processId << '\t'
                    << entry.accountText << '\t' << entry.commandLineText << '\t' << entry.serviceDllPathText << '\t'
                    << entry.sourceStatusText << '\t' << entry.riskSummaryText << '\n';
            stream.flush();
            if (stream.status() != QTextStream::Ok) { result.error = file.errorString(); file.cancelWriting(); return result; }
            result.committed = file.commit();
            if (!result.committed) result.error = file.errorString();
            return result;
        },
        [this, exportRun](const Result& result, std::uint64_t) {
            m_exportPendingReceipt = false;
            // 导出已返回：先结束本轮进度行，再提示结果。
            ks::ui::FinishInlineProgressRun(serviceActionProgressStrip(this), exportRun);
            if (!result.opened)
                QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("打开导出文件失败：\n%1").arg(result.error));
            else if (!result.committed)
                QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("写入导出文件失败。"));
            return true;
        },
        [this, exportRun](std::exception_ptr) {
            m_exportPendingReceipt = false;
            // 导出失败：先结束本轮进度行，再提示。
            ks::ui::FinishInlineProgressRun(serviceActionProgressStrip(this), exportRun);
            QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("写入导出文件失败。"));
        });
    if (!ticket && guarded && m_exportPendingReceipt)
    {
        m_exportPendingReceipt = false;
        // 导出未被受理：收起刚开始的进度行。
        ks::ui::FinishInlineProgressRun(serviceActionProgressStrip(this), exportRun);
        QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("写入导出文件失败。"));
    }
}

void ServiceDock::exportSelectedServiceAsJson()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(selectedIndex)];
    const QString outputPath = QFileDialog::getSaveFileName(
        this,
        QStringLiteral("导出当前服务 JSON"),
        QStringLiteral("%1.json").arg(entry.serviceNameText),
        QStringLiteral("JSON Files (*.json);;All Files (*.*)"));
    if (outputPath.trimmed().isEmpty())
    {
        return;
    }

    QJsonObject rootObject;
    rootObject.insert(QStringLiteral("service_name"), entry.serviceNameText);
    rootObject.insert(QStringLiteral("display_name"), entry.displayNameText);
    rootObject.insert(QStringLiteral("description"), entry.descriptionText);
    rootObject.insert(QStringLiteral("state_text"), entry.stateText);
    rootObject.insert(QStringLiteral("start_type_text"), entry.startTypeText);
    rootObject.insert(QStringLiteral("service_type_text"), entry.serviceTypeText);
    rootObject.insert(QStringLiteral("error_control_text"), entry.errorControlText);
    rootObject.insert(QStringLiteral("binary_path"), entry.commandLineText);
    rootObject.insert(QStringLiteral("image_path"), entry.imagePathText);
    rootObject.insert(QStringLiteral("service_dll_path"), entry.serviceDllPathText);
    rootObject.insert(QStringLiteral("account"), entry.accountText);
    rootObject.insert(QStringLiteral("pid"), static_cast<int>(entry.processId));
    rootObject.insert(QStringLiteral("current_state"), static_cast<int>(entry.currentState));
    rootObject.insert(QStringLiteral("start_type"), static_cast<int>(entry.startTypeValue));
    rootObject.insert(QStringLiteral("service_type"), static_cast<int>(entry.serviceTypeValue));
    rootObject.insert(QStringLiteral("error_control"), static_cast<int>(entry.errorControlValue));
    rootObject.insert(QStringLiteral("delayed_auto_start"), entry.delayedAutoStart);
    rootObject.insert(QStringLiteral("source_status"), entry.sourceStatusText);
    rootObject.insert(QStringLiteral("scm_record_present"), entry.scmRecordPresent);
    rootObject.insert(QStringLiteral("registry_key_present"), entry.registryKeyPresent);
    rootObject.insert(QStringLiteral("registry_scan_completed"), entry.registryScanCompleted);
    rootObject.insert(QStringLiteral("risk_summary"), entry.riskSummaryText);

    QJsonArray riskArray;
    for (const QString& riskTagText : entry.riskTagList)
    {
        riskArray.push_back(riskTagText);
    }
    rootObject.insert(QStringLiteral("risk_tags"), riskArray);

    QSaveFile outputFile(outputPath);
    if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Text))
    {
        QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("打开导出文件失败：\n%1").arg(outputFile.errorString()));
        return;
    }

    const QJsonDocument jsonDocument(rootObject);
    outputFile.write(jsonDocument.toJson(QJsonDocument::Indented));
    if (!outputFile.commit())
    {
        QMessageBox::warning(this, QStringLiteral("服务管理"), QStringLiteral("写入导出文件失败。"));
    }
}

void ServiceDock::jumpToFileDockBinaryDetail()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const QString filePathText = m_serviceList[static_cast<std::size_t>(selectedIndex)].imagePathText.trimmed();
    if (filePathText.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务没有可分析的 BinaryPath 文件。"));
        return;
    }

    // 统一跳转入口遍历顶层窗口找主窗口，服务页浮动时同样能打开 KSword 文件属性；
    // 找不到主窗口时入口自己写日志。
    ks::ui::RequestOpenFileDetailByPath(filePathText);
}

void ServiceDock::jumpToFileDockServiceDllDetail()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    if (selectedIndex < 0 || selectedIndex >= static_cast<int>(m_serviceList.size()))
    {
        return;
    }

    const QString filePathText = m_serviceList[static_cast<std::size_t>(selectedIndex)].serviceDllPathText.trimmed();
    if (filePathText.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("服务管理"), QStringLiteral("当前服务未配置 ServiceDll。"));
        return;
    }

    // 与程序文件那一项走同一个跳转入口，服务页浮动时同样可用。
    ks::ui::RequestOpenFileDetailByPath(filePathText);
}
