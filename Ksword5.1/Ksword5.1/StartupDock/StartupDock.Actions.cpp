#include "../UI/KeyboardItemActivation.h"
#include "StartupDock.Internal.h"
#include "../UI/TableContextMenu.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../UI/MainWindowNavigation.h"

#include <QCoreApplication>
#include <QMetaObject>
#include <QSaveFile>
#include <QVBoxLayout>
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/TableRowFilterSupport.h"

using namespace startup_dock_detail;

namespace
{
    QString startupToggleActionText(const bool enabled)
    {
        return enabled
            ? startupText("startup.menu.enable", QStringLiteral("启用"))
            : startupText("startup.menu.disable", QStringLiteral("禁用"));
    }

    QString startupToggleImpactText(
        const ks::startup::StartupActionKind actionKind,
        const bool enabled)
    {
        switch (actionKind)
        {
        case ks::startup::StartupActionKind::RegistryRunValue:
            return enabled
                ? startupText(
                    "startup.dialog.toggle.impact.registry.enable",
                    QStringLiteral("将已停放的 Run 注册表值恢复到原位置；若原位置已被占用，不会覆盖现有值。"))
                : startupText(
                    "startup.dialog.toggle.impact.registry.disable",
                    QStringLiteral("将 Run 注册表值移入 KSword 的可恢复备份；原值数据会保留，便于重新启用。"));
        case ks::startup::StartupActionKind::RegistryTree:
            return startupText(
                "startup.dialog.toggle.impact.registry_tree",
                QStringLiteral("永久删除精确定位的注册表子树；此操作不会创建可恢复备份。"));
        case ks::startup::StartupActionKind::StartupFolderFile:
            return enabled
                ? startupText(
                    "startup.dialog.toggle.impact.startup_folder.enable",
                    QStringLiteral("将启动文件从 KSword 专用停放位置移回“启动”文件夹；若目标路径已存在，不会覆盖现有文件。"))
                : startupText(
                    "startup.dialog.toggle.impact.startup_folder.disable",
                    QStringLiteral("将启动文件移到 KSword 专用停放位置；文件内容会保留，之后可以重新启用。"));
        case ks::startup::StartupActionKind::ScheduledTask:
            return enabled
                ? startupText(
                    "startup.dialog.toggle.impact.task.enable",
                    QStringLiteral("重新启用计划任务，并保留其现有触发器与操作配置。"))
                : startupText(
                    "startup.dialog.toggle.impact.task.disable",
                    QStringLiteral("禁用计划任务，但保留任务定义、触发器与操作配置，之后可以重新启用。"));
        case ks::startup::StartupActionKind::ScmStartType:
            return enabled
                ? startupText(
                    "startup.dialog.toggle.impact.scm.enable",
                    QStringLiteral("把服务设置为自动启动，或把驱动设置为系统启动；不会立即启动当前服务或驱动。"))
                : startupText(
                    "startup.dialog.toggle.impact.scm.disable",
                    QStringLiteral("把服务控制管理器启动类型设为“已禁用”；当前正在运行的实例不会被停止。"));
        case ks::startup::StartupActionKind::WmiEntryRemoval:
            return startupText(
                "startup.dialog.toggle.impact.wmi.disable",
                QStringLiteral("永久删除精确匹配的 WMI 永久事件对象；此操作不会创建可恢复备份。"));
        case ks::startup::StartupActionKind::None:
        default:
            return enabled
                ? startupText(
                    "startup.dialog.toggle.impact.generic.enable",
                    QStringLiteral("后端将使用已保存的结构化定位信息恢复该启动项。"))
                : startupText(
                    "startup.dialog.toggle.impact.generic.disable",
                    QStringLiteral("后端将保留恢复信息并以可逆方式禁用该启动项。"));
        }
    }

    QString startupToggleRecoveryText(const ks::startup::StartupActionKind actionKind)
    {
        switch (actionKind)
        {
        case ks::startup::StartupActionKind::RegistryRunValue:
        case ks::startup::StartupActionKind::StartupFolderFile:
        case ks::startup::StartupActionKind::ScheduledTask:
            return startupText(
                "startup.dialog.toggle.recovery.reversible",
                QStringLiteral("此操作保留恢复信息或原始对象，可通过右键菜单尝试改回原状态。"));
        case ks::startup::StartupActionKind::ScmStartType:
            return startupText(
                "startup.dialog.toggle.recovery.scm",
                QStringLiteral("重新启用会使用默认的自动/系统启动类型，不保证恢复修改前的精确启动类型。"));
        case ks::startup::StartupActionKind::RegistryTree:
        case ks::startup::StartupActionKind::WmiEntryRemoval:
            return startupText(
                "startup.dialog.toggle.recovery.irreversible",
                QStringLiteral("此操作不可由 KSword 恢复；继续前请自行确认已有可用备份。"));
        case ks::startup::StartupActionKind::None:
        default:
            return startupText(
                "startup.dialog.toggle.recovery.generic",
                QStringLiteral("该修改可能不可恢复，请在继续前确认影响和备份。"));
        }
    }

    QString startupRiskLevelText(const ks::startup::StartupRiskLevel riskLevel)
    {
        switch (riskLevel)
        {
        case ks::startup::StartupRiskLevel::Normal:
            return startupText("startup.risk_level.normal", QStringLiteral("普通"));
        case ks::startup::StartupRiskLevel::Critical:
            return startupText("startup.risk_level.critical", QStringLiteral("严重"));
        case ks::startup::StartupRiskLevel::Elevated:
        default:
            return startupText("startup.risk_level.elevated", QStringLiteral("较高"));
        }
    }

    QString startupActionStatusText(const ks::startup::StartupActionStatus status)
    {
        switch (status)
        {
        case ks::startup::StartupActionStatus::Success:
            return startupText("startup.dialog.toggle.status.success", QStringLiteral("成功"));
        case ks::startup::StartupActionStatus::NoChange:
            return startupText("startup.dialog.toggle.status.no_change", QStringLiteral("状态未变化"));
        case ks::startup::StartupActionStatus::InvalidEntry:
            return startupText("startup.dialog.toggle.status.invalid_entry", QStringLiteral("条目无效"));
        case ks::startup::StartupActionStatus::NotSupported:
            return startupText("startup.dialog.toggle.status.not_supported", QStringLiteral("来源类型不受支持"));
        case ks::startup::StartupActionStatus::Conflict:
            return startupText("startup.dialog.toggle.status.conflict", QStringLiteral("目标位置存在冲突"));
        case ks::startup::StartupActionStatus::NotFound:
            return startupText("startup.dialog.toggle.status.not_found", QStringLiteral("来源或备份不存在"));
        case ks::startup::StartupActionStatus::AccessDenied:
            return startupText("startup.dialog.toggle.status.access_denied", QStringLiteral("权限不足"));
        case ks::startup::StartupActionStatus::WriteFailed:
            return startupText("startup.dialog.toggle.status.write_failed", QStringLiteral("写入失败"));
        case ks::startup::StartupActionStatus::VerificationFailed:
            return startupText("startup.dialog.toggle.status.verification_failed", QStringLiteral("操作后验证失败"));
        case ks::startup::StartupActionStatus::RollbackFailed:
            return startupText("startup.dialog.toggle.status.rollback_failed", QStringLiteral("回滚失败"));
        case ks::startup::StartupActionStatus::ProcessFailed:
            return startupText("startup.dialog.toggle.status.process_failed", QStringLiteral("系统命令执行失败"));
        default:
            return startupText("startup.dialog.toggle.status.unknown", QStringLiteral("未知错误"));
        }
    }

    QString startupActionFailureText(const ks::startup::ActionResult& actionResult)
    {
        const QString backendMessageText = QString::fromUtf8(
            actionResult.messageText.c_str(),
            static_cast<qsizetype>(actionResult.messageText.size())).trimmed();
        // 权限回退失败保留固定可翻译前缀，API 阶段/原始错误作为诊断后缀原样显示。
        const QString permissionPrefix = QStringLiteral("服务删除权限不足，申请额外权限后仍无法继续。");
        const QString messageText = backendMessageText.startsWith(permissionPrefix)
            ? ks::i18n::sourceText(permissionPrefix) + backendMessageText.mid(permissionPrefix.size())
            : backendMessageText.isEmpty()
            ? backendMessageText
            : ks::i18n::sourceText(backendMessageText);
        QString detailText = startupText(
            "startup.dialog.toggle.failed.details",
            QStringLiteral("状态：%1\n详细信息：%2"))
            .arg(startupActionStatusText(actionResult.status))
            .arg(messageText.isEmpty()
                ? startupText(
                    "startup.dialog.toggle.failed.no_details",
                    QStringLiteral("后端未提供附加错误信息。"))
                : messageText);

        if (actionResult.errorCode != ERROR_SUCCESS)
        {
            detailText += QStringLiteral("\n");
            detailText += startupText(
                "startup.dialog.toggle.failed.win32",
                QStringLiteral("Win32 错误：%1"))
                .arg(winErrorText(actionResult.errorCode));
        }

        if (actionResult.rollbackAttempted)
        {
            detailText += QStringLiteral("\n");
            detailText += actionResult.rollbackSucceeded
                ? startupText(
                    "startup.dialog.toggle.rollback.succeeded",
                    QStringLiteral("安全回滚：已成功恢复操作前状态。"))
                : startupText(
                    "startup.dialog.toggle.rollback.failed",
                    QStringLiteral("安全回滚：失败，请在刷新后核对启动项和备份状态。"));
        }
        return detailText;
    }

    bool isStartupPrivilegeFailure(const ks::startup::ActionResult& actionResult)
    {
        return actionResult.status == ks::startup::StartupActionStatus::AccessDenied
            || actionResult.errorCode == ERROR_ACCESS_DENIED
            || actionResult.errorCode == ERROR_PRIVILEGE_NOT_HELD
            || actionResult.errorCode == ERROR_ELEVATION_REQUIRED;
    }

    QString startupTsvField(QString fieldText)
    {
        // 用可见控制字符替代 TSV 的行/列分隔符，确保一条启动项恒定占一行。
        fieldText.replace(QChar('\t'), QStringLiteral("␉"));
        fieldText.replace(QChar('\r'), QStringLiteral("␍"));
        fieldText.replace(QChar('\n'), QStringLiteral("␊"));
        return fieldText;
    }

    QString startupEntryTsvRow(const StartupDock::StartupEntry& entry)
    {
        QStringList fieldList{
            entry.itemNameText,
            entry.publisherText,
            entry.imagePathText,
            entry.commandText,
            entry.locationText,
            ks::i18n::sourceText(entry.userText),
            buildStatusText(entry.backendEntry),
            ks::i18n::sourceText(entry.sourceTypeText),
            startupLocalizedDetailText(entry.detailText)
        };
        for (QString& fieldText : fieldList)
        {
            fieldText = startupTsvField(fieldText);
        }
        return fieldList.join(QChar('\t'));
    }

    // startupLocatableFilePath：
    // - 作用：把启动项的映像路径整理成可以交给 KSword 文件页定位的完整路径；
    // - 调用：右键菜单弹出前冻结目标、底部“在文件页定位”按钮点击时各调用一次；
    // - 只做字符串整理，不访问磁盘；文件已删除时文件页会只打开所在目录；
    // - 传入 entry：启动项缓存行；
    // - 传出：完整的本机或网络路径；没有路径或路径不完整（无法确定所在目录）时返回空串。
    QString startupLocatableFilePath(const StartupDock::StartupEntry& entry)
    {
        // imagePathText：去掉首尾空白后的映像路径；条目不支持文件定位或路径为空时直接放弃。
        const QString imagePathText = entry.imagePathText.trimmed();
        if (!entry.canOpenFileLocation || imagePathText.isEmpty())
        {
            return QString();
        }

        // 已经是完整路径（盘符或 \\ 开头）时统一成本机分隔符后原样返回。
        if (!QDir::isRelativePath(QDir::fromNativeSeparators(imagePathText)))
        {
            return QDir::toNativeSeparators(imagePathText);
        }

        // 驱动的 ImagePath 常写成 System32\drivers\xxx.sys，系统按 Windows 目录解析；
        // 这里按同样规则补成完整路径。其它分类的相对路径无法确定所在目录，返回空串。
        if (entry.category == StartupDock::StartupCategory::Drivers)
        {
            // systemRootText：当前系统的 Windows 目录（%SystemRoot%）。
            const QString systemRootText = qEnvironmentVariable("SystemRoot").trimmed();
            if (!systemRootText.isEmpty())
            {
                return QDir::toNativeSeparators(QDir(systemRootText).filePath(imagePathText));
            }
        }
        return QString();
    }

    // startupLocateFileToolTip：
    // - 作用：生成“在文件页定位”菜单项的悬停说明，禁用时写明原因；
    // - 调用：右键菜单弹出前，用已冻结的条目和路径调用；
    // - 传入 entry：右键命中的启动项；为 nullptr 表示命中的是分组节点或占位节点；
    // - 传入 locatePathText：startupLocatableFilePath 的结果；
    // - 传出：悬停说明文字。
    QString startupLocateFileToolTip(
        const StartupDock::StartupEntry* entry,
        const QString& locatePathText)
    {
        // 有完整路径：说明会去 KSword 文件页，并提前说明文件已删除时的行为。
        if (!locatePathText.isEmpty())
        {
            return startupText(
                "startup.menu.locate_in_file_dock.tip",
                QStringLiteral("在 KSword 文件页打开所在目录并选中文件；文件已删除时只打开目录"));
        }

        // 命中的不是具体启动项（注册表树的分组/占位节点）。
        if (entry == nullptr)
        {
            return startupText(
                "startup.menu.locate_in_file_dock.no_entry",
                QStringLiteral("请先选中具体的启动项"));
        }

        // 条目本身没有文件路径。
        if (!entry->canOpenFileLocation || entry->imagePathText.trimmed().isEmpty())
        {
            return startupText(
                "startup.menu.locate_in_file_dock.no_path",
                QStringLiteral("这个启动项没有文件路径"));
        }

        // 有路径但只是文件名或相对路径，无法确定所在目录。
        return startupText(
            "startup.menu.locate_in_file_dock.incomplete_path",
            QStringLiteral("路径不完整，无法确定所在目录"));
    }

    // startupKswordPropertiesToolTip：
    // - 作用：生成“KSword 文件属性”菜单项的悬停说明，禁用时写明原因；
    // - 调用：表格与注册表树两处右键菜单弹出前，用已冻结的条目和路径调用；
    // - 传入 entry：右键命中的启动项；为 nullptr 表示命中的是分组节点或占位节点；
    // - 传入 filePathText：startupLocatableFilePath 的结果，也是点击后实际打开的路径；
    // - 传出：悬停说明文字。
    QString startupKswordPropertiesToolTip(
        const StartupDock::StartupEntry* entry,
        const QString& filePathText)
    {
        // 有完整路径：说明会在 KSword 里看到哪些内容（与服务菜单同一句）。
        if (!filePathText.isEmpty())
        {
            return ks::i18n::sourceText(QStringLiteral("在 KSword 中查看签名、哈希、PE 信息和占用"));
        }

        // 命中的不是具体启动项（注册表树的分组/占位节点）。
        if (entry == nullptr)
        {
            return startupText(
                "startup.menu.locate_in_file_dock.no_entry",
                QStringLiteral("请先选中具体的启动项"));
        }

        // 条目本身没有文件路径。
        if (!entry->canOpenFileLocation || entry->imagePathText.trimmed().isEmpty())
        {
            return startupText(
                "startup.menu.locate_in_file_dock.no_path",
                QStringLiteral("这个启动项没有文件路径"));
        }

        // 有路径但只是文件名或相对路径，找不到对应的文件。
        return ks::i18n::sourceText(QStringLiteral("路径不完整，找不到对应的文件"));
    }

    // startupWindowsPropertiesToolTip：
    // - 作用：生成“Windows 文件属性”菜单项的悬停说明，禁用时写明原因；
    // - 调用：两处右键菜单设置好该项可用状态之后调用；
    // - 传入 entry：右键命中的启动项；为 nullptr 表示命中的是分组节点或占位节点；
    // - 传入 enabled：该项最终是否可点；
    // - 传出：悬停说明文字。
    QString startupWindowsPropertiesToolTip(
        const StartupDock::StartupEntry* entry,
        const bool enabled)
    {
        // 可点：写明打开的是系统自带窗口，与 KSword 文件属性区分开。
        if (enabled)
        {
            return ks::i18n::sourceText(QStringLiteral("打开 Windows 自带的文件属性窗口"));
        }

        // 命中的不是具体启动项。
        if (entry == nullptr)
        {
            return startupText(
                "startup.menu.locate_in_file_dock.no_entry",
                QStringLiteral("请先选中具体的启动项"));
        }

        // 条目没有可查看属性的文件。
        return startupText(
            "startup.menu.locate_in_file_dock.no_path",
            QStringLiteral("这个启动项没有文件路径"));
    }

    // requestLocateStartupFile：
    // - 作用：请求主窗口在 KSword 文件页进入文件所在目录并选中文件；
    // - 调用：右键菜单“在文件页定位”、底部同名按钮触发，入参必须是请求时已冻结的路径；
    // - 传入 filePathText：完整文件路径；
    // - 传出：true 表示已排队跳转；false 表示没有找到主窗口（已写日志）。
    bool requestLocateStartupFile(const QString& filePathText)
    {
        if (ks::ui::RequestLocateFileInFileDock(filePathText))
        {
            return true;
        }

        kLogEvent locateEvent; // locateEvent：本次文件页跳转失败的日志事件。
        warn << locateEvent
            << "[StartupDock] 文件页跳转不可用, path="
            << filePathText.toStdString()
            << eol;
        return false;
    }

    // startupServiceShortName：
    // - 作用：从服务/驱动启动项里取出服务短名，供“转到服务管理”定位服务页；
    // - 驱动同样登记在服务控制管理器里，服务页列出全部服务类型，可以按短名定位；
    // - 调用：右键菜单弹出前调用一次，结果冻结到点击处理；
    // - 传入 entry：启动项缓存行；
    // - 传出：服务短名；不是服务或驱动启动项时返回空串。
    QString startupServiceShortName(const StartupDock::StartupEntry& entry)
    {
        // 服务与驱动启动项的唯一键固定为 SERVICE|<短名> 或 DRIVER|<短名>。
        const QStringList uniqueIdPrefixList{
            QStringLiteral("SERVICE|"),
            QStringLiteral("DRIVER|")
        };
        for (const QString& prefixText : uniqueIdPrefixList)
        {
            if (entry.uniqueIdText.startsWith(prefixText, Qt::CaseInsensitive))
            {
                return entry.uniqueIdText.mid(prefixText.size()).trimmed();
            }
        }

        // 来源位置固定为 SCM\Service\<短名> 或 SCM\Driver\<短名>，唯一键缺失时从这里取。
        const QStringList locationPrefixList{
            QStringLiteral("SCM\\Service\\"),
            QStringLiteral("SCM\\Driver\\")
        };
        for (const QString& prefixText : locationPrefixList)
        {
            if (entry.locationText.startsWith(prefixText, Qt::CaseInsensitive))
            {
                return entry.locationText.mid(prefixText.size()).trimmed();
            }
        }
        return QString();
    }

    // kStartupActionProgressSlot：启动项“操作进度行”的槽位标识（导出与批量启用/禁用/删除共用，以轮次区分）。
    constexpr const char* kStartupActionProgressSlot = "startup_action_progress";

    // ensureStartupActionProgressStrip 作用：取回（首次时创建）刷新进度行下方的操作进度行。
    // 调用方式：在导出或批量操作提交前于 UI 线程调用；重复调用返回同一条进度行。
    // 传入：host 为启动项页面；rootLayout 为页面根布局；anchor 为刷新进度行（进度行插在它后面）。
    // 传出：进度行指针；host 或 rootLayout 为空时返回 nullptr，调用方需判空。
    ks::ui::InlineProgressStrip* ensureStartupActionProgressStrip(
        QWidget* host,
        QVBoxLayout* rootLayout,
        QWidget* anchor)
    {
        ks::ui::InlineProgressStrip* strip =
            ks::ui::EnsureInlineProgressSlot(host, rootLayout, anchor, kStartupActionProgressSlot);
        if (strip != nullptr)
        {
            // 左右留白与刷新进度行、工具行内容对齐。
            strip->setContentsMargins(6, 0, 6, 0);
        }
        return strip;
    }

    // postStartupActionProgress 作用：从后台事务线程把“已处理 / 总数”排队投递回 UI 线程。
    // 调用方式：批量操作 worker 每进入下一项前调用一次（传入已处理项数）；只携带弱指针与轮次号，不访问控件。
    // 传入：strip 为提交时的进度行（弱指针）；run 为提交时的轮次号；done/total 为已处理项数与总项数。
    // 传出：无；进度行已销毁、已结束或已开始新一轮时，UI 线程直接丢弃本次更新。
    void postStartupActionProgress(
        const QPointer<ks::ui::InlineProgressStrip>& strip,
        const quint64 run,
        const qint64 done,
        const qint64 total)
    {
        QCoreApplication* const application = QCoreApplication::instance();
        if (application == nullptr || run == 0)
        {
            return;
        }
        QMetaObject::invokeMethod(
            application,
            [strip, run, done, total]()
            {
                // UI 线程再判定轮次：旧批次的迟到进度不会覆盖新一轮。
                if (ks::ui::IsInlineProgressRunCurrent(strip.data(), run))
                {
                    strip->setProgress(done, total);
                }
            },
            Qt::QueuedConnection);
    }

}

void StartupDock::initializeConnections()
{
    connect(m_refreshButton, &QPushButton::clicked, this, [this]()
        {
            requestAsyncRefresh(true);
        });
    connect(m_exportButton, &QPushButton::clicked, this, [this]()
        {
            exportCurrentView();
        });
    connect(m_copyButton, &QPushButton::clicked, this, [this]()
        {
            copySelectedRow(currentCategory(), currentCategoryTable());
        });
    // 启用 / 禁用 / 删除所选：点击走右键菜单同一套处理函数，选中变化时刷新灰显与说明。
    connectSelectionActionButtons();
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            scheduleFilterRefresh();
        });
    connect(m_hideMicrosoftCheck, &QCheckBox::toggled, this, [this](const bool)
        {
            applyFilterAndRefresh();
        });
    connect(m_hideEmptyPathCheck, &QCheckBox::toggled, this, [this](const bool)
        {
            applyFilterAndRefresh();
        });

    const auto bindTableContextMenu =
        [this](const StartupCategory category, QTableWidget* tableWidget)
        {
            if (tableWidget == nullptr)
            {
                return;
            }
            connect(tableWidget, &QWidget::customContextMenuRequested, this, [this, category, tableWidget](const QPoint& localPos)
                {
                    showEntryContextMenu(category, tableWidget, localPos);
                });
            ks::ui::InstallKeyboardItemActivation(tableWidget);
            connect(tableWidget, &QTableWidget::cellDoubleClicked, this, [this, category, tableWidget](const int row, const int /*column*/)
                {
                    if (row < 0)
                    {
                        return;
                    }
                    // 双击与回车激活和右键首选项一致：在 KSword 文件页定位文件。
                    // 驱动的相对映像路径会补成完整路径；没有路径或路径不完整时弹出说明。
                    locateSelectedFileInFileDock(category, tableWidget);
                });
        };

    bindTableContextMenu(StartupCategory::All, m_allTable);
    bindTableContextMenu(StartupCategory::Logon, m_logonTable);
    bindTableContextMenu(StartupCategory::Services, m_servicesTable);
    bindTableContextMenu(StartupCategory::Drivers, m_driversTable);
    bindTableContextMenu(StartupCategory::Tasks, m_tasksTable);
    bindTableContextMenu(StartupCategory::ImageHijack, m_imageHijackTable);
    bindTableContextMenu(StartupCategory::Wmi, m_wmiTable);
    bindTableContextMenu(StartupCategory::Hidden, m_hiddenTable);

    if (m_registryTree != nullptr)
    {
        connect(m_registryTree, &QWidget::customContextMenuRequested, this, [this](const QPoint& localPos)
            {
                showRegistryContextMenu(localPos);
            });
        ks::ui::InstallKeyboardItemActivation(m_registryTree);
        connect(m_registryTree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* treeItem, int)
            {
                if (treeItem == nullptr)
                {
                    return;
                }

                const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
                    treeItem->data(0, kStartupTreeNodeKindRole).toInt());
                if (nodeKind == StartupTreeNodeKind::Entry)
                {
                    // 具体启动项：与右键首选项一致，在 KSword 文件页定位文件。
                    locateSelectedFileInFileDock(StartupCategory::Registry, nullptr);
                }
                else if (nodeKind == StartupTreeNodeKind::Group
                    || nodeKind == StartupTreeNodeKind::Placeholder)
                {
                    openSelectedRegistryLocation(StartupCategory::Registry, nullptr);
                }
            });
    }
}

void StartupDock::refreshAllStartupEntries()
{
    requestAsyncRefresh(true);
}

void StartupDock::showEntryContextMenu(
    const StartupCategory category,
    QTableWidget* tableWidget,
    const QPoint& localPos)
{
    if (tableWidget == nullptr || !isCategoryProjectionReady(category))
    {
        return;
    }

    QTableWidgetItem* clickedItem = tableWidget->itemAt(localPos);
    if (clickedItem == nullptr)
    {
        return;
    }
    QItemSelectionModel* const selectionModel = tableWidget->selectionModel();
    const QModelIndex clickedIndex = tableWidget->indexFromItem(clickedItem);
    if (selectionModel != nullptr && clickedIndex.isValid())
    {
        if (!selectionModel->isRowSelected(clickedIndex.row(), QModelIndex()))
        {
            selectionModel->select(
                clickedIndex,
                QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        }
        selectionModel->setCurrentIndex(clickedIndex, QItemSelectionModel::NoUpdate);
    }

    const int entryIndex = findEntryIndexByTableRow(category, clickedItem->row());
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    const StartupEntry entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    std::vector<StartupEntry> selectedEntryList;
    if (selectionModel != nullptr)
    {
        const QModelIndexList selectedRowIndexList = selectionModel->selectedRows();
        selectedEntryList.reserve(static_cast<std::size_t>(selectedRowIndexList.size()));
        for (const QModelIndex& selectedRowIndex : selectedRowIndexList)
        {
            const int selectedEntryIndex = findEntryIndexByTableRow(
                category,
                selectedRowIndex.row());
            if (selectedEntryIndex >= 0
                && selectedEntryIndex < static_cast<int>(m_entryList.size()))
            {
                selectedEntryList.push_back(
                    m_entryList.at(static_cast<std::size_t>(selectedEntryIndex)));
            }
        }
    }
    if (selectedEntryList.empty())
    {
        selectedEntryList.push_back(entry);
    }

    QMenu contextMenu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* detailAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_details.svg"),
        startupText("startup.menu.entry_details", QStringLiteral("查看启动项详细信息")));
    QAction* copyAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_copy.svg"),
        startupText("startup.menu.copy_row", QStringLiteral("复制整行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyAction, ks::ui::TableContextActionRole::CopyRows);
    // locateFilePathText：弹菜单前冻结的完整文件路径，点击“在文件页定位”时只用这个值。
    const QString locateFilePathText = startupLocatableFilePath(entry);
    // locateFileAction：首选入口，在 KSword 文件页继续查看属性、签名、哈希和占用。
    QAction* locateFileAction = contextMenu.addAction(
        createBlueIcon(":/Icon/window_picker_target.svg"),
        startupText("startup.menu.locate_in_file_dock", QStringLiteral("在文件页定位")));
    // openFileAction：保留原有的 Windows 资源管理器入口，文案与 KSword 文件页区分开。
    QAction* openFileAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_open_folder.svg"),
        startupText("startup.menu.show_in_explorer", QStringLiteral("在资源管理器中显示")));
    // kswordPropertiesAction：KSword 文件属性（签名、哈希、PE、占用），与服务菜单同名、同一个跳转入口；
    // 点击时只用上面冻结的 locateFilePathText。
    QAction* kswordPropertiesAction = contextMenu.addAction(
        createBlueIcon(":/Icon/file_find.svg"),
        ks::i18n::sourceText(QStringLiteral("KSword 文件属性")));
    // filePropertiesAction：Windows 自带的文件属性窗口。
    QAction* filePropertiesAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_details.svg"),
        ks::i18n::sourceText(QStringLiteral("Windows 文件属性")));
    QAction* openRegistryAction = contextMenu.addAction(
        createBlueIcon(":/Icon/file_find.svg"),
        startupText("startup.menu.open_registry", QStringLiteral("打开注册表位置")));
    // gotoServiceNameText：弹菜单前冻结的服务短名；服务和驱动启动项都能取到，其它分类为空。
    const QString gotoServiceNameText = startupServiceShortName(entry);
    QAction* gotoServiceAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_list.svg"),
        startupText("startup.menu.goto_service", QStringLiteral("转到服务管理")));
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [entry]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：启动项缓存行。
            // 处理：把镜像路径或命令行交给统一路径提取器。
            // 返回：待上传路径和来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            uploadTarget.filePath = entry.imagePathText;
            uploadTarget.sourceText = startupText(
                "startup.source.autostart",
                QStringLiteral("自启动项 %1"))
                .arg(entry.itemNameText);
            return uploadTarget;
        });
    contextMenu.addSeparator();
    const bool targetEnabled = !entry.enabled;
    const bool canApplyTargetStateToSelection = std::all_of(
        selectedEntryList.cbegin(),
        selectedEntryList.cend(),
        [targetEnabled](const StartupEntry& selectedEntry)
        {
            return selectedEntry.enabled == targetEnabled
                || (targetEnabled
                    ? selectedEntry.backendEntry.canEnable
                    : selectedEntry.backendEntry.canDisable);
        });
    const bool canDeleteSelection = std::all_of(
        selectedEntryList.cbegin(),
        selectedEntryList.cend(),
        [](const StartupEntry& selectedEntry)
        {
            return selectedEntry.canDelete && selectedEntry.backendEntry.canDelete;
        });
    QAction* toggleAction = contextMenu.addAction(
        createBlueIcon(targetEnabled ? ":/Icon/process_start.svg" : ":/Icon/process_pause.svg"),
        startupToggleActionText(targetEnabled));
    QAction* deleteAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_clear.svg"),
        startupText("startup.menu.delete", QStringLiteral("删除项")));
    // 悬停说明：区分 KSword 文件页与 Windows 资源管理器两个入口，禁用项写明原因。
    contextMenu.setToolTipsVisible(true);
    locateFileAction->setEnabled(!locateFilePathText.isEmpty());
    locateFileAction->setToolTip(startupLocateFileToolTip(&entry, locateFilePathText));
    openFileAction->setEnabled(entry.canOpenFileLocation);
    openFileAction->setToolTip(startupText(
        "startup.menu.show_in_explorer.tip",
        QStringLiteral("用 Windows 资源管理器打开所在目录")));
    // 两种文件属性：KSword 文件属性需要完整路径，Windows 文件属性沿用原来的判断；灰显时悬停写原因。
    kswordPropertiesAction->setEnabled(!locateFilePathText.isEmpty());
    kswordPropertiesAction->setToolTip(startupKswordPropertiesToolTip(&entry, locateFilePathText));
    filePropertiesAction->setEnabled(entry.canOpenFileLocation);
    filePropertiesAction->setToolTip(startupWindowsPropertiesToolTip(&entry, entry.canOpenFileLocation));
    if (uploadVirusTotalAction != nullptr)
    {
        uploadVirusTotalAction->setEnabled(entry.canOpenFileLocation && !entry.imagePathText.trimmed().isEmpty());
    }
    openRegistryAction->setEnabled(entry.canOpenRegistryLocation);
    // 服务页列出全部服务类型（含驱动），能取到服务短名就允许跳转；取不到时说明原因。
    gotoServiceAction->setEnabled(!gotoServiceNameText.isEmpty());
    if (gotoServiceNameText.isEmpty())
    {
        gotoServiceAction->setToolTip(startupText(
            "startup.menu.goto_service.unavailable",
            QStringLiteral("只有服务和驱动启动项能转到服务管理")));
    }
    toggleAction->setEnabled(
        canApplyTargetStateToSelection
        && !m_startupActionInProgress.load());
    deleteAction->setEnabled(
        canDeleteSelection
        && !m_startupActionInProgress.load());

    QAction* selectedAction = contextMenu.exec(tableWidget->viewport()->mapToGlobal(localPos));
    if (selectedAction == detailAction)
    {
        showSelectedEntryDetails(category, tableWidget);
    }
    else if (selectedAction == copyAction)
    {
        copySelectedRow(category, tableWidget);
    }
    else if (selectedAction == locateFileAction)
    {
        // 只使用弹菜单前冻结的路径，不再回头读取当前选中行。
        requestLocateStartupFile(locateFilePathText);
    }
    else if (selectedAction == openFileAction)
    {
        openSelectedFileLocation(category, tableWidget);
    }
    else if (selectedAction == kswordPropertiesAction)
    {
        // 与服务菜单“KSword 文件属性”同一个跳转入口；找不到主窗口时入口自己写日志。
        ks::ui::RequestOpenFileDetailByPath(locateFilePathText);
    }
    else if (selectedAction == filePropertiesAction)
    {
        openSelectedFileProperties(category, tableWidget);
    }
    else if (selectedAction == openRegistryAction)
    {
        openSelectedRegistryLocation(category, tableWidget);
    }
    else if (selectedAction == gotoServiceAction)
    {
        // 统一跳转入口会遍历顶层窗口找主窗口，Dock 浮动时同样可用。
        if (!ks::ui::RequestFocusServiceByName(gotoServiceNameText))
        {
            kLogEvent gotoServiceEvent; // gotoServiceEvent：本次转到服务页失败的日志事件。
            warn << gotoServiceEvent
                << "[StartupDock] 服务页跳转不可用, service="
                << gotoServiceNameText.toStdString()
                << eol;
        }
    }
    else if (selectedAction == uploadVirusTotalAction)
    {
        return;
    }
    else if (selectedAction == toggleAction)
    {
        setStartupEntriesEnabled(std::move(selectedEntryList), targetEnabled);
    }
    else if (selectedAction == deleteAction)
    {
        deleteStartupEntries(std::move(selectedEntryList));
    }
}

void StartupDock::showRegistryContextMenu(const QPoint& localPos)
{
    if (!isCategoryProjectionReady(StartupCategory::Registry)) return;
    if (m_registryTree == nullptr)
    {
        return;
    }

    QTreeWidgetItem* treeItem = m_registryTree->itemAt(localPos);
    if (treeItem == nullptr)
    {
        return;
    }

    m_registryTree->setCurrentItem(treeItem);

    const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
        treeItem->data(0, kStartupTreeNodeKindRole).toInt());
    const int entryIndex = findEntryIndexByRegistryTreeItem(treeItem);
    const QString locationText = treeItem->data(0, kStartupTreeLocationRole).toString().trimmed();

    QMenu contextMenu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* detailAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_details.svg"),
        startupText("startup.menu.entry_details", QStringLiteral("查看启动项详细信息")));
    QAction* copyAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_copy.svg"),
        startupText("startup.menu.copy", QStringLiteral("复制")));
    // locateFileAction：首选入口，在 KSword 文件页继续查看属性、签名、哈希和占用。
    QAction* locateFileAction = contextMenu.addAction(
        createBlueIcon(":/Icon/window_picker_target.svg"),
        startupText("startup.menu.locate_in_file_dock", QStringLiteral("在文件页定位")));
    // openFileAction：保留原有的 Windows 资源管理器入口，文案与 KSword 文件页区分开。
    QAction* openFileAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_open_folder.svg"),
        startupText("startup.menu.show_in_explorer", QStringLiteral("在资源管理器中显示")));
    // kswordPropertiesAction：KSword 文件属性，与表格菜单、服务菜单同名同去向；
    // 点击时只用下面冻结的 registryLocatePathText。
    QAction* kswordPropertiesAction = contextMenu.addAction(
        createBlueIcon(":/Icon/file_find.svg"),
        ks::i18n::sourceText(QStringLiteral("KSword 文件属性")));
    // filePropertiesAction：Windows 自带的文件属性窗口。
    QAction* filePropertiesAction = contextMenu.addAction(
        createBlueIcon(":/Icon/process_details.svg"),
        ks::i18n::sourceText(QStringLiteral("Windows 文件属性")));
    QAction* openRegistryAction = contextMenu.addAction(
        createBlueIcon(":/Icon/file_find.svg"),
        startupText("startup.menu.open_registry", QStringLiteral("打开注册表位置")));
    const bool hasRegistryEntry =
        entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size());
    const StartupEntry registryEntry = hasRegistryEntry
        ? m_entryList.at(static_cast<std::size_t>(entryIndex))
        : StartupEntry{};
    // locateNodeIsEntry：右键命中的是具体启动项（分组/占位节点没有文件可定位）。
    const bool locateNodeIsEntry = hasRegistryEntry
        && nodeKind != StartupTreeNodeKind::Group
        && nodeKind != StartupTreeNodeKind::Placeholder;
    // registryLocatePathText：弹菜单前冻结的完整文件路径，点击“在文件页定位”时只用这个值。
    const QString registryLocatePathText = locateNodeIsEntry
        ? startupLocatableFilePath(registryEntry)
        : QString();
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [hasRegistryEntry, registryEntry]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：高级注册表树当前叶子条目。
            // 处理：只有叶子条目才从 imagePathText 提取上传文件。
            // 返回：待上传路径和来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            if (!hasRegistryEntry)
            {
                uploadTarget.errorText = startupText(
                    "startup.upload.error.invalid_node",
                    QStringLiteral("当前注册表节点不是可上传的启动项。"));
                return uploadTarget;
            }
            uploadTarget.filePath = registryEntry.imagePathText;
            uploadTarget.sourceText = startupText(
                "startup.source.autostart_registry",
                QStringLiteral("自启动注册表项 %1"))
                .arg(registryEntry.itemNameText);
            return uploadTarget;
        });
    contextMenu.addSeparator();
    const bool targetEnabled = !hasRegistryEntry || !registryEntry.enabled;
    QAction* toggleAction = contextMenu.addAction(
        createBlueIcon(targetEnabled ? ":/Icon/process_start.svg" : ":/Icon/process_pause.svg"),
        startupToggleActionText(targetEnabled));
    QAction* deleteAction = contextMenu.addAction(
        createBlueIcon(":/Icon/log_clear.svg"),
        startupText("startup.menu.delete", QStringLiteral("删除项")));

    if (nodeKind == StartupTreeNodeKind::Group
        || nodeKind == StartupTreeNodeKind::Placeholder)
    {
        openFileAction->setEnabled(false);
        filePropertiesAction->setEnabled(false);
        if (uploadVirusTotalAction != nullptr)
        {
            uploadVirusTotalAction->setEnabled(false);
        }
        openRegistryAction->setEnabled(!locationText.isEmpty());
        toggleAction->setEnabled(false);
        deleteAction->setEnabled(false);
    }
    else if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
    {
        const StartupEntry& entry = registryEntry;
        openFileAction->setEnabled(entry.canOpenFileLocation);
        filePropertiesAction->setEnabled(entry.canOpenFileLocation);
        if (uploadVirusTotalAction != nullptr)
        {
            uploadVirusTotalAction->setEnabled(entry.canOpenFileLocation && !entry.imagePathText.trimmed().isEmpty());
        }
        openRegistryAction->setEnabled(entry.canOpenRegistryLocation);
        const bool toggleSupported = targetEnabled
            ? entry.backendEntry.canEnable
            : entry.backendEntry.canDisable;
        toggleAction->setEnabled(
            toggleSupported
            && !m_startupActionInProgress.load());
        deleteAction->setEnabled(
            entry.canDelete
            && !m_startupActionInProgress.load());
    }
    else
    {
        openFileAction->setEnabled(false);
        filePropertiesAction->setEnabled(false);
        if (uploadVirusTotalAction != nullptr)
        {
            uploadVirusTotalAction->setEnabled(false);
        }
        openRegistryAction->setEnabled(false);
        toggleAction->setEnabled(false);
        deleteAction->setEnabled(false);
    }

    // 悬停说明：区分 KSword 文件页与 Windows 资源管理器两个入口，禁用项写明原因。
    contextMenu.setToolTipsVisible(true);
    locateFileAction->setEnabled(!registryLocatePathText.isEmpty());
    locateFileAction->setToolTip(startupLocateFileToolTip(
        locateNodeIsEntry ? &registryEntry : nullptr,
        registryLocatePathText));
    openFileAction->setToolTip(startupText(
        "startup.menu.show_in_explorer.tip",
        QStringLiteral("用 Windows 资源管理器打开所在目录")));
    // 两种文件属性：KSword 文件属性按冻结路径决定能不能点；Windows 文件属性沿用上面按节点类型设好的可用状态。
    kswordPropertiesAction->setEnabled(!registryLocatePathText.isEmpty());
    kswordPropertiesAction->setToolTip(startupKswordPropertiesToolTip(
        locateNodeIsEntry ? &registryEntry : nullptr,
        registryLocatePathText));
    filePropertiesAction->setToolTip(startupWindowsPropertiesToolTip(
        locateNodeIsEntry ? &registryEntry : nullptr,
        filePropertiesAction->isEnabled()));

    QAction* selectedAction = contextMenu.exec(m_registryTree->viewport()->mapToGlobal(localPos));
    if (selectedAction == detailAction)
    {
        showSelectedEntryDetails(StartupCategory::Registry, nullptr);
    }
    else if (selectedAction == copyAction)
    {
        copySelectedRow(StartupCategory::Registry, nullptr);
    }
    else if (selectedAction == locateFileAction)
    {
        // 只使用弹菜单前冻结的路径，不再回头读取当前树节点。
        requestLocateStartupFile(registryLocatePathText);
    }
    else if (selectedAction == openFileAction)
    {
        openSelectedFileLocation(StartupCategory::Registry, nullptr);
    }
    else if (selectedAction == kswordPropertiesAction)
    {
        // 只使用弹菜单前冻结的路径，不再回头读取当前树节点。
        ks::ui::RequestOpenFileDetailByPath(registryLocatePathText);
    }
    else if (selectedAction == filePropertiesAction)
    {
        openSelectedFileProperties(StartupCategory::Registry, nullptr);
    }
    else if (selectedAction == openRegistryAction)
    {
        openSelectedRegistryLocation(StartupCategory::Registry, nullptr);
    }
    else if (selectedAction == uploadVirusTotalAction)
    {
        return;
    }
    else if (selectedAction == toggleAction && hasRegistryEntry)
    {
        setStartupEntryEnabled(registryEntry, targetEnabled);
    }
    else if (selectedAction == deleteAction && hasRegistryEntry)
    {
        deleteStartupEntry(registryEntry);
    }
}

void StartupDock::openSelectedFileLocation(const StartupCategory category, QTableWidget* tableWidget)
{
    int entryIndex = -1;
    if (category == StartupCategory::Registry)
    {
        entryIndex = findEntryIndexByRegistryTreeItem(
            m_registryTree != nullptr ? m_registryTree->currentItem() : nullptr);
    }
    else if (tableWidget != nullptr && tableWidget->currentRow() >= 0)
    {
        entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
    }
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    if (!entry.canOpenFileLocation || entry.imagePathText.trimmed().isEmpty())
    {
        QMessageBox::information(
            this,
            startupText("startup.dialog.title", QStringLiteral("启动项")),
            startupText(
                "startup.dialog.open_file.no_path",
                QStringLiteral("该条目没有可打开的文件路径。")));
        return;
    }

    QProcess::startDetached(
        QStringLiteral("explorer.exe"),
        { QStringLiteral("/select,%1").arg(QDir::toNativeSeparators(entry.imagePathText)) });
}

void StartupDock::locateSelectedFileInFileDock(const StartupCategory category, QTableWidget* tableWidget)
{
    // entryIndex：当前行或当前树节点对应的启动项缓存下标，-1 表示没有可用条目。
    int entryIndex = -1;
    if (category == StartupCategory::Registry)
    {
        entryIndex = findEntryIndexByRegistryTreeItem(
            m_registryTree != nullptr ? m_registryTree->currentItem() : nullptr);
    }
    else if (tableWidget != nullptr && tableWidget->currentRow() >= 0)
    {
        entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
    }
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    // 点击时立即冻结路径：先整理成完整路径，再交给文件页导航。
    const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    const QString locatePathText = startupLocatableFilePath(entry);
    if (locatePathText.isEmpty())
    {
        // 没有路径与路径不完整分开提示，后者引导用户去详细信息里看完整命令。
        const bool hasNoPath = !entry.canOpenFileLocation || entry.imagePathText.trimmed().isEmpty();
        QMessageBox::information(
            this,
            startupText("startup.dialog.title", QStringLiteral("启动项")),
            hasNoPath
                ? startupText(
                    "startup.dialog.open_file.no_path",
                    QStringLiteral("该条目没有可打开的文件路径。"))
                : startupText(
                    "startup.dialog.locate_file.incomplete_path",
                    QStringLiteral("文件路径不完整，无法在文件页定位。可以在详细信息里查看完整命令。")));
        return;
    }
    requestLocateStartupFile(locatePathText);
}

void StartupDock::openSelectedRegistryLocation(const StartupCategory category, QTableWidget* tableWidget)
{
    QString locationText;
    if (category == StartupCategory::Registry)
    {
        QTreeWidgetItem* currentItem = (m_registryTree != nullptr) ? m_registryTree->currentItem() : nullptr;
        if (currentItem == nullptr)
        {
            return;
        }

        const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
            currentItem->data(0, kStartupTreeNodeKindRole).toInt());
        if (nodeKind == StartupTreeNodeKind::Group || nodeKind == StartupTreeNodeKind::Placeholder)
        {
            locationText = currentItem->data(0, kStartupTreeLocationRole).toString().trimmed();
        }
        else
        {
            const int entryIndex = findEntryIndexByRegistryTreeItem(currentItem);
            if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
            {
                locationText = m_entryList.at(static_cast<std::size_t>(entryIndex)).locationText;
            }
        }
    }
    else if (tableWidget != nullptr && tableWidget->currentRow() >= 0)
    {
        const int entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
        if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
        {
            locationText = m_entryList.at(static_cast<std::size_t>(entryIndex)).locationText;
        }
    }
    if (locationText.trimmed().isEmpty())
    {
        QMessageBox::information(
            this,
            startupText("startup.dialog.title", QStringLiteral("启动项")),
            startupText(
                "startup.dialog.open_registry.no_path",
                QStringLiteral("该条目没有可打开的注册表位置。")));
        return;
    }

    // 优先在 KSword 自己的“注册表”页定位到该键，不再复制路径再让用户去 regedit 里粘贴。
    const QString registryPathText = locationText.trimmed(); // registryPathText：去掉首尾空白后的注册表键路径。
    if (ks::ui::RequestFocusRegistryPath(registryPathText))
    {
        kLogEvent openEvent; // openEvent：本次跳转注册表页的日志事件。
        info << openEvent
            << "[StartupDock] 跳转注册表页, path="
            << registryPathText.toStdString()
            << eol;
        return;
    }

    // 找不到主窗口时才退回旧做法：复制路径并打开 regedit，再提示用户粘贴。
    kLogEvent fallbackEvent; // fallbackEvent：退回 regedit 时的日志事件。
    warn << fallbackEvent
        << "[StartupDock] 注册表页跳转不可用，改为复制路径并打开 regedit, path="
        << registryPathText.toStdString()
        << eol;
    QApplication::clipboard()->setText(locationText);
    QProcess::startDetached(QStringLiteral("regedit.exe"), {});
    QMessageBox::information(
        this,
        startupText("startup.dialog.title", QStringLiteral("启动项")),
        startupText(
            "startup.dialog.open_registry.success",
            QStringLiteral("已复制注册表路径到剪贴板，并尝试打开 regedit。")));
}

void StartupDock::copySelectedRow(const StartupCategory category, QTableWidget* tableWidget)
{
    if (category == StartupCategory::Registry)
    {
        QTreeWidgetItem* currentItem = (m_registryTree != nullptr) ? m_registryTree->currentItem() : nullptr;
        if (currentItem == nullptr)
        {
            return;
        }

        const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
            currentItem->data(0, kStartupTreeNodeKindRole).toInt());
        if (nodeKind == StartupTreeNodeKind::Group || nodeKind == StartupTreeNodeKind::Placeholder)
        {
            QApplication::clipboard()->setText(currentItem->data(0, kStartupTreeLocationRole).toString());
            return;
        }

        const int entryIndex = findEntryIndexByRegistryTreeItem(currentItem);
        if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
        {
            return;
        }

        const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
        QApplication::clipboard()->setText(startupEntryTsvRow(entry));
        return;
    }

    if (tableWidget == nullptr || tableWidget->currentRow() < 0)
    {
        return;
    }

    const int entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    QApplication::clipboard()->setText(startupEntryTsvRow(entry));
}

void StartupDock::settleExportReceipt(const QString& errorText)
{
    // 导出的全部出口（写入完成、失败、未提交、未取得回执）都经过这里：先结束导出那一轮进度行。
    ks::ui::FinishInlineProgressOwner(
        ks::ui::FindInlineProgressSlot(this, kStartupActionProgressSlot),
        QStringLiteral("startup_export"));
    m_exportPendingReceipt = false;
    m_exportReceiptPath.clear();
    if (m_exportButton) m_exportButton->setEnabled(isCategoryProjectionReady(currentCategory()) && !m_exportOperation->isInFlight());
    if (!errorText.isEmpty())
        QMessageBox::warning(this, startupText("startup.dialog.title", QStringLiteral("启动项")), errorText);
}

void StartupDock::reconcileExportReceipt()
{
    if (m_exportButton) m_exportButton->setEnabled(isCategoryProjectionReady(currentCategory()) && !m_exportOperation->isInFlight());
    if (m_exportPendingReceipt && !m_exportOperation->isInFlight())
        settleExportReceipt(ks::i18n::sourceText(QStringLiteral("导出未返回有效回执，请检查目标文件后再重试。"))
            + QLatin1Char('\n') + m_exportReceiptPath);
}

void StartupDock::exportCurrentView()
{
    const QPointer<StartupDock> guarded(this);
    reconcileExportReceipt();
    if (!guarded || !isCategoryProjectionReady(currentCategory()) || m_exportOperation->isInFlight()) return;
    const QString outputPath = QFileDialog::getSaveFileName(this,
        startupText("startup.dialog.export.title", QStringLiteral("导出启动项")), QStringLiteral("StartupEntries.txt"),
        QStringLiteral("Text Files (*.txt);;All Files (*.*)"));
    if (!guarded || outputPath.trimmed().isEmpty()) return;
    reconcileExportReceipt();
    if (!guarded) return;
    if (!isCategoryProjectionReady(currentCategory()) || m_exportOperation->isInFlight())
    {
        QMessageBox::warning(this, startupText("startup.dialog.title", QStringLiteral("启动项")),
            ks::i18n::sourceText(QStringLiteral("本次导出请求未提交，请稍后重试。")));
        return;
    }
    struct Request {
        QString path; QStringList headers; QVector<StartupEntry> sourceRows; QVector<int> rowIndices;
        QHash<QString, QString> texts; ks::i18n::SourceTextSnapshot language;
    } request;
    request.path = outputPath;
    request.sourceRows = m_entryList; // Frozen shared complete source, no per-entry GUI copy.
    request.headers = startupTableHeaders();
    request.language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    const auto captureText = [&request](const char* key, const QString& source) {
        request.texts.insert(QString::fromLatin1(key), startupText(key, source));
    };
    captureText("startup.value.enabled", QStringLiteral("启用"));
    captureText("startup.value.disabled", QStringLiteral("禁用"));
    captureText("startup.value.scm.boot", QStringLiteral("引导启动"));
    captureText("startup.value.scm.system", QStringLiteral("系统启动"));
    captureText("startup.value.scm.automatic", QStringLiteral("自动启动"));
    captureText("startup.value.scm.manual", QStringLiteral("手动启动"));
    captureText("startup.value.scm.disabled", QStringLiteral("已禁用"));
    captureText("startup.detail.scheduled_task", QStringLiteral("状态：%1；触发器：%2；描述：%3"));
    captureText("startup.detail.backup_record", QStringLiteral("KSword 备份记录：%1"));
    captureText("startup.detail.parking_path", QStringLiteral("KSword 暂存路径：%1"));
    const auto appendEntry = [&request](const int index) {
        if (index >= 0 && index < request.sourceRows.size()) request.rowIndices.push_back(index);
    };
    const auto category = currentCategory();
    if (category == StartupCategory::Registry)
    {
        if (!m_registryTree) return;
        for (int root = 0; root < m_registryTree->topLevelItemCount(); ++root)
        {
            const auto* group = m_registryTree->topLevelItem(root);
            if (!group) continue;
            for (int child = 0; child < group->childCount(); ++child)
                appendEntry(findEntryIndexByRegistryTreeItem(group->child(child)));
        }
    }
    else
    {
        const auto* table = currentCategoryTable();
        if (!table) return;
        request.rowIndices.reserve(table->rowCount());
        for (int row = 0; row < table->rowCount(); ++row)
            if (!ks::ui::IsTableRowExcludedByFilter(table, row))
                appendEntry(findEntryIndexByTableRow(category, row));
    }
    struct Result { bool committed = false; QString error; };
    m_exportPendingReceipt = true;
    m_exportReceiptPath = outputPath;
    // 操作进度行：写文件是已接受的事务，不提供取消，只显示忙碌状态与用时；settleExportReceipt 统一结束。
    ks::ui::BeginInlineProgressRun(
        ensureStartupActionProgressStrip(this, m_rootLayout, m_refreshProgressStrip),
        QStringLiteral("startup_export"),
        QStringLiteral("正在导出启动项"),
        0);
    const auto ticket = m_exportOperation->submitTransaction<Request, Result>(std::move(request),
        [](const Request& input) {
            Result result;
            QSaveFile file(input.path);
            if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) { result.error = file.errorString(); return result; }
            QTextStream stream(&file);
            stream.setEncoding(QStringConverter::Utf8);
            stream << input.headers.join(QChar('\t')) << '\n';
            const StartupContextResolver context = [&input](const char* key, const QString& source) {
                return input.texts.value(QString::fromLatin1(key), source);
            };
            const StartupSourceResolver source = [&input](const QString& value) { return input.language.sourceText(value); };
            for (const int index : input.rowIndices)
            {
                const auto& row = input.sourceRows.at(index);
                QStringList fields{row.itemNameText, row.publisherText, row.imagePathText, row.commandText, row.locationText,
                    source(row.userText), formatStartupStatusText(row.backendEntry.actionKind, row.backendEntry.actionLocator.serviceStartMode, row.backendEntry.enabled, context),
                    source(row.sourceTypeText), formatStartupDetailText(row.detailText, context, source)};
                for (QString& field : fields) field = startupTsvField(field);
                stream << fields.join(QChar('\t')) << '\n';
            }
            stream.flush();
            if (stream.status() != QTextStream::Ok) { result.error = file.errorString(); file.cancelWriting(); return result; }
            result.committed = file.commit();
            if (!result.committed) result.error = file.errorString();
            return result;
        },
        [this](const Result& result, std::uint64_t) {
            settleExportReceipt(result.committed ? QString() : startupText("startup.dialog.export.failed", QStringLiteral("导出失败：%1")).arg(result.error));
            return true;
        },
        [this, outputPath](std::exception_ptr) {
            settleExportReceipt(ks::i18n::sourceText(QStringLiteral("导出未返回有效回执，请检查目标文件后再重试。")) + QLatin1Char('\n') + outputPath);
        });
    if (!ticket && guarded && m_exportPendingReceipt)
        settleExportReceipt(ks::i18n::sourceText(QStringLiteral("本次导出请求未提交，请稍后重试。")));
}

void StartupDock::scheduleFilterRefresh()
{
    m_filterRefreshPending = true;
    m_filterRefreshTimer->start();
    if (m_exportButton) m_exportButton->setEnabled(false);
    if (m_copyButton) m_copyButton->setEnabled(false);
    if (auto* table = currentCategoryTable()) table->setEnabled(false);
    else if (m_registryTree) m_registryTree->setEnabled(false);
    // 筛选重投影期间所选条目会变：启用 / 禁用 / 删除所选同步灰显。
    refreshSelectionActionButtons();
}

void StartupDock::applyFilterAndRefresh()
{
    rebuildAllTables();
}

void StartupDock::reportUnknownStartupAction()
{
    const QString title = m_actionReceiptTitle;
    const QStringList targets = m_actionReceiptTargets;
    // 回执缺失（失败回调或投递被丢弃）：按操作种类结束批量操作那一轮进度行。
    ks::ui::FinishInlineProgressOwner(
        ks::ui::FindInlineProgressSlot(this, kStartupActionProgressSlot),
        QStringLiteral("startup_action"));
    m_actionPendingReceipt = false;
    m_startupActionInProgress.store(false);
    m_actionReceiptTitle.clear();
    m_actionReceiptTargets.clear();
    // 操作已结束（回执缺失）：工具栏所选动作恢复可用判断。
    refreshSelectionActionButtons();
    const QPointer<StartupDock> guarded(this);
    refreshAllStartupEntries();
    if (!guarded) return;
    QMessageBox::warning(this, title,
        ks::i18n::sourceText(QStringLiteral("启动项操作未返回有效回执，最终状态待核实。请刷新核对后再决定是否重试。"))
            + QStringLiteral("\n\n") + targets.join(QLatin1Char('\n')));
}

void StartupDock::reconcileStartupActionReceipt()
{
    if (m_actionPendingReceipt && !m_actionOperation->isInFlight()) reportUnknownStartupAction();
}

void StartupDock::submitStartupAction(std::vector<ks::startup::StartupEntry> entries,
    const bool remove, const bool enabled, const QString& title, const QStringList& targets,
    std::function<void(const StartupKnownActionResults&)> completion)
{
    if (m_actionOperation->isInFlight())
    {
        m_startupActionInProgress.store(false);
        refreshSelectionActionButtons();
        QMessageBox::warning(this, title, ks::i18n::sourceText(QStringLiteral("本次启动项操作未提交，请稍后重试。")));
        return;
    }
    struct Request
    {
        std::vector<ks::startup::StartupEntry> entries; // entries：本次要处理的启动项快照。
        bool remove;                                     // remove：true 为删除，false 为启用/禁用。
        bool enabled;                                    // enabled：启用/禁用时的目标状态。
        QStringList targets;                             // targets：与 entries 一一对应的日志目标文字。
        QPointer<ks::ui::InlineProgressStrip> progressStrip; // progressStrip：提交时的操作进度行（弱指针，只在 UI 线程解引用）。
        quint64 progressRun = 0;                         // progressRun：提交时的进度轮次号，迟到进度据此丢弃。
    } request{std::move(entries), remove, enabled, targets};
    struct Result { StartupKnownActionResults known; std::vector<std::size_t> unknown; };
    const QPointer<StartupDock> guarded(this);
    // 操作进度行：逐项执行系统写入，显示“已处理 / 总数”；事务已提交后不可取消（不显示取消按钮）。
    // progressStrip：本次批量操作使用的操作进度行（首次时创建）。
    ks::ui::InlineProgressStrip* const progressStrip =
        ensureStartupActionProgressStrip(this, m_rootLayout, m_refreshProgressStrip);
    // progressRun：本次批量操作的进度轮次号；结果、失败与未提交都按它结束进度行。
    const quint64 progressRun = ks::ui::BeginInlineProgressRun(
        progressStrip,
        QStringLiteral("startup_action"),
        remove ? QStringLiteral("正在删除启动项") : QStringLiteral("正在修改启动项状态"),
        static_cast<qint64>(request.entries.size()));
    request.progressStrip = progressStrip;
    request.progressRun = progressRun;
    // 操作已开始（调用方已占用忙碌标记）：工具栏所选动作灰显，悬停说明写明正在执行。
    refreshSelectionActionButtons();
    const QPointer<ks::ui::InlineProgressStrip> progressGuard(progressStrip);
    const auto ticket = m_actionOperation->submitTransaction<Request, Result>(std::move(request),
        [](const Request& input) {
            Result result;
            result.known.reserve(input.entries.size());
            result.unknown.reserve(input.entries.size());
            // totalCount：本批条目总数，与进度行的总量一致。
            const qint64 totalCount = static_cast<qint64>(input.entries.size());
            for (std::size_t index = 0; index < input.entries.size(); ++index)
            {
                // 每进入下一项前投递已处理项数；单项可能耗时数秒（如服务删除重试）。
                postStartupActionProgress(input.progressStrip, input.progressRun,
                    static_cast<qint64>(index), totalCount);
                ks::startup::ActionResult action;
                kLogEvent actionEvent; // 同一条目的权限告警与最终回执共用事件，便于追踪。
                try
                {
                    // 后台同步告警不弹阻塞窗口；实际额外权限申请由后端完成并回报结果。
                    const auto permissionWarning = [&input, index, &actionEvent]() {
                        warn << actionEvent
                            << ks::i18n::sourceText(QStringLiteral("服务删除权限不足，已请求额外权限，正在尝试临时接管服务对象并重试。"))
                                   .toStdString()
                            << " target=" << input.targets.value(static_cast<qsizetype>(index)).toStdString()
                            << eol;
                    };
                    action = input.remove ? ks::startup::DeleteStartupEntry(input.entries[index], permissionWarning)
                        : ks::startup::SetStartupEntryEnabled(input.entries[index], input.enabled);
                }
                catch (...)
                {
                    result.unknown.push_back(index);
                    err << actionEvent << "[StartupDock] accepted mutation outcome unknown, target="
                        << input.targets.value(static_cast<qsizetype>(index)).toStdString() << eol;
                    continue;
                }
                result.known.emplace_back(index, std::move(action));
                const auto& receipt = result.known.back().second;
                // SCM 删除是提交标记，不保证条目已消失；把后端真实回执显示在告警日志中。
                if (input.remove && receipt.success
                    && input.entries[index].actionKind == ks::startup::StartupActionKind::ScmStartType)
                {
                    warn << actionEvent
                        << ks::i18n::sourceText(QStringLiteral("服务删除请求已处理；若仍能枚举到条目，请等待服务停止及相关句柄关闭。"))
                               .toStdString()
                        << " target=" << input.targets.value(static_cast<qsizetype>(index)).toStdString()
                        << eol;
                }
                info << actionEvent << "[StartupDock] accepted mutation receipt, target="
                    << input.targets.value(static_cast<qsizetype>(index)).toStdString()
                    << ", remove=" << input.remove << ", enabled=" << input.enabled
                    << ", success=" << receipt.success << ", changed=" << receipt.changed
                    << ", status=" << static_cast<int>(receipt.status) << ", error=" << receipt.errorCode
                    << ", rollbackAttempted=" << receipt.rollbackAttempted << ", rollbackSucceeded=" << receipt.rollbackSucceeded << eol;
            }
            return result;
        },
        [this, title, targets, progressGuard, progressRun, completion = std::move(completion)](const Result& result, std::uint64_t) {
            const QPointer<StartupDock> guarded(this);
            // 批量操作已返回回执：先结束本轮进度行，再刷新列表与弹出结果说明。
            ks::ui::FinishInlineProgressRun(progressGuard.data(), progressRun);
            m_actionPendingReceipt = false;
            m_startupActionInProgress.store(false);
            m_actionReceiptTitle.clear();
            m_actionReceiptTargets.clear();
            // 操作已结束：工具栏所选动作恢复可用判断（刷新开始后会随列表更新再次灰显）。
            refreshSelectionActionButtons();
            refreshAllStartupEntries();
            if (!guarded) return true;
            completion(result.known);
            if (!guarded) return true;
            if (!result.unknown.empty())
            {
                QStringList unknownTargets;
                for (const auto index : result.unknown) unknownTargets.append(targets.value(static_cast<qsizetype>(index)));
                QMessageBox::warning(this, title,
                    ks::i18n::sourceText(QStringLiteral("启动项操作未返回有效回执，最终状态待核实。请刷新核对后再决定是否重试。"))
                        + QStringLiteral("\n\n") + unknownTargets.join(QLatin1Char('\n')));
            }
            return true;
        },
        [this](std::exception_ptr) { reportUnknownStartupAction(); });
    if (!guarded) return;
    if (ticket)
    {
        m_actionPendingReceipt = true;
        m_actionReceiptTitle = title;
        m_actionReceiptTargets = targets;
    }
    else
    {
        // 控制器拒绝提交：结束刚开始的进度行，再提示未提交。
        ks::ui::FinishInlineProgressRun(progressGuard.data(), progressRun);
        m_startupActionInProgress.store(false);
        refreshSelectionActionButtons();
        QMessageBox::warning(this, title, ks::i18n::sourceText(QStringLiteral("本次启动项操作未提交，请稍后重试。")));
    }
}

void StartupDock::setStartupEntryEnabled(StartupEntry entry, const bool enabled)
{
    const QPointer<StartupDock> guarded(this);
    reconcileStartupActionReceipt();
    if (!guarded) return;
    const QString actionText = startupToggleActionText(enabled);
    const QString operationTitle = startupText(
        "startup.dialog.toggle.operation.title",
        QStringLiteral("%1启动项"))
        .arg(actionText);

    const bool actionSupported = enabled
        ? entry.backendEntry.canEnable
        : entry.backendEntry.canDisable;
    if (!actionSupported)
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText(
                "startup.dialog.toggle.unsupported",
                QStringLiteral("后端未允许对该条目执行“%1”。请刷新后查看最新状态。"))
                .arg(actionText));
        return;
    }

    if (enabled)
    {
        const QString locationText = entry.locationText.trimmed().isEmpty()
            ? startupText("startup.value.empty", QStringLiteral("<空>"))
            : entry.locationText;
        const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
            this,
            startupText(
                "startup.dialog.toggle.confirm.title",
                QStringLiteral("确认%1"))
                .arg(operationTitle),
            startupText(
                "startup.dialog.toggle.confirm.message",
                QStringLiteral("%1\n\n条目：%2\n来源：%3\n目标状态：%4\n风险等级：%5\n风险提示：%6\n\n%7\n是否继续？"))
                .arg(startupToggleImpactText(entry.backendEntry.actionKind, enabled))
                .arg(entry.itemNameText)
                .arg(locationText)
                .arg(buildStatusText(enabled))
                .arg(startupRiskLevelText(entry.backendEntry.riskLevel))
                .arg(startupRiskReasonText(entry.backendEntry))
                .arg(startupToggleRecoveryText(entry.backendEntry.actionKind)),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (!guarded || confirmButton != QMessageBox::Yes)
        {
            return;
        }
    }

    bool expectedIdle = false;
    if (!m_startupActionInProgress.compare_exchange_strong(expectedIdle, true))
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText(
                "startup.dialog.toggle.busy",
                QStringLiteral("已有一个启动项启停操作正在执行，请等待其完成后重试。")));
        return;
    }

    const ks::startup::StartupEntry backendEntry = entry.backendEntry;
    const QString itemNameText = entry.itemNameText;
    const QString sourceTypeText = entry.sourceTypeText;
    const QString entryLocationText = entry.locationText;
    submitStartupAction({backendEntry}, false, enabled, operationTitle, {itemNameText + QStringLiteral(" | ") + entryLocationText},
        [this, operationTitle, itemNameText, sourceTypeText, entryLocationText, enabled, actionText](const StartupKnownActionResults& known) {
            const QPointer<StartupDock> guarded(this);
            if (known.empty()) return;
            const auto& actionResult = known.front().second;

                if (!actionResult.success)
                {
                    const QString failureText = startupActionFailureText(actionResult);
                    bool privilegePromptHandled = false;
                    if (isStartupPrivilegeFailure(actionResult))
                    {
                        if (actionResult.errorCode != ERROR_SUCCESS)
                        {
                            privilegePromptHandled = ks::ui::promptForPrivilegeFailure(
                                this,
                                operationTitle,
                                static_cast<unsigned long>(actionResult.errorCode));
                            if (!guarded) return;
                        }
                        if (!privilegePromptHandled)
                        {
                            privilegePromptHandled = ks::ui::promptForPrivilegeFailure(
                                this,
                                operationTitle,
                                failureText);
                            if (!guarded) return;
                        }
                    }
                    if (!privilegePromptHandled)
                    {
                        QMessageBox::warning(
                            this,
                            startupText(
                                "startup.dialog.toggle.failed.title",
                                QStringLiteral("%1失败"))
                                .arg(operationTitle),
                            failureText);
                    }
                    return;
                }

                kLogEvent actionEvent;
                info << actionEvent
                    << startupText(
                        "startup.log.toggle.succeeded",
                        QStringLiteral("[StartupDock] 启动项修改成功, action=%1, changed=%2, targetEnabled=%3, type=%4, name=%5, location=%6"))
                           .arg(actionText)
                           .arg(actionResult.changed ? QStringLiteral("true") : QStringLiteral("false"))
                           .arg(enabled ? QStringLiteral("true") : QStringLiteral("false"))
                           .arg(sourceTypeText)
                           .arg(itemNameText)
                           .arg(entryLocationText)
                           .toStdString()
                    << eol;

        });
}

void StartupDock::deleteStartupEntry(StartupEntry entry)
{
    const QPointer<StartupDock> guarded(this);
    reconcileStartupActionReceipt();
    if (!guarded) return;
    const QString operationTitle = startupText(
        "startup.dialog.delete.operation.title",
        QStringLiteral("删除启动项"));
    if (!entry.canDelete || !entry.backendEntry.canDelete)
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText("startup.dialog.delete.unsupported", QStringLiteral("该条目当前不支持删除。")));
        return;
    }

    const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
        this,
        startupText(
            "startup.dialog.delete.confirm.irreversible.title",
            QStringLiteral("永久删除启动项")),
        startupText(
            "startup.dialog.delete.confirm.irreversible.message",
            QStringLiteral("即将永久删除以下启动项及其来源记录：\n\n%1\n来源：%2\n风险等级：%3\n风险提示：%4\n\n此操作不可通过 KSword 恢复。若只是暂时停止启动，请取消并使用“禁用”。\n\n确定仍要永久删除吗？"))
            .arg(entry.itemNameText)
            .arg(entry.locationText)
            .arg(startupRiskLevelText(entry.backendEntry.riskLevel))
            .arg(startupRiskReasonText(entry.backendEntry)),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (!guarded || confirmButton != QMessageBox::Yes)
    {
        return;
    }

    bool expectedIdle = false;
    if (!m_startupActionInProgress.compare_exchange_strong(expectedIdle, true))
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText(
                "startup.dialog.operation.busy",
                QStringLiteral("已有一个启动项修改操作正在执行，请等待其完成后重试。")));
        return;
    }

    const ks::startup::StartupEntry backendEntry = entry.backendEntry;
    const QString itemNameText = entry.itemNameText;
    const QString sourceTypeText = entry.sourceTypeText;
    const QString entryLocationText = entry.locationText;
    submitStartupAction({backendEntry}, true, false, operationTitle, {itemNameText + QStringLiteral(" | ") + entryLocationText},
        [this, operationTitle, itemNameText, sourceTypeText, entryLocationText](const StartupKnownActionResults& known) {
            const QPointer<StartupDock> guarded(this);
            if (known.empty()) return;
            const auto& actionResult = known.front().second;

                if (!actionResult.success)
                {
                    const QString failureText = startupActionFailureText(actionResult);
                    bool privilegePromptHandled = false;
                    if (isStartupPrivilegeFailure(actionResult))
                    {
                        if (actionResult.errorCode != ERROR_SUCCESS)
                        {
                            privilegePromptHandled = ks::ui::promptForPrivilegeFailure(
                                this,
                                operationTitle,
                                static_cast<unsigned long>(actionResult.errorCode));
                            if (!guarded) return;
                        }
                        if (!privilegePromptHandled)
                        {
                            privilegePromptHandled = ks::ui::promptForPrivilegeFailure(
                                this,
                                operationTitle,
                                failureText);
                            if (!guarded) return;
                        }
                    }
                    if (!privilegePromptHandled)
                    {
                        QMessageBox::warning(
                            this,
                            operationTitle,
                            startupText(
                                "startup.dialog.delete.failed",
                                QStringLiteral("删除失败：%1"))
                                .arg(failureText));
                    }
                    return;
                }

                kLogEvent deleteEvent;
                info << deleteEvent
                    << startupText(
                        "startup.log.delete.succeeded",
                        QStringLiteral("[StartupDock] 删除启动项成功, type="))
                           .toStdString()
                    << sourceTypeText.toStdString()
                    << ", name="
                    << itemNameText.toStdString()
                    << ", location="
                    << entryLocationText.toStdString()
                    << ", changed="
                    << (actionResult.changed ? "true" : "false")
                    << eol;

        });
}

void StartupDock::setStartupEntriesEnabled(
    std::vector<StartupEntry> entryList,
    const bool enabled)
{
    const QPointer<StartupDock> guarded(this);
    reconcileStartupActionReceipt();
    if (!guarded) return;
    if (entryList.size() <= 1)
    {
        if (!entryList.empty())
        {
            setStartupEntryEnabled(std::move(entryList.front()), enabled);
        }
        return;
    }

    const QString actionText = startupToggleActionText(enabled);
    const QString operationTitle = startupText(
        "startup.dialog.toggle.operation.title",
        QStringLiteral("%1启动项"))
        .arg(actionText);
    std::vector<StartupEntry> actionableEntryList;
    actionableEntryList.reserve(entryList.size());
    for (const StartupEntry& entry : entryList)
    {
        if (entry.enabled == enabled)
        {
            continue;
        }

        const bool actionSupported = enabled
            ? entry.backendEntry.canEnable
            : entry.backendEntry.canDisable;
        if (!actionSupported)
        {
            QMessageBox::information(
                this,
                operationTitle,
                startupText(
                    "startup.dialog.toggle.unsupported",
                    QStringLiteral("后端未允许对该条目执行“%1”。请刷新后查看最新状态。"))
                    .arg(actionText));
            return;
        }
        actionableEntryList.push_back(entry);
    }
    if (actionableEntryList.empty())
    {
        return;
    }

    if (enabled)
    {
        const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
            this,
            startupText(
                "startup.dialog.toggle.confirm.title",
                QStringLiteral("确认%1"))
                .arg(operationTitle),
            startupText(
                "startup.dialog.toggle.confirm.batch.message",
                QStringLiteral("即将%1 %2 个启动项。操作会逐项执行；失败项不会中断其余项目。\n\n是否继续？"))
                .arg(actionText)
                .arg(actionableEntryList.size()),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (!guarded || confirmButton != QMessageBox::Yes)
        {
            return;
        }
    }

    bool expectedIdle = false;
    if (!m_startupActionInProgress.compare_exchange_strong(expectedIdle, true))
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText(
                "startup.dialog.toggle.busy",
                QStringLiteral("已有一个启动项启停操作正在执行，请等待其完成后重试。")));
        return;
    }

    std::vector<ks::startup::StartupEntry> acceptedEntries;
    QStringList targets;
    for (const auto& item : actionableEntryList) { acceptedEntries.push_back(item.backendEntry); targets.append(item.itemNameText + QStringLiteral(" | ") + item.locationText); }
    submitStartupAction(std::move(acceptedEntries), false, enabled, operationTitle, targets,
        [this, entries = std::move(actionableEntryList), operationTitle, enabled, actionText](const StartupKnownActionResults& known) {
            const QPointer<StartupDock> guarded(this);
            std::vector<std::pair<StartupEntry, ks::startup::ActionResult>> actionResultList;
            for (const auto& value : known) if (value.first < entries.size()) actionResultList.emplace_back(entries[value.first], value.second);

                QStringList failureTextList;
                bool privilegePromptHandled = false;
                for (const auto& actionResultEntry : actionResultList)
                {
                    const StartupEntry& entry = actionResultEntry.first;
                    const ks::startup::ActionResult& actionResult = actionResultEntry.second;
                    if (!actionResult.success)
                    {
                        const QString failureText = startupActionFailureText(actionResult);
                        if (!privilegePromptHandled && isStartupPrivilegeFailure(actionResult))
                        {
                            privilegePromptHandled = actionResult.errorCode != ERROR_SUCCESS
                                ? ks::ui::promptForPrivilegeFailure(
                                    this,
                                    operationTitle,
                                    static_cast<unsigned long>(actionResult.errorCode))
                                : ks::ui::promptForPrivilegeFailure(
                                    this,
                                    operationTitle,
                                    failureText);
                            if (!guarded) return;
                        }
                        failureTextList.push_back(
                            QStringLiteral("%1：%2").arg(entry.itemNameText, failureText));
                        continue;
                    }

                    kLogEvent actionEvent;
                    info << actionEvent
                        << startupText(
                            "startup.log.toggle.succeeded",
                            QStringLiteral("[StartupDock] 启动项修改成功, action=%1, changed=%2, targetEnabled=%3, type=%4, name=%5, location=%6"))
                               .arg(actionText)
                               .arg(actionResult.changed ? QStringLiteral("true") : QStringLiteral("false"))
                               .arg(enabled ? QStringLiteral("true") : QStringLiteral("false"))
                               .arg(entry.sourceTypeText)
                               .arg(entry.itemNameText)
                               .arg(entry.locationText)
                               .toStdString()
                        << eol;
                }

                if (!failureTextList.isEmpty() && !privilegePromptHandled)
                {
                    QMessageBox::warning(
                        this,
                        startupText(
                            "startup.dialog.toggle.failed.title",
                            QStringLiteral("%1失败"))
                            .arg(operationTitle),
                        startupText(
                            "startup.dialog.batch.failed",
                            QStringLiteral("%1 个条目未能执行%2：\n\n%3"))
                            .arg(failureTextList.size())
                            .arg(actionText)
                            .arg(failureTextList.join(QStringLiteral("\n\n"))));
                }

        });
}

void StartupDock::deleteStartupEntries(std::vector<StartupEntry> entryList)
{
    const QPointer<StartupDock> guarded(this);
    reconcileStartupActionReceipt();
    if (!guarded) return;
    if (entryList.size() <= 1)
    {
        if (!entryList.empty())
        {
            deleteStartupEntry(std::move(entryList.front()));
        }
        return;
    }

    const QString operationTitle = startupText(
        "startup.dialog.delete.operation.title",
        QStringLiteral("删除启动项"));
    for (const StartupEntry& entry : entryList)
    {
        if (!entry.canDelete || !entry.backendEntry.canDelete)
        {
            QMessageBox::information(
                this,
                operationTitle,
                startupText("startup.dialog.delete.unsupported", QStringLiteral("该条目当前不支持删除。")));
            return;
        }
    }

    const QMessageBox::StandardButton confirmButton = QMessageBox::warning(
        this,
        startupText(
            "startup.dialog.delete.confirm.irreversible.title",
            QStringLiteral("永久删除启动项")),
        startupText(
            "startup.dialog.delete.confirm.batch.message",
            QStringLiteral("即将永久删除 %1 个启动项及其来源记录。此操作不可通过 KSword 恢复。\n\n确定仍要永久删除吗？"))
            .arg(entryList.size()),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (!guarded || confirmButton != QMessageBox::Yes)
    {
        return;
    }

    bool expectedIdle = false;
    if (!m_startupActionInProgress.compare_exchange_strong(expectedIdle, true))
    {
        QMessageBox::information(
            this,
            operationTitle,
            startupText(
                "startup.dialog.operation.busy",
                QStringLiteral("已有一个启动项修改操作正在执行，请等待其完成后重试。")));
        return;
    }

    std::vector<ks::startup::StartupEntry> acceptedEntries;
    QStringList targets;
    for (const auto& item : entryList) { acceptedEntries.push_back(item.backendEntry); targets.append(item.itemNameText + QStringLiteral(" | ") + item.locationText); }
    submitStartupAction(std::move(acceptedEntries), true, false, operationTitle, targets,
        [this, entries = std::move(entryList), operationTitle](const StartupKnownActionResults& known) {
            const QPointer<StartupDock> guarded(this);
            std::vector<std::pair<StartupEntry, ks::startup::ActionResult>> actionResultList;
            for (const auto& value : known) if (value.first < entries.size()) actionResultList.emplace_back(entries[value.first], value.second);

                QStringList failureTextList;
                bool privilegePromptHandled = false;
                for (const auto& actionResultEntry : actionResultList)
                {
                    const StartupEntry& entry = actionResultEntry.first;
                    const ks::startup::ActionResult& actionResult = actionResultEntry.second;
                    if (!actionResult.success)
                    {
                        const QString failureText = startupActionFailureText(actionResult);
                        if (!privilegePromptHandled && isStartupPrivilegeFailure(actionResult))
                        {
                            privilegePromptHandled = actionResult.errorCode != ERROR_SUCCESS
                                ? ks::ui::promptForPrivilegeFailure(
                                    this,
                                    operationTitle,
                                    static_cast<unsigned long>(actionResult.errorCode))
                                : ks::ui::promptForPrivilegeFailure(
                                    this,
                                    operationTitle,
                                    failureText);
                            if (!guarded) return;
                        }
                        failureTextList.push_back(
                            QStringLiteral("%1：%2").arg(entry.itemNameText, failureText));
                        continue;
                    }

                    kLogEvent deleteEvent;
                    info << deleteEvent
                        << startupText(
                            "startup.log.delete.succeeded",
                            QStringLiteral("[StartupDock] 删除启动项成功, type="))
                               .toStdString()
                        << entry.sourceTypeText.toStdString()
                        << ", name="
                        << entry.itemNameText.toStdString()
                        << ", location="
                        << entry.locationText.toStdString()
                        << ", changed="
                        << (actionResult.changed ? "true" : "false")
                        << eol;
                }

                if (!failureTextList.isEmpty() && !privilegePromptHandled)
                {
                    QMessageBox::warning(
                        this,
                        operationTitle,
                        startupText(
                            "startup.dialog.batch.failed",
                            QStringLiteral("%1 个条目未能执行%2：\n\n%3"))
                            .arg(failureTextList.size())
                            .arg(operationTitle)
                            .arg(failureTextList.join(QStringLiteral("\n\n"))));
                }

        });
}

int StartupDock::findEntryIndexByTableRow(const StartupCategory category, const int row) const
{
    if (!isCategoryProjectionReady(category)) return -1;
    QTableWidget* tableWidget = nullptr;
    switch (category)
    {
    case StartupCategory::All:
        tableWidget = m_allTable;
        break;
    case StartupCategory::Logon:
        tableWidget = m_logonTable;
        break;
    case StartupCategory::Services:
        tableWidget = m_servicesTable;
        break;
    case StartupCategory::Drivers:
        tableWidget = m_driversTable;
        break;
    case StartupCategory::Tasks:
        tableWidget = m_tasksTable;
        break;
    case StartupCategory::ImageHijack:
        tableWidget = m_imageHijackTable;
        break;
    case StartupCategory::Registry:
        return -1;
    case StartupCategory::Wmi:
        tableWidget = m_wmiTable;
        break;
    case StartupCategory::Hidden:
        tableWidget = m_hiddenTable;
        break;
    default:
        break;
    }

    if (tableWidget == nullptr || row < 0)
    {
        return -1;
    }

    QTableWidgetItem* nameItem = tableWidget->item(row, toStartupColumn(StartupColumn::Name));
    if (nameItem == nullptr)
    {
        return -1;
    }
    return nameItem->data(Qt::UserRole).toInt();
}

bool StartupDock::entryMatchesCurrentFilter(const StartupEntry& entry) const
{
    // 先过判定筛选标签（需关注/签名不可信/隐藏/映像劫持），再过原有的文字与微软项筛选。
    if (!entryMatchesVerdictFilter(entry))
    {
        return false;
    }
    const QString keywordText = (m_filterEdit != nullptr) ? m_filterEdit->text().trimmed() : QString();

    // “隐藏微软项”与页底摘要共用同一条规则，摘要据此写明藏起了多少需关注条目。
    if (entryHiddenByMicrosoftOption(entry))
    {
        return false;
    }

    if (keywordText.isEmpty())
    {
        return true;
    }

    const QString haystackText =
        entry.itemNameText + QLatin1Char('\n')
        + entry.publisherText + QLatin1Char('\n')
        + entry.imagePathText + QLatin1Char('\n')
        + entry.commandText + QLatin1Char('\n')
        + entry.locationText + QLatin1Char('\n')
        + entry.userText + QLatin1Char('\n')
        + ks::i18n::sourceText(entry.userText) + QLatin1Char('\n')
        + entry.sourceTypeText + QLatin1Char('\n')
        + ks::i18n::sourceText(entry.sourceTypeText) + QLatin1Char('\n')
        + buildStatusText(entry.backendEntry) + QLatin1Char('\n')
        + entry.detailText + QLatin1Char('\n')
        + startupLocalizedDetailText(entry.detailText);
    return haystackText.contains(keywordText, Qt::CaseInsensitive);
}
