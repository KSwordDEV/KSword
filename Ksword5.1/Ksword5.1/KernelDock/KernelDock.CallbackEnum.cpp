#include "../UI/KeyboardItemActivation.h"
#include "KernelNavigationCatalog.h"
#include "KernelDock.h"
#include "KernelDockVerdictUi.h"
#include "KernelCallbackVerdict.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/ThemeBinding.h"
#include "../UI/AsyncOperation.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/UiCommitCoordinator.h"

#include <memory>
#include "../UI/VisibleTableWidget.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一用户说明。
#include "KernelScanProgress.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../FileDock/FilePropertyPeAnalyzer.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
/* 统一入口：这一页不需要知道 GPA、EPT 叶或 ruleId。 */
#include "../UI/HvmWatchDialog.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QFontMetrics>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QHash>
#include <QIcon>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QTimer>
#include <QList>
#include <QMenu>
#include <QMetaObject>
#include <QMessageBox>
#include <QPoint>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QStringList>
#include <QSplitter>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

#pragma comment(lib, "Version.lib")

using ksword::kernel_dock_internal::kernelText;
using ksword::kernel_dock_internal::ShowKernelActionFeedback; // 操作回执写入工具栏回执标签，空文字时隐藏标签。

namespace
{
    struct CallbackEnumVersionText
    {
        QString company;
        QString fileVersion;
        QString description;
    };

    QString callbackEnumQueryVersionString(const QString& filePath, const wchar_t* valueName)
    {
        // 作用：读取驱动版本资源中的 CompanyName/FileVersion/FileDescription。
        // 返回：首个匹配翻译表的值；资源缺失时返回空字符串。
        DWORD ignoredHandle = 0;
        const std::wstring nativePath = QDir::toNativeSeparators(filePath).toStdWString();
        const DWORD versionBytes = ::GetFileVersionInfoSizeW(nativePath.c_str(), &ignoredHandle);
        if (versionBytes == 0U || valueName == nullptr)
        {
            return QString();
        }

        std::vector<unsigned char> versionBuffer(versionBytes);
        if (::GetFileVersionInfoW(nativePath.c_str(), 0, versionBytes, versionBuffer.data()) == FALSE)
        {
            return QString();
        }

        struct LanguageAndCodePage
        {
            WORD language;
            WORD codePage;
        };
        LanguageAndCodePage* translations = nullptr;
        UINT translationBytes = 0;
        std::vector<LanguageAndCodePage> candidates;
        if (::VerQueryValueW(
                versionBuffer.data(),
                L"\\VarFileInfo\\Translation",
                reinterpret_cast<void**>(&translations),
                &translationBytes) != FALSE
            && translations != nullptr
            && translationBytes >= sizeof(LanguageAndCodePage))
        {
            const std::size_t translationCount = translationBytes / sizeof(LanguageAndCodePage);
            candidates.assign(translations, translations + translationCount);
        }
        candidates.push_back({ 0x0409, 0x04B0 });
        candidates.push_back({ 0x0000, 0x04B0 });

        for (const LanguageAndCodePage& candidate : candidates)
        {
            const QString queryPath = QStringLiteral("\\StringFileInfo\\%1%2\\%3")
                .arg(candidate.language, 4, 16, QLatin1Char('0'))
                .arg(candidate.codePage, 4, 16, QLatin1Char('0'))
                .arg(QString::fromWCharArray(valueName));
            wchar_t* valueText = nullptr;
            UINT valueChars = 0;
            if (::VerQueryValueW(
                    versionBuffer.data(),
                    reinterpret_cast<LPCWSTR>(queryPath.utf16()),
                    reinterpret_cast<void**>(&valueText),
                    &valueChars) != FALSE
                && valueText != nullptr
                && valueChars != 0U)
            {
                return QString::fromWCharArray(valueText, static_cast<int>(valueChars - 1U)).trimmed();
            }
        }
        return QString();
    }

    CallbackEnumVersionText callbackEnumQueryVersionText(const QString& filePath)
    {
        // 作用：一次性读取任意回调模块的公司、文件版本与文件描述。
        // 返回：允许字段分别为空的版本文本。
        CallbackEnumVersionText result;
        result.company = callbackEnumQueryVersionString(filePath, L"CompanyName");
        result.fileVersion = callbackEnumQueryVersionString(filePath, L"FileVersion");
        result.description = callbackEnumQueryVersionString(filePath, L"FileDescription");
        return result;
    }

    QString callbackEnumButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    QString callbackEnumInputStyle()
    {
        return QStringLiteral(
            "QLineEdit{border:1px solid %2;border-radius:2px;background:transparent;/* %3 */color:%4;padding:2px 6px;}"
            "QLineEdit:focus{border:1px solid %1;}")
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    QString callbackEnumHeaderStyle()
    {
        return QStringLiteral(
            "QHeaderView::section{color:%1;background:%2;border:0;border-bottom:1px solid %3;font-weight:500;padding:4px 8px;}")
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::SurfaceAltHex())
            .arg(KswordTheme::BorderHex());
    }

    QString callbackEnumSelectionStyle()
    {
        return QString();
    }

    // callbackEnumProgressKey 作用：返回回调遍历页进度行的登记名。
    // 调用方式：创建进度行与刷新时按此名在 m_callbackEnumPage 名下取回；小写下划线，不进入翻译审计。
    QString callbackEnumProgressKey()
    {
        return QStringLiteral("kernel_callback_enum_progress");
    }

    // kCallbackEnumStageCount：回调遍历刷新分两个阶段——读取回调列表、读取模块版本信息。
    constexpr int kCallbackEnumStageCount = 2;

    QString callbackEnumSafeText(
        const QString& valueText,
        const QString& fallbackText = kernelText("kernel.callback.enum.placeholder.empty", QStringLiteral("<空>")))
    {
        return valueText.trimmed().isEmpty() ? fallbackText : valueText;
    }

    // callbackEnumIoMessageText：
    // - 输入：ArkDriverClient 返回的原始 message 文本；
    // - 处理：把 DeviceIoControl/unsupported/capability/buffer 等底层词汇转换成回调枚举页可读说明；
    // - 返回：适合详情框和表格末列展示的中文短句，避免直接暴露 IOCTL 调试日志。
    QString callbackEnumIoMessageText(const QString& rawMessageText)
    {
        const QString trimmedText = rawMessageText.trimmed();
        if (trimmedText.isEmpty())
        {
            return kernelText("kernel.callback.enum.message.no_driver_message", QStringLiteral("驱动未返回额外说明。"));
        }

        const QString lowerText = trimmedText.toLower();
        if (lowerText.contains(QStringLiteral("deviceiocontrol")))
        {
            return kernelText("kernel.callback.enum.message.communication_failure", QStringLiteral("驱动 IOCTL 调用失败或当前驱动版本不匹配。"));
        }
        if (lowerText.contains(QStringLiteral("unsupported")) ||
            lowerText.contains(QStringLiteral("not supported")) ||
            lowerText.contains(QStringLiteral("status=0xc00000bb")))
        {
            return kernelText("kernel.callback.enum.message.unsupported", QStringLiteral("当前驱动暂不支持该回调枚举/移除接口。"));
        }
        if (lowerText.contains(QStringLiteral("capability")) ||
            lowerText.contains(QStringLiteral("dyndata")))
        {
            return kernelText("kernel.callback.enum.message.capability", QStringLiteral("动态偏移能力未满足，回调结构或全局地址暂不可用。"));
        }
        if (lowerText.contains(QStringLiteral("buffer")) &&
            (lowerText.contains(QStringLiteral("small")) || lowerText.contains(QStringLiteral("trunc"))))
        {
            return kernelText("kernel.callback.enum.message.buffer_short", QStringLiteral("驱动返回缓冲区不足，结果可能被截断。"));
        }
        return trimmedText;
    }

    QString callbackEnumFormatAddress(const std::uint64_t value)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    QString callbackEnumWindowsDirectoryPath()
    {
        // 作用：解析 Windows 目录，用于把 \SystemRoot\xxx 转成可打开的 Win32 路径。
        // 返回：Windows 目录绝对路径；失败时回退环境变量。
        wchar_t windowsPathBuffer[MAX_PATH] = {};
        const UINT copiedChars = ::GetWindowsDirectoryW(windowsPathBuffer, MAX_PATH);
        if (copiedChars > 0U && copiedChars < MAX_PATH)
        {
            return QDir::toNativeSeparators(QString::fromWCharArray(windowsPathBuffer));
        }

        const QString envPath = qEnvironmentVariable("SystemRoot");
        return envPath.isEmpty()
            ? QStringLiteral("C:\\Windows")
            : QDir::toNativeSeparators(envPath);
    }

    QString callbackEnumSystemDrivePrefix()
    {
        // 作用：从 Windows 目录中提取系统盘符，处理 \Windows\xxx 这类内核路径。
        // 返回：形如 C: 的盘符；无法判断时返回 C:。
        const QString windowsPath = callbackEnumWindowsDirectoryPath();
        if (windowsPath.size() >= 2 && windowsPath.at(1) == QLatin1Char(':'))
        {
            return windowsPath.left(2);
        }
        return QStringLiteral("C:");
    }

    QString callbackEnumMapNtDevicePathToDosPath(const QString& ntPathText)
    {
        // 作用：尝试把 \Device\HarddiskVolumeX\... 映射为 C:\...。
        // 返回：映射成功返回 Win32 路径；失败返回空字符串。
        const QString normalizedNtPath = QDir::toNativeSeparators(ntPathText.trimmed());
        if (!normalizedNtPath.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            return QString();
        }

        for (wchar_t driveLetter = L'A'; driveLetter <= L'Z'; ++driveLetter)
        {
            const QString driveName = QStringLiteral("%1:").arg(QChar(driveLetter));
            wchar_t deviceNameBuffer[1024] = {};
            const DWORD copiedChars = ::QueryDosDeviceW(
                reinterpret_cast<LPCWSTR>(driveName.utf16()),
                deviceNameBuffer,
                static_cast<DWORD>(sizeof(deviceNameBuffer) / sizeof(deviceNameBuffer[0])));
            if (copiedChars == 0U)
            {
                continue;
            }

            const QString deviceName = QDir::toNativeSeparators(QString::fromWCharArray(deviceNameBuffer));
            if (deviceName.isEmpty() || !normalizedNtPath.startsWith(deviceName, Qt::CaseInsensitive))
            {
                continue;
            }

            const QString suffixText = normalizedNtPath.mid(deviceName.size());
            return QDir::toNativeSeparators(driveName + suffixText);
        }

        return QString();
    }

    QString callbackEnumNormalizeModulePath(const QString& modulePathText)
    {
        // 作用：把 R0 返回的模块路径规范化为 R3 可访问的 Win32 文件路径。
        // 返回：可访问 Win32 路径；无法转换时返回空字符串。
        QString pathText = modulePathText.trimmed();
        if (pathText.isEmpty() || pathText == QStringLiteral("<未解析>"))
        {
            return QString();
        }

        pathText = QDir::toNativeSeparators(pathText);
        if (pathText.startsWith(QStringLiteral("\\??\\"), Qt::CaseInsensitive))
        {
            pathText = pathText.mid(4);
        }
        if (pathText.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive))
        {
            pathText = callbackEnumWindowsDirectoryPath() + pathText.mid(QStringLiteral("\\SystemRoot").size());
        }
        else if (pathText.startsWith(QStringLiteral("SystemRoot\\"), Qt::CaseInsensitive))
        {
            pathText = callbackEnumWindowsDirectoryPath() + QStringLiteral("\\") + pathText.mid(QStringLiteral("SystemRoot\\").size());
        }
        else if (pathText.startsWith(QStringLiteral("\\Windows\\"), Qt::CaseInsensitive))
        {
            pathText = callbackEnumSystemDrivePrefix() + pathText;
        }
        else if (pathText.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            pathText = callbackEnumMapNtDevicePathToDosPath(pathText);
        }

        if (pathText.size() >= 2 && pathText.at(1) == QLatin1Char(':'))
        {
            const QFileInfo fileInfo(pathText);
            return fileInfo.exists() ? fileInfo.absoluteFilePath() : QDir::toNativeSeparators(pathText);
        }
        return QString();
    }

    ks::ui::FieldDocument callbackEnumBuildModuleFileGeneralText(const QString& filePath)
    {
        // 作用：生成模块文件详情窗口的常规信息页。
        // 返回：包含路径、大小和时间戳的纯文本。
        const QFileInfo fileInfo(filePath);
        const QString unavailableText = QStringLiteral("<不可用>");
        const auto yesNoText = [](const bool value) {
            return value ? QStringLiteral("是") : QStringLiteral("否");
        };
        { ks::ui::FieldDocument document;
        document.field(QStringLiteral("文件路径"), QStringLiteral("%1").arg(QDir::toNativeSeparators(fileInfo.absoluteFilePath())));
        document.field(QStringLiteral("文件名"), QStringLiteral("%1").arg(fileInfo.fileName()));
        document.field(QStringLiteral("所在目录"), QStringLiteral("%1").arg(QDir::toNativeSeparators(fileInfo.absolutePath())));
        document.field(QStringLiteral("是否存在"), QStringLiteral("%1").arg(yesNoText(fileInfo.exists())));
        document.field(QStringLiteral("大小"), QStringLiteral("%1 字节").arg(QStringLiteral("%1").arg(fileInfo.exists() ? QString::number(fileInfo.size()) : unavailableText)));
        document.field(QStringLiteral("创建时间"), QStringLiteral("%1").arg(fileInfo.birthTime().isValid() ? fileInfo.birthTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")) : unavailableText));
        document.field(QStringLiteral("修改时间"), QStringLiteral("%1").arg(fileInfo.lastModified().isValid() ? fileInfo.lastModified().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")) : unavailableText));
        document.field(QStringLiteral("访问时间"), QStringLiteral("%1").arg(fileInfo.lastRead().isValid() ? fileInfo.lastRead().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")) : unavailableText));
        document.field(QStringLiteral("可读"), QStringLiteral("%1").arg(yesNoText(fileInfo.isReadable())));
        document.field(QStringLiteral("可写"), QStringLiteral("%1").arg(yesNoText(fileInfo.isWritable())));
        document.field(QStringLiteral("可执行"), QStringLiteral("%1").arg(yesNoText(fileInfo.isExecutable())));
        return document; }
    }

    void callbackEnumShowModuleFileDetailDialog(QWidget* parentWidget, const QString& filePath)
    {
        // 作用：弹出模块文件详细信息窗口，复用 FileDock 的 PE 解析报告。
        // 返回：无；窗口为模态，关闭后自动释放局部对象。
        QDialog detailDialog(parentWidget);
        detailDialog.setObjectName(QStringLiteral("CallbackEnumModuleFileDetailDialog"));
        detailDialog.setWindowTitle(kernelText("kernel.callback.enum.file.title", QStringLiteral("模块文件详细信息 - %1"))
            .arg(QFileInfo(filePath).fileName()));
        detailDialog.resize(980, 680);
        detailDialog.setStyleSheet(KswordTheme::OpaqueDialogStyle(detailDialog.objectName()));

        QVBoxLayout* rootLayout = new QVBoxLayout(&detailDialog);
        ks::ui::ConfigureDetailDialogRoot(&detailDialog);
        rootLayout->addWidget(ks::ui::CreateDetailSummaryHeader(&detailDialog,
            QFileInfo(filePath).fileName(), QDir::toNativeSeparators(filePath),
            QIcon(QStringLiteral(":/Icon/process_details.svg"))));
        QTabWidget* tabWidget = new QTabWidget(&detailDialog);

        ks::ui::StructuredFieldView* generalEditor = new ks::ui::StructuredFieldView(&detailDialog);

        generalEditor->setDocument(callbackEnumBuildModuleFileGeneralText(filePath));
        tabWidget->addTab(ks::ui::CreateDetailFieldProjection(generalEditor, tabWidget), kernelText("kernel.callback.enum.file.tab.general", QStringLiteral("常规信息")));

        ks::ui::StructuredFieldView* peEditor = new ks::ui::StructuredFieldView(&detailDialog);

        peEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText(
            "kernel.callback.enum.file.pe.waiting", QStringLiteral("选择 PE 信息页后开始解析。"))));
        tabWidget->addTab(ks::ui::CreateDetailFieldProjection(peEditor, tabWidget), kernelText("kernel.callback.enum.file.tab.pe", QStringLiteral("PE信息")));

        // Modal lifetime stays on this stack; the worker only owns path/data.
        ks::ui::AsyncOperation peOperation(&detailDialog);
        bool peRequested = false;
        QObject::connect(tabWidget, &QTabWidget::currentChanged, &detailDialog,
            [filePath, peEditor, &peOperation, &peRequested](const int index) {
                if (index != 1 || peRequested)
                {
                    return;
                }
                peRequested = true;
                peEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText(
                    "kernel.callback.enum.file.pe.loading", QStringLiteral("正在解析 PE 文件..."))));
                const auto ticket = peOperation.submit<QString, ks::ui::FieldDocument>(filePath,
                    [](const QString& path, const ks::ui::AsyncOperationToken& token) {
                        if (token.isCanceled())
                        {
                            return ks::ui::FieldDocument{};
                        }
                        return file_dock_detail::buildPeAnalysisDocument(path);
                    },
                    [peEditor](const ks::ui::FieldDocument& document, std::uint64_t) {
                        peEditor->setDocument(document);
                        return true;
                    },
                    [peEditor](std::exception_ptr) {
                        peEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText(
                            "kernel.callback.enum.file.pe.failed", QStringLiteral("PE 解析任务失败，请重新打开详情窗口重试。"))));
                    });
                if (ticket == 0)
                {
                    peRequested = false;
                    peEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText(
                        "kernel.callback.enum.file.pe.failed", QStringLiteral("PE 解析任务失败，请重新打开详情窗口重试。"))));
                }
            });

        ks::ui::SetDetailTabGroups(tabWidget, {{ks::ui::DetailNavigationKind::General, {0}},
            {ks::ui::DetailNavigationKind::Content, {1}}});
        rootLayout->addWidget(ks::ui::CreateDetailTabShell(tabWidget, &detailDialog), 1);
        QDialogButtonBox* buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, &detailDialog);
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, &detailDialog, &QDialog::reject);
        QObject::connect(buttonBox, &QDialogButtonBox::accepted, &detailDialog, &QDialog::accept);
        rootLayout->addWidget(buttonBox, 0);
        ks::ui::InstallDetailWindowFramework(&detailDialog);
        ks::ui::ApplyDetailDialogChrome(&detailDialog);
        detailDialog.exec();
        peOperation.close();
    }

    bool callbackEnumOpenModuleInExplorer(const QString& filePath)
    {
        // 作用：用 Explorer 定位模块文件，失败时返回 false 让调用方更新状态栏。
        // 返回：成功启动 Explorer 返回 true。
        if (filePath.trimmed().isEmpty())
        {
            return false;
        }
        const QString nativePath = QDir::toNativeSeparators(filePath);
        const QString selectArgument = QStringLiteral("/select,\"%1\"").arg(nativePath);
        return QProcess::startDetached(QStringLiteral("explorer.exe"), QStringList{ selectArgument });
    }

    QString callbackEnumClassText(const std::uint32_t callbackClass)
    {
        switch (callbackClass)
        {
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY:
            return kernelText("kernel.callback.enum.class.registry", QStringLiteral("注册表 CmCallback"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PROCESS:
            return kernelText("kernel.callback.enum.class.process", QStringLiteral("进程 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_THREAD:
            return kernelText("kernel.callback.enum.class.thread", QStringLiteral("线程 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE:
            return kernelText("kernel.callback.enum.class.image", QStringLiteral("镜像加载 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT:
            return QStringLiteral("Object Callback");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER:
            return QStringLiteral("Minifilter");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_WFP_CALLOUT:
            return QStringLiteral("WFP Callout");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER:
            return QStringLiteral("ETW Provider/Consumer");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_GENERIC_KERNEL:
            return kernelText("kernel.callback.enum.class.generic_kernel", QStringLiteral("通用内核 CallbackObject"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_BUGCHECK:
            return kernelText("kernel.callback.enum.class.bugcheck", QStringLiteral("BugCheck 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_BUGCHECK_REASON:
            return kernelText("kernel.callback.enum.class.bugcheck_reason", QStringLiteral("BugCheckReason 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_SHUTDOWN:
            return kernelText("kernel.callback.enum.class.shutdown", QStringLiteral("Shutdown 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_FILE_SYSTEM:
            return kernelText("kernel.callback.enum.class.file_system", QStringLiteral("文件系统注册变化"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_LOGON_SESSION:
            return kernelText("kernel.callback.enum.class.logon_session", QStringLiteral("登录会话终止"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE_VERIFICATION:
            return kernelText("kernel.callback.enum.class.image_verification", QStringLiteral("镜像验证回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_NMI:
            return kernelText("kernel.callback.enum.class.nmi", QStringLiteral("NMI 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_LEGACY_FS_FILTER:
            return kernelText(
                "kernel.callback.enum.class.legacy_fs_filter",
                QStringLiteral("旧式 FS Filter pre/post 链"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_POWER_SETTING:
            return kernelText("kernel.callback.enum.class.power_setting", QStringLiteral("电源设置回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_COALESCING:
            return kernelText("kernel.callback.enum.class.coalescing", QStringLiteral("Coalescing 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PRIORITY:
            return kernelText("kernel.callback.enum.class.priority", QStringLiteral("优先级回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_DEBUG_PRINT:
            return kernelText("kernel.callback.enum.class.debug_print", QStringLiteral("调试打印回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_EMP:
            return kernelText("kernel.callback.enum.class.emp", QStringLiteral("EMP Provider 回调"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PLUG_PLAY:
            return kernelText("kernel.callback.enum.class.plug_play", QStringLiteral("即插即用回调"));
        default:
            return kernelText("kernel.callback.enum.placeholder.unknown_with_value", QStringLiteral("未知(%1)"))
                .arg(callbackClass);
        }
    }

    QString callbackEnumSourceText(const std::uint32_t source)
    {
        switch (source)
        {
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_KSWORD_SELF:
            return kernelText("kernel.callback.enum.source.ksword_self", QStringLiteral("Ksword 自身注册"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_FLTMGR_ENUMERATION:
            return kernelText("kernel.callback.enum.source.fltmgr", QStringLiteral("FltMgr 公开枚举"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_UNSUPPORTED:
            return kernelText("kernel.callback.enum.source.private_unsupported", QStringLiteral("私有结构诊断"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_PATTERN_SCAN:
            return kernelText("kernel.callback.enum.source.private_pattern", QStringLiteral("私有特征定位"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_NOTIFY_ARRAY:
            return kernelText("kernel.callback.enum.source.private_notify_array", QStringLiteral("Psp Notify 数组"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_REGISTRY_LIST:
            return kernelText("kernel.callback.enum.source.private_registry_list", QStringLiteral("Cm 回调链表"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_OBJECT_TYPE_LIST:
            return kernelText("kernel.callback.enum.source.private_object_type_list", QStringLiteral("Ob 对象类型链表"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_WFP_MGMT_API:
            return kernelText("kernel.callback.enum.source.wfp_api", QStringLiteral("WFP 管理 API"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_ETW_DYNDATA:
            return QStringLiteral("ETW DynData");
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PDB_PROFILE:
            return kernelText("kernel.callback.enum.source.pdb_profile", QStringLiteral("PDB 可信 profile"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PUBLIC_API:
            return kernelText("kernel.callback.enum.source.public_api", QStringLiteral("公开 API"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_BUGCHECK_LIST:
            return kernelText("kernel.callback.enum.source.bugcheck_list", QStringLiteral("BugCheck 记录链"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_FILESYSTEM_LIST:
            return kernelText("kernel.callback.enum.source.filesystem_list", QStringLiteral("文件系统通知链"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_LOGON_LIST:
            return kernelText("kernel.callback.enum.source.logon_list", QStringLiteral("登录会话通知链"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_CALLBACK_OBJECT:
            return kernelText("kernel.callback.enum.source.callback_object", QStringLiteral("CallbackObject 注册链"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_DRIVER_OBJECT_SCAN:
            return kernelText("kernel.callback.enum.source.driver_object_scan", QStringLiteral("DriverObject/DeviceObject 扫描"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_OBJECT_DIRECTORY:
            return kernelText("kernel.callback.enum.source.object_directory", QStringLiteral("对象目录枚举"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_NMI_LIST:
            return kernelText("kernel.callback.enum.source.nmi_list", QStringLiteral("NMI 私有注册链"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_LEGACY_FS_PUBLIC_AND_STRUCTURAL:
            return kernelText(
                "kernel.callback.enum.source.legacy_fs_public_structural",
                QStringLiteral("公开 FS Filter 枚举 + ClassInitData 结构签名"));
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_SPECIAL_CALLBACK:
            return kernelText(
                "kernel.callback.enum.source.private_special_callback",
                QStringLiteral("私有特殊回调表/链"));
        default:
            return kernelText("kernel.callback.enum.placeholder.unknown_with_value", QStringLiteral("未知(%1)"))
                .arg(source);
        }
    }

    QString callbackEnumRegistrationTypeText(
        const std::uint32_t registrationType,
        const std::uint32_t callbackClass)
    {
        // 作用：把当前协议的具体注册 API 类型映射为可筛选文本。
        // 返回：子类型未知时保留已知基本类别，避免隐藏“类别”列后只剩“未分类”。
        switch (registrationType)
        {
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_PROCESS_LEGACY:
            return kernelText(
                "kernel.callback.enum.registration_type.process_legacy",
                QStringLiteral("进程 Notify（Legacy）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_PROCESS_EX:
            return kernelText(
                "kernel.callback.enum.registration_type.process_ex",
                QStringLiteral("进程 Notify（Ex）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_PROCESS_EX2:
            return kernelText(
                "kernel.callback.enum.registration_type.process_ex2",
                QStringLiteral("进程 Notify（Ex2）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_THREAD_LEGACY:
            return kernelText(
                "kernel.callback.enum.registration_type.thread_legacy",
                QStringLiteral("线程 Notify（Legacy）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_THREAD_EX_NON_SYSTEM:
            return kernelText(
                "kernel.callback.enum.registration_type.thread_ex_non_system",
                QStringLiteral("线程 Notify（Ex/NonSystem）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_THREAD_EX_SUBSYSTEMS:
            return kernelText(
                "kernel.callback.enum.registration_type.thread_ex_subsystems",
                QStringLiteral("线程 Notify（Ex/Subsystems）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_IMAGE_LEGACY_OR_EX_DEFAULT:
            return kernelText(
                "kernel.callback.enum.registration_type.image_legacy_or_ex_default",
                QStringLiteral("镜像 Notify（Legacy/Ex 默认）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_IMAGE_EX_CONFLICTING_ARCHITECTURE:
            return kernelText(
                "kernel.callback.enum.registration_type.image_ex_conflicting_architecture",
                QStringLiteral("镜像 Notify（Ex/冲突架构）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_BUGCHECK_CLASSIC:
            return kernelText(
                "kernel.callback.enum.registration_type.bugcheck_classic",
                QStringLiteral("BugCheck（经典）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_BUGCHECK_SECONDARY_DUMP:
            return kernelText(
                "kernel.callback.enum.registration_type.bugcheck_secondary_dump",
                QStringLiteral("BugCheckReason（SecondaryDump）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_BUGCHECK_DUMP_IO:
            return kernelText(
                "kernel.callback.enum.registration_type.bugcheck_dump_io",
                QStringLiteral("BugCheckReason（DumpIo）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_BUGCHECK_TRIAGE_DUMP:
            return kernelText(
                "kernel.callback.enum.registration_type.bugcheck_triage_dump",
                QStringLiteral("BugCheckReason（TriageDump）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_BUGCHECK_REASON_OTHER:
            return kernelText(
                "kernel.callback.enum.registration_type.bugcheck_reason_other",
                QStringLiteral("BugCheckReason（其他）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_SHUTDOWN:
            return kernelText(
                "kernel.callback.enum.registration_type.shutdown",
                QStringLiteral("Shutdown 通知"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_FILE_SYSTEM_CHANGE:
            return kernelText(
                "kernel.callback.enum.registration_type.file_system_change",
                QStringLiteral("文件系统注册变化"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LOGON_LEGACY:
            return kernelText(
                "kernel.callback.enum.registration_type.logon_legacy",
                QStringLiteral("登录会话（Legacy）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LOGON_EX:
            return kernelText(
                "kernel.callback.enum.registration_type.logon_ex",
                QStringLiteral("登录会话（Ex）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_IMAGE_VERIFY_INFORMATIONAL:
            return kernelText(
                "kernel.callback.enum.registration_type.image_verify_informational",
                QStringLiteral("镜像验证（Informational）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_IMAGE_VERIFY_BLOCK:
            return kernelText(
                "kernel.callback.enum.registration_type.image_verify_block",
                QStringLiteral("镜像验证（Block）"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_GENERIC_CALLBACK_OBJECT:
            return kernelText(
                "kernel.callback.enum.registration_type.generic_callback_object",
                QStringLiteral("通用 CallbackObject"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_NMI:
            return kernelText(
                "kernel.callback.enum.registration_type.nmi",
                QStringLiteral("NMI 回调"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_DESKTOP_OBJECT:
            return kernelText(
                "kernel.callback.enum.registration_type.desktop_object",
                QStringLiteral("Desktop 对象回调"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LEGACY_FS_CLASS_INIT:
            return kernelText(
                "kernel.callback.enum.registration_type.legacy_fs_class_init",
                QStringLiteral("Legacy FS ClassInitData"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LEGACY_FS_PRE:
            return kernelText(
                "kernel.callback.enum.registration_type.legacy_fs_pre",
                QStringLiteral("Legacy FS Pre 回调"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LEGACY_FS_POST:
            return kernelText(
                "kernel.callback.enum.registration_type.legacy_fs_post",
                QStringLiteral("Legacy FS Post 回调"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_POWER_SETTING:
            return kernelText(
                "kernel.callback.enum.registration_type.power_setting",
                QStringLiteral("PoRegisterPowerSettingCallback"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_COALESCING:
            return kernelText(
                "kernel.callback.enum.registration_type.coalescing",
                QStringLiteral("PoRegisterCoalescingCallback"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_PRIORITY:
            return kernelText(
                "kernel.callback.enum.registration_type.priority",
                QStringLiteral("IoRegisterPriorityCallback"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_DEBUG_PRINT:
            return kernelText(
                "kernel.callback.enum.registration_type.debug_print",
                QStringLiteral("DbgSetDebugPrintCallback"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_EMP:
            return kernelText(
                "kernel.callback.enum.registration_type.emp",
                QStringLiteral("EmpProviderRegister"));
        case KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_PLUG_PLAY:
            return kernelText(
                "kernel.callback.enum.registration_type.plug_play",
                QStringLiteral("IoRegisterPlugPlayNotification"));
        default:
            if (callbackClass >= KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY
                && callbackClass <= KSWORD_ARK_CALLBACK_ENUM_CLASS_PLUG_PLAY)
            {
                return kernelText(
                    "kernel.callback.enum.registration_type.basic_unclassified",
                    QStringLiteral("%1（未分类）"))
                    .arg(callbackEnumClassText(callbackClass));
            }
            return kernelText("kernel.callback.enum.registration_type.unclassified", QStringLiteral("未分类"));
        }
    }

    enum class CallbackEnumRemovePolicyKind : int
    {
        NotRemovable = 0,
        RemovableVerified,
        RemovableCandidate
    };

    bool callbackEnumHasField(const KernelCallbackEnumEntry& entry, const std::uint32_t fieldFlag)
    {
        // Input: one cached callback row and one KSWORD_ARK_CALLBACK_ENUM_FIELD_* bit.
        // Processing: masks the legacy fieldFlags value without looking at future protocol bytes.
        // Return: true only when the existing protocol explicitly marks the field as present.
        return (entry.fieldFlags & fieldFlag) != 0U;
    }

    bool callbackEnumFieldIndicatesTrusted(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: checks the optional trusted field bit only when the shared header has it.
        // Return: true when R0 explicitly marked this row as trusted; false on old headers.
#if defined(KSWORD_ARK_CALLBACK_ENUM_FIELD_TRUSTED)
        return callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_TRUSTED);
#else
        return false;
#endif
    }

    bool callbackEnumFieldIndicatesVerifiedRemove(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: checks the optional verified-remove field bit when available.
        // Return: true when R0 says the safe remove path is verified; false on old headers.
#if defined(KSWORD_ARK_CALLBACK_ENUM_FIELD_VERIFIED_REMOVE)
        return callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_VERIFIED_REMOVE);
#else
        return false;
#endif
    }

    bool callbackEnumTrustFlagsIndicateTrusted(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: reads optional trust flags without making old shared headers incompatible.
        // Return: true for PDB/revalidated trust; false when the flags are absent or unrelated.
#if defined(KSWORD_ARK_CALLBACK_TRUST_PDB_PROFILE) && defined(KSWORD_ARK_CALLBACK_TRUST_REVALIDATED)
        return (entry.trustFlags & (KSWORD_ARK_CALLBACK_TRUST_PDB_PROFILE | KSWORD_ARK_CALLBACK_TRUST_REVALIDATED)) != 0U;
#else
        return entry.trustFlags != 0U;
#endif
    }

    bool callbackEnumTrustFlagsIndicatePublicApi(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: checks optional trust flags for public API provenance.
        // Return: true when R0 explicitly reports public API trust; false on old headers.
#if defined(KSWORD_ARK_CALLBACK_TRUST_PUBLIC_API)
        return (entry.trustFlags & KSWORD_ARK_CALLBACK_TRUST_PUBLIC_API) != 0U;
#else
        return false;
#endif
    }

    bool callbackEnumTrustFlagsIndicateFallbackPattern(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: checks optional trust flags for fallback/pattern provenance.
        // Return: true when R0 explicitly reports fallback evidence; false on old headers.
#if defined(KSWORD_ARK_CALLBACK_TRUST_FALLBACK_PATTERN)
        return (entry.trustFlags & KSWORD_ARK_CALLBACK_TRUST_FALLBACK_PATTERN) != 0U;
#else
        return false;
#endif
    }

    bool callbackEnumRemoveBehaviorIndicatesPublicApi(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: reads optional remove-behavior flags for the safe public API path.
        // Return: true when the future protocol marks public API removal; false on old headers.
#if defined(KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API)
        return (entry.removeBehavior & KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API) != 0U;
#else
        return false;
#endif
    }

    bool callbackEnumIsPublicApiSource(const std::uint32_t source)
    {
        // Input: the shared callback enumeration source id.
        // Processing: maps sources that came from documented management/enumeration APIs.
        // Return: true for public API backed sources; false for private/fallback diagnostics.
        return source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_FLTMGR_ENUMERATION
            || source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_WFP_MGMT_API
            || source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PUBLIC_API
            || source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_DRIVER_OBJECT_SCAN
            || source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_LEGACY_FS_PUBLIC_AND_STRUCTURAL;
    }

    bool callbackEnumIsFallbackPatternSource(const std::uint32_t source)
    {
        // Input: the shared callback enumeration source id.
        // Processing: groups private arrays/lists/pattern probes as fallback-style evidence.
        // Return: true when the source should be presented as fallback/pattern only.
        switch (source)
        {
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_PATTERN_SCAN:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_NOTIFY_ARRAY:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_REGISTRY_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_OBJECT_TYPE_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_ETW_DYNDATA:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_BUGCHECK_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_FILESYSTEM_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_LOGON_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_CALLBACK_OBJECT:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_OBJECT_DIRECTORY:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_NMI_LIST:
        case KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_SPECIAL_CALLBACK:
            return true;
        default:
            return false;
        }
    }

    bool callbackEnumIsUnsupportedSource(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: combines the explicit unsupported source with unsupported row status.
        // Return: true when UI should show unsupported instead of trusted/public/fallback.
        return entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_UNSUPPORTED
            || entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED;
    }

    bool callbackEnumIsTrustedSource(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row with legacy and reserved trust metadata.
        // Processing: treats Ksword-owned rows as trusted today and leaves PDB trust flags
        //             reserved for future protocol parsing.
        // Return: true for rows that are trusted without requiring private fallback evidence.
        return entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_KSWORD_SELF
            || callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_OWNED_BY_KSWORD)
            || callbackEnumFieldIndicatesTrusted(entry)
            || callbackEnumTrustFlagsIndicateTrusted(entry);
    }

    QString callbackEnumSourceTrustText(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: collapses current source ids plus reserved trust flags into the four
        //             UX buckets requested for PDB trusted callback readiness.
        // Return: display text that includes trusted/fallback/public api/unsupported keywords.
        if (callbackEnumIsUnsupportedSource(entry))
        {
            return kernelText("kernel.callback.enum.trust.unsupported", QStringLiteral("unsupported（当前协议/平台未支持）"));
        }
        if (callbackEnumIsTrustedSource(entry))
        {
            return kernelText("kernel.callback.enum.trust.trusted", QStringLiteral("trusted（可信/自有或预留 PDB）"));
        }
        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER
            && callbackEnumTrustFlagsIndicateFallbackPattern(entry))
        {
            // The unload API does not upgrade the provenance of privately located callbacks.
            return kernelText("kernel.callback.enum.trust.fallback_pattern", QStringLiteral("fallback/pattern（私有结构诊断）"));
        }
        if (callbackEnumIsPublicApiSource(entry.source)
            || callbackEnumTrustFlagsIndicatePublicApi(entry)
            || callbackEnumRemoveBehaviorIndicatesPublicApi(entry))
        {
            return kernelText("kernel.callback.enum.trust.public_api", QStringLiteral("public api（公开 API）"));
        }
        if (callbackEnumIsFallbackPatternSource(entry.source)
            || callbackEnumTrustFlagsIndicateFallbackPattern(entry))
        {
            return kernelText("kernel.callback.enum.trust.fallback_pattern", QStringLiteral("fallback/pattern（私有结构诊断）"));
        }
        return kernelText("kernel.callback.enum.trust.fallback", QStringLiteral("fallback（未知来源保守展示）"));
    }

    std::uint32_t callbackEnumRemoveTypeForClass(const std::uint32_t callbackClass)
    {
        // Input: callback enum class from the shared enum protocol.
        // Processing: maps enum classes to the old REMOVE_EXTERNAL_CALLBACK request classes.
        // Return: external remove class id; 0 means no compatible old remove request exists.
        switch (callbackClass)
        {
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_REGISTRY;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PROCESS:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_PROCESS;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_THREAD:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_THREAD;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_IMAGE;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_OBJECT;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_MINIFILTER;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_WFP_CALLOUT:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_WFP_CALLOUT;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_ETW_PROVIDER;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_GENERIC_KERNEL:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_GENERIC_KERNEL;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_BUGCHECK:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_BUGCHECK;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_BUGCHECK_REASON:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_BUGCHECK_REASON;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_SHUTDOWN:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_SHUTDOWN;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_FILE_SYSTEM:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_FILE_SYSTEM;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_LOGON_SESSION:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_LOGON_SESSION;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE_VERIFICATION:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_IMAGE_VERIFICATION;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_NMI:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_NMI;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_POWER_SETTING:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_POWER_SETTING;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_COALESCING:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_COALESCING;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PRIORITY:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_PRIORITY;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_DEBUG_PRINT:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_DEBUG_PRINT;
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PLUG_PLAY:
            return KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_TYPE_PLUG_PLAY;
        default:
            return 0U;
        }
    }

    std::uint64_t callbackEnumRemoveRequestValue(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: chooses the value accepted by the legacy remove protocol. The field is
        //             named callbackAddress, but WFP currently carries calloutId there.
        // Return: non-zero request value for removeExternalCallback, or 0 when unavailable.
        if (entry.callbackAddress != 0U
            && (callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_CALLBACK_ADDRESS)
                || callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_IDENTIFIER)
                || callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_HANDLE)
                || (entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_REMOVABLE_CANDIDATE) != 0U))
        {
            return entry.callbackAddress;
        }
        if (entry.registrationAddress != 0U
            && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_IDENTIFIER))
        {
            return entry.registrationAddress;
        }
        return 0U;
    }

    CallbackEnumRemovePolicyKind callbackEnumRemovePolicyKind(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: derives a conservative UI policy from legacy removable-candidate bits,
        //             source trust class, and the presence of a legacy remove request value.
        // Return: the display policy; this does not create any new driver protocol.
        if (callbackEnumIsUnsupportedSource(entry)
            || entry.status != KSWORD_ARK_CALLBACK_ENUM_STATUS_OK
            || callbackEnumRemoveTypeForClass(entry.callbackClass) == 0U)
        {
            return CallbackEnumRemovePolicyKind::NotRemovable;
        }

        // Registry and ETW have no reliable safe removal path. Object callbacks
        // are removable only when R0 published a real profile-gated handle plus
        // complete V3 row identity; diagnostic nodes and heuristic fields never qualify.
        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER)
        {
            return CallbackEnumRemovePolicyKind::NotRemovable;
        }
        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT)
        {
            const std::uint32_t requiredTrustFlags =
                KSWORD_ARK_CALLBACK_TRUST_PDB_PROFILE |
                KSWORD_ARK_CALLBACK_TRUST_PROFILE_GATED |
                KSWORD_ARK_CALLBACK_TRUST_STORAGE_VALIDATED |
                KSWORD_ARK_CALLBACK_TRUST_STRUCTURE_SIGNATURE;
            const bool verifiedObjectHandle =
                entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PDB_PROFILE
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_HANDLE)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_VERIFIED_REMOVE)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_IDENTITY_HASH)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_ENUMERATION_GENERATION)
                && entry.registrationAddress != 0U
                && entry.rawStorageValue != 0U
                && entry.identityHash != 0U
                && entry.generation != 0U
                && (entry.trustFlags & requiredTrustFlags) == requiredTrustFlags
                && (entry.trustFlags & KSWORD_ARK_CALLBACK_TRUST_FALLBACK_PATTERN) == 0U
                && (entry.removeBehavior &
                    (KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API |
                     KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_REQUIRE_REVALIDATION)) ==
                    (KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API |
                     KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_REQUIRE_REVALIDATION);
            if (verifiedObjectHandle)
            {
                return CallbackEnumRemovePolicyKind::RemovableVerified;
            }

            const bool heuristicObjectCandidate =
                entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_OBJECT_TYPE_LIST
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_REMOVABLE_CANDIDATE)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_REGISTRATION_ADDRESS)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_IDENTITY_HASH)
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_ENUMERATION_GENERATION)
                && entry.registrationAddress != 0U
                && entry.rawStorageValue != 0U
                && entry.identityHash != 0U
                && entry.generation != 0U
                && callbackEnumTrustFlagsIndicateFallbackPattern(entry)
                && (entry.removeBehavior &
                    (KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API |
                     KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_REQUIRE_REVALIDATION)) ==
                    (KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API |
                     KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_REQUIRE_REVALIDATION);
            return heuristicObjectCandidate
                ? CallbackEnumRemovePolicyKind::RemovableCandidate
                : CallbackEnumRemovePolicyKind::NotRemovable;
        }

        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER
            && entry.callbackAddress != 0U)
        {
            // Private callback discovery does not restrict the public unload of its enumerated owner.
            return entry.contextAddress != 0U && entry.registrationAddress != 0U
                && entry.identityHash != 0U && entry.generation != 0U
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_REMOVABLE_CANDIDATE)
                && callbackEnumRemoveBehaviorIndicatesPublicApi(entry)
                ? CallbackEnumRemovePolicyKind::RemovableCandidate
                : CallbackEnumRemovePolicyKind::NotRemovable;
        }

        // Extended records retain their candidate status until R0 validates the selected identity.
        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY
            || entry.callbackClass >= KSWORD_ARK_CALLBACK_ENUM_CLASS_GENERIC_KERNEL)
        {
            return entry.identityHash != 0U
                && callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_REMOVABLE_CANDIDATE)
                && callbackEnumRemoveBehaviorIndicatesPublicApi(entry)
                ? CallbackEnumRemovePolicyKind::RemovableCandidate
                : CallbackEnumRemovePolicyKind::NotRemovable;
        }

        const bool removableCandidate =
            callbackEnumHasField(entry, KSWORD_ARK_CALLBACK_ENUM_FIELD_REMOVABLE_CANDIDATE);
        const bool hasLegacyRemoveValue = callbackEnumRemoveRequestValue(entry) != 0U;
        const bool verifiedRemove =
            callbackEnumFieldIndicatesVerifiedRemove(entry)
            || callbackEnumRemoveBehaviorIndicatesPublicApi(entry);
        if (hasLegacyRemoveValue
            && (verifiedRemove || (removableCandidate && callbackEnumIsPublicApiSource(entry.source))))
        {
            return CallbackEnumRemovePolicyKind::RemovableVerified;
        }
        if (removableCandidate && hasLegacyRemoveValue)
        {
            return CallbackEnumRemovePolicyKind::RemovableCandidate;
        }
        return CallbackEnumRemovePolicyKind::NotRemovable;
    }

    QString callbackEnumRemovePolicyText(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: converts the derived policy to stable UX wording.
        // Return: display text containing the requested removable policy keywords.
        const CallbackEnumRemovePolicyKind policy = callbackEnumRemovePolicyKind(entry);
        if (policy == CallbackEnumRemovePolicyKind::NotRemovable)
        {
            switch (entry.callbackClass)
            {
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_POWER_SETTING:
                return kernelText("kernel.callback.enum.remove.reason.power_handle", QStringLiteral("不可移除：缺少 PoRegisterPowerSettingCallback 返回的可靠句柄，链节点不能替代该句柄。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_PLUG_PLAY:
                return kernelText("kernel.callback.enum.remove.reason.pnp_handle", QStringLiteral("不可移除：缺少 IoRegisterPlugPlayNotification 返回的可靠 NotificationEntry。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY:
                return kernelText("kernel.callback.enum.remove.reason.registry_cookie", QStringLiteral("不可移除：当前链未通过本驱动活跃注册的 Cookie 布局校准。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER:
                return kernelText("kernel.callback.enum.remove.reason.etw_handle", QStringLiteral("不可移除：缺少 ETW_REG_ENTRY 注册句柄，provider 节点不能替代它。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_COALESCING:
                return kernelText("kernel.callback.enum.remove.reason.coalescing_handle", QStringLiteral("不可移除：未能验证 PoRegisterCoalescingCallback 返回的真实句柄。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_PRIORITY:
                return kernelText("kernel.callback.enum.remove.reason.priority_driver", QStringLiteral("不可移除：未能验证 IoUnregisterPriorityCallback 所需的 DriverObject。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_DEBUG_PRINT:
                return kernelText("kernel.callback.enum.remove.reason.debug_function", QStringLiteral("不可移除：未能从 Debug Print 注册记录验证真实回调函数。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_EMP:
                return kernelText("kernel.callback.enum.remove.reason.emp_handle", QStringLiteral("不可移除：缺少 EmProviderRegister 返回的 provider handle，回调记录不能替代它。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_LEGACY_FS_FILTER:
                return kernelText("kernel.callback.enum.remove.reason.legacy_fs", QStringLiteral("不可移除：FsRtl 文件系统过滤回调没有独立注销 API，需卸载所属驱动。"));
            case KSWORD_ARK_CALLBACK_ENUM_CLASS_LOGON_SESSION:
                if (entry.registrationType == KSWORD_ARK_CALLBACK_REGISTRATION_TYPE_LOGON_EX)
                {
                    return kernelText("kernel.callback.enum.remove.reason.logon_ex", QStringLiteral("不可移除：未能验证当前登录会话注册的函数和 Context。"));
                }
                break;
            default:
                break;
            }
        }
        if (policy == CallbackEnumRemovePolicyKind::NotRemovable
            && entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT)
        {
            return kernelText(
                "kernel.callback.enum.remove_policy.object_unverified",
                QStringLiteral("unsupported/unverified（句柄或行身份无法验证）"));
        }
        if (policy == CallbackEnumRemovePolicyKind::NotRemovable
            && (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY
                || entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER))
        {
            return kernelText(
                "kernel.callback.enum.remove_policy.disabled",
                QStringLiteral("unsupported（移除入口已禁用）"));
        }

        switch (policy)
        {
        case CallbackEnumRemovePolicyKind::RemovableVerified:
            return kernelText("kernel.callback.enum.remove_policy.verified", QStringLiteral("removable verified（公开 API 可验证）"));
        case CallbackEnumRemovePolicyKind::RemovableCandidate:
            return kernelText("kernel.callback.enum.remove_policy.candidate", QStringLiteral("removable candidate（注销前须重验证）"));
        case CallbackEnumRemovePolicyKind::NotRemovable:
        default:
            return kernelText("kernel.callback.enum.remove_policy.not_removable", QStringLiteral("not removable（不可移除）"));
        }
    }

    QString callbackEnumRemovePolicyGlyph(const KernelCallbackEnumEntry& entry)
    {
        switch (callbackEnumRemovePolicyKind(entry))
        {
        case CallbackEnumRemovePolicyKind::RemovableVerified:
            return QStringLiteral("✓");
        case CallbackEnumRemovePolicyKind::RemovableCandidate:
            return QStringLiteral("!");
        case CallbackEnumRemovePolicyKind::NotRemovable:
        default:
            return QStringLiteral("×");
        }
    }

    void callbackEnumApplyRemovePolicyPresentation(
        QTableWidgetItem* item,
        const KernelCallbackEnumEntry& entry)
    {
        if (item == nullptr)
        {
            return;
        }

        item->setText(callbackEnumRemovePolicyGlyph(entry));
        item->setTextAlignment(Qt::AlignCenter);
        item->setToolTip(callbackEnumRemovePolicyText(entry));
    }

    bool callbackEnumIsVisibleSuccess(const KernelCallbackEnumEntry& entry)
    {
        // R0 标出的归属不符（SUSPICIOUS）是查询成功的结论，排在“以下项查询失败/当前不支持”分隔行之上。
        return entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_OK || entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_SUSPICIOUS;
    }

    bool callbackEnumReadSourceIndex(
        const QTableWidgetItem* item,
        const std::size_t sourceCount,
        std::size_t& sourceIndexOut)
    {
        sourceIndexOut = 0U;
        if (item == nullptr)
        {
            return false;
        }

        bool conversionOk = false;
        const qulonglong rawSourceIndex = item->data(Qt::UserRole).toULongLong(&conversionOk);
        if (!conversionOk)
        {
            return false;
        }

        sourceIndexOut = static_cast<std::size_t>(rawSourceIndex);
        return sourceIndexOut < sourceCount;
    }

    bool callbackEnumCanUseLegacySafeRemove(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: allows only verified/candidate policies to call old removeExternalCallback.
        // Return: true when the context menu may invoke ArkDriverClient::removeExternalCallback.
        const CallbackEnumRemovePolicyKind policy = callbackEnumRemovePolicyKind(entry);
        return policy == CallbackEnumRemovePolicyKind::RemovableVerified
            || policy == CallbackEnumRemovePolicyKind::RemovableCandidate;
    }

    bool callbackEnumRequiresSecondConfirmation(const KernelCallbackEnumEntry& entry)
    {
        // Input: one cached callback row.
        // Processing: requires confirmation for every row that can change kernel callback
        //             state, including fallback/pattern candidates with a public API path.
        // Return: true when the detail pane/menu should require a QMessageBox confirmation.
        return callbackEnumRemovePolicyKind(entry) != CallbackEnumRemovePolicyKind::NotRemovable;
    }

    QString callbackEnumYesNoText(const bool value)
    {
        // Input: boolean UI state.
        // Processing: maps it to localized yes/no text.
        // Return: "是" for true, "否" for false.
        return kernelText(
            value ? "kernel.callback.enum.boolean.yes" : "kernel.callback.enum.boolean.no",
            value ? QStringLiteral("是") : QStringLiteral("否"));
    }

    QString callbackEnumIdentityHashText(const std::uint64_t identityHash)
    {
        // Input: reserved identity hash from ArkDriverClient.
        // Processing: keeps the current v1 protocol compatible by showing an empty value for 0.
        // Return: hex hash text or an explicit empty placeholder.
        if (identityHash == 0U)
        {
            return kernelText("kernel.callback.enum.placeholder.empty", QStringLiteral("<空>"));
        }
        return callbackEnumFormatAddress(identityHash);
    }

    QString callbackEnumNtStatusText(const long ntstatus)
    {
        // Input: NTSTATUS value returned by the driver response.
        // Processing: formats the signed status as the conventional 8-digit hex value.
        // Return: uppercase NTSTATUS text suitable for labels and detail panes.
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(static_cast<std::uint32_t>(ntstatus)), 8, 16, QChar('0'))
            .toUpper();
    }

    QString callbackEnumRemoveMappingText(const std::uint32_t mappingFlags)
    {
        // Input: KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_* bits from the old remove response.
        // Processing: expands known bits while keeping unknown future bits visible.
        // Return: human-readable mapping flag summary.
        QStringList flagList;
        if ((mappingFlags & KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_MODULE) != 0U)
        {
            flagList.push_back(QStringLiteral("module"));
        }
        if ((mappingFlags & KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_ENUMERATED) != 0U)
        {
            flagList.push_back(QStringLiteral("enumerated"));
        }
        if ((mappingFlags & KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_PUBLIC_API) != 0U)
        {
            flagList.push_back(QStringLiteral("public api"));
        }
        if ((mappingFlags & KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_PDB_TRUSTED) != 0U)
        {
            flagList.push_back(QStringLiteral("pdb trusted"));
        }
        if ((mappingFlags & KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_EXPERIMENTAL) != 0U)
        {
            flagList.push_back(QStringLiteral("experimental"));
        }
        const std::uint32_t knownFlags =
            KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_MODULE |
            KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_ENUMERATED |
            KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_PUBLIC_API |
            KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_PDB_TRUSTED |
            KSWORD_ARK_EXTERNAL_CALLBACK_MAPPING_FLAG_EXPERIMENTAL;
        const std::uint32_t unknownFlags = mappingFlags & ~knownFlags;
        if (unknownFlags != 0U)
        {
            flagList.push_back(QStringLiteral("unknown=0x%1")
                .arg(static_cast<qulonglong>(unknownFlags), 8, 16, QChar('0'))
                .toUpper());
        }
        return flagList.isEmpty()
            ? kernelText("kernel.callback.enum.placeholder.none", QStringLiteral("<无>"))
            : flagList.join(QStringLiteral(", "));
    }

    KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_REQUEST callbackEnumBuildLegacyRemoveRequest(const KernelCallbackEnumEntry& entry)
    {
        // Input: one selected callback enumeration row.
        // Processing: maps enum metadata to the existing v1 removeExternalCallback request.
        // Return: initialized request packet; callbackClass/address are zero when not compatible.
        KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_REQUEST requestPacket{};
        requestPacket.size = sizeof(requestPacket);
        requestPacket.version = KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_PROTOCOL_VERSION;
        requestPacket.callbackClass = callbackEnumRemoveTypeForClass(entry.callbackClass);
        requestPacket.flags = KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_FLAG_NONE;
        requestPacket.callbackAddress = callbackEnumRemoveRequestValue(entry);
        return requestPacket;
    }

    KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST callbackEnumBuildExRemoveRequest(
        const KernelCallbackEnumEntry& entry,
        const std::uint32_t removeFlags,
        const std::uint32_t removeBehavior)
    {
        // Input: one selected callback enumeration row plus remove policy/flags.
        // Processing: copies row metadata into the EX request packet for R0 validation.
        // Return: initialized EX request packet.
        KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST requestPacket{};
        requestPacket.size = sizeof(requestPacket);
        requestPacket.version = KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_PROTOCOL_VERSION;
        requestPacket.callbackClass = callbackEnumRemoveTypeForClass(entry.callbackClass);
        requestPacket.flags = removeFlags;
        requestPacket.callbackAddress = callbackEnumRemoveRequestValue(entry);
        requestPacket.registrationAddress = entry.registrationAddress;
        requestPacket.rawStorageValue = entry.rawStorageValue;
        if (entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER && entry.callbackAddress != 0U)
        {
            // Keep the display/monitor storage address intact; EX carries owner and operation separately.
            requestPacket.registrationAddress = entry.contextAddress;
            requestPacket.rawStorageValue = entry.registrationAddress;
        }
        requestPacket.enumerationGeneration = entry.generation;
        requestPacket.identityHash = entry.identityHash;
        requestPacket.source = entry.source;
        requestPacket.operationMask = entry.operationMask;
        requestPacket.objectTypeMask = entry.objectTypeMask;
        requestPacket.trustFlags = entry.trustFlags;
        requestPacket.removeBehavior = removeBehavior;
        return requestPacket;
    }

    ks::ui::FieldDocument callbackEnumExRemoveDetailText(
        const KernelCallbackEnumEntry& entry,
        const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST& requestPacket,
        const ksword::ark::CallbackRemoveExResult& removeResult)
    {
        // Input: selected row, EX request packet, and EX remove result.
        // Processing: renders the full semantic response.
        // Return: detail text for the callback enum detail pane.
        const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_RESPONSE& responsePacket = removeResult.response;
        const QString modulePath = QString::fromWCharArray(responsePacket.modulePath);
        const QString serviceName = QString::fromWCharArray(responsePacket.serviceName);
        const QString messageText = QString::fromWCharArray(responsePacket.message);
        { ks::ui::FieldDocument document;
        document.note(QStringLiteral("EX移除请求已执行。"));
        document.field(QStringLiteral("- 类型"), QStringLiteral("%1").arg(entry.classText));
        document.field(QStringLiteral("- 来源"), QStringLiteral("%1").arg(entry.sourceText));
        document.field(QStringLiteral("- 可信状态"), QStringLiteral("%1").arg(entry.sourceTrustText));
        document.field(QStringLiteral("- 移除策略"), QStringLiteral("%1").arg(entry.removePolicyText));
        document.field(QStringLiteral("- 请求类"), QStringLiteral("%1").arg(static_cast<qulonglong>(requestPacket.callbackClass)));
        document.field(QStringLiteral("- 请求值"), QStringLiteral("%1").arg(callbackEnumFormatAddress(requestPacket.callbackAddress)));
        document.field(QStringLiteral("- RemoveBehavior"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(static_cast<qulonglong>(requestPacket.removeBehavior), 16).toUpper())));
        document.field(QStringLiteral("- TrustFlags"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(static_cast<qulonglong>(requestPacket.trustFlags), 16).toUpper())));
        document.field(QStringLiteral("- Generation"), QStringLiteral("%1").arg(static_cast<qulonglong>(requestPacket.enumerationGeneration)));
        document.field(QStringLiteral("- IdentityHash"), QStringLiteral("%1").arg(callbackEnumIdentityHashText(requestPacket.identityHash)));
        document.field(QStringLiteral("- Win32"), QStringLiteral("%1").arg(static_cast<qulonglong>(removeResult.io.win32Error)));
        document.field(QStringLiteral("- 返回字节"), QStringLiteral("%1").arg(static_cast<qulonglong>(removeResult.io.bytesReturned)));
        document.field(QStringLiteral("- NTSTATUS"), QStringLiteral("%1").arg(callbackEnumNtStatusText(responsePacket.ntstatus)));
        document.field(QStringLiteral("- Revalidation"), QStringLiteral("%1").arg(callbackEnumNtStatusText(responsePacket.revalidationStatus)));
        document.field(QStringLiteral("- 映射标志"), QStringLiteral("%1").arg(callbackEnumRemoveMappingText(responsePacket.mappingFlags)));
        document.field(QStringLiteral("- 模块路径"), QStringLiteral("%1").arg(modulePath.isEmpty() ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>")) : modulePath));
        document.field(QStringLiteral("- 模块基址"), QStringLiteral("%1").arg(callbackEnumFormatAddress(responsePacket.moduleBase)));
        document.field(QStringLiteral("- 模块大小"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(static_cast<qulonglong>(responsePacket.moduleSize), 16).toUpper())));
        document.field(QStringLiteral("- 服务名"), QStringLiteral("%1").arg(serviceName.isEmpty() ? kernelText("kernel.callback.enum.placeholder.unmatched", QStringLiteral("<未匹配>")) : serviceName));
        document.field(QStringLiteral("- 消息"), QStringLiteral("%1").arg(messageText.isEmpty() ? kernelText("kernel.callback.enum.placeholder.none", QStringLiteral("<无>")) : messageText));
        document.field(QStringLiteral("- ArkDriverClient"), QStringLiteral("%1").arg(callbackEnumIoMessageText(QString::fromStdString(removeResult.io.message))));
        return document; }
    }

    ks::ui::FieldDocument callbackEnumLegacyRemoveDetailText(
        const KernelCallbackEnumEntry& entry,
        const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_REQUEST& requestPacket,
        const ksword::ark::CallbackRemoveResult& removeResult)
    {
        // Input: selected row, request packet, and ArkDriverClient remove result.
        // Processing: renders both transport and R0 semantic fields without assuming success.
        // Return: full detail text for the callback enum detail pane.
        const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_RESPONSE& responsePacket = removeResult.response;
        const QString modulePath = QString::fromWCharArray(responsePacket.modulePath);
        const QString serviceName = QString::fromWCharArray(responsePacket.serviceName);
        { ks::ui::FieldDocument document;
        document.note(QStringLiteral("安全移除请求已执行。"));
        document.field(QStringLiteral("- 类型"), QStringLiteral("%1").arg(entry.classText));
        document.field(QStringLiteral("- 来源"), QStringLiteral("%1").arg(entry.sourceText));
        document.field(QStringLiteral("- 可信状态"), QStringLiteral("%1").arg(entry.sourceTrustText));
        document.field(QStringLiteral("- 移除策略"), QStringLiteral("%1").arg(entry.removePolicyText));
        document.field(QStringLiteral("- 请求类"), QStringLiteral("%1").arg(static_cast<qulonglong>(requestPacket.callbackClass)));
        document.field(QStringLiteral("- 请求值"), QStringLiteral("%1").arg(callbackEnumFormatAddress(requestPacket.callbackAddress)));
        document.field(QStringLiteral("- Win32"), QStringLiteral("%1").arg(static_cast<qulonglong>(removeResult.io.win32Error)));
        document.field(QStringLiteral("- 返回字节"), QStringLiteral("%1").arg(static_cast<qulonglong>(removeResult.io.bytesReturned)));
        document.field(QStringLiteral("- NTSTATUS"), QStringLiteral("%1").arg(callbackEnumNtStatusText(responsePacket.ntstatus)));
        document.field(QStringLiteral("- 映射标志"), QStringLiteral("%1").arg(callbackEnumRemoveMappingText(responsePacket.mappingFlags)));
        document.field(QStringLiteral("- 模块路径"), QStringLiteral("%1").arg(modulePath.isEmpty() ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>")) : modulePath));
        document.field(QStringLiteral("- 模块基址"), QStringLiteral("%1").arg(callbackEnumFormatAddress(responsePacket.moduleBase)));
        document.field(QStringLiteral("- 模块大小"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(static_cast<qulonglong>(responsePacket.moduleSize), 16).toUpper())));
        document.field(QStringLiteral("- 服务名"), QStringLiteral("%1").arg(serviceName.isEmpty() ? kernelText("kernel.callback.enum.placeholder.unmatched", QStringLiteral("<未匹配>")) : serviceName));
        document.field(QStringLiteral("- 驱动消息"), QStringLiteral("%1").arg(callbackEnumIoMessageText(QString::fromStdString(removeResult.io.message))));
        return document; }
    }

    bool callbackEnumConfirmSafeRemove(QWidget* parentWidget, const KernelCallbackEnumEntry& entry)
    {
        // Input: parent widget and selected row.
        // Processing: shows a second confirmation before any EX public-API remove IOCTL is sent.
        // Return: true when the user explicitly confirms the safe public/API remove action.
        QString warningText = kernelText("kernel.callback.enum.remove.safe.confirm", QStringLiteral(
            "即将执行安全移除。\n\n"
            "类别：%1\n"
            "名称：%2\n"
            "来源：%3\n"
            "可信状态：%4\n"
            "移除策略：%5\n"
            "请求值：%6\n"
            "可信：%7\n\n"
            "此操作会修改内核回调注册，可能影响系统稳定性。是否继续？"))
            .arg(entry.classText)
            .arg(callbackEnumSafeText(entry.nameText))
            .arg(entry.sourceText)
            .arg(entry.sourceTrustText)
            .arg(entry.removePolicyText)
            .arg(callbackEnumFormatAddress(callbackEnumRemoveRequestValue(entry)))
            .arg(callbackEnumYesNoText(callbackEnumIsTrustedSource(entry)));
        const bool unloadFilter = entry.callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER;
        if (unloadFilter)
        {
            warningText += QStringLiteral("\n\n") + kernelText("kernel.callback.enum.remove.minifilter.scope",
                QStringLiteral("此操作将卸载所属过滤器及其全部回调和实例，并非仅移除选中的回调。过滤器可能拒绝卸载。"));
        }
        return QMessageBox::question(
            parentWidget,
            unloadFilter
                ? kernelText("kernel.callback.enum.remove.minifilter.title", QStringLiteral("卸载所属过滤器"))
                : kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")),
            warningText,
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) == QMessageBox::Yes;
    }

    void callbackEnumExecuteSafeRemove(
        QWidget* parentWidget,
        QLabel* statusLabel,
        ks::ui::StructuredFieldView* detailEditor,
        const KernelCallbackEnumEntry& selectedEntry,
        QPointer<ks::ui::AsyncOperation> operation,
        std::function<void()> removed)
    {
        // Input: UI sinks plus the selected callback row.
        // Processing: validates the EX packet, asks for confirmation, then calls ArkDriverClient.
        // Completion refresh is delivered only after the accepted native receipt.
        const QPointer<QWidget> owner(parentWidget);
        if (!owner || !operation || operation->isBusy()) return;
        const KernelCallbackEnumEntry entry = selectedEntry;
        if (!callbackEnumCanUseLegacySafeRemove(entry))
        {
            QMessageBox::information(
                parentWidget,
                kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")),
                kernelText("kernel.callback.enum.remove.safe.unavailable", QStringLiteral("当前记录不支持安全移除。")));
            return;
        }

        const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST requestPacket =
            callbackEnumBuildExRemoveRequest(
                entry,
                KSWORD_ARK_EXTERNAL_CALLBACK_REMOVE_FLAG_REQUIRE_REVALIDATION,
                KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_PUBLIC_API |
                KSWORD_ARK_CALLBACK_REMOVE_BEHAVIOR_REQUIRE_REVALIDATION);
        if (requestPacket.callbackClass == 0U || requestPacket.callbackAddress == 0U)
        {
            QMessageBox::warning(
                parentWidget,
                kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")),
                kernelText("kernel.callback.enum.remove.safe.missing_value", QStringLiteral("当前记录缺少可用的类型或地址/标识值。")));
            return;
        }

        if (!callbackEnumConfirmSafeRemove(parentWidget, entry))
        {
            if (owner && statusLabel != nullptr)
            {
                ShowKernelActionFeedback(statusLabel, kernelText("kernel.callback.enum.remove.safe.cancelled", QStringLiteral("状态：已取消安全移除")));
            }
            return;
        }

        if (!owner || !operation || operation->isBusy()) return;
        operation->submitTransaction<KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST, ksword::ark::CallbackRemoveExResult>(
            requestPacket,
            [](const KSWORD_ARK_REMOVE_EXTERNAL_CALLBACK_EX_REQUEST& request) {
                const ksword::ark::DriverClient driverClient;
                return driverClient.removeExternalCallbackEx(request);
            },
            [owner, status = QPointer<QLabel>(statusLabel), detail = QPointer<ks::ui::StructuredFieldView>(detailEditor),
             entry, requestPacket, removed = std::move(removed)](const ksword::ark::CallbackRemoveExResult& removeResult, std::uint64_t) {
                if (!owner) return true;
                QWidget* parentWidget = owner.data();
                QLabel* statusLabel = status.data();
                auto* detailEditor = detail.data();
                if (detailEditor != nullptr)
                {
                    detailEditor->setDocument(callbackEnumExRemoveDetailText(entry, requestPacket, removeResult));
                }

                if (!owner) return true;
                if (!removeResult.io.ok)
                {
                    if (statusLabel != nullptr)
                    {
                        ShowKernelActionFeedback(statusLabel,
                            kernelText("kernel.callback.enum.remove.safe.io_failed", QStringLiteral("状态：安全移除失败，Win32=%1"))
                            .arg(static_cast<qulonglong>(removeResult.io.win32Error)), ks::ui::StatusRole::Error);
                    }
                    if (!owner) return true;
                    QMessageBox::warning(
                        parentWidget,
                        kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")),
                        kernelText("kernel.callback.enum.remove.safe.call_failed", QStringLiteral("回调移除失败，Win32=%1。"))
                            .arg(static_cast<qulonglong>(removeResult.io.win32Error)));
                    return true;
                }

                if (removeResult.response.ntstatus >= 0)
                {
                    if (statusLabel != nullptr)
                    {
                        ShowKernelActionFeedback(statusLabel, kernelText("kernel.callback.enum.remove.safe.completed", QStringLiteral("状态：安全移除完成")), ks::ui::StatusRole::Success);
                    }
                    if (owner && removed) removed();
                    return true;
                }
                else
                {
                    if (statusLabel != nullptr)
                    {
                        ShowKernelActionFeedback(statusLabel,
                            kernelText("kernel.callback.enum.remove.safe.driver_failed", QStringLiteral("状态：驱动返回失败，NTSTATUS=%1"))
                            .arg(callbackEnumNtStatusText(removeResult.response.ntstatus)), ks::ui::StatusRole::Error);
                    }
                    if (!owner) return true;
                    QMessageBox::warning(
                        parentWidget,
                        kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")),
                        kernelText("kernel.callback.enum.remove.safe.driver_failed_message", QStringLiteral("驱动返回失败，NTSTATUS=%1。"))
                            .arg(callbackEnumNtStatusText(removeResult.response.ntstatus))
                            + QStringLiteral("\n") + QString::fromWCharArray(removeResult.response.message));
                }
                return true;
            },
            [owner, status = QPointer<QLabel>(statusLabel)](std::exception_ptr) {
                if (owner && status) ShowKernelActionFeedback(status.data(), kernelText("kernel.driver_editor.status.background_failed", QStringLiteral("状态：后台查询失败，请刷新后重试。")), ks::ui::StatusRole::Error);
            });
    }

    QString callbackEnumPrimaryAddressText(const KernelCallbackEnumEntry& entry)
    {
        // 作用：根据 fieldFlags 选择表格主地址，避免把定位/诊断行误显示为 0 地址。
        // 返回：真实回调地址、全局/节点地址、诊断地址或“无回调地址”占位文本。
        if ((entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_CALLBACK_ADDRESS) != 0U
            && entry.callbackAddress != 0U)
        {
            return callbackEnumFormatAddress(entry.callbackAddress);
        }
        if ((entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_IDENTIFIER) != 0U
            && entry.callbackAddress != 0U)
        {
            return kernelText("kernel.callback.enum.address.identifier", QStringLiteral("标识 %1"))
                .arg(callbackEnumFormatAddress(entry.callbackAddress));
        }
        if ((entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_HANDLE) != 0U
            && entry.callbackAddress != 0U)
        {
            return kernelText("kernel.callback.enum.address.handle", QStringLiteral("句柄 %1"))
                .arg(callbackEnumFormatAddress(entry.callbackAddress));
        }
        if ((entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_REGISTRATION_ADDRESS) != 0U
            && entry.registrationAddress != 0U)
        {
            const bool locateRow = entry.source == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_PATTERN_SCAN;
            return kernelText("kernel.callback.enum.address.registration", QStringLiteral("%1 %2"))
                .arg(locateRow
                    ? kernelText("kernel.callback.enum.address.global", QStringLiteral("全局"))
                    : kernelText("kernel.callback.enum.address.node", QStringLiteral("节点")))
                .arg(callbackEnumFormatAddress(entry.registrationAddress));
        }
        if ((entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_CONTEXT_ADDRESS) != 0U
            && entry.contextAddress != 0U)
        {
            return kernelText("kernel.callback.enum.address.diagnostic", QStringLiteral("诊断 %1"))
                .arg(callbackEnumFormatAddress(entry.contextAddress));
        }
        return kernelText("kernel.callback.enum.address.none", QStringLiteral("<无回调地址>"));
    }

    QString callbackEnumNtStatusText(const std::uint64_t value)
    {
        return QString::number(
            static_cast<quint32>(value),
            16).rightJustified(8, QLatin1Char('0')).toUpper();
    }

    QString callbackEnumLegacyFsPairStateText(const std::uint64_t pairEvidence)
    {
        return (pairEvidence & (1ULL << 32)) != 0ULL
            ? kernelText(
                "kernel.callback.enum.legacy_fs.pair.paired",
                QStringLiteral("pre/post 成对"))
            : kernelText(
                "kernel.callback.enum.legacy_fs.pair.single",
                QStringLiteral("单边回调"));
    }

    QString callbackEnumLocalizedDetailText(
        const ksword::ark::CallbackEnumEntry& source,
        const KernelCallbackEnumEntry& entry)
    {
        if (source.callbackClass != KSWORD_ARK_CALLBACK_ENUM_CLASS_LEGACY_FS_FILTER ||
            (source.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_DETAIL_ARGS) == 0U ||
            source.detailCode == KSWORD_ARK_CALLBACK_ENUM_DETAIL_NONE)
        {
            return entry.detailText;
        }

        switch (source.detailCode)
        {
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_PUBLIC_EMPTY:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.public_empty",
                QStringLiteral("公开 API 未返回旧式文件系统过滤驱动；NTSTATUS=0x%1。"))
                .arg(callbackEnumNtStatusText(source.detailArgs[0]));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_COUNT_LIMIT:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.count_limit",
                QStringLiteral("公开 API 报告 %1 个过滤驱动，超过 %2 行安全上限；本轮失败关闭。"))
                .arg(source.detailArgs[0])
                .arg(source.detailArgs[1]);
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_CLASS_INIT_NOT_FOUND:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.class_init_not_found",
                QStringLiteral("%1：公开枚举确认旧式 FS filter，但在 DriverExtension+0x%2..0x%3 未找到结构签名唯一的 ClassInitData（NTSTATUS=0x%4）。"))
                .arg(entry.nameText)
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(QString::number(source.detailArgs[2], 16).toUpper())
                .arg(callbackEnumNtStatusText(source.detailArgs[3]));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_CLASS_INIT_AMBIGUOUS:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.class_init_ambiguous",
                QStringLiteral("%1：DriverExtension+0x%2..0x%3 出现多个结构签名候选；为避免误判，本轮失败关闭（NTSTATUS=0x%4）。"))
                .arg(entry.nameText)
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(QString::number(source.detailArgs[2], 16).toUpper())
                .arg(callbackEnumNtStatusText(source.detailArgs[3]));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_CLASS_INIT_VALIDATED:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.class_init_validated",
                QStringLiteral("ClassInitData=%1；DriverExtension+0x%2；Size=%3；登记 %4 个 pre/post 回调；结构/版本证据已独立验证，各槽 owner 将逐项判定。"))
                .arg(callbackEnumFormatAddress(source.detailArgs[0]))
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(source.detailArgs[2])
                .arg(source.detailArgs[3]);
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_OWNER_MATCH:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.owner_match",
                QStringLiteral("ClassInitData=%1；DriverExtension+0x%2；%3；pair=%4；回调 owner 与登记驱动匹配（base=%5）。"))
                .arg(callbackEnumFormatAddress(source.detailArgs[0]))
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(callbackEnumLegacyFsPairStateText(source.detailArgs[2]))
                .arg(source.detailArgs[2] & 0xFFFFFFFFULL)
                .arg(callbackEnumFormatAddress(source.detailArgs[3]));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_OWNER_MISMATCH:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.owner_mismatch",
                QStringLiteral("ClassInitData=%1；DriverExtension+0x%2；%3；pair=%4；回调模块 base=%5，与登记驱动 base=%6 不匹配，标记为可疑。"))
                .arg(callbackEnumFormatAddress(source.detailArgs[0]))
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(callbackEnumLegacyFsPairStateText(source.detailArgs[2]))
                .arg(source.detailArgs[2] & 0xFFFFFFFFULL)
                .arg(callbackEnumFormatAddress(entry.moduleBase))
                .arg(callbackEnumFormatAddress(source.detailArgs[3]));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_OWNER_UNRESOLVED:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.owner_unresolved",
                QStringLiteral("ClassInitData=%1；DriverExtension+0x%2；%3；pair=%4；无法解析回调 owner（NTSTATUS=0x%5），状态保持未知。"))
                .arg(callbackEnumFormatAddress(source.detailArgs[0]))
                .arg(QString::number(source.detailArgs[1], 16).toUpper())
                .arg(callbackEnumLegacyFsPairStateText(source.detailArgs[2]))
                .arg(source.detailArgs[2] & 0xFFFFFFFFULL)
                .arg(callbackEnumNtStatusText(
                    static_cast<std::uint64_t>(
                        static_cast<std::uint32_t>(entry.lastStatus))));
        case KSWORD_ARK_CALLBACK_ENUM_DETAIL_LEGACY_FS_PUBLIC_ENUM_FAILED:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.public_enum_failed",
                QStringLiteral("公开 API 枚举失败；NTSTATUS=0x%1，返回数量=%2，分配容量=%3；未解释可能不完整的 DriverObject 数组。"))
                .arg(callbackEnumNtStatusText(source.detailArgs[0]))
                .arg(source.detailArgs[1])
                .arg(source.detailArgs[2]);
        default:
            return kernelText(
                "kernel.callback.enum.legacy_fs.detail.unknown_code",
                QStringLiteral("Legacy FS 诊断代码未知：%1。"))
                .arg(source.detailCode);
        }
    }

    ks::ui::FieldDocument callbackEnumDetailDocument(const KernelCallbackEnumEntry& sourceEntry)
    {
        const auto* entry = &sourceEntry;
        const QString win32ModulePath = callbackEnumNormalizeModulePath(entry->modulePathText);
        ks::ui::FieldDocument detailText;
        detailText.field(QStringLiteral("类别"), QStringLiteral("%1").arg(entry->classText));
        detailText.field(QStringLiteral("注册类型"), QStringLiteral("%1").arg(entry->registrationTypeText));
        detailText.field(QStringLiteral("来源"), QStringLiteral("%1").arg(entry->sourceText));
        detailText.field(QStringLiteral("可信状态"), QStringLiteral("%1").arg(entry->sourceTrustText));
        detailText.field(QStringLiteral("移除策略"), QStringLiteral("%1").arg(entry->removePolicyText));
        detailText.field(QStringLiteral("是否需要二次确认"), QStringLiteral("%1").arg(callbackEnumYesNoText(entry->requiresSecondConfirmation)));
        detailText.field(QStringLiteral("是否仅为定位线索"), QStringLiteral("%1").arg(callbackEnumYesNoText(entry->fallbackPatternOnly)));
        detailText.field(QStringLiteral("状态"), QStringLiteral("%1").arg(entry->statusText));
        detailText.field(QStringLiteral("名称"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->nameText)));
        detailText.field(QStringLiteral("Altitude"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->altitudeText)));
        detailText.field(QStringLiteral("主地址显示"), QStringLiteral("%1").arg(callbackEnumPrimaryAddressText(*entry)));
        detailText.field(QStringLiteral("真实回调地址"), QStringLiteral("%1").arg(callbackEnumFormatAddress(entry->callbackAddress)));
        detailText.field(QStringLiteral("上下文/诊断值"), QStringLiteral("%1").arg(callbackEnumFormatAddress(entry->contextAddress)));
        detailText.field(QStringLiteral("注册句柄/Cookie/全局节点"), QStringLiteral("%1").arg(callbackEnumFormatAddress(entry->registrationAddress)));
        detailText.field(QStringLiteral("模块路径"), QStringLiteral("%1").arg(entry->modulePathText.isEmpty()
            ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>"))
            : entry->modulePathText));
        detailText.field(QStringLiteral("Win32模块路径"), QStringLiteral("%1").arg(win32ModulePath.isEmpty()
            ? kernelText("kernel.callback.enum.placeholder.unmapped", QStringLiteral("<不可映射或不存在>"))
            : win32ModulePath));
        detailText.field(QStringLiteral("公司"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->companyText)));
        detailText.field(QStringLiteral("文件版本"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->fileVersionText)));
        detailText.field(QStringLiteral("文件描述"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->fileDescriptionText)));
        detailText.field(QStringLiteral("模块基址"), QStringLiteral("%1").arg(callbackEnumFormatAddress(entry->moduleBase)));
        detailText.field(QStringLiteral("模块大小"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(static_cast<qulonglong>(entry->moduleSize), 16).toUpper())));
        detailText.field(QStringLiteral("操作掩码"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->operationMask), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("对象类型掩码"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->objectTypeMask), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("字段标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->fieldFlags), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("可信标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->trustFlags), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("移除行为"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->removeBehavior), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("移除标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(entry->removeFlags), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("Generation"), QStringLiteral("%1").arg(static_cast<qulonglong>(entry->generation)));
        detailText.field(QStringLiteral("IdentityHash"), QStringLiteral("%1").arg(callbackEnumIdentityHashText(entry->identityHash)));
        detailText.field(QStringLiteral("RawStorageValue"), QStringLiteral("%1").arg(callbackEnumFormatAddress(entry->rawStorageValue)));
        detailText.field(QStringLiteral("LastStatus"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(static_cast<std::uint32_t>(entry->lastStatus)), 8, 16, QChar('0'))));
        detailText.field(QStringLiteral("说明"), QStringLiteral("主地址优先显示真实回调函数；无法获取时会显示可用于定位的节点或标识值。"), true);
        detailText.field(QStringLiteral("详情"), QStringLiteral("%1").arg(callbackEnumSafeText(entry->detailText, kernelText("kernel.callback.enum.placeholder.no_detail", QStringLiteral("<无详情>")))));
        return detailText;
    }

    QString callbackEnumRowStatusText(const std::uint32_t status, const long lastStatus)
    {
        switch (status)
        {
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_UNKNOWN:
            return kernelText("kernel.callback.enum.status.unknown", QStringLiteral("未知"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_OK:
            return kernelText("kernel.callback.enum.status.ok", QStringLiteral("可见/成功"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_NOT_REGISTERED:
            return kernelText("kernel.callback.enum.status.not_registered", QStringLiteral("未注册"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED:
            return kernelText("kernel.callback.enum.status.unsupported", QStringLiteral("当前不支持"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED:
            return kernelText("kernel.callback.enum.status.query_failed", QStringLiteral("查询失败(0x%1)"))
                .arg(QString::number(static_cast<quint32>(lastStatus), 16).rightJustified(8, QLatin1Char('0')).toUpper());
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_BUFFER_TRUNCATED:
            return kernelText("kernel.callback.enum.status.buffer_truncated", QStringLiteral("缓冲截断"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_SUSPICIOUS:
            return kernelText("kernel.callback.enum.status.suspicious", QStringLiteral("可疑"));
        default:
            return kernelText("kernel.callback.enum.placeholder.unknown_with_value", QStringLiteral("未知(%1)"))
                .arg(status);
        }
    }

    KernelCallbackEnumEntry callbackEnumConvertEntry(const ksword::ark::CallbackEnumEntry& source)
    {
        KernelCallbackEnumEntry row;
        row.callbackClass = source.callbackClass;
        row.source = source.source;
        row.status = source.status;
        row.fieldFlags = source.fieldFlags;
        row.trustFlags = source.trustFlags;
        row.removeBehavior = source.removeBehavior;
        row.removeFlags = source.removeBehavior;
        row.operationMask = source.operationMask;
        row.objectTypeMask = source.objectTypeMask;
        row.registrationType = source.registrationType;
        row.generation = source.generation;
        row.lastStatus = source.lastStatus;
        row.callbackAddress = source.callbackAddress;
        row.contextAddress = source.contextAddress;
        row.registrationAddress = source.registrationAddress;
        row.identityHash = source.identityHash;
        row.rawStorageValue = source.rawStorageValue;
        row.moduleBase = source.moduleBase;
        row.moduleSize = source.moduleSize;
        row.classText = callbackEnumClassText(source.callbackClass);
        row.registrationTypeText = callbackEnumRegistrationTypeText(source.registrationType, source.callbackClass);
        row.sourceText = callbackEnumSourceText(source.source);
        row.sourceTrustText = callbackEnumSourceTrustText(row);
        row.removePolicyText = callbackEnumRemovePolicyText(row);
        row.statusText = callbackEnumRowStatusText(source.status, source.lastStatus);
        row.nameText = QString::fromStdWString(source.name);
        row.altitudeText = QString::fromStdWString(source.altitude);
        row.modulePathText = QString::fromStdWString(source.modulePath);
        row.detailText = QString::fromStdWString(source.detail);
        row.detailText = callbackEnumLocalizedDetailText(source, row);
        row.requiresSecondConfirmation = callbackEnumRequiresSecondConfirmation(row);
        row.fallbackPatternOnly = callbackEnumIsFallbackPatternSource(row.source);
        return row;
    }

    enum class CallbackEnumColumn : int
    {
        Class = 0,
        RegistrationType,
        Source,
        Trust,
        Status,
        RemovePolicy,
        Name,
        CallbackAddress,
        Module,
        Company,
        FileVersion,
        FileDescription,
        Altitude,
        Verdict, // 判定：逻辑列追加在最后，显示时移到“注册类型”右侧。
        Count
    };

    QString callbackEnumColumnHeaderText(const CallbackEnumColumn column)
    {
        // 作用：把回调遍历表格列枚举映射为右键菜单和剪贴板表头文本。
        // 返回：该列对应的中文表头；未知列返回“未知列”。
        switch (column)
        {
        case CallbackEnumColumn::Class:
            return kernelText("kernel.callback.enum.header.class", QStringLiteral("类别"));
        case CallbackEnumColumn::RegistrationType:
            return kernelText("kernel.callback.enum.header.registration_type", QStringLiteral("注册类型"));
        case CallbackEnumColumn::Source:
            return kernelText("kernel.callback.enum.header.source", QStringLiteral("来源"));
        case CallbackEnumColumn::Trust:
            return kernelText("kernel.callback.enum.header.trust", QStringLiteral("可信状态"));
        case CallbackEnumColumn::Status:
            return kernelText("kernel.callback.enum.header.status", QStringLiteral("状态"));
        case CallbackEnumColumn::RemovePolicy:
            return kernelText("kernel.callback.enum.header.remove_policy", QStringLiteral("可移除"));
        case CallbackEnumColumn::Name:
            return kernelText("kernel.callback.enum.header.name", QStringLiteral("名称"));
        case CallbackEnumColumn::CallbackAddress:
            return kernelText("kernel.callback.enum.header.callback_address", QStringLiteral("回调/对象地址"));
        case CallbackEnumColumn::Module:
            return kernelText("kernel.callback.enum.header.module", QStringLiteral("模块"));
        case CallbackEnumColumn::Company:
            return kernelText("kernel.callback.enum.header.company", QStringLiteral("公司"));
        case CallbackEnumColumn::FileVersion:
            return kernelText("kernel.callback.enum.header.file_version", QStringLiteral("文件版本"));
        case CallbackEnumColumn::FileDescription:
            return kernelText("kernel.callback.enum.header.file_description", QStringLiteral("文件描述"));
        case CallbackEnumColumn::Altitude:
            return QStringLiteral("Altitude");
        case CallbackEnumColumn::Verdict:
            return ksword::kernel_dock_internal::kernelSourceText(QStringLiteral("判定"));
        default:
            return kernelText("kernel.callback.enum.header.unknown", QStringLiteral("未知列"));
        }
    }

    int callbackEnumVisibleColumnCount(KernelResultTable* table)
    {
        // 作用：统计可见列，防止表头菜单隐藏最后一列。
        // 返回：当前可见列数。
        if (table == nullptr)
        {
            return 0;
        }

        int visibleCount = 0;
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            if (!table->isColumnHidden(columnIndex))
            {
                ++visibleCount;
            }
        }
        return visibleCount;
    }

    void callbackEnumInstallHeaderColumnMenu(KernelResultTable* table)
    {
        // 作用：安装表头右键列显隐菜单；默认显示全部列，用户可按需隐藏。
        // 返回：无。
        if (table == nullptr || table->horizontalHeader() == nullptr)
        {
            return;
        }

        QHeaderView* headerView = table->horizontalHeader();
        headerView->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(
            headerView,
            &QHeaderView::customContextMenuRequested,
            table,
            [table, headerView](const QPoint& localPosition)
            {
                QMenu menu(table);
                menu.setStyleSheet(KswordTheme::ContextMenuStyle());
                for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
                {
                    const QTableWidgetItem* headerItem =
                        table->horizontalHeaderItem(columnIndex);
                    QAction* columnAction = menu.addAction(
                        headerItem != nullptr
                            ? headerItem->text()
                            : QStringLiteral("Column %1").arg(columnIndex));
                    columnAction->setCheckable(true);
                    columnAction->setChecked(!table->isColumnHidden(columnIndex));
                    columnAction->setData(columnIndex);
                }

                QAction* selectedAction =
                    menu.exec(headerView->viewport()->mapToGlobal(localPosition));
                if (selectedAction == nullptr)
                {
                    return;
                }

                const int columnIndex = selectedAction->data().toInt();
                const bool shouldShow = selectedAction->isChecked();
                if (!shouldShow && callbackEnumVisibleColumnCount(table) <= 1)
                {
                    table->setColumnHidden(columnIndex, false);
                    return;
                }

                table->setColumnHidden(columnIndex, !shouldShow);
            });
    }

    QString callbackEnumEntryColumnText(
        const KernelCallbackEnumEntry& entry,
        const CallbackEnumColumn column)
    {
        // 作用：从缓存行中提取指定表格列文本，保证复制菜单不依赖当前单元格对象。
        // 返回：可直接写入剪贴板的单列文本。
        switch (column)
        {
        case CallbackEnumColumn::Class:
            return entry.classText;
        case CallbackEnumColumn::RegistrationType:
            return entry.registrationTypeText;
        case CallbackEnumColumn::Source:
            return entry.sourceText;
        case CallbackEnumColumn::Trust:
            return entry.sourceTrustText;
        case CallbackEnumColumn::Status:
            return entry.statusText;
        case CallbackEnumColumn::RemovePolicy:
            return entry.removePolicyText;
        case CallbackEnumColumn::Name:
            return callbackEnumSafeText(entry.nameText);
        case CallbackEnumColumn::CallbackAddress:
            return callbackEnumPrimaryAddressText(entry);
        case CallbackEnumColumn::Module:
            return entry.modulePathText.isEmpty()
                ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>"))
                : entry.modulePathText;
        case CallbackEnumColumn::Company:
            return callbackEnumSafeText(entry.companyText);
        case CallbackEnumColumn::FileVersion:
            return callbackEnumSafeText(entry.fileVersionText);
        case CallbackEnumColumn::FileDescription:
            return callbackEnumSafeText(entry.fileDescriptionText);
        case CallbackEnumColumn::Altitude:
            return callbackEnumSafeText(entry.altitudeText);
        case CallbackEnumColumn::Verdict:
            return ksword::kernel_callback_verdict::CallbackEnumVerdictText(entry);
        default:
            return QString();
        }
    }

    QString callbackEnumEntryAsTsv(const KernelCallbackEnumEntry& entry)
    {
        // 作用：把一条回调遍历记录按表格列顺序序列化为 TSV。
        // 返回：单行 TSV，不包含换行符。
        QStringList fieldList;
        fieldList.reserve(static_cast<int>(CallbackEnumColumn::Count));
        for (int columnIndex = 0; columnIndex < static_cast<int>(CallbackEnumColumn::Count); ++columnIndex)
        {
            fieldList.push_back(callbackEnumEntryColumnText(
                entry,
                static_cast<CallbackEnumColumn>(columnIndex)));
        }
        return fieldList.join('\t');
    }

    QString callbackEnumHeaderAsTsv()
    {
        // 作用：生成回调遍历表头 TSV，配合“复制表头+选中行”使用。
        // 返回：表头单行 TSV。
        QStringList headerList;
        headerList.reserve(static_cast<int>(CallbackEnumColumn::Count));
        for (int columnIndex = 0; columnIndex < static_cast<int>(CallbackEnumColumn::Count); ++columnIndex)
        {
            headerList.push_back(callbackEnumColumnHeaderText(static_cast<CallbackEnumColumn>(columnIndex)));
        }
        return headerList.join('\t');
    }

    std::vector<int> callbackEnumSelectedVisualRows(
        const KernelResultTable* tableWidget,
        const int fallbackRow)
    {
        // 作用：收集当前可视表格中所有选中行，按可视行号排序去重。
        // 返回：可视行号数组；没有显式选择时使用 fallbackRow 兜底。
        std::vector<int> selectedRows;
        if (tableWidget == nullptr)
        {
            return selectedRows;
        }

        const QModelIndexList selectedIndexes = tableWidget->selectionModel()->selectedIndexes();
        selectedRows.reserve(static_cast<std::size_t>(selectedIndexes.size()));
        for (const auto& index : selectedIndexes)
            if (!ks::ui::IsTableRowExcludedByFilter(tableWidget, index.row())) selectedRows.push_back(index.row());

        if (selectedRows.empty() && fallbackRow >= 0
            && !ks::ui::IsTableRowExcludedByFilter(tableWidget, fallbackRow))
        {
            selectedRows.push_back(fallbackRow);
        }

        std::sort(selectedRows.begin(), selectedRows.end());
        selectedRows.erase(std::unique(selectedRows.begin(), selectedRows.end()), selectedRows.end());
        return selectedRows;
    }

    std::vector<std::size_t> callbackEnumSelectedSourceIndices(
        const KernelResultTable* tableWidget,
        const std::vector<KernelCallbackEnumEntry>& sourceRows,
        const int fallbackRow)
    {
        // 作用：把表格可视选中行转换成 m_callbackEnumRows 的源索引。
        // 返回：有效源索引数组，顺序与当前排序/筛选后的可视顺序一致。
        std::vector<std::size_t> sourceIndices;
        if (tableWidget == nullptr)
        {
            return sourceIndices;
        }

        const std::vector<int> selectedRows = callbackEnumSelectedVisualRows(tableWidget, fallbackRow);
        sourceIndices.reserve(selectedRows.size());
        for (const int visualRow : selectedRows)
        {
            const QTableWidgetItem* classItem = tableWidget->item(
                visualRow,
                static_cast<int>(CallbackEnumColumn::Class));
            if (classItem == nullptr)
            {
                continue;
            }

            std::size_t sourceIndex = 0U;
            if (callbackEnumReadSourceIndex(classItem, sourceRows.size(), sourceIndex))
            {
                sourceIndices.push_back(sourceIndex);
            }
        }
        return sourceIndices;
    }

    void callbackEnumCopyTextToClipboard(const QString& contentText)
    {
        // 作用：统一写入系统剪贴板；QApplication 未就绪时静默跳过。
        // 返回：无。
        QClipboard* clipboard = QApplication::clipboard();
        if (clipboard != nullptr)
        {
            clipboard->setText(contentText);
        }
    }

    // callbackEnumBuildJumpTarget：
    // - 作用：把一条已核对的回调记录冻结成“反汇编此处 / 在驱动页定位模块”的跳转目标；
    // - 调用方式：回调表与 Minifilter 树的右键菜单弹出前、回调表双击时调用，点击后不再读表；
    // - 入参 entry：已和界面行核对一致的回调记录；
    // - 入参 columnText：说明里的列名，表格与树各传自己的表头文字；
    // - 返回：只有 R0 标明 callbackAddress 是回调函数地址时才填 address；注册块（节点/全局）、
    //   标识、句柄与诊断值都不是处理函数，一律留 0。模块取记录里的模块路径，为空时定位项禁用。
    ks::ui::KernelAddressJumpTarget callbackEnumBuildJumpTarget(
        const KernelCallbackEnumEntry& entry,
        const QString& columnText)
    {
        // target：返回的跳转目标，默认 address=0、模块为空。
        ks::ui::KernelAddressJumpTarget target;

        // routineAddressValid：这一行的 callbackAddress 是否就是回调处理函数（与表格主地址列同一规则）。
        const bool routineAddressValid =
            (entry.fieldFlags & KSWORD_ARK_CALLBACK_ENUM_FIELD_CALLBACK_ADDRESS) != 0U
            && entry.callbackAddress != 0U;
        target.address = routineAddressValid ? entry.callbackAddress : 0U;
        target.moduleText = entry.modulePathText.trimmed();

        // descriptionParts：类别 / 名称 / 列名，空段不拼入。
        QStringList descriptionParts;
        if (!entry.classText.trimmed().isEmpty())
        {
            descriptionParts << entry.classText.trimmed();
        }
        if (!entry.nameText.trimmed().isEmpty())
        {
            descriptionParts << entry.nameText.trimmed();
        }
        if (!columnText.isEmpty())
        {
            descriptionParts << columnText;
        }
        target.description = descriptionParts.join(QStringLiteral(" / "));
        return target;
    }

    // callbackEnumVerifiedTableEntry：
    // - 作用：把回调表的一个可视行换成 m_callbackEnumRows 中的记录，并核对仍是同一条；
    // - 原因：刷新时新快照先写入 m_callbackEnumRows，表格在后台重建完成前仍显示旧行，
    //   第 0 列保存的下标可能已指向另一条记录，所以再比对“名称”“回调/对象地址”两列的显示文字；
    // - 入参 tableWidget：回调遍历表；sourceRows：当前记录数组；visualRow：可视行号，-1 表示空白处；
    // - 返回：核对通过的记录指针；分隔行、空白处或核对不通过时返回 nullptr。
    const KernelCallbackEnumEntry* callbackEnumVerifiedTableEntry(
        const KernelResultTable* tableWidget,
        const std::vector<KernelCallbackEnumEntry>& sourceRows,
        const int visualRow)
    {
        if (tableWidget == nullptr || visualRow < 0 || visualRow >= tableWidget->rowCount())
        {
            return nullptr;
        }

        // classItem：保存数据下标的类别列；nameItem / addressItem：用于一致性核对的两列。
        const QTableWidgetItem* classItem = tableWidget->item(
            visualRow,
            static_cast<int>(CallbackEnumColumn::Class));
        const QTableWidgetItem* nameItem = tableWidget->item(
            visualRow,
            static_cast<int>(CallbackEnumColumn::Name));
        const QTableWidgetItem* addressItem = tableWidget->item(
            visualRow,
            static_cast<int>(CallbackEnumColumn::CallbackAddress));
        if (classItem == nullptr || nameItem == nullptr || addressItem == nullptr)
        {
            return nullptr;
        }

        // sourceIndex：该行在 sourceRows 中的下标；分隔行没有下标，读取会失败。
        std::size_t sourceIndex = 0U;
        if (!callbackEnumReadSourceIndex(classItem, sourceRows.size(), sourceIndex))
        {
            return nullptr;
        }

        // 用填表时的同一套格式化函数得到期望文字，任何一列对不上都视为下标已失效。
        const KernelCallbackEnumEntry& entry = sourceRows[sourceIndex];
        if (nameItem->text() != callbackEnumSafeText(entry.nameText)
            || addressItem->text() != callbackEnumPrimaryAddressText(entry))
        {
            return nullptr;
        }
        return &entry;
    }

    // callbackEnumVerifiedTreeEntry：
    // - 作用：把 Minifilter 树的一个节点换成 m_callbackEnumRows 中的记录，并核对仍是同一条；
    // - 调用方式：调用方先确认树没有落后于最新快照（m_minifilterCallbackSourceDirty 为 false）；
    // - 入参 index：树节点（任意列）；sourceRows：当前记录数组；
    // - 返回：核对通过的记录指针；节点无效或核对不通过时返回 nullptr。
    const KernelCallbackEnumEntry* callbackEnumVerifiedTreeEntry(
        const QModelIndex& index,
        const std::vector<KernelCallbackEnumEntry>& sourceRows)
    {
        if (!index.isValid())
        {
            return nullptr;
        }

        // nameIndex：第 0 列节点，UserRole 保存数据下标，显示文字为名称。
        const QModelIndex nameIndex = index.siblingAtColumn(0);
        // indexValid：UserRole 是否存有下标；sourceIndex：该节点在 sourceRows 中的下标。
        bool indexValid = false;
        const qulonglong sourceIndex = nameIndex.data(Qt::UserRole).toULongLong(&indexValid);
        if (!indexValid || sourceIndex >= static_cast<qulonglong>(sourceRows.size()))
        {
            return nullptr;
        }
        const KernelCallbackEnumEntry& entry = sourceRows[static_cast<std::size_t>(sourceIndex)];

        // 子节点（Pre/Post 回调）第 2 列显示回调地址；父节点（Filter）第 2 列为空。
        // callbackNode：是否为子节点；expectedAddressText：按建树规则得到的第 2 列期望文字。
        const bool callbackNode = index.parent().isValid();
        QString expectedAddressText;
        if (callbackNode)
        {
            expectedAddressText = entry.callbackAddress == 0U
                ? kernelText("kernel.callback.enum.address.none", QStringLiteral("<无回调地址>"))
                : callbackEnumFormatAddress(entry.callbackAddress);
        }
        if (nameIndex.data(Qt::DisplayRole).toString() != callbackEnumSafeText(entry.nameText)
            || index.siblingAtColumn(2).data(Qt::DisplayRole).toString() != expectedAddressText)
        {
            return nullptr;
        }
        return &entry;
    }
}

void KernelDock::initializeCallbackEnumTab()
{
    if (m_callbackEnumPage == nullptr || m_callbackEnumLayout != nullptr)
    {
        return;
    }

    m_callbackEnumLayout = new QVBoxLayout(m_callbackEnumPage);
    m_callbackEnumLayout->setContentsMargins(4, 4, 4, 4);
    m_callbackEnumLayout->setSpacing(6);

    // 查询头与结果分割器局部连组，保留结果/详情之间原有的可拖动分配。
    auto* resultGroup = new QWidget(m_callbackEnumPage);
    auto* resultLayout = new QVBoxLayout(resultGroup);
    resultLayout->setContentsMargins(0, 0, 0, 0);
    resultLayout->setSpacing(0);
    m_callbackEnumLayout->addWidget(resultGroup, 1);
    auto* queryHeader = new QWidget(resultGroup);
    // queryHeaderLayout：查询头纵向两行——工具行在上，刷新进度行在下；进度行隐藏时不占位，外边距与原工具行一致。
    auto* queryHeaderLayout = new QVBoxLayout(queryHeader);
    queryHeaderLayout->setContentsMargins(8, 4, 8, 4);
    queryHeaderLayout->setSpacing(4);
    m_callbackEnumToolLayout = new QHBoxLayout();
    m_callbackEnumToolLayout->setContentsMargins(0, 0, 0, 0);
    m_callbackEnumToolLayout->setSpacing(6);
    queryHeaderLayout->addLayout(m_callbackEnumToolLayout);

    m_refreshCallbackEnumButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_callbackEnumPage);
    // 逐页引导目标：回调遍历刷新按钮。
    m_refreshCallbackEnumButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_callback_enum_refresh"));
    m_refreshCallbackEnumButton->setToolTip(kernelText("kernel.callback.enum.toolbar.refresh.tooltip", QStringLiteral("刷新回调遍历结果")));
    m_refreshCallbackEnumButton->setStyleSheet(callbackEnumButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshCallbackEnumButton);

    m_callbackEnumFilterEdit = new QLineEdit(m_callbackEnumPage);
    // 回调结果树的分类/模块过滤只绑定主题，不重新枚举结果。
    ks::ui::StyleSearchField(m_callbackEnumFilterEdit);
    m_callbackEnumFilterEdit->setPlaceholderText(kernelText("kernel.callback.enum.toolbar.filter.placeholder", QStringLiteral("按类别/注册类型/来源/名称/地址/模块/公司/版本/描述筛选")));
    m_callbackEnumFilterEdit->setToolTip(kernelText("kernel.callback.enum.toolbar.filter.tooltip", QStringLiteral("输入关键字后实时过滤回调遍历结果")));
    m_callbackEnumFilterEdit->setClearButtonEnabled(true);
    // 本地输入框样式不再覆盖共享搜索背景与占位文字。

    m_callbackEnumStatusLabel = new QLabel(m_callbackEnumPage);
    ShowKernelActionFeedback(m_callbackEnumStatusLabel, QString()); // 只显示复制/移除等操作回执，空时隐藏；采集状态在页底摘要行。

    m_callbackEnumToolLayout->addWidget(m_refreshCallbackEnumButton, 0);
    m_callbackEnumToolLayout->addWidget(m_callbackEnumFilterEdit, 1);
    m_callbackEnumToolLayout->addWidget(m_callbackEnumStatusLabel, 0);
    // “加载驱动”入口：默认隐藏，驱动没有运行时出现在行尾，驱动启动后自动重新遍历；须在统一度量之前加入。
    KernelDockVerdictAccess::addDriverStartButton(*this, KernelVerdictPage::CallbackEnum, m_callbackEnumToolLayout);
    ks::ui::NormalizeToolbarRow(m_callbackEnumToolLayout);

    // 刷新进度行：留在查询头内部，与工具行同底色，结果页签仍与查询头连成一组。
    // 分页查询在驱动客户端内部完成、无法中途停止，因此不提供取消；刷新时按登记名在本页名下取回。
    ks::ui::InstallInlineProgressStrip(m_callbackEnumPage, callbackEnumProgressKey(), queryHeaderLayout);
    resultLayout->addWidget(queryHeader);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_callbackEnumPage);
    resultLayout->addWidget(splitter, 1);

    QTabWidget* callbackViewTabs = new QTabWidget(splitter);
    ks::ui::StyleJoinedResultTabs(callbackViewTabs, queryHeader);
    m_callbackEnumTable = new KernelResultTable(callbackViewTabs);
    m_callbackEnumTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_callbackEnumRefreshRunning.store(false);
        m_refreshCallbackEnumButton->setEnabled(true);
        if (owner) KernelDockVerdictAccess::markFailed(*this, KernelVerdictPage::CallbackEnum, ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 内核回调新增、消失与归属变化需要完整快照比较。
    ks::ui::SetTableActionBarMode(m_callbackEnumTable, ks::ui::TableActionBarMode::Full);
    m_callbackEnumTable->setColumnCount(static_cast<int>(CallbackEnumColumn::Count));
    m_callbackEnumTable->setHorizontalHeaderLabels(QStringList{
        callbackEnumColumnHeaderText(CallbackEnumColumn::Class),
        callbackEnumColumnHeaderText(CallbackEnumColumn::RegistrationType),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Source),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Trust),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Status),
        callbackEnumColumnHeaderText(CallbackEnumColumn::RemovePolicy),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Name),
        callbackEnumColumnHeaderText(CallbackEnumColumn::CallbackAddress),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Module),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Company),
        callbackEnumColumnHeaderText(CallbackEnumColumn::FileVersion),
        callbackEnumColumnHeaderText(CallbackEnumColumn::FileDescription),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Altitude),
        callbackEnumColumnHeaderText(CallbackEnumColumn::Verdict)
        });
    m_callbackEnumTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_callbackEnumTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_callbackEnumTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_callbackEnumTable->setAlternatingRowColors(true);
    m_callbackEnumTable->setStyleSheet(callbackEnumSelectionStyle());
    m_callbackEnumTable->setCornerButtonEnabled(false);
    m_callbackEnumTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_callbackEnumTable->verticalHeader()->setVisible(false);
    m_callbackEnumTable->horizontalHeader()->setStyleSheet(callbackEnumHeaderStyle());
    m_callbackEnumTable->horizontalHeader()->setResizeContentsPrecision(100);
    m_callbackEnumTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_callbackEnumTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(CallbackEnumColumn::Name), QHeaderView::Stretch);
    m_callbackEnumTable->setColumnWidth(static_cast<int>(CallbackEnumColumn::Trust), 170);
    const int removePolicyColumn = static_cast<int>(CallbackEnumColumn::RemovePolicy);
    m_callbackEnumTable->horizontalHeader()->setSectionResizeMode(removePolicyColumn, QHeaderView::Fixed);
    const QFontMetrics removePolicyHeaderMetrics(m_callbackEnumTable->horizontalHeader()->font());
    m_callbackEnumTable->setColumnWidth(
        removePolicyColumn,
        removePolicyHeaderMetrics.horizontalAdvance(callbackEnumColumnHeaderText(CallbackEnumColumn::RemovePolicy)) + 12);
    m_callbackEnumTable->setColumnWidth(static_cast<int>(CallbackEnumColumn::CallbackAddress), 180);
    m_callbackEnumTable->setColumnWidth(static_cast<int>(CallbackEnumColumn::Module), 220);
    m_callbackEnumTable->setColumnWidth(static_cast<int>(CallbackEnumColumn::FileDescription), 220);
    m_callbackEnumTable->setColumnHidden(static_cast<int>(CallbackEnumColumn::Class), true);
    m_callbackEnumTable->setColumnHidden(static_cast<int>(CallbackEnumColumn::Trust), true);
    m_callbackEnumTable->setColumnHidden(static_cast<int>(CallbackEnumColumn::Status), true);
    // “来源”是驱动内部的发现方式（如 Psp Notify 数组、Cm 回调链表），基本随类别固定、对排查帮助不大，
    // 默认隐藏；右侧详情仍显示“来源”，需要时可从表头右键菜单勾回该列。
    m_callbackEnumTable->setColumnHidden(static_cast<int>(CallbackEnumColumn::Source), true);
    m_callbackEnumTable->setProperty("ksword_kernel_keep_unsorted", true);
    m_callbackEnumTable->setSortingEnabled(false);
    callbackEnumInstallHeaderColumnMenu(m_callbackEnumTable);
    ksword::kernel_navigation::addTab(callbackViewTabs, m_callbackEnumTable,
        "audit.callbacks.list");

    m_minifilterCallbackTree = new KernelMinifilterTree(callbackViewTabs);
    m_minifilterCallbackTree->installEventFilter(this);
    m_minifilterCallbackTree->setColumnCount(10);
    m_minifilterCallbackTree->setHeaderLabels(QStringList{
        kernelText("kernel.callback.enum.minifilter.header.filter_operation", QStringLiteral("Filter / 操作")),
        kernelText("kernel.callback.enum.minifilter.header.stage", QStringLiteral("类型")),
        kernelText("kernel.callback.enum.minifilter.header.callback", QStringLiteral("Pre/Post 回调")),
        kernelText("kernel.callback.enum.minifilter.header.driver", QStringLiteral("驱动")),
        kernelText("kernel.callback.enum.minifilter.header.path", QStringLiteral("驱动路径")),
        kernelText("kernel.callback.enum.minifilter.header.company", QStringLiteral("公司")),
        kernelText("kernel.callback.enum.minifilter.header.file_version", QStringLiteral("文件版本")),
        kernelText("kernel.callback.enum.minifilter.header.description", QStringLiteral("描述")),
        QStringLiteral("Altitude"),
        kernelText("kernel.callback.enum.minifilter.header.source", QStringLiteral("来源/可信状态"))
        });
    m_minifilterCallbackTree->setSelectionMode(QAbstractItemView::SingleSelection);
    m_minifilterCallbackTree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_minifilterCallbackTree->setAlternatingRowColors(true);
    m_minifilterCallbackTree->setUniformRowHeights(true);
    m_minifilterCallbackTree->setStyleSheet(callbackEnumSelectionStyle());
    m_minifilterCallbackTree->header()->setStyleSheet(callbackEnumHeaderStyle());
    m_minifilterCallbackTree->header()->setResizeContentsPrecision(100);
    m_minifilterCallbackTree->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_minifilterCallbackTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_minifilterCallbackTree->setColumnWidth(2, 180);
    m_minifilterCallbackTree->setColumnWidth(4, 280);
    m_minifilterCallbackTree->setToolTip(kernelText(
        "kernel.callback.enum.minifilter.tooltip",
        QStringLiteral("按 Filter 展开真实 IRP_MJ_* Pre/Post 回调；双击回调可查看驱动文件详情")));
    ksword::kernel_navigation::addTab(callbackViewTabs, m_minifilterCallbackTree,
        "audit.callbacks.tree");

    m_callbackEnumDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_callbackEnumDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.callback.enum.detail.initial", QStringLiteral("请选择一条回调记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    // 回调遍历与 CID 表一样受全局四类详情布局控制。QTabWidget 是 splitter 的直接
    // 子面板，注册后由统一宿主在下方折叠、右侧、行内与独立窗口之间重排。
    ks::ui::DetailLayoutHost* const callbackDetailLayoutHost =
        ks::ui::DetailLayoutRegistry::registerStructuredHost(
            m_callbackEnumTable,
            m_callbackEnumDetailEditor,
            m_callbackEnumPage);
    // 自适应详情：条件满足时回调详情显示在主窗口右侧面板（标题“详情 · 回调遍历”），否则仍在下方折叠；
    // 回调列表与 Minifilter 回调树切换时宿主只换数据视图，面板跟随同一宿主。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_callbackEnumDetailEditor,
        QStringLiteral("kernel.audit.callbacks"),
        QStringLiteral("回调遍历"));

    // 统一列表骨架（判定列只加在回调列表）；须在首次刷新之前、手动移除面板创建之前接入。
    KernelDockVerdictAccess::initializeCallbackEnumPage(*this, static_cast<int>(CallbackEnumColumn::Verdict), callbackViewTabs);
    initializeCallbackRemovePanel();

    connect(m_refreshCallbackEnumButton, &QPushButton::clicked, this, [this]() {
        if ((m_kernelActionOperations[0] && m_kernelActionOperations[0]->isBusy())
            || (m_kernelActionOperations[1] && m_kernelActionOperations[1]->isBusy())) return;
        refreshCallbackEnumAsync();
    });
    auto* callbackEnumFilterTimer = new QTimer(m_callbackEnumFilterEdit);
    callbackEnumFilterTimer->setSingleShot(true);
    callbackEnumFilterTimer->setInterval(120);
    connect(m_callbackEnumFilterEdit, &QLineEdit::textChanged, callbackEnumFilterTimer,
        [callbackEnumFilterTimer]() { callbackEnumFilterTimer->start(); });
    connect(callbackEnumFilterTimer, &QTimer::timeout, this, [this]() { rebuildCallbackEnumTable(); });
    connect(callbackViewTabs, &QTabWidget::currentChanged, this,
        [this, callbackViewTabs, callbackDetailLayoutHost](const int tabIndex) {
            if (tabIndex == callbackViewTabs->indexOf(m_minifilterCallbackTree))
                prepareMinifilterCallbackTree();
            if (callbackDetailLayoutHost == nullptr)
            {
                return;
            }
            callbackDetailLayoutHost->clearEmbeddedDetails();
            callbackDetailLayoutHost->setTableView(
                tabIndex == callbackViewTabs->indexOf(m_minifilterCallbackTree)
                    ? static_cast<QAbstractItemView*>(m_minifilterCallbackTree)
                    : static_cast<QAbstractItemView*>(m_callbackEnumTable));
        });
    connect(m_callbackEnumTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showCallbackEnumDetailByCurrentRow();
    });
    connect(m_callbackEnumTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        showCallbackEnumContextMenu(localPosition);
    });
    // 回调表原来没有双击行为：双击一行只读打开该行回调函数的反汇编；
    // 只有注册块、标识或句柄的行，以及与当前快照对不上的行都不响应。
    connect(m_callbackEnumTable, &QAbstractItemView::doubleClicked, this, [this](const QModelIndex& index) {
        if (!index.isValid())
        {
            return;
        }
        // entry：被双击且与当前快照核对一致的回调记录。
        const KernelCallbackEnumEntry* entry =
            callbackEnumVerifiedTableEntry(m_callbackEnumTable, m_callbackEnumRows, index.row());
        if (entry == nullptr)
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(
            this,
            callbackEnumBuildJumpTarget(
                *entry,
                callbackEnumColumnHeaderText(CallbackEnumColumn::CallbackAddress)));
    });
    connect(m_minifilterCallbackTree->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex& currentItem) {
        if (!currentItem.isValid() || m_minifilterCallbackSourceDirty)
        {
            showCallbackEnumDetail(nullptr);
            return;
        }
        const std::size_t sourceIndex = static_cast<std::size_t>(
            currentItem.siblingAtColumn(0).data(Qt::UserRole).toULongLong());
        showCallbackEnumDetail(
            sourceIndex < m_callbackEnumRows.size() ? &m_callbackEnumRows[sourceIndex] : nullptr);
    });
    ks::ui::InstallKeyboardItemActivation(m_minifilterCallbackTree);
    connect(m_minifilterCallbackTree, &QTreeView::doubleClicked, this, [this](const QModelIndex& item) {
        if (!item.isValid() || m_minifilterCallbackSourceDirty)
        {
            return;
        }
        const std::size_t sourceIndex = static_cast<std::size_t>(
            item.siblingAtColumn(0).data(Qt::UserRole).toULongLong());
        if (sourceIndex >= m_callbackEnumRows.size())
        {
            return;
        }
        const QString modulePath = callbackEnumNormalizeModulePath(
            m_callbackEnumRows[sourceIndex].modulePathText);
        if (!modulePath.isEmpty() && QFileInfo::exists(modulePath))
        {
            callbackEnumShowModuleFileDetailDialog(this, modulePath);
        }
    });

    // Minifilter 树原来没有右键菜单（双击已用于查看驱动文件详情，保持不变）：
    // 右键补上“反汇编此处”“在驱动页定位模块”，地址取 Pre/Post 回调，Filter 父节点只能定位模块。
    m_minifilterCallbackTree->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_minifilterCallbackTree, &QWidget::customContextMenuRequested, this, [this](const QPoint& localPosition) {
        // clickedIndex：右键命中的节点；点在空白处时无效，不回退到旧选中节点。
        const QModelIndex clickedIndex = m_minifilterCallbackTree->indexAt(localPosition);
        // jumpEntry：与当前快照核对一致的记录；树仍在按新快照重建时下标可能失效，直接放弃。
        const KernelCallbackEnumEntry* jumpEntry = m_minifilterCallbackSourceDirty
            ? nullptr
            : callbackEnumVerifiedTreeEntry(clickedIndex, m_callbackEnumRows);
        // jumpTarget：菜单弹出前冻结的跳转目标；记录无效时为空，两项动作禁用并说明原因。
        ks::ui::KernelAddressJumpTarget jumpTarget;
        if (jumpEntry != nullptr)
        {
            jumpTarget = callbackEnumBuildJumpTarget(
                *jumpEntry,
                kernelText("kernel.callback.enum.minifilter.header.callback", QStringLiteral("Pre/Post 回调")));
            if (jumpTarget.moduleText.isEmpty())
            {
                // Filter 父节点自身没有模块路径时，沿用这一行“驱动路径”列显示的路径。
                jumpTarget.moduleText = clickedIndex.siblingAtColumn(4).data(Qt::DisplayRole).toString().trimmed();
            }
        }

        // 菜单显式使用共享不透明主题样式，深浅主题下都有实底。
        QMenu contextMenu(this);
        contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
        // 本菜单只有这两项，不需要前置分隔线。
        ks::ui::AppendKernelAddressActions(contextMenu, this, jumpTarget, false);
        contextMenu.exec(m_minifilterCallbackTree->viewport()->mapToGlobal(localPosition));
    });
}

void KernelDock::refreshCallbackEnumAsync()
{
    if (m_callbackEnumRefreshRunning.exchange(true))
    {
        return;
    }

    if (m_refreshCallbackEnumButton != nullptr)
    {
        m_refreshCallbackEnumButton->setEnabled(false);
    }
    // 摘要行显示“正在采集”并开始计时；阶段细节由查询头里的进度行显示。
    KernelDockVerdictAccess::markCollecting(*this, KernelVerdictPage::CallbackEnum);

    // 页内进度：第 1 阶段分页读取回调列表（总量未知），第 2 阶段逐条读取模块版本信息（已完成/总数）。
    // callbackProgressStrip：本页登记的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const callbackProgressStrip =
        ks::ui::FindInlineProgressStrip(m_callbackEnumPage, callbackEnumProgressKey());
    // callbackProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t callbackProgressGeneration = ksword::kernel_progress::beginStripRun(
        callbackProgressStrip,
        QStringLiteral("正在读取回调列表"),
        0);
    // callbackProgressRelay：工作线程侧节流投递器，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay callbackProgressRelay(
        callbackProgressStrip,
        callbackProgressGeneration,
        kCallbackEnumStageCount);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, callbackProgressRelay, callbackProgressGeneration]() mutable {
        std::vector<KernelCallbackEnumEntry> resultRows;
        QString errorText;
        std::uint32_t responseFlags = 0;
        std::uint32_t responseVersion = 0;
        std::uint32_t snapshotPageCount = 0;
        std::uint32_t snapshotRetryCount = 0;
        std::uint64_t snapshotHash = 0;
        bool snapshotConsistent = false;

        // 第 1 阶段：驱动客户端内部分页读取并校验快照一致性，期间没有可报告的计数。
        callbackProgressRelay.report(0, 0, QStringLiteral("正在读取回调列表"), 0);
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::CallbackEnumResult enumResult = driverClient.enumerateCallbacks();
        const bool success = enumResult.io.ok;
        const bool deviceOpenFailed = enumResult.io.deviceOpenFailed; // deviceOpenFailed：连驱动设备都打不开（驱动未加载）。
        const unsigned long win32Error = enumResult.io.win32Error;    // win32Error：失败时的 Win32 错误码，区分驱动没有运行与没有权限。

        if (success)
        {
            QHash<QString, CallbackEnumVersionText> versionCache;
            responseFlags = enumResult.flags;
            responseVersion = enumResult.version;
            snapshotPageCount = enumResult.pageCount;
            snapshotRetryCount = enumResult.snapshotRetryCount;
            snapshotHash = enumResult.snapshotHash;
            snapshotConsistent = enumResult.snapshotConsistent;
            resultRows.reserve(enumResult.entries.size());

            // 第 2 阶段：逐条整理并读取模块文件版本；versionTotal 即进度总量。
            const qint64 versionTotal = static_cast<qint64>(enumResult.entries.size());
            callbackProgressRelay.report(0, versionTotal, QStringLiteral("正在读取模块版本"), 1);
            for (const ksword::ark::CallbackEnumEntry& entry : enumResult.entries)
            {
                KernelCallbackEnumEntry row = callbackEnumConvertEntry(entry);
                const QString modulePath = callbackEnumNormalizeModulePath(row.modulePathText);
                if (!modulePath.isEmpty() && QFileInfo::exists(modulePath))
                {
                    const QString cacheKey = modulePath.toLower();
                    auto versionIterator = versionCache.constFind(cacheKey);
                    if (versionIterator == versionCache.cend())
                    {
                        versionCache.insert(
                            cacheKey,
                            callbackEnumQueryVersionText(modulePath));
                        versionIterator = versionCache.constFind(cacheKey);
                    }
                    const CallbackEnumVersionText versionText = versionIterator.value();
                    row.companyText = versionText.company;
                    row.fileVersionText = versionText.fileVersion;
                    row.fileDescriptionText = versionText.description;
                }
                resultRows.push_back(std::move(row));

                // 每整理一条报告一次已完成数量；节流器负责合并高频更新。
                callbackProgressRelay.report(
                    static_cast<qint64>(resultRows.size()),
                    versionTotal,
                    QStringLiteral("正在读取模块版本"),
                    1);
            }
        }
        else
        {
            // driverIssueText：打不开驱动设备时的统一说明（错误码在末尾），详情区直接显示这一句；
            // 空串表示设备已打开、失败在后续请求里，沿用原有诊断全文。
            const QString driverIssueText = ks::ui::DriverAccessIssueText(enumResult.io);
            errorText = !driverIssueText.isEmpty()
                ? driverIssueText
                : kernelText("kernel.callback.enum.error.io", QStringLiteral("回调遍历 IOCTL 调用失败。\nWin32=%1\n详情=%2"))
                    .arg(enumResult.io.win32Error)
                    .arg(callbackEnumIoMessageText(QString::fromStdString(enumResult.io.message)));
        }

        // 回到 UI 线程：以应用对象为投递目标，工作线程不读取页面指针。
        QMetaObject::invokeMethod(
            QCoreApplication::instance(),
            [guardThis,
             success,
             deviceOpenFailed,
             win32Error,
             errorText,
             callbackProgressGeneration,
             responseFlags,
             responseVersion,
             snapshotPageCount,
             snapshotRetryCount,
             snapshotHash,
             snapshotConsistent,
             resultRows = std::move(resultRows)]() mutable {
            // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ks::ui::FindInlineProgressStrip(guardThis->m_callbackEnumPage, callbackEnumProgressKey()),
                    callbackProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelCallbackEnumEntry>>(std::move(resultRows));
            auto commitResult = [
                guardThis,
                success,
                deviceOpenFailed,
                win32Error,
                errorText,
                responseFlags,
                responseVersion,
                snapshotPageCount,
                snapshotRetryCount,
                snapshotHash,
                snapshotConsistent,
                deferredRows]() mutable
            {
            std::vector<KernelCallbackEnumEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }

            if (!success)
            {
                guardThis->m_callbackEnumRefreshRunning.store(false);
                if (guardThis->m_refreshCallbackEnumButton != nullptr)
                {
                    guardThis->m_refreshCallbackEnumButton->setEnabled(true);
                }
                // 摘要行写失败原因（打不开驱动设备时为统一说明），并按结果显示“加载驱动”入口。
                KernelDockVerdictAccess::markScanFailed(*guardThis, KernelVerdictPage::CallbackEnum,
                    deviceOpenFailed, win32Error, errorText);
                guardThis->m_callbackEnumDetailEditor->setDocument(ks::ui::FieldDocument{}.note(errorText));
                return;
            }

            guardThis->m_minifilterCallbackSourceDirty = true;
            ++guardThis->m_callbackEnumSourceRevision;
            guardThis->m_callbackEnumRows = std::move(resultRows);
            guardThis->rebuildCallbackEnumTable(true, [=]() {
                if (!guardThis) return;
                guardThis->m_callbackEnumRefreshRunning.store(false);
                if (guardThis->m_refreshCallbackEnumButton != nullptr)
                {
                    guardThis->m_refreshCallbackEnumButton->setEnabled(true);
                }

                // 采集回执交给摘要行：截断与快照校验写进不完整原因，旧状态全文由骨架生成悬停说明。
                KernelVerdictCollectReport collectReport;
                collectReport.truncated = (responseFlags & KSWORD_ARK_ENUM_CALLBACK_RESPONSE_FLAG_TRUNCATED) != 0U;
                collectReport.protocolVersion = responseVersion;
                collectReport.snapshotConsistent = snapshotConsistent;
                collectReport.snapshotPageCount = snapshotPageCount;
                collectReport.snapshotRetryCount = snapshotRetryCount;
                collectReport.snapshotHash = snapshotHash;
                collectReport.returnedCount = guardThis->m_callbackEnumRows.size();
                KernelDockVerdictAccess::markCollected(*guardThis, KernelVerdictPage::CallbackEnum, collectReport);

                if (guardThis->firstKernelResultRow(guardThis->m_callbackEnumTable) >= 0)
                {
                    int firstDataRow = -1;
                    for (int rowIndex = 0; rowIndex < guardThis->m_callbackEnumTable->rowCount(); ++rowIndex)
                    {
                        std::size_t sourceIndex = 0U;
                        if (!ks::ui::IsTableRowExcludedByFilter(guardThis->m_callbackEnumTable, rowIndex)
                            && callbackEnumReadSourceIndex(
                            guardThis->m_callbackEnumTable->item(
                                rowIndex,
                                static_cast<int>(CallbackEnumColumn::Class)),
                            guardThis->m_callbackEnumRows.size(),
                            sourceIndex))
                        {
                            firstDataRow = rowIndex;
                            break;
                        }
                    }
                    if (firstDataRow >= 0)
                    {
                        guardThis->m_callbackEnumTable->setCurrentCell(
                            firstDataRow,
                            static_cast<int>(CallbackEnumColumn::RegistrationType));
                    }
                }
                else
                {
                    guardThis->m_callbackEnumDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.callback.enum.empty", QStringLiteral("当前环境未返回可见回调记录。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-callback-enum-snapshot-apply"),
                { guardThis->m_callbackEnumTable, guardThis->m_minifilterCallbackTree },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::rebuildCallbackEnumTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (!m_callbackEnumTable) return;
    const auto searchFields = [](const KernelCallbackEnumEntry& entry) {
        return QStringList{entry.classText, entry.registrationTypeText, entry.sourceText, entry.sourceTrustText,
            entry.statusText, entry.removePolicyText, entry.nameText, callbackEnumPrimaryAddressText(entry),
            entry.modulePathText.isEmpty() ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>")) : entry.modulePathText,
            entry.companyText, entry.fileVersionText, entry.fileDescriptionText, entry.altitudeText, entry.detailText, ksword::kernel_callback_verdict::CallbackEnumVerdictText(entry)};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_callbackEnumTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_callbackEnumTable, m_callbackEnumFilterEdit);
        m_minifilterCallbackFilterDirty = true;
        prepareMinifilterCallbackTree();
        return;
    }
    m_minifilterCallbackSourceDirty = true;
    const auto rows = m_callbackEnumRows;
    int firstVisibleColumn = -1;
    for (int column = 0; column < m_callbackEnumTable->columnCount(); ++column)
        if (!m_callbackEnumTable->isColumnHidden(column)) { firstVisibleColumn = column; break; }
    const auto appendCallbackRow = [rows, searchFields](KernelResultValues& values, const std::size_t sourceIndex, const int rowIndex) {
        const KernelCallbackEnumEntry& entry = rows[sourceIndex];
        const QString addressText = callbackEnumPrimaryAddressText(entry);
        const QString moduleText = entry.modulePathText.isEmpty()
            ? kernelText("kernel.callback.enum.placeholder.unresolved", QStringLiteral("<未解析>"))
            : entry.modulePathText;

        auto* classItem = new QTableWidgetItem(entry.classText);
        classItem->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
        classItem->setData(KernelSearchFieldsRole, searchFields(entry));
        auto* registrationTypeItem = new QTableWidgetItem(entry.registrationTypeText);
        auto* sourceItem = new QTableWidgetItem(entry.sourceText);
        auto* trustItem = new QTableWidgetItem(entry.sourceTrustText);
        auto* statusItem = new QTableWidgetItem(entry.statusText);
        auto* removePolicyItem = new QTableWidgetItem();
        auto* nameItem = new QTableWidgetItem(callbackEnumSafeText(entry.nameText));
        auto* addressItem = new QTableWidgetItem(addressText);
        auto* moduleItem = new QTableWidgetItem(moduleText);
        auto* companyItem = new QTableWidgetItem(callbackEnumSafeText(entry.companyText));
        auto* fileVersionItem = new QTableWidgetItem(callbackEnumSafeText(entry.fileVersionText));
        auto* fileDescriptionItem = new QTableWidgetItem(callbackEnumSafeText(entry.fileDescriptionText));
        auto* altitudeItem = new QTableWidgetItem(callbackEnumSafeText(entry.altitudeText));

        if (callbackEnumIsTrustedSource(entry))
        {
            trustItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().SuccessColor()));
        }
        else if (entry.fallbackPatternOnly)
        {
            trustItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().WarningColor()));
        }
        else if (callbackEnumIsUnsupportedSource(entry))
        {
            trustItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().TextSecondaryColor()));
        }

        if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_SUSPICIOUS)
        {
            statusItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().ErrorColor()));
        }
        else if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNKNOWN)
        {
            statusItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().WarningColor()));
        }
        else if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED)
        {
            statusItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().WarningColor()));
        }
        else if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED)
        {
            statusItem->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().ErrorColor()));
        }

        callbackEnumApplyRemovePolicyPresentation(removePolicyItem, entry);

        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Class), classItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::RegistrationType), registrationTypeItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Source), sourceItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Trust), trustItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Status), statusItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::RemovePolicy), removePolicyItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Name), nameItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::CallbackAddress), addressItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Module), moduleItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Company), companyItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::FileVersion), fileVersionItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::FileDescription), fileDescriptionItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Altitude), altitudeItem);
        values.setItem(rowIndex, static_cast<int>(CallbackEnumColumn::Verdict), ksword::kernel_callback_verdict::MakeCallbackEnumVerdictCell(entry)); // 判定单元格；整行底色由结果表在绘制时按判定列给出。
    };

    const auto count = static_cast<int>(CallbackEnumColumn::Count);
    const QPointer<KernelDock> owner(this);
    m_callbackEnumTable->setFilterEdit(m_callbackEnumFilterEdit);
    m_callbackEnumTable->prepare(rows.size(), [rows, appendCallbackRow, count, firstVisibleColumn](KernelResultValues& values) {
        std::vector<std::size_t> successful, deferred;
        successful.reserve(rows.size()); deferred.reserve(rows.size());
        for (std::size_t index = 0; index < rows.size(); ++index)
            (callbackEnumIsVisibleSuccess(rows[index]) ? successful : deferred).push_back(index);
        values = KernelResultValues(rows.size() + (deferred.empty() ? 0U : 1U), count);
        int row = 0;
        for (const auto index : successful) appendCallbackRow(values, index, row++);
        if (!deferred.empty())
        {
            values.separator = row;
            if (firstVisibleColumn >= 0)
            {
                auto* separatorItem = new QTableWidgetItem(kernelText(
                    "kernel.callback.enum.separator.failed_or_unsupported",
                    QStringLiteral("以下项查询失败/当前不支持")));
                separatorItem->setFlags(Qt::ItemIsEnabled);
                separatorItem->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter);
                separatorItem->setBackground(ksword::kernel_dock_internal::ResultColors::current().SurfaceMutedColor());
                separatorItem->setForeground(ksword::kernel_dock_internal::ResultColors::current().TextPrimaryColor());
                separatorItem->setToolTip(separatorItem->text());
                values.setItem(row, firstVisibleColumn, separatorItem);
                values.setSpan(row, firstVisibleColumn, 1, count - firstVisibleColumn);
            }
            ++row;
        }
        for (const auto index : deferred) appendCallbackRow(values, index, row++);
    }, m_callbackEnumFilterEdit->text().trimmed(), KernelSearchFieldsRole,
        [this, owner, language, onReady = std::move(onReady)] {
            m_callbackEnumSeparatorIndex = QPersistentModelIndex(m_callbackEnumTable->model()->index(m_callbackEnumTable->separatorRow(), 0));
            m_minifilterCallbackFilterDirty = true;
            prepareMinifilterCallbackTree();
            if (owner && onReady) onReady();
        }, sourceChanged);
}

void KernelDock::prepareMinifilterCallbackTree()
{
    if (!m_minifilterCallbackTree || !m_minifilterCallbackTree->isVisible()) return;
    const auto texts = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    const auto language = texts.languageId();
    if (!m_minifilterCallbackSourceDirty && !m_minifilterCallbackFilterDirty
        && m_minifilterCallbackTree->property(KernelSearchLanguageProperty).toString() == language) return;
    const auto rows = m_callbackEnumRows;
    const auto revision = m_callbackEnumSourceRevision;
    const auto query = m_callbackEnumFilterEdit->text().trimmed();
    const QPointer<KernelDock> owner(this);
    const auto searchFields = [](const KernelCallbackEnumEntry& entry) {
        return QStringList{entry.classText, entry.registrationTypeText, entry.sourceText, entry.sourceTrustText,
            entry.statusText, entry.nameText, callbackEnumPrimaryAddressText(entry), entry.modulePathText,
            entry.companyText, entry.fileVersionText, entry.fileDescriptionText, entry.altitudeText, entry.detailText};
    };
    m_minifilterCallbackTree->prepare([rows, texts, query, searchFields] {
        ksword::kernel_dock_internal::ResultTextScope scope(texts);
        auto values = std::make_shared<KernelMinifilterValues>();
        QHash<qulonglong, int> parents;
        for (std::size_t sourceIndex = 0; sourceIndex < rows.size(); ++sourceIndex)
        {
            const auto& entry = rows[sourceIndex];
            if (entry.callbackClass != KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER
                || entry.source != KSWORD_ARK_CALLBACK_ENUM_SOURCE_FLTMGR_ENUMERATION
                || entry.callbackAddress != 0U || entry.registrationAddress == 0U) continue;
            const int id = static_cast<int>(values->nodes.size());
            values->nodes.push_back({});
            auto& parent = values->nodes.back();
            parent.cells.resize(10);
            parent.cells[0] = callbackEnumSafeText(entry.nameText);
            parent.cells[1] = kernelText("kernel.callback.enum.minifilter.type.filter", QStringLiteral("Filter"));
            parent.cells[8] = callbackEnumSafeText(entry.altitudeText);
            parent.cells[9] = entry.sourceText + QStringLiteral(" / ") + entry.sourceTrustText;
            parent.roles[0][Qt::UserRole] = static_cast<qulonglong>(sourceIndex);
            parent.roles[0][KernelSearchFieldsRole] = searchFields(entry);
            parent.roles[0][Qt::ToolTipRole] = entry.detailText;
            parents.insert(static_cast<qulonglong>(entry.registrationAddress), id);
            values->roots.push_back(id);
        }
        for (std::size_t sourceIndex = 0; sourceIndex < rows.size(); ++sourceIndex)
        {
            const auto& entry = rows[sourceIndex];
            if (entry.callbackClass != KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER || entry.contextAddress == 0U) continue;
            const auto found = parents.constFind(static_cast<qulonglong>(entry.contextAddress));
            if (found == parents.cend()) continue;
            const int parentId = *found;
            QString modulePath = callbackEnumNormalizeModulePath(entry.modulePathText);
            if (modulePath.isEmpty())
            {
                modulePath = entry.modulePathText;
            }
            const QString moduleFileName = modulePath.isEmpty()
                ? QString()
                : QFileInfo(modulePath).fileName();
            QString stageText;
            if (entry.nameText.endsWith(QStringLiteral("/ PreOperation"), Qt::CaseInsensitive))
            {
                stageText = QStringLiteral("PreOperation");
            }
            else if (entry.nameText.endsWith(QStringLiteral("/ PostOperation"), Qt::CaseInsensitive))
            {
                stageText = QStringLiteral("PostOperation");
            }
            else
            {
                stageText = entry.statusText;
            }

            const int childId = static_cast<int>(values->nodes.size());
            values->nodes.push_back({});
            values->nodes.back().cells.resize(10);
            auto* callbackItem = &values->nodes[childId];
            callbackItem->parent = parentId;
            auto* parentItem = &values->nodes[parentId];
            parentItem->children.push_back(childId);
            callbackItem->cells[0] = callbackEnumSafeText(entry.nameText);
            callbackItem->cells[1] = stageText;
            callbackItem->cells[2] = entry.callbackAddress == 0U
                    ? kernelText("kernel.callback.enum.address.none", QStringLiteral("<无回调地址>"))
                    : callbackEnumFormatAddress(entry.callbackAddress);
            callbackItem->cells[3] = moduleFileName;
            callbackItem->cells[4] = modulePath;
            callbackItem->cells[5] = entry.companyText;
            callbackItem->cells[6] = entry.fileVersionText;
            callbackItem->cells[7] = entry.fileDescriptionText;
            callbackItem->cells[8] = callbackEnumSafeText(entry.altitudeText);
            callbackItem->cells[9] = entry.sourceText + QStringLiteral(" / ") + entry.sourceTrustText;
            callbackItem->roles[0][Qt::UserRole] = static_cast<qulonglong>(sourceIndex);
            callbackItem->roles[0][KernelSearchFieldsRole] = searchFields(entry);
            callbackItem->roles[0][Qt::ToolTipRole] = entry.detailText;
            callbackItem->roles[4][Qt::ToolTipRole] = kernelText(
                    "kernel.callback.enum.minifilter.path.tooltip",
                    QStringLiteral("双击此回调可查看驱动文件常规信息和 PE 明细"));
            if (entry.fallbackPatternOnly)
            {
                callbackItem->roles[9][Qt::ForegroundRole] = QBrush(ksword::kernel_dock_internal::ResultColors::current().WarningColor());
            }

            if (parentItem->cells[4].isEmpty() && !modulePath.isEmpty())
            {
                parentItem->cells[3] = moduleFileName;
                parentItem->cells[4] = modulePath;
                parentItem->cells[5] = entry.companyText;
                parentItem->cells[6] = entry.fileVersionText;
                parentItem->cells[7] = entry.fileDescriptionText;
            }
        }
        const auto matches = [&query](const KernelMinifilterValues::Node& node) {
            if (query.isEmpty()) return true;
            for (const auto& field : node.roles.value(0).value(KernelSearchFieldsRole).toStringList())
                if (field.contains(query, Qt::CaseInsensitive)) return true;
            return false;
        };
        QVector<int> acceptedRoots;
        for (const int id : values->roots)
        {
            auto& parent = values->nodes[id];
            const bool parentMatch = matches(parent);
            QVector<int> children;
            for (const int childId : parent.children)
            {
                auto& node = values->nodes[childId];
                node.accepted = parentMatch || matches(node);
                if (node.accepted) { node.position = static_cast<int>(children.size()); children.push_back(childId); }
            }
            parent.children = std::move(children);
            parent.accepted = parentMatch || !parent.children.empty();
            if (parent.accepted) { parent.position = static_cast<int>(acceptedRoots.size()); acceptedRoots.push_back(id); }
        }
        values->roots = std::move(acceptedRoots);
        return values;
    }, [owner, revision, language, query] {
        if (!owner || owner->m_callbackEnumSourceRevision != revision
            || owner->m_callbackEnumFilterEdit->text().trimmed() != query
            || ks::i18n::LanguageManager::instance().currentLanguageId() != language) return;
        owner->m_minifilterCallbackSourceDirty = false;
        owner->m_minifilterCallbackFilterDirty = false;
        owner->m_minifilterCallbackTree->setProperty(KernelSearchLanguageProperty, language);
    }, revision, [owner, revision, language, query] {
        return owner && owner->m_callbackEnumSourceRevision == revision
            && owner->m_callbackEnumFilterEdit->text().trimmed() == query
            && ks::i18n::LanguageManager::instance().currentLanguageId() == language;
    });
}

bool KernelDock::currentCallbackEnumSourceIndex(std::size_t& sourceIndexOut) const
{
    sourceIndexOut = 0U;
    if (m_callbackEnumTable == nullptr)
    {
        return false;
    }

    const int currentRow = m_callbackEnumTable->currentRow();
    if (currentRow < 0 || ks::ui::IsTableRowExcludedByFilter(m_callbackEnumTable, currentRow))
    {
        return false;
    }

    QTableWidgetItem* classItem = m_callbackEnumTable->item(currentRow, static_cast<int>(CallbackEnumColumn::Class));
    if (classItem == nullptr)
    {
        return false;
    }

    std::size_t sourceIndex = 0U;
    if (!callbackEnumReadSourceIndex(classItem, m_callbackEnumRows.size(), sourceIndex))
    {
        return false;
    }

    sourceIndexOut = sourceIndex;
    return true;
}

const KernelCallbackEnumEntry* KernelDock::currentCallbackEnumEntry() const
{
    std::size_t sourceIndex = 0U;
    if (!currentCallbackEnumSourceIndex(sourceIndex))
    {
        return nullptr;
    }
    return &m_callbackEnumRows[sourceIndex];
}

void KernelDock::showCallbackEnumDetailByCurrentRow()
{
    showCallbackEnumDetail(currentCallbackEnumEntry());
}

void KernelDock::showCallbackEnumDetail(const KernelCallbackEnumEntry* entry)
{
    if (m_callbackEnumDetailEditor == nullptr)
    {
        return;
    }

    if (entry == nullptr)
    {
        m_callbackEnumDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.callback.enum.detail.initial", QStringLiteral("请选择一条回调记录查看详情。"))));
        return;
    }

    const QString win32ModulePath = callbackEnumNormalizeModulePath(entry->modulePathText);
    const auto detailText = callbackEnumDetailDocument(*entry);

    m_callbackEnumDetailEditor->setDocument(detailText);
}

void KernelDock::showCallbackEnumContextMenu(const QPoint& localPosition)
{
    if (m_callbackEnumTable == nullptr)
    {
        return;
    }

    // 右键选区规则：
    // - 点在未选中行上时切换为该单行；
    // - 点在已选中行上时保留 Ctrl 多选集合；
    // - 点在空白处时保留现有选择，复制动作继续对当前选择生效。
    QTableWidgetItem* clickedItem = m_callbackEnumTable->itemAt(localPosition);
    const int clickedRow = clickedItem != nullptr ? m_callbackEnumTable->indexAt(localPosition).row() : -1;
    const int clickedColumn = m_callbackEnumTable->columnAt(localPosition.x());
    if (clickedItem != nullptr)
    {
        if (!m_callbackEnumTable->selectionModel()->isSelected(m_callbackEnumTable->indexAt(localPosition)))
        {
            m_callbackEnumTable->clearSelection();
            m_callbackEnumTable->setCurrentCell(clickedRow, 0);
            m_callbackEnumTable->selectRow(clickedRow);
        }
        else
        {
            if (QItemSelectionModel* selectionModel = m_callbackEnumTable->selectionModel())
            {
                // 右键点在已选中行时只移动当前单元格，不清空 Ctrl 多选集合。
                selectionModel->setCurrentIndex(
                    m_callbackEnumTable->indexAt(localPosition),
                    QItemSelectionModel::NoUpdate);
            }
        }
    }

    const int fallbackRow = clickedRow >= 0 ? clickedRow : m_callbackEnumTable->currentRow();
    const std::vector<std::size_t> selectedSourceIndices =
        callbackEnumSelectedSourceIndices(m_callbackEnumTable, m_callbackEnumRows, fallbackRow);
    const bool hasSelection = !selectedSourceIndices.empty();
    QString clickedModulePath;
    if (clickedRow >= 0)
    {
        std::vector<std::size_t> clickedSourceIndices =
            callbackEnumSelectedSourceIndices(m_callbackEnumTable, m_callbackEnumRows, clickedRow);
        if (!clickedSourceIndices.empty() && clickedSourceIndices.front() < m_callbackEnumRows.size())
        {
            clickedModulePath = callbackEnumNormalizeModulePath(
                m_callbackEnumRows[clickedSourceIndices.front()].modulePathText);
        }
    }
    if (clickedModulePath.isEmpty() && !selectedSourceIndices.empty() && selectedSourceIndices.front() < m_callbackEnumRows.size())
    {
        clickedModulePath = callbackEnumNormalizeModulePath(
            m_callbackEnumRows[selectedSourceIndices.front()].modulePathText);
    }
    const bool hasModuleFile = !clickedModulePath.isEmpty() && QFileInfo(clickedModulePath).exists();
    const KernelCallbackEnumEntry* actionEntry = nullptr;
    if (selectedSourceIndices.size() == 1U && selectedSourceIndices.front() < m_callbackEnumRows.size())
    {
        actionEntry = &m_callbackEnumRows[selectedSourceIndices.front()];
    }
    const bool hasSingleActionEntry = actionEntry != nullptr;
    const bool canUseLegacySafeRemove =
        hasSingleActionEntry && callbackEnumCanUseLegacySafeRemove(*actionEntry);

    // ---- 反汇编 / 定位模块：只认被右键的那一行，点在空白处时不回退到旧选中行 ----
    // clickedJumpEntry：被右键且与当前快照核对一致的回调记录；核对不通过时为 nullptr。
    const KernelCallbackEnumEntry* clickedJumpEntry =
        callbackEnumVerifiedTableEntry(m_callbackEnumTable, m_callbackEnumRows, clickedRow);
    // jumpTarget：菜单弹出前冻结的跳转目标；地址取回调函数（不是注册块），模块取该行模块路径。
    const ks::ui::KernelAddressJumpTarget jumpTarget = clickedJumpEntry != nullptr
        ? callbackEnumBuildJumpTarget(
            *clickedJumpEntry,
            callbackEnumColumnHeaderText(CallbackEnumColumn::CallbackAddress))
        : ks::ui::KernelAddressJumpTarget{};

    QMenu contextMenu(this);
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // QMenu 默认不显示 QAction 的 tooltip；本菜单部分动作的说明或不可用原因写在 tooltip 里。
    contextMenu.setToolTipsVisible(true);

    QAction* refreshAction = contextMenu.addAction(
        QIcon(":/Icon/process_refresh.svg"),
        kernelText("kernel.callback.enum.menu.refresh", QStringLiteral("刷新回调遍历")));
    QAction* openModuleFolderAction = contextMenu.addAction(
        QIcon(":/Icon/process_open_folder.svg"),
        kernelText("kernel.callback.enum.menu.open_module_folder", QStringLiteral("打开模块所在目录")));
    QAction* moduleFileDetailAction = contextMenu.addAction(
        QIcon(":/Icon/process_details.svg"),
        kernelText("kernel.callback.enum.menu.module_detail", QStringLiteral("模块文件详细信息")));
    openModuleFolderAction->setEnabled(hasModuleFile);
    moduleFileDetailAction->setEnabled(hasModuleFile);
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [clickedModulePath, actionEntry]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：当前回调行已规范化的模块文件路径。
            // 处理：直接上传命中的模块文件；无文件时交由统一错误提示。
            // 返回：待上传路径和来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            uploadTarget.filePath = clickedModulePath;
            uploadTarget.sourceText = kernelText("kernel.callback.enum.upload.source", QStringLiteral("内核回调模块 %1"))
                .arg(actionEntry != nullptr
                    ? actionEntry->nameText
                    : kernelText("kernel.callback.enum.placeholder.unknown_callback", QStringLiteral("<未知回调>")));
            return uploadTarget;
        });
    if (uploadVirusTotalAction != nullptr)
    {
        uploadVirusTotalAction->setEnabled(hasModuleFile);
    }
    // 模块文件动作之后追加“反汇编此处”“在驱动页定位模块”，点击处理由共享入口完成。
    ks::ui::AppendKernelAddressActions(contextMenu, this, jumpTarget);
    contextMenu.addSeparator();

    const bool unloadFilter = hasSingleActionEntry && actionEntry->callbackClass == KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER;
    QAction* safeRemoveAction = contextMenu.addAction(unloadFilter
        ? kernelText("kernel.callback.enum.remove.minifilter.title", QStringLiteral("卸载所属过滤器"))
        : kernelText("kernel.callback.enum.remove.safe.title", QStringLiteral("安全移除")));
    safeRemoveAction->setToolTip(unloadFilter
        ? kernelText("kernel.callback.enum.remove.minifilter.scope", QStringLiteral("此操作将卸载所属过滤器及其全部回调和实例，并非仅移除选中的回调。过滤器可能拒绝卸载。"))
        : kernelText("kernel.callback.enum.remove.safe.tooltip", QStringLiteral("使用受支持的安全方式移除回调。")));
    safeRemoveAction->setEnabled(canUseLegacySafeRemove);
    if (hasSingleActionEntry && !canUseLegacySafeRemove)
    {
        safeRemoveAction->setToolTip(actionEntry->removePolicyText);
    }
    contextMenu.addSeparator();

    /*
     * 三个监视入口，对应三个不同的问题，不是同一件事的三种口味。
     *
     * - 写例程首部：谁把这条回调的代码改了（inline hook 的归因）；
     * - 执行例程：这条回调下一次真的被调用是什么时候、从哪条指令来的；
     * - 写注册记录：谁动了注册结构本身（换掉函数指针、摘链）。
     *
     * 第三项不是每种回调都有地址可盯。注册 cookie 的类型随注册 API 而变：
     * ObRegisterCallbacks 的 cookie 确实是注册结构的指针，而 CmRegisterCallbackEx
     * 给的是一个 LARGE_INTEGER 序号，根本不是地址。把一个序号当虚拟地址去解析，
     * 结果不是报错而是解析到一页毫不相干的内存并在那里等一辈子 —— 所以这里按
     * "看起来是不是内核规范地址"来决定开不开，宁可少给一个入口。
     */
    const quint64 callbackRoutineAddress = hasSingleActionEntry
        ? actionEntry->callbackAddress
        : 0ULL;
    const quint64 callbackRegistrationAddress = hasSingleActionEntry
        ? actionEntry->registrationAddress
        : 0ULL;
    const bool registrationLooksLikeKernelAddress =
        callbackRegistrationAddress >= 0xFFFF800000000000ULL;
    QMenu* watchMenu = contextMenu.addMenu(
        kernelText("kernel.callback.enum.menu.hvm_watch",
                   QStringLiteral("HVM 监视：下一次访问")));
    watchMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
    // QMenu 默认不显示 QAction 的 tooltip；本菜单部分动作的说明或不可用原因写在 tooltip 里。
    watchMenu->setToolTipsVisible(true);
    QAction* watchRoutineWriteAction = watchMenu->addAction(
        kernelText("kernel.callback.enum.menu.hvm_watch.routine_write",
                   QStringLiteral("写入这个回调例程（改代码）")));
    QAction* watchRoutineExecuteAction = watchMenu->addAction(
        kernelText("kernel.callback.enum.menu.hvm_watch.routine_execute",
                   QStringLiteral("执行这个回调例程")));
    QAction* watchRegistrationAction = watchMenu->addAction(
        kernelText("kernel.callback.enum.menu.hvm_watch.registration_write",
                   QStringLiteral("写入这条回调的注册记录")));
    watchMenu->setEnabled(callbackRoutineAddress != 0ULL);
    watchRoutineWriteAction->setEnabled(callbackRoutineAddress != 0ULL);
    watchRoutineExecuteAction->setEnabled(callbackRoutineAddress != 0ULL);
    watchRegistrationAction->setEnabled(registrationLooksLikeKernelAddress);
    watchRegistrationAction->setToolTip(registrationLooksLikeKernelAddress
        ? kernelText("kernel.callback.enum.menu.hvm_watch.registration_write.tip",
                     QStringLiteral("监视注册结构所在的那一页，等下一次有人改它。"))
        : kernelText("kernel.callback.enum.menu.hvm_watch.registration_write.unavailable",
                     QStringLiteral("这种注册方式回报的是序号而不是地址，没有可监视的注册记录地址。")));
    contextMenu.addSeparator();

    QMenu* copyMenu = contextMenu.addMenu(
        QIcon(":/Icon/process_copy_row.svg"),
        kernelText("kernel.context.menu.copy", QStringLiteral("复制")));
    QAction* copyCurrentColumnAction = copyMenu->addAction(
        QIcon(":/Icon/process_copy_cell.svg"),
        kernelText("kernel.callback.enum.menu.copy_current_column", QStringLiteral("复制当前列（选中行）")));
    QAction* copySelectedRowsAction = copyMenu->addAction(
        QIcon(":/Icon/process_copy_row.svg"),
        kernelText("kernel.context.menu.copy_row", QStringLiteral("复制选中行（TSV）")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copySelectedRowsAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copySelectedRowsWithHeaderAction = copyMenu->addAction(
        kernelText("kernel.callback.enum.menu.copy_header_rows", QStringLiteral("复制表头+选中行（TSV）")));
    QAction* copyDetailAction = copyMenu->addAction(
        kernelText("kernel.callback.enum.menu.copy_detail", QStringLiteral("复制详情（选中行）")));
    copyMenu->addSeparator();

    QMenu* copyColumnMenu = copyMenu->addMenu(kernelText("kernel.callback.enum.menu.copy_columns", QStringLiteral("复制指定栏目（选中行）")));
    for (int columnIndex = 0; columnIndex < static_cast<int>(CallbackEnumColumn::Count); ++columnIndex)
    {
        const CallbackEnumColumn column = static_cast<CallbackEnumColumn>(columnIndex);
        QAction* columnAction = copyColumnMenu->addAction(callbackEnumColumnHeaderText(column));
        columnAction->setData(columnIndex);
    }

    copyCurrentColumnAction->setEnabled(hasSelection);
    copySelectedRowsAction->setEnabled(hasSelection);
    copySelectedRowsWithHeaderAction->setEnabled(hasSelection);
    copyDetailAction->setEnabled(hasSelection);
    copyColumnMenu->setEnabled(hasSelection);

    QAction* selectedAction = contextMenu.exec(m_callbackEnumTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }

    if (selectedAction == refreshAction)
    {
        m_refreshCallbackEnumButton->click(); // 与刷新按钮同一入口：同样的忙碌检查，并清掉旧操作回执（按钮只在刷新进行中禁用）。
        return;
    }

    if (selectedAction == openModuleFolderAction)
    {
        const bool opened = callbackEnumOpenModuleInExplorer(clickedModulePath);
        if (m_callbackEnumStatusLabel != nullptr)
        {
            ShowKernelActionFeedback(m_callbackEnumStatusLabel, opened
                ? kernelText("kernel.callback.enum.status.module_folder_opened", QStringLiteral("状态：已打开模块所在目录"))
                : kernelText("kernel.callback.enum.status.module_folder_failed", QStringLiteral("状态：打开模块所在目录失败")), opened ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Error);
        }
        return;
    }

    if (selectedAction == moduleFileDetailAction)
    {
        callbackEnumShowModuleFileDetailDialog(this, clickedModulePath);
        if (m_callbackEnumStatusLabel != nullptr)
        {
            ShowKernelActionFeedback(m_callbackEnumStatusLabel, kernelText("kernel.callback.enum.status.module_detail_opened", QStringLiteral("状态：已打开模块文件详细信息")), ks::ui::StatusRole::Success);
        }
        return;
    }
    if (selectedAction == uploadVirusTotalAction)
    {
        return;
    }

    if (selectedAction == watchRoutineWriteAction ||
        selectedAction == watchRoutineExecuteAction ||
        selectedAction == watchRegistrationAction)
    {
        ks::ui::HvmWatchRequest request;
        request.virtualAddress = true;
        if (selectedAction == watchRegistrationAction)
        {
            request.address = callbackRegistrationAddress;
            // 注册结构的大小随注册类型而变，这里不猜，按整页请求。
            request.length = 0ULL;
            request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
        }
        else
        {
            request.address = callbackRoutineAddress;
            /*
             * 首部 16 字节。inline hook 改的就是这几个字节（jmp rel32 是 5 字节，
             * mov rax,imm64 + jmp rax 是 12 字节），比整页窄，命中后的"落在请求
             * 范围内"才有区分力。硬件仍然盯的是整页，这一点两栏并排显示。
             */
            request.length = 16ULL;
            request.access = selectedAction == watchRoutineExecuteAction
                ? KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE
                : KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
        }
        request.label = kernelText(
            "kernel.callback.enum.menu.hvm_watch.label",
            QStringLiteral("内核回调 %1（%2）"))
            .arg(actionEntry != nullptr && !actionEntry->nameText.isEmpty()
                ? actionEntry->nameText
                : kernelText("kernel.callback.enum.placeholder.unknown_callback",
                             QStringLiteral("<未知回调>")))
            .arg(selectedAction == watchRegistrationAction
                ? kernelText("kernel.callback.enum.menu.hvm_watch.label.registration",
                             QStringLiteral("注册记录"))
                : kernelText("kernel.callback.enum.menu.hvm_watch.label.routine",
                             QStringLiteral("例程首部")));
        ks::ui::openHvmWatch(this, request);
        return;
    }

    if (selectedAction == safeRemoveAction)
    {
        if (actionEntry != nullptr)
        {
            if (m_callbackEnumRefreshRunning.load()
                || (m_kernelActionOperations[1] && m_kernelActionOperations[1]->isBusy())) return;
            auto& operation = m_kernelActionOperations[0];
            if (!operation) operation = new ks::ui::AsyncOperation(this);
            if (operation->isBusy()) return;
            callbackEnumExecuteSafeRemove(
                this,
                m_callbackEnumStatusLabel,
                m_callbackEnumDetailEditor,
                *actionEntry,
                operation,
                [this]() { refreshCallbackEnumAsync(); });
        }
        return;
    }

    if (!hasSelection)
    {
        return;
    }

    const auto buildColumnText = [this, &selectedSourceIndices](const CallbackEnumColumn column) -> QString
    {
        // 作用：把指定栏目在所有选中行中的值拼成多行文本。
        // 返回：以换行分隔的栏目值。
        QStringList valueList;
        valueList.reserve(static_cast<int>(selectedSourceIndices.size()));
        for (const std::size_t sourceIndex : selectedSourceIndices)
        {
            if (sourceIndex < m_callbackEnumRows.size())
            {
                valueList.push_back(callbackEnumEntryColumnText(m_callbackEnumRows[sourceIndex], column));
            }
        }
        return valueList.join('\n');
    };

    if (selectedAction == copyCurrentColumnAction)
    {
        int activeColumn = clickedColumn >= 0 ? clickedColumn : m_callbackEnumTable->currentColumn();
        if (activeColumn < 0 || activeColumn >= static_cast<int>(CallbackEnumColumn::Count))
        {
            activeColumn = static_cast<int>(CallbackEnumColumn::Class);
        }
        callbackEnumCopyTextToClipboard(buildColumnText(static_cast<CallbackEnumColumn>(activeColumn)));
        if (m_callbackEnumStatusLabel != nullptr)
        {
            ShowKernelActionFeedback(m_callbackEnumStatusLabel, kernelText("kernel.callback.enum.status.column_copied", QStringLiteral("状态：已复制 %1 行的“%2”栏目"))
                .arg(static_cast<qulonglong>(selectedSourceIndices.size()))
                .arg(callbackEnumColumnHeaderText(static_cast<CallbackEnumColumn>(activeColumn))));
        }
        return;
    }

    if (selectedAction == copySelectedRowsAction || selectedAction == copySelectedRowsWithHeaderAction)
    {
        QStringList rowList;
        rowList.reserve(static_cast<int>(selectedSourceIndices.size()) + 1);
        if (selectedAction == copySelectedRowsWithHeaderAction)
        {
            rowList.push_back(callbackEnumHeaderAsTsv());
        }
        for (const std::size_t sourceIndex : selectedSourceIndices)
        {
            if (sourceIndex < m_callbackEnumRows.size())
            {
                rowList.push_back(callbackEnumEntryAsTsv(m_callbackEnumRows[sourceIndex]));
            }
        }
        callbackEnumCopyTextToClipboard(rowList.join('\n'));
        if (m_callbackEnumStatusLabel != nullptr)
        {
            ShowKernelActionFeedback(m_callbackEnumStatusLabel, kernelText("kernel.callback.enum.status.rows_copied", QStringLiteral("状态：已复制 %1 行回调记录"))
                .arg(static_cast<qulonglong>(selectedSourceIndices.size())));
        }
        return;
    }

    if (selectedAction == copyDetailAction)
    {
        QStringList detailList;
        detailList.reserve(static_cast<int>(selectedSourceIndices.size()));
        for (const std::size_t sourceIndex : selectedSourceIndices)
        {
            if (sourceIndex >= m_callbackEnumRows.size())
            {
                continue;
            }

            const KernelCallbackEnumEntry& entry = m_callbackEnumRows[sourceIndex];
            detailList.push_back(kernelText("kernel.callback.enum.copy.detail_item", QStringLiteral("[%1] %2\n%3"))
                .arg(entry.classText)
                .arg(callbackEnumSafeText(entry.nameText))
                .arg(callbackEnumDetailDocument(entry).toPlainText(true)));
        }
        callbackEnumCopyTextToClipboard(detailList.join(QStringLiteral("\n\n---\n\n")));
        if (m_callbackEnumStatusLabel != nullptr)
        {
            ShowKernelActionFeedback(m_callbackEnumStatusLabel, kernelText("kernel.callback.enum.status.details_copied", QStringLiteral("状态：已复制 %1 行详情"))
                .arg(static_cast<qulonglong>(selectedSourceIndices.size())));
        }
        return;
    }

    const QList<QAction*> columnActionList = copyColumnMenu->actions();
    if (columnActionList.contains(selectedAction))
    {
        const int columnIndex = selectedAction->data().toInt();
        if (columnIndex >= 0 && columnIndex < static_cast<int>(CallbackEnumColumn::Count))
        {
            const CallbackEnumColumn column = static_cast<CallbackEnumColumn>(columnIndex);
            callbackEnumCopyTextToClipboard(buildColumnText(column));
            if (m_callbackEnumStatusLabel != nullptr)
            {
                ShowKernelActionFeedback(m_callbackEnumStatusLabel, kernelText("kernel.callback.enum.status.column_copied", QStringLiteral("状态：已复制 %1 行的“%2”栏目"))
                    .arg(static_cast<qulonglong>(selectedSourceIndices.size()))
                    .arg(callbackEnumColumnHeaderText(column)));
            }
        }
    }
}
