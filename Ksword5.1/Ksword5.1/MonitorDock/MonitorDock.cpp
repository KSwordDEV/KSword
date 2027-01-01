#include "../UI/KeyboardItemActivation.h"
#include "MonitorTableExport.h"
#include "MonitorEventFilterProjection.h"
#include "../UI/AsyncCleanupRegistry.h"

#include "../UI/FlatButtonTheme.h"
#include "../UI/TableContextMenu.h"
#include "MonitorDock.h"
#include "EtwCaptureArchiveProgress.h"
#include "EtwCaptureParameterPanel.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h" // WMI/ETW 操作进度行登记在页面名下。
#include "../UI/InlineProgressRun.h"       // 同一进度行多次使用时的轮次号，丢弃迟到的旧更新。
#include "MonitorDockFilterPanelLease.h"
#include <QUuid>
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../UI/CompleteExport.h"
#include "MonitorNavigationSchema.h"
#include "../BehaviorAnalysis/BehaviorAnalysisWorkspace.h"
#include "../../../shared/ui/KsPainterChart.h"
#include <MonitorDock/EtwArchiveCompression.h>
#include "../UI/VisibleTableWidget.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeBinding.h"
#include "../UI/MainSurfaceStyle.h"
#include "DirectKernelCallMonitorWidget.h"
#include "KernelCallbackMonitorWidget.h"
#include "MonitorTextViewer.h"
#include "ProcessTraceMonitorWidget.h"
#include "WinAPIDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemeStatusRole.h"

// 监控页实现：包含 WMI/ETW 两个标签页，所有重活走异步线程。
#include "../OnlineScan/SandboxUploadActions.h"
#include "../ProcessDock/ProcessDetailWindow.h"
#include "../UI/MainWindowNavigation.h"
#include "../theme.h"

#include <QApplication>
#include <QAbstractItemModel>
#include <QAbstractTableModel>
#include <QThreadPool>
#include <QBuffer>
#include <QByteArray>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QEasingCurve>
#include <QDataStream>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayoutItem>
#include <QLineEdit>
#include <QListWidget>
#include <QJsonArray>
#include <QList>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QPlainTextEdit>
#include "../UI/CodeTextEdit.h"
#include <QPointer>
#include <QPushButton>
#include <QPainter>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QScrollBar>
#include <QScopeGuard>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QtEndian>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <set>
#include <span>
#include <thread>
#include <system_error>
#include <unordered_map>
#include <limits>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <Wbemidl.h>
#include <Objbase.h>
#include <comdef.h>
#include <atlbase.h>
#include <evntrace.h>
#include <evntcons.h>
#include <sddl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <Pdh.h>
#include <pdhmsg.h>
#include <tdh.h>

#pragma comment(lib, "Wbemuuid.lib")
#pragma comment(lib, "Tdh.lib")
#pragma comment(lib, "Pdh.lib")
#pragma comment(lib, "Iphlpapi.lib")

namespace
{
    // beginMonitorPageProgress：
    // - 作用：在 WMI/ETW 页内某个控件所在行之后创建或取回进度行，并开始新的一轮显示；
    // - 入参 owner：登记进度行的页面；key：登记名；anchor：插入锚点控件；ownerTag：本轮所有者标签；
    //   stageSource：阶段中文源文；total：总量，<= 0 显示忙碌滑块；
    // - 返回：本轮轮次号；找不到可插入的布局时返回 0，此时只是不显示进度，业务照常进行。
    quint64 beginMonitorPageProgress(
        QWidget* const owner,
        const QString& key,
        QWidget* const anchor,
        const QString& ownerTag,
        const QString& stageSource,
        const qint64 total)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::InsertInlineProgressStripAfter(owner, key, anchor);
        if (strip == nullptr)
        {
            return 0;
        }
        return ks::ui::BeginInlineProgressRun(strip, ownerTag, stageSource, total);
    }

    // updateMonitorPageProgress：
    // - 作用：给定轮次仍是当前轮次时更新阶段文字与计数，迟到的旧轮次更新直接丢弃；
    // - 入参 owner/key：登记位置；run：轮次号；stageSource：阶段源文，空表示不变；done/total：计数。
    void updateMonitorPageProgress(
        const QWidget* const owner,
        const QString& key,
        const quint64 run,
        const QString& stageSource,
        const qint64 done,
        const qint64 total)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, key);
        if (strip == nullptr || !ks::ui::IsInlineProgressRunCurrent(strip, run))
        {
            return;
        }
        if (!stageSource.isEmpty())
        {
            strip->setStage(stageSource);
        }
        strip->setProgress(done, total);
    }

    // finishMonitorPageProgress：
    // - 作用：给定轮次仍是当前轮次时结束进度行；旧轮次的收尾不会隐藏新一轮；
    // - 入参 owner/key：登记位置；run：轮次号。
    void finishMonitorPageProgress(const QWidget* const owner, const QString& key, const quint64 run)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, key))
        {
            ks::ui::FinishInlineProgressRun(strip, run);
        }
    }

    // pageRowWidget：
    // - 作用：沿父控件链找到直接属于 page 的那一层控件（例如某个工具栏整体），
    //   让进度行插在整条工具栏之后，而不是插进工具栏内部；
    // - 入参 page：页面；widget：工具栏内的任一控件；
    // - 返回：直接子控件；widget 不在 page 内时返回 nullptr。
    QWidget* pageRowWidget(const QWidget* const page, QWidget* widget)
    {
        while (widget != nullptr && widget->parentWidget() != page)
        {
            widget = widget->parentWidget();
        }
        return widget;
    }

    QString etwProviderDisplayName(const QString& providerGuid, const QString& fallback, const int opcode = -1)
    {
        // 多个经典类别共享事件类 GUID，须结合 opcode 区分调度、磁盘及性能子类。
        if (providerGuid.compare(QStringLiteral("{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}"), Qt::CaseInsensitive) == 0)
        {
            if (opcode == 36) return QStringLiteral("Kernel-CSwitch");
            if (opcode == 50) return QStringLiteral("Kernel-Dispatcher");
        }
        if (providerGuid.compare(QStringLiteral("{3D6FA8D4-FE05-11D0-9DDA-00C04FD7BA7C}"), Qt::CaseInsensitive) == 0)
        {
            if (opcode == 12 || opcode == 13 || opcode == 15 || opcode == 16) return QStringLiteral("Kernel-DiskIOInit");
            if (opcode == 34 || opcode == 35 || opcode == 37 || opcode == 52 || opcode == 53) return QStringLiteral("Kernel-Driver");
            return QStringLiteral("Kernel-DiskIO");
        }
        if (providerGuid.compare(QStringLiteral("{3D6FA8D3-FE05-11D0-9DDA-00C04FD7BA7C}"), Qt::CaseInsensitive) == 0)
        {
            if (opcode == 32) return QStringLiteral("Kernel-HardFault");
            if (opcode == 98 || opcode == 99 || opcode == 128 || opcode == 129) return QStringLiteral("Kernel-VirtualAlloc");
            return QStringLiteral("Kernel-PageFault");
        }
        if (providerGuid.compare(QStringLiteral("{CE1DBFB4-137E-4DA6-87B0-3F59AA102CBC}"), Qt::CaseInsensitive) == 0)
        {
            if (opcode == 46) return QStringLiteral("Kernel-Profile");
            if (opcode == 51 || opcode == 52) return QStringLiteral("Kernel-SystemCall");
            if (opcode == 66 || opcode == 68 || opcode == 69) return QStringLiteral("Kernel-DPC");
            if (opcode == 67) return QStringLiteral("Kernel-Interrupt");
            return QStringLiteral("PerfInfo");
        }
        static const std::pair<const char*, const char*> names[]{
            { "{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}", "Microsoft-Windows-Kernel-Image" },
            { "{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}", "Kernel-Process" },
            { "{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}", "Microsoft-Windows-Kernel-Thread" },
            { "{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}", "Kernel-TCPIP" },
            { "{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}", "Kernel-UDPIP" },
            { "{90CBDC39-4A3E-11D1-84F4-0000F80464E3}", "Kernel-FileIO" },
            { "{AE53722E-C863-11D2-8659-00C04FA321A1}", "Kernel-Registry" },
            { "{D837CA92-12B9-44A5-AD6A-3A65B3578AA8}", "Kernel-SplitIO" },
            { "{45D8CCCD-539F-4B72-A8B7-5C683142609A}", "Kernel-ALPC" }
        };
        for (const auto& entry : names)
        {
            if (providerGuid.compare(QString::fromLatin1(entry.first), Qt::CaseInsensitive) == 0)
            {
                return QString::fromLatin1(entry.second);
            }
        }
        return fallback;
    }

    std::uint32_t etwRelatedProcessId(const MonitorDock::EtwCapturedEventRow& row)
    {
        if (row.targetPidValid)
        {
            return row.targetPid;
        }
        const QString provider = etwProviderDisplayName(row.providerGuid, row.providerName);
        if (provider == QStringLiteral("Kernel-FileIO")
            || provider == QStringLiteral("Kernel-Process")
            || provider == QStringLiteral("Microsoft-Windows-Kernel-Thread")
            || provider == QStringLiteral("Microsoft-Windows-Kernel-Image")
            || provider == QStringLiteral("Kernel-TCPIP")
            || provider == QStringLiteral("Kernel-UDPIP"))
        {
            // These schemas identify the affected object in the payload. Missing
            // payload identity is unknown, not the logger's execution context.
            return std::numeric_limits<std::uint32_t>::max();
        }
        return row.headerPid;
    }

    std::uint32_t etwRelatedThreadId(const MonitorDock::EtwCapturedEventRow& row)
    {
        if (row.targetTidValid)
        {
            return row.targetTid;
        }
        // Rundown describes existing objects, not the thread performing the enumeration.
        return row.opcode == EVENT_TRACE_TYPE_DC_START || row.opcode == EVENT_TRACE_TYPE_DC_END
            || etwRelatedProcessId(row) == std::numeric_limits<std::uint32_t>::max()
            || (row.targetPidValid && (row.targetPid != row.headerPid || row.targetPid == 0))
            || etwProviderDisplayName(row.providerGuid, row.providerName) == QStringLiteral("Microsoft-Windows-Kernel-Thread")
            || etwProviderDisplayName(row.providerGuid, row.providerName) == QStringLiteral("Kernel-FileIO")
            ? 0U : row.headerTid;
    }

    void etwUpdateRelatedIdentity(MonitorDock::EtwCapturedEventRow* row)
    {
        const std::uint32_t tid = etwRelatedThreadId(*row);
        const std::uint32_t pid = etwRelatedProcessId(*row);
        row->pidTidText = QStringLiteral("%1 / %2")
            .arg(pid == std::numeric_limits<std::uint32_t>::max() ? QStringLiteral("未知") : QString::number(pid))
            .arg(tid == 0 ? QStringLiteral("未知") : QString::number(tid));
    }

    constexpr char kEtwArchiveMagic[] = "KSWETW1";
    constexpr std::uint32_t kEtwArchiveLegacyFileVersion = 1;
    constexpr std::uint32_t kEtwArchiveFileVersion = 2;
    constexpr std::uint32_t kEtwArchiveRowVersion = 2;
    constexpr std::uint32_t kEtwArchiveMaximumRecordBytes = 64U * 1024U * 1024U;
    constexpr qsizetype kEtwArchiveWriteBufferBytes = 1024 * 1024;
    constexpr std::uint32_t kEtwArchiveMaximumBlockBytes =
        kEtwArchiveMaximumRecordBytes + static_cast<std::uint32_t>(kEtwArchiveWriteBufferBytes)
        + static_cast<std::uint32_t>(sizeof(quint32));
    constexpr std::uint32_t kEtwArchiveMaximumStoredBlockBytes =
        kEtwArchiveMaximumBlockBytes + 1024U * 1024U;

    QByteArray serializeEtwArchiveRow(const MonitorDock::EtwCapturedEventRow& row)
    {
        const QByteArray detailJsonUtf8 = QJsonDocument(row.detailObject).toJson(QJsonDocument::Compact);
        QByteArray payload;
        payload.reserve(detailJsonUtf8.size() + 4096);
        QDataStream stream(&payload, QIODevice::WriteOnly);
        stream.setByteOrder(QDataStream::LittleEndian);
        stream.setVersion(QDataStream::Qt_6_0);
        stream
            << static_cast<quint32>(kEtwArchiveRowVersion)
            << static_cast<quint64>(row.archiveSequence)
            << row.decodedReady
            << row.timestampText
            << static_cast<quint64>(row.timestampValue)
            << row.providerName << row.providerGuid << row.providerCategory
            << static_cast<qint32>(row.eventId) << row.eventName
            << static_cast<qint32>(row.task) << row.taskName
            << static_cast<qint32>(row.opcode) << row.opcodeName
            << static_cast<qint32>(row.level) << row.levelText
            << static_cast<quint64>(row.keywordMaskValue) << row.keywordMaskText
            << static_cast<quint32>(row.headerPid) << static_cast<quint32>(row.headerTid)
            << row.activityId << row.pidTidText
            << row.detailSummary << detailJsonUtf8
            << row.resourceTypeText << row.actionText << row.targetText << row.statusText
            << static_cast<quint32>(row.targetPid) << row.targetPidValid
            << static_cast<quint32>(row.parentPid) << row.parentPidValid
            << static_cast<quint32>(row.targetTid) << row.targetTidValid
            << row.processNameText << row.imagePathText << row.commandLineText
            << row.filePathText << row.fileOldPathText << row.fileNewPathText
            << row.fileOperationText << row.fileStatusCodeText << row.fileAccessMaskText
            << row.registryKeyPathText << row.registryValueNameText << row.registryHiveText
            << row.registryOperationText << row.registryStatusText
            << row.sourceIpText << static_cast<quint32>(row.sourceIpValue) << row.sourceIpValid
            << static_cast<quint16>(row.sourcePort) << row.sourcePortValid
            << row.destinationIpText << static_cast<quint32>(row.destinationIpValue) << row.destinationIpValid
            << static_cast<quint16>(row.destinationPort) << row.destinationPortValid
            << row.protocolText << row.directionText << row.domainText << row.hostText
            << row.auditResultText << row.userText << row.sidText
            << static_cast<quint32>(row.securityPid) << row.securityPidValid
            << static_cast<quint32>(row.securityTid) << row.securityTidValid
            << row.securityLevelText
            << row.scriptHostProcessText << row.scriptKeywordText << row.scriptTaskNameText
            << row.wmiClassNameText << row.wmiNamespaceText;
        return stream.status() == QDataStream::Ok ? payload : QByteArray();
    }

    bool deserializeEtwArchiveRow(
        const QByteArray& payload,
        MonitorDock::EtwCapturedEventRow* rowOut)
    {
        if (payload.isEmpty() || rowOut == nullptr)
        {
            return false;
        }

        QBuffer buffer;
        buffer.setData(payload);
        if (!buffer.open(QIODevice::ReadOnly))
        {
            return false;
        }

        QDataStream stream(&buffer);
        stream.setByteOrder(QDataStream::LittleEndian);
        stream.setVersion(QDataStream::Qt_6_0);

        quint32 rowVersion = 0;
        quint64 archiveSequence = 0;
        quint64 timestampValue = 0;
        qint32 eventId = 0;
        qint32 task = 0;
        qint32 opcode = 0;
        qint32 level = 0;
        quint64 keywordMaskValue = 0;
        quint32 headerPid = 0;
        quint32 headerTid = 0;
        quint32 targetPid = 0;
        quint32 parentPid = 0;
        quint32 targetTid = 0;
        quint32 sourceIpValue = 0;
        quint16 sourcePort = 0;
        quint32 destinationIpValue = 0;
        quint16 destinationPort = 0;
        quint32 securityPid = 0;
        quint32 securityTid = 0;
        QByteArray detailJsonUtf8;

        MonitorDock::EtwCapturedEventRow row;
        stream
            >> rowVersion
            >> archiveSequence
            >> row.decodedReady
            >> row.timestampText
            >> timestampValue
            >> row.providerName >> row.providerGuid >> row.providerCategory
            >> eventId >> row.eventName
            >> task >> row.taskName
            >> opcode >> row.opcodeName
            >> level >> row.levelText
            >> keywordMaskValue >> row.keywordMaskText
            >> headerPid >> headerTid
            >> row.activityId >> row.pidTidText
            >> row.detailSummary >> detailJsonUtf8
            >> row.resourceTypeText >> row.actionText >> row.targetText >> row.statusText
            >> targetPid >> row.targetPidValid
            >> parentPid >> row.parentPidValid
            >> targetTid >> row.targetTidValid
            >> row.processNameText >> row.imagePathText >> row.commandLineText
            >> row.filePathText >> row.fileOldPathText >> row.fileNewPathText
            >> row.fileOperationText >> row.fileStatusCodeText >> row.fileAccessMaskText
            >> row.registryKeyPathText >> row.registryValueNameText >> row.registryHiveText
            >> row.registryOperationText >> row.registryStatusText
            >> row.sourceIpText >> sourceIpValue >> row.sourceIpValid
            >> sourcePort >> row.sourcePortValid
            >> row.destinationIpText >> destinationIpValue >> row.destinationIpValid
            >> destinationPort >> row.destinationPortValid
            >> row.protocolText >> row.directionText >> row.domainText >> row.hostText
            >> row.auditResultText >> row.userText >> row.sidText
            >> securityPid >> row.securityPidValid
            >> securityTid >> row.securityTidValid
            >> row.securityLevelText
            >> row.scriptHostProcessText >> row.scriptKeywordText >> row.scriptTaskNameText
            >> row.wmiClassNameText >> row.wmiNamespaceText;

        if (stream.status() != QDataStream::Ok || rowVersion != kEtwArchiveRowVersion)
        {
            return false;
        }

        row.archiveSequence = static_cast<std::uint64_t>(archiveSequence);
        row.timestampValue = static_cast<std::uint64_t>(timestampValue);
        row.eventId = static_cast<int>(eventId);
        row.task = static_cast<int>(task);
        row.opcode = static_cast<int>(opcode);
        row.level = static_cast<int>(level);
        row.keywordMaskValue = static_cast<std::uint64_t>(keywordMaskValue);
        row.headerPid = static_cast<std::uint32_t>(headerPid);
        row.headerTid = static_cast<std::uint32_t>(headerTid);
        row.targetPid = static_cast<std::uint32_t>(targetPid);
        row.parentPid = static_cast<std::uint32_t>(parentPid);
        row.targetTid = static_cast<std::uint32_t>(targetTid);
        row.sourceIpValue = static_cast<std::uint32_t>(sourceIpValue);
        row.sourcePort = static_cast<std::uint16_t>(sourcePort);
        row.destinationIpValue = static_cast<std::uint32_t>(destinationIpValue);
        row.destinationPort = static_cast<std::uint16_t>(destinationPort);
        row.securityPid = static_cast<std::uint32_t>(securityPid);
        row.securityTid = static_cast<std::uint32_t>(securityTid);
        if (!detailJsonUtf8.trimmed().isEmpty())
        {
            QJsonParseError parseError;
            const QJsonDocument payloadDocument = QJsonDocument::fromJson(detailJsonUtf8, &parseError);
            if (parseError.error != QJsonParseError::NoError || !payloadDocument.isObject()) return false;
            row.detailObject = payloadDocument.object();
        }
        etwUpdateRelatedIdentity(&row);
        row.detailVisibleText = QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
            .arg(row.timestampText)
            .arg(row.providerName)
            .arg(row.eventId)
            .arg(row.eventName)
            .arg(row.pidTidText)
            .arg(row.detailSummary)
            .arg(row.activityId);
        row.detailAllText = QStringLiteral("%1 %2 %3 %4 %5 %6 %7 %8 %9 %10")
            .arg(row.detailVisibleText)
            .arg(row.resourceTypeText)
            .arg(row.actionText)
            .arg(row.targetText)
            .arg(row.statusText)
            .arg(row.processNameText)
            .arg(row.filePathText)
            .arg(row.registryKeyPathText)
            .arg(row.scriptKeywordText)
            .arg(QString::fromUtf8(QJsonDocument(row.detailObject).toJson(QJsonDocument::Compact)));
        row.detailAllText.replace(QChar(u'\r'), QChar(u' '));
        row.detailAllText.replace(QChar(u'\n'), QChar(u' '));
        row.detailAllText = row.detailAllText.simplified();
        *rowOut = std::move(row);
        return true;
    }

    QByteArray buildEtwArchiveFileHeader()
    {
        QByteArray header;
        QDataStream stream(&header, QIODevice::WriteOnly);
        stream.setByteOrder(QDataStream::LittleEndian);
        stream.writeRawData(kEtwArchiveMagic, static_cast<int>(sizeof(kEtwArchiveMagic) - 1));
        stream << static_cast<quint32>(kEtwArchiveFileVersion);
        return header;
    }

    bool writeAllToHandle(const HANDLE fileHandle, const QByteArray& data)
    {
        if (fileHandle == nullptr || fileHandle == INVALID_HANDLE_VALUE || data.isEmpty())
        {
            return data.isEmpty();
        }

        qsizetype writtenTotal = 0;
        while (writtenTotal < data.size())
        {
            const qsizetype remaining = data.size() - writtenTotal;
            const DWORD requestBytes = static_cast<DWORD>(std::min<qsizetype>(
                remaining,
                static_cast<qsizetype>(std::numeric_limits<DWORD>::max())));
            DWORD writtenBytes = 0;
            if (::WriteFile(
                fileHandle,
                data.constData() + writtenTotal,
                requestBytes,
                &writtenBytes,
                nullptr) == FALSE
                || writtenBytes == 0)
            {
                return false;
            }
            writtenTotal += static_cast<qsizetype>(writtenBytes);
        }
        return true;
    }

    bool writeEtwArchiveBlockToHandle(const HANDLE fileHandle, const QByteArray& uncompressedData)
    {
        if (uncompressedData.isEmpty())
        {
            return true;
        }
        if (uncompressedData.size() > static_cast<qsizetype>(kEtwArchiveMaximumBlockBytes))
        {
            return false;
        }

        KswordEtwArchiveCompression::EncodedBlock encodedBlock;
        if (!KswordEtwArchiveCompression::compressBlock(
            std::span<const char>(
                uncompressedData.constData(),
                static_cast<std::size_t>(uncompressedData.size())),
            &encodedBlock)
            || encodedBlock.payload.empty()
            || encodedBlock.payload.size() > kEtwArchiveMaximumStoredBlockBytes)
        {
            return false;
        }

        QByteArray blockHeader;
        blockHeader.reserve(static_cast<qsizetype>(sizeof(quint32) * 3));
        const quint32 methodLittleEndian = qToLittleEndian(
            static_cast<quint32>(encodedBlock.method));
        const quint32 uncompressedSizeLittleEndian = qToLittleEndian(
            static_cast<quint32>(uncompressedData.size()));
        const quint32 storedSizeLittleEndian = qToLittleEndian(
            static_cast<quint32>(encodedBlock.payload.size()));
        blockHeader.append(
            reinterpret_cast<const char*>(&methodLittleEndian),
            static_cast<qsizetype>(sizeof(methodLittleEndian)));
        blockHeader.append(
            reinterpret_cast<const char*>(&uncompressedSizeLittleEndian),
            static_cast<qsizetype>(sizeof(uncompressedSizeLittleEndian)));
        blockHeader.append(
            reinterpret_cast<const char*>(&storedSizeLittleEndian),
            static_cast<qsizetype>(sizeof(storedSizeLittleEndian)));

        const QByteArray storedData = QByteArray::fromRawData(
            encodedBlock.payload.data(),
            static_cast<qsizetype>(encodedBlock.payload.size()));
        return writeAllToHandle(fileHandle, blockHeader)
            && writeAllToHandle(fileHandle, storedData);
    }

    bool scanEtwArchiveFile(
        const QString& filePath,
        const std::function<bool(const MonitorDock::EtwCapturedEventRow&)>& rowVisitor,
        const std::function<bool()>& shouldCancel,
        std::uint64_t* scannedRowsInOut,
        std::uint64_t* maxSequenceInOut,
        QString* errorTextOut)
    {
        QFile file(filePath);
        if (!file.open(QIODevice::ReadOnly))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("无法读取 ETW 归档分段：%1").arg(filePath);
            }
            return false;
        }

        constexpr qint64 kMagicBytes = static_cast<qint64>(sizeof(kEtwArchiveMagic) - 1);
        constexpr qint64 kHeaderBytes = kMagicBytes + static_cast<qint64>(sizeof(quint32));
        const qint64 fileSize = file.size();
        if (fileSize < kHeaderBytes)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("ETW 归档分段格式无效：%1").arg(filePath);
            }
            return false;
        }

        uchar* mappedData = file.map(0, fileSize);
        if (mappedData == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("无法读取 ETW 归档分段：%1").arg(filePath);
            }
            return false;
        }
        const auto mappedGuard = std::unique_ptr<uchar, std::function<void(uchar*)>>(
            mappedData,
            [&file](uchar* data) {
                file.unmap(data);
            });

        const quint32 fileVersion = qFromLittleEndian<quint32>(mappedData + kMagicBytes);
        if (std::memcmp(mappedData, kEtwArchiveMagic, static_cast<std::size_t>(kMagicBytes)) != 0
            || (fileVersion != kEtwArchiveLegacyFileVersion
                && fileVersion != kEtwArchiveFileVersion))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("ETW 归档分段格式无效：%1").arg(filePath);
            }
            return false;
        }

        bool stopRequested = false;
        const auto scanRecordBuffer = [&](
            const char* recordData,
            const qint64 recordBytes) -> bool {
            qint64 recordOffset = 0;
            while (recordOffset < recordBytes)
            {
                if (shouldCancel && shouldCancel())
                {
                    stopRequested = true;
                    return true;
                }
                if (recordBytes - recordOffset < static_cast<qint64>(sizeof(quint32)))
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = QStringLiteral("ETW 归档分段尾部不完整：%1").arg(filePath);
                    }
                    return false;
                }

                const quint32 payloadSize = qFromLittleEndian<quint32>(
                    reinterpret_cast<const uchar*>(recordData + recordOffset));
                recordOffset += static_cast<qint64>(sizeof(quint32));
                if (payloadSize == 0 || payloadSize > kEtwArchiveMaximumRecordBytes)
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = QStringLiteral("ETW 归档记录长度无效：%1").arg(filePath);
                    }
                    return false;
                }
                if (static_cast<qint64>(payloadSize) > recordBytes - recordOffset)
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = QStringLiteral("ETW 归档记录内容不完整：%1").arg(filePath);
                    }
                    return false;
                }

                const QByteArray payload = QByteArray::fromRawData(
                    recordData + recordOffset,
                    static_cast<qsizetype>(payloadSize));
                recordOffset += static_cast<qint64>(payloadSize);
                MonitorDock::EtwCapturedEventRow row;
                if (!deserializeEtwArchiveRow(payload, &row))
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = QStringLiteral("ETW 归档记录解析失败：%1").arg(filePath);
                    }
                    return false;
                }

                if (scannedRowsInOut != nullptr)
                {
                    ++(*scannedRowsInOut);
                }
                if (maxSequenceInOut != nullptr)
                {
                    *maxSequenceInOut = std::max(*maxSequenceInOut, row.archiveSequence);
                }
                if (rowVisitor && !rowVisitor(row))
                {
                    stopRequested = true;
                    return true;
                }
            }
            return true;
        };

        if (fileVersion == kEtwArchiveLegacyFileVersion)
        {
            return scanRecordBuffer(
                reinterpret_cast<const char*>(mappedData + kHeaderBytes),
                fileSize - kHeaderBytes);
        }

        qint64 blockOffset = kHeaderBytes;
        constexpr qint64 kBlockHeaderBytes = static_cast<qint64>(sizeof(quint32) * 3);
        while (blockOffset < fileSize)
        {
            if (shouldCancel && shouldCancel())
            {
                return true;
            }
            if (fileSize - blockOffset < kBlockHeaderBytes)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = QStringLiteral("ETW 归档分段尾部不完整：%1").arg(filePath);
                }
                return false;
            }

            const quint32 methodValue = qFromLittleEndian<quint32>(mappedData + blockOffset);
            blockOffset += static_cast<qint64>(sizeof(quint32));
            const quint32 uncompressedSize = qFromLittleEndian<quint32>(mappedData + blockOffset);
            blockOffset += static_cast<qint64>(sizeof(quint32));
            const quint32 storedSize = qFromLittleEndian<quint32>(mappedData + blockOffset);
            blockOffset += static_cast<qint64>(sizeof(quint32));

            if (uncompressedSize == 0
                || uncompressedSize > kEtwArchiveMaximumBlockBytes
                || storedSize == 0
                || storedSize > kEtwArchiveMaximumStoredBlockBytes
                || static_cast<qint64>(storedSize) > fileSize - blockOffset)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = QStringLiteral("ETW 归档分段格式无效：%1").arg(filePath);
                }
                return false;
            }

            std::vector<char> decodedBlock;
            if (!KswordEtwArchiveCompression::decompressBlock(
                static_cast<KswordEtwArchiveCompression::BlockMethod>(methodValue),
                std::span<const char>(
                    reinterpret_cast<const char*>(mappedData + blockOffset),
                    static_cast<std::size_t>(storedSize)),
                static_cast<std::size_t>(uncompressedSize),
                &decodedBlock))
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = QStringLiteral("ETW 归档分段格式无效：%1").arg(filePath);
                }
                return false;
            }
            blockOffset += static_cast<qint64>(storedSize);

            if (!scanRecordBuffer(
                decodedBlock.data(),
                static_cast<qint64>(decodedBlock.size())))
            {
                return false;
            }
            if (stopRequested)
            {
                return true;
            }
        }
        return true;
    }

    // 输入框统一样式。
    QString blueInputStyle()
    {
        return QStringLiteral(
            "QLineEdit,QPlainTextEdit,QSpinBox{border:1px solid %2;border-radius:5px;background:%3;color:%4;padding:2px 8px;}"
            "QLineEdit:focus,QPlainTextEdit:focus,QSpinBox:focus{border:1px solid %1;}")
            .arg(KswordTheme::AccentHex(KswordTheme::AccentRole::Blue))
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            + KswordTheme::ThemedComboBoxStyle();
    }

    void installMonitorTableCopyMenu(QTableWidget* tableWidget)
    {
        // installMonitorTableCopyMenu：
        // - 输入：监控页内只读/选择型表格；
        // - 处理：右键定位当前行，并复制该行所有列为 TSV；
        // - 返回：无。只复制现有 UI 文本，不启动/停止 WMI 或 ETW 会话。
        if (tableWidget == nullptr)
        {
            return;
        }

        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(tableWidget, &QTableWidget::customContextMenuRequested, tableWidget, [tableWidget](const QPoint& localPosition)
        {
            const auto clickedIndex = tableWidget->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                tableWidget->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            }

            QMenu menu(tableWidget);
            // 右键菜单必须显式使用不透明主题，避免背景图/透明样式造成黑底黑字。
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/log_clipboard.svg")),
                QStringLiteral("复制整行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(tableWidget->currentRow() >= 0);
            if (menu.exec(tableWidget->viewport()->mapToGlobal(localPosition)) != copyRowAction)
            {
                return;
            }

            QClipboard* clipboardObject = QApplication::clipboard();
            const int rowIndex = tableWidget->currentRow();
            if (clipboardObject == nullptr || rowIndex < 0 || rowIndex >= tableWidget->rowCount())
            {
                return;
            }

            QStringList values;
            values.reserve(tableWidget->columnCount());
            for (int columnIndex = 0; columnIndex < tableWidget->columnCount(); ++columnIndex)
            {
                const QTableWidgetItem* item = tableWidget->item(rowIndex, columnIndex);
                values << (item != nullptr ? item->text() : QString());
            }
            clipboardObject->setText(values.join(QLatin1Char('\t')));
        });
    }

    void installMonitorTableViewCopyMenu(QTableView* tableView)
    {
        // installMonitorTableViewCopyMenu：
        // - 输入：使用 QAbstractItemModel/QSortFilterProxyModel 的只读表格视图；
        // - 处理：右键定位当前 proxy 行，并按当前显示顺序复制整行 TSV；
        // - 返回：无。仅复制 WMI Provider 等审计列表，不启动/停止任何监控会话。
        if (tableView == nullptr)
        {
            return;
        }

        tableView->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(tableView, &QTableView::customContextMenuRequested, tableView, [tableView](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = tableView->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                tableView->setCurrentIndex(clickedIndex);
                tableView->selectRow(clickedIndex.row());
            }

            QMenu menu(tableView);
            // QTableView 同样必须显式使用不透明菜单样式，避免继承父级透明背景。
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/log_clipboard.svg")),
                QStringLiteral("复制整行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(tableView->currentIndex().isValid());
            if (menu.exec(tableView->viewport()->mapToGlobal(localPosition)) != copyRowAction)
            {
                return;
            }

            QClipboard* clipboardObject = QApplication::clipboard();
            QAbstractItemModel* modelObject = tableView->model();
            const QModelIndex currentIndex = tableView->currentIndex();
            if (clipboardObject == nullptr || modelObject == nullptr || !currentIndex.isValid())
            {
                return;
            }

            QStringList values;
            values.reserve(modelObject->columnCount(currentIndex.parent()));
            for (int columnIndex = 0; columnIndex < modelObject->columnCount(currentIndex.parent()); ++columnIndex)
            {
                const QModelIndex cellIndex = modelObject->index(currentIndex.row(), columnIndex, currentIndex.parent());
                values << modelObject->data(cellIndex, Qt::DisplayRole).toString();
            }
            clipboardObject->setText(values.join(QLatin1Char('\t')));
        });
    }

    // createMonitorDeferredPlaceholder 作用：
    // - 输入：父控件、标题文本和提示文本；
    // - 处理：创建轻量占位页，避免重监控子页压在 MonitorDock 首次点击路径上；
    // - 返回：占位 QWidget 指针，调用方加入对应宿主布局。
    QWidget* createMonitorDeferredPlaceholder(
        QWidget* parentWidget,
        const QString& titleText,
        const QString& hintText)
    {
        QWidget* placeholderWidget = new QWidget(parentWidget);
        placeholderWidget->setAutoFillBackground(false);
        placeholderWidget->setAttribute(Qt::WA_StyledBackground, false);

        QVBoxLayout* placeholderLayout = new QVBoxLayout(placeholderWidget);
        placeholderLayout->setContentsMargins(24, 24, 24, 24);
        placeholderLayout->setSpacing(8);
        placeholderLayout->addStretch(1);

        QLabel* titleLabel = new QLabel(titleText, placeholderWidget);
        titleLabel->setAlignment(Qt::AlignCenter);
        titleLabel->setStyleSheet(
            QStringLiteral("font-size:16px;font-weight:700;color:%1;")
            .arg(KswordTheme::TextPrimaryHex()));
        placeholderLayout->addWidget(titleLabel, 0);

        QLabel* hintLabel = new QLabel(hintText, placeholderWidget);
        hintLabel->setAlignment(Qt::AlignCenter);
        hintLabel->setWordWrap(true);
        hintLabel->setStyleSheet(
            QStringLiteral("font-size:12px;color:%1;")
            .arg(KswordTheme::TextSecondaryHex()));
        placeholderLayout->addWidget(hintLabel, 0);
        placeholderLayout->addStretch(1);
        return placeholderWidget;
    }

    // collapsePanelStyle 作用：
    // - 为 WMI/ETW 顶部独立折叠面板提供不累积变亮的圆角数据底面；
    // - 返回：可直接应用到折叠面板宿主 QWidget 的样式表。
    QString collapsePanelStyle(const QWidget* panel)
    {
        return QStringLiteral(
            "QWidget[kswordCollapsePanel=\"true\"]{"
            "  background:%1;"
            "  color:%2;"
            "  border:0;"
            "  border-radius:8px;"
            "}"
            "QWidget[kswordCollapseContent=\"true\"]{"
            "  background:transparent;"
            "  background-color:transparent;"
            "  color:%2;"
            "  border:none;"
            "}")
            .arg(ks::ui::UsesTransparentMainSurface(panel) ? QStringLiteral("transparent")
                : ks::ui::UsesMainSurfaceHierarchy(panel)
                ? ks::ui::MainWindowSurfaceColors().content.name() : KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    // collapseHeaderButtonStyle 作用：
    // - 重写折叠头按钮主题，避免继承旧 Collapse/QToolBox 的固定配色；
    // - 返回：可直接应用到 QToolButton 的样式表。
    QString collapseHeaderButtonStyle(const QAbstractButton* button)
    {
        // 纯色主题只接管颜色；保留本页按钮尺寸和业务选中状态。
        return ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Auto, button)
            + QStringLiteral("QToolButton{border-radius:5px;padding:5px 8px;font-weight:600;text-align:left;}");

    }

    // createIndependentCollapseSection 作用：
    // - 构造一个不互斥的折叠段，允许所有段同时收起；
    // - 入参 parent：父控件；titleText：标题；contentWidget：已有内容页；expanded：初始展开状态；
    // - 返回：外层折叠段 QWidget，内部 header/content 均随父对象释放。
    QWidget* createIndependentCollapseSection(
        QWidget* parent,
        const QString& titleText,
        QWidget* contentWidget,
        const bool expanded)
    {
        QWidget* sectionWidget = new QWidget(parent);
        sectionWidget->setProperty("kswordCollapsePanel", QStringLiteral("true"));
        // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
        ks::ui::BindWidgetTheme(sectionWidget, [sectionWidget]()
        {
            const QString style = collapsePanelStyle(sectionWidget);
            if (sectionWidget->styleSheet() != style)
            {
                sectionWidget->setStyleSheet(style);
            }
        });
        sectionWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);

        QVBoxLayout* sectionLayout = new QVBoxLayout(sectionWidget);
        sectionLayout->setContentsMargins(0, 0, 0, 0);
        sectionLayout->setSpacing(0);

        QToolButton* headerButton = new QToolButton(sectionWidget);
        headerButton->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        headerButton->setText(titleText);
        headerButton->setCheckable(true);
        headerButton->setChecked(expanded);
        headerButton->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
        // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
        ks::ui::BindWidgetTheme(headerButton, [headerButton]()
        {
            const QString style = collapseHeaderButtonStyle(headerButton);
            if (headerButton->styleSheet() != style)
            {
                headerButton->setStyleSheet(style);
            }
        });
        headerButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

        QWidget* contentHostWidget = new QWidget(sectionWidget);
        contentHostWidget->setProperty("kswordCollapseContent", QStringLiteral("true"));
        // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
        ks::ui::BindWidgetTheme(contentHostWidget, [contentHostWidget]()
        {
            const QString style = collapsePanelStyle(contentHostWidget);
            if (contentHostWidget->styleSheet() != style)
            {
                contentHostWidget->setStyleSheet(style);
            }
        });
        contentHostWidget->setVisible(expanded);
        contentHostWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);

        QVBoxLayout* contentHostLayout = new QVBoxLayout(contentHostWidget);
        contentHostLayout->setContentsMargins(4, 4, 4, 4);
        contentHostLayout->setSpacing(4);
        contentHostLayout->addWidget(contentWidget);

        sectionLayout->addWidget(headerButton, 0);
        sectionLayout->addWidget(contentHostWidget, 0);

        QObject::connect(headerButton, &QToolButton::toggled, sectionWidget,
            [headerButton, contentHostWidget, sectionWidget](const bool checked) {
                // 每个折叠段只控制自己的内容区，不影响兄弟段展开状态。
                headerButton->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
                contentHostWidget->setVisible(checked);
                sectionWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
                sectionWidget->updateGeometry();
                QWidget* parentWidget = sectionWidget->parentWidget();
                while (parentWidget != nullptr)
                {
                    parentWidget->updateGeometry();
                    parentWidget = parentWidget->parentWidget();
                }
            });

        return sectionWidget;
    }

    void stopActiveKswordTraceSessionsByPrefix(const QStringList& sessionPrefixList)
    {
        constexpr ULONG kQuerySessionCapacity = 96;
        constexpr ULONG kTraceNameChars = 1024;
        constexpr ULONG kLogFileChars = 1024;
        constexpr ULONG kPropertyBufferSize =
            sizeof(EVENT_TRACE_PROPERTIES)
            + (kTraceNameChars + kLogFileChars) * sizeof(wchar_t);

        std::vector<std::vector<unsigned char>> propertyBufferList(
            kQuerySessionCapacity,
            std::vector<unsigned char>(kPropertyBufferSize, 0));
        std::vector<EVENT_TRACE_PROPERTIES*> propertyPointerList(kQuerySessionCapacity, nullptr);

        for (ULONG indexValue = 0; indexValue < kQuerySessionCapacity; ++indexValue)
        {
            auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBufferList[indexValue].data());
            properties->Wnode.BufferSize = kPropertyBufferSize;
            properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            properties->LogFileNameOffset =
                sizeof(EVENT_TRACE_PROPERTIES) + kTraceNameChars * sizeof(wchar_t);
            propertyPointerList[indexValue] = properties;
        }

        ULONG sessionCount = kQuerySessionCapacity;
        const ULONG queryStatus = ::QueryAllTracesW(
            propertyPointerList.data(),
            kQuerySessionCapacity,
            &sessionCount);
        if (queryStatus != ERROR_SUCCESS && queryStatus != ERROR_MORE_DATA)
        {
            return;
        }

        for (ULONG indexValue = 0; indexValue < sessionCount && indexValue < kQuerySessionCapacity; ++indexValue)
        {
            const EVENT_TRACE_PROPERTIES* properties = propertyPointerList[indexValue];
            if (properties == nullptr || properties->LoggerNameOffset == 0)
            {
                continue;
            }

            const wchar_t* loggerNamePointer = reinterpret_cast<const wchar_t*>(
                propertyBufferList[indexValue].data() + properties->LoggerNameOffset);
            const QString loggerNameText = QString::fromWCharArray(loggerNamePointer).trimmed();
            if (loggerNameText.isEmpty())
            {
                continue;
            }

            const bool shouldStop = std::any_of(
                sessionPrefixList.begin(),
                sessionPrefixList.end(),
                [&loggerNameText](const QString& prefixText) {
                    return !prefixText.trimmed().isEmpty()
                        && loggerNameText.startsWith(prefixText, Qt::CaseInsensitive);
                });
            if (!shouldStop)
            {
                continue;
            }

            const std::wstring loggerNameWide = loggerNameText.toStdWString();
            std::vector<unsigned char> stopBuffer(
                sizeof(EVENT_TRACE_PROPERTIES) + (loggerNameWide.size() + 1) * sizeof(wchar_t),
                0);
            auto* stopProperties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(stopBuffer.data());
            stopProperties->Wnode.BufferSize = static_cast<ULONG>(stopBuffer.size());
            stopProperties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            wchar_t* stopLoggerNamePointer = reinterpret_cast<wchar_t*>(
                stopBuffer.data() + stopProperties->LoggerNameOffset);
            ::wcscpy_s(stopLoggerNamePointer, loggerNameWide.size() + 1, loggerNameWide.c_str());
            ::ControlTraceW(0, stopLoggerNamePointer, stopProperties, EVENT_TRACE_CONTROL_STOP);
        }
    }

    // bytesPerSecondToText 作用：
    // - 把字节速率转换为可读文本（B/s、KB/s、MB/s、GB/s）；
    // - 用于图表标题展示实时数值。
    QString bytesPerSecondToText(const double bytesPerSecondValue)
    {
        const double absValue = std::max(0.0, bytesPerSecondValue);
        if (absValue < 1024.0)
        {
            return QStringLiteral("%1 B/s").arg(absValue, 0, 'f', 1);
        }
        if (absValue < 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 KB/s").arg(absValue / 1024.0, 0, 'f', 1);
        }
        if (absValue < 1024.0 * 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 MB/s").arg(absValue / (1024.0 * 1024.0), 0, 'f', 2);
        }
        return QStringLiteral("%1 GB/s").arg(absValue / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
    }

    // fileTimeToUint64 作用：
    // - 把 FILETIME 合并为 64 位整数，便于计算时间差；
    // - 用于 CPU 占用率采样。
    std::uint64_t fileTimeToUint64(const FILETIME& fileTimeValue)
    {
        ULARGE_INTEGER largeIntValue{};
        largeIntValue.LowPart = fileTimeValue.dwLowDateTime;
        largeIntValue.HighPart = fileTimeValue.dwHighDateTime;
        return static_cast<std::uint64_t>(largeIntValue.QuadPart);
    }

    // 线程内 COM 初始化。
    bool initCom(QString* errorOut)
    {
        if (errorOut != nullptr)
        {
            errorOut->clear();
        }

        const HRESULT initResult = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(initResult) && initResult != RPC_E_CHANGED_MODE)
        {
            if (errorOut != nullptr)
            {
                *errorOut = QString("CoInitializeEx失败:0x%1").arg(static_cast<unsigned long>(initResult), 0, 16);
            }
            return false;
        }

        const HRESULT secResult = ::CoInitializeSecurity(
            nullptr,
            -1,
            nullptr,
            nullptr,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr,
            EOAC_NONE,
            nullptr);

        if (FAILED(secResult) && secResult != RPC_E_TOO_LATE)
        {
            if (errorOut != nullptr)
            {
                *errorOut = QString("CoInitializeSecurity失败:0x%1").arg(static_cast<unsigned long>(secResult), 0, 16);
            }
            return false;
        }

        return true;
    }

    // VARIANT 转 QString。
    QString variantToText(const VARIANT& value)
    {
        switch (value.vt)
        {
        case VT_BSTR:
            return value.bstrVal != nullptr ? QString::fromWCharArray(value.bstrVal) : QString();
        case VT_I4:
        case VT_INT:
            return QString::number(value.intVal);
        case VT_UI4:
        case VT_UINT:
            return QString::number(value.uintVal);
        case VT_I8:
            return QString::number(static_cast<qint64>(value.llVal));
        case VT_UI8:
            return QString::number(static_cast<qulonglong>(value.ullVal));
        case VT_BOOL:
            return value.boolVal == VARIANT_TRUE ? QStringLiteral("true") : QStringLiteral("false");
        case VT_NULL:
        case VT_EMPTY:
            return QStringLiteral("<null>");
        default:
            return QString("<vt=%1>").arg(value.vt);
        }
    }

    // 文本匹配辅助：
    // - 支持普通 contains 与正则匹配两种模式；
    // - 支持大小写敏感切换；
    // - pattern 为空时视为“匹配通过”。


    // 连接 ROOT\\CIMV2。
    bool connectWmi(IWbemServices** serviceOut, QString* errorOut)
    {
        if (serviceOut == nullptr)
        {
            return false;
        }
        *serviceOut = nullptr;

        CComPtr<IWbemLocator> locator;
        const HRESULT createResult = ::CoCreateInstance(
            CLSID_WbemLocator,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_IWbemLocator,
            reinterpret_cast<void**>(&locator));

        if (FAILED(createResult) || locator == nullptr)
        {
            if (errorOut != nullptr)
            {
                *errorOut = QString("创建WbemLocator失败:0x%1").arg(static_cast<unsigned long>(createResult), 0, 16);
            }
            return false;
        }

        CComPtr<IWbemServices> service;
        const HRESULT connectResult = locator->ConnectServer(
            _bstr_t(L"ROOT\\CIMV2"),
            nullptr,
            nullptr,
            nullptr,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT,
            nullptr,
            nullptr,
            &service);

        if (FAILED(connectResult) || service == nullptr)
        {
            if (errorOut != nullptr)
            {
                *errorOut = QString("连接ROOT\\CIMV2失败:0x%1").arg(static_cast<unsigned long>(connectResult), 0, 16);
            }
            return false;
        }

        const HRESULT blanketResult = ::CoSetProxyBlanket(
            service,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            nullptr,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr,
            EOAC_NONE);

        if (FAILED(blanketResult))
        {
            if (errorOut != nullptr)
            {
                *errorOut = QString("CoSetProxyBlanket失败:0x%1").arg(static_cast<unsigned long>(blanketResult), 0, 16);
            }
            return false;
        }

        *serviceOut = service.Detach();
        return true;
    }

    // GUID 转文本。
    QString guidToText(const GUID& guidValue)
    {
        wchar_t buffer[64] = {};
        if (::StringFromGUID2(guidValue, buffer, static_cast<int>(std::size(buffer))) <= 0)
        {
            return QStringLiteral("{00000000-0000-0000-0000-000000000000}");
        }
        return QString::fromWCharArray(buffer);
    }

    // 从 "pid/name" 文本里提取 PID。
    bool parsePid(const QString& text, std::uint32_t& pidOut)
    {
        pidOut = 0;
        const QRegularExpression regex(QStringLiteral("(\\d+)"));
        const QRegularExpressionMatch match = regex.match(text);
        if (!match.hasMatch())
        {
            return false;
        }

        bool ok = false;
        const std::uint32_t pid = match.captured(1).toUInt(&ok);
        if (!ok || pid == 0)
        {
            return false;
        }

        pidOut = pid;
        return true;
    }

    // 打开进程详情窗口。
    void openProcessDetail(QWidget* parent, std::uint32_t pid)
    {
        if (pid == 0)
        {
            return;
        }

        ks::process::ProcessRecord record;
        bool ok = ks::process::QueryProcessStaticDetailByPid(pid, record);

        if (!ok)
        {
            std::vector<ks::process::ProcessRecord> list = ks::process::EnumerateProcesses(
                ks::process::ProcessEnumStrategy::Auto);
            const auto foundIt = std::find_if(
                list.begin(),
                list.end(),
                [pid](const ks::process::ProcessRecord& item) {
                    return item.pid == pid;
                });
            if (foundIt != list.end())
            {
                record = *foundIt;
                ok = true;
            }
        }

        if (!ok)
        {
            QMessageBox::warning(parent, QStringLiteral("进程详情"), QStringLiteral("未找到 PID=%1").arg(pid));
            return;
        }

        ProcessDetailWindow* window = new ProcessDetailWindow(record, nullptr);
        window->setAttribute(Qt::WA_DeleteOnClose, true);
        window->show();
        window->raise();
        window->activateWindow();
    }

    // currentSystemTime100ns：
    // - 作用：把当前系统时间读取为 FILETIME 兼容的 100ns 时间戳；
    // - 调用：ETW 监听开始/停止、时间轴实时右边界与兜底时间戳复用；
    // - 返回：自 1601-01-01 UTC 起算的 100ns 单位整数。
    std::uint64_t currentSystemTime100ns()
    {
        FILETIME fileTime{};
        ::GetSystemTimeAsFileTime(&fileTime);

        ULARGE_INTEGER value{};
        value.LowPart = fileTime.dwLowDateTime;
        value.HighPart = fileTime.dwHighDateTime;
        return static_cast<std::uint64_t>(value.QuadPart);
    }

    // 当前时间转 100ns 文本。
    QString now100nsText()
    {
        return QString::number(static_cast<qulonglong>(currentSystemTime100ns()));
    }

    // 文本 GUID 转结构 GUID：支持 "{...}" 或 "..." 两种输入。
    bool parseGuidText(const QString& text, GUID& guidOut)
    {
        QString normalized = text.trimmed();
        if (normalized.isEmpty())
        {
            return false;
        }
        if (!normalized.startsWith('{'))
        {
            normalized = QStringLiteral("{%1}").arg(normalized);
        }

        const std::wstring guidTextWide = normalized.toStdWString();
        HRESULT hr = ::CLSIDFromString(
            const_cast<LPOLESTR>(guidTextWide.c_str()),
            &guidOut);
        return SUCCEEDED(hr);
    }

    // ETW 级别与关键字掩码的读取已移到 EtwCaptureParameterPanel（命名级别 + 64 位位编辑器）。

    using EtwFilterFieldId = MonitorDock::EtwFilterFieldId;
    using EtwFilterFieldType = MonitorDock::EtwFilterFieldType;
    using EtwStringMatchMode = MonitorDock::EtwStringMatchMode;
    using EtwFilterStage = MonitorDock::EtwFilterStage;

    struct EtwFilterFieldDescriptor
    {
        EtwFilterFieldId fieldId = EtwFilterFieldId::ProviderName;
        const char* key = "";
        const char* label = "";
        const char* placeholder = "";
        EtwFilterFieldType fieldType = EtwFilterFieldType::Text;
        bool requiresDecodedPayload = false;
    };

    constexpr const char* kEtwFilterConfigRelativePath = "config/etw_filter.cfg";
    constexpr const char* kEtwFilterJsonVersionKey = "version";
    constexpr const char* kEtwFilterJsonPreGroupsKey = "pre_groups";
    constexpr const char* kEtwFilterJsonPostGroupsKey = "post_groups";
    constexpr const char* kEtwFilterJsonEnabledKey = "enabled";
    constexpr const char* kEtwFilterJsonStringModeKey = "string_mode";
    constexpr const char* kEtwFilterJsonCaseSensitiveKey = "case_sensitive";
    constexpr const char* kEtwFilterJsonInvertKey = "invert";
    constexpr const char* kEtwFilterJsonDetailVisibleOnlyKey = "detail_visible_only";
    constexpr const char* kEtwFilterJsonDetailAllFieldsKey = "detail_all_fields";
    constexpr const char* kEtwFilterJsonFieldsKey = "fields";
    constexpr const char* kEtwFilterJsonFieldKey = "key";
    constexpr const char* kEtwFilterJsonFieldValue = "value";
    constexpr const char* kEtwFilterJsonProviderCategoriesKey = "provider_categories";
    constexpr const char* kEtwFilterJsonSimplePreKey = "simple_pre";
    constexpr const char* kEtwFilterJsonSimplePostKey = "simple_post";
    constexpr const char* kEtwFilterJsonSimplePidKey = "pid";
    constexpr const char* kEtwFilterJsonSimpleProcessNameKey = "process_name";
    constexpr const char* kEtwFilterJsonSimpleFilePathKey = "file_path";
    constexpr const char* kEtwFilterJsonSimpleEventIdKey = "event_id";
    constexpr const char* kEtwFilterJsonSimpleEventNameKey = "event_name";
    constexpr const char* kEtwFilterJsonSimpleRegistryPathKey = "registry_path";
    constexpr const char* kEtwFilterJsonSimpleNetworkAddressKey = "network_address";
    constexpr const char* kEtwFilterJsonSimpleNetworkPortKey = "network_port";
    constexpr const char* kEtwFilterJsonSimpleStatusKey = "status";
    constexpr const char* kEtwFilterJsonSimpleCustomProviderKey = "custom_provider";
    constexpr const char* kEtwFilterJsonSimpleCustomActionKey = "custom_action";
    constexpr const char* kEtwFilterJsonSimpleProvidersKey = "providers";
    constexpr const char* kEtwFilterJsonSimpleActionsKey = "actions";

    struct EtwPresetProviderDescriptor
    {
        QString categoryText;
        QString providerNameText;
        ULONG legacyKernelEnableFlags = 0;
        bool enabledByDefault = false;
    };

    constexpr GUID kKswordEtwKernelSessionGuid =
        { 0x0c3225e0, 0x7f4b, 0x4c2a, { 0x96, 0xae, 0x18, 0x23, 0x47, 0x42, 0xe6, 0xca } };
    constexpr GUID kWindowsKernelTraceProviderGuid =
        { 0x9e814aad, 0x3204, 0x11d2, { 0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39 } };

    const std::vector<EtwPresetProviderDescriptor>& etwPresetProviderDescriptorList()
    {
        static const std::vector<EtwPresetProviderDescriptor> kProviderList{
            { QStringLiteral("进程线程"), QStringLiteral("Microsoft-Windows-Kernel-Process") },
            { QStringLiteral("进程线程"), QStringLiteral("Microsoft-Windows-Kernel-Thread"), EVENT_TRACE_FLAG_THREAD },
            { QStringLiteral("进程线程"), QStringLiteral("Microsoft-Windows-Kernel-Image"), EVENT_TRACE_FLAG_IMAGE_LOAD },
            { QStringLiteral("进程线程"), QStringLiteral("Kernel-Process"), EVENT_TRACE_FLAG_PROCESS, false },
            { QStringLiteral("进程线程"), QStringLiteral("Kernel-ProcessCounters"), EVENT_TRACE_FLAG_PROCESS_COUNTERS, false },
            { QStringLiteral("进程线程"), QStringLiteral("Kernel-CSwitch"), EVENT_TRACE_FLAG_CSWITCH, false },
            { QStringLiteral("进程线程"), QStringLiteral("Kernel-Dispatcher"), EVENT_TRACE_FLAG_DISPATCHER, false },
            { QStringLiteral("进程线程"), QStringLiteral("Kernel-Job"), EVENT_TRACE_FLAG_JOB, false },
            { QStringLiteral("安全审计"), QStringLiteral("Kernel-DebugEvents"), EVENT_TRACE_FLAG_DEBUG_EVENTS, false },
            { QStringLiteral("安全审计"), QStringLiteral("Kernel-DbgPrint"), EVENT_TRACE_FLAG_DBGPRINT, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-DiskIO"), EVENT_TRACE_FLAG_DISK_IO, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-DiskFileIO"), EVENT_TRACE_FLAG_DISK_FILE_IO, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-DiskIOInit"), EVENT_TRACE_FLAG_DISK_IO_INIT, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-FileIO"), EVENT_TRACE_FLAG_FILE_IO, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-FileIOInit"), EVENT_TRACE_FLAG_FILE_IO_INIT, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-Registry"), EVENT_TRACE_FLAG_REGISTRY, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-SplitIO"), EVENT_TRACE_FLAG_SPLIT_IO, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Kernel-Driver"), EVENT_TRACE_FLAG_DRIVER, false },
            { QStringLiteral("网络通信"), QStringLiteral("Kernel-TCPIP"), EVENT_TRACE_FLAG_NETWORK_TCPIP, false },
            { QStringLiteral("网络通信"), QStringLiteral("Kernel-ALPC"), EVENT_TRACE_FLAG_ALPC, false },
            { QStringLiteral("内存"), QStringLiteral("Kernel-PageFault"), EVENT_TRACE_FLAG_MEMORY_PAGE_FAULTS, false },
            { QStringLiteral("内存"), QStringLiteral("Kernel-HardFault"), EVENT_TRACE_FLAG_MEMORY_HARD_FAULTS, false },
            { QStringLiteral("内存"), QStringLiteral("Kernel-VirtualAlloc"), EVENT_TRACE_FLAG_VIRTUAL_ALLOC, false },
            { QStringLiteral("内存"), QStringLiteral("Kernel-VAMap"), EVENT_TRACE_FLAG_VAMAP, false },
            { QStringLiteral("性能分析"), QStringLiteral("Kernel-Profile"), EVENT_TRACE_FLAG_PROFILE, false },
            { QStringLiteral("性能分析"), QStringLiteral("Kernel-DPC"), EVENT_TRACE_FLAG_DPC, false },
            { QStringLiteral("性能分析"), QStringLiteral("Kernel-Interrupt"), EVENT_TRACE_FLAG_INTERRUPT, false },
            { QStringLiteral("性能分析"), QStringLiteral("Kernel-SystemCall"), EVENT_TRACE_FLAG_SYSTEMCALL, false },
            { QStringLiteral("文件注册表"), QStringLiteral("Microsoft-Windows-Kernel-File") },
            { QStringLiteral("文件注册表"), QStringLiteral("Microsoft-Windows-Kernel-Registry") },
            { QStringLiteral("网络通信"), QStringLiteral("Microsoft-Windows-TCPIP") },
            { QStringLiteral("网络通信"), QStringLiteral("Microsoft-Windows-DNS-Client") },
            { QStringLiteral("网络通信"), QStringLiteral("Microsoft-Windows-Winsock-AFD") },
            { QStringLiteral("安全审计"), QStringLiteral("Microsoft-Windows-Security-Auditing") },
            { QStringLiteral("安全审计"), QStringLiteral("Microsoft-Windows-Windows Defender") },
            { QStringLiteral("脚本管理"), QStringLiteral("Microsoft-Windows-PowerShell") },
            { QStringLiteral("脚本管理"), QStringLiteral("Microsoft-Windows-WMI-Activity") },
            { QStringLiteral("脚本管理"), QStringLiteral("Microsoft-Windows-TaskScheduler") }
        };
        return kProviderList;
    }

    const EtwPresetProviderDescriptor* findEtwPresetProviderDescriptor(const QString& providerNameText)
    {
        const std::vector<EtwPresetProviderDescriptor>& descriptorList = etwPresetProviderDescriptorList();
        const auto found = std::find_if(
            descriptorList.cbegin(),
            descriptorList.cend(),
            [&providerNameText](const EtwPresetProviderDescriptor& descriptor) {
                return descriptor.providerNameText.compare(providerNameText, Qt::CaseInsensitive) == 0;
            });
        return found == descriptorList.cend() ? nullptr : &*found;
    }

    const QStringList& etwSimpleActionList()
    {
        static const QStringList kActionList{
            QStringLiteral("创建/启动"),
            QStringLiteral("打开"),
            QStringLiteral("关闭"),
            QStringLiteral("读取/查询"),
            QStringLiteral("写入/设置"),
            QStringLiteral("删除"),
            QStringLiteral("重命名"),
            QStringLiteral("连接"),
            QStringLiteral("发送"),
            QStringLiteral("接收"),
            QStringLiteral("开始"), QStringLiteral("结束"), QStringLiteral("加载"), QStringLiteral("卸载"),
            QStringLiteral("枚举开始"), QStringLiteral("枚举结束"), QStringLiteral("枚举"),
            QStringLiteral("断开连接"), QStringLiteral("刷新"), QStringLiteral("重置"), QStringLiteral("完成"),
            QStringLiteral("创建/打开"), QStringLiteral("设置删除标记"), QStringLiteral("记录文件名"), QStringLiteral("移除文件名记录")
        };
        return kActionList;
    }

    QString etwFilterStageText(const EtwFilterStage stage)
    {
        return stage == EtwFilterStage::Pre
            ? QStringLiteral("前置筛选")
            : QStringLiteral("后置筛选");
    }

    QStringList etwFilterProviderCategoryList()
    {
        return QStringList{
            QStringLiteral("进程线程"),
            QStringLiteral("文件注册表"),
            QStringLiteral("网络通信"),
            QStringLiteral("安全审计"),
            QStringLiteral("脚本管理"),
            QStringLiteral("内存"),
            QStringLiteral("性能分析"),
            QStringLiteral("自定义/其他")
        };
    }

    QString etwInferProviderCategory(const QString& providerNameText)
    {
        if (const auto* preset = findEtwPresetProviderDescriptor(providerNameText.trimmed()))
            return preset->categoryText;
        const QString lower = providerNameText.toLower();
        if (lower.contains(QStringLiteral("kernel-process"))
            || lower.contains(QStringLiteral("kernel-thread"))
            || lower.contains(QStringLiteral("kernel-image")))
        {
            return QStringLiteral("进程线程");
        }
        if (lower.contains(QStringLiteral("kernel-file"))
            || lower.contains(QStringLiteral("kernel-registry"))
            || lower.contains(QStringLiteral("kernel-disk"))
            || lower.contains(QStringLiteral("kernel-fileio"))
            || lower.contains(QStringLiteral("kernel-splitio"))
            || lower.contains(QStringLiteral("kernel-driver")))
        {
            return QStringLiteral("文件注册表");
        }
        if (lower.contains(QStringLiteral("tcpip"))
            || lower.contains(QStringLiteral("dns-client"))
            || lower.contains(QStringLiteral("winsock-afd"))
            || lower.contains(QStringLiteral("kernel-tcpip"))
            || lower.contains(QStringLiteral("kernel-udpip"))
            || lower.contains(QStringLiteral("kernel-alpc")))
        {
            return QStringLiteral("网络通信");
        }
        if (lower.contains(QStringLiteral("kernel-pagefault"))
            || lower.contains(QStringLiteral("kernel-hardfault"))
            || lower.contains(QStringLiteral("kernel-virtualalloc"))
            || lower.contains(QStringLiteral("kernel-vamap")))
        {
            return QStringLiteral("内存");
        }
        if (lower.contains(QStringLiteral("kernel-cswitch"))
            || lower.contains(QStringLiteral("kernel-dispatcher"))
            || lower.contains(QStringLiteral("kernel-job"))
            || lower.contains(QStringLiteral("kernel-dpc"))
            || lower.contains(QStringLiteral("kernel-interrupt"))
            || lower.contains(QStringLiteral("kernel-systemcall"))
            || lower.contains(QStringLiteral("kernel-profile"))
            || lower == QStringLiteral("perfinfo"))
        {
            return QStringLiteral("性能分析");
        }
        if (lower.contains(QStringLiteral("security-auditing"))
            || lower.contains(QStringLiteral("defender"))
            || lower.contains(QStringLiteral("kernel-debugevents"))
            || lower.contains(QStringLiteral("kernel-dbgprint")))
        {
            return QStringLiteral("安全审计");
        }
        if (lower.contains(QStringLiteral("powershell"))
            || lower.contains(QStringLiteral("wmi-activity"))
            || lower.contains(QStringLiteral("taskscheduler")))
        {
            return QStringLiteral("脚本管理");
        }
        return QStringLiteral("自定义/其他");
    }

    // etwTimelineTypeFromCapturedRow：
    // - 作用：把 ETW 捕获行归一化为时间轴控件已支持的颜色/泳道类型；
    // - 处理：优先按 Provider 名细分进程、线程、镜像等事件，再用语义资源类型兜底；
    // - 返回：时间轴点的 typeText，未知时返回“其他”。
    QString etwTimelineTypeFromCapturedRow(const MonitorDock::EtwCapturedEventRow& rowData)
    {
        const QString providerNameText = rowData.providerName.trimmed();
        // Kernel-Process 清单还包含 Thread/Image 事件，不能让 Provider 名覆盖已解码类别。
        if (rowData.resourceTypeText == QStringLiteral("映像")) return QStringLiteral("镜像");
        if (providerNameText.compare(QStringLiteral("Microsoft-Windows-Kernel-Process"), Qt::CaseInsensitive) == 0
            && rowData.eventName.startsWith(QStringLiteral("Thread"), Qt::CaseInsensitive)) return QStringLiteral("线程");
        if (providerNameText == QStringLiteral("Kernel-CSwitch") || providerNameText == QStringLiteral("Kernel-Dispatcher"))
            return QStringLiteral("线程");
        if (providerNameText.contains(QStringLiteral("Kernel-Process"), Qt::CaseInsensitive))
        {
            return QStringLiteral("进程");
        }
        if (providerNameText.contains(QStringLiteral("Kernel-Thread"), Qt::CaseInsensitive))
        {
            return QStringLiteral("线程");
        }
        if (providerNameText.contains(QStringLiteral("Kernel-Image"), Qt::CaseInsensitive))
        {
            return QStringLiteral("镜像");
        }
        if (providerNameText.contains(QStringLiteral("Kernel-File"), Qt::CaseInsensitive)
            || rowData.resourceTypeText.compare(QStringLiteral("文件"), Qt::CaseInsensitive) == 0)
        {
            return QStringLiteral("文件");
        }
        if (providerNameText.contains(QStringLiteral("Kernel-Registry"), Qt::CaseInsensitive)
            || rowData.resourceTypeText.compare(QStringLiteral("注册表"), Qt::CaseInsensitive) == 0)
        {
            return QStringLiteral("注册表");
        }
        if (providerNameText.contains(QStringLiteral("DNS-Client"), Qt::CaseInsensitive))
        {
            return QStringLiteral("DNS");
        }
        if (providerNameText.contains(QStringLiteral("TCPIP"), Qt::CaseInsensitive)
            || providerNameText.contains(QStringLiteral("AFD"), Qt::CaseInsensitive)
            || providerNameText.contains(QStringLiteral("Winsock"), Qt::CaseInsensitive)
            || rowData.resourceTypeText.compare(QStringLiteral("网络"), Qt::CaseInsensitive) == 0)
        {
            return QStringLiteral("网络");
        }
        if (providerNameText.contains(QStringLiteral("PowerShell"), Qt::CaseInsensitive))
        {
            return QStringLiteral("PowerShell");
        }
        if (providerNameText.contains(QStringLiteral("WMI-Activity"), Qt::CaseInsensitive))
        {
            return QStringLiteral("WMI");
        }
        if (providerNameText.contains(QStringLiteral("TaskScheduler"), Qt::CaseInsensitive))
        {
            return QStringLiteral("计划任务");
        }
        if (providerNameText.contains(QStringLiteral("Security-Auditing"), Qt::CaseInsensitive))
        {
            return QStringLiteral("安全审计");
        }
        if (providerNameText.contains(QStringLiteral("Defender"), Qt::CaseInsensitive))
        {
            return QStringLiteral("Defender");
        }
        if (rowData.providerCategory.compare(QStringLiteral("进程线程"), Qt::CaseInsensitive) == 0
            || rowData.resourceTypeText.compare(QStringLiteral("进程线程"), Qt::CaseInsensitive) == 0)
        {
            return QStringLiteral("进程");
        }
        return QStringLiteral("其他");
    }

    const std::vector<EtwFilterFieldDescriptor>& etwFilterFieldDescriptorList()
    {
        static const std::vector<EtwFilterFieldDescriptor> kFieldList{
            { EtwFilterFieldId::ProviderName, "provider_name", "ProviderName", "Provider 名（支持多值）", EtwFilterFieldType::Text, false },
            { EtwFilterFieldId::ProviderGuid, "provider_guid", "ProviderGuid", "Provider GUID（支持多值）", EtwFilterFieldType::Text, false },
            { EtwFilterFieldId::ProviderCategory, "provider_category", "ProviderCategory", "Provider 分类（支持多值）", EtwFilterFieldType::Text, false },
            { EtwFilterFieldId::EventId, "event_id", "EventId", "事件ID（单值/区间）", EtwFilterFieldType::Number, false },
            { EtwFilterFieldId::EventName, "event_name", "EventName", "事件名（支持多值）", EtwFilterFieldType::Text, false },
            { EtwFilterFieldId::Task, "task", "Task", "Task（数字区间或名称）", EtwFilterFieldType::NumberOrText, false },
            { EtwFilterFieldId::Opcode, "opcode", "Opcode", "Opcode（数字区间或名称）", EtwFilterFieldType::NumberOrText, false },
            { EtwFilterFieldId::Level, "level", "Level", "Level（数字区间或等级名）", EtwFilterFieldType::NumberOrText, false },
            { EtwFilterFieldId::KeywordMask, "keyword_mask", "KeywordMask", "KeywordMask（十六进制/区间）", EtwFilterFieldType::Number, false },
            { EtwFilterFieldId::HeaderPid, "header_pid", "HeaderPID", "发起PID（单值/区间）", EtwFilterFieldType::Number, false },
            { EtwFilterFieldId::HeaderTid, "header_tid", "HeaderTID", "发起TID（单值/区间）", EtwFilterFieldType::Number, false },
            { EtwFilterFieldId::ActivityId, "activity_id", "ActivityId", "ActivityId（支持多值）", EtwFilterFieldType::Text, false },
            { EtwFilterFieldId::TimestampRange, "timestamp", "TimeRange100ns", "100ns 时间戳（单值/区间）", EtwFilterFieldType::TimeRange, false },
            { EtwFilterFieldId::ResourceType, "resource_type", "resourceType", "语义资源类型", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Action, "action", "action", "语义动作", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Target, "target", "target", "语义目标", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Status, "status", "status", "语义状态", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::DetailKeyword, "detail_keyword", "DetailKeyword", "Detail 关键字", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::TargetPid, "target_pid", "TargetPID", "目标PID（ProcessId/TargetProcessId）", EtwFilterFieldType::Number, true },
            { EtwFilterFieldId::ParentPid, "parent_pid", "ParentPID", "父PID（ParentProcessId/PPID）", EtwFilterFieldType::Number, true },
            { EtwFilterFieldId::TargetTid, "target_tid", "TargetTID", "目标TID（ThreadId/TargetThreadId）", EtwFilterFieldType::Number, true },
            { EtwFilterFieldId::ProcessName, "process_name", "ProcessName", "进程名", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::ImagePath, "image_path", "ImagePath", "映像路径", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::CommandLine, "command_line", "CommandLine", "命令行", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FilePath, "file_path", "FilePath", "文件路径", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FileOldPath, "file_old_path", "OldPath", "旧路径", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FileNewPath, "file_new_path", "NewPath", "新路径", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FileOperation, "file_operation", "FileOperation", "文件操作类型", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FileStatusCode, "file_status_code", "FileStatusCode", "文件状态码", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::FileAccessMask, "file_access_mask", "FileAccessMask", "文件访问掩码", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::RegistryKeyPath, "registry_key_path", "RegistryKeyPath", "KeyPath", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::RegistryValueName, "registry_value_name", "RegistryValueName", "ValueName", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::RegistryHive, "registry_hive", "RegistryHive", "Hive", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::RegistryOperation, "registry_operation", "RegistryOperation", "注册表操作类型", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::RegistryStatus, "registry_status", "RegistryStatus", "注册表状态码", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::SourceIp, "source_ip", "SourceIP", "源IP（单值/CIDR/范围）", EtwFilterFieldType::Ip, true },
            { EtwFilterFieldId::SourcePort, "source_port", "SourcePort", "源端口（单值/范围）", EtwFilterFieldType::Port, true },
            { EtwFilterFieldId::DestinationIp, "destination_ip", "DestinationIP", "目的IP（单值/CIDR/范围）", EtwFilterFieldType::Ip, true },
            { EtwFilterFieldId::DestinationPort, "destination_port", "DestinationPort", "目的端口（单值/范围）", EtwFilterFieldType::Port, true },
            { EtwFilterFieldId::Protocol, "protocol", "Protocol", "协议", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Direction, "direction", "Direction", "方向", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Domain, "domain", "Domain", "域名", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::Host, "host", "Host", "主机名", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::AuditResult, "audit_result", "AuditResult", "审计结果", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::UserText, "user", "User", "用户", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::SidText, "sid", "SID", "SID", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::SecurityPid, "security_pid", "SecurityPID", "安全相关PID（单值/范围）", EtwFilterFieldType::Number, true },
            { EtwFilterFieldId::SecurityTid, "security_tid", "SecurityTID", "安全相关TID（单值/范围）", EtwFilterFieldType::Number, true },
            { EtwFilterFieldId::SecurityLevel, "security_level", "SecurityLevel", "安全事件等级", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::ScriptHostProcess, "script_host", "ScriptHostProcess", "脚本宿主进程", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::ScriptKeyword, "script_keyword", "ScriptKeyword", "脚本关键字", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::ScriptTaskName, "script_task", "ScriptTaskName", "任务名", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::WmiClassName, "wmi_class", "WMIClassName", "WMI 类名", EtwFilterFieldType::Text, true },
            { EtwFilterFieldId::WmiNamespace, "wmi_namespace", "WMINamespace", "WMI 命名空间", EtwFilterFieldType::Text, true }
        };
        return kFieldList;
    }

    const EtwFilterFieldDescriptor* findEtwFilterFieldDescriptorById(const EtwFilterFieldId fieldId)
    {
        const std::vector<EtwFilterFieldDescriptor>& fieldList = etwFilterFieldDescriptorList();
        const auto found = std::find_if(
            fieldList.begin(),
            fieldList.end(),
            [fieldId](const EtwFilterFieldDescriptor& descriptor) {
                return descriptor.fieldId == fieldId;
            });
        return found == fieldList.end() ? nullptr : &(*found);
    }

    const EtwFilterFieldDescriptor* findEtwFilterFieldDescriptorByKey(const QString& keyText)
    {
        const QString normalizedKey = keyText.trimmed().toLower();
        if (normalizedKey.isEmpty())
        {
            return nullptr;
        }

        const std::vector<EtwFilterFieldDescriptor>& fieldList = etwFilterFieldDescriptorList();
        const auto found = std::find_if(
            fieldList.begin(),
            fieldList.end(),
            [&normalizedKey](const EtwFilterFieldDescriptor& descriptor) {
                return QString::fromLatin1(descriptor.key).compare(normalizedKey, Qt::CaseInsensitive) == 0;
            });
        return found == fieldList.end() ? nullptr : &(*found);
    }

    QStringList splitEtwFilterTokens(const QString& inputText)
    {
        static const QRegularExpression separatorRegex(QStringLiteral("[,;\\s]+"));
        return inputText.split(separatorRegex, Qt::SkipEmptyParts);
    }

    bool tryParseUInt64Text(const QString& text, std::uint64_t& valueOut)
    {
        QString trimmed = text.trimmed();
        if (trimmed.isEmpty())
        {
            return false;
        }

        bool parseOk = false;
        std::uint64_t parsedValue = 0;
        if (trimmed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            parsedValue = trimmed.mid(2).toULongLong(&parseOk, 16);
        }
        else
        {
            parsedValue = trimmed.toULongLong(&parseOk, 10);
            if (!parseOk)
            {
                parsedValue = trimmed.toULongLong(&parseOk, 16);
            }
        }
        if (!parseOk)
        {
            return false;
        }
        valueOut = parsedValue;
        return true;
    }

    bool tryParseUInt64RangeToken(
        const QString& tokenText,
        MonitorDock::EtwFilterNumericRange& rangeOut)
    {
        const QString trimmed = tokenText.trimmed();
        if (trimmed.isEmpty())
        {
            return false;
        }

        const int dashIndex = trimmed.indexOf('-');
        if (dashIndex > 0)
        {
            const QString beginText = trimmed.left(dashIndex).trimmed();
            const QString endText = trimmed.mid(dashIndex + 1).trimmed();
            std::uint64_t beginValue = 0;
            std::uint64_t endValue = 0;
            if (!tryParseUInt64Text(beginText, beginValue) || !tryParseUInt64Text(endText, endValue))
            {
                return false;
            }
            rangeOut.minValue = std::min(beginValue, endValue);
            rangeOut.maxValue = std::max(beginValue, endValue);
            return true;
        }

        std::uint64_t singleValue = 0;
        if (!tryParseUInt64Text(trimmed, singleValue))
        {
            return false;
        }
        rangeOut.minValue = singleValue;
        rangeOut.maxValue = singleValue;
        return true;
    }

    bool tryParsePortRangeToken(
        const QString& tokenText,
        MonitorDock::EtwFilterPortRange& rangeOut)
    {
        MonitorDock::EtwFilterNumericRange numericRange;
        if (!tryParseUInt64RangeToken(tokenText, numericRange))
        {
            return false;
        }
        if (numericRange.minValue > 65535ULL || numericRange.maxValue > 65535ULL)
        {
            return false;
        }
        rangeOut.minValue = static_cast<std::uint16_t>(numericRange.minValue);
        rangeOut.maxValue = static_cast<std::uint16_t>(numericRange.maxValue);
        return true;
    }

    bool tryParseIpv4Text(const QString& text, std::uint32_t& valueOut)
    {
        const QString trimmed = text.trimmed();
        const QStringList partList = trimmed.split('.', Qt::KeepEmptyParts);
        if (partList.size() != 4)
        {
            return false;
        }

        std::uint32_t value = 0;
        for (const QString& partText : partList)
        {
            bool parseOk = false;
            const int partValue = partText.toInt(&parseOk, 10);
            if (!parseOk || partValue < 0 || partValue > 255)
            {
                return false;
            }
            value = (value << 8) | static_cast<std::uint32_t>(partValue);
        }

        valueOut = value;
        return true;
    }

    bool tryParseIpv4RangeToken(
        const QString& tokenText,
        MonitorDock::EtwFilterIpRange& rangeOut)
    {
        const QString trimmed = tokenText.trimmed();
        if (trimmed.isEmpty())
        {
            return false;
        }

        const int slashIndex = trimmed.indexOf('/');
        if (slashIndex > 0)
        {
            const QString ipText = trimmed.left(slashIndex).trimmed();
            const QString maskText = trimmed.mid(slashIndex + 1).trimmed();
            std::uint32_t baseIp = 0;
            if (!tryParseIpv4Text(ipText, baseIp))
            {
                return false;
            }

            bool parseOk = false;
            const int prefixLength = maskText.toInt(&parseOk, 10);
            if (!parseOk || prefixLength < 0 || prefixLength > 32)
            {
                return false;
            }

            const std::uint32_t mask = prefixLength == 0
                ? 0U
                : (prefixLength == 32 ? 0xFFFFFFFFU : (0xFFFFFFFFU << (32 - prefixLength)));
            const std::uint32_t network = baseIp & mask;
            const std::uint32_t broadcast = network | (~mask);
            rangeOut.minValue = std::min(network, broadcast);
            rangeOut.maxValue = std::max(network, broadcast);
            return true;
        }

        const int dashIndex = trimmed.indexOf('-');
        if (dashIndex > 0)
        {
            const QString beginText = trimmed.left(dashIndex).trimmed();
            const QString endText = trimmed.mid(dashIndex + 1).trimmed();
            std::uint32_t beginIp = 0;
            std::uint32_t endIp = 0;
            if (!tryParseIpv4Text(beginText, beginIp) || !tryParseIpv4Text(endText, endIp))
            {
                return false;
            }
            rangeOut.minValue = std::min(beginIp, endIp);
            rangeOut.maxValue = std::max(beginIp, endIp);
            return true;
        }

        std::uint32_t singleIp = 0;
        if (!tryParseIpv4Text(trimmed, singleIp))
        {
            return false;
        }
        rangeOut.minValue = singleIp;
        rangeOut.maxValue = singleIp;
        return true;
    }

    QString etwFilterRegexPatternFromToken(const QString& tokenText, const EtwStringMatchMode mode)
    {
        const QString escapedText = QRegularExpression::escape(tokenText);
        switch (mode)
        {
        case EtwStringMatchMode::Exact:
            return QStringLiteral("^%1$").arg(escapedText);
        case EtwStringMatchMode::Contains:
            return escapedText;
        case EtwStringMatchMode::Prefix:
            return QStringLiteral("^%1").arg(escapedText);
        case EtwStringMatchMode::Suffix:
            return QStringLiteral("%1$").arg(escapedText);
        case EtwStringMatchMode::Regex:
        default:
            return tokenText;
        }
    }

    QString etwFilterStringModeToText(const EtwStringMatchMode mode)
    {
        switch (mode)
        {
        case EtwStringMatchMode::Exact: return QStringLiteral("exact");
        case EtwStringMatchMode::Contains: return QStringLiteral("contains");
        case EtwStringMatchMode::Prefix: return QStringLiteral("prefix");
        case EtwStringMatchMode::Suffix: return QStringLiteral("suffix");
        case EtwStringMatchMode::Regex:
        default:
            return QStringLiteral("regex");
        }
    }

    EtwStringMatchMode etwFilterStringModeFromText(const QString& modeText)
    {
        const QString normalized = modeText.trimmed().toLower();
        if (normalized == QStringLiteral("exact"))
        {
            return EtwStringMatchMode::Exact;
        }
        if (normalized == QStringLiteral("contains"))
        {
            return EtwStringMatchMode::Contains;
        }
        if (normalized == QStringLiteral("prefix"))
        {
            return EtwStringMatchMode::Prefix;
        }
        if (normalized == QStringLiteral("suffix"))
        {
            return EtwStringMatchMode::Suffix;
        }
        return EtwStringMatchMode::Regex;
    }

    QString etwFilterLevelTextFromValue(const int levelValue)
    {
        switch (levelValue)
        {
        case 1: return QStringLiteral("Critical");
        case 2: return QStringLiteral("Error");
        case 3: return QStringLiteral("Warning");
        case 4: return QStringLiteral("Information");
        case 5: return QStringLiteral("Verbose");
        default: return QStringLiteral("Level_%1").arg(levelValue);
        }
    }

    bool etwRegexAnyMatch(
        const QString& valueText,
        const std::vector<QRegularExpression>& regexList)
    {
        if (regexList.empty())
        {
            return true;
        }
        for (const QRegularExpression& regex : regexList)
        {
            if (regex.isValid() && regex.match(valueText).hasMatch())
            {
                return true;
            }
        }
        return false;
    }

    bool etwNumericInRanges(
        const std::uint64_t value,
        const std::vector<MonitorDock::EtwFilterNumericRange>& rangeList)
    {
        if (rangeList.empty())
        {
            return true;
        }
        return std::any_of(
            rangeList.begin(),
            rangeList.end(),
            [value](const MonitorDock::EtwFilterNumericRange& rangeValue) {
                return value >= rangeValue.minValue && value <= rangeValue.maxValue;
            });
    }

    bool etwIpInRanges(
        const std::uint32_t value,
        const std::vector<MonitorDock::EtwFilterIpRange>& rangeList)
    {
        if (rangeList.empty())
        {
            return true;
        }
        return std::any_of(
            rangeList.begin(),
            rangeList.end(),
            [value](const MonitorDock::EtwFilterIpRange& rangeValue) {
                return value >= rangeValue.minValue && value <= rangeValue.maxValue;
            });
    }

    bool etwPortInRanges(
        const std::uint16_t value,
        const std::vector<MonitorDock::EtwFilterPortRange>& rangeList)
    {
        if (rangeList.empty())
        {
            return true;
        }
        return std::any_of(
            rangeList.begin(),
            rangeList.end(),
            [value](const MonitorDock::EtwFilterPortRange& rangeValue) {
                return value >= rangeValue.minValue && value <= rangeValue.maxValue;
            });
    }

    QString etwSingleLineOrEmpty(const QString& valueText)
    {
        QString normalizedText = valueText;
        normalizedText.replace(QChar(u'\r'), QChar(u' '));
        normalizedText.replace(QChar(u'\n'), QChar(u' '));
        return normalizedText.simplified();
    }

    QString etwFieldTextValue(
        const MonitorDock::EtwCapturedEventRow& rowData,
        const MonitorDock::EtwFilterFieldId fieldId,
        const bool detailVisibleOnly,
        const bool detailAllFields)
    {
        switch (fieldId)
        {
        case MonitorDock::EtwFilterFieldId::ProviderName: return rowData.providerName;
        case MonitorDock::EtwFilterFieldId::ProviderGuid: return rowData.providerGuid;
        case MonitorDock::EtwFilterFieldId::ProviderCategory: return rowData.providerCategory;
        case MonitorDock::EtwFilterFieldId::EventName: return rowData.eventName;
        case MonitorDock::EtwFilterFieldId::Task:
            return rowData.taskName.trimmed().isEmpty()
                ? QString::number(rowData.task)
                : QStringLiteral("%1 (%2)").arg(rowData.taskName, QString::number(rowData.task));
        case MonitorDock::EtwFilterFieldId::Opcode:
            return rowData.opcodeName.trimmed().isEmpty()
                ? QString::number(rowData.opcode)
                : QStringLiteral("%1 (%2)").arg(rowData.opcodeName, QString::number(rowData.opcode));
        case MonitorDock::EtwFilterFieldId::Level:
            return rowData.levelText.trimmed().isEmpty()
                ? QString::number(rowData.level)
                : QStringLiteral("%1 (%2)").arg(rowData.levelText, QString::number(rowData.level));
        case MonitorDock::EtwFilterFieldId::KeywordMask: return rowData.keywordMaskText;
        case MonitorDock::EtwFilterFieldId::ActivityId: return rowData.activityId;
        case MonitorDock::EtwFilterFieldId::ResourceType: return rowData.resourceTypeText;
        case MonitorDock::EtwFilterFieldId::Action: return rowData.actionText;
        case MonitorDock::EtwFilterFieldId::Target: return rowData.targetText;
        case MonitorDock::EtwFilterFieldId::Status: return rowData.statusText;
        case MonitorDock::EtwFilterFieldId::DetailKeyword:
            if (detailVisibleOnly)
            {
                return rowData.detailVisibleText;
            }
            return detailAllFields ? rowData.detailAllText : rowData.detailSummary;
        case MonitorDock::EtwFilterFieldId::ProcessName: return rowData.processNameText;
        case MonitorDock::EtwFilterFieldId::ImagePath: return rowData.imagePathText;
        case MonitorDock::EtwFilterFieldId::CommandLine: return rowData.commandLineText;
        case MonitorDock::EtwFilterFieldId::FilePath: return rowData.filePathText;
        case MonitorDock::EtwFilterFieldId::FileOldPath: return rowData.fileOldPathText;
        case MonitorDock::EtwFilterFieldId::FileNewPath: return rowData.fileNewPathText;
        case MonitorDock::EtwFilterFieldId::FileOperation: return rowData.fileOperationText;
        case MonitorDock::EtwFilterFieldId::FileStatusCode: return rowData.fileStatusCodeText;
        case MonitorDock::EtwFilterFieldId::FileAccessMask: return rowData.fileAccessMaskText;
        case MonitorDock::EtwFilterFieldId::RegistryKeyPath: return rowData.registryKeyPathText;
        case MonitorDock::EtwFilterFieldId::RegistryValueName: return rowData.registryValueNameText;
        case MonitorDock::EtwFilterFieldId::RegistryHive: return rowData.registryHiveText;
        case MonitorDock::EtwFilterFieldId::RegistryOperation: return rowData.registryOperationText;
        case MonitorDock::EtwFilterFieldId::RegistryStatus: return rowData.registryStatusText;
        case MonitorDock::EtwFilterFieldId::SourceIp: return rowData.sourceIpText;
        case MonitorDock::EtwFilterFieldId::DestinationIp: return rowData.destinationIpText;
        case MonitorDock::EtwFilterFieldId::Protocol: return rowData.protocolText;
        case MonitorDock::EtwFilterFieldId::Direction: return rowData.directionText;
        case MonitorDock::EtwFilterFieldId::Domain: return rowData.domainText;
        case MonitorDock::EtwFilterFieldId::Host: return rowData.hostText;
        case MonitorDock::EtwFilterFieldId::AuditResult: return rowData.auditResultText;
        case MonitorDock::EtwFilterFieldId::UserText: return rowData.userText;
        case MonitorDock::EtwFilterFieldId::SidText: return rowData.sidText;
        case MonitorDock::EtwFilterFieldId::SecurityLevel: return rowData.securityLevelText;
        case MonitorDock::EtwFilterFieldId::ScriptHostProcess: return rowData.scriptHostProcessText;
        case MonitorDock::EtwFilterFieldId::ScriptKeyword: return rowData.scriptKeywordText;
        case MonitorDock::EtwFilterFieldId::ScriptTaskName: return rowData.scriptTaskNameText;
        case MonitorDock::EtwFilterFieldId::WmiClassName: return rowData.wmiClassNameText;
        case MonitorDock::EtwFilterFieldId::WmiNamespace: return rowData.wmiNamespaceText;
        default:
            break;
        }
        return QString();
    }

    bool etwFieldNumericValue(
        const MonitorDock::EtwCapturedEventRow& rowData,
        const MonitorDock::EtwFilterFieldId fieldId,
        std::uint64_t* valueOut)
    {
        if (valueOut == nullptr)
        {
            return false;
        }

        switch (fieldId)
        {
        case MonitorDock::EtwFilterFieldId::EventId:
            *valueOut = static_cast<std::uint64_t>(rowData.eventId);
            return true;
        case MonitorDock::EtwFilterFieldId::Task:
            *valueOut = static_cast<std::uint64_t>(rowData.task);
            return true;
        case MonitorDock::EtwFilterFieldId::Opcode:
            *valueOut = static_cast<std::uint64_t>(rowData.opcode);
            return true;
        case MonitorDock::EtwFilterFieldId::Level:
            *valueOut = static_cast<std::uint64_t>(rowData.level);
            return true;
        case MonitorDock::EtwFilterFieldId::KeywordMask:
            *valueOut = rowData.keywordMaskValue;
            return true;
        case MonitorDock::EtwFilterFieldId::HeaderPid:
            *valueOut = static_cast<std::uint64_t>(rowData.headerPid);
            return true;
        case MonitorDock::EtwFilterFieldId::HeaderTid:
            *valueOut = static_cast<std::uint64_t>(rowData.headerTid);
            return true;
        case MonitorDock::EtwFilterFieldId::TimestampRange:
            *valueOut = rowData.timestampValue;
            return true;
        case MonitorDock::EtwFilterFieldId::TargetPid:
            if (!rowData.targetPidValid)
            {
                return false;
            }
            *valueOut = static_cast<std::uint64_t>(rowData.targetPid);
            return true;
        case MonitorDock::EtwFilterFieldId::ParentPid:
            if (!rowData.parentPidValid)
            {
                return false;
            }
            *valueOut = static_cast<std::uint64_t>(rowData.parentPid);
            return true;
        case MonitorDock::EtwFilterFieldId::TargetTid:
            if (!rowData.targetTidValid)
            {
                return false;
            }
            *valueOut = static_cast<std::uint64_t>(rowData.targetTid);
            return true;
        case MonitorDock::EtwFilterFieldId::SecurityPid:
            if (!rowData.securityPidValid)
            {
                return false;
            }
            *valueOut = static_cast<std::uint64_t>(rowData.securityPid);
            return true;
        case MonitorDock::EtwFilterFieldId::SecurityTid:
            if (!rowData.securityTidValid)
            {
                return false;
            }
            *valueOut = static_cast<std::uint64_t>(rowData.securityTid);
            return true;
        default:
            break;
        }

        return false;
    }

    bool etwFieldIpValue(
        const MonitorDock::EtwCapturedEventRow& rowData,
        const MonitorDock::EtwFilterFieldId fieldId,
        std::uint32_t* valueOut)
    {
        if (valueOut == nullptr)
        {
            return false;
        }
        if (fieldId == MonitorDock::EtwFilterFieldId::SourceIp && rowData.sourceIpValid)
        {
            *valueOut = rowData.sourceIpValue;
            return true;
        }
        if (fieldId == MonitorDock::EtwFilterFieldId::DestinationIp && rowData.destinationIpValid)
        {
            *valueOut = rowData.destinationIpValue;
            return true;
        }
        return false;
    }

    bool etwFieldPortValue(
        const MonitorDock::EtwCapturedEventRow& rowData,
        const MonitorDock::EtwFilterFieldId fieldId,
        std::uint16_t* valueOut)
    {
        if (valueOut == nullptr)
        {
            return false;
        }
        if (fieldId == MonitorDock::EtwFilterFieldId::SourcePort && rowData.sourcePortValid)
        {
            *valueOut = rowData.sourcePort;
            return true;
        }
        if (fieldId == MonitorDock::EtwFilterFieldId::DestinationPort && rowData.destinationPortValid)
        {
            *valueOut = rowData.destinationPort;
            return true;
        }
        return false;
    }

    bool etwFilterFieldMatches(
        const MonitorDock::EtwFilterRuleFieldCompiled& fieldRule,
        const MonitorDock::EtwCapturedEventRow& rowData,
        const bool detailVisibleOnly,
        const bool detailAllFields)
    {
        if (fieldRule.fieldType == MonitorDock::EtwFilterFieldType::Ip)
        {
            std::uint32_t value = 0;
            if (!etwFieldIpValue(rowData, fieldRule.fieldId, &value))
            {
                return false;
            }
            return etwIpInRanges(value, fieldRule.ipRangeList);
        }

        if (fieldRule.fieldType == MonitorDock::EtwFilterFieldType::Port)
        {
            std::uint16_t value = 0;
            if (!etwFieldPortValue(rowData, fieldRule.fieldId, &value))
            {
                return false;
            }
            return etwPortInRanges(value, fieldRule.portRangeList);
        }

        if (fieldRule.fieldType == MonitorDock::EtwFilterFieldType::Number
            || fieldRule.fieldType == MonitorDock::EtwFilterFieldType::TimeRange)
        {
            std::uint64_t numericValue = 0;
            if (!etwFieldNumericValue(rowData, fieldRule.fieldId, &numericValue))
            {
                return false;
            }
            return etwNumericInRanges(numericValue, fieldRule.numericRangeList);
        }

        if (fieldRule.fieldType == MonitorDock::EtwFilterFieldType::NumberOrText)
        {
            bool numericMatched = false;
            bool numericChecked = false;
            if (!fieldRule.numericRangeList.empty())
            {
                numericChecked = true;
                std::uint64_t numericValue = 0;
                if (etwFieldNumericValue(rowData, fieldRule.fieldId, &numericValue))
                {
                    numericMatched = etwNumericInRanges(numericValue, fieldRule.numericRangeList);
                }
            }

            bool textMatched = false;
            bool textChecked = false;
            if (!fieldRule.regexRuleList.empty())
            {
                textChecked = true;
                const QString textValue = etwFieldTextValue(
                    rowData,
                    fieldRule.fieldId,
                    detailVisibleOnly,
                    detailAllFields);
                textMatched = etwRegexAnyMatch(textValue, fieldRule.regexRuleList);
            }

            if (numericChecked && textChecked)
            {
                return numericMatched || textMatched;
            }
            if (numericChecked)
            {
                return numericMatched;
            }
            if (textChecked)
            {
                return textMatched;
            }
            return true;
        }

        const QString textValue = etwFieldTextValue(
            rowData,
            fieldRule.fieldId,
            detailVisibleOnly,
            detailAllFields);
        return etwRegexAnyMatch(textValue, fieldRule.regexRuleList);
    }

    // 共用详细组解释器：按字段顺序求值；回调按需补齐同一行，返回原组AND及整体取反结果。
    template <typename EnsureDecodedPayload>
    bool etwFilterGroupMatches(
        const MonitorDock::EtwFilterRuleGroupCompiled& groupRule,
        const MonitorDock::EtwCapturedEventRow& rowData,
        const EnsureDecodedPayload& ensureDecodedPayload)
    {
        bool matched = true; // 当前组内字段的AND结果，不改动组的取反语义。
        for (const MonitorDock::EtwFilterRuleFieldCompiled& fieldRule : groupRule.fieldList)
        {
            // 报头字段不解码；详情关键字、目标身份等仍按原字段声明补齐payload。
            if (fieldRule.requiresDecodedPayload && !rowData.decodedReady)
            {
                ensureDecodedPayload();
            }
            if (!etwFilterFieldMatches(
                fieldRule,
                rowData,
                groupRule.detailVisibleColumnsOnly,
                groupRule.detailMatchAllFields))
            {
                matched = false;
                break;
            }
        }

        if (groupRule.invertMatch)
        {
            matched = !matched;
        }
        return matched;
    }

    QStringList splitEtwSimpleFilterTokens(const QString& inputText)
    {
        static const QRegularExpression separatorRegex(QStringLiteral("[,;]+"));
        QStringList result;
        for (const QString& tokenText : inputText.split(separatorRegex, Qt::SkipEmptyParts))
        {
            const QString trimmed = tokenText.trimmed();
            if (!trimmed.isEmpty())
            {
                result.push_back(trimmed);
            }
        }
        return result;
    }

    bool etwTextContainsAnyToken(const QString& valueText, const QStringList& tokenList)
    {
        if (tokenList.isEmpty())
        {
            return true;
        }
        return std::any_of(
            tokenList.begin(),
            tokenList.end(),
            [&valueText](const QString& tokenText) {
                return valueText.contains(tokenText, Qt::CaseInsensitive);
            });
    }

    bool etwAnyTextValueContainsAnyToken(
        const std::initializer_list<const QString*> valueList,
        const QStringList& tokenList)
    {
        if (tokenList.isEmpty())
        {
            return true;
        }
        for (const QString& tokenText : tokenList)
        {
            for (const QString* valuePointer : valueList)
            {
                if (valuePointer != nullptr
                    && valuePointer->contains(tokenText, Qt::CaseInsensitive))
                {
                    return true;
                }
            }
        }
        return false;
    }

    bool etwSimpleProviderMatches(
        const MonitorDock::EtwSimpleFilterCompiled& simpleFilter,
        const MonitorDock::EtwCapturedEventRow& rowData)
    {
        if (simpleFilter.providerPresetNameList.isEmpty()
            && simpleFilter.providerCustomTokenList.isEmpty())
        {
            return true;
        }

        for (const QString& presetName : simpleFilter.providerPresetNameList)
        {
            if (rowData.providerName.compare(presetName, Qt::CaseInsensitive) == 0)
            {
                return true;
            }
        }
        if (simpleFilter.providerCustomTokenList.isEmpty())
        {
            return false;
        }
        return etwAnyTextValueContainsAnyToken(
            { &rowData.providerName, &rowData.providerGuid },
            simpleFilter.providerCustomTokenList);
    }

    bool etwSimplePidMatches(
        const MonitorDock::EtwSimpleFilterCompiled& simpleFilter,
        const MonitorDock::EtwCapturedEventRow& rowData)
    {
        if (simpleFilter.pidRangeList.empty())
        {
            return true;
        }
        const std::uint32_t pid = etwRelatedProcessId(rowData);
        return pid != std::numeric_limits<std::uint32_t>::max()
            && etwNumericInRanges(pid, simpleFilter.pidRangeList);
    }

    bool etwSimpleFilterMatchesHeaderFields(
        const MonitorDock::EtwSimpleFilterCompiled& simpleFilter,
        const MonitorDock::EtwCapturedEventRow& rowData,
        bool* decodedPayloadRequiredOut)
    {
        if (decodedPayloadRequiredOut != nullptr)
        {
            *decodedPayloadRequiredOut = false;
        }
        if (!simpleFilter.hasAnyCondition())
        {
            return true;
        }
        if (!etwSimpleProviderMatches(simpleFilter, rowData))
        {
            return false;
        }
        if (!simpleFilter.eventIdRangeList.empty()
            && !etwNumericInRanges(static_cast<std::uint64_t>(rowData.eventId), simpleFilter.eventIdRangeList))
        {
            return false;
        }
        if (!etwTextContainsAnyToken(rowData.eventName, simpleFilter.eventNameTokenList))
        {
            return false;
        }

        bool decodedPayloadRequired = false;
        if (!simpleFilter.pidRangeList.empty())
        {
            decodedPayloadRequired = true;
        }
        decodedPayloadRequired = decodedPayloadRequired
            || !simpleFilter.networkAddressRangeList.empty()
            || !simpleFilter.networkPortRangeList.empty()
            || !simpleFilter.actionPresetList.empty()
            || !simpleFilter.actionCustomTokenList.empty()
            || !simpleFilter.processNameTokenList.empty()
            || !simpleFilter.filePathTokenList.empty()
            || !simpleFilter.registryPathTokenList.empty()
            || !simpleFilter.statusTokenList.empty();
        if (decodedPayloadRequiredOut != nullptr)
        {
            *decodedPayloadRequiredOut = decodedPayloadRequired;
        }
        return true;
    }

    bool etwSimpleFilterMatches(
        const MonitorDock::EtwSimpleFilterCompiled& simpleFilter,
        const MonitorDock::EtwCapturedEventRow& rowData)
    {
        if (!simpleFilter.hasAnyCondition())
        {
            return true;
        }
        if (!etwSimpleProviderMatches(simpleFilter, rowData)
            || (!simpleFilter.eventIdRangeList.empty()
                && !etwNumericInRanges(
                    static_cast<std::uint64_t>(rowData.eventId),
                    simpleFilter.eventIdRangeList))
            || !etwTextContainsAnyToken(rowData.eventName, simpleFilter.eventNameTokenList)
            || !etwSimplePidMatches(simpleFilter, rowData)
            || !etwTextContainsAnyToken(rowData.processNameText, simpleFilter.processNameTokenList)
            || !etwAnyTextValueContainsAnyToken(
                { &rowData.filePathText, &rowData.fileOldPathText, &rowData.fileNewPathText },
                simpleFilter.filePathTokenList)
            || !etwAnyTextValueContainsAnyToken(
                { &rowData.registryKeyPathText, &rowData.registryValueNameText },
                simpleFilter.registryPathTokenList)
            || !etwAnyTextValueContainsAnyToken(
                { &rowData.statusText, &rowData.fileStatusCodeText, &rowData.registryStatusText,
                  &rowData.auditResultText },
                simpleFilter.statusTokenList))
        {
            return false;
        }

        if (!simpleFilter.networkAddressRangeList.empty())
        {
            const bool addressMatched = (rowData.sourceIpValid
                    && etwIpInRanges(rowData.sourceIpValue, simpleFilter.networkAddressRangeList))
                || (rowData.destinationIpValid
                    && etwIpInRanges(rowData.destinationIpValue, simpleFilter.networkAddressRangeList));
            if (!addressMatched)
            {
                return false;
            }
        }
        if (!simpleFilter.networkPortRangeList.empty())
        {
            const bool portMatched = (rowData.sourcePortValid
                    && etwPortInRanges(rowData.sourcePort, simpleFilter.networkPortRangeList))
                || (rowData.destinationPortValid
                    && etwPortInRanges(rowData.destinationPort, simpleFilter.networkPortRangeList));
            if (!portMatched)
            {
                return false;
            }
        }

        if (!simpleFilter.actionPresetList.isEmpty()
            || !simpleFilter.actionCustomTokenList.isEmpty())
        {
            bool actionMatched = false;
            for (const QString& actionText : simpleFilter.actionPresetList)
            {
                if (rowData.actionText.compare(actionText, Qt::CaseInsensitive) == 0)
                {
                    actionMatched = true;
                    break;
                }
            }
            if (!actionMatched && !simpleFilter.actionCustomTokenList.isEmpty())
            {
                actionMatched = etwTextContainsAnyToken(
                    rowData.actionText,
                    simpleFilter.actionCustomTokenList);
            }
            if (!actionMatched)
            {
                return false;
            }
        }
        return true;
    }

    // 详细组仍取OR；传入同一按需解码回调，保证前置与已解码行共用解释器。
    template <typename EnsureDecodedPayload>
    bool etwDetailedFilterMatches(
        const std::vector<MonitorDock::EtwFilterRuleGroupCompiled>& groupList,
        const MonitorDock::EtwCapturedEventRow& rowData,
        const EnsureDecodedPayload& ensureDecodedPayload)
    {
        if (groupList.empty())
        {
            return true;
        }
        return std::any_of(
            groupList.begin(),
            groupList.end(),
            [&rowData, &ensureDecodedPayload](const MonitorDock::EtwFilterRuleGroupCompiled& groupRule) {
                return etwFilterGroupMatches(groupRule, rowData, ensureDecodedPayload);
            });
    }

    bool etwFilterStageMatches(
        const MonitorDock::EtwSimpleFilterCompiled& simpleFilter,
        const std::vector<MonitorDock::EtwFilterRuleGroupCompiled>& detailedGroupList,
        const MonitorDock::EtwCapturedEventRow& rowData)
    {
        const auto keepDecodedRow = []() { // 完整行调用不借用原生记录，也不额外解析字段。
        };
        return etwSimpleFilterMatches(simpleFilter, rowData)
            && etwDetailedFilterMatches(detailedGroupList, rowData, keepDecodedRow);
    }

    // 输入报头快照及补齐回调，先运行原简易预判，再共用完整字段与详细组解释器。
    // rowData在回调内原位补齐；返回放行结果，不将简易PID偷换成HeaderPID。
    template <typename EnsureDecodedPayload>
    bool etwFilterStageMatchesOnDemand(
        const MonitorDock::EtwFilterStageCompiledSnapshot& filter,
        MonitorDock::EtwCapturedEventRow& rowData,
        const EnsureDecodedPayload& ensureDecodedPayload)
    {
        bool simpleRequiresDecodedPayload = false; // 原简易规则是否需要payload中的相关身份或业务字段。
        if (!etwSimpleFilterMatchesHeaderFields(filter.simpleFilter, rowData, &simpleRequiresDecodedPayload))
        {
            return false;
        }
        // 简易规则先完整匹配；失败时不进入详细组，保留原来的短路顺序。
        if (simpleRequiresDecodedPayload && !rowData.decodedReady)
        {
            ensureDecodedPayload();
        }
        return etwSimpleFilterMatches(filter.simpleFilter, rowData)
            && etwDetailedFilterMatches(filter.detailedGroupList, rowData, ensureDecodedPayload);
    }

    // EtwSchemaPropertyEntry：
    // - 作用：缓存一个 ETW 顶层属性的类型、长度策略和语义说明；
    // - 调用：首次命中某个事件类型时由 TDH 构建一次，后续直接复用。
    struct EtwSchemaPropertyEntry
    {
        ULONG propertyIndex = 0;               // propertyIndex：属性索引，供 ParamLength/ParamCount 引用。
        QString propertyNameText;              // propertyNameText：原始属性名。
        QString normalizedNameText;            // normalizedNameText：归一化属性名（仅字母数字小写）。
        QString meaningText;                   // meaningText：常见属性的人类语义。
        USHORT inType = TDH_INTYPE_NULL;       // inType：TDH 输入类型。
        USHORT outType = TDH_OUTTYPE_NULL;     // outType：TDH 输出类型。
        USHORT fixedLength = 0;                // fixedLength：属性固定长度（若有）。
        USHORT fixedCount = 1;                 // fixedCount：标量为 1，数组允许 0 个元素。
        ULONG flags = 0;                       // flags：PropertyFlags 位集合。
        bool isStruct = false;                 // isStruct：是否结构体属性。
        bool useLengthProperty = false;        // useLengthProperty：长度是否来自前置属性。
        bool useCountProperty = false;         // useCountProperty：计数是否来自前置属性。
        ULONG lengthPropertyIndex = 0;         // lengthPropertyIndex：长度来源属性索引。
        ULONG countPropertyIndex = 0;          // countPropertyIndex：数量来源属性索引。
        ULONG structStartIndex = 0;
        ULONG structMemberCount = 0;
    };

    // EtwSchemaEntry：
    // - 作用：缓存事件布局，TraceLogging 同时按自描述元数据区分；
    // - 调用：ETW 回调里先查该缓存，命中后不再重复调用 TdhGetEventInformation。
    struct EtwSchemaEntry
    {
        QString cacheKeyText;                               // cacheKeyText：事件类型缓存键。
        QString eventNameText;                              // eventNameText：事件名。
        QString taskNameText;                               // taskNameText：任务名。
        QString providerNameText;                           // TDH 声明的 Provider 名，供手动 GUID 订阅兜底。
        QString opcodeNameText;                             // opcodeNameText：操作码名。
        std::vector<EtwSchemaPropertyEntry> propertyList;   // 包含顶层属性及结构体成员。
        ULONG topLevelPropertyCount = 0;
        std::shared_ptr<std::vector<unsigned char>> eventInfoBuffer;
    };

    // EtwDecodedPropertyEntry：
    // - 作用：保存单条事件中某个属性的解码结果；
    // - 调用：用于构造“事件数据(JSON)”和“查看返回详情”窗口内容。
    struct EtwDecodedPropertyEntry
    {
        QString propertyNameText;              // propertyNameText：属性名。
        QString normalizedNameText;            // normalizedNameText：归一化属性名。
        QString meaningText;                   // meaningText：属性语义。
        QString inTypeText;                    // inTypeText：类型文本。
        QString valueText;                     // valueText：可读值。
        QString hexPreviewText;                // hexPreviewText：原始字节十六进制预览。
        ULONG beginOffset = 0;                 // beginOffset：属性起始偏移（相对 UserData）。
        ULONG endOffset = 0;                   // endOffset：属性结束偏移（不含）。
        bool numericAvailable = false;         // numericAvailable：是否解析出数值。
        std::uint64_t numericValue = 0;        // numericValue：数值形式，供长度引用/语义分析。
        bool parseFallback = false;            // parseFallback：是否走了兜底解析。
    };

    // EtwSemanticSummary：
    // - 作用：聚合“资源类型 / 动作 / 目标 / 状态”等常见语义信息；
    // - 调用：展示在 ETW 详情 JSON 顶层，便于快速阅读。
    struct EtwSemanticSummary
    {
        QString resourceTypeText;              // resourceTypeText：资源类型（文件/注册表/网络等）。
        QString actionText;                    // actionText：行为动作（打开/创建/删除等）。
        QString targetText;                    // targetText：目标对象（路径/键名/端点等）。
        QString statusText;                    // statusText：状态码或结果文本。
    };

    // ETW schema 全局缓存：
    // - 作用：避免每条事件都重复调用 TdhGetEventInformation；
    // - 生命周期：开始监听时主动清空，后续按事件类型懒加载。
    std::mutex g_etwSchemaCacheMutex;
    std::unordered_map<std::string, EtwSchemaEntry> g_etwSchemaCacheByKey;

    // normalizeEtwPropertyName：
    // - 作用：把属性名归一化为小写字母数字，便于做跨 Provider 的启发式匹配。
    QString normalizeEtwPropertyName(const QString& propertyNameText)
    {
        QString normalizedText;
        normalizedText.reserve(propertyNameText.size());
        for (const QChar currentChar : propertyNameText.toLower())
        {
            if (currentChar.isLetterOrNumber())
            {
                normalizedText.push_back(currentChar);
            }
        }
        return normalizedText;
    }

    // etwPropertyMeaningText：
    // - 作用：给常见属性名提供中文语义说明；
    // - 调用：构建 schema 时写入缓存，避免后续重复判断。
    QString inferEtwResourceType(const QString& providerNameText, const QString& eventNameText);

    QString etwPropertyMeaningText(const QString& normalizedNameText, const QString& resourceTypeText = QString())
    {
        if (normalizedNameText == QStringLiteral("pid") || normalizedNameText == QStringLiteral("tid"))
        {
            const bool ids = resourceTypeText == QStringLiteral("进程线程") || resourceTypeText == QStringLiteral("映像")
                || resourceTypeText == QStringLiteral("文件") || resourceTypeText == QStringLiteral("网络") || resourceTypeText == QStringLiteral("安全审计");
            return !ids ? QString() : normalizedNameText == QStringLiteral("pid") ? QStringLiteral("进程ID") : QStringLiteral("线程ID");
        }
        if (normalizedNameText == QStringLiteral("parentid"))
            return resourceTypeText == QStringLiteral("进程线程") ? QStringLiteral("父进程ID") : QString();
        if (normalizedNameText == QStringLiteral("disposition"))
            return resourceTypeText == QStringLiteral("注册表") ? QStringLiteral("处置结果") : QStringLiteral("处置值");
        static const std::unordered_map<std::string, QString> kMeaningMap{
            {"processid", QStringLiteral("进程ID")},
            {"threadid", QStringLiteral("线程ID")},
            {"tthreadid", QStringLiteral("线程ID")}, {"ttid", QStringLiteral("线程ID")},
            {"issuingthreadid", QStringLiteral("线程ID")},
            {"targetprocessid", QStringLiteral("目标进程ID")}, {"newprocessid", QStringLiteral("新进程ID")},
            {"imagebase", QStringLiteral("映像基址")}, {"imagesize", QStringLiteral("映像大小")},
            {"openpath", QStringLiteral("文件路径")},
            {"parentprocessid", QStringLiteral("父进程ID")},
            {"imagename", QStringLiteral("映像名称/路径")},
            {"imagefilename", QStringLiteral("映像文件")},
            {"commandline", QStringLiteral("命令行")},
            {"processname", QStringLiteral("进程名称")},
            {"filename", QStringLiteral("文件名/路径")},
            {"filepath", QStringLiteral("文件路径")},
            {"pathname", QStringLiteral("路径")},
            {"targetfilename", QStringLiteral("目标文件名/路径")},
            {"targetname", QStringLiteral("目标名称")},
            {"relativefilename", QStringLiteral("相对文件名")},
            {"oldfilename", QStringLiteral("源文件名/路径")},
            {"newfilename", QStringLiteral("新文件名/路径")},
            {"fileobject", QStringLiteral("文件对象指针")},
            {"keyname", QStringLiteral("键名称")},
            {"keypath", QStringLiteral("键路径")},
            {"hive", QStringLiteral("注册表配置单元")},
            {"valuename", QStringLiteral("注册表值名称")},
            {"objectname", QStringLiteral("对象名称")},
            {"path", QStringLiteral("路径")},
            {"operation", QStringLiteral("操作类型")},
            {"desiredaccess", QStringLiteral("请求访问权限")},
            {"shareaccess", QStringLiteral("共享访问权限")},
            {"status", QStringLiteral("状态")},
            {"ntstatus", QStringLiteral("NT状态码")},
            {"result", QStringLiteral("结果")},
            {"opcode", QStringLiteral("操作码")},
            {"informationclass", QStringLiteral("信息类")},
            {"hostname", QStringLiteral("主机名")},
            {"url", QStringLiteral("URL")},
            {"domainname", QStringLiteral("域名")},
            {"daddr", QStringLiteral("目标IP")},
            {"saddr", QStringLiteral("源IP")},
            {"dport", QStringLiteral("目标端口")},
            {"sport", QStringLiteral("源端口")}
        };

        const auto found = kMeaningMap.find(normalizedNameText.toStdString());
        if (found == kMeaningMap.end())
        {
            return QString();
        }
        return found->second;
    }

    // etwTypeText：
    // - 作用：把 TDH InType 转成可读类型名；
    // - 调用：在 JSON 中输出每个属性的类型说明。
    QString etwTypeText(const USHORT inTypeValue)
    {
        switch (inTypeValue)
        {
        case TDH_INTYPE_UNICODESTRING: return QStringLiteral("UnicodeString");
        case TDH_INTYPE_ANSISTRING: return QStringLiteral("AnsiString");
        case TDH_INTYPE_INT8: return QStringLiteral("Int8");
        case TDH_INTYPE_UINT8: return QStringLiteral("UInt8");
        case TDH_INTYPE_INT16: return QStringLiteral("Int16");
        case TDH_INTYPE_UINT16: return QStringLiteral("UInt16");
        case TDH_INTYPE_INT32: return QStringLiteral("Int32");
        case TDH_INTYPE_UINT32: return QStringLiteral("UInt32");
        case TDH_INTYPE_HEXINT32: return QStringLiteral("HexInt32");
        case TDH_INTYPE_INT64: return QStringLiteral("Int64");
        case TDH_INTYPE_UINT64: return QStringLiteral("UInt64");
        case TDH_INTYPE_HEXINT64: return QStringLiteral("HexInt64");
        case TDH_INTYPE_FLOAT: return QStringLiteral("Float32");
        case TDH_INTYPE_DOUBLE: return QStringLiteral("Float64");
        case TDH_INTYPE_BOOLEAN: return QStringLiteral("Boolean");
        case TDH_INTYPE_BINARY: return QStringLiteral("Binary");
        case TDH_INTYPE_GUID: return QStringLiteral("Guid");
        case TDH_INTYPE_POINTER: return QStringLiteral("Pointer");
        case TDH_INTYPE_FILETIME: return QStringLiteral("FileTime");
        case TDH_INTYPE_SYSTEMTIME: return QStringLiteral("SystemTime");
        case TDH_INTYPE_SID: return QStringLiteral("Sid");
        case TDH_INTYPE_HEXDUMP: return QStringLiteral("HexDump");
        default: return QStringLiteral("Type_%1").arg(static_cast<int>(inTypeValue));
        }
    }

    // etwTextAtOffset：
    // - 作用：读取 TRACE_EVENT_INFO 中按偏移保存的 UTF-16 文本；
    // - 调用：解析事件名、任务名、操作码名与属性名。
    QString etwTextAtOffset(const unsigned char* infoBufferPointer, const ULONG offsetValue)
    {
        if (infoBufferPointer == nullptr || offsetValue == 0)
        {
            return QString();
        }

        const wchar_t* textPointer = reinterpret_cast<const wchar_t*>(infoBufferPointer + offsetValue);
        if (textPointer == nullptr || *textPointer == L'\0')
        {
            return QString();
        }
        return QString::fromWCharArray(textPointer).trimmed();
    }

    // etwHexPreview：
    // - 作用：把字节缓冲格式化成单行十六进制预览；
    // - 调用：属性无法完全解析时输出原始字节摘要。
    QString etwHexPreview(const unsigned char* dataPointer, const ULONG dataSize, const ULONG maxBytes = 64)
    {
        if (dataPointer == nullptr || dataSize == 0)
        {
            return QStringLiteral("<empty>");
        }

        const ULONG visibleBytes = std::min(dataSize, maxBytes);
        QStringList byteTextList;
        byteTextList.reserve(static_cast<int>(visibleBytes));
        for (ULONG indexValue = 0; indexValue < visibleBytes; ++indexValue)
        {
            byteTextList << QStringLiteral("%1").arg(dataPointer[indexValue], 2, 16, QChar(u'0')).toUpper();
        }

        QString previewText = byteTextList.join(' ');
        if (dataSize > visibleBytes)
        {
            previewText += QStringLiteral(" ... (%1 bytes)").arg(dataSize);
        }
        return previewText;
    }

    // etwHexDump：
    // - 作用：把字节缓冲格式化为多行十六进制查看器文本；
    // - 调用：未知字段和尾部未解析字节的兜底展示。
    QString etwHexDump(const unsigned char* dataPointer, const ULONG dataSize, const ULONG maxBytes = 512)
    {
        if (dataPointer == nullptr || dataSize == 0)
        {
            return QStringLiteral("<empty>");
        }

        const ULONG visibleBytes = std::min(dataSize, maxBytes);
        QStringList lineList;
        for (ULONG offsetValue = 0; offsetValue < visibleBytes; offsetValue += 16)
        {
            const ULONG lineBytes = std::min<ULONG>(16, visibleBytes - offsetValue);
            QStringList hexCellList;
            hexCellList.reserve(16);

            QString asciiText;
            asciiText.reserve(16);
            for (ULONG columnIndex = 0; columnIndex < lineBytes; ++columnIndex)
            {
                const unsigned char byteValue = dataPointer[offsetValue + columnIndex];
                hexCellList << QStringLiteral("%1").arg(byteValue, 2, 16, QChar(u'0')).toUpper();
                asciiText.push_back((byteValue >= 32 && byteValue <= 126) ? QChar(byteValue) : QChar(u'.'));
            }
            for (ULONG columnIndex = lineBytes; columnIndex < 16; ++columnIndex)
            {
                hexCellList << QStringLiteral("  ");
                asciiText.push_back(QChar(u' '));
            }

            lineList << QStringLiteral("%1  %2  |%3|")
                .arg(offsetValue, 4, 16, QChar(u'0'))
                .arg(hexCellList.join(' '))
                .arg(asciiText);
        }

        if (dataSize > visibleBytes)
        {
            lineList << QStringLiteral("... 已截断，原始长度=%1 bytes，展示=%2 bytes")
                .arg(dataSize)
                .arg(visibleBytes);
        }

        return lineList.join('\n');
    }

    // etwSchemaKeyFromRecord：
    // - 作用：生成事件类型缓存键；
    // - TraceLogging 的 EventId 通常为 0，必须包含扩展数据里的事件 schema。
    std::string etwSchemaKeyFromRecord(const EVENT_RECORD* eventRecord)
    {
        if (eventRecord == nullptr)
        {
            return std::string();
        }

        QString keyText = QStringLiteral("%1|%2|%3|%4|%5|%6|%7")
            .arg(guidToText(eventRecord->EventHeader.ProviderId))
            .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Id))
            .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Version))
            .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Task))
            .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Opcode))
            .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Channel))
            .arg(static_cast<int>(eventRecord->EventHeader.Flags
                & (EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER | EVENT_HEADER_FLAG_CLASSIC_HEADER)));
        if (eventRecord->ExtendedData != nullptr)
        {
            for (USHORT index = 0; index < eventRecord->ExtendedDataCount; ++index)
            {
                const auto& item = eventRecord->ExtendedData[index];
                if (item.ExtType == EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL && item.DataPtr != 0 && item.DataSize != 0)
                {
                    const QByteArray metadata(reinterpret_cast<const char*>(static_cast<ULONG_PTR>(item.DataPtr)), item.DataSize);
                    keyText += QStringLiteral("|tl_schema=")
                        + QString::fromLatin1(QCryptographicHash::hash(metadata, QCryptographicHash::Sha256).toHex());
                }
            }
        }
        return keyText.toStdString();
    }

    // clearEtwSchemaCache：
    // - 作用：清空 ETW schema 缓存；
    // - 调用：每轮开始监听前调用一次，保证缓存与本轮会话一致。
    void clearEtwSchemaCache()
    {
        std::lock_guard<std::mutex> lock(g_etwSchemaCacheMutex);
        g_etwSchemaCacheByKey.clear();
    }

    // tryBuildEtwSchemaByTdh：
    // - 作用：用 TDH 构建单个事件类型的 schema；
    // - 调用：仅在缓存未命中时触发，避免每条事件重复查询。
    bool tryBuildEtwSchemaByTdh(const EVENT_RECORD* eventRecord, EtwSchemaEntry* schemaOut)
    {
        if (eventRecord == nullptr || schemaOut == nullptr)
        {
            return false;
        }

        DWORD infoBufferSize = 0;
        ULONG status = ::TdhGetEventInformation(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            nullptr,
            &infoBufferSize);
        if (status != ERROR_INSUFFICIENT_BUFFER || infoBufferSize == 0)
        {
            return false;
        }

        std::vector<unsigned char> infoBuffer(infoBufferSize, 0);
        auto* eventInfo = reinterpret_cast<PTRACE_EVENT_INFO>(infoBuffer.data());
        status = ::TdhGetEventInformation(
            const_cast<EVENT_RECORD*>(eventRecord),
            0,
            nullptr,
            eventInfo,
            &infoBufferSize);
        if (status != ERROR_SUCCESS || eventInfo == nullptr)
        {
            return false;
        }

        EtwSchemaEntry localSchema;
        const unsigned char* rawInfoBuffer = reinterpret_cast<const unsigned char*>(eventInfo);
        localSchema.cacheKeyText = QString::fromStdString(etwSchemaKeyFromRecord(eventRecord));
        localSchema.eventNameText = etwTextAtOffset(rawInfoBuffer, eventInfo->EventNameOffset);
        localSchema.taskNameText = etwTextAtOffset(rawInfoBuffer, eventInfo->TaskNameOffset);
        localSchema.providerNameText = etwTextAtOffset(rawInfoBuffer, eventInfo->ProviderNameOffset);
        localSchema.opcodeNameText = etwTextAtOffset(rawInfoBuffer, eventInfo->OpcodeNameOffset);

        localSchema.topLevelPropertyCount = eventInfo->TopLevelPropertyCount;
        localSchema.propertyList.reserve(eventInfo->PropertyCount);
        for (ULONG propertyIndex = 0; propertyIndex < eventInfo->PropertyCount; ++propertyIndex)
        {
            const EVENT_PROPERTY_INFO& propertyInfo = eventInfo->EventPropertyInfoArray[propertyIndex];

            EtwSchemaPropertyEntry propertyEntry;
            propertyEntry.propertyIndex = propertyIndex;
            propertyEntry.propertyNameText = etwTextAtOffset(rawInfoBuffer, propertyInfo.NameOffset);
            if (propertyEntry.propertyNameText.isEmpty())
            {
                propertyEntry.propertyNameText = QStringLiteral("Property_%1").arg(propertyIndex);
            }
            propertyEntry.normalizedNameText = normalizeEtwPropertyName(propertyEntry.propertyNameText);
            propertyEntry.meaningText = etwPropertyMeaningText(propertyEntry.normalizedNameText,
                inferEtwResourceType(etwProviderDisplayName(guidToText(eventRecord->EventHeader.ProviderId),
                    localSchema.providerNameText, eventRecord->EventHeader.EventDescriptor.Opcode),
                    localSchema.eventNameText.isEmpty() ? localSchema.taskNameText : localSchema.eventNameText));
            propertyEntry.flags = static_cast<ULONG>(propertyInfo.Flags);
            propertyEntry.isStruct = (propertyInfo.Flags & PropertyStruct) != 0;
            propertyEntry.fixedLength = propertyInfo.length;
            propertyEntry.fixedCount = propertyInfo.count;
            propertyEntry.useLengthProperty = (propertyInfo.Flags & PropertyParamLength) != 0;
            propertyEntry.useCountProperty = (propertyInfo.Flags & PropertyParamCount) != 0;
            propertyEntry.lengthPropertyIndex = propertyInfo.lengthPropertyIndex;
            propertyEntry.countPropertyIndex = propertyInfo.countPropertyIndex;

            if (propertyEntry.isStruct)
            {
                propertyEntry.structStartIndex = propertyInfo.structType.StructStartIndex;
                propertyEntry.structMemberCount = propertyInfo.structType.NumOfStructMembers;
            }
            else
            {
                propertyEntry.inType = propertyInfo.nonStructType.InType;
                propertyEntry.outType = propertyInfo.nonStructType.OutType;
            }

            localSchema.propertyList.push_back(std::move(propertyEntry));
        }

        localSchema.eventInfoBuffer = std::make_shared<std::vector<unsigned char>>(std::move(infoBuffer));
        *schemaOut = std::move(localSchema);
        return true;
    }

    // tryGetEtwSchemaCached：
    // - 作用：优先从缓存拿 schema，未命中时仅构建一次并写回缓存；
    // - 调用：每条事件回调入口会调用，但 TDH 查询仅发生在首次命中。
    bool tryGetEtwSchemaCached(const EVENT_RECORD* eventRecord, EtwSchemaEntry* schemaOut)
    {
        if (eventRecord == nullptr || schemaOut == nullptr)
        {
            return false;
        }

        const std::string cacheKey = etwSchemaKeyFromRecord(eventRecord);
        if (cacheKey.empty())
        {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(g_etwSchemaCacheMutex);
            const auto found = g_etwSchemaCacheByKey.find(cacheKey);
            if (found != g_etwSchemaCacheByKey.end())
            {
                *schemaOut = found->second;
                return true;
            }
        }

        EtwSchemaEntry builtSchema;
        if (!tryBuildEtwSchemaByTdh(eventRecord, &builtSchema))
        {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(g_etwSchemaCacheMutex);
            // 自描述事件可以产生大量不同布局，避免本轮缓存无限增长。
            if (g_etwSchemaCacheByKey.size() >= 4096) g_etwSchemaCacheByKey.clear();
            auto [iter, inserted] = g_etwSchemaCacheByKey.emplace(cacheKey, builtSchema);
            if (!inserted)
            {
                iter->second = builtSchema;
            }
            *schemaOut = iter->second;
        }
        return true;
    }

    // etwReadScalar：
    // - 作用：从字节缓冲中安全读取固定宽度标量；
    // - 调用：属性数值解码与长度参数读取。
    template <typename TValue>
    bool etwReadScalar(const unsigned char* dataPointer, const ULONG dataSize, TValue* valueOut)
    {
        if (dataPointer == nullptr || valueOut == nullptr || dataSize < sizeof(TValue))
        {
            return false;
        }

        TValue localValue{};
        std::memcpy(&localValue, dataPointer, sizeof(TValue));
        *valueOut = localValue;
        return true;
    }

    // etwPointerSizeByHeader：
    // - 作用：根据事件头位宽标记推导指针长度；
    // - 调用：Pointer 类型属性解码。
    ULONG etwPointerSizeByHeader(const EVENT_RECORD* eventRecord)
    {
        if (eventRecord == nullptr)
        {
            return static_cast<ULONG>(sizeof(void*));
        }
        return (eventRecord->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0 ? 4UL : 8UL;
    }

    // etwFixedTypeSize：
    // - 作用：返回常见 InType 的固定字节长度；
    // - 返回 0 表示“可变长度或未知长度”。
    ULONG etwFixedTypeSize(const USHORT inTypeValue, const ULONG pointerSize)
    {
        switch (inTypeValue)
        {
        case TDH_INTYPE_INT8:
        case TDH_INTYPE_UINT8:
        case TDH_INTYPE_ANSICHAR:
            return 1;
        case TDH_INTYPE_INT16:
        case TDH_INTYPE_UINT16:
        case TDH_INTYPE_UNICODECHAR:
            return 2;
        case TDH_INTYPE_INT32:
        case TDH_INTYPE_UINT32:
        case TDH_INTYPE_HEXINT32:
        case TDH_INTYPE_FLOAT:
        case TDH_INTYPE_BOOLEAN:
            return 4;
        case TDH_INTYPE_INT64:
        case TDH_INTYPE_UINT64:
        case TDH_INTYPE_HEXINT64:
        case TDH_INTYPE_DOUBLE:
        case TDH_INTYPE_FILETIME:
            return 8;
        case TDH_INTYPE_GUID:
            return 16;
        case TDH_INTYPE_POINTER:
            return pointerSize == 4 || pointerSize == 8 ? pointerSize : static_cast<ULONG>(sizeof(void*));
        default:
            return 0;
        }
    }

    // etwUnicodeBytesToText：
    // - 作用：把 UTF-16LE 字节缓冲转成 QString，并裁掉尾部 NUL；
    // - 调用：UnicodeString 类属性解码。
    QString etwUnicodeBytesToText(const unsigned char* dataPointer, const ULONG dataSize)
    {
        if (dataPointer == nullptr || dataSize < sizeof(wchar_t))
        {
            return QString();
        }

        const ULONG alignedBytes = dataSize - (dataSize % sizeof(wchar_t));
        if (alignedBytes == 0)
        {
            return QString();
        }

        std::wstring tempWideText(static_cast<std::size_t>(alignedBytes / sizeof(wchar_t)), L'\0');
        std::memcpy(tempWideText.data(), dataPointer, alignedBytes);
        QString textValue = QString::fromWCharArray(tempWideText.c_str(), static_cast<int>(tempWideText.size()));

        const int nullPosition = textValue.indexOf(QChar(u'\0'));
        if (nullPosition >= 0)
        {
            textValue.truncate(nullPosition);
        }
        return textValue.trimmed();
    }

    // etwAnsiBytesToText：
    // - 作用：把 ANSI 字节缓冲转成 QString，并裁掉尾部 NUL；
    // - 调用：AnsiString 类属性解码。
    QString etwAnsiBytesToText(const unsigned char* dataPointer, const ULONG dataSize)
    {
        if (dataPointer == nullptr || dataSize == 0)
        {
            return QString();
        }

        QByteArray byteArray(reinterpret_cast<const char*>(dataPointer), static_cast<int>(dataSize));
        const int nullPosition = byteArray.indexOf('\0');
        if (nullPosition >= 0)
        {
            byteArray.truncate(nullPosition);
        }
        return QString::fromLocal8Bit(byteArray).trimmed();
    }

    // tryConsumeUnicodeString：
    // - 作用：按“显式长度优先，否则扫描 NUL 终止”的规则读取 Unicode 字符串；
    // - 调用：TDH_INTYPE_UNICODESTRING 解码。
    bool tryConsumeUnicodeString(
        const unsigned char* dataPointer,
        const ULONG availableBytes,
        const ULONG explicitLengthBytes,
        QString* textOut,
        ULONG* consumedOut)
    {
        if (textOut != nullptr)
        {
            *textOut = QString();
        }
        if (consumedOut != nullptr)
        {
            *consumedOut = 0;
        }
        if (dataPointer == nullptr || availableBytes == 0)
        {
            return false;
        }

        ULONG consumeBytes = 0;
        if (explicitLengthBytes > 0)
        {
            consumeBytes = std::min(explicitLengthBytes, availableBytes);
        }
        else
        {
            for (ULONG offsetValue = 0; offsetValue + 1 < availableBytes; offsetValue += 2)
            {
                if (dataPointer[offsetValue] == 0 && dataPointer[offsetValue + 1] == 0)
                {
                    consumeBytes = offsetValue + 2;
                    break;
                }
            }
            if (consumeBytes == 0)
            {
                consumeBytes = availableBytes;
            }
        }

        if (consumeBytes == 0)
        {
            return false;
        }
        if ((consumeBytes % 2) != 0)
        {
            --consumeBytes;
        }
        if (consumeBytes == 0)
        {
            return false;
        }

        if (textOut != nullptr)
        {
            *textOut = etwUnicodeBytesToText(dataPointer, consumeBytes);
        }
        if (consumedOut != nullptr)
        {
            *consumedOut = consumeBytes;
        }
        return true;
    }

    // tryConsumeAnsiString：
    // - 作用：按“显式长度优先，否则扫描 NUL 终止”的规则读取 ANSI 字符串；
    // - 调用：TDH_INTYPE_ANSISTRING 解码。
    bool tryConsumeAnsiString(
        const unsigned char* dataPointer,
        const ULONG availableBytes,
        const ULONG explicitLengthBytes,
        QString* textOut,
        ULONG* consumedOut)
    {
        if (textOut != nullptr)
        {
            *textOut = QString();
        }
        if (consumedOut != nullptr)
        {
            *consumedOut = 0;
        }
        if (dataPointer == nullptr || availableBytes == 0)
        {
            return false;
        }

        ULONG consumeBytes = 0;
        if (explicitLengthBytes > 0)
        {
            consumeBytes = std::min(explicitLengthBytes, availableBytes);
        }
        else
        {
            for (ULONG offsetValue = 0; offsetValue < availableBytes; ++offsetValue)
            {
                if (dataPointer[offsetValue] == 0)
                {
                    consumeBytes = offsetValue + 1;
                    break;
                }
            }
            if (consumeBytes == 0)
            {
                consumeBytes = availableBytes;
            }
        }

        if (consumeBytes == 0)
        {
            return false;
        }
        if (textOut != nullptr)
        {
            *textOut = etwAnsiBytesToText(dataPointer, consumeBytes);
        }
        if (consumedOut != nullptr)
        {
            *consumedOut = consumeBytes;
        }
        return true;
    }

    // 按完整 TDH 布局递归展开结构体与数组；失败时停在最后可信偏移，保留原始尾部。
    bool decodeEtwPropertiesBySchema(
        const EVENT_RECORD* eventRecord,
        const EtwSchemaEntry& schemaEntry,
        std::vector<EtwDecodedPropertyEntry>* decodedPropertyListOut,
        ULONG* parsedBytesOut,
        QString* unparsedTailHexOut)
    {
        if (decodedPropertyListOut == nullptr || parsedBytesOut == nullptr)
        {
            return false;
        }
        decodedPropertyListOut->clear();
        *parsedBytesOut = 0;
        if (unparsedTailHexOut != nullptr) unparsedTailHexOut->clear();
        if (eventRecord == nullptr) return false;
        const auto* userData = static_cast<const unsigned char*>(eventRecord->UserData);
        const ULONG dataLength = eventRecord->UserDataLength;
        if (userData == nullptr && dataLength != 0) return false;

        TRACE_EVENT_INFO emptyInfo{};
        auto* eventInfo = schemaEntry.eventInfoBuffer
            ? reinterpret_cast<TRACE_EVENT_INFO*>(schemaEntry.eventInfoBuffer->data()) : &emptyInfo;
        const ULONG pointerSize = etwPointerSizeByHeader(eventRecord);
        ULONG cursor = 0;
        ULONG remainingSteps = 65536; // 有界工作量，防止畸形计数/递归布局无限展开。
        std::unordered_map<ULONG, std::uint64_t> numericValues;
        std::vector<wchar_t> textBuffer(256);
        decodedPropertyListOut->reserve(schemaEntry.propertyList.size());

        auto walk = [&](auto&& self, ULONG index, const QString& prefix, ULONG depth) -> bool {
            if (depth > 32 || remainingSteps == 0 || index >= schemaEntry.propertyList.size()) return false;
            --remainingSteps;
            const EtwSchemaPropertyEntry& property = schemaEntry.propertyList[index];
            EtwDecodedPropertyEntry result;
            result.propertyNameText = prefix + property.propertyNameText;
            // 嵌套成员保留路径，避免把任意结构中的 ProcessId 当成事件的关联进程。
            result.normalizedNameText = prefix.isEmpty() ? property.normalizedNameText
                : normalizeEtwPropertyName(result.propertyNameText);
            result.meaningText = property.meaningText;
            result.inTypeText = etwTypeText(property.inType);
            result.beginOffset = cursor;
            auto fail = [&]() {
                result.parseFallback = true;
                result.numericAvailable = false;
                result.valueText = QStringLiteral("<未识别类型，已按十六进制保留>");
                result.endOffset = cursor;
                if (cursor < dataLength) result.hexPreviewText = etwHexPreview(userData + cursor, dataLength - cursor);
                decodedPropertyListOut->push_back(std::move(result));
                return false;
            };
            auto resolve = [&](bool dynamic, ULONG reference, ULONG fixed, ULONG* out) {
                if (!dynamic) { *out = fixed; return true; }
                const auto found = numericValues.find(reference);
                if (found == numericValues.end() || found->second > 65535) return false;
                *out = static_cast<ULONG>(found->second);
                return true;
            };
            ULONG count = 0, length = 0;
            if (!resolve(property.useCountProperty, property.countPropertyIndex, property.fixedCount, &count)
                || !resolve(property.useLengthProperty, property.lengthPropertyIndex, property.fixedLength, &length)
                || count > remainingSteps) return fail();
            const bool isArray = count != 1 || property.useCountProperty
                || (property.flags & PropertyParamFixedCount) != 0;
            numericValues.erase(property.propertyIndex);
            if (property.isStruct)
            {
                if (property.structMemberCount == 0
                    || property.structStartIndex >= schemaEntry.propertyList.size()
                    || property.structMemberCount > schemaEntry.propertyList.size() - property.structStartIndex)
                    return fail();
                for (ULONG element = 0; element < count; ++element)
                {
                    const QString memberPrefix = result.propertyNameText
                        + (isArray ? QStringLiteral("[%1]").arg(element) : QString()) + QLatin1Char('.');
                    for (ULONG member = 0; member < property.structMemberCount; ++member)
                        if (!self(self, property.structStartIndex + member, memberPrefix, depth + 1)) return false;
                }
                return true;
            }

            const ULONG fixedSize = etwFixedTypeSize(property.inType, pointerSize);
            if (length == 0 && !property.useLengthProperty && (property.flags & PropertyParamFixedLength) == 0)
            {
                if (property.inType == TDH_INTYPE_BINARY && property.outType == TDH_OUTTYPE_IPV6) length = 16;
                else length = fixedSize;
            }
            const bool emptyString = length == 0
                && (property.useLengthProperty || (property.flags & PropertyParamFixedLength) != 0)
                && (property.inType == TDH_INTYPE_UNICODESTRING || property.inType == TDH_INTYPE_ANSISTRING
                    || property.inType == TDH_INTYPE_NONNULLTERMINATEDSTRING
                    || property.inType == TDH_INTYPE_NONNULLTERMINATEDANSISTRING);
            QStringList elements;
            for (ULONG element = 0; element < count; ++element)
            {
                if (remainingSteps == 0) return fail();
                --remainingSteps;
                const ULONG available = dataLength - cursor;
                if (emptyString || (property.inType == TDH_INTYPE_NULL && length == 0))
                {
                    elements.push_back(QString());
                    continue;
                }
                if (available == 0 || length > available || (fixedSize > 0 && fixedSize > available)) return fail();
                // TDH 负责字符串计数前缀、SID、指针位宽以及 PORT/IP 等输出类型。
                USHORT consumed = 0;
                ULONG bufferBytes = static_cast<ULONG>(textBuffer.size() * sizeof(wchar_t));
                ULONG status = ::TdhFormatProperty(eventInfo, nullptr, pointerSize,
                    property.inType, property.outType, static_cast<USHORT>(length),
                    static_cast<USHORT>(available), const_cast<unsigned char*>(userData + cursor),
                    &bufferBytes, textBuffer.data(), &consumed);
                if (status == ERROR_INSUFFICIENT_BUFFER && bufferBytes > 0 && bufferBytes <= 1048576)
                {
                    textBuffer.resize((bufferBytes + sizeof(wchar_t) - 1) / sizeof(wchar_t));
                    status = ::TdhFormatProperty(eventInfo, nullptr, pointerSize,
                        property.inType, property.outType, static_cast<USHORT>(length),
                        static_cast<USHORT>(available), const_cast<unsigned char*>(userData + cursor),
                        &bufferBytes, textBuffer.data(), &consumed);
                }
                if (status != ERROR_SUCCESS || consumed == 0 || consumed > available) return fail();
                elements.push_back(QString::fromWCharArray(textBuffer.data()));
                if (!isArray)
                {
                    ULONG integerSize = 0;
                    switch (property.inType)
                    {
                    case TDH_INTYPE_INT8: case TDH_INTYPE_UINT8: integerSize = 1; break;
                    case TDH_INTYPE_INT16: case TDH_INTYPE_UINT16: integerSize = 2; break;
                    case TDH_INTYPE_INT32: case TDH_INTYPE_UINT32: case TDH_INTYPE_HEXINT32:
                    case TDH_INTYPE_BOOLEAN: integerSize = 4; break;
                    case TDH_INTYPE_INT64: case TDH_INTYPE_UINT64: case TDH_INTYPE_HEXINT64:
                        integerSize = 8; break;
                    case TDH_INTYPE_POINTER: integerSize = pointerSize; break;
                    default: break;
                    }
                    if (integerSize > 0 && consumed >= integerSize)
                    {
                        std::uint64_t value = 0;
                        std::memcpy(&value, userData + cursor, integerSize);
                        const bool signedInteger = property.inType == TDH_INTYPE_INT8
                            || property.inType == TDH_INTYPE_INT16 || property.inType == TDH_INTYPE_INT32;
                        if (signedInteger && (value & (1ULL << (integerSize * 8 - 1))) != 0)
                            value |= std::numeric_limits<std::uint64_t>::max() << (integerSize * 8);
                        numericValues[property.propertyIndex] = value;
                        if (property.outType == TDH_OUTTYPE_PORT && integerSize == 2)
                            value = ((value >> 8) | (value << 8)) & 0xFFFF;
                        result.numericAvailable = true;
                        result.numericValue = value;
                    }
                }
                cursor += consumed;
            }
            result.valueText = isArray ? QLatin1Char('[') + elements.join(QStringLiteral(", ")) + QLatin1Char(']')
                : elements.value(0);
            result.endOffset = cursor;
            if (cursor > result.beginOffset)
                result.hexPreviewText = etwHexPreview(userData + result.beginOffset, cursor - result.beginOffset);
            decodedPropertyListOut->push_back(std::move(result));
            return true;
        };
        bool complete = true;
        const ULONG topCount = schemaEntry.topLevelPropertyCount != 0 ? schemaEntry.topLevelPropertyCount
            : static_cast<ULONG>(schemaEntry.propertyList.size());
        for (ULONG index = 0; index < topCount; ++index)
            if (!walk(walk, index, QString(), 0)) { complete = false; break; }
        *parsedBytesOut = cursor;
        if (cursor < dataLength && unparsedTailHexOut != nullptr)
            *unparsedTailHexOut = etwHexDump(userData + cursor, dataLength - cursor);
        return complete && cursor == dataLength;
    }

    // etwPropertyValueMeaningful：
    // - 作用：过滤空值/占位值，避免语义提取误判。
    bool etwPropertyValueMeaningful(const QString& valueText)
    {
        const QString trimmed = valueText.trimmed();
        if (trimmed.isEmpty())
        {
            return false;
        }
        return !trimmed.startsWith('<');
    }

    // findFirstEtwProperty：
    // - 作用：按候选属性名列表查找第一条有效属性值；
    // - 调用：提取目标路径、状态码、端口等常见语义。
    const EtwDecodedPropertyEntry* findFirstEtwProperty(
        const std::vector<EtwDecodedPropertyEntry>& propertyList,
        const QStringList& normalizedNameList)
    {
        for (const QString& normalizedName : normalizedNameList)
        {
            for (const EtwDecodedPropertyEntry& property : propertyList)
            {
                if (property.normalizedNameText == normalizedName
                    && !property.parseFallback
                    && etwPropertyValueMeaningful(property.valueText))
                {
                    return &property;
                }
            }
        }
        return nullptr;
    }

    // inferEtwResourceType：
    // - 作用：根据 Provider 与事件名推断资源大类；
    // - 调用：写入 JSON semantic.resourceType。
    QString inferEtwResourceType(const QString& providerNameText, const QString& eventNameText)
    {
        const QString provider = etwProviderDisplayName(providerNameText, providerNameText).trimmed().toLower();
        const QString event = normalizeEtwPropertyName(eventNameText);
        auto isProvider = [&provider](std::initializer_list<const char*> names) {
            return std::any_of(names.begin(), names.end(), [&provider](const char* name) {
                return provider == QLatin1String(name);
            });
        };
        // 资源归类由已知 Provider 决定，不能让 Register/Profile 等事件名抢占类别。
        if (isProvider({"microsoft-windows-kernel-image", "image"})) return QStringLiteral("映像");
        if (isProvider({"microsoft-windows-kernel-process", "kernel-process", "process"}))
        {
            if (event.startsWith(QStringLiteral("imageload")) || event.startsWith(QStringLiteral("imageunload")))
                return QStringLiteral("映像");
            return QStringLiteral("进程线程");
        }
        if (isProvider({"microsoft-windows-kernel-thread", "thread", "kernel-processcounters", "kernel-job"}))
            return QStringLiteral("进程线程");
        if (isProvider({"microsoft-windows-kernel-registry", "kernel-registry", "registry"})) return QStringLiteral("注册表");
        if (isProvider({"microsoft-windows-kernel-file", "kernel-fileio", "kernel-fileioinit", "fileio", "microsoft-windows-ntfs"}))
            return QStringLiteral("文件");
        if (isProvider({"kernel-diskio", "kernel-diskfileio", "kernel-diskioinit", "kernel-splitio", "diskio", "splitio"}))
            return QStringLiteral("磁盘");
        if (isProvider({"microsoft-windows-tcpip", "kernel-tcpip", "kernel-udpip", "tcpip", "udpip",
            "microsoft-windows-dns-client", "microsoft-windows-winsock-afd", "microsoft-windows-kernel-network"}))
            return QStringLiteral("网络");
        if (isProvider({"kernel-alpc", "alpc"})) return QStringLiteral("进程间通信");
        if (isProvider({"kernel-pagefault", "kernel-hardfault", "kernel-virtualalloc", "kernel-vamap", "memory"}))
            return QStringLiteral("内存");
        if (isProvider({"kernel-profile", "kernel-dpc", "kernel-interrupt", "kernel-systemcall", "kernel-cswitch", "kernel-dispatcher", "perfinfo"}))
            return QStringLiteral("性能分析");
        if (isProvider({"kernel-driver"})) return QStringLiteral("驱动");
        if (isProvider({"microsoft-windows-security-auditing", "microsoft-windows-windows defender"})) return QStringLiteral("安全审计");
        if (isProvider({"kernel-debugevents", "kernel-dbgprint", "dbgprint"})) return QStringLiteral("调试");
        if (isProvider({"microsoft-windows-powershell", "microsoft-windows-wmi-activity", "microsoft-windows-taskscheduler"}))
            return QStringLiteral("脚本管理");
        return QStringLiteral("通用");
    }

    // 动作仅按明确操作名和标准操作码翻译；复杂诊断事件保留原文，不能丢失失败/超时语义。
    QString inferEtwActionText(const QString& eventNameText, const QString& opcodeNameText,
        const QString& providerNameText = QString(), const int opcodeValue = -1)
    {
        const QString event = normalizeEtwPropertyName(eventNameText);
        const QString opcode = normalizeEtwPropertyName(opcodeNameText);
        const QString resource = inferEtwResourceType(providerNameText, eventNameText);
        const bool isClassicImage = resource == QStringLiteral("映像")
            && etwProviderDisplayName(providerNameText, providerNameText).compare(
                QStringLiteral("Microsoft-Windows-Kernel-Process"), Qt::CaseInsensitive) != 0;
        if (resource == QStringLiteral("文件"))
        {
            if (event == QStringLiteral("namecreate") || opcode == QStringLiteral("filecreate")) return QStringLiteral("记录文件名");
            if (event == QStringLiteral("namedelete") || opcode == QStringLiteral("filedelete")) return QStringLiteral("移除文件名记录");
            if (event == QStringLiteral("setdelete") || opcode == QStringLiteral("setdelete")) return QStringLiteral("设置删除标记");
            // NtCreateFile 的 Create 事件包含创建与打开请求，不证明磁盘上新建了文件。
            if (event == QStringLiteral("create") || event == QStringLiteral("fileiocreate") || opcode == QStringLiteral("create"))
                return QStringLiteral("创建/打开");
            if (event == QStringLiteral("createnewfile")) return QStringLiteral("创建/启动");
        }
        if (opcodeValue == EVENT_TRACE_TYPE_DC_START || opcode == QStringLiteral("dcstart")) return QStringLiteral("枚举开始");
        if (opcodeValue == EVENT_TRACE_TYPE_DC_END || opcode == QStringLiteral("dcend") || opcode == QStringLiteral("dcstop"))
            return QStringLiteral("枚举结束");
        if (isClassicImage && opcodeValue == EVENT_TRACE_TYPE_LOAD) return QStringLiteral("加载");
        if (isClassicImage && opcodeValue == EVENT_TRACE_TYPE_END) return QStringLiteral("卸载");
        if (opcodeValue == EVENT_TRACE_TYPE_END) return QStringLiteral("结束");
        if (opcodeValue == EVENT_TRACE_TYPE_START)
        {
            return event == QStringLiteral("processstart") || event == QStringLiteral("threadstart") || event == QStringLiteral("jobstart")
                || event == QStringLiteral("process") || event == QStringLiteral("thread")
                ? QStringLiteral("创建/启动") : QStringLiteral("开始");
        }
        static const std::unordered_map<std::string, QString> actions{
            {"create", QStringLiteral("创建/启动")}, {"start", QStringLiteral("创建/启动")},
            {"begin", QStringLiteral("开始")}, {"end", QStringLiteral("结束")}, {"stop", QStringLiteral("结束")},
            {"terminate", QStringLiteral("结束")}, {"open", QStringLiteral("打开")}, {"close", QStringLiteral("关闭")},
            {"cleanup", QStringLiteral("关闭")}, {"read", QStringLiteral("读取/查询")}, {"query", QStringLiteral("读取/查询")},
            {"queryinformation", QStringLiteral("读取/查询")}, {"queryinfo", QStringLiteral("读取/查询")}, {"querykey", QStringLiteral("读取/查询")},
            {"queryvalue", QStringLiteral("读取/查询")}, {"queryvaluekey", QStringLiteral("读取/查询")},
            {"querymultiplevalue", QStringLiteral("读取/查询")}, {"querymultiplevaluekey", QStringLiteral("读取/查询")},
            {"querysecurity", QStringLiteral("读取/查询")}, {"querysecuritykey", QStringLiteral("读取/查询")}, {"queryea", QStringLiteral("读取/查询")},
            {"write", QStringLiteral("写入/设置")}, {"setvalue", QStringLiteral("写入/设置")}, {"setvaluekey", QStringLiteral("写入/设置")},
            {"setinformation", QStringLiteral("写入/设置")}, {"setinfo", QStringLiteral("写入/设置")}, {"setinformationkey", QStringLiteral("写入/设置")},
            {"setsecurity", QStringLiteral("写入/设置")}, {"setsecuritykey", QStringLiteral("写入/设置")}, {"setea", QStringLiteral("写入/设置")},
            {"delete", QStringLiteral("删除")}, {"remove", QStringLiteral("删除")}, {"deletekey", QStringLiteral("删除")},
            {"deletevalue", QStringLiteral("删除")}, {"deletevaluekey", QStringLiteral("删除")}, {"deletepath", QStringLiteral("删除")},
            {"rename", QStringLiteral("重命名")}, {"renamepath", QStringLiteral("重命名")},
            {"connect", QStringLiteral("连接")}, {"disconnect", QStringLiteral("断开连接")},
            {"send", QStringLiteral("发送")}, {"recv", QStringLiteral("接收")}, {"receive", QStringLiteral("接收")},
            {"load", QStringLiteral("加载")}, {"unload", QStringLiteral("卸载")},
            {"createkey", QStringLiteral("创建/启动")}, {"openkey", QStringLiteral("打开")}, {"closekey", QStringLiteral("关闭")},
            {"enum", QStringLiteral("枚举")}, {"direnum", QStringLiteral("枚举")}, {"enumeratekey", QStringLiteral("枚举")},
            {"enumeratevaluekey", QStringLiteral("枚举")}, {"rundown", QStringLiteral("枚举")},
            {"flush", QStringLiteral("刷新")}, {"flushkey", QStringLiteral("刷新")}, {"flushbuffers", QStringLiteral("刷新")},
            {"operationend", QStringLiteral("完成")}, {"reset", QStringLiteral("重置")}
        };
        auto translate = [](const QString& name) -> QString {
            QString operation = name;
            if (operation.endsWith(QStringLiteral("ipv4")) || operation.endsWith(QStringLiteral("ipv6"))) operation.chop(4);
            const auto found = actions.find(operation.toStdString());
            return found == actions.end() ? QString() : found->second;
        };
        // TDH 的操作码名称可能已本地化；数值路径优先，英文明确操作名作为兜底。
        QString action = translate(opcode);
        if (!action.isEmpty()) return action;
        action = translate(event);
        if (!action.isEmpty()) return action;
        const QStringList prefixes{QStringLiteral("fileio"), QStringLiteral("registry"), QStringLiteral("tcpip"),
            QStringLiteral("udpip"), QStringLiteral("process"), QStringLiteral("thread"), QStringLiteral("image")};
        for (const QString& prefix : prefixes)
        {
            if (!event.startsWith(prefix)) continue;
            QString operation = event.mid(prefix.size());
            if (operation.endsWith(QStringLiteral("ipv4")) || operation.endsWith(QStringLiteral("ipv6"))) operation.chop(4);
            action = translate(operation);
            if (!action.isEmpty()) return action;
        }
        if (event == QStringLiteral("disconnectipv4") || event == QStringLiteral("disconnectipv6")) return QStringLiteral("断开连接");
        // 经典事件经常只有 Task="Image/Thread/TcpIp"，具体事件名在自定义操作码中。
        if (opcodeValue >= 10 && !opcodeNameText.trimmed().isEmpty()) return opcodeNameText.trimmed();
        if (!eventNameText.trimmed().isEmpty()) return eventNameText.trimmed();
        if (!opcodeNameText.trimmed().isEmpty()) return opcodeNameText.trimmed();
        return QStringLiteral("未知动作");
    }

    // etwIpv4TextFromNumeric：
    // - 作用：把 32 位地址值按 IPv4 文本展示；
    // - 调用：网络事件目标端点拼接。
    QString etwIpv4TextFromNumeric(const std::uint32_t addressValue)
    {
        const std::uint8_t byte1 = static_cast<std::uint8_t>((addressValue >> 0) & 0xFF);
        const std::uint8_t byte2 = static_cast<std::uint8_t>((addressValue >> 8) & 0xFF);
        const std::uint8_t byte3 = static_cast<std::uint8_t>((addressValue >> 16) & 0xFF);
        const std::uint8_t byte4 = static_cast<std::uint8_t>((addressValue >> 24) & 0xFF);
        return QStringLiteral("%1.%2.%3.%4").arg(byte1).arg(byte2).arg(byte3).arg(byte4);
    }

    // etwToSingleLine：
    // - 作用：把多行文本压成单行，便于表格摘要展示。
    QString etwToSingleLine(const QString& valueText)
    {
        QString normalizedText = valueText;
        normalizedText.replace(QChar(u'\r'), QChar(u' '));
        normalizedText.replace(QChar(u'\n'), QChar(u' '));
        return normalizedText.simplified();
    }

    // appendEtwStatusSummary：
    // - 作用：按需在摘要尾部补上状态文本。
    QString appendEtwStatusSummary(const QString& summaryText, const QString& statusText)
    {
        const QString normalizedStatusText = etwToSingleLine(statusText);
        if (normalizedStatusText.isEmpty())
        {
            return summaryText;
        }
        return QStringLiteral("%1 | 状态=%2").arg(summaryText, normalizedStatusText);
    }

    // inferEtwSemanticSummary：
    // - 作用：聚合文件/注册表/网络等常见场景的目标对象和状态；
    // - 调用：作为 ETW 详情 JSON 的语义摘要区块。
    EtwSemanticSummary inferEtwSemanticSummary(
        const QString& providerNameText,
        const QString& eventNameText,
        const QString& opcodeNameText,
        const std::vector<EtwDecodedPropertyEntry>& propertyList,
        const int opcodeValue = -1)
    {
        EtwSemanticSummary summary;
        summary.resourceTypeText = inferEtwResourceType(providerNameText, eventNameText);
        summary.actionText = inferEtwActionText(eventNameText, opcodeNameText, providerNameText, opcodeValue);

        const EtwDecodedPropertyEntry* filePathProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("openpath"), QStringLiteral("filename"), QStringLiteral("filepath"), QStringLiteral("targetfilename"),
            QStringLiteral("newfilename"), QStringLiteral("oldfilename"), QStringLiteral("pathname"),
            QStringLiteral("targetname"), QStringLiteral("relativefilename") });
        const EtwDecodedPropertyEntry* oldFileProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("oldfilename") });
        const EtwDecodedPropertyEntry* newFileProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("newfilename"), QStringLiteral("targetfilename") });
        const EtwDecodedPropertyEntry* regKeyProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("keyname"), QStringLiteral("keypath"), QStringLiteral("hive"),
            QStringLiteral("objectname"), QStringLiteral("path") });
        const EtwDecodedPropertyEntry* regValueProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("valuename") });
        const EtwDecodedPropertyEntry* imageProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("imagename"), QStringLiteral("imagefilename"), QStringLiteral("commandline") });
        const EtwDecodedPropertyEntry* sourceAddressProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("saddr"), QStringLiteral("sourceaddress"), QStringLiteral("srcaddr") });
        const EtwDecodedPropertyEntry* targetAddressProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("daddr"), QStringLiteral("destaddress"), QStringLiteral("dstaddr") });
        const EtwDecodedPropertyEntry* sourcePortProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("sport"), QStringLiteral("sourceport"), QStringLiteral("srcport") });
        const EtwDecodedPropertyEntry* targetPortProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("dport"), QStringLiteral("destport"), QStringLiteral("dstport") });
        const EtwDecodedPropertyEntry* operationProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("operation"), QStringLiteral("opcode") });

        if (summary.actionText == QStringLiteral("未知动作")
            && operationProperty != nullptr
            && !operationProperty->valueText.trimmed().isEmpty())
        {
            summary.actionText = operationProperty->valueText.trimmed();
        }

        if (summary.resourceTypeText == QStringLiteral("文件") && filePathProperty != nullptr)
        {
            if (summary.actionText.contains(QStringLiteral("重命名"))
                && oldFileProperty != nullptr
                && newFileProperty != nullptr)
            {
                summary.targetText = QStringLiteral("%1 -> %2")
                    .arg(oldFileProperty->valueText, newFileProperty->valueText);
            }
            else
            {
                summary.targetText = filePathProperty->valueText;
            }
        }
        else if (summary.resourceTypeText == QStringLiteral("注册表") && regKeyProperty != nullptr)
        {
            summary.targetText = regKeyProperty->valueText;
            if (regValueProperty != nullptr && !regValueProperty->valueText.isEmpty())
            {
                summary.targetText += QStringLiteral("\\") + regValueProperty->valueText;
            }
        }
        else if (summary.resourceTypeText == QStringLiteral("进程线程") && imageProperty != nullptr)
        {
            summary.targetText = imageProperty->valueText;
        }
        else if (summary.resourceTypeText == QStringLiteral("网络"))
        {
            QString sourceAddressText;
            QString targetAddressText;
            if (sourceAddressProperty != nullptr)
            {
                if (sourceAddressProperty->numericAvailable)
                {
                    sourceAddressText = etwIpv4TextFromNumeric(
                        static_cast<std::uint32_t>(sourceAddressProperty->numericValue));
                }
                else
                {
                    sourceAddressText = sourceAddressProperty->valueText;
                }
            }
            if (targetAddressProperty != nullptr)
            {
                if (targetAddressProperty->numericAvailable)
                {
                    targetAddressText = etwIpv4TextFromNumeric(
                        static_cast<std::uint32_t>(targetAddressProperty->numericValue));
                }
                else
                {
                    targetAddressText = targetAddressProperty->valueText;
                }
            }

            const QString sourcePortText = sourcePortProperty != nullptr
                ? sourcePortProperty->valueText
                : QString();
            const QString targetPortText = targetPortProperty != nullptr
                ? targetPortProperty->valueText
                : QString();

            if (!sourceAddressText.isEmpty() || !targetAddressText.isEmpty())
            {
                const QString sourceEndpointText = sourcePortText.isEmpty()
                    ? sourceAddressText
                    : QStringLiteral("%1:%2").arg(sourceAddressText, sourcePortText);
                const QString targetEndpointText = targetPortText.isEmpty()
                    ? targetAddressText
                    : QStringLiteral("%1:%2").arg(targetAddressText, targetPortText);
                if (!sourceEndpointText.isEmpty() && !targetEndpointText.isEmpty())
                {
                    summary.targetText = QStringLiteral("%1 -> %2")
                        .arg(sourceEndpointText, targetEndpointText);
                }
                else if (!targetEndpointText.isEmpty())
                {
                    summary.targetText = targetEndpointText;
                }
                else
                {
                    summary.targetText = sourceEndpointText;
                }
            }
        }
        else
        {
            const EtwDecodedPropertyEntry* genericTarget = findFirstEtwProperty(
                propertyList,
                QStringList{ QStringLiteral("objectname"), QStringLiteral("path"), QStringLiteral("targetname"),
                QStringLiteral("filename"), QStringLiteral("keyname"), QStringLiteral("keypath"),
                QStringLiteral("imagename"), QStringLiteral("pathname") });
            if (genericTarget != nullptr)
            {
                summary.targetText = genericTarget->valueText;
            }
        }

        const EtwDecodedPropertyEntry* statusProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("status"), QStringLiteral("ntstatus"), QStringLiteral("result"),
            QStringLiteral("hresult"), QStringLiteral("errorcode"), QStringLiteral("error"),
            QStringLiteral("win32error"), QStringLiteral("win32status") });
        if (statusProperty != nullptr)
        {
            // Result/Status 在不同 schema 中可能是 BOOL、计数、枚举或错误码。
            // 保留 TDH 按声明输出类型格式化的值，不统一把 0 当成成功或转成十六进制。
            summary.statusText = statusProperty->valueText;
        }
        return summary;
    }

    // buildEtwSummaryText：
    // - 作用：生成 ETW 表格“单行关键摘要”；常见类型做特判。
    QString buildEtwSummaryText(
        const QString& providerNameText,
        const QString& eventNameText,
        const QString& opcodeNameText,
        const std::uint32_t pidValue,
        const std::uint32_t tidValue,
        const EtwSemanticSummary& semanticSummary,
        const std::vector<EtwDecodedPropertyEntry>& propertyList)
    {
        const QString pidText = pidValue == std::numeric_limits<std::uint32_t>::max()
            ? QStringLiteral("未知") : QString::number(pidValue);
        const QString tidText = tidValue == 0 ? QStringLiteral("未知") : QString::number(tidValue);
        const QString resourceTypeText = etwToSingleLine(semanticSummary.resourceTypeText);
        QString actionText = etwToSingleLine(semanticSummary.actionText);
        QString targetText = etwToSingleLine(semanticSummary.targetText);
        const QString statusText = etwToSingleLine(semanticSummary.statusText);

        if (actionText.isEmpty())
        {
            actionText = etwToSingleLine(eventNameText);
        }
        if (actionText.isEmpty())
        {
            actionText = etwToSingleLine(opcodeNameText);
        }
        if (actionText.isEmpty())
        {
            actionText = QStringLiteral("事件");
        }

        const QString probeText = (providerNameText + QLatin1Char(' ') + eventNameText + QLatin1Char(' ') + opcodeNameText).toLower();
        const bool isThreadEvent = probeText.contains(QStringLiteral("thread"));

        if (resourceTypeText == QStringLiteral("文件"))
        {
            if (targetText.isEmpty())
            {
                const EtwDecodedPropertyEntry* filePathProperty = findFirstEtwProperty(
                    propertyList,
                    QStringList{ QStringLiteral("openpath"), QStringLiteral("filename"), QStringLiteral("filepath"),
                    QStringLiteral("targetfilename"), QStringLiteral("newfilename"),
                    QStringLiteral("oldfilename"), QStringLiteral("pathname"),
                    QStringLiteral("targetname"), QStringLiteral("relativefilename") });
                if (filePathProperty != nullptr)
                {
                    targetText = etwToSingleLine(filePathProperty->valueText);
                }
            }
            if (targetText.isEmpty())
            {
                targetText = QStringLiteral("<未知路径>");
            }
            const QString summaryText = QStringLiteral("文件 %1 | %2 | PID=%3 TID=%4")
                .arg(actionText, targetText)
                .arg(pidText)
                .arg(tidText);
            return appendEtwStatusSummary(summaryText, statusText);
        }

        if (resourceTypeText == QStringLiteral("注册表"))
        {
            if (targetText.isEmpty())
            {
                const EtwDecodedPropertyEntry* keyProperty = findFirstEtwProperty(
                    propertyList,
                    QStringList{ QStringLiteral("keyname"), QStringLiteral("keypath"),
                    QStringLiteral("hive"), QStringLiteral("objectname"), QStringLiteral("path") });
                const EtwDecodedPropertyEntry* valueProperty = findFirstEtwProperty(
                    propertyList,
                    QStringList{ QStringLiteral("valuename") });
                if (keyProperty != nullptr)
                {
                    targetText = etwToSingleLine(keyProperty->valueText);
                    if (valueProperty != nullptr)
                    {
                        const QString valueNameText = etwToSingleLine(valueProperty->valueText);
                        if (!valueNameText.isEmpty())
                        {
                            targetText += QStringLiteral("\\") + valueNameText;
                        }
                    }
                }
            }
            if (targetText.isEmpty())
            {
                targetText = QStringLiteral("<未知路径>");
            }
            const QString summaryText = QStringLiteral("注册表 %1 | %2 | PID=%3 TID=%4")
                .arg(actionText, targetText)
                .arg(pidText)
                .arg(tidText);
            return appendEtwStatusSummary(summaryText, statusText);
        }

        if (resourceTypeText == QStringLiteral("进程线程"))
        {
            const EtwDecodedPropertyEntry* processIdProperty = findFirstEtwProperty(
                propertyList,
                QStringList{ QStringLiteral("targetprocessid"), QStringLiteral("newprocessid"),
                QStringLiteral("processid"), QStringLiteral("pid") });
            const EtwDecodedPropertyEntry* threadIdProperty = findFirstEtwProperty(
                propertyList,
                QStringList{ QStringLiteral("targetthreadid"), QStringLiteral("newthreadid"),
                QStringLiteral("tthreadid"), QStringLiteral("ttid"), QStringLiteral("threadid"), QStringLiteral("tid") });
            const EtwDecodedPropertyEntry* parentPidProperty = findFirstEtwProperty(
                propertyList,
                QStringList{ QStringLiteral("parentprocessid"), QStringLiteral("parentid"), QStringLiteral("ppid") });
            const EtwDecodedPropertyEntry* imageProperty = findFirstEtwProperty(
                propertyList,
                QStringList{ QStringLiteral("imagename"), QStringLiteral("imagefilename"),
                QStringLiteral("processname"), QStringLiteral("commandline") });

            const QString processIdText = processIdProperty != nullptr
                ? etwToSingleLine(processIdProperty->valueText)
                : pidText;
            const QString threadIdText = threadIdProperty != nullptr
                ? etwToSingleLine(threadIdProperty->valueText)
                : tidText;

            QString processDisplayText = targetText;
            if (processDisplayText.isEmpty() && imageProperty != nullptr)
            {
                processDisplayText = etwToSingleLine(imageProperty->valueText);
            }

            QString summaryText;
            if (isThreadEvent)
            {
                summaryText = QStringLiteral("线程 %1 | PID=%2 TID=%3")
                    .arg(actionText, processIdText, threadIdText);
                if (!processDisplayText.isEmpty())
                {
                    summaryText += QStringLiteral(" | 进程=%1").arg(processDisplayText);
                }
            }
            else
            {
                summaryText = QStringLiteral("进程 %1 | PID=%2 | TID=%3")
                    .arg(actionText, processIdText, threadIdText);
                if (!processDisplayText.isEmpty())
                {
                    summaryText += QStringLiteral(" | %1").arg(processDisplayText);
                }
                if (parentPidProperty != nullptr)
                {
                    const QString parentPidText = etwToSingleLine(parentPidProperty->valueText);
                    if (!parentPidText.isEmpty())
                    {
                        summaryText += QStringLiteral(" | 父PID=%1").arg(parentPidText);
                    }
                }
            }
            return appendEtwStatusSummary(summaryText, statusText);
        }

        QString targetDisplayText = targetText;
        if (targetDisplayText.isEmpty())
        {
            targetDisplayText = etwToSingleLine(providerNameText);
        }
        if (targetDisplayText.isEmpty())
        {
            targetDisplayText = QStringLiteral("<无目标>");
        }

        QString summaryText = QStringLiteral("%1 | %2 | PID=%3 TID=%4")
            .arg(actionText, targetDisplayText)
            .arg(pidText)
            .arg(tidText);
        if (!resourceTypeText.isEmpty() && resourceTypeText != QStringLiteral("通用"))
        {
            summaryText = QStringLiteral("%1 %2").arg(resourceTypeText, summaryText);
        }
        return appendEtwStatusSummary(summaryText, statusText);
    }



    // buildEtwDetailJson：
    // - 作用：把元信息、语义摘要、属性列表、尾部十六进制兜底打包成 JSON；
    // - 调用：enqueueEtwEventFromRecord 构造“查看返回详情”所需的原始数据。
    QJsonObject buildEtwDetailObject(
        const EVENT_RECORD* eventRecord,
        const QString& providerGuidText,
        const QString& providerNameText,
        const EtwSchemaEntry& schemaEntry,
        const EtwSemanticSummary& semanticSummary,
        const std::vector<EtwDecodedPropertyEntry>& propertyList,
        const ULONG parsedBytes,
        const QString& unparsedTailHexText,
        const bool decodeComplete = true)
    {
        QJsonObject rootObject;

        QJsonObject metaObject;
        QString eventNameText = schemaEntry.eventNameText.trimmed();
        if (eventNameText.isEmpty())
        {
            eventNameText = schemaEntry.taskNameText.trimmed();
        }
        if (eventNameText.isEmpty())
        {
            eventNameText = schemaEntry.opcodeNameText.trimmed();
        }
        if (eventNameText.isEmpty())
        {
            eventNameText = QStringLiteral("Event_%1")
                .arg(static_cast<int>(eventRecord->EventHeader.EventDescriptor.Id));
        }

        metaObject.insert(QStringLiteral("providerGuid"), providerGuidText);
        metaObject.insert(QStringLiteral("providerName"), providerNameText);
        metaObject.insert(QStringLiteral("header_pid"), static_cast<qint64>(eventRecord->EventHeader.ProcessId));
        metaObject.insert(QStringLiteral("header_tid"), static_cast<qint64>(eventRecord->EventHeader.ThreadId));
        metaObject.insert(QStringLiteral("eventId"), static_cast<int>(eventRecord->EventHeader.EventDescriptor.Id));
        metaObject.insert(QStringLiteral("eventName"), eventNameText);
        metaObject.insert(QStringLiteral("task"), static_cast<int>(eventRecord->EventHeader.EventDescriptor.Task));
        metaObject.insert(QStringLiteral("taskName"), schemaEntry.taskNameText);
        metaObject.insert(QStringLiteral("opcode"), static_cast<int>(eventRecord->EventHeader.EventDescriptor.Opcode));
        metaObject.insert(QStringLiteral("opcodeName"), schemaEntry.opcodeNameText);
        metaObject.insert(QStringLiteral("level"), static_cast<int>(eventRecord->EventHeader.EventDescriptor.Level));
        metaObject.insert(
            QStringLiteral("keyword"),
            QStringLiteral("0x%1").arg(
                static_cast<qulonglong>(eventRecord->EventHeader.EventDescriptor.Keyword),
                16,
                16,
                QChar(u'0')).toUpper());
        metaObject.insert(QStringLiteral("version"), static_cast<int>(eventRecord->EventHeader.EventDescriptor.Version));
        metaObject.insert(QStringLiteral("userDataLength"), static_cast<int>(eventRecord->UserDataLength));
        metaObject.insert(QStringLiteral("parsedBytes"), static_cast<int>(parsedBytes));
        metaObject.insert(QStringLiteral("decode_complete"), decodeComplete);
        rootObject.insert(QStringLiteral("meta"), metaObject);

        QJsonObject semanticObject;
        semanticObject.insert(QStringLiteral("resourceType"), semanticSummary.resourceTypeText);
        semanticObject.insert(QStringLiteral("action"), semanticSummary.actionText);
        semanticObject.insert(QStringLiteral("target"), semanticSummary.targetText);
        semanticObject.insert(QStringLiteral("status"), semanticSummary.statusText);
        rootObject.insert(QStringLiteral("semantic"), semanticObject);

        QJsonArray propertyArray;
        for (const EtwDecodedPropertyEntry& property : propertyList)
        {
            QJsonObject propertyObject;
            propertyObject.insert(QStringLiteral("name"), property.propertyNameText);
            propertyObject.insert(QStringLiteral("normalized"), property.normalizedNameText);
            propertyObject.insert(QStringLiteral("meaning"), property.meaningText);
            propertyObject.insert(QStringLiteral("type"), property.inTypeText);
            propertyObject.insert(QStringLiteral("value"), property.valueText);
            propertyObject.insert(
                QStringLiteral("offset"),
                QStringLiteral("0x%1-0x%2")
                .arg(property.beginOffset, 4, 16, QChar(u'0'))
                .arg(property.endOffset, 4, 16, QChar(u'0')));
            propertyObject.insert(QStringLiteral("hexPreview"), property.hexPreviewText);
            propertyObject.insert(QStringLiteral("fallback"), property.parseFallback);
            propertyArray.append(propertyObject);
        }
        rootObject.insert(QStringLiteral("properties"), propertyArray);

        if (!unparsedTailHexText.trimmed().isEmpty())
        {
            QJsonObject rawFallbackObject;
            rawFallbackObject.insert(QStringLiteral("note"), QStringLiteral("存在未解析尾部字节，已按十六进制保留"));
            rawFallbackObject.insert(QStringLiteral("hexDump"), unparsedTailHexText);
            rootObject.insert(QStringLiteral("rawFallback"), rawFallbackObject);
        }

        return rootObject;
    }

    QString etwPropertySingleLineValue(const EtwDecodedPropertyEntry* propertyPointer)
    {
        if (propertyPointer == nullptr)
        {
            return QString();
        }
        return etwSingleLineOrEmpty(propertyPointer->valueText);
    }

    bool etwPropertyToUInt32(const EtwDecodedPropertyEntry* propertyPointer, std::uint32_t* valueOut)
    {
        if (propertyPointer == nullptr || valueOut == nullptr || propertyPointer->parseFallback)
        {
            return false;
        }
        if (propertyPointer->numericAvailable)
        {
            if (propertyPointer->numericValue > std::numeric_limits<std::uint32_t>::max()) return false;
            *valueOut = static_cast<std::uint32_t>(propertyPointer->numericValue);
            return true;
        }
        std::uint64_t parsedValue = 0;
        if (!tryParseUInt64Text(propertyPointer->valueText, parsedValue))
        {
            return false;
        }
        if (parsedValue > std::numeric_limits<std::uint32_t>::max()) return false;
        *valueOut = static_cast<std::uint32_t>(parsedValue);
        return true;
    }

    bool etwPropertyToUInt16(const EtwDecodedPropertyEntry* propertyPointer, std::uint16_t* valueOut)
    {
        std::uint32_t value32 = 0;
        if (!etwPropertyToUInt32(propertyPointer, &value32) || valueOut == nullptr || value32 > 65535U)
        {
            return false;
        }
        *valueOut = static_cast<std::uint16_t>(value32);
        return true;
    }

    void etwAssignIpFieldFromProperty(
        const EtwDecodedPropertyEntry* propertyPointer,
        QString* textOut,
        std::uint32_t* numericOut,
        bool* validOut)
    {
        if (textOut == nullptr || numericOut == nullptr || validOut == nullptr)
        {
            return;
        }
        *textOut = QString();
        *numericOut = 0;
        *validOut = false;
        if (propertyPointer == nullptr)
        {
            return;
        }

        QString ipText;
        if (propertyPointer->numericAvailable)
        {
            ipText = etwIpv4TextFromNumeric(static_cast<std::uint32_t>(propertyPointer->numericValue));
        }
        else
        {
            ipText = etwSingleLineOrEmpty(propertyPointer->valueText);
        }
        *textOut = ipText;
        std::uint32_t parsedIp = 0;
        if (tryParseIpv4Text(ipText, parsedIp))
        {
            *numericOut = parsedIp;
            *validOut = true;
        }
    }

    QString etwInferNetworkProtocol(
        const QString& providerNameText,
        const QString& eventNameText,
        const EtwDecodedPropertyEntry* protocolProperty)
    {
        const QString provider = etwProviderDisplayName(providerNameText, providerNameText).toLower();
        const QString event = normalizeEtwPropertyName(eventNameText);
        const QString propertyText = etwPropertySingleLineValue(protocolProperty);
        if (!propertyText.isEmpty())
        {
            const bool ipNumber = protocolProperty->normalizedNameText == QStringLiteral("ipprotocol")
                || provider == QStringLiteral("microsoft-windows-tcpip") || provider == QStringLiteral("kernel-tcpip")
                || provider == QStringLiteral("kernel-udpip") || provider == QStringLiteral("microsoft-windows-winsock-afd");
            if (ipNumber && propertyText == QStringLiteral("6")) return QStringLiteral("TCP");
            if (ipNumber && propertyText == QStringLiteral("17")) return QStringLiteral("UDP");
            return propertyText;
        }
        // Microsoft-Windows-TCPIP 还记录 UDP/IP 事件，不能只凭 Provider 名把它们都标成 TCP。
        if (event.startsWith(QStringLiteral("udp"))) return QStringLiteral("UDP");
        if (event.startsWith(QStringLiteral("tcp"))) return QStringLiteral("TCP");
        if (provider == QStringLiteral("kernel-udpip")) return QStringLiteral("UDP");
        if (provider == QStringLiteral("kernel-tcpip")) return QStringLiteral("TCP");
        if (provider == QStringLiteral("microsoft-windows-dns-client")) return QStringLiteral("DNS");
        return QString();
    }

    QString etwInferNetworkDirection(
        const QString& eventNameText,
        const EtwDecodedPropertyEntry* directionProperty,
        const EtwDecodedPropertyEntry* opcodeProperty,
        const QString& providerNameText = QString(),
        const int opcodeValue = -1)
    {
        auto directionFromName = [](QString name) -> QString {
            name = normalizeEtwPropertyName(name);
            if (name.endsWith(QStringLiteral("ipv4")) || name.endsWith(QStringLiteral("ipv6"))) name.chop(4);
            if (name == QStringLiteral("send") || name == QStringLiteral("outbound") || name == QStringLiteral("out")
                || name == QStringLiteral("outgoing") || name == QStringLiteral("发送")) return QStringLiteral("Outbound");
            if (name == QStringLiteral("recv") || name == QStringLiteral("receive") || name == QStringLiteral("inbound")
                || name == QStringLiteral("in") || name == QStringLiteral("incoming") || name == QStringLiteral("接收")) return QStringLiteral("Inbound");
            return QString();
        };
        const QString declaredDirection = etwPropertySingleLineValue(directionProperty);
        if (!declaredDirection.isEmpty())
        {
            const QString normalized = directionFromName(declaredDirection);
            return normalized.isEmpty() ? declaredDirection : normalized;
        }
        QString direction = directionFromName(etwPropertySingleLineValue(opcodeProperty));
        if (!direction.isEmpty()) return direction;
        const QString provider = etwProviderDisplayName(providerNameText, providerNameText).toLower();
        if (provider == QStringLiteral("kernel-tcpip") || provider == QStringLiteral("kernel-udpip"))
        {
            if (opcodeValue == 10 || opcodeValue == 26) return QStringLiteral("Outbound");
            if (opcodeValue == 11 || opcodeValue == 27) return QStringLiteral("Inbound");
            if (provider == QStringLiteral("kernel-tcpip"))
            {
                if (opcodeValue == 12 || opcodeValue == 28) return QStringLiteral("Outbound");
                if (opcodeValue == 15 || opcodeValue == 31) return QStringLiteral("Inbound");
            }
        }
        const QString event = normalizeEtwPropertyName(eventNameText);
        direction = directionFromName(event);
        if (!direction.isEmpty()) return direction;
        if (event == QStringLiteral("tcpdatatransfersend")
            || event == QStringLiteral("udpendpointsendmessages") || event == QStringLiteral("tcpsendcomplete")) return QStringLiteral("Outbound");
        if (event == QStringLiteral("tcpdatatransferreceive") || event == QStringLiteral("udpendpointreceivemessages")) return QStringLiteral("Inbound");
        return QString();
    }

    void fillEtwCapturedRowDecodedFields(
        MonitorDock::EtwCapturedEventRow* rowOut,
        const QString& providerNameText,
        const QString& eventNameText,
        const EtwSemanticSummary& semanticSummary,
        const std::vector<EtwDecodedPropertyEntry>& propertyList)
    {
        if (rowOut == nullptr)
        {
            return;
        }

        rowOut->resourceTypeText = etwSingleLineOrEmpty(semanticSummary.resourceTypeText);
        rowOut->actionText = etwSingleLineOrEmpty(semanticSummary.actionText);
        rowOut->targetText = etwSingleLineOrEmpty(semanticSummary.targetText);
        rowOut->statusText = etwSingleLineOrEmpty(semanticSummary.statusText);

        const bool shortIdAliases = rowOut->resourceTypeText == QStringLiteral("进程线程")
            || rowOut->resourceTypeText == QStringLiteral("映像") || rowOut->resourceTypeText == QStringLiteral("文件")
            || rowOut->resourceTypeText == QStringLiteral("网络") || rowOut->resourceTypeText == QStringLiteral("安全审计");
        QStringList processIds{QStringLiteral("targetprocessid"), QStringLiteral("newprocessid"), QStringLiteral("processid")};
        if (shortIdAliases) processIds.push_back(QStringLiteral("pid"));
        rowOut->targetPidValid = etwPropertyToUInt32(findFirstEtwProperty(propertyList, processIds), &rowOut->targetPid);
        QStringList parentIds{QStringLiteral("parentprocessid"), QStringLiteral("ppid")};
        if (rowOut->resourceTypeText == QStringLiteral("进程线程")) parentIds.push_back(QStringLiteral("parentid"));
        rowOut->parentPidValid = etwPropertyToUInt32(findFirstEtwProperty(propertyList, parentIds), &rowOut->parentPid);
        QStringList threadIds{QStringLiteral("targetthreadid"), QStringLiteral("newthreadid"), QStringLiteral("tthreadid"),
            QStringLiteral("ttid"), QStringLiteral("issuingthreadid"), QStringLiteral("threadid")};
        if (shortIdAliases) threadIds.push_back(QStringLiteral("tid"));
        rowOut->targetTidValid = etwPropertyToUInt32(findFirstEtwProperty(propertyList, threadIds), &rowOut->targetTid);

        rowOut->processNameText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("processname"), QStringLiteral("imagename"), QStringLiteral("imagefilename") }));
        rowOut->imagePathText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("imagename"), QStringLiteral("imagefilename"), QStringLiteral("path") }));
        if (rowOut->resourceTypeText == QStringLiteral("映像"))
        {
            rowOut->imagePathText = etwPropertySingleLineValue(findFirstEtwProperty(
                propertyList, QStringList{ QStringLiteral("filename"), QStringLiteral("imageloaded"),
                    QStringLiteral("imagename"), QStringLiteral("imagefilename") }));
            rowOut->processNameText = etwPropertySingleLineValue(findFirstEtwProperty(
                propertyList, QStringList{ QStringLiteral("processname") }));
        }
        rowOut->commandLineText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("commandline"), QStringLiteral("scriptblocktext") }));

        rowOut->filePathText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("openpath"), QStringLiteral("filename"), QStringLiteral("filepath"), QStringLiteral("pathname"),
            QStringLiteral("targetfilename"), QStringLiteral("relativefilename"), QStringLiteral("targetname") }));
        if (rowOut->filePathText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("文件"))
        {
            rowOut->filePathText = rowOut->targetText;
        }
        rowOut->fileOldPathText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("oldfilename") }));
        rowOut->fileNewPathText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("newfilename"), QStringLiteral("targetfilename") }));
        rowOut->fileOperationText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("operation"), QStringLiteral("opcode") }));
        if (rowOut->fileOperationText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("文件"))
        {
            rowOut->fileOperationText = rowOut->actionText;
        }
        rowOut->fileStatusCodeText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("status"), QStringLiteral("ntstatus"), QStringLiteral("result"),
            QStringLiteral("hresult"), QStringLiteral("errorcode"), QStringLiteral("win32error") }));
        if (rowOut->fileStatusCodeText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("文件"))
        {
            rowOut->fileStatusCodeText = rowOut->statusText;
        }
        rowOut->fileAccessMaskText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("desiredaccess"), QStringLiteral("accessmask"), QStringLiteral("shareaccess") }));

        rowOut->registryKeyPathText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("keypath"), QStringLiteral("keyname"), QStringLiteral("hive"),
            QStringLiteral("objectname"), QStringLiteral("path") }));
        if (rowOut->registryKeyPathText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("注册表"))
        {
            rowOut->registryKeyPathText = rowOut->targetText;
        }
        rowOut->registryValueNameText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("valuename") }));
        rowOut->registryHiveText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("hive") }));
        rowOut->registryOperationText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("operation"), QStringLiteral("opcode") }));
        if (rowOut->registryOperationText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("注册表"))
        {
            rowOut->registryOperationText = rowOut->actionText;
        }
        rowOut->registryStatusText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("status"), QStringLiteral("ntstatus"), QStringLiteral("result"),
            QStringLiteral("hresult"), QStringLiteral("errorcode"), QStringLiteral("win32status") }));
        if (rowOut->registryStatusText.isEmpty() && rowOut->resourceTypeText == QStringLiteral("注册表"))
        {
            rowOut->registryStatusText = rowOut->statusText;
        }

        const EtwDecodedPropertyEntry* sourceIpProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("sourceaddress"), QStringLiteral("saddr"), QStringLiteral("srcaddr") });
        const EtwDecodedPropertyEntry* destinationIpProperty = findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("destaddress"), QStringLiteral("daddr"), QStringLiteral("dstaddr") });
        etwAssignIpFieldFromProperty(
            rowOut->resourceTypeText == QStringLiteral("网络") ? sourceIpProperty : nullptr,
            &rowOut->sourceIpText,
            &rowOut->sourceIpValue,
            &rowOut->sourceIpValid);
        etwAssignIpFieldFromProperty(
            rowOut->resourceTypeText == QStringLiteral("网络") ? destinationIpProperty : nullptr,
            &rowOut->destinationIpText,
            &rowOut->destinationIpValue,
            &rowOut->destinationIpValid);

        rowOut->sourcePortValid = etwPropertyToUInt16(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("sourceport"), QStringLiteral("sport"), QStringLiteral("srcport") }),
            &rowOut->sourcePort);
        rowOut->destinationPortValid = etwPropertyToUInt16(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("destport"), QStringLiteral("dport"), QStringLiteral("dstport") }),
            &rowOut->destinationPort);

        rowOut->protocolText = rowOut->resourceTypeText == QStringLiteral("网络") ? etwInferNetworkProtocol(
            providerNameText,
            eventNameText,
            findFirstEtwProperty(propertyList, QStringList{ QStringLiteral("ipprotocol"), QStringLiteral("protocol") })) : QString();
        rowOut->directionText = rowOut->resourceTypeText == QStringLiteral("网络") ? etwInferNetworkDirection(
            eventNameText,
            findFirstEtwProperty(propertyList, QStringList{ QStringLiteral("direction") }),
            findFirstEtwProperty(propertyList, QStringList{ QStringLiteral("opcode"), QStringLiteral("operation") }),
            providerNameText, rowOut->opcode) : QString();
        rowOut->domainText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("domainname"), QStringLiteral("queryname"), QStringLiteral("fqdn"), QStringLiteral("url") }));
        rowOut->hostText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("hostname"), QStringLiteral("host"), QStringLiteral("server") }));

        rowOut->auditResultText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("auditresult"), QStringLiteral("result"), QStringLiteral("status"),
            QStringLiteral("outcome"), QStringLiteral("ntstatus") }));
        if (rowOut->auditResultText.isEmpty())
        {
            rowOut->auditResultText = rowOut->statusText;
        }
        rowOut->userText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("username"), QStringLiteral("accountname"), QStringLiteral("user"),
            QStringLiteral("userid"), QStringLiteral("subjectusername") }));
        rowOut->sidText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("sid"), QStringLiteral("usersid"), QStringLiteral("subjectusersid") }));
        QStringList securityPids{QStringLiteral("subjectprocessid"), QStringLiteral("processid")};
        QStringList securityTids{QStringLiteral("subjectthreadid"), QStringLiteral("threadid")};
        if (rowOut->resourceTypeText == QStringLiteral("安全审计"))
        {
            securityPids.push_back(QStringLiteral("pid"));
            securityTids.push_back(QStringLiteral("tid"));
        }
        rowOut->securityPidValid = etwPropertyToUInt32(findFirstEtwProperty(propertyList, securityPids), &rowOut->securityPid);
        rowOut->securityTidValid = etwPropertyToUInt32(findFirstEtwProperty(propertyList, securityTids), &rowOut->securityTid);
        rowOut->securityLevelText = rowOut->levelText;

        rowOut->scriptHostProcessText = rowOut->processNameText;
        if (rowOut->scriptHostProcessText.isEmpty())
        {
            rowOut->scriptHostProcessText = rowOut->imagePathText;
        }
        rowOut->scriptKeywordText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("scriptblocktext"), QStringLiteral("commandline"),
            QStringLiteral("query"), QStringLiteral("querytext") }));
        rowOut->scriptTaskNameText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("taskname"), QStringLiteral("scheduledtaskname"), QStringLiteral("task") }));
        rowOut->wmiClassNameText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("classname"), QStringLiteral("class"), QStringLiteral("wmiclass") }));
        rowOut->wmiNamespaceText = etwPropertySingleLineValue(findFirstEtwProperty(
            propertyList,
            QStringList{ QStringLiteral("namespace"), QStringLiteral("wminamespace") }));

        rowOut->decodedReady = true;
        etwUpdateRelatedIdentity(rowOut);
    }

    // 100ns 时间戳文本格式化：直接输出 FILETIME 基准整数，满足计划要求。
    QString etwTimestamp100nsText(const EVENT_RECORD* eventRecord)
    {
        if (eventRecord == nullptr)
        {
            return now100nsText();
        }
        return QString::number(static_cast<qulonglong>(eventRecord->EventHeader.TimeStamp.QuadPart));
    }

    ks::ui::FieldNode monitorJsonNode(const QString& name, const QJsonValue& value)
    {
        ks::ui::FieldNode node;
        node.name = name;
        node.translateName = false;
        if (value.isObject())
        {
            node.kind = ks::ui::FieldNode::Kind::Section;
            const QJsonObject object = value.toObject();
            for (auto it = object.begin(); it != object.end(); ++it)
                node.children.push_back(monitorJsonNode(it.key(), it.value()));
        }
        else if (value.isArray())
        {
            node.kind = ks::ui::FieldNode::Kind::Section;
            const QJsonArray array = value.toArray();
            for (qsizetype i = 0; i < array.size(); ++i)
                node.children.push_back(monitorJsonNode(QString::number(i), array.at(i)));
        }
        else node.value = value.isNull() || value.isUndefined() ? QStringLiteral("null") : value.toVariant().toString();
        return node;
    }

    class EtwEventTableModel final : public QAbstractTableModel
    {
    public:
        using Row = MonitorDock::EtwCapturedEventRow;
        explicit EtwEventTableModel(std::deque<Row>* rows, QObject* parent)
            : QAbstractTableModel(parent), m_rows(rows) {}
        int rowCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() ? 0 : static_cast<int>(m_rows->size()); }
        int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 7; }
        static QString cellText(const Row& row, const int column)
        {
            switch (column) {
            case 0: return row.timestampText;
            case 1: return row.providerName;
            case 2: return QString::number(row.eventId);
            case 3: return row.eventName;
            case 4: return row.pidTidText;
            case 5: return row.detailSummary;
            case 6: return row.activityId;
            default: return {};
            }
        }
        QVariant data(const QModelIndex& index, const int role = Qt::DisplayRole) const override
        {
            if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()
                || index.column() < 0 || index.column() >= 7) return {};
            const Row& row = (*m_rows)[static_cast<std::size_t>(index.row())];
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole) return cellText(row, index.column());
            if (role == Qt::UserRole && index.column() == 5) return QVariant::fromValue(row.detailObject);
            return {};
        }
        QVariant headerData(const int section, const Qt::Orientation orientation,
            const int role = Qt::DisplayRole) const override
        {
            if (orientation == Qt::Vertical) {
                if (section < 0 || section >= rowCount()) return {};
                if (role == Qt::TextAlignmentRole) return int(Qt::AlignRight | Qt::AlignVCenter);
                const auto sequence = (*m_rows)[static_cast<std::size_t>(section)].archiveSequence;
                if (role == Qt::DisplayRole) return QString::number(sequence ? sequence : static_cast<std::uint64_t>(section + 1));
                return {};
            }
            if (role != Qt::DisplayRole || section < 0 || section >= m_headers.size()) return {};
            return ks::i18n::sourceText(m_headers.at(section));
        }
        void setHeaders(QStringList headers) { m_headers = std::move(headers); }
        void replace(std::deque<Row> rows)
        {
            auto retired = std::make_shared<std::deque<Row>>();
            beginResetModel(); retired->swap(*m_rows); m_rows->swap(rows); endResetModel();
            QThreadPool::globalInstance()->start([retired = std::move(retired)]() {});
        }
        void trimFront(const int count)
        {
            if (count <= 0) return;
            beginRemoveRows({}, 0, count - 1);
            auto retired = std::make_shared<std::deque<Row>>();
            for (int i = 0; i < count; ++i) { retired->push_back(std::move(m_rows->front())); m_rows->pop_front(); }
            endRemoveRows(); QThreadPool::globalInstance()->start([retired = std::move(retired)]() {});
        }
        void beginAppend(const int count) { beginInsertRows({}, rowCount(), rowCount() + count - 1); }
        void endAppend() { endInsertRows(); }
    private:
        std::deque<Row>* m_rows;
        QStringList m_headers;
    };

    // buildEtwRowDetailText：
    // - 作用：把 ETW 事件表某一行格式化为可读详情文本；
    // - 调用：右键“查看返回详情”和双击事件行时复用。
    monitor_text_viewer::MonitorDocument buildEtwRowDetailText(QTableView* eventTable, const int row)
    {
        if (eventTable == nullptr || row < 0 || row >= eventTable->model()->rowCount()) return {};
        const auto itemTextAt = [eventTable, row](const int column) -> QString {
            return eventTable->model()->index(row, column).data().toString();
        };
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("事件"));
        document.field(QStringLiteral("时间(100ns)"), itemTextAt(0));
        document.field(QStringLiteral("Provider"), itemTextAt(1));
        document.field(QStringLiteral("事件ID"), itemTextAt(2));
        document.field(QStringLiteral("事件名"), itemTextAt(3));
        document.field(QStringLiteral("PID / TID"), itemTextAt(4));
        document.field(QStringLiteral("ActivityId"), itemTextAt(6));
        const QJsonObject snapshot = eventTable->model()->index(row, 5).data(Qt::UserRole).value<QJsonObject>();
        document.nodes.push_back(monitorJsonNode(QStringLiteral("ETW"), snapshot));
        const QJsonValue raw = snapshot.value(QStringLiteral("rawFallback"));
        const QString rawPayload = raw.isString() ? raw.toString() : raw.toObject().value(QStringLiteral("hexDump")).toString();
        return {document, rawPayload};
    }

    // buildWmiRowDetailText：
    // - 作用：把 WMI 结果表某一行格式化为可读详情文本；
    // - 调用：右键“查看返回详情”、双击事件行和文本查看窗口复用。
    monitor_text_viewer::MonitorDocument buildWmiRowDetailText(QTableWidget* eventTable, const int row)
    {
        if (eventTable == nullptr || row < 0 || row >= eventTable->rowCount())
        {
            return {};
        }

        const auto itemTextAt = [eventTable, row](const int column) -> QString {
            QTableWidgetItem* itemPointer = eventTable->item(row, column);
            return itemPointer != nullptr ? itemPointer->text() : QString();
        };

        ks::ui::FieldDocument contentText;
        contentText.field(QStringLiteral("时间戳"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(itemTextAt(0))));
        contentText.field(QStringLiteral("事件来源"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(itemTextAt(1))));
        contentText.field(QStringLiteral("事件类"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(itemTextAt(2))));
        contentText.field(QStringLiteral("PID / 进程"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(itemTextAt(3))));
        contentText.section(QStringLiteral("返回详情"));

        if (const QTableWidgetItem* detail = eventTable->item(row, 4))
            contentText.nodes += detail->data(Qt::UserRole).value<ks::ui::FieldDocument>().nodes;
        return {contentText, {}};
    }
}

MonitorDock::MonitorDock(QWidget* parent)
    : QWidget(parent)
{
    kLogEvent event;
    info << event << "[MonitorDock] 构造开始。" << eol;

    initializeUi();
    initializeConnections();
    ks::ui::BackgroundTaskRegistry::instance().addExternal(QStringLiteral("monitor.wmi_events"),
        QStringLiteral("WMI 事件订阅"), QStringLiteral("监控"), this,
        {[this]() { return m_wmiSubscribeRunning.load(); },
         [this]() { return m_wmiSubscribePaused.load(); },
         [this](bool paused) {
             if (!m_wmiPauseSubscribeButton || !m_wmiPauseSubscribeButton->isEnabled()) return false;
             if (m_wmiSubscribePaused.load() != paused) m_wmiPauseSubscribeButton->click();
             return m_wmiSubscribePaused.load() == paused;
         }}, QStringLiteral("通过原有订阅流程暂停或继续；停止与过滤条件仍在 WMI 页面管理。"));
    ks::ui::BackgroundTaskRegistry::instance().addExternal(QStringLiteral("monitor.etw_events"),
        QStringLiteral("ETW 事件捕获"), QStringLiteral("监控"), this,
        {[this]() { return m_etwCaptureRunning.load(); },
         [this]() { return m_etwCapturePaused.load(); },
         [this](bool paused) {
             if (!m_etwPauseButton || !m_etwPauseButton->isEnabled()) return false;
             if (m_etwCapturePaused.load() != paused) m_etwPauseButton->click();
             return m_etwCapturePaused.load() == paused;
         }}, QStringLiteral("通过原有捕获流程暂停或继续；停止、归档与过滤仍在 ETW 页面管理。"));

    // 顶部四宫格性能图已迁移到“监视面板”Dock（MonitorPanelWidget），
    // 当前 MonitorDock 仅负责 WMI/ETW 实时监控逻辑。

    // WMI 事件表刷新节流：后台线程先入队，主线程按 100ms 批量刷入，避免事件风暴卡 UI。
    m_wmiUiUpdateTimer = new QTimer(this);
    m_wmiUiUpdateTimer->setInterval(100);
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_monitor_wmi_drain;
    taskPolicy_monitor_wmi_drain.canPause = false;
    taskPolicy_monitor_wmi_drain.canChangeInterval = false;
    taskPolicy_monitor_wmi_drain.minimumIntervalMs = 1;
    taskPolicy_monitor_wmi_drain.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    // 分组写所属页面（监控），与限制说明里的“所属页面”对应。
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("monitor.wmi_drain"), QStringLiteral("WMI 事件排空"),
        QStringLiteral("监控"), m_wmiUiUpdateTimer, std::move(taskPolicy_monitor_wmi_drain));
    connect(m_wmiUiUpdateTimer, &QTimer::timeout, this, [this]() {
        flushWmiPendingRows();
    });

    kLogEvent finishEvent;
    info << finishEvent << "[MonitorDock] 构造完成。" << eol;
}

void MonitorDock::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);

    // 首次显示只触发当前子页所需的发现任务：
    // - 默认停留在“进程定向”时不拉起 WMI/ETW 枚举；
    // - 用户切到 WMI/ETW 页时再后台刷新，避免首次点击 MonitorDock 后并发启动四路发现。
    QTimer::singleShot(80, this, [this]()
    {
        triggerDeferredDiscoveryForCurrentTab();
    });
}

bool MonitorDock::event(QEvent* eventPointer)
{
    // 主题切换会更新全局 palette，折叠面板使用动态样式表，需要在事件到达时重新拼接。
    const bool handled = QWidget::event(eventPointer);
    if (eventPointer != nullptr
        && (eventPointer->type() == QEvent::PaletteChange
            || eventPointer->type() == QEvent::ApplicationPaletteChange
            || eventPointer->type() == QEvent::StyleChange))
    {
        // 折叠面板自身绑定主题；这里只维护 ETW 配置区域的高度约束。
        updateEtwCollapseHeight();
    }
    return handled;
}

void MonitorDock::ensureDirectKernelCallTabInitialized()
{
    if (m_directKernelCallWidget != nullptr || m_directKernelCallHostPage == nullptr)
    {
        if (m_directKernelCallHostPage != nullptr && m_directKernelCallHostPage->isVisible())
        {
            ks::ui::PrepareWidgetThemeBindingsForShow(m_directKernelCallHostPage);
        }
        return;
    }
    // 仅真实构造/挂载需要完成守卫；热切只消费已有 dirty。
    const ks::ui::ScopedWidgetThemePreparation themePreparation(m_directKernelCallHostPage);

    QVBoxLayout* hostLayout = qobject_cast<QVBoxLayout*>(m_directKernelCallHostPage->layout());
    if (hostLayout == nullptr)
    {
        hostLayout = new QVBoxLayout(m_directKernelCallHostPage);
        hostLayout->setContentsMargins(0, 0, 0, 0);
        hostLayout->setSpacing(0);
    }

    // 清理占位控件：直接内核调用页会在构造时解析 syscall 映射，按需创建可避开 MonitorDock 首次点击。
    while (QLayoutItem* itemPointer = hostLayout->takeAt(0))
    {
        QWidget* itemWidget = itemPointer->widget();
        if (itemWidget != nullptr)
        {
            itemWidget->deleteLater();
        }
        delete itemPointer;
    }

    m_directKernelCallWidget = new DirectKernelCallMonitorWidget(m_directKernelCallHostPage);
    m_directKernelCallHostPage->setProperty("ksword_page_frame_host", true); // 只标记此明确惰性壳。
    hostLayout->addWidget(m_directKernelCallWidget, 1);
}

void MonitorDock::ensureKernelCallbackTabInitialized()
{
    if (m_kernelCallbackWidget != nullptr || m_kernelCallbackHostPage == nullptr)
    {
        if (m_kernelCallbackHostPage != nullptr && m_kernelCallbackHostPage->isVisible())
        {
            ks::ui::PrepareWidgetThemeBindingsForShow(m_kernelCallbackHostPage);
        }
        return;
    }
    // 仅真实构造/挂载需要完成守卫；热切只消费已有 dirty。
    const ks::ui::ScopedWidgetThemePreparation themePreparation(m_kernelCallbackHostPage);

    QVBoxLayout* hostLayout = qobject_cast<QVBoxLayout*>(m_kernelCallbackHostPage->layout());
    if (hostLayout == nullptr)
    {
        hostLayout = new QVBoxLayout(m_kernelCallbackHostPage);
        hostLayout->setContentsMargins(0, 0, 0, 0);
        hostLayout->setSpacing(0);
    }
    while (QLayoutItem* itemPointer = hostLayout->takeAt(0))
    {
        if (QWidget* itemWidget = itemPointer->widget(); itemWidget != nullptr)
        {
            itemWidget->deleteLater();
        }
        delete itemPointer;
    }

    m_kernelCallbackWidget = new KernelCallbackMonitorWidget(m_kernelCallbackHostPage);
    m_kernelCallbackHostPage->setProperty("ksword_page_frame_host", true);
    hostLayout->addWidget(m_kernelCallbackWidget, 1);
}

void MonitorDock::ensureWinApiTabInitialized()
{
    if (m_winApiPage == nullptr)
    {
        return;
    }
    if (m_winApiWidget != nullptr)
    {
        const QPointer<QWidget> page(m_winApiPage); // 激活回调允许关闭宿主。
        m_winApiWidget->notifyPageActivated();
        if (page != nullptr && page->isVisible())
        {
            ks::ui::PrepareWidgetThemeBindingsForShow(page.data());
        }
        return;
    }
    // 首次挂载和业务激活完成之后才准备真正可见分支。
    const ks::ui::ScopedWidgetThemePreparation themePreparation(m_winApiPage);

    if (m_winApiWidget == nullptr)
    {
        QVBoxLayout* hostLayout = qobject_cast<QVBoxLayout*>(m_winApiPage->layout());
        if (hostLayout == nullptr)
        {
            hostLayout = new QVBoxLayout(m_winApiPage);
            hostLayout->setContentsMargins(0, 0, 0, 0);
            hostLayout->setSpacing(0);
        }

        m_winApiWidget = new WinAPIDock(m_winApiPage);
        m_winApiPage->setProperty("ksword_page_frame_host", true);
        hostLayout->addWidget(m_winApiWidget, 1);
    }

    m_winApiWidget->notifyPageActivated();
}

void MonitorDock::triggerDeferredDiscoveryForCurrentTab()
{
    if (m_sideTabWidget == nullptr)
    {
        return;
    }

    QWidget* currentPage = m_sideTabWidget->currentWidget();
    // 首次真实激活时准备工作台；文件读取仍需用户明确发起。
    if (currentPage == m_behaviorAnalysisPage)
    {
        ensureBehaviorAnalysisTabInitialized();
        return;
    }
    if (currentPage == m_arkRiskCenterPage && m_arkRiskExportOperation) {
        const QPointer<MonitorDock> guard(this);
        m_arkRiskExportOperation->reconcile();
        if (!guard) return;
    }
    if (currentPage == m_wmiPage && !m_wmiInitialDiscoveryDone)
    {
        m_wmiInitialDiscoveryDone = true;
        refreshWmiProvidersAsync();
        refreshWmiEventClassesAsync();
        return;
    }

    if (currentPage == m_etwPage && !m_etwInitialDiscoveryDone)
    {
        m_etwInitialDiscoveryDone = true;
        refreshEtwProvidersAsync();
        refreshEtwSessionsAsync();
        return;
    }

    if (currentPage == m_arkRiskCenterPage)
    {
        // 进入风险中心：先接手共享快照（首页深度体检可能刚采集过），
        // 只有完全没有数据、也没有采集在进行时才自动刷新一次（实现见 MonitorDock.ArkRiskVerdict.cpp）。
        enterArkRiskCenterPage();
    }
}

QWidget* MonitorDock::monitorNavigationPage(const QString& key) const
{
    if (key == QStringLiteral("process-trace")) return m_processTraceWidget;
    if (key == QStringLiteral("kernel-callback")) return m_kernelCallbackHostPage;
    if (key == QStringLiteral("direct-kernel-call")) return m_directKernelCallHostPage;
    if (key == QStringLiteral("winapi")) return m_winApiPage;
    if (key == QStringLiteral("wmi")) return m_wmiPage;
    if (key == QStringLiteral("etw")) return m_etwPage;
    if (key == QStringLiteral("ark-risk")) return m_arkRiskCenterPage;
    if (key == QLatin1String(ks::monitor::BehaviorAnalysisRootId)) return m_behaviorAnalysisPage;
    return nullptr;
}

ks::ui::PageNavigationCatalog MonitorDock::navigationCatalog(const MonitorDock* existing)
{
    ks::ui::PageNavigationCatalog result;
    result.reserve(static_cast<qsizetype>(ks::monitor::MonitorNavigationSpecs.size()));
    for (const auto& spec : ks::monitor::MonitorNavigationSpecs)
    {
        ks::ui::PageNavigationDescriptor page;
        page.id = QString::fromLatin1(spec.id);
        page.parentId = QString::fromLatin1(spec.parent);
        page.title = ks::monitor::MonitorNavigationTitle(spec);
        page.searchTexts = QString::fromLatin1(spec.search).split(QChar('|'));
        page.searchTexts.append(page.id);
        page.current = spec.defaultCurrent;
        QTabWidget* tabs = nullptr;
        QWidget* target = nullptr;
        if (existing)
        {
            if (page.parentId.isEmpty()) {
                tabs = existing->m_sideTabWidget;
                target = existing->monitorNavigationPage(page.id);
            }
            else {
                // 子目录只查询各自父页已创建的真实 Tab；未实例化时保留冷目录。
                if (page.parentId == QLatin1String(ks::monitor::BehaviorAnalysisRootId))
                    tabs = existing->m_behaviorAnalysisWidget ? existing->m_behaviorAnalysisWidget->navigationTabs() : nullptr;
                else if (existing->m_winApiWidget && page.parentId == QLatin1String("winapi"))
                    tabs = existing->m_winApiWidget->m_resultTabs;
                for (int index = 0; tabs && index < tabs->count(); ++index)
                    if (tabs->widget(index)->property("ksword_monitor_navigation_id").toString() == page.id)
                    { target = tabs->widget(index); break; }
            }
        }
        if (tabs) {
            const int index = target ? tabs->indexOf(target) : -1;
            if (index >= 0) {
                page.title = tabs->tabText(index);
                page.visible = tabs->isTabVisible(index);
                page.enabled = tabs->isTabEnabled(index) && target->isEnabled();
                page.current = tabs->currentWidget() == target;
            }
            else { page.visible = false; page.enabled = false; page.current = false; }
        }
        result.append(std::move(page));
    }
    return result;
}

QWidget* MonitorDock::activateNavigationDescriptor(const QString& id)
{
    const auto* spec = ks::monitor::FindMonitorNavigationSpec(id);
    if (!spec || !m_sideTabWidget) return nullptr;
    const auto catalog = ks::ui::ResolvePageNavigationCatalog(navigationCatalog(this), QStringLiteral("监控"));
    if (!catalog) return nullptr;
    bool available = false;
    for (const auto& page : *catalog)
        if (page.page.id == id) { available = page.page.visible && page.page.enabled; break; }
    if (!available) return nullptr;
    const QString rootId = *spec->parent ? QString::fromLatin1(spec->parent) : id;
    activateMonitorTab(rootId); // Existing user navigation owns the actual lazy factory and discovery.
    if (!*spec->parent) return monitorNavigationPage(rootId);
    // 选择真实子页，行为追踪跳转不触发 WinAPI 工厂。
    auto* tabs = rootId == QLatin1String(ks::monitor::BehaviorAnalysisRootId)
        ? (m_behaviorAnalysisWidget ? m_behaviorAnalysisWidget->navigationTabs() : nullptr)
        : (m_winApiWidget ? m_winApiWidget->m_resultTabs : nullptr);
    if (!tabs) return nullptr;
    for (int index = 0; index < tabs->count(); ++index)
        if (tabs->widget(index)->property("ksword_monitor_navigation_id").toString() == id) {
            if (!tabs->isTabVisible(index) || !tabs->isTabEnabled(index) || !tabs->widget(index)->isEnabled()) return nullptr;
            tabs->setCurrentIndex(index);
            return tabs->widget(index);
        }
    return nullptr;
}

namespace {
    [[maybe_unused]] const bool monitorCatalogRegistered =
        ks::ui::RegisterTypedPageNavigationCatalog<MonitorDock>(QStringLiteral("monitor"));
}

void MonitorDock::activateMonitorTab(const QString& tabKey)
{
    if (m_sideTabWidget == nullptr)
    {
        return;
    }

    const QString normalizedKey = tabKey.trimmed().toLower();
    if (normalizedKey == QLatin1String(ks::monitor::BehaviorAnalysisRootId) && m_behaviorAnalysisPage)
    {
        ensureBehaviorAnalysisTabInitialized();
        m_sideTabWidget->setCurrentWidget(m_behaviorAnalysisPage);
        return;
    }
    if (normalizedKey == QStringLiteral("kernel-callback")
        || normalizedKey == QStringLiteral("kernelcallback")
        || normalizedKey == QStringLiteral("callback"))
    {
        if (m_kernelCallbackHostPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_kernelCallbackHostPage);
            QTimer::singleShot(0, this, [this]()
            {
                ensureKernelCallbackTabInitialized();
            });
        }
        return;
    }
    if (normalizedKey == QStringLiteral("direct-kernel-call")
        || normalizedKey == QStringLiteral("directkernelcall")
        || normalizedKey == QStringLiteral("syscall"))
    {
        if (m_directKernelCallHostPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_directKernelCallHostPage);
            // 程序化跳转也保持“先切页、后加载”，避免启动默认页配置为 syscall 时阻塞主窗口。
            QTimer::singleShot(0, this, [this]()
            {
                ensureDirectKernelCallTabInitialized();
            });
        }
        return;
    }
    if (normalizedKey == QStringLiteral("winapi"))
    {
        ensureWinApiTabInitialized();
        if (m_winApiPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_winApiPage);
        }
        return;
    }
    if (normalizedKey == QStringLiteral("wmi"))
    {
        if (m_wmiPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_wmiPage);
        }
        return;
    }
    if (normalizedKey == QStringLiteral("etw"))
    {
        if (m_etwPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_etwPage);
        }
        return;
    }
    if (normalizedKey == QStringLiteral("ark-risk") ||
        normalizedKey == QStringLiteral("risk") ||
        normalizedKey == QStringLiteral("ark-risk-center"))
    {
        if (m_arkRiskCenterPage != nullptr)
        {
            m_sideTabWidget->setCurrentWidget(m_arkRiskCenterPage);
        }
        return;
    }

    if (m_processTraceWidget != nullptr)
    {
        m_sideTabWidget->setCurrentWidget(m_processTraceWidget);
    }
}

MonitorDock::~MonitorDock()
{
    if (m_wmiTableExport) m_wmiTableExport->close();
    if (m_wmiFilterProjection) m_wmiFilterProjection->close();
    if (m_arkRiskExportOperation) m_arkRiskExportOperation->close();
    if (m_arkRiskDispatcher) m_arkRiskDispatcher->close();
    // 风险中心：先关投递器再注销快照监听者，迟到的通知只会投递到已关闭的投递器而什么都不做；
    // 同时置位取消标记，比本页活得久的采集线程在下一路来源前停下。
    if (m_arkRiskSnapshotListenerId != 0U)
    {
        removeArkRiskSnapshotListener(m_arkRiskSnapshotListenerId);
        m_arkRiskSnapshotListenerId = 0U;
    }
    if (m_arkRiskCancelFlag)
    {
        m_arkRiskCancelFlag->store(true);
    }
    ++m_arkRiskProjectionTicket;
    // 析构阶段必须同步等待线程退出，防止对象释放后后台线程仍访问成员。
    stopWmiSubscriptionInternal(true);
    stopEtwCaptureInternal(true);
    cancelAndWaitEtwArchiveBackgroundTasks();

    if (m_wmiUiUpdateTimer != nullptr)
    {
        m_wmiUiUpdateTimer->stop();
    }

    if (m_etwUiUpdateTimer != nullptr)
    {
        m_etwUiUpdateTimer->stop();
    }

    if (m_perfUpdateTimer != nullptr)
    {
        m_perfUpdateTimer->stop();
    }

    // 析构时释放 PDH 查询句柄，避免系统计数器句柄泄漏。
    if (m_diskPerfQueryHandle != nullptr)
    {
        ::PdhCloseQuery(reinterpret_cast<PDH_HQUERY>(m_diskPerfQueryHandle));
        m_diskPerfQueryHandle = nullptr;
        m_diskReadCounterHandle = nullptr;
        m_diskWriteCounterHandle = nullptr;
    }
}

void MonitorDock::initializeUi()
{
    // 根布局和总 Tab：
    // - 监控页本体包含“进程定向 / WinAPI / WMI / ETW”四个标签；
    // - 性能四宫格图已经独立到左下角“监视面板”Dock。
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0); // 惰性监控页共用一次内容框架留白。
    m_rootLayout->setSpacing(6);

    m_sideTabWidget = new QTabWidget(this);
    // 主Tab直接承接监控工作区方框，页内事件/结果Tab只保留自身留白。
    ks::ui::StyleSquarePageTabsFrame(m_sideTabWidget);
    m_rootLayout->addWidget(m_sideTabWidget, 1);

    m_processTraceWidget = new ProcessTraceMonitorWidget(m_sideTabWidget);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_processTraceWidget, QStringLiteral("process-trace"));

    m_kernelCallbackHostPage = new QWidget(m_sideTabWidget);
    QVBoxLayout* kernelCallbackHostLayout = new QVBoxLayout(m_kernelCallbackHostPage);
    kernelCallbackHostLayout->setContentsMargins(0, 0, 0, 0);
    kernelCallbackHostLayout->setSpacing(0);
    kernelCallbackHostLayout->addWidget(
        createMonitorDeferredPlaceholder(
            m_kernelCallbackHostPage,
            QStringLiteral("内核回调监控待加载"),
            QStringLiteral("切换到本页后再连接驱动并创建回调事件界面。")),
        1);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_kernelCallbackHostPage, QStringLiteral("kernel-callback"));

    m_directKernelCallHostPage = new QWidget(m_sideTabWidget);
    QVBoxLayout* directKernelCallHostLayout = new QVBoxLayout(m_directKernelCallHostPage);
    directKernelCallHostLayout->setContentsMargins(0, 0, 0, 0);
    directKernelCallHostLayout->setSpacing(0);
    directKernelCallHostLayout->addWidget(
        createMonitorDeferredPlaceholder(
            m_directKernelCallHostPage,
            QStringLiteral("直接内核调用待加载"),
            QStringLiteral("切换到本页后再解析 syscall 映射并创建 ETW 采集界面。")),
        1);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_directKernelCallHostPage, QStringLiteral("direct-kernel-call"));

    m_winApiPage = new QWidget(m_sideTabWidget);
    QVBoxLayout* winApiPageLayout = new QVBoxLayout(m_winApiPage);
    winApiPageLayout->setContentsMargins(0, 0, 0, 0);
    winApiPageLayout->setSpacing(0);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_winApiPage, QStringLiteral("winapi"));

    initializeWmiTab();
    initializeEtwTab();
    initializeArkRiskCenterTab();

    // 目录只创建轻量宿主，保持其它监控页的原顺序和默认选择。
    m_behaviorAnalysisPage = new QWidget(m_sideTabWidget);
    m_behaviorAnalysisPage->setProperty("ksword_page_frame_host", true);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_behaviorAnalysisPage,
        QString::fromLatin1(ks::monitor::BehaviorAnalysisRootId));
}

void MonitorDock::initializePerformancePanel()
{
    // 顶部性能面板：2x2 布局展示 CPU/内存条形图 + 磁盘/网络折线图。
    m_perfPanel = new QWidget(this);
    m_perfPanelLayout = new QGridLayout(m_perfPanel);
    m_perfPanelLayout->setContentsMargins(0, 0, 0, 0);
    m_perfPanelLayout->setHorizontalSpacing(6);
    m_perfPanelLayout->setVerticalSpacing(6);
    m_rootLayout->addWidget(m_perfPanel, 0);

    auto createBarChartView = [this](const QString& titleText, const QColor& barColor, QBarSet** barSetOut, QChartView** chartViewOut) {
        QBarSet* barSet = new QBarSet(QStringLiteral("Usage"));
        barSet->append(0.0);
        barSet->setColor(barColor);
        barSet->setBorderColor(barColor);

        QBarSeries* barSeries = new QBarSeries();
        barSeries->append(barSet);

        QChart* chart = new QChart();
        chart->addSeries(barSeries);
        chart->setTitle(titleText);
        chart->legend()->hide();
        chart->setBackgroundRoundness(0);
        chart->setBackgroundVisible(false);
        chart->setMargins(QMargins(0, 0, 0, 0));

        QBarCategoryAxis* axisX = new QBarCategoryAxis(chart);
        axisX->append(QStringList{ ks::i18n::sourceText(QStringLiteral("当前")) });
        axisX->setLabelsVisible(false);
        axisX->setGridLineVisible(false);

        QValueAxis* axisY = new QValueAxis(chart);
        axisY->setRange(0.0, 100.0);
        axisY->setLabelsVisible(false);
        axisY->setGridLineVisible(false);
        axisY->setMinorGridLineVisible(false);

        chart->addAxis(axisX, Qt::AlignBottom);
        chart->addAxis(axisY, Qt::AlignLeft);
        barSeries->attachAxis(axisX);
        barSeries->attachAxis(axisY);

        QChartView* chartView = new QChartView(chart, m_perfPanel);
        chartView->setRenderHint(QPainter::Antialiasing, true);
        chartView->setMinimumHeight(140);
        chartView->setFrameShape(QFrame::NoFrame);

        if (barSetOut != nullptr)
        {
            *barSetOut = barSet;
        }
        if (chartViewOut != nullptr)
        {
            *chartViewOut = chartView;
        }
    };

    auto createLineChartView =
        [this](const QString& titleText,
            const QColor& firstColor,
            const QColor& secondColor,
            const QString& firstSeriesName,
            const QString& secondSeriesName,
            QLineSeries** firstSeriesOut,
            QLineSeries** secondSeriesOut,
            QValueAxis** axisXOut,
            QValueAxis** axisYOut,
            QChartView** chartViewOut) {
        QLineSeries* firstSeries = new QLineSeries();
        firstSeries->setName(firstSeriesName);
        firstSeries->setColor(firstColor);

        QLineSeries* secondSeries = new QLineSeries();
        secondSeries->setName(secondSeriesName);
        secondSeries->setColor(secondColor);

        QChart* chart = new QChart();
        chart->addSeries(firstSeries);
        chart->addSeries(secondSeries);
        chart->setAnimationOptions(QChart::AllAnimations);
        chart->setAnimationDuration(260);
        chart->setAnimationEasingCurve(QEasingCurve::OutCubic);
        chart->setTitle(titleText);
        chart->legend()->setVisible(true);
        chart->legend()->setAlignment(Qt::AlignTop);
        chart->setBackgroundRoundness(0);
        chart->setBackgroundVisible(false);
        chart->setMargins(QMargins(0, 0, 0, 0));

        QValueAxis* axisX = new QValueAxis(chart);
        axisX->setRange(0, m_perfHistoryLength - 1);
        axisX->setLabelFormat(QStringLiteral("%d"));
        axisX->setLabelsVisible(false);
        axisX->setGridLineVisible(false);
        axisX->setMinorGridLineVisible(false);

        QValueAxis* axisY = new QValueAxis(chart);
        axisY->setRange(0.0, 1.0);
        axisY->setLabelFormat(QStringLiteral("%.0f"));
        axisY->setLabelsVisible(false);
        axisY->setGridLineVisible(false);
        axisY->setMinorGridLineVisible(false);

        chart->addAxis(axisX, Qt::AlignBottom);
        chart->addAxis(axisY, Qt::AlignLeft);
        firstSeries->attachAxis(axisX);
        firstSeries->attachAxis(axisY);
        secondSeries->attachAxis(axisX);
        secondSeries->attachAxis(axisY);

        QChartView* chartView = new QChartView(chart, m_perfPanel);
        chartView->setRenderHint(QPainter::Antialiasing, true);
        chartView->setMinimumHeight(140);
        chartView->setFrameShape(QFrame::NoFrame);

        if (firstSeriesOut != nullptr)
        {
            *firstSeriesOut = firstSeries;
        }
        if (secondSeriesOut != nullptr)
        {
            *secondSeriesOut = secondSeries;
        }
        if (axisXOut != nullptr)
        {
            *axisXOut = axisX;
        }
        if (axisYOut != nullptr)
        {
            *axisYOut = axisY;
        }
        if (chartViewOut != nullptr)
        {
            *chartViewOut = chartView;
        }
    };

    createBarChartView(
        ks::i18n::sourceText(QStringLiteral("CPU 占用率")),
        KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Cpu),
        &m_cpuBarSet,
        &m_cpuChartView);
    createBarChartView(
        ks::i18n::sourceText(QStringLiteral("内存利用率")),
        KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Memory),
        &m_memoryBarSet,
        &m_memoryChartView);
    createLineChartView(
        ks::i18n::sourceText(QStringLiteral("系统盘读写速率")),
        KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Read),
        KswordTheme::PerformanceColor(KswordTheme::PerformanceRole::Write),
        ks::i18n::sourceText(QStringLiteral("读取")),
        ks::i18n::sourceText(QStringLiteral("写入")),
        &m_diskReadSeries,
        &m_diskWriteSeries,
        &m_diskAxisX,
        &m_diskAxisY,
        &m_diskChartView);
    createLineChartView(
        ks::i18n::sourceText(QStringLiteral("网络收发速率")),
        KswordTheme::SuccessColor(),
        KswordTheme::ErrorColor(),
        ks::i18n::sourceText(QStringLiteral("下载")),
        ks::i18n::sourceText(QStringLiteral("上传")),
        &m_networkRxSeries,
        &m_networkTxSeries,
        &m_networkAxisX,
        &m_networkAxisY,
        &m_networkChartView);

    // 折线图预填 0 值，启动后曲线从左到右平滑滚动。
    for (int indexValue = 0; indexValue < m_perfHistoryLength; ++indexValue)
    {
        m_diskReadSeries->append(indexValue, 0.0);
        m_diskWriteSeries->append(indexValue, 0.0);
        m_networkRxSeries->append(indexValue, 0.0);
        m_networkTxSeries->append(indexValue, 0.0);
    }

    m_perfPanelLayout->addWidget(m_cpuChartView, 0, 0);
    m_perfPanelLayout->addWidget(m_memoryChartView, 0, 1);
    m_perfPanelLayout->addWidget(m_diskChartView, 1, 0);
    m_perfPanelLayout->addWidget(m_networkChartView, 1, 1);
}

void MonitorDock::appendLineSample(
    QLineSeries* series,
    QValueAxis* axisX,
    QValueAxis* axisY,
    const double value)
{
    if (series == nullptr || axisX == nullptr || axisY == nullptr)
    {
        return;
    }

    series->append(m_perfSampleCounter, value);
    while (series->count() > m_perfHistoryLength)
    {
        series->remove(0);
    }

    const QList<QPointF> pointList = series->points();
    if (pointList.isEmpty())
    {
        return;
    }

    const double minX = pointList.first().x();
    const double maxX = pointList.last().x();
    axisX->setRange(minX, std::max(maxX, minX + 1.0));

    double yMaxValue = 1.0;
    for (const QPointF& pointValue : pointList)
    {
        yMaxValue = std::max(yMaxValue, pointValue.y());
    }
    axisY->setRange(0.0, yMaxValue * 1.2);
}

bool MonitorDock::sampleCpuUsage(double* cpuUsageOut)
{
    if (cpuUsageOut == nullptr)
    {
        return false;
    }

    FILETIME idleTime{};
    FILETIME kernelTime{};
    FILETIME userTime{};
    if (::GetSystemTimes(&idleTime, &kernelTime, &userTime) == FALSE)
    {
        return false;
    }

    const std::uint64_t idleValue = fileTimeToUint64(idleTime);
    const std::uint64_t kernelValue = fileTimeToUint64(kernelTime);
    const std::uint64_t userValue = fileTimeToUint64(userTime);

    if (!m_cpuSampleValid)
    {
        m_lastCpuIdleTime = idleValue;
        m_lastCpuKernelTime = kernelValue;
        m_lastCpuUserTime = userValue;
        m_cpuSampleValid = true;
        *cpuUsageOut = 0.0;
        return true;
    }

    const std::uint64_t deltaIdle = idleValue - m_lastCpuIdleTime;
    const std::uint64_t deltaKernel = kernelValue - m_lastCpuKernelTime;
    const std::uint64_t deltaUser = userValue - m_lastCpuUserTime;
    const std::uint64_t deltaTotal = deltaKernel + deltaUser;

    m_lastCpuIdleTime = idleValue;
    m_lastCpuKernelTime = kernelValue;
    m_lastCpuUserTime = userValue;

    if (deltaTotal == 0)
    {
        *cpuUsageOut = 0.0;
        return true;
    }

    const double usagePercent = (1.0 - static_cast<double>(deltaIdle) / static_cast<double>(deltaTotal)) * 100.0;
    *cpuUsageOut = std::clamp(usagePercent, 0.0, 100.0);
    return true;
}

bool MonitorDock::sampleDiskRate(double* readBytesPerSecOut, double* writeBytesPerSecOut)
{
    if (readBytesPerSecOut == nullptr || writeBytesPerSecOut == nullptr)
    {
        return false;
    }

    if (m_diskPerfQueryHandle == nullptr)
    {
        PDH_HQUERY queryHandle = nullptr;
        if (::PdhOpenQueryW(nullptr, 0, &queryHandle) != ERROR_SUCCESS || queryHandle == nullptr)
        {
            return false;
        }

        PDH_HCOUNTER readCounter = nullptr;
        PDH_HCOUNTER writeCounter = nullptr;
        const PDH_STATUS addReadStatus = ::PdhAddEnglishCounterW(
            queryHandle,
            L"\\PhysicalDisk(_Total)\\Disk Read Bytes/sec",
            0,
            &readCounter);
        const PDH_STATUS addWriteStatus = ::PdhAddEnglishCounterW(
            queryHandle,
            L"\\PhysicalDisk(_Total)\\Disk Write Bytes/sec",
            0,
            &writeCounter);

        if (addReadStatus != ERROR_SUCCESS || addWriteStatus != ERROR_SUCCESS)
        {
            ::PdhCloseQuery(queryHandle);
            return false;
        }

        m_diskPerfQueryHandle = queryHandle;
        m_diskReadCounterHandle = readCounter;
        m_diskWriteCounterHandle = writeCounter;

        // 首次采样先 collect 一次，下一次再取稳定数据。
        ::PdhCollectQueryData(queryHandle);
        return false;
    }

    const PDH_HQUERY queryHandle = reinterpret_cast<PDH_HQUERY>(m_diskPerfQueryHandle);
    const PDH_STATUS collectStatus = ::PdhCollectQueryData(queryHandle);
    if (collectStatus != ERROR_SUCCESS)
    {
        return false;
    }

    PDH_FMT_COUNTERVALUE readValue{};
    PDH_FMT_COUNTERVALUE writeValue{};
    const PDH_STATUS readStatus = ::PdhGetFormattedCounterValue(
        reinterpret_cast<PDH_HCOUNTER>(m_diskReadCounterHandle),
        PDH_FMT_DOUBLE,
        nullptr,
        &readValue);
    const PDH_STATUS writeStatus = ::PdhGetFormattedCounterValue(
        reinterpret_cast<PDH_HCOUNTER>(m_diskWriteCounterHandle),
        PDH_FMT_DOUBLE,
        nullptr,
        &writeValue);

    if (readStatus != ERROR_SUCCESS || writeStatus != ERROR_SUCCESS)
    {
        return false;
    }

    *readBytesPerSecOut = std::max(0.0, readValue.doubleValue);
    *writeBytesPerSecOut = std::max(0.0, writeValue.doubleValue);
    return true;
}

bool MonitorDock::sampleNetworkRate(double* rxBytesPerSecOut, double* txBytesPerSecOut)
{
    if (rxBytesPerSecOut == nullptr || txBytesPerSecOut == nullptr)
    {
        return false;
    }

    MIB_IF_TABLE2* tablePointer = nullptr;
    const DWORD tableStatus = ::GetIfTable2(&tablePointer);
    if (tableStatus != NO_ERROR || tablePointer == nullptr)
    {
        return false;
    }

    std::uint64_t totalRxBytes = 0;
    std::uint64_t totalTxBytes = 0;
    for (ULONG rowIndex = 0; rowIndex < tablePointer->NumEntries; ++rowIndex)
    {
        const MIB_IF_ROW2& rowValue = tablePointer->Table[rowIndex];
        if (rowValue.OperStatus != IfOperStatusUp)
        {
            continue;
        }
        if (rowValue.Type == IF_TYPE_SOFTWARE_LOOPBACK)
        {
            continue;
        }
        totalRxBytes += static_cast<std::uint64_t>(rowValue.InOctets);
        totalTxBytes += static_cast<std::uint64_t>(rowValue.OutOctets);
    }
    ::FreeMibTable(tablePointer);

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    if (m_lastNetworkSampleMs <= 0)
    {
        m_lastNetworkSampleMs = nowMs;
        m_lastNetworkRxBytes = totalRxBytes;
        m_lastNetworkTxBytes = totalTxBytes;
        *rxBytesPerSecOut = 0.0;
        *txBytesPerSecOut = 0.0;
        return true;
    }

    const qint64 elapsedMs = nowMs - m_lastNetworkSampleMs;
    if (elapsedMs <= 0)
    {
        return false;
    }

    const std::uint64_t deltaRx = totalRxBytes >= m_lastNetworkRxBytes
        ? (totalRxBytes - m_lastNetworkRxBytes)
        : 0;
    const std::uint64_t deltaTx = totalTxBytes >= m_lastNetworkTxBytes
        ? (totalTxBytes - m_lastNetworkTxBytes)
        : 0;

    m_lastNetworkSampleMs = nowMs;
    m_lastNetworkRxBytes = totalRxBytes;
    m_lastNetworkTxBytes = totalTxBytes;

    *rxBytesPerSecOut = static_cast<double>(deltaRx) * 1000.0 / static_cast<double>(elapsedMs);
    *txBytesPerSecOut = static_cast<double>(deltaTx) * 1000.0 / static_cast<double>(elapsedMs);
    return true;
}

void MonitorDock::refreshPerformanceCharts()
{
    // 采样 CPU 与内存：条形图只展示当前瞬时值。
    double cpuUsagePercent = 0.0;
    if (!sampleCpuUsage(&cpuUsagePercent))
    {
        cpuUsagePercent = 0.0;
    }
    MEMORYSTATUSEX memoryStatus{};
    memoryStatus.dwLength = sizeof(memoryStatus);
    const bool memoryOk = ::GlobalMemoryStatusEx(&memoryStatus) != FALSE;
    const double memoryUsagePercent = memoryOk ? static_cast<double>(memoryStatus.dwMemoryLoad) : 0.0;

    if (m_cpuBarSet != nullptr)
    {
        m_cpuBarSet->replace(0, cpuUsagePercent);
    }
    if (m_memoryBarSet != nullptr)
    {
        m_memoryBarSet->replace(0, memoryUsagePercent);
    }

    if (m_cpuChartView != nullptr && m_cpuChartView->chart() != nullptr)
    {
        m_cpuChartView->chart()->setTitle(
            ks::i18n::sourceText(QStringLiteral("CPU 占用率 %1%"))
                .arg(cpuUsagePercent, 0, 'f', 1));
    }
    if (m_memoryChartView != nullptr && m_memoryChartView->chart() != nullptr)
    {
        m_memoryChartView->chart()->setTitle(
            ks::i18n::sourceText(QStringLiteral("内存利用率 %1%"))
                .arg(memoryUsagePercent, 0, 'f', 1));
    }

    // 图例不属于 QWidget 翻译树，在每轮采样时按当前语言重写。
    if (m_diskReadSeries != nullptr)
    {
        m_diskReadSeries->setName(ks::i18n::sourceText(QStringLiteral("读取")));
    }
    if (m_diskWriteSeries != nullptr)
    {
        m_diskWriteSeries->setName(ks::i18n::sourceText(QStringLiteral("写入")));
    }
    if (m_networkRxSeries != nullptr)
    {
        m_networkRxSeries->setName(ks::i18n::sourceText(QStringLiteral("下载")));
    }
    if (m_networkTxSeries != nullptr)
    {
        m_networkTxSeries->setName(ks::i18n::sourceText(QStringLiteral("上传")));
    }

    // 采样磁盘与网络：折线图展示最近 m_perfHistoryLength 个采样点。
    double diskReadBytesPerSec = 0.0;
    double diskWriteBytesPerSec = 0.0;
    if (!sampleDiskRate(&diskReadBytesPerSec, &diskWriteBytesPerSec))
    {
        diskReadBytesPerSec = 0.0;
        diskWriteBytesPerSec = 0.0;
    }

    double networkRxBytesPerSec = 0.0;
    double networkTxBytesPerSec = 0.0;
    if (!sampleNetworkRate(&networkRxBytesPerSec, &networkTxBytesPerSec))
    {
        networkRxBytesPerSec = 0.0;
        networkTxBytesPerSec = 0.0;
    }

    ++m_perfSampleCounter;
    appendLineSample(m_diskReadSeries, m_diskAxisX, m_diskAxisY, diskReadBytesPerSec);
    appendLineSample(m_diskWriteSeries, m_diskAxisX, m_diskAxisY, diskWriteBytesPerSec);
    appendLineSample(m_networkRxSeries, m_networkAxisX, m_networkAxisY, networkRxBytesPerSec);
    appendLineSample(m_networkTxSeries, m_networkAxisX, m_networkAxisY, networkTxBytesPerSec);

    // 轴范围取两条线最大值，确保读/写、上/下行都完整显示。
    auto updateAxisRangeByPair = [this](QLineSeries* firstSeries, QLineSeries* secondSeries, QValueAxis* axisY) {
        if (firstSeries == nullptr || secondSeries == nullptr || axisY == nullptr)
        {
            return;
        }
        double maxValue = 1.0;
        const QList<QPointF> firstPoints = firstSeries->points();
        const QList<QPointF> secondPoints = secondSeries->points();
        for (const QPointF& pointValue : firstPoints)
        {
            maxValue = std::max(maxValue, pointValue.y());
        }
        for (const QPointF& pointValue : secondPoints)
        {
            maxValue = std::max(maxValue, pointValue.y());
        }
        axisY->setRange(0.0, maxValue * 1.2);
    };
    updateAxisRangeByPair(m_diskReadSeries, m_diskWriteSeries, m_diskAxisY);
    updateAxisRangeByPair(m_networkRxSeries, m_networkTxSeries, m_networkAxisY);

    if (m_diskChartView != nullptr && m_diskChartView->chart() != nullptr)
    {
        m_diskChartView->chart()->setTitle(ks::i18n::sourceText(
            QStringLiteral("系统盘读写速率  读:%1  写:%2"))
            .arg(bytesPerSecondToText(diskReadBytesPerSec))
            .arg(bytesPerSecondToText(diskWriteBytesPerSec)));
    }
    if (m_networkChartView != nullptr && m_networkChartView->chart() != nullptr)
    {
        m_networkChartView->chart()->setTitle(ks::i18n::sourceText(
            QStringLiteral("网络收发速率  下:%1  上:%2"))
            .arg(bytesPerSecondToText(networkRxBytesPerSec))
            .arg(bytesPerSecondToText(networkTxBytesPerSec)));
    }
}

void MonitorDock::initializeWmiTab()
{
    m_wmiPage = new QWidget(m_sideTabWidget);
    m_wmiLayout = new QVBoxLayout(m_wmiPage);
    m_wmiLayout->setContentsMargins(3, 3, 3, 3);
    m_wmiLayout->setSpacing(4);

    // WMI 顶部配置区改为独立折叠段：
    // - 左侧：Provider 枚举与过滤；
    // - 右侧：订阅类选择、WHERE 模板与订阅控制；
    // - 折叠段之间不互斥，允许用户把所有配置区同时收起。
    m_wmiTopConfigPanel = new QWidget(m_wmiPage);
    m_wmiTopConfigLayout = new QHBoxLayout(m_wmiTopConfigPanel);
    m_wmiTopConfigLayout->setContentsMargins(0, 0, 0, 0);
    // 并列订阅分区留白大于内部行距，折叠与表格原高度保持不变。
    m_wmiTopConfigLayout->setSpacing(12);
    m_wmiTopConfigPanel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);

    // Provider 左侧面板。
    m_wmiProviderPanel = new QWidget(m_wmiTopConfigPanel);
    m_wmiProviderPanelLayout = new QVBoxLayout(m_wmiProviderPanel);
    m_wmiProviderPanelLayout->setContentsMargins(3, 3, 3, 3);
    m_wmiProviderPanelLayout->setSpacing(4);

    // 选择辅助只包裹工具行，Provider 和订阅内容不再增加第二层亮色底板。
    QWidget* wmiProviderToolbar = new QWidget(m_wmiProviderPanel);
    ks::ui::StylePrimaryToolbar(wmiProviderToolbar);
    m_wmiProviderControlLayout = new QHBoxLayout(wmiProviderToolbar);
    m_wmiProviderControlLayout->setContentsMargins(8, 6, 8, 6);
    m_wmiProviderControlLayout->setSpacing(4);

    m_wmiProviderFilterEdit = new QLineEdit(m_wmiProviderPanel);
    m_wmiProviderFilterEdit->setPlaceholderText(QStringLiteral("按Provider或命名空间过滤"));
    m_wmiProviderFilterEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(m_wmiProviderFilterEdit);

    m_wmiProviderRefreshButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_wmiProviderPanel);
    m_wmiProviderRefreshButton->setToolTip(QStringLiteral("刷新WMI Provider"));
    ks::ui::ApplyFlatButtonTheme(m_wmiProviderRefreshButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiProviderRefreshButton->setFixedWidth(32);

    m_wmiProviderStatusLabel = new QLabel(QStringLiteral("● 待刷新"), m_wmiProviderPanel);
    ks::ui::ApplyStatusRole(m_wmiProviderStatusLabel, ks::ui::StatusRole::Idle);

    m_wmiProviderControlLayout->addWidget(m_wmiProviderFilterEdit, 1);
    m_wmiProviderControlLayout->addWidget(m_wmiProviderRefreshButton);
    m_wmiProviderControlLayout->addWidget(m_wmiProviderStatusLabel);
    ks::ui::NormalizeToolbarRow(m_wmiProviderControlLayout);

    m_wmiProviderModel = new QStandardItemModel(0, 5, m_wmiProviderPanel);
    m_wmiProviderModel->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("Provider名称"),
        QStringLiteral("Namespace"),
        QStringLiteral("CLSID"),
        QStringLiteral("EventClass数量"),
        QStringLiteral("状态")
    });

    m_wmiProviderProxyModel = new QSortFilterProxyModel(m_wmiProviderPanel);
    m_wmiProviderProxyModel->setSourceModel(m_wmiProviderModel);
    m_wmiProviderProxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);
    m_wmiProviderProxyModel->setFilterKeyColumn(-1);

    m_wmiProviderTableView = new ks::ui::TableActionTableView(m_wmiProviderPanel);
    // Provider/事件类是订阅配置的选择器，已有复制菜单，不占结果区域。
    ks::ui::SetTableActionBarMode(m_wmiProviderTableView, ks::ui::TableActionBarMode::None);
    m_wmiProviderTableView->setModel(m_wmiProviderProxyModel);
    m_wmiProviderTableView->setSortingEnabled(true);
    m_wmiProviderTableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_wmiProviderTableView->setSelectionMode(QAbstractItemView::SingleSelection);
    m_wmiProviderTableView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_wmiProviderTableView->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_wmiProviderTableView->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_wmiProviderTableView->verticalHeader()->setDefaultSectionSize(20);
    installMonitorTableViewCopyMenu(m_wmiProviderTableView);
    // Provider 列表控制为较窄高度，给监听结果腾出更多可视空间。
    m_wmiProviderTableView->setMinimumHeight(120);
    m_wmiProviderTableView->setMaximumHeight(160);

    m_wmiProviderPanelLayout->addWidget(wmiProviderToolbar);
    m_wmiProviderPanelLayout->addWidget(m_wmiProviderTableView, 1);
    m_wmiTopConfigLayout->addWidget(createIndependentCollapseSection(
        m_wmiTopConfigPanel,
        QStringLiteral("WMI Providers"),
        m_wmiProviderPanel,
        true), 1);

    // 订阅右侧面板。
    m_wmiSubscribePanel = new QWidget(m_wmiTopConfigPanel);
    m_wmiSubscribeLayout = new QVBoxLayout(m_wmiSubscribePanel);
    m_wmiSubscribeLayout->setContentsMargins(3, 3, 3, 3);
    m_wmiSubscribeLayout->setSpacing(4);

    QWidget* wmiClassToolbar = new QWidget(m_wmiSubscribePanel);
    ks::ui::StylePrimaryToolbar(wmiClassToolbar);
    m_wmiEventClassControlLayout = new QHBoxLayout(wmiClassToolbar);
    m_wmiEventClassControlLayout->setContentsMargins(8, 6, 8, 6);
    m_wmiEventClassControlLayout->setSpacing(4);

    // 这三个是“选择辅助”而非流程控制：原先用 ▶/⏸ 会与同一面板的
    // “开始订阅/暂停订阅”按钮视觉完全相同，用户想全选却启动了订阅。
    // 播放类图标只保留给真正的流程控制，这里改用短文字，语义无歧义。
    m_wmiSelectAllClassesButton = new QPushButton(QStringLiteral("全选"), m_wmiSubscribePanel);
    m_wmiSelectAllClassesButton->setToolTip(QStringLiteral("全选事件类"));
    ks::ui::ApplyFlatButtonTheme(m_wmiSelectAllClassesButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    m_wmiSelectNoneClassesButton = new QPushButton(QStringLiteral("全不选"), m_wmiSubscribePanel);
    m_wmiSelectNoneClassesButton->setToolTip(QStringLiteral("全不选事件类"));
    ks::ui::ApplyFlatButtonTheme(m_wmiSelectNoneClassesButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    m_wmiSelectWin32ClassesButton = new QPushButton(
        QIcon(":/Icon/filter_funnel.svg"),
        QStringLiteral("仅 Win32"),
        m_wmiSubscribePanel);
    m_wmiSelectWin32ClassesButton->setToolTip(QStringLiteral("仅选择Win32_*"));
    ks::ui::ApplyFlatButtonTheme(m_wmiSelectWin32ClassesButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    m_wmiEventClassControlLayout->addWidget(new QLabel(QStringLiteral("事件类"), m_wmiSubscribePanel));
    m_wmiEventClassControlLayout->addStretch(1);
    m_wmiEventClassControlLayout->addWidget(m_wmiSelectAllClassesButton);
    m_wmiEventClassControlLayout->addWidget(m_wmiSelectNoneClassesButton);
    m_wmiEventClassControlLayout->addWidget(m_wmiSelectWin32ClassesButton);
    ks::ui::NormalizeToolbarRow(m_wmiEventClassControlLayout);

    m_wmiEventClassTable = new ks::ui::VisibleTableWidget(m_wmiSubscribePanel);
    // 逐页引导目标：WMI 事件类勾选表
    m_wmiEventClassTable->setProperty("ks_tour_target", QStringLiteral("ks_wmi_event_classes"));
    ks::ui::SetTableActionBarMode(m_wmiEventClassTable, ks::ui::TableActionBarMode::None);
    m_wmiEventClassTable->setColumnCount(3);
    m_wmiEventClassTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("启用"),
        QStringLiteral("事件类"),
        QStringLiteral("匹配")
    });
    m_wmiEventClassTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_wmiEventClassTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_wmiEventClassTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    // 关闭角按钮，避免左上角出现系统默认白色块。
    m_wmiEventClassTable->setCornerButtonEnabled(false);
    // 右侧事件类表改为无表头紧凑模式，减少高度占用并提升可见行数。
    m_wmiEventClassTable->horizontalHeader()->setVisible(false);
    m_wmiEventClassTable->verticalHeader()->setVisible(false);
    m_wmiEventClassTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_wmiEventClassTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_wmiEventClassTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_wmiEventClassTable->verticalHeader()->setDefaultSectionSize(20);
    installMonitorTableCopyMenu(m_wmiEventClassTable);
    // 事件类表先设置为可收敛尺寸策略，具体高度由 updateWmiSubscribePanelCompactLayout 动态计算。
    m_wmiEventClassTable->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    // wmiWhereForm：WHERE 模板与 WHERE 子句两行字段，标签列对齐，窄栏自动改为标签在上。
    ks::ui::ParameterForm* wmiWhereForm = new ks::ui::ParameterForm(m_wmiSubscribePanel);

    // WHERE 模板：命名取值下拉框，每个模板的说明就是它会追加的 WQL 条件（显示在字段下方）；
    // 追加的条件文本仍保存在选项的 Qt::UserRole，模板切换处理沿用 itemData(index) 读取。
    auto* whereTemplateCombo = new ks::ui::EnumValueCombo(wmiWhereForm);
    whereTemplateCombo->setRawInputAllowed(false);
    whereTemplateCombo->setValueDisplayRadix(0);
    // addWhereTemplate：追加一个模板选项。输入：value 序号；label 名称；description 说明；whereText 追加的条件。
    const auto addWhereTemplate = [whereTemplateCombo](
        const qint64 value,
        const QString& label,
        const QString& description,
        const QString& whereText)
    {
        whereTemplateCombo->addOption(value, label, description);
        whereTemplateCombo->setItemData(whereTemplateCombo->count() - 1, whereText, Qt::UserRole);
    };
    addWhereTemplate(0, QStringLiteral("空模板"),
        QStringLiteral("选择模板会把条件追加到下方 WHERE 子句"), QString());
    addWhereTemplate(1, QStringLiteral("powershell"),
        QStringLiteral("TargetInstance.Name LIKE '%powershell%'"),
        QStringLiteral("TargetInstance.Name LIKE '%powershell%'"));
    addWhereTemplate(2, QStringLiteral("PID>1000"),
        QStringLiteral("TargetInstance.ProcessId > 1000"),
        QStringLiteral("TargetInstance.ProcessId > 1000"));
    addWhereTemplate(3, QStringLiteral("Session=0"),
        QStringLiteral("TargetInstance.SessionId = 0"),
        QStringLiteral("TargetInstance.SessionId = 0"));
    ks::ui::StylePrimaryCombo(whereTemplateCombo);
    m_wmiWhereTemplateCombo = whereTemplateCombo;
    // 不传说明：字段下方直接显示当前模板的说明（追加的条件）。
    wmiWhereForm->addField(QStringLiteral("WHERE模板"), whereTemplateCombo);

    auto* whereEditor = new CodeTextEdit(wmiWhereForm);
    whereEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    whereEditor->setLineNumbersVisible(false);
    whereEditor->setCompactMode(true);
    m_wmiWhereEditor = whereEditor;
    m_wmiWhereEditor->setPlaceholderText(QStringLiteral("可选：输入WQL WHERE子句"));
    // WHERE 子句改为单行输入体验，降低右侧订阅区高度并避免多行占位。
    m_wmiWhereEditor->setMaximumBlockCount(1);
    m_wmiWhereEditor->setLineWrapMode(QPlainTextEdit::NoWrap);
    m_wmiWhereEditor->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_wmiWhereEditor->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_wmiWhereEditor->setStyleSheet(blueInputStyle());
    // 保持单行输入并压缩高度，给类列表与结果表留出更多可视行。
    m_wmiWhereEditor->setFixedHeight(24);
    // WHERE 子句：订阅时拼到每个所选事件类的查询后面（SELECT * FROM 类 WHERE 子句）。
    wmiWhereForm->addField(
        QStringLiteral("WHERE子句"),
        m_wmiWhereEditor,
        QStringLiteral("可选的 WQL 条件，追加到每个所选事件类；留空不过滤"));

    QWidget* wmiSubscribeToolbar = new QWidget(m_wmiSubscribePanel);
    ks::ui::StylePrimaryToolbar(wmiSubscribeToolbar);
    m_wmiSubscribeControlLayout = new QHBoxLayout(wmiSubscribeToolbar);
    m_wmiSubscribeControlLayout->setContentsMargins(8, 6, 8, 6);
    m_wmiSubscribeControlLayout->setSpacing(4);

    // 订阅控制保留在右侧面板内，形成“配置+控制”一体区，减少纵向重复占位。
    m_wmiStartSubscribeButton = new QPushButton(QIcon(":/Icon/process_start.svg"), QString(), m_wmiSubscribePanel);
    // 逐页引导目标：开始订阅按钮
    m_wmiStartSubscribeButton->setProperty("ks_tour_target", QStringLiteral("ks_wmi_start"));
    m_wmiStartSubscribeButton->setToolTip(QStringLiteral("开始订阅"));
    ks::ui::ApplyFlatButtonTheme(m_wmiStartSubscribeButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiStartSubscribeButton->setFixedWidth(32);

    m_wmiStopSubscribeButton = new QPushButton(QIcon(":/Icon/process_terminate.svg"), QString(), m_wmiSubscribePanel);
    m_wmiStopSubscribeButton->setToolTip(QStringLiteral("停止订阅"));
    ks::ui::ApplyFlatButtonTheme(m_wmiStopSubscribeButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiStopSubscribeButton->setFixedWidth(32);

    m_wmiPauseSubscribeButton = new QPushButton(QIcon(":/Icon/process_pause.svg"), QString(), m_wmiSubscribePanel);
    m_wmiPauseSubscribeButton->setToolTip(QStringLiteral("暂停/继续订阅"));
    ks::ui::ApplyFlatButtonTheme(m_wmiPauseSubscribeButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiPauseSubscribeButton->setFixedWidth(32);

    m_wmiExportButton = new QPushButton(QIcon(":/Icon/log_export.svg"), QString(), m_wmiSubscribePanel);
    m_wmiExportButton->setToolTip(QStringLiteral("导出当前WMI结果到文件"));
    ks::ui::ApplyFlatButtonTheme(m_wmiExportButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiExportButton->setFixedWidth(32);

    m_wmiSubscribeStatusLabel = new QLabel(QStringLiteral("● 未订阅"), m_wmiSubscribePanel);
    ks::ui::ApplyStatusRole(m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Idle);

    m_wmiSubscribeControlLayout->addWidget(new QLabel(QStringLiteral("WMI订阅控制"), m_wmiSubscribePanel));
    m_wmiSubscribeControlLayout->addStretch(1);
    m_wmiSubscribeControlLayout->addWidget(m_wmiStartSubscribeButton);
    m_wmiSubscribeControlLayout->addWidget(m_wmiStopSubscribeButton);
    m_wmiSubscribeControlLayout->addWidget(m_wmiPauseSubscribeButton);
    m_wmiSubscribeControlLayout->addWidget(m_wmiExportButton);
    m_wmiSubscribeControlLayout->addWidget(m_wmiSubscribeStatusLabel);
    ks::ui::NormalizeToolbarRow(m_wmiSubscribeControlLayout);

    m_wmiSubscribeLayout->addWidget(wmiClassToolbar);
    m_wmiSubscribeLayout->addWidget(m_wmiEventClassTable, 1);
    m_wmiSubscribeLayout->addWidget(wmiWhereForm, 0);
    m_wmiSubscribeLayout->addWidget(wmiSubscribeToolbar, 0);
    // 初始化时先按“紧凑高度”收敛事件类表，防止首帧就出现多余滚动条。
    updateWmiSubscribePanelCompactLayout();

    m_wmiTopConfigLayout->addWidget(createIndependentCollapseSection(
        m_wmiTopConfigPanel,
        QStringLiteral("WMI订阅配置"),
        m_wmiSubscribePanel,
        true), 1);

    // 顶部两个配置块各自拥有折叠头，互不排斥，可同时收起。
    m_wmiLayout->addWidget(m_wmiTopConfigPanel, 0);

    // 结果表。
    m_wmiEventTable = new ks::ui::VisibleTableWidget(m_wmiPage);
    // 逐页引导目标：WMI 事件结果表
    m_wmiEventTable->setProperty("ks_tour_target", QStringLiteral("ks_wmi_event_table"));
    ks::ui::SetTableActionBarMode(m_wmiEventTable, ks::ui::TableActionBarMode::Full);
    m_wmiEventTable->setColumnCount(5);
    m_wmiEventTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("时间戳(ms)"),
        QStringLiteral("事件来源"),
        QStringLiteral("事件类"),
        QStringLiteral("PID/进程"),
        QStringLiteral("事件详情")
    });
    m_wmiEventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_wmiEventTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_wmiEventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_wmiEventTable->setAlternatingRowColors(true);
    m_wmiEventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_wmiEventTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_wmiEventTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_wmiEventTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_wmiEventTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_wmiEventTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);

    // 结果筛选条：提供全字段/分字段/正则/大小写/反向匹配与贴底滚动控制。
    QWidget* wmiFilterWidget = new QWidget(m_wmiPage);
    ks::ui::StylePrimaryToolbar(wmiFilterWidget);
    QVBoxLayout* wmiFilterLayout = new QVBoxLayout(wmiFilterWidget);
    wmiFilterLayout->setContentsMargins(8, 6, 8, 6);
    wmiFilterLayout->setSpacing(4);

    QHBoxLayout* wmiFilterTopRow = new QHBoxLayout();
    wmiFilterTopRow->setContentsMargins(0, 0, 0, 0);
    wmiFilterTopRow->setSpacing(6);
    m_wmiEventGlobalFilterEdit = new QLineEdit(wmiFilterWidget);
    m_wmiEventGlobalFilterEdit->setPlaceholderText(QStringLiteral("全字段筛选（时间/来源/类/PID/详情）"));
    m_wmiEventGlobalFilterEdit->setStyleSheet(blueInputStyle());
    m_wmiEventProviderFilterEdit = new QLineEdit(wmiFilterWidget);
    m_wmiEventProviderFilterEdit->setPlaceholderText(QStringLiteral("来源筛选"));
    m_wmiEventProviderFilterEdit->setStyleSheet(blueInputStyle());
    m_wmiEventClassFilterEdit = new QLineEdit(wmiFilterWidget);
    m_wmiEventClassFilterEdit->setPlaceholderText(QStringLiteral("事件类筛选"));
    m_wmiEventClassFilterEdit->setStyleSheet(blueInputStyle());
    wmiFilterTopRow->addWidget(new QLabel(QStringLiteral("筛选"), wmiFilterWidget));
    wmiFilterTopRow->addWidget(m_wmiEventGlobalFilterEdit, 2);
    wmiFilterTopRow->addWidget(m_wmiEventProviderFilterEdit, 1);
    wmiFilterTopRow->addWidget(m_wmiEventClassFilterEdit, 1);

    QHBoxLayout* wmiFilterBottomRow = new QHBoxLayout();
    wmiFilterBottomRow->setContentsMargins(0, 0, 0, 0);
    wmiFilterBottomRow->setSpacing(6);
    m_wmiEventPidFilterEdit = new QLineEdit(wmiFilterWidget);
    m_wmiEventPidFilterEdit->setPlaceholderText(QStringLiteral("PID/进程筛选"));
    m_wmiEventPidFilterEdit->setStyleSheet(blueInputStyle());
    m_wmiEventDetailFilterEdit = new QLineEdit(wmiFilterWidget);
    m_wmiEventDetailFilterEdit->setPlaceholderText(QStringLiteral("详情筛选"));
    m_wmiEventDetailFilterEdit->setStyleSheet(blueInputStyle());
    m_wmiEventRegexCheck = new QCheckBox(QStringLiteral("正则"), wmiFilterWidget);
    m_wmiEventCaseCheck = new QCheckBox(QStringLiteral("区分大小写"), wmiFilterWidget);
    m_wmiEventInvertCheck = new QCheckBox(QStringLiteral("反向筛选"), wmiFilterWidget);
    m_wmiEventKeepBottomCheck = new QCheckBox(QStringLiteral("保持表格在底部"), wmiFilterWidget);
    m_wmiEventKeepBottomCheck->setChecked(true);
    m_wmiEventFilterClearButton = new QPushButton(QIcon(":/Icon/log_clear.svg"), QString(), wmiFilterWidget);
    ks::ui::ApplyFlatButtonTheme(m_wmiEventFilterClearButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_wmiEventFilterClearButton->setToolTip(QStringLiteral("清空所有WMI筛选条件"));
    m_wmiEventFilterClearButton->setFixedWidth(34);
    m_wmiEventFilterStatusLabel = new QLabel(QStringLiteral("可见: 0 / 0"), wmiFilterWidget);
    m_wmiEventFilterStatusLabel->setStyleSheet(
        QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));

    wmiFilterBottomRow->addWidget(m_wmiEventPidFilterEdit, 1);
    wmiFilterBottomRow->addWidget(m_wmiEventDetailFilterEdit, 2);
    wmiFilterBottomRow->addWidget(m_wmiEventRegexCheck, 0);
    wmiFilterBottomRow->addWidget(m_wmiEventCaseCheck, 0);
    wmiFilterBottomRow->addWidget(m_wmiEventInvertCheck, 0);
    wmiFilterBottomRow->addWidget(m_wmiEventKeepBottomCheck, 0);
    wmiFilterBottomRow->addWidget(m_wmiEventFilterClearButton, 0);
    wmiFilterBottomRow->addWidget(m_wmiEventFilterStatusLabel, 0);
    // 本页五个输入均是结果过滤，不把 WHERE 或手动 Provider 参数套成搜索框。
    ks::ui::StyleSearchField(m_wmiEventGlobalFilterEdit);
    ks::ui::StyleSearchField(m_wmiEventProviderFilterEdit);
    ks::ui::StyleSearchField(m_wmiEventClassFilterEdit);
    ks::ui::StyleSearchField(m_wmiEventPidFilterEdit);
    ks::ui::StyleSearchField(m_wmiEventDetailFilterEdit);
    ks::ui::NormalizeToolbarRow(wmiFilterTopRow);
    ks::ui::NormalizeToolbarRow(wmiFilterBottomRow);

    wmiFilterLayout->addLayout(wmiFilterTopRow);
    wmiFilterLayout->addLayout(wmiFilterBottomRow);

    m_wmiLayout->addWidget(wmiFilterWidget, 0);
    m_wmiLayout->addWidget(m_wmiEventTable, 1);
    // 调整 WMI 页面纵向占比：
    // - 顶部左右配置区保持紧凑；
    // - 事件结果表优先占用剩余空间。
    m_wmiLayout->setStretch(0, 0);
    m_wmiLayout->setStretch(1, 0);
    m_wmiLayout->setStretch(2, 1);
    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_wmiPage, QStringLiteral("wmi"));
}

void MonitorDock::updateWmiSubscribePanelCompactLayout()
{
    if (m_wmiEventClassTable == nullptr)
    {
        return;
    }

    // fallbackVisibleRowCount 用途：事件类尚未加载时先预留少量行，保持右侧区域紧凑。
    const int fallbackVisibleRowCount = 2;
    // maxVisibleRowCount 用途：限制事件类表高度，确保 WHERE 模板区始终在表格下方可见。
    const int maxVisibleRowCount = 4;
    // currentRowCount 用途：记录当前事件类表总行数，作为可视高度计算输入。
    const int currentRowCount = m_wmiEventClassTable->rowCount();
    // visibleRowCount 用途：将可视行数夹在 [fallbackVisibleRowCount, maxVisibleRowCount] 区间内。
    const int visibleRowCount = std::clamp(
        currentRowCount > 0 ? currentRowCount : fallbackVisibleRowCount,
        fallbackVisibleRowCount,
        maxVisibleRowCount);

    // headerHeight 用途：记录事件类表头高度；若表头为空则使用默认值避免高度为 0。
    int headerHeight = 0;
    QHeaderView* headerView = m_wmiEventClassTable->horizontalHeader();
    if (headerView != nullptr && !headerView->isHidden())
    {
        headerHeight = std::max(16, headerView->height());
    }

    // rowHeight 用途：记录单行默认高度，参与表格总高度估算。
    int rowHeight = 20;
    QHeaderView* verticalHeader = m_wmiEventClassTable->verticalHeader();
    if (verticalHeader != nullptr)
    {
        rowHeight = std::max(16, verticalHeader->defaultSectionSize());
    }

    // framePixels 用途：补偿表格边框占用像素，防止最底行被裁切。
    const int framePixels = m_wmiEventClassTable->frameWidth() * 2;
    // safetyPadding 用途：额外留白，吸收不同系统样式下的高度浮动。
    const int safetyPadding = 4;
    // tableTargetHeight 用途：最终写回到事件类表的紧凑高度。
    const int tableTargetHeight =
        headerHeight + (visibleRowCount * rowHeight) + framePixels + safetyPadding;
    m_wmiEventClassTable->setMinimumHeight(tableTargetHeight);
    m_wmiEventClassTable->setMaximumHeight(tableTargetHeight);
}

void MonitorDock::updateEtwCollapseHeight()
{
    if (m_etwCollapseHostWidget == nullptr)
    {
        return;
    }

    if (m_etwCollapseHostLayout != nullptr)
    {
        m_etwCollapseHostLayout->activate();
    }

    // 自定义折叠区允许全部收起，因此只通知布局重算，不再按“当前页”钳制高度。
    m_etwCollapseHostWidget->setMinimumHeight(0);
    m_etwCollapseHostWidget->setMaximumHeight(QWIDGETSIZE_MAX);
    m_etwCollapseHostWidget->updateGeometry();
    if (m_etwPage != nullptr)
    {
        m_etwPage->updateGeometry();
    }
}

void MonitorDock::initializeEtwTab()
{
    m_etwPage = new QWidget(m_sideTabWidget);
    m_etwLayout = new QVBoxLayout(m_etwPage);
    m_etwLayout->setContentsMargins(4, 4, 4, 4);
    m_etwLayout->setSpacing(6);

    // ETW 顶部配置区使用自定义独立折叠段：
    // - 替换 QToolBox，解除“必须保留一个展开页”的限制；
    // - 每个段只控制自己的内容，用户可以把所有配置段全部收起。
    m_etwCollapseHostWidget = new QWidget(m_etwPage);
    m_etwCollapseHostWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
    m_etwCollapseHostLayout = new QVBoxLayout(m_etwCollapseHostWidget);
    m_etwCollapseHostLayout->setContentsMargins(0, 0, 0, 0);
    m_etwCollapseHostLayout->setSpacing(12);
    m_etwLayout->addWidget(m_etwCollapseHostWidget, 0);

    // Providers + 会话共用一个折叠页，并在页内左右并排布局。
    QWidget* etwProviderSessionPanel = new QWidget(m_etwCollapseHostWidget);
    QHBoxLayout* etwProviderSessionLayout = new QHBoxLayout(etwProviderSessionPanel);
    etwProviderSessionLayout->setContentsMargins(4, 4, 4, 4);
    etwProviderSessionLayout->setSpacing(12);

    m_etwProviderPanel = new QWidget(etwProviderSessionPanel);
    m_etwProviderPanelLayout = new QVBoxLayout(m_etwProviderPanel);
    m_etwProviderPanelLayout->setContentsMargins(4, 4, 4, 4);
    m_etwProviderPanelLayout->setSpacing(6);

    QWidget* etwProviderToolbar = new QWidget(m_etwProviderPanel);
    ks::ui::StylePrimaryToolbar(etwProviderToolbar);
    m_etwProviderControlLayout = new QHBoxLayout(etwProviderToolbar);
    m_etwProviderControlLayout->setContentsMargins(8, 6, 8, 6);
    m_etwProviderControlLayout->setSpacing(6);

    m_etwProviderRefreshButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_etwProviderPanel);
    m_etwProviderRefreshButton->setToolTip(QStringLiteral("刷新ETW Provider"));
    ks::ui::ApplyFlatButtonTheme(m_etwProviderRefreshButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwProviderRefreshButton->setFixedWidth(34);

    m_etwProviderStatusLabel = new QLabel(QStringLiteral("● 待刷新"), m_etwProviderPanel);
    ks::ui::ApplyStatusRole(m_etwProviderStatusLabel, ks::ui::StatusRole::Idle);

    m_etwProviderControlLayout->addWidget(new QLabel(QStringLiteral("ETW Providers"), m_etwProviderPanel));
    m_etwProviderControlLayout->addStretch(1);
    m_etwProviderControlLayout->addWidget(m_etwProviderRefreshButton);
    m_etwProviderControlLayout->addWidget(m_etwProviderStatusLabel);
    ks::ui::NormalizeToolbarRow(m_etwProviderControlLayout);

    // Provider 区改为左右分栏：
    // - 左侧：预置常用 Provider 模板（含分类筛选）；
    // - 右侧：系统枚举出的全部 Provider 勾选列表。
    QHBoxLayout* etwProviderSplitLayout = new QHBoxLayout();
    etwProviderSplitLayout->setContentsMargins(0, 0, 0, 0);
    etwProviderSplitLayout->setSpacing(6);

    QWidget* etwPresetWidget = new QWidget(m_etwProviderPanel);
    QVBoxLayout* etwPresetLayout = new QVBoxLayout(etwPresetWidget);
    etwPresetLayout->setContentsMargins(0, 0, 0, 0);
    etwPresetLayout->setSpacing(4);

    QHBoxLayout* etwPresetHeaderLayout = new QHBoxLayout();
    etwPresetHeaderLayout->setContentsMargins(0, 0, 0, 0);
    etwPresetHeaderLayout->setSpacing(6);
    etwPresetHeaderLayout->addWidget(new QLabel(QStringLiteral("常用模板"), etwPresetWidget));

    m_etwPresetCategoryCombo = new QComboBox(etwPresetWidget);
    ks::ui::StylePrimaryCombo(m_etwPresetCategoryCombo);
    m_etwPresetCategoryCombo->addItems(QStringList{
        QStringLiteral("全部分类"),
        QStringLiteral("进程线程"),
        QStringLiteral("文件注册表"),
        QStringLiteral("网络通信"),
        QStringLiteral("安全审计"),
        QStringLiteral("脚本管理"),
        QStringLiteral("内存"),
        QStringLiteral("性能分析")
    });
    etwPresetHeaderLayout->addWidget(m_etwPresetCategoryCombo, 1);
    m_etwPresetSelectAllButton = new QPushButton(QStringLiteral("全选显示"), etwPresetWidget);
    m_etwPresetSelectAllButton->setToolTip(QStringLiteral("勾选当前分类中显示的所有经典内核事件和 Provider"));
    ks::ui::ApplyFlatButtonTheme(m_etwPresetSelectAllButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwPresetClearAllButton = new QPushButton(QStringLiteral("全取消"), etwPresetWidget);
    m_etwPresetClearAllButton->setToolTip(QStringLiteral("取消当前分类中显示的所有经典内核事件和 Provider"));
    ks::ui::ApplyFlatButtonTheme(m_etwPresetClearAllButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    etwPresetHeaderLayout->addWidget(m_etwPresetSelectAllButton);
    etwPresetHeaderLayout->addWidget(m_etwPresetClearAllButton);
    ks::ui::NormalizeToolbarRow(etwPresetHeaderLayout);
    etwPresetLayout->addLayout(etwPresetHeaderLayout);

    m_etwPresetProviderList = new QListWidget(etwPresetWidget);
    // 逐页引导目标：常用事件来源模板列表
    m_etwPresetProviderList->setProperty("ks_tour_target", QStringLiteral("ks_etw_preset_providers"));
    m_etwPresetProviderList->setAlternatingRowColors(true);
    m_etwPresetProviderList->setMinimumHeight(180);
    etwPresetLayout->addWidget(m_etwPresetProviderList, 1);

    // 捕获选择与简易筛选复用同一份常用 Provider 描述，避免两处列表逐渐不一致。
    for (const EtwPresetProviderDescriptor& preset : etwPresetProviderDescriptorList())
    {
        QListWidgetItem* item = new QListWidgetItem(
            QStringLiteral("[%1] %2").arg(preset.categoryText, preset.providerNameText),
            m_etwPresetProviderList);
        item->setData(Qt::UserRole, preset.providerNameText);
        item->setData(Qt::UserRole + 1, preset.categoryText);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(preset.enabledByDefault ? Qt::Checked : Qt::Unchecked);
    }

    QWidget* etwAllProviderWidget = new QWidget(m_etwProviderPanel);
    QVBoxLayout* etwAllProviderLayout = new QVBoxLayout(etwAllProviderWidget);
    etwAllProviderLayout->setContentsMargins(0, 0, 0, 0);
    etwAllProviderLayout->setSpacing(4);

    QHBoxLayout* etwAllProviderHeaderLayout = new QHBoxLayout();
    etwAllProviderHeaderLayout->setContentsMargins(0, 0, 0, 0);
    etwAllProviderHeaderLayout->setSpacing(6);
    etwAllProviderHeaderLayout->addWidget(new QLabel(QStringLiteral("系统Providers"), etwAllProviderWidget));
    m_etwSystemProviderSearchEdit = new QLineEdit(etwAllProviderWidget);
    m_etwSystemProviderSearchEdit->setPlaceholderText(QStringLiteral("搜索Provider名称或GUID"));
    m_etwSystemProviderSearchEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(m_etwSystemProviderSearchEdit);
    etwAllProviderHeaderLayout->addWidget(m_etwSystemProviderSearchEdit, 1);
    m_etwSystemProviderSelectAllButton = new QPushButton(QStringLiteral("全选显示"), etwAllProviderWidget);
    m_etwSystemProviderSelectAllButton->setToolTip(QStringLiteral("勾选搜索结果中显示的所有系统 Provider"));
    ks::ui::ApplyFlatButtonTheme(m_etwSystemProviderSelectAllButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwSystemProviderClearAllButton = new QPushButton(QStringLiteral("全取消"), etwAllProviderWidget);
    m_etwSystemProviderClearAllButton->setToolTip(QStringLiteral("取消搜索结果中显示的所有系统 Provider"));
    ks::ui::ApplyFlatButtonTheme(m_etwSystemProviderClearAllButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    etwAllProviderHeaderLayout->addWidget(m_etwSystemProviderSelectAllButton);
    etwAllProviderHeaderLayout->addWidget(m_etwSystemProviderClearAllButton);
    ks::ui::NormalizeToolbarRow(etwAllProviderHeaderLayout);
    etwAllProviderLayout->addLayout(etwAllProviderHeaderLayout);

    m_etwProviderList = new QListWidget(etwAllProviderWidget);
    m_etwProviderList->setAlternatingRowColors(true);
    m_etwProviderList->setMinimumHeight(180);
    etwAllProviderLayout->addWidget(m_etwProviderList, 1);

    etwProviderSplitLayout->addWidget(etwPresetWidget, 1);
    etwProviderSplitLayout->addWidget(etwAllProviderWidget, 2);

    m_etwProviderPanelLayout->addWidget(etwProviderToolbar);
    m_etwProviderPanelLayout->addLayout(etwProviderSplitLayout, 1);

    m_etwSessionPanel = new QWidget(etwProviderSessionPanel);
    m_etwSessionPanelLayout = new QVBoxLayout(m_etwSessionPanel);
    m_etwSessionPanelLayout->setContentsMargins(4, 4, 4, 4);
    m_etwSessionPanelLayout->setSpacing(6);

    QWidget* etwSessionToolbar = new QWidget(m_etwSessionPanel);
    ks::ui::StylePrimaryToolbar(etwSessionToolbar);
    m_etwSessionControlLayout = new QHBoxLayout(etwSessionToolbar);
    m_etwSessionControlLayout->setContentsMargins(8, 6, 8, 6);
    m_etwSessionControlLayout->setSpacing(6);

    m_etwSessionRefreshButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_etwSessionPanel);
    m_etwSessionRefreshButton->setToolTip(QStringLiteral("枚举系统活动 ETW 会话"));
    ks::ui::ApplyFlatButtonTheme(m_etwSessionRefreshButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwSessionRefreshButton->setFixedWidth(34);

    m_etwSessionStopButton = new QPushButton(QIcon(":/Icon/process_terminate.svg"), QString(), m_etwSessionPanel);
    m_etwSessionStopButton->setToolTip(QStringLiteral("结束选中的 ETW 会话"));
    ks::ui::ApplyFlatButtonTheme(m_etwSessionStopButton, ks::ui::FlatButtonTone::Danger,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwSessionStopButton->setFixedWidth(34);
    m_etwSessionStopButton->setEnabled(false);

    m_etwSessionStatusLabel = new QLabel(QStringLiteral("● 待刷新"), m_etwSessionPanel);
    ks::ui::ApplyStatusRole(m_etwSessionStatusLabel, ks::ui::StatusRole::Idle);

    m_etwSessionControlLayout->addWidget(new QLabel(QStringLiteral("ETW会话"), m_etwSessionPanel));
    m_etwSessionControlLayout->addStretch(1);
    m_etwSessionControlLayout->addWidget(m_etwSessionRefreshButton);
    m_etwSessionControlLayout->addWidget(m_etwSessionStopButton);
    m_etwSessionControlLayout->addWidget(m_etwSessionStatusLabel);
    ks::ui::NormalizeToolbarRow(m_etwSessionControlLayout);
    m_etwSessionPanelLayout->addWidget(etwSessionToolbar);

    m_etwSessionTable = new ks::ui::VisibleTableWidget(m_etwSessionPanel);
    // 活动会话是管理辅助清单，紧凑复制/导出保留调查入口。
    ks::ui::SetTableActionBarMode(m_etwSessionTable, ks::ui::TableActionBarMode::Compact);
    m_etwSessionTable->setColumnCount(5);
    m_etwSessionTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("会话名"),
        QStringLiteral("模式"),
        QStringLiteral("缓冲区"),
        QStringLiteral("丢失事件"),
        QStringLiteral("日志文件")
    });
    m_etwSessionTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_etwSessionTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_etwSessionTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_etwSessionTable->setAlternatingRowColors(true);
    m_etwSessionTable->verticalHeader()->setVisible(false);
    m_etwSessionTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_etwSessionTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_etwSessionTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_etwSessionTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_etwSessionTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_etwSessionTable->setMinimumHeight(180);
    // ETW 会话表将控制动作与复制整行整合到同一个菜单，保留调查导出入口。
    m_etwSessionTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_etwSessionPanelLayout->addWidget(m_etwSessionTable, 1);

    etwProviderSessionLayout->addWidget(m_etwProviderPanel, 3);
    etwProviderSessionLayout->addWidget(m_etwSessionPanel, 2);
    m_etwCollapseHostLayout->addWidget(createIndependentCollapseSection(
        m_etwCollapseHostWidget,
        QStringLiteral("ETW Providers / 会话"),
        etwProviderSessionPanel,
        true), 0);

    // 参数折叠页：手动 Provider、级别、关键字掩码位与缓冲区参数由共享参数表单承载，
    // 每个字段带说明行；原有成员指针继续指向同一批控件，启动会话读取的数值与默认值不变。
    m_etwCaptureParameterPanel = new ks::monitor::EtwCaptureParameterPanel(m_etwCollapseHostWidget);
    m_etwManualProviderEdit = m_etwCaptureParameterPanel->manualProviderEdit();
    m_etwLevelCombo = m_etwCaptureParameterPanel->levelCombo();
    m_etwBufferSizeSpin = m_etwCaptureParameterPanel->bufferSizeSpin();
    m_etwMinBufferSpin = m_etwCaptureParameterPanel->minBufferSpin();
    m_etwMaxBufferSpin = m_etwCaptureParameterPanel->maxBufferSpin();

    // 采集动作保持在折叠配置之外，整行使用与 WMI 一致的圆角工具底面。
    QWidget* etwCaptureToolbar = new QWidget(m_etwPage);
    ks::ui::StylePrimaryToolbar(etwCaptureToolbar);
    m_etwCaptureControlLayout = new QHBoxLayout(etwCaptureToolbar);
    m_etwCaptureControlLayout->setContentsMargins(8, 6, 8, 6);
    m_etwCaptureControlLayout->setSpacing(6);

    // ETW 控制按钮挪到折叠栏外（父控件改为 m_etwPage），避免折叠页过高。
    m_etwStartButton = new QPushButton(QIcon(":/Icon/process_start.svg"), QString(), m_etwPage);
    // 逐页引导目标：开始监听按钮
    m_etwStartButton->setProperty("ks_tour_target", QStringLiteral("ks_etw_start"));
    m_etwStartButton->setToolTip(QStringLiteral("开始监听"));
    ks::ui::ApplyFlatButtonTheme(m_etwStartButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwStartButton->setFixedWidth(34);

    m_etwStopButton = new QPushButton(QIcon(":/Icon/process_terminate.svg"), QString(), m_etwPage);
    m_etwStopButton->setToolTip(QStringLiteral("停止监听"));
    ks::ui::ApplyFlatButtonTheme(m_etwStopButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwStopButton->setFixedWidth(34);

    m_etwPauseButton = new QPushButton(QIcon(":/Icon/process_pause.svg"), QString(), m_etwPage);
    m_etwPauseButton->setToolTip(QStringLiteral("暂停/继续"));
    ks::ui::ApplyFlatButtonTheme(m_etwPauseButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwPauseButton->setFixedWidth(34);

    m_etwExportButton = new QPushButton(QIcon(":/Icon/log_export.svg"), QString(), m_etwPage);
    m_etwExportButton->setToolTip(QStringLiteral("导出TSV"));
    ks::ui::ApplyFlatButtonTheme(m_etwExportButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_etwExportButton->setFixedWidth(34);

    m_etwCaptureStatusLabel = new QLabel(QStringLiteral("● 未监听"), m_etwPage);
    ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Idle);

    // “完整信息流”开关与其状态行：开关和暂停、导出同排；状态行放在工具行下方，仅开启时显示。
    createEtwFullStreamControls(m_etwPage);

    m_etwCaptureControlLayout->addWidget(new QLabel(QStringLiteral("ETW控制"), m_etwPage));
    m_etwCaptureControlLayout->addStretch(1);
    m_etwCaptureControlLayout->addWidget(m_etwStartButton);
    m_etwCaptureControlLayout->addWidget(m_etwStopButton);
    m_etwCaptureControlLayout->addWidget(m_etwPauseButton);
    m_etwCaptureControlLayout->addWidget(m_etwExportButton);
    m_etwCaptureControlLayout->addWidget(m_etwFullStreamButton);
    m_etwCaptureControlLayout->addWidget(m_etwCaptureStatusLabel);
    ks::ui::NormalizeToolbarRow(m_etwCaptureControlLayout);

    m_etwCollapseHostLayout->addWidget(createIndependentCollapseSection(
        m_etwCollapseHostWidget,
        QStringLiteral("ETW捕获"),
        m_etwCaptureParameterPanel,
        false), 0);

    initializeEtwFilterPanels();

    // 把 ETW 控制栏放在折叠栏外，统一和 WMI 的操作区布局。
    m_etwLayout->addWidget(etwCaptureToolbar, 0);
    // 完整信息流状态行紧贴控制栏下方，默认隐藏不占位。
    m_etwLayout->addWidget(m_etwFullStreamStatusLabel, 0);

    // 导出进度行紧贴控制栏（导出按钮所在行）下方；默认隐藏不占位，长导出时显示进度与取消。
    auto* etwExportProgressStrip = new ks::ui::InlineProgressStrip(m_etwPage);
    m_etwLayout->addWidget(etwExportProgressStrip, 0);
    m_etwArchiveExportProgress = new ks::monitor::EtwCaptureArchiveProgress(etwExportProgressStrip);

    // ETW 时间轴：
    // - 复用“进程定向”页的紧凑瀑布流控件，保证两个监控页的交互语义一致；
    // - 时间轴只保存轻量时间点，实际显示/隐藏仍由 ETW 后置筛选统一执行；
    // - 默认全范围选区不产生过滤，用户拖动或滚轮缩放后才叠加时间窗口。
    m_etwTimelineWidget = new ProcessTraceTimelineWidget(m_etwPage);
    m_etwTimelineWidget->setTracks(ks::ui::EtwTimelineTracks());
    m_etwTimelineWidget->setToolTip(QStringLiteral(
        "ETW 事件瀑布流时间轴：拖动矩形移动时间窗口；拖动左右边调整边界；滚轮向上放大窗口、向下缩小窗口。"));
    m_etwLayout->addWidget(m_etwTimelineWidget, 0);

    // 全量后置筛选重建的进度行放在事件表正上方：筛选结果最终替换的就是这张表。
    auto* etwArchiveFilterProgressStrip = new ks::ui::InlineProgressStrip(m_etwPage);
    m_etwLayout->addWidget(etwArchiveFilterProgressStrip, 0);
    m_etwArchiveFilterProgress = new ks::monitor::EtwCaptureArchiveProgress(etwArchiveFilterProgressStrip);

    // 结果表。
    m_etwEventTable = new ks::ui::TableActionTableView(m_etwPage);
    // 逐页引导目标：ETW 事件列表
    m_etwEventTable->setProperty("ks_tour_target", QStringLiteral("ks_etw_event_table"));
    auto* etwEventModel = new EtwEventTableModel(&m_etwCapturedRows, m_etwEventTable);
    m_etwEventTable->setModel(etwEventModel);
    m_etwEventTable->installEventFilter(this);
    ks::ui::SetTableActionBarMode(m_etwEventTable, ks::ui::TableActionBarMode::Full);
    etwEventModel->setHeaders(QStringList{
        QStringLiteral("时间戳(100ns)"),
        QStringLiteral("Provider"),
        QStringLiteral("事件ID"),
        QStringLiteral("事件名称"),
        QStringLiteral("关联PID/TID"),
        QStringLiteral("事件摘要"),
        QStringLiteral("ActivityId")
    });
    m_etwEventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_etwEventTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_etwEventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_etwEventTable->setAlternatingRowColors(true);
    m_etwEventTable->setWordWrap(false);
    m_etwEventTable->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    m_etwEventTable->verticalHeader()->setDefaultSectionSize(22);
    m_etwEventTable->verticalHeader()->setMinimumWidth(78);
    m_etwEventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    // 高频追加时禁止 ResizeToContents：该模式会反复扫描已有行计算列宽，
    // 大量 ETW 事件到达时会放大每次 insert/setItem 的布局成本。
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Interactive);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Interactive);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Interactive);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Interactive);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    m_etwEventTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Interactive);
    m_etwEventTable->setColumnWidth(0, 190);
    m_etwEventTable->setColumnWidth(1, 240);
    m_etwEventTable->setColumnWidth(2, 80);
    m_etwEventTable->setColumnWidth(3, 190);
    m_etwEventTable->setColumnWidth(4, 110);
    m_etwEventTable->setColumnWidth(6, 300);

    m_etwLayout->addWidget(m_etwEventTable, 1);

    m_etwUiUpdateTimer = new QTimer(this);
    m_etwUiUpdateTimer->setInterval(50);
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_monitor_etw_drain;
    taskPolicy_monitor_etw_drain.canPause = false;
    taskPolicy_monitor_etw_drain.canChangeInterval = false;
    taskPolicy_monitor_etw_drain.minimumIntervalMs = 1;
    taskPolicy_monitor_etw_drain.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    // 分组写所属页面（监控），与限制说明里的“所属页面”对应。
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("monitor.etw_drain"), QStringLiteral("ETW 事件排空"),
        QStringLiteral("监控"), m_etwUiUpdateTimer, std::move(taskPolicy_monitor_etw_drain));

    // 规则编辑和时间轴拖动可能连续触发几十次变更。只在输入稳定后启动一次磁盘扫描。
    m_etwArchiveFilterDebounceTimer = new QTimer(this);
    m_etwArchiveFilterDebounceTimer->setSingleShot(true);
    m_etwArchiveFilterDebounceTimer->setInterval(250);
    connect(m_etwArchiveFilterDebounceTimer, &QTimer::timeout, this, [this]() {
        rebuildEtwArchiveFilterAsync();
    });
    updateEtwCaptureActionState();
    updateEtwCollapseHeight();

    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_etwPage, QStringLiteral("etw"));
}

MonitorDock::EtwSimpleFilterUiState& MonitorDock::etwSimpleFilterUi(const EtwFilterStage stage)
{
    return stage == EtwFilterStage::Pre ? m_etwPreSimpleFilterUi : m_etwPostSimpleFilterUi;
}

const MonitorDock::EtwSimpleFilterUiState& MonitorDock::etwSimpleFilterUi(const EtwFilterStage stage) const
{
    return stage == EtwFilterStage::Pre ? m_etwPreSimpleFilterUi : m_etwPostSimpleFilterUi;
}

QWidget* MonitorDock::createEtwSimpleFilterPanel(const EtwFilterStage stage, QWidget* parentWidget)
{
    EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
    // sectionGroup：本阶段简易筛选的参数分区；标题区分前置/后置，分区说明写明该阶段的后果。
    QGroupBox* sectionGroup = new QGroupBox(
        stage == EtwFilterStage::Pre ? QStringLiteral("简易前置筛选") : QStringLiteral("简易后置筛选"),
        parentWidget);
    uiState.panelWidget = sectionGroup;
    // rootLayout：分区纵向布局，四边留白由共享分区样式拥有。
    QVBoxLayout* rootLayout = new QVBoxLayout(sectionGroup);
    rootLayout->setSpacing(6);
    ks::ui::StyleParameterSection(sectionGroup);
    // semanticHintLabel：分区说明；前置筛选会永久丢弃未命中事件，用危险语气显示。
    QLabel* semanticHintLabel = ks::ui::SetParameterSectionDescription(
        sectionGroup,
        stage == EtwFilterStage::Pre
            ? QStringLiteral("前置筛选会主动排除未命中事件；这些事件不会进入全量归档或表格。")
            : QStringLiteral("后置筛选只改变显示结果；完整事件仍保留在磁盘归档中。"));
    if (stage == EtwFilterStage::Pre && semanticHintLabel != nullptr)
    {
        ks::ui::SetParameterSecondaryTextTone(semanticHintLabel, ks::ui::ParameterTextTone::Danger);
    }

    // headerLayout：启用开关与清空按钮，作用于本分区全部条件。
    QHBoxLayout* headerLayout = new QHBoxLayout();
    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(6);
    uiState.enabledCheck = new QCheckBox(QStringLiteral("启用"), sectionGroup);
    uiState.enabledCheck->setChecked(true);
    uiState.clearButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/log_clear.svg")),
        QStringLiteral("清空"),
        sectionGroup);
    ks::ui::ApplyFlatButtonTheme(uiState.clearButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    headerLayout->addWidget(uiState.enabledCheck);
    headerLayout->addStretch(1);
    headerLayout->addWidget(uiState.clearButton);
    ks::ui::NormalizeToolbarRow(headerLayout);
    rootLayout->addLayout(headerLayout);

    // fieldForm：全部条件字段；每个字段下方一行释义，写明匹配方式与留空含义。
    // PID、事件 ID、端口接受列表与范围，保留文本输入，按原规则解析。
    ks::ui::ParameterForm* fieldForm = new ks::ui::ParameterForm(sectionGroup);
    // addTextField：创建一个文本条件框并登记为一行字段。
    // 输入：labelText 标签；placeholderText 占位提示；helpText 释义；editOut 输出的输入框指针。
    const auto addTextField = [fieldForm](
        const QString& labelText,
        const QString& placeholderText,
        const QString& helpText,
        QLineEdit*& editOut) {
        editOut = new QLineEdit(fieldForm);
        editOut->setPlaceholderText(placeholderText);
        editOut->setStyleSheet(blueInputStyle());
        ks::ui::StyleSearchField(editOut);
        fieldForm->addField(labelText, editOut, helpText);
    };

    addTextField(QStringLiteral("关联PID"), QStringLiteral("多个PID用逗号或分号分隔"),
        QStringLiteral("按进程 PID 筛选，可写 100-200 这样的范围；留空不限"), uiState.pidEdit);
    addTextField(QStringLiteral("进程名"), QStringLiteral("不区分大小写，包含匹配"),
        QStringLiteral("进程名包含任一关键词即命中，不区分大小写；留空不限"), uiState.processNameEdit);
    addTextField(QStringLiteral("文件路径"), QStringLiteral("当前/旧/新路径，允许空格"),
        QStringLiteral("当前、旧或新路径包含任一关键词即命中；留空不限"), uiState.filePathEdit);
    addTextField(QStringLiteral("事件ID"), QStringLiteral("多个ID用逗号或分号分隔"),
        QStringLiteral("按事件 ID 筛选，可写 10-12 这样的范围；留空不限"), uiState.eventIdEdit);
    addTextField(QStringLiteral("事件名"), QStringLiteral("不区分大小写，包含匹配"),
        QStringLiteral("事件名包含任一关键词即命中；留空不限"), uiState.eventNameEdit);
    addTextField(QStringLiteral("注册表路径"), QStringLiteral("键路径或值名"),
        QStringLiteral("键路径或值名包含任一关键词即命中；留空不限"), uiState.registryPathEdit);
    addTextField(QStringLiteral("网络地址"), QStringLiteral("IPv4、CIDR或地址范围"),
        QStringLiteral("按 IPv4 地址、CIDR 或地址范围筛选；留空不限"), uiState.networkAddressEdit);
    addTextField(QStringLiteral("网络端口"), QStringLiteral("端口或端口范围"),
        QStringLiteral("按端口筛选，可写 1000-2000 这样的范围；留空不限"), uiState.networkPortEdit);
    addTextField(QStringLiteral("状态"), QStringLiteral("状态码或结果文本"),
        QStringLiteral("状态码或结果文本包含任一关键词即命中；留空不限"), uiState.statusEdit);

    // providerChoices：预设来源复选框，按可用宽度自动换行，作为一行字段。
    QWidget* providerChoices = new QWidget(fieldForm);
    auto* providerFlow = new ks::ui::FlowLayout(providerChoices, 0, 12, 4);
    for (const EtwPresetProviderDescriptor& descriptor : etwPresetProviderDescriptorList())
    {
        QCheckBox* checkBox = new QCheckBox(descriptor.providerNameText, providerChoices);
        checkBox->setToolTip(QStringLiteral("[%1] %2").arg(
            descriptor.categoryText,
            descriptor.providerNameText));
        uiState.providerCheckList.push_back({ descriptor.providerNameText, checkBox });
        providerFlow->addWidget(checkBox);
    }
    fieldForm->addField(
        QStringLiteral("Provider来源"),
        providerChoices,
        QStringLiteral("按勾选的来源筛选；都不勾选时不限来源"));
    uiState.customProviderEdit = new QLineEdit(fieldForm);
    uiState.customProviderEdit->setPlaceholderText(
        QStringLiteral("自定义Provider：名称或GUID，多值用逗号/分号分隔"));
    uiState.customProviderEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(uiState.customProviderEdit);
    fieldForm->addField(
        QStringLiteral("自定义Provider"),
        uiState.customProviderEdit,
        QStringLiteral("补充来源名称或 GUID，多个用逗号或分号分隔"));

    // actionChoices：预设行为复选框，同样按宽度换行。
    QWidget* actionChoices = new QWidget(fieldForm);
    auto* actionFlow = new ks::ui::FlowLayout(actionChoices, 0, 12, 4);
    for (const QString& actionText : etwSimpleActionList())
    {
        QCheckBox* checkBox = new QCheckBox(actionText, actionChoices);
        uiState.actionCheckList.push_back({ actionText, checkBox });
        actionFlow->addWidget(checkBox);
    }
    fieldForm->addField(
        QStringLiteral("行为"),
        actionChoices,
        QStringLiteral("按勾选的行为类别筛选；都不勾选时不限行为"));
    uiState.customActionEdit = new QLineEdit(fieldForm);
    uiState.customActionEdit->setPlaceholderText(
        QStringLiteral("自定义行为，多值用逗号/分号分隔"));
    uiState.customActionEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(uiState.customActionEdit);
    fieldForm->addField(
        QStringLiteral("自定义行为"),
        uiState.customActionEdit,
        QStringLiteral("补充行为名称关键词，多个用逗号或分号分隔"));
    rootLayout->addWidget(fieldForm);

    uiState.stateLabel = new QLabel(QStringLiteral("简易筛选：无条件"), sectionGroup);
    uiState.stateLabel->setWordWrap(true);
    ks::ui::ApplyStatusRole(uiState.stateLabel, ks::ui::StatusRole::Idle);
    rootLayout->addWidget(uiState.stateLabel);

    uiState.applyDebounceTimer = new QTimer(this);
    uiState.applyDebounceTimer->setSingleShot(true);
    uiState.applyDebounceTimer->setInterval(250);
    connect(uiState.applyDebounceTimer, &QTimer::timeout, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(uiState.enabledCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(uiState.clearButton, &QPushButton::clicked, this, [this, stage]() {
        clearEtwSimpleFilter(stage);
    });

    const std::initializer_list<QLineEdit*> editList{
        uiState.pidEdit,
        uiState.processNameEdit,
        uiState.filePathEdit,
        uiState.eventIdEdit,
        uiState.eventNameEdit,
        uiState.registryPathEdit,
        uiState.networkAddressEdit,
        uiState.networkPortEdit,
        uiState.statusEdit,
        uiState.customProviderEdit,
        uiState.customActionEdit
    };
    for (QLineEdit* edit : editList)
    {
        connect(edit, &QLineEdit::textChanged, this, [this, stage](const QString&) {
            scheduleEtwSimpleFilterApply(stage);
        });
    }
    for (const EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
    {
        connect(checkState.checkBox, &QCheckBox::toggled, this, [this, stage]() {
            applyEtwFilterRules(stage);
        });
    }
    for (const EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
    {
        connect(checkState.checkBox, &QCheckBox::toggled, this, [this, stage]() {
            applyEtwFilterRules(stage);
        });
    }
    return uiState.panelWidget;
}

void MonitorDock::scheduleEtwSimpleFilterApply(const EtwFilterStage stage)
{
    EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
    if (uiState.applyDebounceTimer != nullptr)
    {
        uiState.applyDebounceTimer->start();
    }
}

void MonitorDock::clearEtwSimpleFilter(const EtwFilterStage stage, const bool applyRules)
{
    EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
    if (uiState.applyDebounceTimer != nullptr)
    {
        uiState.applyDebounceTimer->stop();
    }
    const std::initializer_list<QLineEdit*> editList{
        uiState.pidEdit,
        uiState.processNameEdit,
        uiState.filePathEdit,
        uiState.eventIdEdit,
        uiState.eventNameEdit,
        uiState.registryPathEdit,
        uiState.networkAddressEdit,
        uiState.networkPortEdit,
        uiState.statusEdit,
        uiState.customProviderEdit,
        uiState.customActionEdit
    };
    for (QLineEdit* edit : editList)
    {
        if (edit != nullptr)
        {
            const QSignalBlocker blocker(edit);
            edit->clear();
        }
    }
    for (const EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
    {
        if (checkState.checkBox != nullptr)
        {
            const QSignalBlocker blocker(checkState.checkBox);
            checkState.checkBox->setChecked(false);
        }
    }
    for (const EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
    {
        if (checkState.checkBox != nullptr)
        {
            const QSignalBlocker blocker(checkState.checkBox);
            checkState.checkBox->setChecked(false);
        }
    }
    if (applyRules)
    {
        applyEtwFilterRules(stage);
    }
}

void MonitorDock::updateEtwSimpleFilterStateLabel(const EtwFilterStage stage)
{
    EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
    if (uiState.stateLabel == nullptr)
    {
        return;
    }
    const EtwSimpleFilterCompiled& compiledFilter = stage == EtwFilterStage::Pre
        ? m_etwPreSimpleFilterCompiled
        : m_etwPostSimpleFilterCompiled;
    if (!compiledFilter.enabled)
    {
        uiState.stateLabel->setText(QStringLiteral("简易筛选：已停用"));
        ks::ui::ApplyStatusRole(uiState.stateLabel, ks::ui::StatusRole::Idle);
        return;
    }
    int conditionCount = 0;
    conditionCount += !compiledFilter.pidRangeList.empty();
    conditionCount += !compiledFilter.eventIdRangeList.empty();
    conditionCount += !compiledFilter.networkAddressRangeList.empty();
    conditionCount += !compiledFilter.networkPortRangeList.empty();
    conditionCount += !compiledFilter.providerPresetNameList.isEmpty()
        || !compiledFilter.providerCustomTokenList.isEmpty();
    conditionCount += !compiledFilter.actionPresetList.isEmpty()
        || !compiledFilter.actionCustomTokenList.isEmpty();
    conditionCount += !compiledFilter.processNameTokenList.isEmpty();
    conditionCount += !compiledFilter.filePathTokenList.isEmpty();
    conditionCount += !compiledFilter.eventNameTokenList.isEmpty();
    conditionCount += !compiledFilter.registryPathTokenList.isEmpty();
    conditionCount += !compiledFilter.statusTokenList.isEmpty();
    if (conditionCount == 0)
    {
        uiState.stateLabel->setText(stage == EtwFilterStage::Pre
            ? QStringLiteral("简易筛选：无条件（全部捕获）")
            : QStringLiteral("简易筛选：无条件（全部显示）"));
        ks::ui::ApplyStatusRole(uiState.stateLabel, ks::ui::StatusRole::Idle);
        return;
    }
    uiState.stateLabel->setText(QStringLiteral("简易筛选：已应用 %1 项条件").arg(conditionCount));
    ks::ui::ApplyStatusRole(uiState.stateLabel, ks::ui::StatusRole::Info);
}

// 只初始化原WinAPI页面，保持主导航索引和当前采集状态。
WinAPIDock* MonitorDock::winApiFilterOwner()
{
    ensureWinApiTabInitialized();
    return m_winApiWidget;
}

// 原ETW完整筛选正文借入统一弹窗，原有内部详细配置折叠与草稿继续保留。
QWidget* MonitorDock::borrowEtwFilterPanel(QDialog* dialog, QWidget* parent)
{
    if (!dialog || !m_etwFilterPanel || m_etwFilterPanel->property("ksword_filter_borrowed").toBool())
    {
        return nullptr;
    }
    auto* lease = new ks::monitor::FilterPanelLease(this, dialog, parent, true); // 仅此正文由共享借用外壳滚动。
    if (!lease->borrow(m_etwFilterPanel))
    {
        delete lease;
        return nullptr;
    }
    return lease;
}

// GUI线程复制已应用模型；工作线程只读返回值，不接触筛选控件。
MonitorDock::EtwFilterStageCompiledSnapshot MonitorDock::etwFilterSnapshot(EtwFilterStage stage) const
{
    if (stage == EtwFilterStage::Pre)
    {
        return {m_etwPreSimpleFilterCompiled, m_etwPreFilterCompiledGroupList};
    }
    return {m_etwPostSimpleFilterCompiled, m_etwPostFilterCompiledGroupList};
}

// 输入同原ETW解码行及不可变规则，返回原解释器的放行结果，不叠加现场时间轴。
bool MonitorDock::matchesEtwFilter(const EtwFilterStageCompiledSnapshot& filter, const EtwCapturedEventRow& row)
{
    return etwFilterStageMatches(filter.simpleFilter, filter.detailedGroupList, row);
}

// AA回调借用当前record：无条件时不构造Qt行/字符串，不触发TDH；条件求值共用原解释器。
bool MonitorDock::matchesEtwRecordFilter(
    const EtwFilterStageCompiledSnapshot& filter,
    const struct _EVENT_RECORD* record)
{
    if (record == nullptr)
    {
        return false;
    }
    if (!filter.simpleFilter.hasAnyCondition() && filter.detailedGroupList.empty())
    {
        return true;
    }

    // 有条件才准备报头及schema名称；payload解析沿用原失败回退，最多按需补齐一次。
    EtwCapturedEventRow rowData = decodeEtwRecordSnapshot(record, QString(), false); // 本次匹配自持有的字段快照。
    const auto ensureDecodedPayload = [&]() { // 仅在原解释器请求payload字段时补齐本次快照。
        if (!rowData.decodedReady)
        {
            rowData = decodeEtwRecordSnapshot(record); // 保留原TDH语义和缺schema时的原始数据回退。
        }
    };
    return etwFilterStageMatchesOnDemand(filter, rowData, ensureDecodedPayload);
}

// 屏蔽谓词仍由原配置模型编译；不新增持久化格式，也不修改或覆盖用户正在编辑的草稿。
bool MonitorDock::compileEtwEventExclusion(const QString& providerGuid, int eventId,
    EtwFilterStageCompiledSnapshot& filterOut, QString& errorOut) const
{
    const QUuid provider(providerGuid); // provider/id来自事件的原始身份，不用展示名称猜GUID。
    if (provider.isNull() || eventId < -1 || eventId > 65535)
    {
        errorOut = QStringLiteral("ETW Provider 或事件 ID 无效。");
        return false;
    }
    EtwFilterRuleGroupModel group; // 原详细规则：匹配精确身份后整体取反。
    group.invertMatch = true;
    group.fieldList.push_back({EtwFilterFieldId::ProviderGuid, QStringLiteral("provider_guid"),
        QStringLiteral("Provider GUID"), QStringLiteral("^%1$").arg(QRegularExpression::escape(provider.toString()))});
    if (eventId >= 0)
    {
        group.fieldList.push_back({EtwFilterFieldId::EventId, QStringLiteral("event_id"),
            QStringLiteral("事件 ID"), QString::number(eventId)});
    }
    EtwFilterStageCompiledSnapshot compiled; // 失败时不覆盖调用方已有规则。
    if (!tryCompileEtwFilterGroupModels(EtwFilterStage::Post, {group}, compiled.detailedGroupList, errorOut))
    {
        return false;
    }
    filterOut = std::move(compiled);
    return true;
}

void MonitorDock::initializeEtwFilterPanels()
{
    QWidget* outerFilterPanel = new QWidget(m_etwCollapseHostWidget);
    m_etwFilterPanel = outerFilterPanel; // 行为分析借用同一套简易/详细配置与文件操作。
    QVBoxLayout* outerFilterLayout = new QVBoxLayout(outerFilterPanel);
    outerFilterLayout->setContentsMargins(4, 4, 4, 4);
    outerFilterLayout->setSpacing(6);

    QWidget* simpleFilterPanel = new QWidget(outerFilterPanel);
    QHBoxLayout* simpleFilterLayout = new QHBoxLayout(simpleFilterPanel);
    simpleFilterLayout->setContentsMargins(0, 0, 0, 0);
    simpleFilterLayout->setSpacing(6);
    simpleFilterLayout->addWidget(createEtwSimpleFilterPanel(EtwFilterStage::Pre, simpleFilterPanel), 1);
    simpleFilterLayout->addWidget(createEtwSimpleFilterPanel(EtwFilterStage::Post, simpleFilterPanel), 1);
    outerFilterLayout->addWidget(simpleFilterPanel);

    QWidget* etwFilterPanel = new QWidget(outerFilterPanel);
    QHBoxLayout* etwFilterPanelLayout = new QHBoxLayout(etwFilterPanel);
    etwFilterPanelLayout->setContentsMargins(4, 4, 4, 4);
    etwFilterPanelLayout->setSpacing(6);

    const auto initStagePanel = [this](
        const EtwFilterStage stage,
        QWidget*& panelOut,
        QVBoxLayout*& panelLayoutOut,
        QPushButton*& addGroupButtonOut,
        QPushButton*& applyButtonOut,
        QPushButton*& clearButtonOut,
        QPushButton*& loadDefaultButtonOut,
        QPushButton*& saveDefaultButtonOut,
        QPushButton*& importButtonOut,
        QPushButton*& exportButtonOut,
        QLabel*& stateLabelOut,
        QScrollArea*& scrollAreaOut,
        QWidget*& hostWidgetOut,
        QVBoxLayout*& hostLayoutOut)
        {
            panelOut = new QWidget();
            panelLayoutOut = new QVBoxLayout(panelOut);
            panelLayoutOut->setContentsMargins(4, 4, 4, 4);
            panelLayoutOut->setSpacing(6);

            QLabel* stageTitleLabel = new QLabel(
                stage == EtwFilterStage::Pre ? QStringLiteral("ETW前置筛选") : QStringLiteral("ETW后置筛选"),
                panelOut);
            stageTitleLabel->setStyleSheet(
                QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::PrimaryBlueHex));
            panelLayoutOut->addWidget(stageTitleLabel, 0);

            QLabel* semanticHintLabel = new QLabel(panelOut);
            semanticHintLabel->setWordWrap(true);
            semanticHintLabel->setText(stage == EtwFilterStage::Pre
                ? QStringLiteral("前置筛选 = 不捕获：未命中事件不会入队、不会进入表格、不会参与导出。")
                : QStringLiteral("后置筛选 = 仅改变显示：完整事件仍保留在磁盘归档中，可随时恢复显示。"));
            semanticHintLabel->setStyleSheet(
                QStringLiteral("color:%1;font-size:12px;").arg(KswordTheme::TextSecondaryHex()));
            panelLayoutOut->addWidget(semanticHintLabel, 0);

            QHBoxLayout* actionLayout = new QHBoxLayout();
            actionLayout->setContentsMargins(0, 0, 0, 0);
            actionLayout->setSpacing(6);

            addGroupButtonOut = new QPushButton(QIcon(":/Icon/plus.svg"), QStringLiteral("新增规则组"), panelOut);
            ks::ui::ApplyFlatButtonTheme(addGroupButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
            applyButtonOut = new QPushButton(QIcon(":/Icon/log_track.svg"), QStringLiteral("应用"), panelOut);
            ks::ui::ApplyFlatButtonTheme(applyButtonOut, ks::ui::FlatButtonTone::Accent,
                ks::ui::FlatButtonAppearance::Solid);
            clearButtonOut = new QPushButton(QIcon(":/Icon/log_clear.svg"), QStringLiteral("清空"), panelOut);
            ks::ui::ApplyFlatButtonTheme(clearButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
            loadDefaultButtonOut = new QPushButton(QIcon(":/Icon/codeeditor_open.svg"), QStringLiteral("加载默认"), panelOut);
            ks::ui::ApplyFlatButtonTheme(loadDefaultButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
            saveDefaultButtonOut = new QPushButton(QIcon(":/Icon/log_export.svg"), QStringLiteral("保存默认"), panelOut);
            ks::ui::ApplyFlatButtonTheme(saveDefaultButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
            importButtonOut = new QPushButton(QIcon(":/Icon/codeeditor_open.svg"), QStringLiteral("导入"), panelOut);
            ks::ui::ApplyFlatButtonTheme(importButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
            exportButtonOut = new QPushButton(QIcon(":/Icon/log_export.svg"), QStringLiteral("导出"), panelOut);
            ks::ui::ApplyFlatButtonTheme(exportButtonOut, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);

            actionLayout->addWidget(addGroupButtonOut);
            actionLayout->addWidget(applyButtonOut);
            actionLayout->addWidget(clearButtonOut);
            actionLayout->addWidget(loadDefaultButtonOut);
            actionLayout->addWidget(saveDefaultButtonOut);
            actionLayout->addWidget(importButtonOut);
            actionLayout->addWidget(exportButtonOut);
            actionLayout->addStretch(1);
            ks::ui::NormalizeToolbarRow(actionLayout);
            panelLayoutOut->addLayout(actionLayout, 0);

            stateLabelOut = new QLabel(QStringLiteral("当前规则：无"), panelOut);
            ks::ui::ApplyStatusRole(stateLabelOut, ks::ui::StatusRole::Idle);
            stateLabelOut->setWordWrap(true);
            panelLayoutOut->addWidget(stateLabelOut, 0);

            // 筛选区不再使用内部滚动，避免折叠页内容被二次压缩。
            scrollAreaOut = nullptr;
            hostWidgetOut = new QWidget(panelOut);
            hostLayoutOut = new QVBoxLayout(hostWidgetOut);
            hostLayoutOut->setContentsMargins(0, 0, 0, 0);
            hostLayoutOut->setSpacing(6);
            panelLayoutOut->addWidget(hostWidgetOut, 0);
        };

    initStagePanel(
        EtwFilterStage::Pre,
        m_etwPreFilterPanel,
        m_etwPreFilterPanelLayout,
        m_etwPreFilterAddGroupButton,
        m_etwPreFilterApplyButton,
        m_etwPreFilterClearButton,
        m_etwPreFilterLoadDefaultButton,
        m_etwPreFilterSaveDefaultButton,
        m_etwPreFilterImportButton,
        m_etwPreFilterExportButton,
        m_etwPreFilterStateLabel,
        m_etwPreFilterScrollArea,
        m_etwPreFilterGroupHostWidget,
        m_etwPreFilterGroupHostLayout);

    initStagePanel(
        EtwFilterStage::Post,
        m_etwPostFilterPanel,
        m_etwPostFilterPanelLayout,
        m_etwPostFilterAddGroupButton,
        m_etwPostFilterApplyButton,
        m_etwPostFilterClearButton,
        m_etwPostFilterLoadDefaultButton,
        m_etwPostFilterSaveDefaultButton,
        m_etwPostFilterImportButton,
        m_etwPostFilterExportButton,
        m_etwPostFilterStateLabel,
        m_etwPostFilterScrollArea,
        m_etwPostFilterGroupHostWidget,
        m_etwPostFilterGroupHostLayout);

    etwFilterPanelLayout->addWidget(m_etwPreFilterPanel, 1);
    etwFilterPanelLayout->addWidget(m_etwPostFilterPanel, 1);
    outerFilterLayout->addWidget(createIndependentCollapseSection(
        outerFilterPanel,
        QStringLiteral("ETW筛选器详细配置"),
        etwFilterPanel,
        false));
    if (m_etwCollapseHostLayout != nullptr)
    {
        m_etwCollapseHostLayout->addWidget(createIndependentCollapseSection(
            m_etwCollapseHostWidget,
            QStringLiteral("ETW筛选器"),
            outerFilterPanel,
            false), 0);
    }

    addEtwFilterRuleGroup(EtwFilterStage::Pre);
    addEtwFilterRuleGroup(EtwFilterStage::Post);
    // 必须先加载配置再应用。旧流程会在启动时先保存空规则，从而覆盖用户的默认配置。
    loadEtwFilterConfigFromDefaultPath(false);
    updateEtwCollapseHeight();
}

void MonitorDock::initializeConnections()
{
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this](const int index) {
        if (index < 0 || m_sideTabWidget == nullptr)
        {
            return;
        }

        QWidget* currentPage = m_sideTabWidget->widget(index);
        if (currentPage == m_kernelCallbackHostPage)
        {
            QTimer::singleShot(0, this, [this]()
            {
                ensureKernelCallbackTabInitialized();
            });
        }
        if (currentPage == m_directKernelCallHostPage)
        {
            // 直接内核调用页按需创建，避免 syscall 映射解析拖慢 MonitorDock 首次打开。
            QTimer::singleShot(0, this, [this]()
            {
                ensureDirectKernelCallTabInitialized();
            });
        }
        if (currentPage == m_winApiPage)
        {
            ensureWinApiTabInitialized();
        }

        triggerDeferredDiscoveryForCurrentTab();
    });
    if (m_etwTimelineWidget != nullptr)
    {
        m_etwTimelineWidget->setSelectionChangedCallback(
            [this](const std::uint64_t start100ns, const std::uint64_t end100ns) {
                applyEtwTimelineSelection(start100ns, end100ns);
            });
    }

    // WMI 基础交互。
    connect(m_wmiProviderFilterEdit, &QLineEdit::textChanged, this, [this](const QString& text) {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] WMI Provider过滤词变更, keyword="
            << text.toStdString()
            << eol;
        applyWmiProviderFilter();
    });

    connect(m_wmiProviderRefreshButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击刷新WMI Provider与事件类。"
            << eol;
        refreshWmiProvidersAsync();
        refreshWmiEventClassesAsync();
    });

    connect(m_wmiSelectAllClassesButton, &QPushButton::clicked, this, [this]() {
        for (int row = 0; row < m_wmiEventClassTable->rowCount(); ++row)
        {
            QTableWidgetItem* item = m_wmiEventClassTable->item(row, 0);
            if (item != nullptr)
            {
                item->setCheckState(Qt::Checked);
            }
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] WMI事件类操作：全选。"
            << eol;
    });

    connect(m_wmiSelectNoneClassesButton, &QPushButton::clicked, this, [this]() {
        for (int row = 0; row < m_wmiEventClassTable->rowCount(); ++row)
        {
            QTableWidgetItem* item = m_wmiEventClassTable->item(row, 0);
            if (item != nullptr)
            {
                item->setCheckState(Qt::Unchecked);
            }
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] WMI事件类操作：全不选。"
            << eol;
    });

    connect(m_wmiSelectWin32ClassesButton, &QPushButton::clicked, this, [this]() {
        int checkedCount = 0;
        for (int row = 0; row < m_wmiEventClassTable->rowCount(); ++row)
        {
            QTableWidgetItem* checkItem = m_wmiEventClassTable->item(row, 0);
            QTableWidgetItem* classItem = m_wmiEventClassTable->item(row, 1);
            if (checkItem == nullptr || classItem == nullptr)
            {
                continue;
            }
            checkItem->setCheckState(classItem->text().startsWith(QStringLiteral("Win32_"), Qt::CaseInsensitive)
                ? Qt::Checked
                : Qt::Unchecked);
            if (checkItem->checkState() == Qt::Checked)
            {
                ++checkedCount;
            }
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] WMI事件类操作：仅选Win32_*, selectedCount="
            << checkedCount
            << eol;
    });

    connect(m_wmiWhereTemplateCombo, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (index < 0)
        {
            return;
        }
        const QString text = m_wmiWhereTemplateCombo->itemData(index).toString().trimmed();
        if (text.isEmpty())
        {
            return;
        }
        // 单行 WHERE 输入框逻辑：
        // - 空内容时直接填模板；
        // - 非空时在同一行用 AND 拼接，避免 appendPlainText 产生换行。
        const QString existingWhere = m_wmiWhereEditor->toPlainText().trimmed();
        if (existingWhere.isEmpty())
        {
            m_wmiWhereEditor->setPlainText(text);
        }
        else
        {
            m_wmiWhereEditor->setPlainText(existingWhere + QStringLiteral(" AND ") + text);
        }

        kLogEvent event;
        info << event
            << "[MonitorDock] 追加WMI WHERE模板, template="
            << text.toStdString()
            << eol;
    });

    connect(m_wmiStartSubscribeButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击开始WMI订阅。"
            << eol;
        startWmiSubscription();
    });

    connect(m_wmiStopSubscribeButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击停止WMI订阅。"
            << eol;
        stopWmiSubscription();
    });

    connect(m_wmiPauseSubscribeButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击切换WMI暂停状态。"
            << eol;
        setWmiSubscriptionPaused(!m_wmiSubscribePaused.load());
    });

    connect(m_wmiExportButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击导出WMI事件。"
            << eol;
        exportWmiRowsToTsv();
    });

    connect(m_wmiEventTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        showWmiEventContextMenu(pos);
    });
    ks::ui::InstallKeyboardItemActivation(m_wmiEventTable);
    connect(m_wmiEventTable, &QTableWidget::itemDoubleClicked, this, [this](QTableWidgetItem* itemPointer) {
        if (itemPointer == nullptr)
        {
            return;
        }
        openWmiEventDetailViewerForRow(itemPointer->row());
    });

    // WMI 结果筛选交互：任一条件变化后实时重算可见行。
    const auto bindWmiFilter = [this](QLineEdit* edit) {
        if (edit == nullptr)
        {
            return;
        }
        connect(edit, &QLineEdit::textChanged, this, [this]() {
            applyWmiEventFilter();
        });
    };
    bindWmiFilter(m_wmiEventGlobalFilterEdit);
    bindWmiFilter(m_wmiEventProviderFilterEdit);
    bindWmiFilter(m_wmiEventClassFilterEdit);
    bindWmiFilter(m_wmiEventPidFilterEdit);
    bindWmiFilter(m_wmiEventDetailFilterEdit);

    if (m_wmiEventRegexCheck != nullptr)
    {
        connect(m_wmiEventRegexCheck, &QCheckBox::toggled, this, [this]() {
            applyWmiEventFilter();
        });
    }
    if (m_wmiEventCaseCheck != nullptr)
    {
        connect(m_wmiEventCaseCheck, &QCheckBox::toggled, this, [this]() {
            applyWmiEventFilter();
        });
    }
    if (m_wmiEventInvertCheck != nullptr)
    {
        connect(m_wmiEventInvertCheck, &QCheckBox::toggled, this, [this]() {
            applyWmiEventFilter();
        });
    }
    if (m_wmiEventFilterClearButton != nullptr)
    {
        connect(m_wmiEventFilterClearButton, &QPushButton::clicked, this, [this]() {
            clearWmiEventFilter();
        });
    }

    // ETW 基础交互。
    if (m_etwPresetCategoryCombo != nullptr && m_etwPresetProviderList != nullptr)
    {
        const auto applyPresetCategoryFilter = [this](const QString& categoryText) {
            const QString normalizedCategory = categoryText.trimmed();
            int visibleCount = 0;
            for (int row = 0; row < m_etwPresetProviderList->count(); ++row)
            {
                QListWidgetItem* item = m_etwPresetProviderList->item(row);
                if (item == nullptr)
                {
                    continue;
                }
                const QString itemCategory = item->data(Qt::UserRole + 1).toString();
                const bool isVisible = normalizedCategory.isEmpty()
                    || normalizedCategory == QStringLiteral("全部分类")
                    || itemCategory.compare(normalizedCategory, Qt::CaseInsensitive) == 0;
                item->setHidden(!isVisible);
                if (isVisible)
                {
                    ++visibleCount;
                }
            }

            kLogEvent event;
            dbg << event
                << "[MonitorDock] ETW预置模板分类筛选, category="
                << normalizedCategory.toStdString()
                << ", visibleCount="
                << visibleCount
                << eol;
        };

        connect(m_etwPresetCategoryCombo, &QComboBox::currentTextChanged, this, [applyPresetCategoryFilter](const QString& text) {
            applyPresetCategoryFilter(text);
        });
        applyPresetCategoryFilter(m_etwPresetCategoryCombo->currentText());
    }

    // 预置项批量选择只作用于当前分类中可见的行，隐藏行保持原有勾选状态。
    if (m_etwPresetSelectAllButton != nullptr && m_etwPresetProviderList != nullptr)
    {
        connect(m_etwPresetSelectAllButton, &QPushButton::clicked, this, [this]() {
            for (int row = 0; row < m_etwPresetProviderList->count(); ++row)
            {
                QListWidgetItem* item = m_etwPresetProviderList->item(row);
                if (item != nullptr && !item->isHidden())
                {
                    item->setCheckState(Qt::Checked);
                }
            }
        });
    }
    if (m_etwPresetClearAllButton != nullptr && m_etwPresetProviderList != nullptr)
    {
        connect(m_etwPresetClearAllButton, &QPushButton::clicked, this, [this]() {
            for (int row = 0; row < m_etwPresetProviderList->count(); ++row)
            {
                QListWidgetItem* item = m_etwPresetProviderList->item(row);
                if (item != nullptr && !item->isHidden())
                {
                    item->setCheckState(Qt::Unchecked);
                }
            }
        });
    }
    // 系统 Provider 搜索只改变行可见性，勾选状态继续保留在列表项自身。
    if (m_etwSystemProviderSearchEdit != nullptr)
    {
        connect(m_etwSystemProviderSearchEdit, &QLineEdit::textChanged, this, [this]() {
            applyEtwSystemProviderSearchFilter();
        });
        applyEtwSystemProviderSearchFilter();
    }
    if (m_etwSystemProviderSelectAllButton != nullptr && m_etwProviderList != nullptr)
    {
        connect(m_etwSystemProviderSelectAllButton, &QPushButton::clicked, this, [this]() {
            for (int row = 0; row < m_etwProviderList->count(); ++row)
            {
                QListWidgetItem* item = m_etwProviderList->item(row);
                if (item != nullptr && !item->isHidden())
                {
                    item->setCheckState(Qt::Checked);
                }
            }
        });
    }
    if (m_etwSystemProviderClearAllButton != nullptr && m_etwProviderList != nullptr)
    {
        connect(m_etwSystemProviderClearAllButton, &QPushButton::clicked, this, [this]() {
            for (int row = 0; row < m_etwProviderList->count(); ++row)
            {
                QListWidgetItem* item = m_etwProviderList->item(row);
                if (item != nullptr && !item->isHidden())
                {
                    item->setCheckState(Qt::Unchecked);
                }
            }
        });
    }

    if (m_etwPreFilterAddGroupButton != nullptr)
    {
        connect(m_etwPreFilterAddGroupButton, &QPushButton::clicked, this, [this]() {
            addEtwFilterRuleGroup(EtwFilterStage::Pre);
            applyEtwFilterRules(EtwFilterStage::Pre);
        });
    }
    if (m_etwPreFilterApplyButton != nullptr)
    {
        connect(m_etwPreFilterApplyButton, &QPushButton::clicked, this, [this]() {
            applyEtwFilterRules(EtwFilterStage::Pre);
        });
    }
    if (m_etwPreFilterClearButton != nullptr)
    {
        connect(m_etwPreFilterClearButton, &QPushButton::clicked, this, [this]() {
            clearEtwFilterGroups(EtwFilterStage::Pre);
            applyEtwFilterRules(EtwFilterStage::Pre);
        });
    }
    if (m_etwPreFilterLoadDefaultButton != nullptr)
    {
        connect(m_etwPreFilterLoadDefaultButton, &QPushButton::clicked, this, [this]() {
            loadEtwFilterConfigFromDefaultPath(true);
        });
    }
    if (m_etwPreFilterSaveDefaultButton != nullptr)
    {
        connect(m_etwPreFilterSaveDefaultButton, &QPushButton::clicked, this, [this]() {
            saveEtwFilterConfigToDefaultPath(true);
        });
    }
    if (m_etwPreFilterImportButton != nullptr)
    {
        connect(m_etwPreFilterImportButton, &QPushButton::clicked, this, [this]() {
            importEtwFilterConfigFromUserSelectedPath();
        });
    }
    if (m_etwPreFilterExportButton != nullptr)
    {
        connect(m_etwPreFilterExportButton, &QPushButton::clicked, this, [this]() {
            exportEtwFilterConfigToUserSelectedPath();
        });
    }

    if (m_etwPostFilterAddGroupButton != nullptr)
    {
        connect(m_etwPostFilterAddGroupButton, &QPushButton::clicked, this, [this]() {
            addEtwFilterRuleGroup(EtwFilterStage::Post);
            applyEtwFilterRules(EtwFilterStage::Post);
        });
    }
    if (m_etwPostFilterApplyButton != nullptr)
    {
        connect(m_etwPostFilterApplyButton, &QPushButton::clicked, this, [this]() {
            applyEtwFilterRules(EtwFilterStage::Post);
        });
    }
    if (m_etwPostFilterClearButton != nullptr)
    {
        connect(m_etwPostFilterClearButton, &QPushButton::clicked, this, [this]() {
            clearEtwFilterGroups(EtwFilterStage::Post, true);
            applyEtwFilterRules(EtwFilterStage::Post);
        });
    }
    if (m_etwPostFilterLoadDefaultButton != nullptr)
    {
        connect(m_etwPostFilterLoadDefaultButton, &QPushButton::clicked, this, [this]() {
            loadEtwFilterConfigFromDefaultPath(true);
        });
    }
    if (m_etwPostFilterSaveDefaultButton != nullptr)
    {
        connect(m_etwPostFilterSaveDefaultButton, &QPushButton::clicked, this, [this]() {
            saveEtwFilterConfigToDefaultPath(true);
        });
    }
    if (m_etwPostFilterImportButton != nullptr)
    {
        connect(m_etwPostFilterImportButton, &QPushButton::clicked, this, [this]() {
            importEtwFilterConfigFromUserSelectedPath();
        });
    }
    if (m_etwPostFilterExportButton != nullptr)
    {
        connect(m_etwPostFilterExportButton, &QPushButton::clicked, this, [this]() {
            exportEtwFilterConfigToUserSelectedPath();
        });
    }

    connect(m_etwProviderRefreshButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击刷新ETW Provider。"
            << eol;
        refreshEtwProvidersAsync();
    });

    connect(m_etwSessionRefreshButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击刷新ETW会话。"
            << eol;
        refreshEtwSessionsAsync();
    });

    connect(m_etwSessionStopButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击结束选中ETW会话。"
            << eol;
        stopSelectedEtwSessions();
    });

    connect(m_etwSessionTable, &QTableWidget::itemSelectionChanged, this, [this]() {
        if (m_etwSessionStopButton != nullptr && m_etwSessionTable != nullptr)
        {
            m_etwSessionStopButton->setEnabled(!m_etwSessionTable->selectedItems().isEmpty());
        }
    });
    connect(m_etwSessionTable, &QTableWidget::customContextMenuRequested,
        this, &MonitorDock::showEtwSessionContextMenu);

    connect(m_etwStartButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击开始ETW监听。"
            << eol;
        startEtwCapture();
    });

    connect(m_etwStopButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击停止ETW监听。"
            << eol;
        stopEtwCapture();
    });

    connect(m_etwPauseButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击切换ETW暂停状态。"
            << eol;
        if (!m_etwCapturePaused.load())
        {
            setEtwCapturePaused(true);
        }
    });

    connect(m_etwExportButton, &QPushButton::clicked, this, [this]() {
        kLogEvent event;
        info << event
            << "[MonitorDock] 用户点击导出ETW事件。"
            << eol;
        exportEtwRowsToTsv();
    });

    connect(m_etwUiUpdateTimer, &QTimer::timeout, this, [this]() {
        flushEtwPendingRows(!m_etwCaptureRunning.load());
    });

    connect(m_etwEventTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& pos) {
        showEtwEventContextMenu(pos);
    });
    ks::ui::InstallKeyboardItemActivation(m_etwEventTable);
    connect(m_etwEventTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (index.isValid()) openEtwEventDetailViewerForRow(index.row());
    });
}

MonitorDock::EtwFilterRuleGroupUiState* MonitorDock::findEtwFilterRuleGroupById(
    const EtwFilterStage stage,
    const int groupId)
{
    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
    {
        if (groupState != nullptr && groupState->groupId == groupId)
        {
            return groupState.get();
        }
    }
    return nullptr;
}

const MonitorDock::EtwFilterRuleGroupUiState* MonitorDock::findEtwFilterRuleGroupById(
    const EtwFilterStage stage,
    const int groupId) const
{
    const std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
    {
        if (groupState != nullptr && groupState->groupId == groupId)
        {
            return groupState.get();
        }
    }
    return nullptr;
}

void MonitorDock::rebuildEtwFilterRuleGroupUi(const EtwFilterStage stage)
{
    QVBoxLayout* hostLayout = stage == EtwFilterStage::Pre
        ? m_etwPreFilterGroupHostLayout
        : m_etwPostFilterGroupHostLayout;
    if (hostLayout == nullptr)
    {
        return;
    }

    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;

    while (hostLayout->count() > 0)
    {
        QLayoutItem* item = hostLayout->takeAt(0);
        delete item;
    }

    const bool canRemove = groupList.size() > 1;
    int displayIndex = 1;
    for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
    {
        if (groupState == nullptr || groupState->containerWidget == nullptr)
        {
            continue;
        }
        if (groupState->titleLabel != nullptr)
        {
            groupState->titleLabel->setText(QStringLiteral("规则组%1").arg(displayIndex));
        }
        if (groupState->removeGroupButton != nullptr)
        {
            groupState->removeGroupButton->setEnabled(canRemove);
        }
        hostLayout->addWidget(groupState->containerWidget);
        ++displayIndex;
    }
    hostLayout->addStretch(1);
    updateEtwCollapseHeight();
}

void MonitorDock::addEtwFilterRuleGroup(const EtwFilterStage stage)
{
    QWidget* hostWidget = stage == EtwFilterStage::Pre
        ? m_etwPreFilterGroupHostWidget
        : m_etwPostFilterGroupHostWidget;
    if (hostWidget == nullptr)
    {
        return;
    }

    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    int& nextGroupId = stage == EtwFilterStage::Pre ? m_etwPreFilterNextGroupId : m_etwPostFilterNextGroupId;

    std::unique_ptr<EtwFilterRuleGroupUiState> groupState = std::make_unique<EtwFilterRuleGroupUiState>();
    groupState->groupId = nextGroupId++;
    groupState->containerWidget = new QWidget(hostWidget);

    QVBoxLayout* rootLayout = new QVBoxLayout(groupState->containerWidget);
    rootLayout->setContentsMargins(8, 8, 8, 8);
    rootLayout->setSpacing(6);

    QHBoxLayout* headerLayout = new QHBoxLayout();
    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(6);
    groupState->titleLabel = new QLabel(QStringLiteral("规则组"), groupState->containerWidget);
    groupState->enabledCheck = new QCheckBox(QStringLiteral("启用"), groupState->containerWidget);
    groupState->enabledCheck->setChecked(true);
    groupState->removeGroupButton = new QPushButton(QIcon(":/Icon/log_cancel_track.svg"), QString(), groupState->containerWidget);
    groupState->removeGroupButton->setToolTip(QStringLiteral("删除当前规则组"));
    ks::ui::ApplyFlatButtonTheme(groupState->removeGroupButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    groupState->removeGroupButton->setFixedWidth(32);
    headerLayout->addWidget(groupState->titleLabel);
    headerLayout->addWidget(groupState->enabledCheck);
    headerLayout->addStretch(1);
    headerLayout->addWidget(groupState->removeGroupButton);
    ks::ui::NormalizeToolbarRow(headerLayout);
    rootLayout->addLayout(headerLayout);

    QFrame* separatorLine = new QFrame(groupState->containerWidget);
    separatorLine->setFrameShape(QFrame::HLine);
    separatorLine->setFrameShadow(QFrame::Sunken);
    rootLayout->addWidget(separatorLine);

    QHBoxLayout* optionLayout = new QHBoxLayout();
    optionLayout->setContentsMargins(0, 0, 0, 0);
    optionLayout->setSpacing(6);
    optionLayout->addWidget(new QLabel(QStringLiteral("字符串匹配"), groupState->containerWidget));
    groupState->stringModeCombo = new QComboBox(groupState->containerWidget);
    ks::ui::StylePrimaryCombo(groupState->stringModeCombo);
    groupState->stringModeCombo->addItem(QStringLiteral("正则"), QStringLiteral("regex"));
    groupState->stringModeCombo->addItem(QStringLiteral("精确"), QStringLiteral("exact"));
    groupState->stringModeCombo->addItem(QStringLiteral("包含"), QStringLiteral("contains"));
    groupState->stringModeCombo->addItem(QStringLiteral("前缀"), QStringLiteral("prefix"));
    groupState->stringModeCombo->addItem(QStringLiteral("后缀"), QStringLiteral("suffix"));
    groupState->caseSensitiveCheck = new QCheckBox(QStringLiteral("区分大小写"), groupState->containerWidget);
    groupState->invertCheck = new QCheckBox(QStringLiteral("反向"), groupState->containerWidget);
    groupState->detailVisibleColumnsCheck = new QCheckBox(QStringLiteral("仅匹配可见列"), groupState->containerWidget);
    groupState->detailMatchAllFieldsCheck = new QCheckBox(QStringLiteral("Detail匹配全字段"), groupState->containerWidget);
    groupState->detailMatchAllFieldsCheck->setChecked(true);
    optionLayout->addWidget(groupState->stringModeCombo, 0);
    optionLayout->addWidget(groupState->caseSensitiveCheck, 0);
    optionLayout->addWidget(groupState->invertCheck, 0);
    optionLayout->addWidget(groupState->detailVisibleColumnsCheck, 0);
    optionLayout->addWidget(groupState->detailMatchAllFieldsCheck, 0);
    optionLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(optionLayout);
    rootLayout->addLayout(optionLayout);

    QHBoxLayout* categoryLayout = new QHBoxLayout();
    categoryLayout->setContentsMargins(0, 0, 0, 0);
    categoryLayout->setSpacing(6);
    categoryLayout->addWidget(new QLabel(QStringLiteral("Provider分类开关"), groupState->containerWidget));
    for (const QString& categoryText : etwFilterProviderCategoryList())
    {
        QCheckBox* checkBox = new QCheckBox(categoryText, groupState->containerWidget);
        groupState->categoryCheckList.push_back({ categoryText, checkBox });
        categoryLayout->addWidget(checkBox, 0);
    }
    categoryLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(categoryLayout);
    rootLayout->addLayout(categoryLayout);

    QGridLayout* fieldLayout = new QGridLayout();
    fieldLayout->setContentsMargins(0, 0, 0, 0);
    fieldLayout->setHorizontalSpacing(8);
    fieldLayout->setVerticalSpacing(4);

    const std::vector<EtwFilterFieldDescriptor>& fieldDescriptorList = etwFilterFieldDescriptorList();
    constexpr int kColumnCount = 2;
    int fieldIndex = 0;
    for (const EtwFilterFieldDescriptor& descriptor : fieldDescriptorList)
    {
        QLabel* fieldLabel = new QLabel(QString::fromUtf8(descriptor.label), groupState->containerWidget);
        QLineEdit* fieldEdit = new QLineEdit(groupState->containerWidget);
        fieldEdit->setStyleSheet(blueInputStyle());
        ks::ui::StyleSearchField(fieldEdit);
        fieldEdit->setPlaceholderText(
            QStringLiteral("%1（逗号/分号/空白分隔）").arg(QString::fromUtf8(descriptor.placeholder)));

        const int row = fieldIndex / kColumnCount;
        const int col = fieldIndex % kColumnCount;
        QWidget* fieldCellWidget = new QWidget(groupState->containerWidget);
        QVBoxLayout* fieldCellLayout = new QVBoxLayout(fieldCellWidget);
        fieldCellLayout->setContentsMargins(0, 0, 0, 0);
        fieldCellLayout->setSpacing(2);
        fieldCellLayout->addWidget(fieldLabel);
        fieldCellLayout->addWidget(fieldEdit);
        fieldLayout->addWidget(fieldCellWidget, row, col);

        EtwFilterFieldUiState fieldUi;
        fieldUi.fieldId = descriptor.fieldId;
        fieldUi.fieldKey = QString::fromLatin1(descriptor.key);
        fieldUi.fieldLabel = QString::fromUtf8(descriptor.label);
        fieldUi.inputEdit = fieldEdit;
        groupState->fieldList.push_back(std::move(fieldUi));

        ++fieldIndex;
    }

    rootLayout->addLayout(fieldLayout);

    const int groupId = groupState->groupId;
    connect(groupState->enabledCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(groupState->removeGroupButton, &QPushButton::clicked, this, [this, stage, groupId]() {
        removeEtwFilterRuleGroup(stage, groupId);
    });
    connect(groupState->stringModeCombo, &QComboBox::currentIndexChanged, this, [this, stage](int) {
        applyEtwFilterRules(stage);
    });
    connect(groupState->caseSensitiveCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(groupState->invertCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(groupState->detailVisibleColumnsCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    connect(groupState->detailMatchAllFieldsCheck, &QCheckBox::toggled, this, [this, stage]() {
        applyEtwFilterRules(stage);
    });
    for (const EtwFilterFieldUiState& fieldUi : groupState->fieldList)
    {
        if (fieldUi.inputEdit != nullptr)
        {
            connect(fieldUi.inputEdit, &QLineEdit::editingFinished, this, [this, stage]() {
                applyEtwFilterRules(stage);
            });
        }
    }
    for (const EtwFilterCategoryCheckUiState& categoryUi : groupState->categoryCheckList)
    {
        if (categoryUi.checkBox != nullptr)
        {
            connect(categoryUi.checkBox, &QCheckBox::toggled, this, [this, stage]() {
                applyEtwFilterRules(stage);
            });
        }
    }

    groupList.push_back(std::move(groupState));
    rebuildEtwFilterRuleGroupUi(stage);
}

void MonitorDock::removeEtwFilterRuleGroup(const EtwFilterStage stage, const int groupId)
{
    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    const auto iterator = std::find_if(
        groupList.begin(),
        groupList.end(),
        [groupId](const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState) {
            return groupState != nullptr && groupState->groupId == groupId;
        });
    if (iterator == groupList.end())
    {
        return;
    }

    if ((*iterator) != nullptr && (*iterator)->containerWidget != nullptr)
    {
        delete (*iterator)->containerWidget;
    }
    groupList.erase(iterator);
    if (groupList.empty())
    {
        addEtwFilterRuleGroup(stage);
    }
    rebuildEtwFilterRuleGroupUi(stage);
    applyEtwFilterRules(stage);
}

void MonitorDock::clearEtwFilterGroups(const EtwFilterStage stage, const bool resetTimelineSelection)
{
    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
    {
        if (groupState != nullptr && groupState->containerWidget != nullptr)
        {
            delete groupState->containerWidget;
        }
    }
    groupList.clear();
    if (stage == EtwFilterStage::Pre)
    {
        m_etwPreFilterNextGroupId = 1;
    }
    else
    {
        m_etwPostFilterNextGroupId = 1;
    }
    if (stage == EtwFilterStage::Post && resetTimelineSelection && m_etwTimelineWidget != nullptr)
    {
        // 后置筛选的“清空”语义覆盖显示层过滤，时间轴选区也一并恢复为完整范围。
        m_etwTimelineWidget->resetSelectionToFullRange();
        m_etwTimelineSelectionStart100ns = m_etwTimelineWidget->selectionStart100ns();
        m_etwTimelineSelectionEnd100ns = m_etwTimelineWidget->selectionEnd100ns();
        m_etwTimelineUserSelectionActive = false;
    }
    addEtwFilterRuleGroup(stage);
    rebuildEtwFilterRuleGroupUi(stage);
}

MonitorDock::EtwSimpleFilterModel MonitorDock::captureEtwSimpleFilterModel(
    const EtwFilterStage stage) const
{
    const EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
    const auto editText = [](QLineEdit* edit) {
        return edit == nullptr ? QString() : edit->text().trimmed();
    };

    EtwSimpleFilterModel filterModel;
    filterModel.enabled = uiState.enabledCheck == nullptr || uiState.enabledCheck->isChecked();
    filterModel.pidText = editText(uiState.pidEdit);
    filterModel.processNameText = editText(uiState.processNameEdit);
    filterModel.filePathText = editText(uiState.filePathEdit);
    filterModel.eventIdText = editText(uiState.eventIdEdit);
    filterModel.eventNameText = editText(uiState.eventNameEdit);
    filterModel.registryPathText = editText(uiState.registryPathEdit);
    filterModel.networkAddressText = editText(uiState.networkAddressEdit);
    filterModel.networkPortText = editText(uiState.networkPortEdit);
    filterModel.statusText = editText(uiState.statusEdit);
    filterModel.customProviderText = editText(uiState.customProviderEdit);
    filterModel.customActionText = editText(uiState.customActionEdit);

    for (const EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
    {
        if (checkState.checkBox != nullptr && checkState.checkBox->isChecked())
        {
            filterModel.providerPresetNameList.push_back(checkState.valueText);
        }
    }
    for (const EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
    {
        if (checkState.checkBox != nullptr && checkState.checkBox->isChecked())
        {
            filterModel.actionPresetList.push_back(checkState.valueText);
        }
    }
    return filterModel;
}

std::vector<MonitorDock::EtwFilterRuleGroupModel> MonitorDock::captureEtwFilterGroupModels(
    const EtwFilterStage stage) const
{
    const std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterRuleGroupUiList : m_etwPostFilterRuleGroupUiList;
    std::vector<EtwFilterRuleGroupModel> groupModelList;
    groupModelList.reserve(groupList.size());

    for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
    {
        if (groupState == nullptr)
        {
            continue;
        }

        EtwFilterRuleGroupModel groupModel;
        groupModel.groupId = groupState->groupId;
        groupModel.enabled = groupState->enabledCheck == nullptr || groupState->enabledCheck->isChecked();
        groupModel.stringMode = etwFilterStringModeFromText(
            groupState->stringModeCombo == nullptr
                ? QStringLiteral("regex")
                : groupState->stringModeCombo->currentData().toString());
        groupModel.caseSensitive = groupState->caseSensitiveCheck != nullptr
            && groupState->caseSensitiveCheck->isChecked();
        groupModel.invertMatch = groupState->invertCheck != nullptr
            && groupState->invertCheck->isChecked();
        groupModel.detailVisibleColumnsOnly = groupState->detailVisibleColumnsCheck != nullptr
            && groupState->detailVisibleColumnsCheck->isChecked();
        groupModel.detailMatchAllFields = groupState->detailMatchAllFieldsCheck == nullptr
            || groupState->detailMatchAllFieldsCheck->isChecked();

        for (const EtwFilterCategoryCheckUiState& categoryUi : groupState->categoryCheckList)
        {
            if (categoryUi.checkBox != nullptr && categoryUi.checkBox->isChecked())
            {
                groupModel.providerCategoryList.push_back(categoryUi.categoryText);
            }
        }
        for (const EtwFilterFieldUiState& fieldUi : groupState->fieldList)
        {
            if (fieldUi.inputEdit == nullptr)
            {
                continue;
            }

            const QString inputText = fieldUi.inputEdit->text().trimmed();
            if (inputText.isEmpty())
            {
                continue;
            }

            EtwFilterRuleFieldModel fieldModel;
            fieldModel.fieldId = fieldUi.fieldId;
            fieldModel.fieldKey = fieldUi.fieldKey;
            fieldModel.fieldLabel = fieldUi.fieldLabel;
            fieldModel.inputText = inputText;
            groupModel.fieldList.push_back(std::move(fieldModel));
        }
        groupModelList.push_back(std::move(groupModel));
    }
    return groupModelList;
}

MonitorDock::EtwFilterConfigModel MonitorDock::captureEtwFilterConfigModel() const
{
    EtwFilterConfigModel filterModel;
    filterModel.preSimpleFilter = captureEtwSimpleFilterModel(EtwFilterStage::Pre);
    filterModel.postSimpleFilter = captureEtwSimpleFilterModel(EtwFilterStage::Post);
    filterModel.preGroupList = captureEtwFilterGroupModels(EtwFilterStage::Pre);
    filterModel.postGroupList = captureEtwFilterGroupModels(EtwFilterStage::Post);
    return filterModel;
}

bool MonitorDock::tryCompileEtwSimpleFilterModel(
    const EtwFilterStage stage,
    const EtwSimpleFilterModel& filterModel,
    EtwSimpleFilterCompiled& compiledFilterOut,
    QString& errorTextOut) const
{
    compiledFilterOut = EtwSimpleFilterCompiled{};
    errorTextOut.clear();
    compiledFilterOut.enabled = filterModel.enabled;

    const auto compileNumericRanges = [stage, &errorTextOut](
        const QString& inputText,
        const QString& fieldLabel,
        std::vector<EtwFilterNumericRange>& rangesOut,
        const std::uint64_t maximumValue) {
        for (const QString& tokenText : splitEtwSimpleFilterTokens(inputText))
        {
            EtwFilterNumericRange rangeValue;
            if (!tryParseUInt64RangeToken(tokenText, rangeValue)
                || rangeValue.maxValue > maximumValue)
            {
                errorTextOut = QStringLiteral("%1简易筛选字段[%2]无效值：%3")
                    .arg(etwFilterStageText(stage), fieldLabel, tokenText);
                return false;
            }
            rangesOut.push_back(rangeValue);
        }
        return true;
    };

    if (!compileNumericRanges(
            filterModel.pidText,
            QStringLiteral("PID"),
            compiledFilterOut.pidRangeList,
            std::numeric_limits<std::uint32_t>::max())
        || !compileNumericRanges(
            filterModel.eventIdText,
            QStringLiteral("事件ID"),
            compiledFilterOut.eventIdRangeList,
            std::numeric_limits<std::uint16_t>::max()))
    {
        return false;
    }

    for (const QString& tokenText : splitEtwSimpleFilterTokens(filterModel.networkAddressText))
    {
        EtwFilterIpRange rangeValue;
        if (!tryParseIpv4RangeToken(tokenText, rangeValue))
        {
            errorTextOut = QStringLiteral("%1简易筛选字段[网络地址]无效值：%2")
                .arg(etwFilterStageText(stage), tokenText);
            return false;
        }
        compiledFilterOut.networkAddressRangeList.push_back(rangeValue);
    }
    for (const QString& tokenText : splitEtwSimpleFilterTokens(filterModel.networkPortText))
    {
        EtwFilterPortRange rangeValue;
        if (!tryParsePortRangeToken(tokenText, rangeValue))
        {
            errorTextOut = QStringLiteral("%1简易筛选字段[网络端口]无效值：%2")
                .arg(etwFilterStageText(stage), tokenText);
            return false;
        }
        compiledFilterOut.networkPortRangeList.push_back(rangeValue);
    }

    compiledFilterOut.providerPresetNameList = filterModel.providerPresetNameList;
    compiledFilterOut.actionPresetList = filterModel.actionPresetList;
    compiledFilterOut.providerCustomTokenList =
        splitEtwSimpleFilterTokens(filterModel.customProviderText);
    compiledFilterOut.actionCustomTokenList =
        splitEtwSimpleFilterTokens(filterModel.customActionText);
    compiledFilterOut.processNameTokenList =
        splitEtwSimpleFilterTokens(filterModel.processNameText);
    compiledFilterOut.filePathTokenList =
        splitEtwSimpleFilterTokens(filterModel.filePathText);
    compiledFilterOut.eventNameTokenList =
        splitEtwSimpleFilterTokens(filterModel.eventNameText);
    compiledFilterOut.registryPathTokenList =
        splitEtwSimpleFilterTokens(filterModel.registryPathText);
    compiledFilterOut.statusTokenList =
        splitEtwSimpleFilterTokens(filterModel.statusText);
    return true;
}

bool MonitorDock::tryCompileEtwFilterGroupModels(
    const EtwFilterStage stage,
    const std::vector<EtwFilterRuleGroupModel>& groupModelList,
    std::vector<EtwFilterRuleGroupCompiled>& compiledGroupsOut,
    QString& errorTextOut) const
{
    compiledGroupsOut.clear();
    errorTextOut.clear();

    int displayIndex = 1;
    for (const EtwFilterRuleGroupModel& groupModel : groupModelList)
    {
        EtwFilterRuleGroupCompiled compiledGroup;
        compiledGroup.groupId = groupModel.groupId;
        compiledGroup.displayIndex = displayIndex;
        compiledGroup.enabled = groupModel.enabled;
        compiledGroup.stringMode = groupModel.stringMode;
        compiledGroup.caseSensitive = groupModel.caseSensitive;
        compiledGroup.invertMatch = groupModel.invertMatch;
        compiledGroup.detailVisibleColumnsOnly = groupModel.detailVisibleColumnsOnly;
        compiledGroup.detailMatchAllFields = groupModel.detailMatchAllFields;

        std::vector<EtwFilterRuleFieldModel> fieldModelList = groupModel.fieldList;
        const auto providerCategoryField = std::find_if(
            fieldModelList.begin(),
            fieldModelList.end(),
            [](const EtwFilterRuleFieldModel& fieldModel) {
                return fieldModel.fieldId == EtwFilterFieldId::ProviderCategory;
            });
        if (providerCategoryField == fieldModelList.end()
            && !groupModel.providerCategoryList.isEmpty())
        {
            const EtwFilterFieldDescriptor* descriptor =
                findEtwFilterFieldDescriptorById(EtwFilterFieldId::ProviderCategory);
            if (descriptor != nullptr)
            {
                EtwFilterRuleFieldModel fieldModel;
                fieldModel.fieldId = descriptor->fieldId;
                fieldModel.fieldKey = QString::fromLatin1(descriptor->key);
                fieldModel.fieldLabel = QString::fromUtf8(descriptor->label);
                fieldModelList.push_back(std::move(fieldModel));
            }
        }

        for (const EtwFilterRuleFieldModel& fieldModel : fieldModelList)
        {
            const EtwFilterFieldDescriptor* descriptor =
                findEtwFilterFieldDescriptorById(fieldModel.fieldId);
            if (descriptor == nullptr)
            {
                continue;
            }

            QString inputText = fieldModel.inputText.trimmed();
            if (fieldModel.fieldId == EtwFilterFieldId::ProviderCategory
                && !groupModel.providerCategoryList.isEmpty())
            {
                inputText = inputText.isEmpty()
                    ? groupModel.providerCategoryList.join(QStringLiteral(","))
                    : inputText + QStringLiteral(",")
                        + groupModel.providerCategoryList.join(QStringLiteral(","));
            }

            if (inputText.isEmpty())
            {
                continue;
            }

            const QStringList tokenList = splitEtwFilterTokens(inputText);
            if (tokenList.isEmpty())
            {
                continue;
            }

            EtwFilterRuleFieldCompiled compiledField;
            compiledField.fieldId = fieldModel.fieldId;
            compiledField.fieldKey = fieldModel.fieldKey;
            compiledField.fieldLabel = fieldModel.fieldLabel;
            compiledField.fieldType = descriptor->fieldType;
            compiledField.requiresDecodedPayload = descriptor->requiresDecodedPayload;

            const QRegularExpression::PatternOptions regexOptions = compiledGroup.caseSensitive
                ? QRegularExpression::NoPatternOption
                : QRegularExpression::CaseInsensitiveOption;

            for (const QString& tokenTextRaw : tokenList)
            {
                const QString tokenText = tokenTextRaw.trimmed();
                if (tokenText.isEmpty())
                {
                    continue;
                }

                if (descriptor->fieldType == EtwFilterFieldType::Text)
                {
                    const QString regexPattern = etwFilterRegexPatternFromToken(tokenText, compiledGroup.stringMode);
                    const QRegularExpression regex(regexPattern, regexOptions);
                    if (!regex.isValid())
                    {
                        errorTextOut = QStringLiteral("%1 规则组%2 字段[%3] 无效值：%4")
                            .arg(etwFilterStageText(stage))
                            .arg(displayIndex)
                            .arg(fieldModel.fieldLabel)
                            .arg(tokenText);
                        return false;
                    }
                    compiledField.regexRuleList.push_back(regex);
                    continue;
                }

                if (descriptor->fieldType == EtwFilterFieldType::Number
                    || descriptor->fieldType == EtwFilterFieldType::TimeRange)
                {
                    EtwFilterNumericRange range;
                    if (!tryParseUInt64RangeToken(tokenText, range))
                    {
                        errorTextOut = QStringLiteral("%1 规则组%2 字段[%3] 无效值：%4")
                            .arg(etwFilterStageText(stage))
                            .arg(displayIndex)
                            .arg(fieldModel.fieldLabel)
                            .arg(tokenText);
                        return false;
                    }
                    compiledField.numericRangeList.push_back(range);
                    continue;
                }

                if (descriptor->fieldType == EtwFilterFieldType::NumberOrText)
                {
                    EtwFilterNumericRange range;
                    if (tryParseUInt64RangeToken(tokenText, range))
                    {
                        compiledField.numericRangeList.push_back(range);
                        continue;
                    }

                    const QString regexPattern = etwFilterRegexPatternFromToken(tokenText, compiledGroup.stringMode);
                    const QRegularExpression regex(regexPattern, regexOptions);
                    if (!regex.isValid())
                    {
                        errorTextOut = QStringLiteral("%1 规则组%2 字段[%3] 无效值：%4")
                            .arg(etwFilterStageText(stage))
                            .arg(displayIndex)
                            .arg(fieldModel.fieldLabel)
                            .arg(tokenText);
                        return false;
                    }
                    compiledField.regexRuleList.push_back(regex);
                    continue;
                }

                if (descriptor->fieldType == EtwFilterFieldType::Ip)
                {
                    EtwFilterIpRange range;
                    if (!tryParseIpv4RangeToken(tokenText, range))
                    {
                        errorTextOut = QStringLiteral("%1 规则组%2 字段[%3] 无效值：%4")
                            .arg(etwFilterStageText(stage))
                            .arg(displayIndex)
                            .arg(fieldModel.fieldLabel)
                            .arg(tokenText);
                        return false;
                    }
                    compiledField.ipRangeList.push_back(range);
                    continue;
                }

                if (descriptor->fieldType == EtwFilterFieldType::Port)
                {
                    EtwFilterPortRange range;
                    if (!tryParsePortRangeToken(tokenText, range))
                    {
                        errorTextOut = QStringLiteral("%1 规则组%2 字段[%3] 无效值：%4")
                            .arg(etwFilterStageText(stage))
                            .arg(displayIndex)
                            .arg(fieldModel.fieldLabel)
                            .arg(tokenText);
                        return false;
                    }
                    compiledField.portRangeList.push_back(range);
                    continue;
                }
            }

            if (compiledField.regexRuleList.empty()
                && compiledField.numericRangeList.empty()
                && compiledField.ipRangeList.empty()
                && compiledField.portRangeList.empty())
            {
                continue;
            }

            if (compiledField.requiresDecodedPayload)
            {
                compiledGroup.requiresDecodedPayload = true;
            }
            compiledGroup.fieldList.push_back(std::move(compiledField));
        }

        if (compiledGroup.enabled && compiledGroup.hasAnyCondition())
        {
            compiledGroupsOut.push_back(std::move(compiledGroup));
        }

        ++displayIndex;
    }

    return true;
}

bool MonitorDock::tryCompileEtwFilterConfigModel(
    const EtwFilterConfigModel& filterModel,
    EtwFilterConfigCompiledModel& compiledModelOut,
    QString& errorTextOut) const
{
    compiledModelOut = EtwFilterConfigCompiledModel{};
    errorTextOut.clear();
    return tryCompileEtwSimpleFilterModel(
            EtwFilterStage::Pre,
            filterModel.preSimpleFilter,
            compiledModelOut.preSimpleFilter,
            errorTextOut)
        && tryCompileEtwFilterGroupModels(
            EtwFilterStage::Pre,
            filterModel.preGroupList,
            compiledModelOut.preGroupList,
            errorTextOut)
        && tryCompileEtwSimpleFilterModel(
            EtwFilterStage::Post,
            filterModel.postSimpleFilter,
            compiledModelOut.postSimpleFilter,
            errorTextOut)
        && tryCompileEtwFilterGroupModels(
            EtwFilterStage::Post,
            filterModel.postGroupList,
            compiledModelOut.postGroupList,
            errorTextOut);
}

bool MonitorDock::tryCompileEtwSimpleFilter(
    const EtwFilterStage stage,
    EtwSimpleFilterCompiled& compiledFilterOut,
    QString& errorTextOut) const
{
    const EtwSimpleFilterModel filterModel = captureEtwSimpleFilterModel(stage);
    return tryCompileEtwSimpleFilterModel(
        stage,
        filterModel,
        compiledFilterOut,
        errorTextOut);
}

bool MonitorDock::tryCompileEtwFilterGroups(
    const EtwFilterStage stage,
    std::vector<EtwFilterRuleGroupCompiled>& compiledGroupsOut,
    QString& errorTextOut) const
{
    const std::vector<EtwFilterRuleGroupModel> groupModelList =
        captureEtwFilterGroupModels(stage);
    return tryCompileEtwFilterGroupModels(
        stage,
        groupModelList,
        compiledGroupsOut,
        errorTextOut);
}

void MonitorDock::updateEtwFilterStateLabel(const EtwFilterStage stage)
{
    QLabel* stateLabel = stage == EtwFilterStage::Pre ? m_etwPreFilterStateLabel : m_etwPostFilterStateLabel;
    if (stateLabel == nullptr)
    {
        return;
    }

    const std::vector<EtwFilterRuleGroupCompiled>& compiledGroupList =
        stage == EtwFilterStage::Pre ? m_etwPreFilterCompiledGroupList : m_etwPostFilterCompiledGroupList;
    bool archiveAvailable = false;
    if (stage == EtwFilterStage::Post)
    {
        archiveAvailable = !m_etwArchiveMetadata.snapshot().directory.trimmed().isEmpty();
    }

    if (compiledGroupList.empty())
    {
        const QString tailText = stage == EtwFilterStage::Pre
            ? QStringLiteral("前置筛选当前无规则（全部捕获）")
            : QStringLiteral("后置筛选当前无规则（全部显示）");
        if (stage == EtwFilterStage::Post
            && !archiveAvailable
            && m_etwEventTable != nullptr
            && isEtwTimelineFilterActive())
        {
            int visibleCount = 0;
            for (int row = 0; row < m_etwEventTable->model()->rowCount(); ++row)
            {
                if (!m_etwEventTable->isRowHidden(row))
                {
                    ++visibleCount;
                }
            }
            stateLabel->setText(QStringLiteral("%1 | 可见: %2 / %3 | 时间轴已筛选")
                .arg(QStringLiteral("后置筛选当前无规则"))
                .arg(visibleCount)
                .arg(m_etwEventTable->model()->rowCount()));
            ks::ui::ApplyStatusRole(stateLabel, ks::ui::StatusRole::Info);
        }
        else
        {
            stateLabel->setText(tailText);
            ks::ui::ApplyStatusRole(stateLabel, ks::ui::StatusRole::Idle);
        }
        return;
    }

    QStringList groupSummaryList;
    for (const EtwFilterRuleGroupCompiled& groupRule : compiledGroupList)
    {
        groupSummaryList.push_back(QStringLiteral("规则组%1[%2项]")
            .arg(groupRule.displayIndex)
            .arg(groupRule.fieldList.size()));
    }

    QString summaryText = QStringLiteral("%1：%2")
        .arg(etwFilterStageText(stage))
        .arg(groupSummaryList.join(QStringLiteral(" OR ")));
    if (stage == EtwFilterStage::Post && !archiveAvailable && m_etwEventTable != nullptr)
    {
        int visibleCount = 0;
        for (int row = 0; row < m_etwEventTable->model()->rowCount(); ++row)
        {
            if (!m_etwEventTable->isRowHidden(row))
            {
                ++visibleCount;
            }
        }
        summaryText += QStringLiteral(" | 可见: %1 / %2").arg(visibleCount).arg(m_etwEventTable->model()->rowCount());
        if (isEtwTimelineFilterActive())
        {
            summaryText += QStringLiteral(" | 时间轴已筛选");
        }
    }

    stateLabel->setText(summaryText);
    ks::ui::ApplyStatusRole(stateLabel, ks::ui::StatusRole::Info);
}

void MonitorDock::applyEtwPostFilterToTable(const int firstRow, const bool updateStateLabel)
{
    if (m_etwEventTable == nullptr)
    {
        return;
    }

    const int rowCount = std::min(
        m_etwEventTable->model()->rowCount(),
        static_cast<int>(m_etwCapturedRows.size()));

    const bool hasPostRules = m_etwPostSimpleFilterCompiled.hasAnyCondition()
        || !m_etwPostFilterCompiledGroupList.empty();
    const bool timelineFilterActive = isEtwTimelineFilterActive();
    const int firstRowToApply = std::clamp(firstRow, 0, rowCount);

    // 实时追加时只计算新行。规则变更、时间轴选区变化仍走 firstRow=0 的全表重算。
    // 这避免监听过程中每个批次重复遍历最多 6000 条历史事件。
    for (int row = firstRowToApply; row < rowCount; ++row)
    {
        bool visible = true;
        const EtwCapturedEventRow& rowData = m_etwCapturedRows[static_cast<std::size_t>(row)];
        if (hasPostRules)
        {
            visible = etwFilterStageMatches(
                m_etwPostSimpleFilterCompiled,
                m_etwPostFilterCompiledGroupList,
                rowData);
        }
        if (visible && timelineFilterActive)
        {
            // 时间轴是外层有效运行时间窗口约束，中间暂停段不参与坐标比较。
            const std::uint64_t rowTimelineTimestamp100ns =
                etwRawTimestampToTimelineTimestamp(rowData.timestampValue);
            visible = rowTimelineTimestamp100ns >= m_etwTimelineSelectionStart100ns
                && rowTimelineTimestamp100ns <= m_etwTimelineSelectionEnd100ns;
        }
        m_etwEventTable->setRowHidden(row, !visible);
    }
    for (int row = std::max(rowCount, firstRowToApply); row < m_etwEventTable->model()->rowCount(); ++row)
    {
        m_etwEventTable->setRowHidden(row, false);
    }

    if (updateStateLabel)
    {
        updateEtwFilterStateLabel(EtwFilterStage::Post);
    }
}

void MonitorDock::applyEtwFilterRules(const EtwFilterStage stage)
{
    EtwSimpleFilterCompiled simpleFilter;
    QString compileErrorText;
    if (!tryCompileEtwSimpleFilter(stage, simpleFilter, compileErrorText))
    {
        EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
        if (uiState.stateLabel != nullptr)
        {
            uiState.stateLabel->setText(compileErrorText);
            ks::ui::ApplyStatusRole(uiState.stateLabel, ks::ui::StatusRole::Error);
        }
        return;
    }

    std::vector<EtwFilterRuleGroupCompiled> compiledGroupList;
    if (!tryCompileEtwFilterGroups(stage, compiledGroupList, compileErrorText))
    {
        QMessageBox::warning(this, QStringLiteral("ETW筛选器"), compileErrorText);
        return;
    }

    if (stage == EtwFilterStage::Pre)
    {
        m_etwPreSimpleFilterCompiled = simpleFilter;
        m_etwPreFilterCompiledGroupList = std::move(compiledGroupList);
        EtwFilterStageCompiledSnapshot stageSnapshot;
        stageSnapshot.simpleFilter = m_etwPreSimpleFilterCompiled;
        stageSnapshot.detailedGroupList = m_etwPreFilterCompiledGroupList;
        {
            std::lock_guard<std::mutex> lock(m_etwPreFilterSnapshotMutex);
            m_etwPreFilterCompiledSnapshot =
                std::make_shared<const EtwFilterStageCompiledSnapshot>(std::move(stageSnapshot));
        }
    }
    else
    {
        m_etwPostSimpleFilterCompiled = simpleFilter;
        m_etwPostFilterCompiledGroupList = std::move(compiledGroupList);
        const QString archiveDirectory = m_etwArchiveMetadata.snapshot().directory;
        if (archiveDirectory.trimmed().isEmpty())
        {
            applyEtwPostFilterToTable();
        }
        else
        {
            scheduleEtwArchiveFilterRebuild();
        }
    }

    updateEtwSimpleFilterStateLabel(stage);
    updateEtwFilterStateLabel(stage);
    saveEtwFilterConfigToPath(etwFilterConfigPath(), false);
    updateEtwCollapseHeight();

    kLogEvent event;
    info << event
        << "[MonitorDock] 应用ETW筛选规则, stage="
        << (stage == EtwFilterStage::Pre ? "pre" : "post")
        << ", activeGroupCount="
        << (stage == EtwFilterStage::Pre
            ? m_etwPreFilterCompiledGroupList.size()
            : m_etwPostFilterCompiledGroupList.size())
        << ", simpleActive="
        << (simpleFilter.hasAnyCondition() ? 1 : 0)
        << eol;
}

QString MonitorDock::etwFilterConfigPath() const
{
    return QDir(QCoreApplication::applicationDirPath())
        .absoluteFilePath(QString::fromLatin1(kEtwFilterConfigRelativePath));
}

bool MonitorDock::tryParseEtwFilterConfigModel(
    const QByteArray& jsonData,
    EtwFilterConfigModel& filterModelOut) const
{
    QJsonParseError parseError;
    const QJsonDocument jsonDocument = QJsonDocument::fromJson(jsonData, &parseError);
    if (parseError.error != QJsonParseError::NoError || !jsonDocument.isObject())
    {
        return false;
    }

    const QJsonObject rootObject = jsonDocument.object();
    const QJsonValue versionValue =
        rootObject.value(QString::fromLatin1(kEtwFilterJsonVersionKey));
    if (!versionValue.isUndefined())
    {
        if (!versionValue.isDouble())
        {
            return false;
        }
        const double versionNumber = versionValue.toDouble(-1.0);
        const int version = versionValue.toInt(-1);
        if (versionNumber != static_cast<double>(version)
            || (version != 1 && version != 2))
        {
            return false;
        }
    }

    const auto readBoolean = [](
        const QJsonObject& object,
        const char* key,
        const bool defaultValue,
        bool& valueOut) {
        const QJsonValue value = object.value(QString::fromLatin1(key));
        if (value.isUndefined())
        {
            valueOut = defaultValue;
            return true;
        }
        if (!value.isBool())
        {
            return false;
        }
        valueOut = value.toBool(defaultValue);
        return true;
    };
    const auto readString = [](
        const QJsonObject& object,
        const char* key,
        QString& valueOut) {
        const QJsonValue value = object.value(QString::fromLatin1(key));
        if (value.isUndefined())
        {
            valueOut.clear();
            return true;
        }
        if (!value.isString())
        {
            return false;
        }
        valueOut = value.toString().trimmed();
        return true;
    };
    const auto readStringList = [](
        const QJsonObject& object,
        const char* key,
        QStringList& valueListOut) {
        valueListOut.clear();
        const QJsonValue value = object.value(QString::fromLatin1(key));
        if (value.isUndefined())
        {
            return true;
        }
        if (!value.isArray())
        {
            return false;
        }
        for (const QJsonValue& itemValue : value.toArray())
        {
            if (!itemValue.isString())
            {
                return false;
            }
            const QString itemText = itemValue.toString().trimmed();
            if (!itemText.isEmpty())
            {
                valueListOut.push_back(itemText);
            }
        }
        return true;
    };
    const auto normalizeKnownStringList = [](
        QStringList& valueList,
        const QStringList& knownValueList) {
        QStringList normalizedValueList;
        for (const QString& valueText : valueList)
        {
            const auto found = std::find_if(
                knownValueList.cbegin(),
                knownValueList.cend(),
                [&valueText](const QString& knownValue) {
                    return knownValue.compare(valueText, Qt::CaseInsensitive) == 0;
                });
            if (found == knownValueList.cend())
            {
                return false;
            }
            if (!normalizedValueList.contains(*found, Qt::CaseInsensitive))
            {
                normalizedValueList.push_back(*found);
            }
        }
        valueList = std::move(normalizedValueList);
        return true;
    };

    EtwFilterConfigModel candidateModel;
    const auto parseSimpleFilter = [
        this,
        &rootObject,
        &readBoolean,
        &readString,
        &readStringList,
        &normalizeKnownStringList](
        const EtwFilterStage stage,
        const char* objectKey,
        EtwSimpleFilterModel& simpleModelOut) {
        const QJsonValue simpleValue = rootObject.value(QString::fromLatin1(objectKey));
        if (simpleValue.isUndefined())
        {
            simpleModelOut = EtwSimpleFilterModel{};
            return true;
        }
        if (!simpleValue.isObject())
        {
            return false;
        }

        const QJsonObject simpleObject = simpleValue.toObject();
        if (!readBoolean(
                simpleObject,
                kEtwFilterJsonEnabledKey,
                true,
                simpleModelOut.enabled)
            || !readString(simpleObject, kEtwFilterJsonSimplePidKey, simpleModelOut.pidText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleProcessNameKey,
                simpleModelOut.processNameText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleFilePathKey,
                simpleModelOut.filePathText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleEventIdKey,
                simpleModelOut.eventIdText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleEventNameKey,
                simpleModelOut.eventNameText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleRegistryPathKey,
                simpleModelOut.registryPathText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleNetworkAddressKey,
                simpleModelOut.networkAddressText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleNetworkPortKey,
                simpleModelOut.networkPortText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleStatusKey,
                simpleModelOut.statusText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleCustomProviderKey,
                simpleModelOut.customProviderText)
            || !readString(
                simpleObject,
                kEtwFilterJsonSimpleCustomActionKey,
                simpleModelOut.customActionText)
            || !readStringList(
                simpleObject,
                kEtwFilterJsonSimpleProvidersKey,
                simpleModelOut.providerPresetNameList)
            || !readStringList(
                simpleObject,
                kEtwFilterJsonSimpleActionsKey,
                simpleModelOut.actionPresetList))
        {
            return false;
        }

        QStringList knownProviderList;
        QStringList knownActionList;
        const EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
        for (const EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
        {
            knownProviderList.push_back(checkState.valueText);
        }
        for (const EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
        {
            knownActionList.push_back(checkState.valueText);
        }
        return normalizeKnownStringList(
                simpleModelOut.providerPresetNameList,
                knownProviderList)
            && normalizeKnownStringList(
                simpleModelOut.actionPresetList,
                knownActionList);
    };

    if (!parseSimpleFilter(
            EtwFilterStage::Pre,
            kEtwFilterJsonSimplePreKey,
            candidateModel.preSimpleFilter)
        || !parseSimpleFilter(
            EtwFilterStage::Post,
            kEtwFilterJsonSimplePostKey,
            candidateModel.postSimpleFilter))
    {
        return false;
    }

    const auto parseGroupList = [
        &rootObject,
        &readBoolean,
        &readStringList,
        &normalizeKnownStringList](
        const char* arrayKey,
        std::vector<EtwFilterRuleGroupModel>& groupModelListOut) {
        groupModelListOut.clear();
        const QJsonValue groupListValue = rootObject.value(QString::fromLatin1(arrayKey));
        if (groupListValue.isUndefined())
        {
            return true;
        }
        if (!groupListValue.isArray())
        {
            return false;
        }

        const QStringList knownCategoryList = etwFilterProviderCategoryList();
        const QStringList knownStringModeList{
            QStringLiteral("regex"),
            QStringLiteral("exact"),
            QStringLiteral("contains"),
            QStringLiteral("prefix"),
            QStringLiteral("suffix")
        };
        const QJsonArray groupArray = groupListValue.toArray();
        groupModelListOut.reserve(static_cast<std::size_t>(groupArray.size()));
        for (const QJsonValue& groupValue : groupArray)
        {
            if (!groupValue.isObject())
            {
                return false;
            }

            const QJsonObject groupObject = groupValue.toObject();
            EtwFilterRuleGroupModel groupModel;
            groupModel.groupId = static_cast<int>(groupModelListOut.size()) + 1;
            if (!readBoolean(
                    groupObject,
                    kEtwFilterJsonEnabledKey,
                    true,
                    groupModel.enabled)
                || !readBoolean(
                    groupObject,
                    kEtwFilterJsonCaseSensitiveKey,
                    false,
                    groupModel.caseSensitive)
                || !readBoolean(
                    groupObject,
                    kEtwFilterJsonInvertKey,
                    false,
                    groupModel.invertMatch)
                || !readBoolean(
                    groupObject,
                    kEtwFilterJsonDetailVisibleOnlyKey,
                    false,
                    groupModel.detailVisibleColumnsOnly)
                || !readBoolean(
                    groupObject,
                    kEtwFilterJsonDetailAllFieldsKey,
                    true,
                    groupModel.detailMatchAllFields)
                || !readStringList(
                    groupObject,
                    kEtwFilterJsonProviderCategoriesKey,
                    groupModel.providerCategoryList)
                || !normalizeKnownStringList(
                    groupModel.providerCategoryList,
                    knownCategoryList))
            {
                return false;
            }

            const QJsonValue modeValue =
                groupObject.value(QString::fromLatin1(kEtwFilterJsonStringModeKey));
            QString modeText = QStringLiteral("regex");
            if (!modeValue.isUndefined())
            {
                if (!modeValue.isString())
                {
                    return false;
                }
                modeText = modeValue.toString().trimmed().toLower();
            }
            if (!knownStringModeList.contains(modeText, Qt::CaseInsensitive))
            {
                return false;
            }
            groupModel.stringMode = etwFilterStringModeFromText(modeText);

            const QJsonValue fieldListValue =
                groupObject.value(QString::fromLatin1(kEtwFilterJsonFieldsKey));
            if (!fieldListValue.isUndefined() && !fieldListValue.isArray())
            {
                return false;
            }
            const QJsonArray fieldArray = fieldListValue.toArray();
            QStringList loadedFieldKeyList;
            groupModel.fieldList.reserve(static_cast<std::size_t>(fieldArray.size()));
            for (const QJsonValue& fieldValue : fieldArray)
            {
                if (!fieldValue.isObject())
                {
                    return false;
                }
                const QJsonObject fieldObject = fieldValue.toObject();
                const QJsonValue fieldKeyValue =
                    fieldObject.value(QString::fromLatin1(kEtwFilterJsonFieldKey));
                const QJsonValue fieldTextValue =
                    fieldObject.value(QString::fromLatin1(kEtwFilterJsonFieldValue));
                if (!fieldKeyValue.isString() || !fieldTextValue.isString())
                {
                    return false;
                }

                const QString fieldKey = fieldKeyValue.toString().trimmed().toLower();
                const EtwFilterFieldDescriptor* descriptor =
                    findEtwFilterFieldDescriptorByKey(fieldKey);
                if (descriptor == nullptr
                    || loadedFieldKeyList.contains(fieldKey, Qt::CaseInsensitive))
                {
                    return false;
                }
                loadedFieldKeyList.push_back(fieldKey);

                const QString fieldText = fieldTextValue.toString().trimmed();
                if (fieldText.isEmpty())
                {
                    continue;
                }
                EtwFilterRuleFieldModel fieldModel;
                fieldModel.fieldId = descriptor->fieldId;
                fieldModel.fieldKey = QString::fromLatin1(descriptor->key);
                fieldModel.fieldLabel = QString::fromUtf8(descriptor->label);
                fieldModel.inputText = fieldText;
                groupModel.fieldList.push_back(std::move(fieldModel));
            }
            groupModelListOut.push_back(std::move(groupModel));
        }
        return true;
    };

    if (!parseGroupList(kEtwFilterJsonPreGroupsKey, candidateModel.preGroupList)
        || !parseGroupList(kEtwFilterJsonPostGroupsKey, candidateModel.postGroupList))
    {
        return false;
    }

    filterModelOut = std::move(candidateModel);
    return true;
}

QJsonObject MonitorDock::serializeEtwFilterConfigModel(
    const EtwFilterConfigModel& filterModel) const
{
    const auto serializeSimpleFilter = [](const EtwSimpleFilterModel& simpleModel) {
        QJsonObject simpleObject;
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonEnabledKey),
            simpleModel.enabled);
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimplePidKey),
            simpleModel.pidText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleProcessNameKey),
            simpleModel.processNameText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleFilePathKey),
            simpleModel.filePathText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleEventIdKey),
            simpleModel.eventIdText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleEventNameKey),
            simpleModel.eventNameText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleRegistryPathKey),
            simpleModel.registryPathText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleNetworkAddressKey),
            simpleModel.networkAddressText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleNetworkPortKey),
            simpleModel.networkPortText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleStatusKey),
            simpleModel.statusText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleCustomProviderKey),
            simpleModel.customProviderText.trimmed());
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleCustomActionKey),
            simpleModel.customActionText.trimmed());

        QJsonArray providerArray;
        for (const QString& providerName : simpleModel.providerPresetNameList)
        {
            providerArray.append(providerName);
        }
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleProvidersKey),
            providerArray);

        QJsonArray actionArray;
        for (const QString& actionText : simpleModel.actionPresetList)
        {
            actionArray.append(actionText);
        }
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleActionsKey),
            actionArray);
        return simpleObject;
    };
    const auto serializeGroupList = [](
        const std::vector<EtwFilterRuleGroupModel>& groupModelList) {
        QJsonArray groupArray;
        for (const EtwFilterRuleGroupModel& groupModel : groupModelList)
        {
            QJsonObject groupObject;
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonEnabledKey),
                groupModel.enabled);
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonStringModeKey),
                etwFilterStringModeToText(groupModel.stringMode));
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonCaseSensitiveKey),
                groupModel.caseSensitive);
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonInvertKey),
                groupModel.invertMatch);
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonDetailVisibleOnlyKey),
                groupModel.detailVisibleColumnsOnly);
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonDetailAllFieldsKey),
                groupModel.detailMatchAllFields);

            QJsonArray categoryArray;
            for (const QString& categoryText : groupModel.providerCategoryList)
            {
                categoryArray.append(categoryText);
            }
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonProviderCategoriesKey),
                categoryArray);

            QJsonArray fieldArray;
            for (const EtwFilterRuleFieldModel& fieldModel : groupModel.fieldList)
            {
                const QString inputText = fieldModel.inputText.trimmed();
                if (inputText.isEmpty())
                {
                    continue;
                }
                QJsonObject fieldObject;
                fieldObject.insert(
                    QString::fromLatin1(kEtwFilterJsonFieldKey),
                    fieldModel.fieldKey);
                fieldObject.insert(
                    QString::fromLatin1(kEtwFilterJsonFieldValue),
                    inputText);
                fieldArray.append(fieldObject);
            }
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonFieldsKey),
                fieldArray);
            groupArray.append(groupObject);
        }
        return groupArray;
    };

    QJsonObject rootObject;
    rootObject.insert(QString::fromLatin1(kEtwFilterJsonVersionKey), 2);
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonSimplePreKey),
        serializeSimpleFilter(filterModel.preSimpleFilter));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonSimplePostKey),
        serializeSimpleFilter(filterModel.postSimpleFilter));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonPreGroupsKey),
        serializeGroupList(filterModel.preGroupList));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonPostGroupsKey),
        serializeGroupList(filterModel.postGroupList));
    return rootObject;
}

bool MonitorDock::saveEtwFilterConfigModelToPath(
    const EtwFilterConfigModel& filterModel,
    const QString& filePath,
    const bool showErrorDialog) const
{
    const QString normalizedPath = QFileInfo(filePath).absoluteFilePath();
    if (normalizedPath.trimmed().isEmpty())
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(nullptr, QStringLiteral("ETW筛选"), QStringLiteral("配置保存路径无效。"));
        }
        return false;
    }

    const QFileInfo fileInfo(normalizedPath);
    QDir outputDirectory(fileInfo.absolutePath());
    if (!outputDirectory.exists() && !outputDirectory.mkpath(QStringLiteral(".")))
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(
                nullptr,
                QStringLiteral("ETW筛选"),
                QStringLiteral("创建配置目录失败：%1").arg(outputDirectory.absolutePath()));
        }
        return false;
    }

    const QByteArray serializedData =
        QJsonDocument(serializeEtwFilterConfigModel(filterModel))
            .toJson(QJsonDocument::Indented);
    QSaveFile outputFile(normalizedPath);
    if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Text)
        || outputFile.write(serializedData) != serializedData.size()
        || !outputFile.commit())
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(
                nullptr,
                QStringLiteral("ETW筛选"),
                QStringLiteral("打开配置文件失败：%1").arg(normalizedPath));
        }
        return false;
    }
    return true;
}

void MonitorDock::commitEtwFilterConfigModel(
    const EtwFilterConfigModel& filterModel,
    EtwFilterConfigCompiledModel compiledModel)
{
    EtwFilterStageCompiledSnapshot preStageSnapshot;
    preStageSnapshot.simpleFilter = compiledModel.preSimpleFilter;
    preStageSnapshot.detailedGroupList = compiledModel.preGroupList;
    const std::shared_ptr<const EtwFilterStageCompiledSnapshot> preSnapshotPointer =
        std::make_shared<const EtwFilterStageCompiledSnapshot>(std::move(preStageSnapshot));

    const auto applySimpleModel = [this](
        const EtwFilterStage stage,
        const EtwSimpleFilterModel& simpleModel) {
        EtwSimpleFilterUiState& uiState = etwSimpleFilterUi(stage);
        if (uiState.applyDebounceTimer != nullptr)
        {
            uiState.applyDebounceTimer->stop();
        }
        if (uiState.enabledCheck != nullptr)
        {
            const QSignalBlocker blocker(uiState.enabledCheck);
            uiState.enabledCheck->setChecked(simpleModel.enabled);
        }
        const auto setEditText = [](QLineEdit* edit, const QString& text) {
            if (edit == nullptr)
            {
                return;
            }
            const QSignalBlocker blocker(edit);
            edit->setText(text);
        };
        setEditText(uiState.pidEdit, simpleModel.pidText);
        setEditText(uiState.processNameEdit, simpleModel.processNameText);
        setEditText(uiState.filePathEdit, simpleModel.filePathText);
        setEditText(uiState.eventIdEdit, simpleModel.eventIdText);
        setEditText(uiState.eventNameEdit, simpleModel.eventNameText);
        setEditText(uiState.registryPathEdit, simpleModel.registryPathText);
        setEditText(uiState.networkAddressEdit, simpleModel.networkAddressText);
        setEditText(uiState.networkPortEdit, simpleModel.networkPortText);
        setEditText(uiState.statusEdit, simpleModel.statusText);
        setEditText(uiState.customProviderEdit, simpleModel.customProviderText);
        setEditText(uiState.customActionEdit, simpleModel.customActionText);

        for (EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
        {
            if (checkState.checkBox == nullptr)
            {
                continue;
            }
            const QSignalBlocker blocker(checkState.checkBox);
            checkState.checkBox->setChecked(
                simpleModel.providerPresetNameList.contains(
                    checkState.valueText,
                    Qt::CaseInsensitive));
        }
        for (EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
        {
            if (checkState.checkBox == nullptr)
            {
                continue;
            }
            const QSignalBlocker blocker(checkState.checkBox);
            checkState.checkBox->setChecked(
                simpleModel.actionPresetList.contains(
                    checkState.valueText,
                    Qt::CaseInsensitive));
        }
    };
    const auto applyGroupModels = [this](
        const EtwFilterStage stage,
        const std::vector<EtwFilterRuleGroupModel>& groupModelList) {
        std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& targetGroupList =
            stage == EtwFilterStage::Pre
                ? m_etwPreFilterRuleGroupUiList
                : m_etwPostFilterRuleGroupUiList;
        for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : targetGroupList)
        {
            if (groupState != nullptr && groupState->containerWidget != nullptr)
            {
                delete groupState->containerWidget;
            }
        }
        targetGroupList.clear();
        if (stage == EtwFilterStage::Pre)
        {
            m_etwPreFilterNextGroupId = 1;
        }
        else
        {
            m_etwPostFilterNextGroupId = 1;
        }

        const std::size_t groupCount = std::max<std::size_t>(groupModelList.size(), 1U);
        for (std::size_t groupIndex = 0; groupIndex < groupCount; ++groupIndex)
        {
            addEtwFilterRuleGroup(stage);
            if (groupIndex >= groupModelList.size() || targetGroupList.empty())
            {
                continue;
            }

            EtwFilterRuleGroupUiState* groupState = targetGroupList.back().get();
            if (groupState == nullptr)
            {
                continue;
            }
            const EtwFilterRuleGroupModel& groupModel = groupModelList[groupIndex];
            if (groupState->enabledCheck != nullptr)
            {
                const QSignalBlocker blocker(groupState->enabledCheck);
                groupState->enabledCheck->setChecked(groupModel.enabled);
            }
            if (groupState->stringModeCombo != nullptr)
            {
                const QString modeText = etwFilterStringModeToText(groupModel.stringMode);
                const QSignalBlocker blocker(groupState->stringModeCombo);
                for (int index = 0; index < groupState->stringModeCombo->count(); ++index)
                {
                    if (groupState->stringModeCombo->itemData(index).toString()
                            .compare(modeText, Qt::CaseInsensitive) == 0)
                    {
                        groupState->stringModeCombo->setCurrentIndex(index);
                        break;
                    }
                }
            }
            if (groupState->caseSensitiveCheck != nullptr)
            {
                const QSignalBlocker blocker(groupState->caseSensitiveCheck);
                groupState->caseSensitiveCheck->setChecked(groupModel.caseSensitive);
            }
            if (groupState->invertCheck != nullptr)
            {
                const QSignalBlocker blocker(groupState->invertCheck);
                groupState->invertCheck->setChecked(groupModel.invertMatch);
            }
            if (groupState->detailVisibleColumnsCheck != nullptr)
            {
                const QSignalBlocker blocker(groupState->detailVisibleColumnsCheck);
                groupState->detailVisibleColumnsCheck->setChecked(
                    groupModel.detailVisibleColumnsOnly);
            }
            if (groupState->detailMatchAllFieldsCheck != nullptr)
            {
                const QSignalBlocker blocker(groupState->detailMatchAllFieldsCheck);
                groupState->detailMatchAllFieldsCheck->setChecked(
                    groupModel.detailMatchAllFields);
            }

            for (EtwFilterCategoryCheckUiState& categoryUi : groupState->categoryCheckList)
            {
                if (categoryUi.checkBox == nullptr)
                {
                    continue;
                }
                const QSignalBlocker blocker(categoryUi.checkBox);
                categoryUi.checkBox->setChecked(
                    groupModel.providerCategoryList.contains(
                        categoryUi.categoryText,
                        Qt::CaseInsensitive));
            }
            for (EtwFilterFieldUiState& fieldUi : groupState->fieldList)
            {
                if (fieldUi.inputEdit == nullptr)
                {
                    continue;
                }
                const auto found = std::find_if(
                    groupModel.fieldList.cbegin(),
                    groupModel.fieldList.cend(),
                    [&fieldUi](const EtwFilterRuleFieldModel& fieldModel) {
                        return fieldModel.fieldId == fieldUi.fieldId;
                    });
                const QSignalBlocker blocker(fieldUi.inputEdit);
                fieldUi.inputEdit->setText(
                    found == groupModel.fieldList.cend()
                        ? QString()
                        : found->inputText);
            }
        }
        rebuildEtwFilterRuleGroupUi(stage);
    };

    applySimpleModel(EtwFilterStage::Pre, filterModel.preSimpleFilter);
    applySimpleModel(EtwFilterStage::Post, filterModel.postSimpleFilter);
    applyGroupModels(EtwFilterStage::Pre, filterModel.preGroupList);
    applyGroupModels(EtwFilterStage::Post, filterModel.postGroupList);

    m_etwPreSimpleFilterCompiled = std::move(compiledModel.preSimpleFilter);
    m_etwPreFilterCompiledGroupList = std::move(compiledModel.preGroupList);
    m_etwPostSimpleFilterCompiled = std::move(compiledModel.postSimpleFilter);
    m_etwPostFilterCompiledGroupList = std::move(compiledModel.postGroupList);
    {
        std::lock_guard<std::mutex> lock(m_etwPreFilterSnapshotMutex);
        m_etwPreFilterCompiledSnapshot = preSnapshotPointer;
    }

    const QString archiveDirectory = m_etwArchiveMetadata.snapshot().directory;
    if (archiveDirectory.trimmed().isEmpty())
    {
        applyEtwPostFilterToTable(0, false);
    }
    else
    {
        scheduleEtwArchiveFilterRebuild();
    }

    updateEtwSimpleFilterStateLabel(EtwFilterStage::Pre);
    updateEtwSimpleFilterStateLabel(EtwFilterStage::Post);
    updateEtwFilterStateLabel(EtwFilterStage::Pre);
    updateEtwFilterStateLabel(EtwFilterStage::Post);
    updateEtwCollapseHeight();
}

bool MonitorDock::saveEtwFilterConfigToPath(const QString& filePath, const bool showErrorDialog) const
{
    const QString normalizedPath = QFileInfo(filePath).absoluteFilePath();
    if (normalizedPath.trimmed().isEmpty())
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(nullptr, QStringLiteral("ETW筛选"), QStringLiteral("配置保存路径无效。"));
        }
        return false;
    }

    const auto serializeStageGroups = [](const std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>>& groupList) {
        QJsonArray groupsArray;
        for (const std::unique_ptr<EtwFilterRuleGroupUiState>& groupState : groupList)
        {
            if (groupState == nullptr)
            {
                continue;
            }

            QJsonObject groupObject;
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonEnabledKey),
                groupState->enabledCheck == nullptr ? true : groupState->enabledCheck->isChecked());
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonStringModeKey),
                groupState->stringModeCombo != nullptr
                ? groupState->stringModeCombo->currentData().toString()
                : QStringLiteral("regex"));
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonCaseSensitiveKey),
                groupState->caseSensitiveCheck != nullptr && groupState->caseSensitiveCheck->isChecked());
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonInvertKey),
                groupState->invertCheck != nullptr && groupState->invertCheck->isChecked());
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonDetailVisibleOnlyKey),
                groupState->detailVisibleColumnsCheck != nullptr && groupState->detailVisibleColumnsCheck->isChecked());
            groupObject.insert(
                QString::fromLatin1(kEtwFilterJsonDetailAllFieldsKey),
                groupState->detailMatchAllFieldsCheck == nullptr || groupState->detailMatchAllFieldsCheck->isChecked());

            QJsonArray categoryArray;
            for (const EtwFilterCategoryCheckUiState& categoryUi : groupState->categoryCheckList)
            {
                if (categoryUi.checkBox != nullptr && categoryUi.checkBox->isChecked())
                {
                    categoryArray.append(categoryUi.categoryText);
                }
            }
            groupObject.insert(QString::fromLatin1(kEtwFilterJsonProviderCategoriesKey), categoryArray);

            QJsonArray fieldArray;
            for (const EtwFilterFieldUiState& fieldUi : groupState->fieldList)
            {
                if (fieldUi.inputEdit == nullptr)
                {
                    continue;
                }
                const QString inputText = fieldUi.inputEdit->text().trimmed();
                if (inputText.isEmpty())
                {
                    continue;
                }

                QJsonObject fieldObject;
                fieldObject.insert(QString::fromLatin1(kEtwFilterJsonFieldKey), fieldUi.fieldKey);
                fieldObject.insert(QString::fromLatin1(kEtwFilterJsonFieldValue), inputText);
                fieldArray.append(fieldObject);
            }
            groupObject.insert(QString::fromLatin1(kEtwFilterJsonFieldsKey), fieldArray);
            groupsArray.append(groupObject);
        }
        return groupsArray;
    };

    const auto serializeSimpleFilter = [](const EtwSimpleFilterUiState& uiState) {
        const auto editText = [](QLineEdit* edit) {
            return edit == nullptr ? QString() : edit->text().trimmed();
        };
        QJsonObject simpleObject;
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonEnabledKey),
            uiState.enabledCheck == nullptr || uiState.enabledCheck->isChecked());
        simpleObject.insert(QString::fromLatin1(kEtwFilterJsonSimplePidKey), editText(uiState.pidEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleProcessNameKey),
            editText(uiState.processNameEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleFilePathKey),
            editText(uiState.filePathEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleEventIdKey),
            editText(uiState.eventIdEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleEventNameKey),
            editText(uiState.eventNameEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleRegistryPathKey),
            editText(uiState.registryPathEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleNetworkAddressKey),
            editText(uiState.networkAddressEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleNetworkPortKey),
            editText(uiState.networkPortEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleStatusKey),
            editText(uiState.statusEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleCustomProviderKey),
            editText(uiState.customProviderEdit));
        simpleObject.insert(
            QString::fromLatin1(kEtwFilterJsonSimpleCustomActionKey),
            editText(uiState.customActionEdit));

        QJsonArray providerArray;
        for (const EtwSimpleFilterCheckUiState& checkState : uiState.providerCheckList)
        {
            if (checkState.checkBox != nullptr && checkState.checkBox->isChecked())
            {
                providerArray.append(checkState.valueText);
            }
        }
        simpleObject.insert(QString::fromLatin1(kEtwFilterJsonSimpleProvidersKey), providerArray);

        QJsonArray actionArray;
        for (const EtwSimpleFilterCheckUiState& checkState : uiState.actionCheckList)
        {
            if (checkState.checkBox != nullptr && checkState.checkBox->isChecked())
            {
                actionArray.append(checkState.valueText);
            }
        }
        simpleObject.insert(QString::fromLatin1(kEtwFilterJsonSimpleActionsKey), actionArray);
        return simpleObject;
    };

    QJsonObject rootObject;
    rootObject.insert(QString::fromLatin1(kEtwFilterJsonVersionKey), 2);
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonSimplePreKey),
        serializeSimpleFilter(m_etwPreSimpleFilterUi));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonSimplePostKey),
        serializeSimpleFilter(m_etwPostSimpleFilterUi));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonPreGroupsKey),
        serializeStageGroups(m_etwPreFilterRuleGroupUiList));
    rootObject.insert(
        QString::fromLatin1(kEtwFilterJsonPostGroupsKey),
        serializeStageGroups(m_etwPostFilterRuleGroupUiList));

    const QFileInfo fileInfo(normalizedPath);
    QDir outputDirectory(fileInfo.absolutePath());
    if (!outputDirectory.exists() && !outputDirectory.mkpath(QStringLiteral(".")))
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(
                nullptr,
                QStringLiteral("ETW筛选"),
                QStringLiteral("创建配置目录失败：%1").arg(outputDirectory.absolutePath()));
        }
        return false;
    }

    const QByteArray serializedData =
        QJsonDocument(rootObject).toJson(QJsonDocument::Indented);
    QSaveFile outputFile(normalizedPath);
    if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Text)
        || outputFile.write(serializedData) != serializedData.size()
        || !outputFile.commit())
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(
                nullptr,
                QStringLiteral("ETW筛选"),
                QStringLiteral("打开配置文件失败：%1").arg(normalizedPath));
        }
        return false;
    }
    return true;
}

bool MonitorDock::loadEtwFilterConfigFromPath(
    const QString& filePath,
    const bool showErrorDialog,
    const bool persistAsDefault)
{
    const QString normalizedPath = QFileInfo(filePath).absoluteFilePath();
    QFile inputFile(normalizedPath);
    if (!inputFile.exists())
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(this, QStringLiteral("ETW筛选"), QStringLiteral("配置文件不存在：%1").arg(normalizedPath));
        }
        return false;
    }

    if (!inputFile.open(QIODevice::ReadOnly | QIODevice::Text))
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(this, QStringLiteral("ETW筛选"), QStringLiteral("读取配置文件失败：%1").arg(normalizedPath));
        }
        return false;
    }

    const QByteArray jsonData = inputFile.readAll();
    inputFile.close();
    EtwFilterConfigModel candidateModel;
    if (!tryParseEtwFilterConfigModel(jsonData, candidateModel))
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(this, QStringLiteral("ETW筛选"), QStringLiteral("配置文件格式无效：%1").arg(normalizedPath));
        }
        return false;
    }

    EtwFilterConfigCompiledModel compiledModel;
    QString compileErrorText;
    if (!tryCompileEtwFilterConfigModel(
            candidateModel,
            compiledModel,
            compileErrorText))
    {
        if (showErrorDialog)
        {
            QMessageBox::warning(this, QStringLiteral("ETW筛选器"), compileErrorText);
        }
        return false;
    }

    // 用户导入时先原子写入默认配置。持久化失败则不触碰 UI 和运行时筛选器。
    if (persistAsDefault
        && !saveEtwFilterConfigModelToPath(
            candidateModel,
            etwFilterConfigPath(),
            showErrorDialog))
    {
        return false;
    }

    commitEtwFilterConfigModel(candidateModel, std::move(compiledModel));
    return true;
}

void MonitorDock::saveEtwFilterConfigToDefaultPath(const bool showDialog) const
{
    const QString defaultPath = etwFilterConfigPath();
    const bool saved = saveEtwFilterConfigToPath(defaultPath, showDialog);
    if (saved && showDialog)
    {
        QMessageBox::information(
            const_cast<MonitorDock*>(this),
            QStringLiteral("ETW筛选"),
            QStringLiteral("筛选配置已保存到：%1").arg(defaultPath));
    }
}

void MonitorDock::loadEtwFilterConfigFromDefaultPath(const bool showDialog)
{
    const QString defaultPath = etwFilterConfigPath();
    const bool loaded = loadEtwFilterConfigFromPath(defaultPath, showDialog, false);
    if (!loaded)
    {
        // 默认文件缺失或无效时只编译当前 UI 默认值，不回写并覆盖原文件。
        const EtwFilterConfigModel currentModel = captureEtwFilterConfigModel();
        EtwFilterConfigCompiledModel compiledModel;
        QString compileErrorText;
        if (tryCompileEtwFilterConfigModel(
                currentModel,
                compiledModel,
                compileErrorText))
        {
            commitEtwFilterConfigModel(currentModel, std::move(compiledModel));
        }
    }
}

void MonitorDock::importEtwFilterConfigFromUserSelectedPath()
{
    const QString selectedPath = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("导入ETW筛选配置"),
        QFileInfo(etwFilterConfigPath()).absolutePath(),
        QStringLiteral("ETW Config (*.cfg *.json);;All Files (*.*)"));
    if (selectedPath.trimmed().isEmpty())
    {
        return;
    }

    if (loadEtwFilterConfigFromPath(selectedPath, true, true))
    {
        QMessageBox::information(
            this,
            QStringLiteral("ETW筛选"),
            QStringLiteral("已导入配置：%1").arg(QFileInfo(selectedPath).absoluteFilePath()));
    }
}

void MonitorDock::exportEtwFilterConfigToUserSelectedPath() const
{
    const QString selectedPath = QFileDialog::getSaveFileName(
        const_cast<MonitorDock*>(this),
        QStringLiteral("导出ETW筛选配置"),
        etwFilterConfigPath(),
        QStringLiteral("ETW Config (*.cfg);;JSON (*.json);;All Files (*.*)"));
    if (selectedPath.trimmed().isEmpty())
    {
        return;
    }

    if (saveEtwFilterConfigToPath(selectedPath, true))
    {
        QMessageBox::information(
            const_cast<MonitorDock*>(this),
            QStringLiteral("ETW筛选"),
            QStringLiteral("已导出配置：%1").arg(QFileInfo(selectedPath).absoluteFilePath()));
    }
}

void MonitorDock::refreshWmiProvidersAsync()
{
    kLogEvent startEvent;
    info << startEvent
        << "[MonitorDock] 开始异步刷新WMI Provider。"
        << eol;

    m_wmiProviderStatusLabel->setText(QStringLiteral("● 刷新中..."));
    ks::ui::ApplyStatusRole(m_wmiProviderStatusLabel, ks::ui::StatusRole::Info);

    if (m_wmiProviderRefreshProgressPid == 0)
    {
        m_wmiProviderRefreshProgressPid = kPro.addReusable(this, "监控", "刷新WMI Provider");
    }
    kPro.set(m_wmiProviderRefreshProgressPid, "开始枚举WMI Provider", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：放在 WMI 顶部配置区之后（配置区折叠时仍可见）。首次进入与手动刷新都会显示；
    // WMI 查询是整体阻塞调用，不提供取消。progressRun 用于丢弃迟到的旧轮次更新。
    const quint64 progressRun = beginMonitorPageProgress(
        m_wmiPage,
        QStringLiteral("wmi_provider_progress"),
        m_wmiTopConfigPanel,
        QStringLiteral("wmi_provider"),
        QStringLiteral("正在连接 WMI 服务"),
        0);

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, progressRun]() {
        std::vector<WmiProviderEntry> providers;
        QString errorText;

        if (!initCom(&errorText))
        {
            QMetaObject::invokeMethod(qApp, [guardThis, errorText, progressRun]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_provider_progress"), progressRun);
                guardThis->m_wmiProviderStatusLabel->setText(QStringLiteral("● 初始化失败"));
                ks::ui::ApplyStatusRole(guardThis->m_wmiProviderStatusLabel, ks::ui::StatusRole::Error);
                if (guardThis->m_wmiProviderRefreshProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiProviderRefreshProgressPid, "WMI Provider刷新失败", 0, 100.0f);
                    guardThis->m_wmiProviderRefreshProgressPid = 0;
                }

                kLogEvent event;
                err << event << "[MonitorDock] WMI Provider初始化失败:" << errorText.toStdString() << eol;
            }, Qt::QueuedConnection);
            return;
        }

        CComPtr<IWbemServices> service;
        if (!connectWmi(&service, &errorText) || service == nullptr)
        {
            ::CoUninitialize();
            QMetaObject::invokeMethod(qApp, [guardThis, errorText, progressRun]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_provider_progress"), progressRun);
                guardThis->m_wmiProviderStatusLabel->setText(QStringLiteral("● 连接失败"));
                ks::ui::ApplyStatusRole(guardThis->m_wmiProviderStatusLabel, ks::ui::StatusRole::Error);
                if (guardThis->m_wmiProviderRefreshProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiProviderRefreshProgressPid, "WMI Provider刷新失败", 0, 100.0f);
                    guardThis->m_wmiProviderRefreshProgressPid = 0;
                }

                kLogEvent event;
                err << event << "[MonitorDock] WMI连接失败:" << errorText.toStdString() << eol;
            }, Qt::QueuedConnection);
            return;
        }

        // 已连上 WMI：进度行切到“查询 Provider”阶段。
        QMetaObject::invokeMethod(qApp, [guardThis, progressRun]() {
            if (guardThis != nullptr)
            {
                updateMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_provider_progress"), progressRun,
                    QStringLiteral("正在查询 WMI Provider"), 0, 0);
            }
        }, Qt::QueuedConnection);

        CComPtr<IEnumWbemClassObject> enumerator;
        const HRESULT queryResult = service->ExecQuery(
            bstr_t("WQL"),
            bstr_t("SELECT * FROM __Win32Provider"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr,
            &enumerator);

        if (SUCCEEDED(queryResult) && enumerator != nullptr)
        {
            while (true)
            {
                CComPtr<IWbemClassObject> item;
                ULONG count = 0;
                const HRESULT nextResult = enumerator->Next(100, 1, &item, &count);
                if (FAILED(nextResult) || count == 0 || item == nullptr)
                {
                    break;
                }

                VARIANT nameValue;
                VARIANT clsidValue;
                VARIANT hostingValue;
                ::VariantInit(&nameValue);
                ::VariantInit(&clsidValue);
                ::VariantInit(&hostingValue);

                item->Get(L"Name", 0, &nameValue, nullptr, nullptr);
                item->Get(L"CLSID", 0, &clsidValue, nullptr, nullptr);
                item->Get(L"HostingModel", 0, &hostingValue, nullptr, nullptr);

                WmiProviderEntry entry;
                entry.providerName = variantToText(nameValue);
                entry.nameSpaceText = QStringLiteral("ROOT\\CIMV2");
                entry.clsidText = variantToText(clsidValue);
                entry.eventClassCount = 0;
                entry.subscribable = !entry.providerName.trimmed().isEmpty()
                    && !variantToText(hostingValue).contains(QStringLiteral("Decoupled"), Qt::CaseInsensitive);

                providers.push_back(entry);

                ::VariantClear(&nameValue);
                ::VariantClear(&clsidValue);
                ::VariantClear(&hostingValue);
            }
        }

        // Provider 已列出：进度行切到“统计事件类”阶段。
        QMetaObject::invokeMethod(qApp, [guardThis, progressRun]() {
            if (guardThis != nullptr)
            {
                updateMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_provider_progress"), progressRun,
                    QStringLiteral("正在统计 WMI 事件类"), 0, 0);
            }
        }, Qt::QueuedConnection);

        int classCount = 0;
        CComPtr<IEnumWbemClassObject> classEnum;
        const HRESULT classQueryResult = service->ExecQuery(
            bstr_t("WQL"),
            bstr_t("SELECT * FROM meta_class WHERE __CLASS LIKE 'Win32\\_%Event'"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr,
            &classEnum);
        if (SUCCEEDED(classQueryResult) && classEnum != nullptr)
        {
            while (true)
            {
                CComPtr<IWbemClassObject> item;
                ULONG count = 0;
                const HRESULT nextResult = classEnum->Next(100, 1, &item, &count);
                if (FAILED(nextResult) || count == 0 || item == nullptr)
                {
                    break;
                }
                ++classCount;
            }
        }

        for (WmiProviderEntry& entry : providers)
        {
            entry.eventClassCount = classCount;
        }

        ::CoUninitialize();

        QMetaObject::invokeMethod(qApp, [guardThis, providers, progressRun]() {
            const auto commitProviders = [guardThis, providers, progressRun]()
            {
                if (guardThis == nullptr)
                {
                    return;
                }

                // 结果写入表格（菜单打开时会延后到这里）：进度行收起。
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_provider_progress"), progressRun);
                guardThis->m_wmiProviders = providers;
                guardThis->m_wmiProviderModel->removeRows(0, guardThis->m_wmiProviderModel->rowCount());

                for (const WmiProviderEntry& entry : guardThis->m_wmiProviders)
                {
                    QList<QStandardItem*> rowItems;
                    rowItems << new QStandardItem(entry.providerName)
                        << new QStandardItem(entry.nameSpaceText)
                        << new QStandardItem(entry.clsidText)
                        << new QStandardItem(QString::number(entry.eventClassCount))
                        << new QStandardItem(ks::i18n::sourceText(entry.subscribable
                            ? QStringLiteral("可订阅")
                            : QStringLiteral("受限")));
                    guardThis->m_wmiProviderModel->appendRow(rowItems);
                }

                guardThis->applyWmiProviderFilter();
                guardThis->m_wmiProviderStatusLabel->setText(
                    QStringLiteral("● 已刷新 %1 项").arg(guardThis->m_wmiProviders.size()));
                ks::ui::ApplyStatusRole(guardThis->m_wmiProviderStatusLabel, ks::ui::StatusRole::Success);
                if (guardThis->m_wmiProviderRefreshProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiProviderRefreshProgressPid, "WMI Provider完成", 0, 100.0f);
                    guardThis->m_wmiProviderRefreshProgressPid = 0;
                }

                kLogEvent event;
                info << event
                    << "[MonitorDock] WMI Provider刷新完成, providerCount="
                    << guardThis->m_wmiProviders.size()
                    << eol;
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("monitor-wmi-provider-apply"),
                { guardThis->m_wmiProviderTableView },
                commitProviders))
            {
                return;
            }
            commitProviders();
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::refreshWmiEventClassesAsync()
{
    // 该刷新会先清空表格，再由后台结果整表回填；菜单打开时连启动阶段也延后。
    const QPointer<MonitorDock> deferredGuard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("monitor-wmi-event-class-refresh-start"),
        { m_wmiEventClassTable },
        [deferredGuard]()
        {
            if (!deferredGuard.isNull())
            {
                deferredGuard->refreshWmiEventClassesAsync();
            }
        }))
    {
        return;
    }

    kLogEvent startEvent;
    info << startEvent
        << "[MonitorDock] 开始异步刷新WMI事件类。"
        << eol;

    m_wmiEventClassTable->setRowCount(0);

    // 页内进度行：表格已清空，进度行把“正在读取”与“结果为空”区分开；放在顶部配置区之后。
    // 枚举事件类是整体阻塞调用，不提供取消。progressRun 用于丢弃迟到的旧轮次收尾。
    const quint64 progressRun = beginMonitorPageProgress(
        m_wmiPage,
        QStringLiteral("wmi_class_progress"),
        m_wmiTopConfigPanel,
        QStringLiteral("wmi_class"),
        QStringLiteral("正在读取 WMI 事件类"),
        0);
    // finishOnFailure：COM 初始化或连接失败时回到界面线程收起进度行（失败原因已写入日志）。
    const auto finishOnFailure = [progressRun](const QPointer<MonitorDock>& owner)
    {
        QMetaObject::invokeMethod(qApp, [owner, progressRun]() {
            if (owner != nullptr)
            {
                finishMonitorPageProgress(owner->m_wmiPage, QStringLiteral("wmi_class_progress"), progressRun);
            }
        }, Qt::QueuedConnection);
    };

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, progressRun, finishOnFailure]() {
        std::vector<QString> classes;
        QString errorText;

        if (!initCom(&errorText))
        {
            kLogEvent event;
            err << event
                << "[MonitorDock] WMI事件类刷新失败：COM初始化失败, error="
                << errorText.toStdString()
                << eol;
            finishOnFailure(guardThis);
            return;
        }

        CComPtr<IWbemServices> service;
        if (!connectWmi(&service, &errorText) || service == nullptr)
        {
            ::CoUninitialize();
            kLogEvent event;
            err << event
                << "[MonitorDock] WMI事件类刷新失败：连接失败, error="
                << errorText.toStdString()
                << eol;
            finishOnFailure(guardThis);
            return;
        }

        CComPtr<IEnumWbemClassObject> classEnum;
        const HRESULT enumResult = service->CreateClassEnum(
            _bstr_t(L"__Event"),
            WBEM_FLAG_DEEP | WBEM_FLAG_FORWARD_ONLY,
            nullptr,
            &classEnum);

        if (SUCCEEDED(enumResult) && classEnum != nullptr)
        {
            while (true)
            {
                CComPtr<IWbemClassObject> item;
                ULONG count = 0;
                const HRESULT nextResult = classEnum->Next(100, 1, &item, &count);
                if (FAILED(nextResult) || count == 0 || item == nullptr)
                {
                    break;
                }

                VARIANT classValue;
                ::VariantInit(&classValue);
                item->Get(L"__CLASS", 0, &classValue, nullptr, nullptr);
                const QString classText = variantToText(classValue).trimmed();
                ::VariantClear(&classValue);

                if (!classText.isEmpty())
                {
                    classes.push_back(classText);
                }
            }
        }

        std::sort(classes.begin(), classes.end(), [](const QString& a, const QString& b) {
            return QString::compare(a, b, Qt::CaseInsensitive) < 0;
        });
        classes.erase(
            std::unique(classes.begin(), classes.end(), [](const QString& a, const QString& b) {
                return QString::compare(a, b, Qt::CaseInsensitive) == 0;
            }),
            classes.end());

        ::CoUninitialize();

        QMetaObject::invokeMethod(qApp, [guardThis, classes, progressRun]() {
            const auto commitClasses = [guardThis, classes, progressRun]()
            {
                if (guardThis == nullptr)
                {
                    return;
                }

                // 事件类写入表格（菜单打开时会延后到这里）：进度行收起。
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_class_progress"), progressRun);
                guardThis->m_wmiEventClassTable->setRowCount(static_cast<int>(classes.size()));
                for (int row = 0; row < static_cast<int>(classes.size()); ++row)
                {
                    const QString className = classes[static_cast<std::size_t>(row)];

                    QTableWidgetItem* checkItem = new QTableWidgetItem();
                    checkItem->setFlags(checkItem->flags() | Qt::ItemIsUserCheckable);
                    checkItem->setCheckState(className.startsWith(QStringLiteral("Win32_"), Qt::CaseInsensitive)
                        ? Qt::Checked
                        : Qt::Unchecked);

                    guardThis->m_wmiEventClassTable->setItem(row, 0, checkItem);
                    guardThis->m_wmiEventClassTable->setItem(row, 1, new QTableWidgetItem(className));
                    guardThis->m_wmiEventClassTable->setItem(
                        row,
                        2,
                        new QTableWidgetItem(className.startsWith(
                            QStringLiteral("Win32_"), Qt::CaseInsensitive)
                            ? QStringLiteral("Win32")
                            : ks::i18n::sourceText(QStringLiteral("其他"))));
                }
                // 事件类刷新后重新计算折叠页目标高度，确保“WMI订阅”页不会因为行数变化撑爆折叠栏。
                guardThis->updateWmiSubscribePanelCompactLayout();

                kLogEvent event;
                info << event
                    << "[MonitorDock] WMI事件类刷新完成, classCount="
                    << classes.size()
                    << eol;
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("monitor-wmi-event-class-apply"),
                { guardThis->m_wmiEventClassTable },
                commitClasses))
            {
                return;
            }
            commitClasses();
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::applyWmiProviderFilter()
{
    const QString keyword = m_wmiProviderFilterEdit->text().trimmed();
    m_wmiProviderProxyModel->setFilterFixedString(keyword);

    kLogEvent event;
    dbg << event
        << "[MonitorDock] 应用WMI Provider过滤, keyword="
        << keyword.toStdString()
        << eol;
}

void MonitorDock::applyWmiEventFilter()
{
    if (!m_wmiEventTable) return;
    // createdProjection：本次调用是否首次创建筛选对象，用于只登记一次进度行。
    const bool createdProjection = m_wmiFilterProjection == nullptr;
    if (!m_wmiFilterProjection)
        m_wmiFilterProjection = new ks::monitor::EventFilterProjection(m_wmiEventTable,
            [this](int row) {
                ks::monitor::EventFilterRow values;
                for (int column = 0; column < 5; ++column)
                    values.fields.append(m_wmiEventTable->item(row, column) ? m_wmiEventTable->item(row, column)->text() : QString());
                values.exportCells = values.fields;
                return values;
            },
            [this](int visible, int total, bool pending) {
                if (m_wmiEventFilterStatusLabel) m_wmiEventFilterStatusLabel->setText(QStringLiteral("可见: %1 / %2").arg(visible).arg(total));
                updateWmiExportAction();
                if (!pending && m_wmiEventTable->isVisible()
                    && m_wmiEventKeepBottomCheck && m_wmiEventKeepBottomCheck->isChecked())
                {
                    const QPointer<MonitorDock> guard(this);
                    const auto followLatest = [guard]() {
                        if (guard && guard->m_wmiEventTable && guard->m_wmiEventTable->isVisible()
                            && guard->m_wmiEventKeepBottomCheck && guard->m_wmiEventKeepBottomCheck->isChecked()
                            && guard->m_wmiFilterProjection && !guard->m_wmiFilterProjection->isPending())
                            guard->m_wmiEventTable->scrollToBottom();
                    };
                    if (!ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                        QStringLiteral("monitor-wmi-follow-bottom"), { m_wmiEventTable }, followLatest))
                        followLatest();
                }
            });
    // 筛选进度行：只在刚创建筛选对象时登记一次，插在 WMI 结果筛选栏整体之后、结果表之上。
    if (createdProjection && m_wmiFilterProjection && m_wmiEventFilterStatusLabel)
    {
        // filterBar：筛选状态文字所在的、直接属于 WMI 页的筛选栏控件，避免插进筛选栏内部。
        QWidget* const filterBar = pageRowWidget(m_wmiPage, m_wmiEventFilterStatusLabel);
        if (filterBar != nullptr)
        {
            m_wmiFilterProjection->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
                m_wmiPage, QStringLiteral("wmi_filter_progress"), filterBar));
        }
    }
    ks::monitor::EventFilterSpec spec;
    spec.patterns = {m_wmiEventGlobalFilterEdit ? m_wmiEventGlobalFilterEdit->text().trimmed() : QString(),
        m_wmiEventProviderFilterEdit ? m_wmiEventProviderFilterEdit->text().trimmed() : QString(),
        m_wmiEventClassFilterEdit ? m_wmiEventClassFilterEdit->text().trimmed() : QString(),
        m_wmiEventPidFilterEdit ? m_wmiEventPidFilterEdit->text().trimmed() : QString(),
        m_wmiEventDetailFilterEdit ? m_wmiEventDetailFilterEdit->text().trimmed() : QString()};
    spec.fieldIndexes = {-1, 1, 2, 3, 4};
    spec.regex = m_wmiEventRegexCheck && m_wmiEventRegexCheck->isChecked();
    spec.invert = m_wmiEventInvertCheck && m_wmiEventInvertCheck->isChecked();
    spec.sensitivity = m_wmiEventCaseCheck && m_wmiEventCaseCheck->isChecked() ? Qt::CaseSensitive : Qt::CaseInsensitive;
    m_wmiFilterProjection->setFilter(std::move(spec));
}

void MonitorDock::clearWmiEventFilter()
{
    if (m_wmiEventGlobalFilterEdit != nullptr) m_wmiEventGlobalFilterEdit->clear();
    if (m_wmiEventProviderFilterEdit != nullptr) m_wmiEventProviderFilterEdit->clear();
    if (m_wmiEventClassFilterEdit != nullptr) m_wmiEventClassFilterEdit->clear();
    if (m_wmiEventPidFilterEdit != nullptr) m_wmiEventPidFilterEdit->clear();
    if (m_wmiEventDetailFilterEdit != nullptr) m_wmiEventDetailFilterEdit->clear();
    if (m_wmiEventRegexCheck != nullptr) m_wmiEventRegexCheck->setChecked(false);
    if (m_wmiEventCaseCheck != nullptr) m_wmiEventCaseCheck->setChecked(false);
    if (m_wmiEventInvertCheck != nullptr) m_wmiEventInvertCheck->setChecked(false);

    applyWmiEventFilter();

    kLogEvent event;
    info << event
        << "[MonitorDock] 已清空WMI事件筛选条件。"
        << eol;
}

void MonitorDock::startWmiSubscription()
{
    if (m_wmiSubscribeRunning.load())
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] 忽略启动WMI订阅：当前已在运行。"
            << eol;
        return;
    }

    // 上一轮线程即使已经自然退出，std::thread 仍必须先 join；否则覆盖
    // unique_ptr 会析构一个 joinable thread 并触发 std::terminate。
    if (m_wmiSubscribeThread != nullptr && m_wmiSubscribeThread->joinable())
    {
        m_wmiSubscribeThread->join();
        m_wmiSubscribeThread.reset();
    }

    std::vector<QString> classList;
    for (int row = 0; row < m_wmiEventClassTable->rowCount(); ++row)
    {
        QTableWidgetItem* checkItem = m_wmiEventClassTable->item(row, 0);
        QTableWidgetItem* classItem = m_wmiEventClassTable->item(row, 1);
        if (checkItem != nullptr && classItem != nullptr && checkItem->checkState() == Qt::Checked)
        {
            classList.push_back(classItem->text().trimmed());
        }
    }

    if (classList.empty())
    {
        kLogEvent event;
        warn << event
            << "[MonitorDock] 启动WMI订阅失败：未选择事件类。"
            << eol;
        QMessageBox::information(this, QStringLiteral("WMI订阅"), QStringLiteral("请至少选择一个事件类。"));
        return;
    }

    const QString whereClause = m_wmiWhereEditor->toPlainText().trimmed();

    {
        kLogEvent event;
        info << event
            << "[MonitorDock] 启动WMI订阅, classCount="
            << classList.size()
            << ", whereClause="
            << whereClause.toStdString()
            << eol;
    }

    auto stopSignal = std::make_shared<std::atomic_bool>(false);
    const std::weak_ptr<std::atomic_bool> weakStop(stopSignal);
    auto cleanupLease = ks::ui::AsyncCleanupRegistry::global().acquire([weakStop]() {
        if (const auto stop = weakStop.lock()) stop->store(true);
    });
    if (!cleanupLease) return; // Application exit has closed session admission.
    m_wmiSubscribeStopFlag = std::move(stopSignal);

    m_wmiSubscribeRunning.store(true);
    m_wmiSubscribePaused.store(false);
    m_wmiSubscribeStopFlag->store(false);

    if (m_wmiSubscribeProgressPid == 0)
    {
        m_wmiSubscribeProgressPid = kPro.addReusable(this, "监控", "WMI订阅");
    }
    kPro.set(m_wmiSubscribeProgressPid, "建立WMI订阅", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：只覆盖“初始化 COM → 连接服务 → 逐类建立订阅”的启动过程，订阅建立后收起；
    // 取消等同于停止订阅，后台在逐类订阅之间检查停止标记。progressRun 用于丢弃迟到的旧轮次更新。
    const quint64 progressRun = beginMonitorPageProgress(
        m_wmiPage,
        QStringLiteral("wmi_subscribe_progress"),
        m_wmiTopConfigPanel,
        QStringLiteral("wmi_subscribe"),
        QStringLiteral("正在初始化 WMI 连接"),
        0);
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_wmiPage, QStringLiteral("wmi_subscribe_progress")))
    {
        if (ks::ui::IsInlineProgressRunCurrent(strip, progressRun))
        {
            strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止建立 WMI 订阅")));
            strip->setCancelHandler([this]() {
                stopWmiSubscription();
            });
        }
    }

    m_wmiSubscribeStatusLabel->setText(QStringLiteral("● 订阅中"));
    ks::ui::ApplyStatusRole(m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Info);
    if (m_wmiUiUpdateTimer != nullptr && !m_wmiUiUpdateTimer->isActive())
    {
        m_wmiUiUpdateTimer->start();
    }
    {
        std::lock_guard<std::mutex> lock(m_wmiPendingMutex);
        m_wmiMirrorSkippedRows.fetch_add(m_wmiPendingRows.size());
        m_wmiPendingRows.clear();
        m_wmiArchivePath.clear();
        m_wmiArchiveError.clear();
    }
    const quint64 generation = ++m_wmiCaptureGeneration;
    auto archive = std::make_shared<ks::monitor::WmiEventArchive>();
    m_wmiEventArchive = archive;
    m_wmiEventArchives.push_back(archive);
    m_wmiProgressPosted.store(false);

    QPointer<MonitorDock> guardThis(this);
    m_wmiSubscribeThread = std::make_unique<std::thread>([guardThis, classList, whereClause, generation, archive, cleanupLease, progressRun]() {
        struct ArchiveSeal final
        {
            std::shared_ptr<ks::monitor::WmiEventArchive> archive;
            ~ArchiveSeal() { archive->finish(); }
        } seal{archive};
        QString errorText;
        if (!initCom(&errorText))
        {
            QMetaObject::invokeMethod(qApp, [guardThis, errorText, generation, progressRun]() {
                if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun);
                guardThis->m_wmiSubscribeRunning.store(false);
                guardThis->m_wmiSubscribeStatusLabel->setText(QString("● 初始化失败: %1").arg(errorText));
                ks::ui::ApplyStatusRole(guardThis->m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Error);
                if (guardThis->m_wmiSubscribeProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI订阅失败", 0, 100.0f);
                    guardThis->m_wmiSubscribeProgressPid = 0;
                }
            }, Qt::QueuedConnection);
            return;
        }

        QMetaObject::invokeMethod(qApp, [guardThis, generation, progressRun]() {
            if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
            {
                return;
            }
            kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI COM初始化完成", 0, kProgress::kIndeterminateProgress);
            updateMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun,
                QStringLiteral("正在连接 WMI 服务"), 0, 0);
        }, Qt::QueuedConnection);

        CComPtr<IWbemServices> service;
        if (!connectWmi(&service, &errorText) || service == nullptr)
        {
            ::CoUninitialize();
            QMetaObject::invokeMethod(qApp, [guardThis, errorText, generation, progressRun]() {
                if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun);
                guardThis->m_wmiSubscribeRunning.store(false);
                guardThis->m_wmiSubscribeStatusLabel->setText(QString("● 连接失败: %1").arg(errorText));
                ks::ui::ApplyStatusRole(guardThis->m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Error);
                if (guardThis->m_wmiSubscribeProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI连接失败", 0, 100.0f);
                    guardThis->m_wmiSubscribeProgressPid = 0;
                }
            }, Qt::QueuedConnection);
            return;
        }

        QMetaObject::invokeMethod(qApp, [guardThis, generation]() {
            if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
            {
                return;
            }
            kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI服务连接成功", 0, kProgress::kIndeterminateProgress);
        }, Qt::QueuedConnection);

        struct ClassEnum
        {
            QString className;
            CComPtr<IEnumWbemClassObject> enumerator;
        };

        std::vector<ClassEnum> enums;
        for (std::size_t classIndex = 0; classIndex < classList.size(); ++classIndex)
        {
            const QString className = classList[classIndex];
            if (guardThis == nullptr || guardThis->m_wmiSubscribeStopFlag->load())
            {
                break;
            }

            // doneClasses/totalClasses：已处理与待订阅的事件类数量，页内进度行显示真实计数；
            // 全局任务卡片只显示当前类名，不再换算成固定区间的百分比。
            const qint64 doneClasses = static_cast<qint64>(classIndex);
            const qint64 totalClasses = static_cast<qint64>(classList.size());
            QMetaObject::invokeMethod(qApp, [guardThis, className, generation, progressRun, doneClasses, totalClasses]() {
                if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
                {
                    return;
                }
                kPro.set(
                    guardThis->m_wmiSubscribeProgressPid,
                    QString("建立订阅: %1").arg(className).toStdString(),
                    0,
                    kProgress::kIndeterminateProgress);
                updateMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun,
                    QStringLiteral("正在建立事件订阅"), doneClasses, totalClasses);
            }, Qt::QueuedConnection);

            QString query = QStringLiteral("SELECT * FROM %1").arg(className);
            if (!whereClause.isEmpty())
            {
                query += QStringLiteral(" WHERE ") + whereClause;
            }

            CComPtr<IEnumWbemClassObject> enumerator;
            const HRESULT subResult = service->ExecNotificationQuery(
                bstr_t("WQL"),
                bstr_t(query.toStdWString().c_str()),
                WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY,
                nullptr,
                &enumerator);

            if (SUCCEEDED(subResult) && enumerator != nullptr)
            {
                enums.push_back(ClassEnum{ className, enumerator });
            }
            else
            {
                kLogEvent event;
                warn << event
                    << "[MonitorDock] WMI订阅类创建失败, className="
                    << className.toStdString()
                    << ", query="
                    << query.toStdString()
                    << ", hr="
                    << static_cast<unsigned long>(subResult)
                    << eol;
            }
        }

        if (enums.empty())
        {
            ::CoUninitialize();
            QMetaObject::invokeMethod(qApp, [guardThis, generation, progressRun]() {
                if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun);
                guardThis->m_wmiSubscribeRunning.store(false);
                guardThis->m_wmiSubscribeStatusLabel->setText(QStringLiteral("● 未建立任何有效订阅"));
                ks::ui::ApplyStatusRole(guardThis->m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Error);
                if (guardThis->m_wmiSubscribeProgressPid != 0)
                {
                    kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI订阅失败(无有效类)", 0, 100.0f);
                    guardThis->m_wmiSubscribeProgressPid = 0;
                }
            }, Qt::QueuedConnection);
            return;
        }

        QMetaObject::invokeMethod(qApp, [guardThis, generation, progressRun]() {
            if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
            {
                return;
            }
            kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI订阅已建立", 0, kProgress::kIndeterminateProgress);
            // 订阅已建立、开始接收事件：启动进度行收起，持续接收不再占用进度行。
            finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun);
        }, Qt::QueuedConnection);

        std::size_t eventCount = 0;
        while (guardThis != nullptr && !guardThis->m_wmiSubscribeStopFlag->load())
        {
            if (guardThis->m_wmiSubscribePaused.load())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(120));
                continue;
            }

            bool hasEvent = false;
            for (ClassEnum& classEnum : enums)
            {
                if (guardThis == nullptr || guardThis->m_wmiSubscribeStopFlag->load())
                {
                    break;
                }

                CComPtr<IWbemClassObject> eventObject;
                ULONG count = 0;
                const HRESULT nextResult = classEnum.enumerator->Next(100, 1, &eventObject, &count);
                if (FAILED(nextResult) || count == 0 || eventObject == nullptr)
                {
                    continue;
                }

                hasEvent = true;
                ++eventCount;

                QString pidText = QStringLiteral("-");
                ks::ui::FieldDocument detailDocument;
                detailDocument.section(QStringLiteral("Properties"));

                VARIANT targetValue;
                ::VariantInit(&targetValue);
                if (SUCCEEDED(eventObject->Get(L"TargetInstance", 0, &targetValue, nullptr, nullptr))
                    && targetValue.vt == VT_UNKNOWN
                    && targetValue.punkVal != nullptr)
                {
                    CComPtr<IWbemClassObject> targetObject;
                    targetValue.punkVal->QueryInterface(IID_IWbemClassObject, reinterpret_cast<void**>(&targetObject));
                    if (targetObject != nullptr)
                    {
                        VARIANT processIdValue;
                        VARIANT nameValue;
                        ::VariantInit(&processIdValue);
                        ::VariantInit(&nameValue);
                        targetObject->Get(L"ProcessId", 0, &processIdValue, nullptr, nullptr);
                        targetObject->Get(L"Name", 0, &nameValue, nullptr, nullptr);

                        const QString pidPart = variantToText(processIdValue);
                        const QString namePart = variantToText(nameValue);
                        if (!pidPart.isEmpty() || !namePart.isEmpty())
                        {
                            pidText = QStringLiteral("%1 / %2").arg(pidPart, namePart);
                        }

                        ::VariantClear(&processIdValue);
                        ::VariantClear(&nameValue);
                    }
                }
                ::VariantClear(&targetValue);

                eventObject->BeginEnumeration(0);
                int propertyCount = 0;
                while (propertyCount < 8)
                {
                    BSTR propertyName = nullptr;
                    VARIANT propertyValue;
                    CIMTYPE typeValue = 0;
                    LONG flavor = 0;
                    ::VariantInit(&propertyValue);

                    const HRESULT nextProperty = eventObject->Next(0, &propertyName, &propertyValue, &typeValue, &flavor);
                    if (nextProperty == WBEM_S_NO_MORE_DATA)
                    {
                        ::VariantClear(&propertyValue);
                        break;
                    }

                    if (SUCCEEDED(nextProperty) && propertyName != nullptr)
                    {
                        ks::ui::FieldNode property;
                        property.name = QString::fromWCharArray(propertyName);
                        property.value = variantToText(propertyValue);
                        property.translateName = false;
                        detailDocument.nodes.last().children.push_back(std::move(property));
                        ++propertyCount;
                    }

                    if (propertyName != nullptr)
                    {
                        ::SysFreeString(propertyName);
                    }
                    ::VariantClear(&propertyValue);
                }
                eventObject->EndEnumeration();

                if (propertyCount == 0) detailDocument.note(QStringLiteral("<无详情>"));

                if (guardThis != nullptr)
                {
                    // 高频事件先入队，交由 UI 节流器批量刷新，避免每条事件都触发表格重排。
                    guardThis->enqueueWmiEventRow(classEnum.className, classEnum.className, pidText, detailDocument);
                }
            }

            if (!hasEvent)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
            }

            if (guardThis != nullptr && eventCount % 20 == 0)
            {
                const float progressValue = 45.0f + static_cast<float>(std::min<std::size_t>(eventCount, 200)) * 0.25f;
                guardThis->m_wmiLatestProgress.store(std::min(progressValue, 95.0f));
                if (!guardThis->m_wmiProgressPosted.exchange(true))
                    QMetaObject::invokeMethod(qApp, [guardThis, generation]() {
                        if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation) return;
                        guardThis->m_wmiProgressPosted.store(false);
                        // 持续接收没有终点，卡片显示忙碌状态，不再用事件数换算假百分比。
                        kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI事件接收中", 0, kProgress::kIndeterminateProgress);
                    }, Qt::QueuedConnection);
            }
        }

        QString finalArchiveError;
        archive->finish(&finalArchiveError);
        if (!finalArchiveError.isEmpty() && guardThis != nullptr)
        {
            std::lock_guard<std::mutex> lock(guardThis->m_wmiPendingMutex);
            guardThis->m_wmiArchiveError = finalArchiveError;
        }
        ::CoUninitialize();

        QMetaObject::invokeMethod(qApp, [guardThis, generation, progressRun]() {
            if (guardThis == nullptr || guardThis->m_wmiCaptureGeneration.load() != generation)
            {
                return;
            }
            // 订阅线程已退出：若启动进度行仍在（例如启动途中被停止），一并收起。
            finishMonitorPageProgress(guardThis->m_wmiPage, QStringLiteral("wmi_subscribe_progress"), progressRun);
            guardThis->m_wmiSubscribeRunning.store(false);
            // Keep the timer alive until every accepted mirror row has drained.
            guardThis->flushWmiPendingRows();
            guardThis->m_wmiSubscribePaused.store(false);
            QString archiveError;
            { const std::lock_guard<std::mutex> lock(guardThis->m_wmiPendingMutex); archiveError = guardThis->m_wmiArchiveError; }
            guardThis->m_wmiSubscribeStatusLabel->setText(archiveError.isEmpty() ? QStringLiteral("● 已停止")
                : ks::i18n::contextText(QStringLiteral("monitor.wmi.archive_failed"), QStringLiteral("● 归档失败: %1")).arg(archiveError));
            ks::ui::ApplyStatusRole(guardThis->m_wmiSubscribeStatusLabel,
                archiveError.isEmpty() ? ks::ui::StatusRole::Idle : ks::ui::StatusRole::Error);
            if (guardThis->m_wmiSubscribeProgressPid != 0)
            {
                kPro.set(guardThis->m_wmiSubscribeProgressPid, "WMI订阅结束", 0, 100.0f);
                guardThis->m_wmiSubscribeProgressPid = 0;
            }

            kLogEvent event;
            info << event
                << "[MonitorDock] WMI订阅线程已退出。"
                << eol;
        }, Qt::QueuedConnection);
    });
}

void MonitorDock::stopWmiSubscription()
{
    // 用户停止：订阅启动进度行立即收起（之后迟到的阶段更新会因轮次已结束被丢弃）。
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_wmiPage, QStringLiteral("wmi_subscribe_progress")))
    {
        ks::ui::FinishInlineProgressOwner(strip, QStringLiteral("wmi_subscribe"));
    }
    stopWmiSubscriptionInternal(false);
}

void MonitorDock::stopWmiSubscriptionInternal(bool waitForThread)
{
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] 停止WMI订阅请求, waitForThread="
            << (waitForThread ? "true" : "false")
            << eol;
    }

    m_wmiSubscribeStopFlag->store(true);

    if (m_wmiSubscribeStatusLabel != nullptr)
    {
        m_wmiSubscribeStatusLabel->setText(QStringLiteral("● 停止中..."));
        ks::ui::ApplyStatusRole(m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Warning);
    }

    if (m_wmiSubscribeThread == nullptr || !m_wmiSubscribeThread->joinable())
    {
        m_wmiSubscribeThread.reset();
        m_wmiSubscribeRunning.store(false);
        m_wmiSubscribePaused.store(false);
        if (m_wmiUiUpdateTimer != nullptr)
        {
            m_wmiUiUpdateTimer->stop();
        }
        if (m_wmiSubscribeProgressPid != 0)
        {
            kPro.set(m_wmiSubscribeProgressPid, "WMI订阅结束", 0, 100.0f);
            m_wmiSubscribeProgressPid = 0;
        }
        kLogEvent event;
        dbg << event
            << "[MonitorDock] 停止WMI订阅：当前无活动线程。"
            << eol;
        return;
    }

    if (waitForThread)
    {
        // 析构路径：同步等待线程退出，确保对象销毁时无并发访问。
        m_wmiSubscribeThread->join();
        m_wmiSubscribeThread.reset();
        m_wmiSubscribeRunning.store(false);
        m_wmiSubscribePaused.store(false);
        if (m_wmiUiUpdateTimer != nullptr)
        {
            m_wmiUiUpdateTimer->stop();
        }
        if (m_wmiSubscribeProgressPid != 0)
        {
            kPro.set(m_wmiSubscribeProgressPid, "WMI订阅结束", 0, 100.0f);
            m_wmiSubscribeProgressPid = 0;
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] 停止WMI订阅：同步等待线程结束完成。"
            << eol;
        return;
    }

    // 保留 m_wmiSubscribeThread 的所有权，析构函数才能等待 COM/WMI
    // 查询循环真正退出，避免后台线程在 MonitorDock 释放后访问成员。
}

void MonitorDock::setWmiSubscriptionPaused(bool paused)
{
    if (!m_wmiSubscribeRunning.load())
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] 忽略WMI暂停操作：订阅未运行。"
            << eol;
        return;
    }

    m_wmiSubscribePaused.store(paused);
    if (paused)
    {
        m_wmiSubscribeStatusLabel->setText(QStringLiteral("● 已暂停"));
        ks::ui::ApplyStatusRole(m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Warning);
    }
    else
    {
        m_wmiSubscribeStatusLabel->setText(QStringLiteral("● 订阅中"));
        ks::ui::ApplyStatusRole(m_wmiSubscribeStatusLabel, ks::ui::StatusRole::Info);
    }

    kLogEvent event;
    info << event
        << "[MonitorDock] WMI订阅暂停状态变更, paused="
        << (paused ? "true" : "false")
        << eol;
}

void MonitorDock::enqueueWmiEventRow(
    const QString& providerName,
    const QString& className,
    const QString& pidAndName,
    const ks::ui::FieldDocument& document)
{
    // 后台线程仅负责写入待处理队列，避免直接触发表格重绘造成主线程抖动。
    WmiEventSnapshot snapshot;
    snapshot.timestamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
    snapshot.provider = providerName;
    snapshot.className = className;
    snapshot.pidAndName = pidAndName;
    snapshot.document = document;

    snapshot.sequence = m_wmiArchivedRows.load() + 1;
    QString archiveError;
    if (!m_wmiEventArchive || !m_wmiEventArchive->append(snapshot, &archiveError))
    {
        { const std::lock_guard<std::mutex> lock(m_wmiPendingMutex); m_wmiArchiveError = archiveError; }
        m_wmiSubscribeStopFlag->store(true);
        return;
    }
    m_wmiArchivedRows.fetch_add(1);
    const std::lock_guard<std::mutex> lock(m_wmiPendingMutex);
    m_wmiArchivePath = m_wmiEventArchive->path();
    m_wmiPendingRows.push_back(std::move(snapshot));
    while (m_wmiPendingRows.size() > kWmiMirrorCapacity)
    {
        m_wmiPendingRows.pop_front();
        m_wmiMirrorSkippedRows.fetch_add(1);
    }
}

void MonitorDock::flushWmiPendingRows()
{
    if (!m_wmiEventTable || !m_wmiEventTable->isVisible()) return;
    // 先进入菜单提交门，再从共享队列移走事件；latest-wins 仅合并 timeout，
    // 不会覆盖已经取出的 WMI 数据。
    const QPointer<MonitorDock> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("monitor-wmi-event-flush"),
        { m_wmiEventTable },
        [guardThis]()
        {
            if (!guardThis.isNull())
            {
                guardThis->flushWmiPendingRows();
            }
        }))
    {
        return;
    }

    // 主线程批量刷入：每个周期限制条数，防止一次性插入过多行阻塞 UI。
    std::vector<WmiEventSnapshot> rowsToFlush;
    {
        std::lock_guard<std::mutex> lock(m_wmiPendingMutex);
        if (m_wmiPendingRows.empty())
        {
            if (!m_wmiSubscribeRunning.load() && m_wmiUiUpdateTimer) m_wmiUiUpdateTimer->stop();
            return;
        }

        constexpr std::size_t kMaxRowsPerFlush = 240;
        const std::size_t flushCount = std::min<std::size_t>(kMaxRowsPerFlush, m_wmiPendingRows.size());
        rowsToFlush.reserve(flushCount);
        for (std::size_t rowIndex = 0; rowIndex < flushCount; ++rowIndex)
        {
            rowsToFlush.push_back(std::move(m_wmiPendingRows.front()));
            m_wmiPendingRows.pop_front();
        }
    }

    QElapsedTimer budget;
    budget.start();
    std::size_t renderedCount = 0;
    const bool updatesEnabled = m_wmiEventTable->updatesEnabled();
    m_wmiEventTable->setUpdatesEnabled(false);
    for (const WmiEventSnapshot& snapshot : rowsToFlush)
    {
        appendWmiEventRow(snapshot.provider, snapshot.className, snapshot.pidAndName, snapshot.document);
        if (QTableWidgetItem* timestamp = m_wmiEventTable->item(m_wmiEventTable->rowCount() - 1, 0))
        {
            timestamp->setText(snapshot.timestamp);
            timestamp->setToolTip(snapshot.timestamp);
        }
        if (!m_wmiFilterProjection) applyWmiEventFilter();
        m_wmiFilterProjection->trackRow(m_wmiEventTable->rowCount() - 1);
        ++renderedCount;
        if (budget.elapsed() >= 4) break;
    }
    const int removeCount = std::max(0, m_wmiEventTable->rowCount() - 6000);
    if (removeCount > 0) m_wmiEventTable->model()->removeRows(0, removeCount);
    m_wmiEventTable->setUpdatesEnabled(updatesEnabled);
    std::size_t pending = 0;
    QString archivePath;
    {
        const std::lock_guard<std::mutex> lock(m_wmiPendingMutex);
        for (std::size_t i = rowsToFlush.size(); i > renderedCount; --i)
            m_wmiPendingRows.push_front(std::move(rowsToFlush[i - 1]));
        while (m_wmiPendingRows.size() > kWmiMirrorCapacity)
        {
            m_wmiPendingRows.pop_front();
            m_wmiMirrorSkippedRows.fetch_add(1);
        }
        pending = m_wmiPendingRows.size();
        archivePath = m_wmiArchivePath;
    }
    if (m_wmiSubscribeStatusLabel)
        m_wmiSubscribeStatusLabel->setToolTip(ks::i18n::contextText(QStringLiteral("monitor.wmi.archive_stats"),
            QStringLiteral("WMI：归档 %1，显示跳过 %2，待显示 %3"))
            .arg(m_wmiArchivedRows.load()).arg(m_wmiMirrorSkippedRows.load()).arg(pending) + QChar('\n') + archivePath);

    // 每批次刷入完成后统一应用筛选，避免逐行重算造成 UI 抖动。
    applyWmiEventFilter();

    kLogEvent event;
    dbg << event
        << "[MonitorDock] 批量刷新WMI事件到UI, flushCount="
        << rowsToFlush.size()
        << ", tableRowCount="
        << m_wmiEventTable->rowCount()
        << eol;
}

void MonitorDock::appendWmiEventRow(
    const QString& providerName,
    const QString& className,
    const QString& pidAndName,
    const ks::ui::FieldDocument& document)
{
    const int row = m_wmiEventTable->rowCount();
    m_wmiEventTable->insertRow(row);

    const QString ts = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));

    QTableWidgetItem* tsItem = new QTableWidgetItem(ts);
    QTableWidgetItem* providerItem = new QTableWidgetItem(providerName);
    QTableWidgetItem* classItem = new QTableWidgetItem(className);
    QTableWidgetItem* pidItem = new QTableWidgetItem(pidAndName);
    const QString summary = document.toPlainText(true).simplified();
    QTableWidgetItem* detailItem = new QTableWidgetItem(summary);
    detailItem->setData(Qt::UserRole, QVariant::fromValue(document));

    tsItem->setToolTip(ts);
    providerItem->setToolTip(providerName);
    classItem->setToolTip(className);
    pidItem->setToolTip(pidAndName);
    detailItem->setToolTip(summary);

    m_wmiEventTable->setItem(row, 0, tsItem);
    m_wmiEventTable->setItem(row, 1, providerItem);
    m_wmiEventTable->setItem(row, 2, classItem);
    m_wmiEventTable->setItem(row, 3, pidItem);
    m_wmiEventTable->setItem(row, 4, detailItem);


}

void MonitorDock::updateWmiExportAction()
{
    if (!m_wmiExportButton) return;
    const bool preparing = m_wmiTableExport && m_wmiTableExport->isPreparing();
    const bool busy = m_wmiTableExport && m_wmiTableExport->isBusy();
    m_wmiExportButton->setEnabled(preparing || (!busy && m_wmiEventTable && m_wmiEventTable->rowCount() > 0));
    auto& language = ks::i18n::LanguageManager::instance();
    m_wmiExportButton->setText(preparing ? language.text(QStringLiteral("monitor.export.cancel_preparation"), QStringLiteral("取消导出准备"))
        : language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")));
    m_wmiExportButton->setToolTip(language.text(preparing ? QStringLiteral("monitor.export.preparing_hint") : busy ? QStringLiteral("monitor.export.in_progress") : QStringLiteral("monitor.export.ready_hint"),
        preparing ? QStringLiteral("正在准备完整导出；再次点击可取消准备。") : busy ? QStringLiteral("导出进行中") : QStringLiteral("导出当前结果范围")));
}

void MonitorDock::exportWmiRowsToTsv()
{
    const QPointer<MonitorDock> guard(this);
    if (m_wmiTableExport) m_wmiTableExport->reconcile();
    if (!guard) return;
    if (m_wmiTableExport && m_wmiTableExport->isPreparing()) { m_wmiTableExport->cancelPreparation(); return; }
    if (m_wmiTableExport && m_wmiTableExport->isBusy()) return;
    if (!m_wmiEventTable || !m_wmiEventTable->model()) return;
    if (m_wmiEventTable->model()->rowCount() == 0) { QMessageBox::information(this, QStringLiteral("导出WMI结果"), QStringLiteral("当前筛选结果为空，没有可导出的WMI事件。")); return; }
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("导出WMI结果"), QStringLiteral("wmi_events_%1.tsv").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss"))), QStringLiteral("TSV文件 (*.tsv);;文本文件 (*.txt)"));
    if (!guard || path.trimmed().isEmpty() || (m_wmiTableExport && m_wmiTableExport->isBusy())) return;
    try {
    if (!m_wmiTableExport)
    {
        m_wmiTableExport = new ks::monitor::MonitorCanonicalExport(this);
        m_wmiTableExport->setStateChangedCallback([guard]() { if (guard) guard->updateWmiExportAction(); });
        // 导出进度行放在 WMI 顶部配置区之后（导出按钮所在配置区折叠时仍可见）；准备阶段可停止。
        if (m_wmiTopConfigPanel != nullptr)
        {
            m_wmiTableExport->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
                m_wmiPage, QStringLiteral("wmi_export_progress"), m_wmiTopConfigPanel));
        }
    }
    applyWmiEventFilter();
    if (!guard) return;
    ks::monitor::MonitorCachedTableExportSnapshot values;
    values.rows = m_wmiFilterProjection->retainedRowsInDisplayOrder();
    values.businessFilter = m_wmiFilterProjection->currentCompiledFilter();
    values.archiveRevision = m_wmiFilterProjection->retainedRowsRevision();
    values.search = ks::ui::CaptureTableSearchResultFilterSpec(m_wmiEventTable);
    values.language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    values.wmi = true;
    for (int column = 0; column < m_wmiEventTable->columnCount(); ++column) {
        const auto header = m_wmiEventTable->horizontalHeaderItem(column);
        values.headers.push_back(header ? values.language.displayText(header->text()) : QString());
    }
    const auto snapshot = ks::monitor::MakeCanonicalExportSnapshot(std::move(values));
    if (!guard) return;
    const bool started = m_wmiTableExport->start(snapshot, QStringLiteral("monitor/retained-table/MonitorDock"), path, QString(),
        [guard](const ks::monitor::CanonicalExportOutcome& result) {
            if (!guard) return;
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Canceled) return;
            auto& language = ks::i18n::LanguageManager::instance();
            const QString title = language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出"));
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Empty) {
                QMessageBox::information(guard, title, QStringLiteral("当前筛选结果为空，没有可导出的WMI事件。")); return;
            }
            if (result.kind != ks::monitor::CanonicalExportOutcomeKind::FileFinished) {
                QMessageBox::warning(guard, title, language.text(QStringLiteral("monitor.export.not_accepted"),
                    QStringLiteral("未开始写入文件，请重试导出。"))); return;
            }
            const auto& receipt = result.receipt;
            if (receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable) {
                QMessageBox::warning(guard, language.text(QStringLiteral("monitor.export.result_unconfirmed_title"), QStringLiteral("导出结果待确认")),
                    language.text(QStringLiteral("monitor.export.result_unconfirmed"), QStringLiteral("导出结果尚未确认，请核对目标文件：%1")).arg(receipt.outputPath)); return;
            }
            if (!receipt.succeeded()) QMessageBox::warning(guard, title,
                language.text(QStringLiteral("monitor.export.write_failed"), QStringLiteral("导出失败：%1")).arg(receipt.nativeError));
            else QMessageBox::information(guard, QStringLiteral("导出WMI"), QStringLiteral("导出完成：%1").arg(receipt.outputPath));
        }, ks::monitor::CanonicalExportFormat::Tsv, true);
    if (!guard) return;
    if (!started) QMessageBox::information(this, ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")),
        ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    } catch (...) {
        if (guard) QMessageBox::warning(guard, ks::i18n::sourceText(QStringLiteral("导出")),
            ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    }
    if (guard) updateWmiExportAction();
}

void MonitorDock::openWmiEventDetailViewerForRow(const int row) const
{
    const auto detailText = buildWmiRowDetailText(m_wmiEventTable, row);
    if (detailText.isEmpty())
    {
        return;
    }

    QString classText;
    if (m_wmiEventTable != nullptr)
    {
        QTableWidgetItem* classItem = m_wmiEventTable->item(row, 2);
        if (classItem != nullptr)
        {
            classText = classItem->text().trimmed();
        }
    }

    monitor_text_viewer::showReadOnlyDocumentWindow(
        const_cast<MonitorDock*>(this),
        QStringLiteral("WMI 返回详情 - %1").arg(classText.isEmpty() ? QStringLiteral("事件") : classText),
        detailText,
        QStringLiteral("monitor://wmi/row-%1.txt").arg(row + 1));
}

void MonitorDock::showWmiEventContextMenu(const QPoint& position)
{
    const QModelIndex index = m_wmiEventTable->indexAt(position);
    if (!index.isValid())
    {
        return;
    }

    const int row = index.row();
    const int col = index.column();

    QMenu menu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* viewDetailAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("查看返回详情"));
    menu.addSeparator();
    QAction* copyDetailAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制返回详情文本"));
    QAction* copyCellAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制单元格"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = menu.addAction(QIcon(":/Icon/log_clipboard.svg"), QStringLiteral("复制整行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    menu.addSeparator();
    QAction* gotoProcessAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("转到进程详细信息"));
    ks::online_scan::addVirusTotalSandboxMenu(
        &menu,
        this,
        [this, row]() -> ks::online_scan::SandboxUploadTarget {
            // 输入：WMI 事件表当前右键行。
            // 处理：从 PID/TID 列解析 PID，并查询该进程 EXE 路径。
            // 返回：VT 上传目标；解析失败时返回 errorText，避免重复弹窗逻辑散落各处。
            QTableWidgetItem* pidItem = m_wmiEventTable != nullptr
                ? m_wmiEventTable->item(row, 3)
                : nullptr;
            std::uint32_t pidValue = 0;
            if (pidItem == nullptr || !ks::online_scan::tryParsePidFromText(pidItem->text(), &pidValue))
            {
                return {
                    QString(),
                    QStringLiteral("WMI 事件"),
                    QStringLiteral("当前 WMI 事件行未解析出有效 PID，无法上传发起进程文件。")
                };
            }

            const QString processPath = QString::fromStdString(ks::process::QueryProcessPathByPid(pidValue)).trimmed();
            if (processPath.isEmpty())
            {
                return {
                    QString(),
                    QStringLiteral("WMI 事件 PID=%1").arg(pidValue),
                    QStringLiteral("无法解析 PID=%1 的进程镜像路径。进程可能已退出，或当前权限不足。").arg(pidValue)
                };
            }

            return {
                processPath,
                QStringLiteral("WMI 事件 PID=%1").arg(pidValue),
                QString()
            };
        });

    QAction* action = menu.exec(m_wmiEventTable->viewport()->mapToGlobal(position));
    if (action == nullptr)
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] WMI事件右键菜单取消。"
            << eol;
        return;
    }

    if (action == viewDetailAction)
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] WMI事件右键操作：查看返回详情, row="
            << row
            << eol;
        openWmiEventDetailViewerForRow(row);
        return;
    }

    if (action == copyDetailAction)
    {
        const auto detailText = buildWmiRowDetailText(m_wmiEventTable, row);
        QApplication::clipboard()->setText(detailText.toPlainText());
        kLogEvent event;
        dbg << event
            << "[MonitorDock] WMI事件右键操作：复制返回详情文本, row="
            << row
            << eol;
        return;
    }

    if (action == copyCellAction)
    {
        QTableWidgetItem* item = m_wmiEventTable->item(row, col);
        if (item != nullptr)
        {
            QApplication::clipboard()->setText(item->text());
        }
        kLogEvent event;
        dbg << event
            << "[MonitorDock] WMI事件右键操作：复制单元格, row="
            << row
            << ", col="
            << col
            << eol;
        return;
    }

    if (action == copyRowAction)
    {
        QStringList values;
        for (int i = 0; i < m_wmiEventTable->columnCount(); ++i)
        {
            QTableWidgetItem* item = m_wmiEventTable->item(row, i);
            values << (item != nullptr ? item->text() : QString());
        }
        QApplication::clipboard()->setText(values.join('\t'));
        kLogEvent event;
        dbg << event
            << "[MonitorDock] WMI事件右键操作：复制整行, row="
            << row
            << eol;
        return;
    }

    if (action == gotoProcessAction)
    {
        QTableWidgetItem* pidItem = m_wmiEventTable->item(row, 3);
        if (pidItem == nullptr)
        {
            return;
        }

        std::uint32_t pid = 0;
        if (!parsePid(pidItem->text(), pid))
        {
            kLogEvent event;
            warn << event
                << "[MonitorDock] WMI事件右键操作失败：PID解析失败, text="
                << pidItem->text().toStdString()
                << eol;
            QMessageBox::information(this, QStringLiteral("WMI事件"), QStringLiteral("未解析到有效PID。"));
            return;
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] WMI事件右键操作：转到进程详情, pid="
            << pid
            << eol;
        openProcessDetail(this, pid);
    }
}

void MonitorDock::applyEtwSystemProviderSearchFilter()
{
    if (m_etwSystemProviderSearchEdit == nullptr || m_etwProviderList == nullptr)
    {
        return;
    }

    const QString searchText = m_etwSystemProviderSearchEdit->text().trimmed();
    for (int row = 0; row < m_etwProviderList->count(); ++row)
    {
        QListWidgetItem* item = m_etwProviderList->item(row);
        if (item == nullptr)
        {
            continue;
        }

        const bool visible = searchText.isEmpty()
            || item->text().contains(searchText, Qt::CaseInsensitive);
        item->setHidden(!visible);
    }
}

void MonitorDock::refreshEtwProvidersAsync()
{
    kLogEvent startEvent;
    info << startEvent
        << "[MonitorDock] 开始异步刷新ETW Provider。"
        << eol;

    m_etwProviderStatusLabel->setText(QStringLiteral("● 刷新中..."));
    ks::ui::ApplyStatusRole(m_etwProviderStatusLabel, ks::ui::StatusRole::Info);

    if (m_etwCaptureProgressPid == 0)
    {
        m_etwCaptureProgressPid = kPro.addReusable(this, "监控", "刷新ETW Provider");
    }
    kPro.set(m_etwCaptureProgressPid, "调用TdhEnumerateProviders", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：放在 ETW 配置折叠区之后（折叠时仍可见），首次进入与手动刷新都会显示；
    // 系统枚举是整体调用，不提供取消。progressRun 用于丢弃迟到的旧轮次收尾。
    const quint64 progressRun = beginMonitorPageProgress(
        m_etwPage,
        QStringLiteral("etw_provider_progress"),
        m_etwCollapseHostWidget,
        QStringLiteral("etw_provider"),
        QStringLiteral("正在枚举 ETW Provider"),
        0);

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, progressRun]() {
        std::vector<EtwProviderEntry> providers;

        ULONG bufferSize = 0;
        ULONG status = ::TdhEnumerateProviders(nullptr, &bufferSize);
        if (status == ERROR_INSUFFICIENT_BUFFER && bufferSize > 0)
        {
            std::vector<unsigned char> buffer(bufferSize, 0);
            auto* info = reinterpret_cast<PROVIDER_ENUMERATION_INFO*>(buffer.data());
            status = ::TdhEnumerateProviders(info, &bufferSize);
            if (status == ERROR_SUCCESS && info != nullptr)
            {
                providers.reserve(info->NumberOfProviders);
                for (ULONG i = 0; i < info->NumberOfProviders; ++i)
                {
                    const TRACE_PROVIDER_INFO& item = info->TraceProviderInfoArray[i];
                    const wchar_t* namePtr = reinterpret_cast<const wchar_t*>(buffer.data() + item.ProviderNameOffset);

                    EtwProviderEntry entry;
                    entry.providerName = namePtr != nullptr ? QString::fromWCharArray(namePtr) : QStringLiteral("<Unknown>");
                    entry.providerGuidText = guidToText(item.ProviderGuid);
                    providers.push_back(entry);
                }
            }
        }

        QMetaObject::invokeMethod(qApp, [guardThis, providers, status, progressRun]() {
            if (guardThis == nullptr)
            {
                return;
            }

            // 枚举结果已回到界面线程：进度行收起，列表随后同步填充。
            finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_provider_progress"), progressRun);
            guardThis->m_etwProviders = providers;
            guardThis->m_etwProviderList->clear();

            for (const EtwProviderEntry& entry : guardThis->m_etwProviders)
            {
                QListWidgetItem* item = new QListWidgetItem(
                    QStringLiteral("%1 (%2)").arg(entry.providerName, entry.providerGuidText),
                    guardThis->m_etwProviderList);
                item->setData(Qt::UserRole, entry.providerName);
                item->setData(Qt::UserRole + 1, entry.providerGuidText);
                item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                item->setCheckState(Qt::Unchecked);
            }
            guardThis->applyEtwSystemProviderSearchFilter();

            if (status == ERROR_SUCCESS)
            {
                guardThis->m_etwProviderStatusLabel->setText(
                    QStringLiteral("● 已刷新 %1 项").arg(guardThis->m_etwProviders.size()));
                ks::ui::ApplyStatusRole(guardThis->m_etwProviderStatusLabel, ks::ui::StatusRole::Success);
                kPro.set(guardThis->m_etwCaptureProgressPid, "ETW Provider完成", 0, 100.0f);

                kLogEvent event;
                info << event
                    << "[MonitorDock] ETW Provider刷新完成, providerCount="
                    << guardThis->m_etwProviders.size()
                    << eol;
            }
            else
            {
                guardThis->m_etwProviderStatusLabel->setText(QStringLiteral("● 刷新失败:%1").arg(status));
                ks::ui::ApplyStatusRole(guardThis->m_etwProviderStatusLabel, ks::ui::StatusRole::Error);
                kPro.set(guardThis->m_etwCaptureProgressPid, "ETW Provider失败", 0, 100.0f);

                kLogEvent event;
                err << event
                    << "[MonitorDock] ETW Provider刷新失败, status="
                    << status
                    << eol;
            }

            guardThis->updateEtwCollapseHeight();
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::refreshEtwSessionsAsync()
{
    const std::uint64_t requestTicket = m_etwSessionRefreshTicket.fetch_add(
        1,
        std::memory_order_relaxed) + 1;

    if (m_etwSessionStatusLabel != nullptr)
    {
        m_etwSessionStatusLabel->setText(QStringLiteral("● 刷新中..."));
        ks::ui::ApplyStatusRole(m_etwSessionStatusLabel, ks::ui::StatusRole::Info);
    }
    if (m_etwSessionStopButton != nullptr)
    {
        m_etwSessionStopButton->setEnabled(false);
    }

    if (m_etwSessionRefreshProgressPid == 0)
    {
        m_etwSessionRefreshProgressPid = kPro.addReusable(this, "监控", "刷新ETW会话");
    }
    kPro.set(m_etwSessionRefreshProgressPid, "枚举系统活动 ETW 会话", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：与“结束会话 / 刷新缓冲区”共用同一条会话进度行，按轮次号区分；
    // 单次 QueryAllTraces 调用不提供取消。
    const quint64 progressRun = beginMonitorPageProgress(
        m_etwPage,
        QStringLiteral("etw_session_progress"),
        m_etwCollapseHostWidget,
        QStringLiteral("etw_session_refresh"),
        QStringLiteral("正在枚举 ETW 会话"),
        0);

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, requestTicket, progressRun]() {
        std::vector<EtwSessionEntry> sessionList;
        constexpr ULONG querySessionCapacity = 128;
        constexpr ULONG traceNameChars = 1024;
        constexpr ULONG logFileChars = 1024;
        constexpr ULONG propertyBufferSize =
            sizeof(EVENT_TRACE_PROPERTIES)
            + (traceNameChars + logFileChars) * sizeof(wchar_t);

        std::vector<std::vector<unsigned char>> propertyBufferList(
            querySessionCapacity,
            std::vector<unsigned char>(propertyBufferSize, 0));
        std::vector<EVENT_TRACE_PROPERTIES*> propertyPointerList(querySessionCapacity, nullptr);

        for (ULONG indexValue = 0; indexValue < querySessionCapacity; ++indexValue)
        {
            auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBufferList[indexValue].data());
            properties->Wnode.BufferSize = propertyBufferSize;
            properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            properties->LogFileNameOffset =
                sizeof(EVENT_TRACE_PROPERTIES) + traceNameChars * sizeof(wchar_t);
            propertyPointerList[indexValue] = properties;
        }

        ULONG sessionCount = querySessionCapacity;
        const ULONG queryStatus = ::QueryAllTracesW(
            propertyPointerList.data(),
            querySessionCapacity,
            &sessionCount);
        if (queryStatus == ERROR_SUCCESS || queryStatus == ERROR_MORE_DATA)
        {
            sessionList.reserve(sessionCount);
            for (ULONG indexValue = 0; indexValue < sessionCount && indexValue < querySessionCapacity; ++indexValue)
            {
                const EVENT_TRACE_PROPERTIES* properties = propertyPointerList[indexValue];
                if (properties == nullptr || properties->LoggerNameOffset == 0)
                {
                    continue;
                }

                const wchar_t* loggerNamePointer = reinterpret_cast<const wchar_t*>(
                    propertyBufferList[indexValue].data() + properties->LoggerNameOffset);
                const QString sessionNameText = QString::fromWCharArray(loggerNamePointer).trimmed();
                if (sessionNameText.isEmpty())
                {
                    continue;
                }

                const wchar_t* logFileNamePointer = properties->LogFileNameOffset == 0
                    ? nullptr
                    : reinterpret_cast<const wchar_t*>(
                        propertyBufferList[indexValue].data() + properties->LogFileNameOffset);
                const QString logFileNameText = logFileNamePointer != nullptr
                    ? QString::fromWCharArray(logFileNamePointer).trimmed()
                    : QString();

                QStringList modeTextList;
                if ((properties->LogFileMode & EVENT_TRACE_REAL_TIME_MODE) != 0)
                {
                    modeTextList << QStringLiteral("实时");
                }
                if ((properties->LogFileMode & EVENT_TRACE_FILE_MODE_SEQUENTIAL) != 0
                    || (properties->LogFileMode & EVENT_TRACE_FILE_MODE_CIRCULAR) != 0
                    || (properties->LogFileMode & EVENT_TRACE_FILE_MODE_APPEND) != 0
                    || !logFileNameText.isEmpty())
                {
                    modeTextList << QStringLiteral("文件");
                }
                if (modeTextList.isEmpty())
                {
                    modeTextList << QStringLiteral("未知");
                }

                EtwSessionEntry entry;
                entry.sessionName = sessionNameText;
                entry.modeText = modeTextList.join(QStringLiteral(" + "));
                entry.bufferText = QStringLiteral("%1KB | %2/%3/%4")
                    .arg(properties->BufferSize)
                    .arg(properties->NumberOfBuffers)
                    .arg(properties->MinimumBuffers)
                    .arg(properties->MaximumBuffers);
                entry.eventsLost = properties->EventsLost;
                entry.logFileMode = properties->LogFileMode;
                entry.sessionGuid = properties->Wnode.Guid;
                entry.logFilePath = logFileNameText;
                sessionList.push_back(std::move(entry));
            }
        }

        QMetaObject::invokeMethod(qApp, [guardThis, requestTicket, sessionList = std::move(sessionList), queryStatus, progressRun]() {
            // 本轮查询已结束：即使结果被更新的请求替代也收起本轮进度行（轮次号保护新一轮不被隐藏）。
            if (guardThis != nullptr)
            {
                finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_session_progress"), progressRun);
            }
            if (guardThis == nullptr ||
                guardThis->m_etwSessionRefreshTicket.load(std::memory_order_relaxed) != requestTicket)
            {
                return;
            }

            const auto commitSessions = [guardThis, requestTicket, sessionList, queryStatus]()
            {
                if (guardThis == nullptr ||
                    guardThis->m_etwSessionRefreshTicket.load(std::memory_order_relaxed) != requestTicket)
                {
                    return;
                }

                guardThis->m_etwSessions = sessionList;
                if (guardThis->m_etwSessionTable != nullptr)
                {
                    guardThis->m_etwSessionTable->clearContents();
                    guardThis->m_etwSessionTable->setRowCount(static_cast<int>(guardThis->m_etwSessions.size()));
                    for (int row = 0; row < static_cast<int>(guardThis->m_etwSessions.size()); ++row)
                    {
                        const EtwSessionEntry& entry = guardThis->m_etwSessions[static_cast<std::size_t>(row)];
                        QTableWidgetItem* nameItem = new QTableWidgetItem(entry.sessionName);
                        nameItem->setToolTip(entry.sessionName);
                        nameItem->setData(Qt::UserRole, entry.logFileMode);
                        guardThis->m_etwSessionTable->setItem(row, 0, nameItem);

                        QTableWidgetItem* modeItem = new QTableWidgetItem(entry.modeText);
                        modeItem->setToolTip(entry.modeText);
                        guardThis->m_etwSessionTable->setItem(row, 1, modeItem);

                        QTableWidgetItem* bufferItem = new QTableWidgetItem(entry.bufferText);
                        bufferItem->setToolTip(entry.bufferText);
                        guardThis->m_etwSessionTable->setItem(row, 2, bufferItem);

                        QTableWidgetItem* lostItem = new QTableWidgetItem(QString::number(entry.eventsLost));
                        lostItem->setToolTip(lostItem->text());
                        guardThis->m_etwSessionTable->setItem(row, 3, lostItem);

                        QTableWidgetItem* logItem = new QTableWidgetItem(entry.logFilePath);
                        logItem->setToolTip(entry.logFilePath);
                        guardThis->m_etwSessionTable->setItem(row, 4, logItem);
                    }
                }

                if (guardThis->m_etwSessionStatusLabel != nullptr)
                {
                    if (queryStatus == ERROR_SUCCESS || queryStatus == ERROR_MORE_DATA)
                    {
                        guardThis->m_etwSessionStatusLabel->setText(
                            QStringLiteral("● 已刷新 %1 项").arg(guardThis->m_etwSessions.size()));
                        ks::ui::ApplyStatusRole(guardThis->m_etwSessionStatusLabel, ks::ui::StatusRole::Success);
                        kPro.set(guardThis->m_etwSessionRefreshProgressPid, "ETW会话刷新完成", 0, 100.0f);
                    }
                    else
                    {
                        guardThis->m_etwSessionStatusLabel->setText(
                            QStringLiteral("● 刷新失败:%1").arg(queryStatus));
                        ks::ui::ApplyStatusRole(guardThis->m_etwSessionStatusLabel, ks::ui::StatusRole::Error);
                        kPro.set(guardThis->m_etwSessionRefreshProgressPid, "ETW会话刷新失败", 0, 100.0f);
                    }
                }

                guardThis->updateEtwCollapseHeight();
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("monitor-etw-session-apply"),
                { guardThis->m_etwSessionTable },
                commitSessions))
            {
                return;
            }
            commitSessions();
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::stopSelectedEtwSessions()
{
    if (m_etwSessionTable == nullptr)
    {
        return;
    }

    std::set<int> selectedRowSet;
    const QList<QTableWidgetItem*> itemList = m_etwSessionTable->selectedItems();
    for (QTableWidgetItem* itemPointer : itemList)
    {
        if (itemPointer != nullptr)
        {
            selectedRowSet.insert(itemPointer->row());
        }
    }

    if (selectedRowSet.empty())
    {
        return;
    }

    QStringList sessionNameList;
    QHash<QString, quint32> sessionModeByName;
    for (const int row : selectedRowSet)
    {
        // 排序后表格行号会变化，控制目标必须从当前可见行的名称单元格读取。
        const QTableWidgetItem* nameItem = m_etwSessionTable->item(row, 0);
        if (nameItem == nullptr)
        {
            continue;
        }
        const QString sessionNameText = nameItem->text().trimmed();
        if (!sessionNameText.isEmpty())
        {
            sessionNameList << sessionNameText;
            sessionModeByName.insert(sessionNameText, nameItem->data(Qt::UserRole).toUInt());
        }
    }
    sessionNameList.removeDuplicates();
    if (sessionNameList.isEmpty())
    {
        return;
    }

    // 结束 ETW 会话会让依赖它的系统组件（事件日志、安全软件、诊断等）停止接收事件，执行前确认。
    QStringList previewNameList = sessionNameList.mid(0, 10);
    QString targetDescription = previewNameList.join(QStringLiteral("、"));
    if (sessionNameList.size() > previewNameList.size())
    {
        targetDescription = ks::i18n::sourceText(QStringLiteral("%1 等共 %2 个会话"))
            .arg(targetDescription)
            .arg(sessionNameList.size());
    }
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("etw-session-stop"),
            ks::i18n::sourceText(QStringLiteral("结束 ETW 会话")),
            targetDescription,
            ks::i18n::sourceText(QStringLiteral(
                "会话结束后，依赖它的程序或系统组件（如事件日志、安全软件、诊断服务）将停止接收这些事件，"
                "直到对应程序或服务重新创建会话。部分系统会话要重启相关服务或重启电脑才会恢复。"))))
    {
        return;
    }

    // 会话名称在活动会话中唯一；按名称从本轮枚举快照补齐 ControlTrace 的 GUID。
    QHash<QString, GUID> sessionGuidByName;
    for (const EtwSessionEntry& entry : m_etwSessions)
    {
        if (sessionNameList.contains(entry.sessionName))
        {
            sessionGuidByName.insert(entry.sessionName, entry.sessionGuid);
        }
    }

    if (m_etwSessionStatusLabel != nullptr)
    {
        m_etwSessionStatusLabel->setText(QStringLiteral("● 正在结束会话..."));
        ks::ui::ApplyStatusRole(m_etwSessionStatusLabel, ks::ui::StatusRole::Warning);
    }
    if (m_etwSessionStopButton != nullptr)
    {
        m_etwSessionStopButton->setEnabled(false);
    }

    if (m_etwSessionRefreshProgressPid == 0)
    {
        m_etwSessionRefreshProgressPid = kPro.addReusable(this, "监控", "结束ETW会话");
    }
    kPro.set(m_etwSessionRefreshProgressPid, "停止选中的 ETW 会话", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：逐个结束会话并显示“已处理/总数”；结束会话不可撤销，不提供取消。
    const quint64 progressRun = beginMonitorPageProgress(
        m_etwPage,
        QStringLiteral("etw_session_progress"),
        m_etwCollapseHostWidget,
        QStringLiteral("etw_session_stop"),
        QStringLiteral("正在结束 ETW 会话"),
        static_cast<qint64>(sessionNameList.size()));

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, sessionNameList, sessionModeByName, sessionGuidByName, progressRun]() {
        int successCount = 0;
        QStringList failureTextList;
        // processedCount/totalCount：已处理与待处理的会话数，每处理一个回投一次计数。
        qint64 processedCount = 0;
        const qint64 totalCount = static_cast<qint64>(sessionNameList.size());

        for (const QString& sessionNameText : sessionNameList)
        {
            QMetaObject::invokeMethod(qApp, [guardThis, progressRun, processedCount, totalCount]() {
                if (guardThis != nullptr)
                {
                    updateMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_session_progress"), progressRun,
                        QString(), processedCount, totalCount);
                }
            }, Qt::QueuedConnection);
            ++processedCount;
            const std::wstring sessionNameWide = sessionNameText.toStdWString();
            constexpr std::size_t nameCapacity = 1024;
            constexpr std::size_t fileCapacity = 1024;
            // STOP 也需要足够的输出空间容纳会话名和日志路径。
            std::vector<unsigned char> propertyBuffer(
                sizeof(EVENT_TRACE_PROPERTIES)
                + (nameCapacity + fileCapacity) * sizeof(wchar_t), 0);
            auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
            properties->Wnode.BufferSize = static_cast<ULONG>(propertyBuffer.size());
            properties->Wnode.Guid = sessionGuidByName.value(sessionNameText);
            properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            properties->LogFileNameOffset = static_cast<ULONG>(
                sizeof(EVENT_TRACE_PROPERTIES) + nameCapacity * sizeof(wchar_t));
            properties->LogFileMode = sessionModeByName.value(sessionNameText);
            wchar_t* loggerNamePointer = reinterpret_cast<wchar_t*>(
                propertyBuffer.data() + properties->LoggerNameOffset);
            ::wcscpy_s(loggerNamePointer, nameCapacity, sessionNameWide.c_str());

            const ULONG stopStatus = ::ControlTraceW(0, loggerNamePointer, properties, EVENT_TRACE_CONTROL_STOP);
            if (stopStatus == ERROR_SUCCESS || stopStatus == ERROR_MORE_DATA)
            {
                ++successCount;
            }
            else
            {
                failureTextList << QStringLiteral("%1(%2)").arg(sessionNameText).arg(stopStatus);
            }
        }

        QMetaObject::invokeMethod(qApp, [guardThis, sessionNameList, successCount, failureTextList, progressRun]() {
            if (guardThis == nullptr)
            {
                return;
            }

            // 全部会话处理完毕：收起本轮进度行；随后的会话列表刷新会开始新一轮。
            finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_session_progress"), progressRun);
            if (guardThis->m_etwSessionStatusLabel != nullptr)
            {
                if (failureTextList.isEmpty())
                {
                    guardThis->m_etwSessionStatusLabel->setText(
                        QStringLiteral("● 已结束 %1 项").arg(successCount));
                    ks::ui::ApplyStatusRole(guardThis->m_etwSessionStatusLabel, ks::ui::StatusRole::Success);
                    kPro.set(guardThis->m_etwSessionRefreshProgressPid, "结束ETW会话完成", 0, 100.0f);
                }
                else
                {
                    guardThis->m_etwSessionStatusLabel->setText(
                        QStringLiteral(
                            "● 已结束 %1 项，%2 项失败；详情已写入日志。")
                            .arg(successCount)
                            .arg(failureTextList.size()));
                    ks::ui::ApplyStatusRole(guardThis->m_etwSessionStatusLabel, ks::ui::StatusRole::Warning);
                    kPro.set(guardThis->m_etwSessionRefreshProgressPid, "结束ETW会话部分失败", 0, 100.0f);
                }
            }

            kLogEvent event;
            (failureTextList.isEmpty() ? info : warn) << event
                << "[MonitorDock] ETW会话停止完成, requestedCount="
                << sessionNameList.size()
                << ", successCount="
                << successCount
                << ", failureCount="
                << failureTextList.size()
                << ", failureDetails="
                << (failureTextList.isEmpty()
                    ? "none"
                    : failureTextList
                        .join(QStringLiteral(" | "))
                        .toStdString())
                << eol;

            guardThis->refreshEtwSessionsAsync();
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::showEtwSessionContextMenu(const QPoint& position)
{
    // 右键未选中行时只选择该行；右键已选中行时保留多选，以便批量控制。
    if (m_etwSessionTable == nullptr)
    {
        return;
    }

    const QModelIndex clickedIndex = m_etwSessionTable->indexAt(position);
    if (clickedIndex.isValid() && !m_etwSessionTable->selectionModel()->isRowSelected(clickedIndex.row()))
    {
        m_etwSessionTable->clearSelection();
        m_etwSessionTable->selectRow(clickedIndex.row());
    }

    // copyRowIndex/copyValues 用途：冻结右键行（或当前行）显示内容，避免菜单期间刷新错行。
    const int copyRowIndex = clickedIndex.isValid() ? clickedIndex.row() : m_etwSessionTable->currentRow();
    const bool canCopyRow = copyRowIndex >= 0 && copyRowIndex < m_etwSessionTable->rowCount();
    QStringList copyValues;
    if (canCopyRow)
    {
        copyValues.reserve(m_etwSessionTable->columnCount());
        for (int column = 0; column < m_etwSessionTable->columnCount(); ++column)
        {
            const QTableWidgetItem* item = m_etwSessionTable->item(copyRowIndex, column);
            copyValues << (item != nullptr ? item->text() : QString());
        }
    }

    QMenu menu(m_etwSessionTable);
    // 显式使用不透明主题样式，确保浅色和深色主题的菜单均可读。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* stopAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_terminate.svg")),
        QStringLiteral("结束选中的 ETW 会话"));
    QAction* flushAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
        QStringLiteral("刷新选中会话的缓冲区"));
    menu.addSeparator();
    // copyRowAction 用途：仅复制冻结的 TSV 文本，不触发会话停止或缓冲区刷新。
    QAction* copyRowAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/log_clipboard.svg")),
        ks::i18n::sourceText(QStringLiteral("复制整行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    copyRowAction->setToolTip(ks::i18n::sourceText(QStringLiteral("复制当前行所有列（TSV）")));
    copyRowAction->setEnabled(canCopyRow);
    menu.addSeparator();
    QAction* refreshAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
        QStringLiteral("刷新列表"));
    const bool hasSelection = !m_etwSessionTable->selectedItems().isEmpty();
    stopAction->setEnabled(hasSelection);
    flushAction->setEnabled(hasSelection);

    const QAction* chosenAction = menu.exec(m_etwSessionTable->viewport()->mapToGlobal(position));
    if (chosenAction == stopAction)
    {
        stopSelectedEtwSessions();
    }
    else if (chosenAction == flushAction)
    {
        flushSelectedEtwSessions();
    }
    else if (chosenAction == refreshAction)
    {
        refreshEtwSessionsAsync();
    }
    else if (chosenAction == copyRowAction)
    {
        // clipboardObject 用途：把菜单弹出前捕获的会话行写入通用剪贴板。
        QClipboard* clipboardObject = QApplication::clipboard();
        if (clipboardObject != nullptr)
        {
            clipboardObject->setText(copyValues.join(QLatin1Char('\t')));
        }
    }
}

void MonitorDock::flushSelectedEtwSessions()
{
    // 使用当前表格单元格取会话名和模式，避免排序后用缓存行号控制错误会话。
    if (m_etwSessionTable == nullptr)
    {
        return;
    }

    std::set<int> selectedRowSet;
    for (QTableWidgetItem* selectedItem : m_etwSessionTable->selectedItems())
    {
        if (selectedItem != nullptr)
        {
            selectedRowSet.insert(selectedItem->row());
        }
    }

    std::vector<std::pair<QString, quint32>> selectedSessions;
    QStringList knownNames;
    for (const int row : selectedRowSet)
    {
        const QTableWidgetItem* nameItem = m_etwSessionTable->item(row, 0);
        if (nameItem == nullptr)
        {
            continue;
        }
        const QString sessionName = nameItem->text().trimmed();
        if (!sessionName.isEmpty() && !knownNames.contains(sessionName))
        {
            knownNames << sessionName;
            selectedSessions.emplace_back(sessionName, nameItem->data(Qt::UserRole).toUInt());
        }
    }
    if (selectedSessions.empty())
    {
        return;
    }
    // 右键选择只保存名称与模式；GUID 从同一次枚举的快照按名称补齐。
    QHash<QString, GUID> sessionGuidByName;
    for (const EtwSessionEntry& entry : m_etwSessions)
    {
        if (knownNames.contains(entry.sessionName))
        {
            sessionGuidByName.insert(entry.sessionName, entry.sessionGuid);
        }
    }

    if (m_etwSessionStatusLabel != nullptr)
    {
        m_etwSessionStatusLabel->setText(QStringLiteral("● 正在刷新会话缓冲区..."));
        ks::ui::ApplyStatusRole(m_etwSessionStatusLabel, ks::ui::StatusRole::Info);
    }

    // 页内进度行：逐个刷新所选会话的缓冲区并显示“已处理/总数”；刷新请求发出后无法撤回，不提供取消。
    const quint64 progressRun = beginMonitorPageProgress(
        m_etwPage,
        QStringLiteral("etw_session_progress"),
        m_etwCollapseHostWidget,
        QStringLiteral("etw_session_flush"),
        QStringLiteral("正在刷新会话缓冲区"),
        static_cast<qint64>(selectedSessions.size()));

    QPointer<MonitorDock> guardThis(this);
    std::thread([guardThis, selectedSessions, sessionGuidByName, progressRun]() {
        int successCount = 0;
        QStringList failureTextList;
        // processedCount/totalCount：已处理与待处理的会话数，每处理一个回投一次计数。
        qint64 processedCount = 0;
        const qint64 totalCount = static_cast<qint64>(selectedSessions.size());

        // ControlTrace 的输出结构须预留会话名及日志路径，私有会话还需原始模式。
        for (const auto& session : selectedSessions)
        {
            QMetaObject::invokeMethod(qApp, [guardThis, progressRun, processedCount, totalCount]() {
                if (guardThis != nullptr)
                {
                    updateMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_session_progress"), progressRun,
                        QString(), processedCount, totalCount);
                }
            }, Qt::QueuedConnection);
            ++processedCount;
            const std::wstring sessionNameWide = session.first.toStdWString();
            constexpr std::size_t nameCapacity = 1024;
            constexpr std::size_t fileCapacity = 1024;
            std::vector<unsigned char> propertyBuffer(
                sizeof(EVENT_TRACE_PROPERTIES)
                + (nameCapacity + fileCapacity) * sizeof(wchar_t), 0);
            auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
            properties->Wnode.BufferSize = static_cast<ULONG>(propertyBuffer.size());
            properties->Wnode.Guid = sessionGuidByName.value(session.first);
            properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            properties->LogFileNameOffset = static_cast<ULONG>(
                sizeof(EVENT_TRACE_PROPERTIES) + nameCapacity * sizeof(wchar_t));
            properties->LogFileMode = session.second;
            wchar_t* loggerName = reinterpret_cast<wchar_t*>(
                propertyBuffer.data() + properties->LoggerNameOffset);
            ::wcscpy_s(loggerName, nameCapacity, sessionNameWide.c_str());

            const ULONG flushStatus = ::ControlTraceW(
                0, loggerName, properties, EVENT_TRACE_CONTROL_FLUSH);
            if (flushStatus == ERROR_SUCCESS)
            {
                ++successCount;
            }
            else
            {
                failureTextList << QStringLiteral("%1(%2)").arg(session.first).arg(flushStatus);
            }
        }

        QMetaObject::invokeMethod(qApp,
            [guardThis, selectedSessions, successCount, failureTextList, progressRun]() {
            if (guardThis == nullptr)
            {
                return;
            }

            // 全部会话处理完毕：收起本轮进度行。
            finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_session_progress"), progressRun);

            if (guardThis->m_etwSessionStatusLabel != nullptr)
            {
                guardThis->m_etwSessionStatusLabel->setText(
                    QStringLiteral("● 缓冲区刷新：成功 %1 项，失败 %2 项")
                        .arg(successCount)
                        .arg(failureTextList.size()));
                ks::ui::ApplyStatusRole(
                    guardThis->m_etwSessionStatusLabel,
                    failureTextList.isEmpty()
                        ? ks::ui::StatusRole::Success
                        : ks::ui::StatusRole::Warning);
            }

            kLogEvent event;
            (failureTextList.isEmpty() ? info : warn) << event
                << "[MonitorDock] ETW会话缓冲区刷新完成, requestedCount="
                << selectedSessions.size()
                << ", successCount="
                << successCount
                << ", failureDetails="
                << failureTextList.join(QStringLiteral(" | ")).toStdString()
                << eol;
        }, Qt::QueuedConnection);
    }).detach();
}

bool MonitorDock::beginEtwArchiveBackgroundTask()
{
    std::lock_guard<std::mutex> lock(m_etwArchiveTaskMutex);
    if (m_etwArchiveTaskShutdown)
    {
        return false;
    }
    ++m_etwArchiveBackgroundTaskCount;
    return true;
}

void MonitorDock::endEtwArchiveBackgroundTask()
{
    std::lock_guard<std::mutex> lock(m_etwArchiveTaskMutex);
    if (m_etwArchiveBackgroundTaskCount > 0)
    {
        --m_etwArchiveBackgroundTaskCount;
    }
    if (m_etwArchiveBackgroundTaskCount == 0)
    {
        m_etwArchiveTaskCondition.notify_all();
    }
}

void MonitorDock::cancelAndWaitEtwArchiveBackgroundTasks()
{
    m_etwArchiveFilterTicket.fetch_add(1, std::memory_order_relaxed);
    m_etwArchiveSessionGeneration.fetch_add(1, std::memory_order_relaxed);
    if (m_etwArchiveFilterDebounceTimer != nullptr)
    {
        m_etwArchiveFilterDebounceTimer->stop();
    }

    std::unique_lock<std::mutex> lock(m_etwArchiveTaskMutex);
    m_etwArchiveTaskShutdown = true;
    m_etwArchiveTaskCondition.wait(lock, [this]() {
        return m_etwArchiveBackgroundTaskCount == 0;
    });
}

void MonitorDock::scheduleEtwArchiveFilterRebuild()
{
    const QString archiveDirectory = m_etwArchiveMetadata.snapshot().directory;
    if (archiveDirectory.trimmed().isEmpty())
    {
        applyEtwPostFilterToTable();
        return;
    }

    // 立即取消旧扫描，再防抖启动新扫描。连续拖动时间轴时不会叠加磁盘 I/O。
    m_etwArchiveFilterTicket.fetch_add(1, std::memory_order_relaxed);
    if (m_etwArchiveFilterDebounceTimer != nullptr)
    {
        m_etwArchiveFilterDebounceTimer->start();
    }
}

bool MonitorDock::prepareEtwArchiveSession(QString* errorTextOut)
{
    m_etwArchiveFilterTicket.fetch_add(1, std::memory_order_relaxed);
    m_etwArchiveSessionGeneration.fetch_add(1, std::memory_order_relaxed);
    if (m_etwArchiveFilterDebounceTimer != nullptr)
    {
        m_etwArchiveFilterDebounceTimer->stop();
    }
    finishEtwArchiveSession();

    QString baseDirectory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (baseDirectory.trimmed().isEmpty())
    {
        baseDirectory = QCoreApplication::applicationDirPath();
    }

    const QString sessionDirectory = QDir(baseDirectory).filePath(
        QString::fromLatin1("etw_archive/KswordEtw_%1_%2")
            .arg(QDateTime::currentDateTime().toString(QString::fromLatin1("yyyyMMdd_HHmmss_zzz")))
            .arg(QCoreApplication::applicationPid()));
    if (!QDir().mkpath(sessionDirectory))
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("无法创建 ETW 全量归档目录：%1").arg(sessionDirectory);
        }
        return false;
    }

    std::lock_guard<std::mutex> lock(m_etwArchiveMutex);
    m_etwArchiveDirectory = QDir::cleanPath(sessionDirectory);
    m_etwArchiveActiveSegmentPath.clear();
    m_etwArchiveClosedSegmentPaths.clear();
    m_etwArchiveWriteBuffer.clear();
    m_etwArchiveWriteBuffer.reserve(kEtwArchiveWriteBufferBytes);
    m_etwArchiveFileHandle = 0;
    m_etwArchiveSegmentStart100ns = 0;
    m_etwArchiveNextSequence = 0;
    m_etwArchiveSegmentIndex = 0;
    m_etwArchiveWriteFailed = false;
    m_etwArchiveMetadata.beginSession(m_etwArchiveDirectory);
    return true;
}

bool MonitorDock::archiveEtwCapturedRow(EtwCapturedEventRow* rowData)
{
    if (rowData == nullptr)
    {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_etwArchiveMutex);
    if (m_etwArchiveWriteFailed || m_etwArchiveDirectory.trimmed().isEmpty())
    {
        return false;
    }

    rowData->archiveSequence = ++m_etwArchiveNextSequence;
    const QByteArray payload = serializeEtwArchiveRow(*rowData);
    if (payload.isEmpty()
        || payload.size() > static_cast<qsizetype>(kEtwArchiveMaximumRecordBytes))
    {
        m_etwArchiveWriteFailed = true;
        return false;
    }

    const auto closeActiveSegment = [this]() -> bool {
        if (m_etwArchiveFileHandle == 0)
        {
            return true;
        }

        HANDLE fileHandle = reinterpret_cast<HANDLE>(m_etwArchiveFileHandle);
        bool success = writeEtwArchiveBlockToHandle(fileHandle, m_etwArchiveWriteBuffer);
        m_etwArchiveWriteBuffer.clear();
        if (success)
        {
            success = ::FlushFileBuffers(fileHandle) != FALSE;
        }
        ::CloseHandle(fileHandle);
        m_etwArchiveFileHandle = 0;
        m_etwArchiveSegmentStart100ns = 0;
        if (!m_etwArchiveActiveSegmentPath.isEmpty())
        {
            m_etwArchiveClosedSegmentPaths.push_back(m_etwArchiveActiveSegmentPath);
            m_etwArchiveActiveSegmentPath.clear();
        }
        return success;
    };

    constexpr std::uint64_t kSegmentDuration100ns = 10ULL * 1000ULL * 1000ULL * 10ULL;
    const bool needsRotation = m_etwArchiveFileHandle != 0
        && m_etwArchiveSegmentStart100ns != 0
        && rowData->timestampValue >= m_etwArchiveSegmentStart100ns + kSegmentDuration100ns;
    if (needsRotation && !closeActiveSegment())
    {
        m_etwArchiveWriteFailed = true;
        return false;
    }

    if (m_etwArchiveFileHandle == 0)
    {
        const QString segmentPath = QDir(m_etwArchiveDirectory).filePath(
            QString::fromLatin1("segment_%1.ketw")
                .arg(m_etwArchiveSegmentIndex++, 6, 10, QChar(u'0')));
        HANDLE fileHandle = ::CreateFileW(
            reinterpret_cast<LPCWSTR>(segmentPath.utf16()),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr);
        if (fileHandle == INVALID_HANDLE_VALUE)
        {
            m_etwArchiveWriteFailed = true;
            return false;
        }

        const QByteArray fileHeader = buildEtwArchiveFileHeader();
        if (!writeAllToHandle(fileHandle, fileHeader))
        {
            ::CloseHandle(fileHandle);
            m_etwArchiveWriteFailed = true;
            return false;
        }

        m_etwArchiveFileHandle = reinterpret_cast<std::uintptr_t>(fileHandle);
        m_etwArchiveActiveSegmentPath = QDir::cleanPath(segmentPath);
        m_etwArchiveSegmentStart100ns = rowData->timestampValue;
    }

    const quint32 payloadSizeLittleEndian = qToLittleEndian(static_cast<quint32>(payload.size()));
    m_etwArchiveWriteBuffer.append(
        reinterpret_cast<const char*>(&payloadSizeLittleEndian),
        static_cast<qsizetype>(sizeof(payloadSizeLittleEndian)));
    m_etwArchiveWriteBuffer.append(payload);
    if (m_etwArchiveWriteBuffer.size() >= kEtwArchiveWriteBufferBytes)
    {
        HANDLE fileHandle = reinterpret_cast<HANDLE>(m_etwArchiveFileHandle);
        if (!writeEtwArchiveBlockToHandle(fileHandle, m_etwArchiveWriteBuffer))
        {
            m_etwArchiveWriteFailed = true;
            return false;
        }
        m_etwArchiveWriteBuffer.clear();
    }
    m_etwArchiveMetadata.accepted(rowData->archiveSequence);
    return true;
}

void MonitorDock::finishEtwArchiveSession(const bool flushToPhysicalDisk)
{
    HANDLE fileHandle = nullptr;
    bool success = true;
    {
        std::lock_guard<std::mutex> lock(m_etwArchiveMutex);
        if (m_etwArchiveFileHandle == 0)
        {
            return;
        }

        fileHandle = reinterpret_cast<HANDLE>(m_etwArchiveFileHandle);
        const bool alreadyFailed = m_etwArchiveWriteFailed.load(std::memory_order_relaxed);
        success = !alreadyFailed
            && writeEtwArchiveBlockToHandle(fileHandle, m_etwArchiveWriteBuffer);
        m_etwArchiveWriteBuffer.clear();
        m_etwArchiveFileHandle = 0;
        m_etwArchiveSegmentStart100ns = 0;
        if (!m_etwArchiveActiveSegmentPath.isEmpty())
        {
            m_etwArchiveClosedSegmentPaths.push_back(m_etwArchiveActiveSegmentPath);
            m_etwArchiveActiveSegmentPath.clear();
        }
    }

    if (success && flushToPhysicalDisk)
    {
        success = ::FlushFileBuffers(fileHandle) != FALSE;
    }
    ::CloseHandle(fileHandle);
    if (!success)
    {
        m_etwArchiveWriteFailed.store(true, std::memory_order_relaxed);
    }
}

void MonitorDock::rebuildEtwArchiveFilterAsync()
{
    const QString archiveDirectory = m_etwArchiveMetadata.snapshot().directory;
    if (archiveDirectory.trimmed().isEmpty() || !beginEtwArchiveBackgroundTask())
    {
        return;
    }

    const std::uint64_t ticket = m_etwArchiveFilterTicket.fetch_add(
        1,
        std::memory_order_relaxed) + 1;
    const std::uint64_t sessionGeneration = m_etwArchiveSessionGeneration.load(
        std::memory_order_relaxed);
    const EtwSimpleFilterCompiled postSimpleFilter = m_etwPostSimpleFilterCompiled;
    const std::vector<EtwFilterRuleGroupCompiled> postFilterGroups = m_etwPostFilterCompiledGroupList;
    const bool timelineFilterActive = isEtwTimelineFilterActive();
    const std::uint64_t captureStart100ns = m_etwCaptureStartTime100ns;
    const std::uint64_t selectionStart100ns = m_etwTimelineSelectionStart100ns;
    const std::uint64_t selectionEnd100ns = m_etwTimelineSelectionEnd100ns;
    const std::vector<std::pair<std::uint64_t, std::uint64_t>> pauseIntervals =
        m_etwTimelinePauseIntervals;
    const bool capturePaused = m_etwCapturePaused.load();
    const std::uint64_t activePauseStart100ns = m_etwTimelinePauseTime100ns;

    MonitorDock* taskOwner = this;
    const auto taskCompletion = std::shared_ptr<void>(
        reinterpret_cast<void*>(1),
        [taskOwner](void*) {
            taskOwner->endEtwArchiveBackgroundTask();
        });
    QPointer<MonitorDock> guardThis(this);

    // 页面内进度：本轮扫描接管事件表上方的进度行（新一轮开始时旧轮次的迟到更新会被丢弃）。
    // 取消只作废本轮票据并停止待启动的防抖扫描，事件表保留上次结果，后台归档本身不受影响。
    const QPointer<ks::monitor::EtwCaptureArchiveProgress> progressTarget(m_etwArchiveFilterProgress);
    std::uint64_t progressRunId = 0;
    if (m_etwArchiveFilterProgress != nullptr)
    {
        progressRunId = m_etwArchiveFilterProgress->beginRun(
            QStringLiteral("正在筛选已归档事件"),
            [guardThis, ticket]() {
                // 本轮已被新扫描取代时不再处理，避免误取消新一轮。
                if (guardThis == nullptr
                    || guardThis->m_etwArchiveFilterTicket.load(std::memory_order_relaxed) != ticket)
                {
                    return;
                }
                guardThis->m_etwArchiveFilterTicket.fetch_add(1, std::memory_order_relaxed);
                if (guardThis->m_etwArchiveFilterDebounceTimer != nullptr)
                {
                    guardThis->m_etwArchiveFilterDebounceTimer->stop();
                }
                if (guardThis->m_etwPostSimpleFilterUi.stateLabel != nullptr)
                {
                    guardThis->m_etwPostSimpleFilterUi.stateLabel->setText(
                        QStringLiteral("已取消全量筛选，列表仍是上次结果"));
                    ks::ui::ApplyStatusRole(guardThis->m_etwPostSimpleFilterUi.stateLabel, ks::ui::StatusRole::Warning);
                }
            });
    }

    // 任何退出路径（完成、读取失败、被新扫描取代、用户取消）都在工作线程结束时收起本轮进度行。
    const auto progressCompletion = std::shared_ptr<void>(
        reinterpret_cast<void*>(1),
        [progressTarget, progressRunId](void*) {
            ks::monitor::EtwCaptureArchiveProgress::postFinish(progressTarget, progressRunId);
        });
    std::thread([
        taskOwner,
        taskCompletion,
        guardThis,
        progressTarget,
        progressRunId,
        progressCompletion,
        ticket,
        sessionGeneration,
        postSimpleFilter,
        postFilterGroups,
        timelineFilterActive,
        captureStart100ns,
        selectionStart100ns,
        selectionEnd100ns,
        pauseIntervals,
        capturePaused,
        activePauseStart100ns]() mutable {
        const auto shouldCancel = [taskOwner, ticket, sessionGeneration]() {
            return taskOwner->m_etwArchiveFilterTicket.load(std::memory_order_relaxed) != ticket
                || taskOwner->m_etwArchiveSessionGeneration.load(std::memory_order_relaxed) != sessionGeneration;
        };
        if (shouldCancel())
        {
            return;
        }

        // 封存当前不足 10 秒的活动分段，使本次筛选拥有明确且完整的磁盘快照。
        taskOwner->finishEtwArchiveSession();
        if (shouldCancel())
        {
            return;
        }

        QStringList segmentPaths;
        {
            std::lock_guard<std::mutex> lock(taskOwner->m_etwArchiveMutex);
            segmentPaths = taskOwner->m_etwArchiveClosedSegmentPaths;
        }
        const auto rawToTimelineTimestamp = [
            captureStart100ns,
            pauseIntervals,
            capturePaused,
            activePauseStart100ns](const std::uint64_t rawTimestamp100ns) {
            if (captureStart100ns == 0 || rawTimestamp100ns <= captureStart100ns)
            {
                return captureStart100ns;
            }

            std::uint64_t pausedDuration100ns = 0;
            for (const auto& pauseInterval : pauseIntervals)
            {
                if (pauseInterval.second <= pauseInterval.first
                    || rawTimestamp100ns <= pauseInterval.first)
                {
                    continue;
                }
                pausedDuration100ns += std::min(rawTimestamp100ns, pauseInterval.second)
                    - pauseInterval.first;
            }
            if (capturePaused
                && activePauseStart100ns != 0
                && rawTimestamp100ns > activePauseStart100ns)
            {
                pausedDuration100ns += rawTimestamp100ns - activePauseStart100ns;
            }

            const std::uint64_t elapsed100ns = rawTimestamp100ns - captureStart100ns;
            return captureStart100ns
                + (elapsed100ns > pausedDuration100ns
                    ? elapsed100ns - pausedDuration100ns
                    : 0);
        };

        std::deque<EtwCapturedEventRow> matchingRows;
        std::uint64_t totalMatchCount = 0;
        std::uint64_t scannedRowCount = 0;
        std::uint64_t scannedMaxSequence = 0;
        QString scanErrorText;
        // 命中行上限沿用 kEtwArchiveVisibleRowLimit；完整信息流开启时不截断（逐行读取开关，扫描途中关闭也会立即收回上限）。

        // 进度总量：封存后已接收的归档事件数（原子快照，不占用归档写锁）；追扫轮次会更新它。
        // 进度只按约 100ms 一次投递到 UI 线程，工作线程不触碰任何控件。
        qint64 progressTotal = static_cast<qint64>(taskOwner->m_etwArchiveMetadata.snapshot().acceptedSequence);
        ks::monitor::EtwProgressThrottle progressThrottle;
        const auto reportProgress = [&]() {
            if (!progressThrottle.shouldReport())
            {
                return;
            }
            const qint64 doneRows = static_cast<qint64>(scannedRowCount);
            ks::monitor::EtwCaptureArchiveProgress::postProgress(
                progressTarget,
                progressRunId,
                doneRows,
                std::max(progressTotal, doneRows));
        };

        const auto rowVisitor = [&](const EtwCapturedEventRow& row) {
            // 每 1024 行检查一次是否到了投递进度的时间，避免逐行读时钟。
            if ((scannedRowCount % 1024U) == 0U)
            {
                reportProgress();
            }
            bool matches = etwFilterStageMatches(postSimpleFilter, postFilterGroups, row);
            if (matches && timelineFilterActive)
            {
                const std::uint64_t timelineTimestamp100ns = rawToTimelineTimestamp(row.timestampValue);
                matches = timelineTimestamp100ns >= selectionStart100ns
                    && timelineTimestamp100ns <= selectionEnd100ns;
            }
            if (!matches)
            {
                return true;
            }

            ++totalMatchCount;
            matchingRows.push_back(row);
            // fullStreamEnabled：完整信息流开关的当前值（原子读，工作线程不触碰控件）。
            const bool fullStreamEnabled = taskOwner->m_etwFullStreamEnabled.load(std::memory_order_acquire);
            if (!fullStreamEnabled)
            {
                // 关闭时只保留最近的命中行；用 while 让扫描途中关闭开关时一次收回到原上限。
                while (matchingRows.size() > kEtwArchiveVisibleRowLimit)
                {
                    matchingRows.pop_front();
                }
            }
            return true;
        };

        std::size_t scannedSegmentCount = 0;
        const auto scanNewSegments = [&]() -> bool {
            while (scannedSegmentCount < static_cast<std::size_t>(segmentPaths.size()))
            {
                if (shouldCancel())
                {
                    return false;
                }
                const QString segmentPath = segmentPaths.at(static_cast<qsizetype>(scannedSegmentCount));
                ++scannedSegmentCount;
                if (!scanEtwArchiveFile(
                    segmentPath,
                    rowVisitor,
                    shouldCancel,
                    &scannedRowCount,
                    &scannedMaxSequence,
                    &scanErrorText))
                {
                    return false;
                }
                // 每扫完一个分段也尝试投递一次进度，小分段较多时同样能看到推进。
                reportProgress();
            }
            return true;
        };

        if (!scanNewSegments() && scanErrorText.isEmpty())
        {
            return;
        }

        // 初次全量扫描可能持续较久。最多再追三轮仅包含新增事件的分段，
        // 让最终 UI 窗口尽量贴近扫描完成时刻，同时避免持续监听导致扫描永不结束。
        for (int catchUpPass = 0;
             catchUpPass < 3 && scanErrorText.isEmpty() && taskOwner->m_etwCaptureRunning.load();
             ++catchUpPass)
        {
            taskOwner->finishEtwArchiveSession();
            if (shouldCancel())
            {
                return;
            }

            QStringList latestSegmentPaths;
            {
                std::lock_guard<std::mutex> lock(taskOwner->m_etwArchiveMutex);
                latestSegmentPaths = taskOwner->m_etwArchiveClosedSegmentPaths;
            }
            if (latestSegmentPaths.size() <= static_cast<qsizetype>(scannedSegmentCount))
            {
                break;
            }
            segmentPaths = std::move(latestSegmentPaths);
            // 追扫新分段前刷新进度总量，进度条按新增事件继续推进。
            progressTotal = static_cast<qint64>(taskOwner->m_etwArchiveMetadata.snapshot().acceptedSequence);
            if (!scanNewSegments() && scanErrorText.isEmpty())
            {
                return;
            }
        }

        if (shouldCancel())
        {
            return;
        }

        QMetaObject::invokeMethod(qApp, [
            guardThis,
            ticket,
            sessionGeneration,
            rows = std::move(matchingRows),
            totalMatchCount,
            scannedRowCount,
            scannedMaxSequence,
            scanErrorText]() mutable {
            if (guardThis == nullptr
                || guardThis->m_etwArchiveFilterTicket.load(std::memory_order_relaxed) != ticket
                || guardThis->m_etwArchiveSessionGeneration.load(std::memory_order_relaxed) != sessionGeneration)
            {
                return;
            }
            if (!scanErrorText.isEmpty())
            {
                if (guardThis->m_etwPostSimpleFilterUi.stateLabel != nullptr)
                {
                    guardThis->m_etwPostSimpleFilterUi.stateLabel->setText(scanErrorText);
                    ks::ui::ApplyStatusRole(guardThis->m_etwPostSimpleFilterUi.stateLabel, ks::ui::StatusRole::Error);
                }
                return;
            }
            guardThis->replaceEtwRowsWithSnapshot(
                std::move(rows),
                totalMatchCount,
                scannedRowCount,
                scannedMaxSequence);
        }, Qt::QueuedConnection);
    }).detach();
}

void MonitorDock::replaceEtwRowsWithSnapshot(
    std::deque<EtwCapturedEventRow> rows, const std::uint64_t totalMatchCount,
    const std::uint64_t scannedRowCount, const std::uint64_t scannedMaxSequence)
{
    if (!m_etwEventTable) return;
    auto projection = std::make_shared<EtwSnapshotProjection>();
    projection->rows = std::move(rows);
    projection->totalMatchCount = totalMatchCount;
    projection->scannedRowCount = scannedRowCount;
    projection->scannedMaxSequence = scannedMaxSequence;
    projection->ticket = m_etwArchiveFilterTicket.load(std::memory_order_relaxed);
    projection->generation = m_etwArchiveSessionGeneration.load(std::memory_order_relaxed);
    auto retired = std::exchange(m_etwSnapshotProjection, std::move(projection));
    if (retired) QThreadPool::globalInstance()->start([retired = std::move(retired)]() {});
    scheduleEtwSnapshotProjection();
}

void MonitorDock::scheduleEtwSnapshotProjection()
{
    if (!m_etwSnapshotProjection || m_etwSnapshotWakeScheduled || !m_etwEventTable
        || !m_etwEventTable->isVisible()) return;
    m_etwSnapshotWakeScheduled = true;
    QTimer::singleShot(16, this, [this]() {
        m_etwSnapshotWakeScheduled = false;
        continueEtwSnapshotProjection();
    });
}

void MonitorDock::continueEtwSnapshotProjection()
{
    auto projection = m_etwSnapshotProjection;
    if (!projection || !m_etwEventTable || !m_etwEventTable->isVisible()) return;
    if (projection->ticket != m_etwArchiveFilterTicket.load(std::memory_order_relaxed)
        || projection->generation != m_etwArchiveSessionGeneration.load(std::memory_order_relaxed)) {
        m_etwSnapshotProjection.reset();
        QThreadPool::globalInstance()->start([projection = std::move(projection)]() {});
        return;
    }
    const QPointer<MonitorDock> guard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("monitor-etw-snapshot-replace"),
        { m_etwEventTable }, [guard]() { if (guard) guard->scheduleEtwSnapshotProjection(); })) return;

    QElapsedTimer elapsed; elapsed.start();
    std::size_t processed = 0;
    // fullStreamEnabled：完整信息流开启时投影结果不截到 kEtwArchiveVisibleRowLimit；每批次重读，关闭后立即恢复原上限。
    const bool fullStreamEnabled = m_etwFullStreamEnabled.load(std::memory_order_acquire);
    // Live UI rows remain stable until the swap. Business capture/archive continues;
    // the bounded live mirror queue is not drained during snapshot preparation.
    while (projection->liveCursor < m_etwCapturedRows.size() && processed < 256 && elapsed.elapsed() < 4) {
        const auto& live = m_etwCapturedRows[projection->liveCursor++]; ++processed;
        if (live.archiveSequence <= projection->scannedMaxSequence) continue;
        bool matches = etwFilterStageMatches(m_etwPostSimpleFilterCompiled, m_etwPostFilterCompiledGroupList, live);
        if (matches && isEtwTimelineFilterActive()) {
            const auto time = etwRawTimestampToTimelineTimestamp(live.timestampValue);
            matches = time >= m_etwTimelineSelectionStart100ns && time <= m_etwTimelineSelectionEnd100ns;
        }
        if (matches) {
            projection->rows.push_back(live);
            if (!fullStreamEnabled && projection->rows.size() > kEtwArchiveVisibleRowLimit) {
                projection->retiredRows.push_back(std::move(projection->rows.front())); projection->rows.pop_front();
            }
        }
    }
    while (projection->liveCursor == m_etwCapturedRows.size()
        && projection->pointCursor < projection->rows.size() && processed < 256 && elapsed.elapsed() < 4) {
        const auto& row = projection->rows[projection->pointCursor++]; ++processed;
        projection->points.push_back(ks::ui::MakeEtwTimelinePoint(
            etwRawTimestampToTimelineTimestamp(row.timestampValue),
            etwProviderDisplayName(row.providerGuid, row.providerName, row.opcode),
            row.eventName, etwTimelineTypeFromCapturedRow(row)));
    }
    if (projection->liveCursor < m_etwCapturedRows.size() || projection->pointCursor < projection->rows.size()) {
        scheduleEtwSnapshotProjection(); return;
    }
    bool pendingPrefix = false;
    {
        std::lock_guard<std::mutex> lock(m_etwPendingMutex);
        // 先把完整信息流中转队列接回主队列尾部，已被扫描覆盖的前缀才能一并退役，避免替换后重复显示。
        absorbEtwFullStreamSpillLocked();
        while (!m_etwPendingRows.empty() && m_etwPendingRows.front().archiveSequence <= projection->scannedMaxSequence
            && processed < 256 && elapsed.elapsed() < 4) {
            projection->retiredRows.push_back(std::move(m_etwPendingRows.front())); m_etwPendingRows.pop_front(); ++processed;
        }
        pendingPrefix = !m_etwPendingRows.empty() && m_etwPendingRows.front().archiveSequence <= projection->scannedMaxSequence;
    }
    if (pendingPrefix) { scheduleEtwSnapshotProjection(); return; }

    static_cast<EtwEventTableModel*>(m_etwEventTable->model())->replace(std::move(projection->rows));
    m_etwTimelineEventPoints.swap(projection->points);
    m_etwSnapshotProjection.reset();
    // 投影期间完整信息流若已关闭，替换后的表格可能多于原上限，这里按原上限裁回；开启时保留全部。
    if (!m_etwFullStreamEnabled.load(std::memory_order_acquire))
    {
        trimEtwLiveRowsToCount(kEtwLiveRowLimit);
    }
    refreshEtwTimelineRange(!m_etwCaptureRunning.load());
    refreshEtwTimelinePoints();
    m_etwTimelineRefreshTimer.restart();
    m_etwEventTable->scrollToBottom();
    if (m_etwPostSimpleFilterUi.stateLabel) {
        m_etwPostSimpleFilterUi.stateLabel->setText(
            QStringLiteral("全量匹配: %1 | 当前显示最近: %2 | 已扫描: %3 | UI镜像跳过: %4（已归档）")
                .arg(static_cast<qulonglong>(projection->totalMatchCount))
                .arg(m_etwEventTable->model()->rowCount())
                .arg(static_cast<qulonglong>(projection->scannedRowCount))
                .arg(static_cast<qulonglong>(m_etwUiSkippedRows.load(std::memory_order_relaxed))));
        ks::ui::ApplyStatusRole(m_etwPostSimpleFilterUi.stateLabel, ks::ui::StatusRole::Info);
    }
    // 表格整体替换后立即刷新完整信息流状态行里的“已显示”条数。
    updateEtwFullStreamStatus(true);
    QThreadPool::globalInstance()->start([projection = std::move(projection)]() {});
    flushEtwPendingRows(!m_etwCaptureRunning.load());
}

bool MonitorDock::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_etwEventTable && event && event->type() == QEvent::Show) {
        QTimer::singleShot(0, this, [this]() {
            scheduleEtwSnapshotProjection();
            flushEtwPendingRows(!m_etwCaptureRunning.load());
        });
    }
    return QWidget::eventFilter(watched, event);
}

void WINAPI MonitorDock::etwEventRecordCallback(struct _EVENT_RECORD* eventRecordPtr)
{
    if (eventRecordPtr == nullptr)
    {
        return;
    }

    EVENT_RECORD* eventRecord = reinterpret_cast<EVENT_RECORD*>(eventRecordPtr);
    if (eventRecord == nullptr || eventRecord->UserContext == nullptr)
    {
        return;
    }

    auto* monitorDock = reinterpret_cast<MonitorDock*>(eventRecord->UserContext);
    monitorDock->enqueueEtwEventFromRecord(eventRecordPtr);
}

MonitorDock::EtwCapturedEventRow MonitorDock::decodeEtwRecordSnapshot(
    const struct _EVENT_RECORD* eventRecordPtr,
    const QString& providerName,
    bool decodePayload)
{
    const EVENT_RECORD* eventRecord = reinterpret_cast<const EVENT_RECORD*>(eventRecordPtr);
    if (eventRecord == nullptr)
    {
        return {};
    }

    const QString providerGuidText = guidToText(eventRecord->EventHeader.ProviderId);
    QString providerNameText = etwProviderDisplayName(providerGuidText, providerGuidText, eventRecord->EventHeader.EventDescriptor.Opcode);
    if (!providerName.isEmpty())
    {
        providerNameText = providerName;
    }

    EtwCapturedEventRow rowData;
    rowData.timestampText = etwTimestamp100nsText(eventRecord);
    rowData.timestampValue = static_cast<std::uint64_t>(eventRecord->EventHeader.TimeStamp.QuadPart);
    rowData.providerName = providerNameText;
    rowData.providerGuid = providerGuidText;
    rowData.providerCategory = etwInferProviderCategory(providerNameText);
    rowData.eventId = static_cast<int>(eventRecord->EventHeader.EventDescriptor.Id);
    rowData.eventName = QStringLiteral("Event_%1").arg(rowData.eventId);
    rowData.task = static_cast<int>(eventRecord->EventHeader.EventDescriptor.Task);
    rowData.opcode = static_cast<int>(eventRecord->EventHeader.EventDescriptor.Opcode);
    rowData.level = static_cast<int>(eventRecord->EventHeader.EventDescriptor.Level);
    rowData.levelText = etwFilterLevelTextFromValue(rowData.level);
    rowData.keywordMaskValue = static_cast<std::uint64_t>(eventRecord->EventHeader.EventDescriptor.Keyword);
    rowData.keywordMaskText = QStringLiteral("0x%1")
        .arg(static_cast<qulonglong>(rowData.keywordMaskValue), 16, 16, QChar(u'0'))
        .toUpper();
    rowData.headerPid = static_cast<std::uint32_t>(eventRecord->EventHeader.ProcessId);
    rowData.headerTid = static_cast<std::uint32_t>(eventRecord->EventHeader.ThreadId);
    rowData.activityId = guidToText(eventRecord->EventHeader.ActivityId);
    rowData.pidTidText = QStringLiteral("%1 / %2").arg(rowData.headerPid).arg(rowData.headerTid);

    EtwSchemaEntry schemaEntry;
    const bool schemaReady = tryGetEtwSchemaCached(eventRecord, &schemaEntry);
    if (schemaReady)
    {
        if (providerNameText == providerGuidText && !schemaEntry.providerNameText.trimmed().isEmpty())
        {
            providerNameText = schemaEntry.providerNameText.trimmed();
            rowData.providerName = providerNameText;
            rowData.providerCategory = etwInferProviderCategory(providerNameText);
        }
        rowData.taskName = schemaEntry.taskNameText.trimmed();
        rowData.opcodeName = schemaEntry.opcodeNameText.trimmed();
        if (!schemaEntry.eventNameText.trimmed().isEmpty())
        {
            rowData.eventName = schemaEntry.eventNameText.trimmed();
        }
        else if (!schemaEntry.taskNameText.trimmed().isEmpty())
        {
            rowData.eventName = schemaEntry.taskNameText.trimmed();
        }
        else if (!schemaEntry.opcodeNameText.trimmed().isEmpty())
        {
            rowData.eventName = schemaEntry.opcodeNameText.trimmed();
        }
    }

    std::vector<EtwDecodedPropertyEntry> decodedPropertyList;
    QString unparsedTailHexText;
    ULONG parsedBytes = 0;
    bool decodeAttempted = false;
    auto ensureDecodedPayload = [&]() -> bool {
        if (rowData.decodedReady)
        {
            return true;
        }
        if (decodeAttempted && !rowData.decodedReady)
        {
            return false;
        }
        decodeAttempted = true;

        if (schemaReady)
        {
            const bool decodeComplete = decodeEtwPropertiesBySchema(
                eventRecord,
                schemaEntry,
                &decodedPropertyList,
                &parsedBytes,
                &unparsedTailHexText);

            const EtwSemanticSummary semanticSummary = inferEtwSemanticSummary(
                providerNameText,
                rowData.eventName,
                rowData.opcodeName,
                decodedPropertyList,
                rowData.opcode);
            rowData.detailObject = buildEtwDetailObject(
                eventRecord,
                providerGuidText,
                providerNameText,
                schemaEntry,
                semanticSummary,
                decodedPropertyList,
                parsedBytes,
                unparsedTailHexText,
                decodeComplete);
            fillEtwCapturedRowDecodedFields(
                &rowData,
                providerNameText,
                rowData.eventName,
                semanticSummary,
                decodedPropertyList);
            rowData.detailSummary = buildEtwSummaryText(
                providerNameText,
                rowData.eventName,
                rowData.opcodeName,
                etwRelatedProcessId(rowData),
                etwRelatedThreadId(rowData),
                semanticSummary,
                decodedPropertyList);
        }
        else
        {
            if (eventRecord->UserData != nullptr && eventRecord->UserDataLength > 0)
            {
                const unsigned char* rawUserDataPointer = reinterpret_cast<const unsigned char*>(eventRecord->UserData);
                parsedBytes = 0;
                unparsedTailHexText = etwHexDump(rawUserDataPointer, eventRecord->UserDataLength);
            }

            QJsonObject fallbackMeta;
            fallbackMeta.insert(QStringLiteral("header_pid"), static_cast<qint64>(rowData.headerPid));
            fallbackMeta.insert(QStringLiteral("header_tid"), static_cast<qint64>(rowData.headerTid));
            fallbackMeta.insert(QStringLiteral("decode_complete"), false);
            fallbackMeta.insert(QStringLiteral("providerGuid"), providerGuidText);
            fallbackMeta.insert(QStringLiteral("providerName"), providerNameText);
            fallbackMeta.insert(QStringLiteral("eventId"), rowData.eventId);
            fallbackMeta.insert(QStringLiteral("eventName"), rowData.eventName);
            fallbackMeta.insert(QStringLiteral("task"), rowData.task);
            fallbackMeta.insert(QStringLiteral("opcode"), rowData.opcode);
            fallbackMeta.insert(QStringLiteral("level"), rowData.level);
            fallbackMeta.insert(QStringLiteral("keyword"), rowData.keywordMaskText);
            fallbackMeta.insert(QStringLiteral("note"), QStringLiteral("未获取到TDH schema，已保留原始十六进制数据"));
            fallbackMeta.insert(QStringLiteral("userDataLength"), static_cast<int>(eventRecord->UserDataLength));

            QJsonObject fallbackSemantic;
            fallbackSemantic.insert(QStringLiteral("resourceType"), inferEtwResourceType(providerNameText, rowData.eventName));
            fallbackSemantic.insert(QStringLiteral("action"), inferEtwActionText(rowData.eventName, rowData.opcodeName, providerNameText, rowData.opcode));
            fallbackSemantic.insert(QStringLiteral("target"), QString());
            fallbackSemantic.insert(QStringLiteral("status"), QString());

            QJsonObject fallbackRoot;
            fallbackRoot.insert(QStringLiteral("meta"), fallbackMeta);
            fallbackRoot.insert(QStringLiteral("semantic"), fallbackSemantic);
            if (!unparsedTailHexText.trimmed().isEmpty())
            {
                fallbackRoot.insert(QStringLiteral("rawFallback"), unparsedTailHexText);
            }
            rowData.detailObject = fallbackRoot;
            rowData.resourceTypeText = fallbackSemantic.value(QStringLiteral("resourceType")).toString();
            rowData.actionText = fallbackSemantic.value(QStringLiteral("action")).toString();
            rowData.targetText.clear();
            rowData.statusText.clear();
            rowData.detailSummary = QStringLiteral("%1 | PID=%2 TID=%3 | 原始数据=%4字节")
                .arg(etwToSingleLine(rowData.eventName).isEmpty() ? QStringLiteral("事件") : etwToSingleLine(rowData.eventName))
                .arg(etwRelatedProcessId(rowData) == std::numeric_limits<std::uint32_t>::max()
                    ? QStringLiteral("未知") : QString::number(etwRelatedProcessId(rowData)))
                .arg(etwRelatedThreadId(rowData) == 0 ? QStringLiteral("未知") : QString::number(etwRelatedThreadId(rowData)))
                .arg(static_cast<int>(eventRecord->UserDataLength));
            rowData.decodedReady = true;
        }

        if (rowData.detailSummary.trimmed().isEmpty())
        {
            rowData.detailSummary = QStringLiteral("%1 | PID=%2 TID=%3")
                .arg(etwToSingleLine(rowData.eventName).isEmpty() ? QStringLiteral("事件") : etwToSingleLine(rowData.eventName))
                .arg(etwRelatedProcessId(rowData) == std::numeric_limits<std::uint32_t>::max()
                    ? QStringLiteral("未知") : QString::number(etwRelatedProcessId(rowData)))
                .arg(etwRelatedThreadId(rowData) == 0 ? QStringLiteral("未知") : QString::number(etwRelatedThreadId(rowData)));
        }

        etwUpdateRelatedIdentity(&rowData);
        rowData.detailVisibleText = QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
            .arg(rowData.timestampText)
            .arg(rowData.providerName)
            .arg(rowData.eventId)
            .arg(rowData.eventName)
            .arg(rowData.pidTidText)
            .arg(rowData.detailSummary)
            .arg(rowData.activityId);

        rowData.detailAllText = QStringLiteral("%1 %2 %3 %4 %5 %6 %7 %8 %9 %10")
            .arg(rowData.detailVisibleText)
            .arg(rowData.resourceTypeText)
            .arg(rowData.actionText)
            .arg(rowData.targetText)
            .arg(rowData.statusText)
            .arg(rowData.processNameText)
            .arg(rowData.filePathText)
            .arg(rowData.registryKeyPathText)
            .arg(rowData.scriptKeywordText)
            .arg(QString::fromUtf8(QJsonDocument(rowData.detailObject).toJson(QJsonDocument::Compact)));
        rowData.detailAllText = etwSingleLineOrEmpty(rowData.detailAllText);

        rowData.decodedReady = true;
        return true;
    };

    if (decodePayload)
    {
        ensureDecodedPayload();
    }
    return rowData;
}

// 原实时页和AA共用按需匹配解释器；实时页放行后仍完整解码并归档。
void MonitorDock::enqueueEtwEventFromRecord(const struct _EVENT_RECORD* eventRecordPtr)
{
    if (eventRecordPtr == nullptr || m_etwCaptureStopFlag.load() || m_etwCapturePaused.load())
    {
        return;
    }
    const auto* eventRecord = reinterpret_cast<const EVENT_RECORD*>(eventRecordPtr); // 当前回调借用记录。
    const QString providerName = m_etwCaptureProviderNames.value(guidToText(eventRecord->EventHeader.ProviderId)); // 本会话名称。
    EtwCapturedEventRow rowData = decodeEtwRecordSnapshot(eventRecordPtr, providerName, false); // 报头预筛选快照。
    const auto ensureDecodedPayload = [&]() {
        if (!rowData.decodedReady)
        {
            rowData = decodeEtwRecordSnapshot(eventRecordPtr, providerName); // 只在需要payload时解析原字段。
        }
        return rowData.decodedReady;
    };

    std::shared_ptr<const EtwFilterStageCompiledSnapshot> preFilterSnapshot;
    {
        std::lock_guard<std::mutex> lock(m_etwPreFilterSnapshotMutex);
        preFilterSnapshot = m_etwPreFilterCompiledSnapshot;
    }

    // 两个采集入口复用报头预判、字段解码时机及原详细组语义，不维护第二套规则循环。
    if (preFilterSnapshot != nullptr
        && !etwFilterStageMatchesOnDemand(*preFilterSnapshot, rowData, ensureDecodedPayload))
    {
        return;
    }

    ensureDecodedPayload();

    // 全量归档先于 UI 镜像入队。后续即使 UI 追不上事件洪峰，磁盘记录仍完整。
    if (!archiveEtwCapturedRow(&rowData))
    {
        m_etwCaptureStopFlag.store(true);
        QPointer<MonitorDock> guardThis(this);
        QMetaObject::invokeMethod(qApp, [guardThis]() {
            if (guardThis == nullptr)
            {
                return;
            }
            if (guardThis->m_etwCaptureStatusLabel != nullptr)
            {
                guardThis->m_etwCaptureStatusLabel->setText(
                    QStringLiteral("● 处理结束:%1").arg(ERROR_WRITE_FAULT));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
            guardThis->stopEtwCaptureInternal(false);
        }, Qt::QueuedConnection);
        return;
    }

    // UI 镜像入队：关闭完整信息流时沿用原上限与 try_lock 跳过；开启时经中转队列保证不丢，
    // 两种情况都不会在回调线程里长时间等锁（实现与取舍见 MonitorDock.EtwFullStream.cpp）。
    enqueueEtwMirrorRow(std::move(rowData));
}

void MonitorDock::startEtwCapture()
{
    if (m_etwCaptureRunning.load())
    {
        if (m_etwCapturePaused.load())
        {
            setEtwCapturePaused(false);
        }
        else
        {
            kLogEvent event;
            dbg << event
                << "[MonitorDock] 忽略启动ETW：当前已在监听。"
                << eol;
        }
        return;
    }

    if (m_etwCaptureThread != nullptr && m_etwCaptureThread->joinable())
    {
        m_etwCaptureThread->join();
        m_etwCaptureThread.reset();
    }

    // 前轮若Stop失败仍持有原logger，先完成原对象清退，不能重置句柄后再开始另一轮。
    if (!stopOwnedEtwSession())
    {
        return;
    }

    EtwSimpleFilterCompiled preSimpleCheck;
    EtwSimpleFilterCompiled postSimpleCheck;
    std::vector<EtwFilterRuleGroupCompiled> preCheckGroupList;
    std::vector<EtwFilterRuleGroupCompiled> postCheckGroupList;
    QString filterCompileError;
    if (!tryCompileEtwSimpleFilter(EtwFilterStage::Pre, preSimpleCheck, filterCompileError)
        || !tryCompileEtwFilterGroups(EtwFilterStage::Pre, preCheckGroupList, filterCompileError))
    {
        QMessageBox::warning(this, QStringLiteral("ETW前置筛选"), filterCompileError);
        return;
    }
    if (!tryCompileEtwSimpleFilter(EtwFilterStage::Post, postSimpleCheck, filterCompileError)
        || !tryCompileEtwFilterGroups(EtwFilterStage::Post, postCheckGroupList, filterCompileError))
    {
        QMessageBox::warning(this, QStringLiteral("ETW后置筛选"), filterCompileError);
        return;
    }

    applyEtwFilterRules(EtwFilterStage::Pre);
    applyEtwFilterRules(EtwFilterStage::Post);

    // 收集勾选的 Provider，并解析 GUID。
    struct ProviderSelection
    {
        QString name; // Provider 名称，用于日志/显示。
        GUID guid{};  // Provider GUID，用于 EnableTraceEx2。
    };

    std::vector<ProviderSelection> selectedProviders;
    selectedProviders.reserve(static_cast<std::size_t>(
        m_etwProviderList->count()
        + (m_etwPresetProviderList != nullptr ? m_etwPresetProviderList->count() : 0)
        + 1));

    auto tryAppendProvider = [&selectedProviders](const QString& providerName, const QString& guidText) {
        GUID guidValue{};
        if (!parseGuidText(guidText, guidValue))
        {
            return false;
        }

        const bool duplicate = std::any_of(
            selectedProviders.begin(),
            selectedProviders.end(),
            [&guidValue](const ProviderSelection& item) {
                return ::IsEqualGUID(item.guid, guidValue) != FALSE;
            });
        if (duplicate)
        {
            return true;
        }

        ProviderSelection selection;
        selection.name = providerName;
        selection.guid = guidValue;
        selectedProviders.push_back(selection);
        return true;
    };

    for (int i = 0; i < m_etwProviderList->count(); ++i)
    {
        QListWidgetItem* item = m_etwProviderList->item(i);
        if (item == nullptr || item->checkState() != Qt::Checked)
        {
            continue;
        }
        const QString providerName = item->data(Qt::UserRole).toString();
        const QString providerGuid = item->data(Qt::UserRole + 1).toString();
        tryAppendProvider(providerName, providerGuid);
    }

    // 预置模板勾选项：普通 Provider 按名称映射 GUID；线程/镜像使用经典内核标志。
    int presetCheckedCount = 0;
    int presetMatchedCount = 0;
    ULONG legacyKernelEnableFlags = 0;
    if (m_etwPresetProviderList != nullptr)
    {
        for (int i = 0; i < m_etwPresetProviderList->count(); ++i)
        {
            QListWidgetItem* item = m_etwPresetProviderList->item(i);
            if (item == nullptr || item->checkState() != Qt::Checked)
            {
                continue;
            }
            ++presetCheckedCount;

            const QString presetProviderName = item->data(Qt::UserRole).toString().trimmed();
            if (presetProviderName.isEmpty())
            {
                continue;
            }

            const EtwPresetProviderDescriptor* presetDescriptor =
                findEtwPresetProviderDescriptor(presetProviderName);
            if (presetDescriptor != nullptr && presetDescriptor->legacyKernelEnableFlags != 0)
            {
                legacyKernelEnableFlags |= presetDescriptor->legacyKernelEnableFlags;
                ++presetMatchedCount;
                continue;
            }

            const auto exactFound = std::find_if(
                m_etwProviders.begin(),
                m_etwProviders.end(),
                [presetProviderName](const EtwProviderEntry& entry) {
                    return entry.providerName.compare(presetProviderName, Qt::CaseInsensitive) == 0;
                });

            bool matched = false;
            if (exactFound != m_etwProviders.end())
            {
                matched = tryAppendProvider(exactFound->providerName, exactFound->providerGuidText);
            }
            else
            {
                // 模糊回退：允许模板名与系统 Provider 名称存在后缀差异。
                const auto fuzzyFound = std::find_if(
                    m_etwProviders.begin(),
                    m_etwProviders.end(),
                    [presetProviderName](const EtwProviderEntry& entry) {
                        return entry.providerName.contains(presetProviderName, Qt::CaseInsensitive)
                            || presetProviderName.contains(entry.providerName, Qt::CaseInsensitive);
                    });
                if (fuzzyFound != m_etwProviders.end())
                {
                    matched = tryAppendProvider(fuzzyFound->providerName, fuzzyFound->providerGuidText);
                }
            }

            if (matched)
            {
                ++presetMatchedCount;
            }
            else
            {
                kLogEvent event;
                warn << event
                    << "[MonitorDock] ETW预置模板未命中系统Provider, template="
                    << presetProviderName.toStdString()
                    << eol;
            }
        }
    }

    // 手动输入既支持 GUID，也支持 Provider 名称。
    const QString manualText = m_etwManualProviderEdit->text().trimmed();
    if (!manualText.isEmpty())
    {
        if (!tryAppendProvider(manualText, manualText))
        {
            const auto found = std::find_if(
                m_etwProviders.begin(),
                m_etwProviders.end(),
                [manualText](const EtwProviderEntry& entry) {
                    return entry.providerName.compare(manualText, Qt::CaseInsensitive) == 0;
                });
            if (found != m_etwProviders.end())
            {
                tryAppendProvider(found->providerName, found->providerGuidText);
            }
        }
    }

    {
        kLogEvent event;
        info << event
            << "[MonitorDock] ETW预置模板统计, checked="
            << presetCheckedCount
            << ", matched="
            << presetMatchedCount
            << eol;
    }

    if (selectedProviders.empty() && legacyKernelEnableFlags == 0)
    {
        kLogEvent event;
        warn << event
            << "[MonitorDock] 启动ETW失败：未选择可用Provider。"
            << eol;
        QMessageBox::information(this, QStringLiteral("ETW监听"), QStringLiteral("请至少选择一个可解析 GUID 的 Provider。"));
        return;
    }

    // 捕获回调只读取这份本轮会话快照，Provider 刷新不再与回调线程并发访问 m_etwProviders。
    m_etwCaptureProviderNames.clear();
    for (const ProviderSelection& provider : selectedProviders)
    {
        m_etwCaptureProviderNames.insert(guidToText(provider.guid), provider.name);
    }
    if (legacyKernelEnableFlags != 0)
    {
        m_etwCaptureProviderNames.insert(
            guidToText(kWindowsKernelTraceProviderGuid),
            QStringLiteral("Windows Kernel Trace"));
    }

    QString archiveErrorText;
    if (!prepareEtwArchiveSession(&archiveErrorText))
    {
        QMessageBox::warning(this, QStringLiteral("ETW监听"), archiveErrorText);
        return;
    }

    // 新一轮 ETW 监听开始前清空旧结果：
    // - 表格、后置缓存与时间轴点必须同步归零；
    // - 时间轴起点使用启动瞬间的 100ns 时间戳，后续右边界实时跟随。
    if (m_etwEventTable != nullptr)
    {
        static_cast<EtwEventTableModel*>(m_etwEventTable->model())->replace({});
    }
    if (auto retired = std::exchange(m_etwSnapshotProjection, {}))
        QThreadPool::globalInstance()->start([retired = std::move(retired)]() {});
    m_etwTimelineEventPoints.clear();
    m_etwTimelinePauseIntervals.clear();
    m_etwCaptureStartTime100ns = currentSystemTime100ns();
    m_etwCaptureStopTime100ns = 0;
    m_etwTimelinePauseTime100ns = 0;
    m_etwTimelineSelectionStart100ns = m_etwCaptureStartTime100ns;
    m_etwTimelineSelectionEnd100ns = m_etwCaptureStartTime100ns;
    m_etwTimelineUserSelectionActive = false;
    if (m_etwTimelineWidget != nullptr)
    {
        m_etwTimelineWidget->resetTimeline(m_etwCaptureStartTime100ns);
        m_etwTimelineSelectionStart100ns = m_etwTimelineWidget->selectionStart100ns();
        m_etwTimelineSelectionEnd100ns = m_etwTimelineWidget->selectionEnd100ns();
    }
    applyEtwPostFilterToTable();

    // 清空待刷新队列，避免把上一轮数据混入本轮。
    {
        std::lock_guard<std::mutex> lock(m_etwPendingMutex);
        m_etwPendingRows.clear();
    }
    // 完整信息流中转队列同样清空：锁内只交换，旧事件交给线程池释放，不在锁内逐条析构。
    {
        // retiredSpillRows：上一轮残留的中转事件，离开锁后交给线程池析构。
        auto retiredSpillRows = std::make_shared<std::deque<EtwCapturedEventRow>>();
        {
            std::lock_guard<std::mutex> spillLock(m_etwFullStreamSpillMutex);
            retiredSpillRows->swap(m_etwFullStreamSpillRows);
            m_etwFullStreamSpillRowCount.store(0, std::memory_order_release);
        }
        if (!retiredSpillRows->empty())
        {
            QThreadPool::globalInstance()->start([retiredSpillRows = std::move(retiredSpillRows)]() {});
        }
    }
    m_etwUiSkippedRows.store(0, std::memory_order_relaxed);
    m_etwSourceEventsLost.store(0, std::memory_order_relaxed);
    m_etwSourceLogBuffersLost.store(0, std::memory_order_relaxed);
    m_etwSourceRealtimeBuffersLost.store(0, std::memory_order_relaxed);
    // 新一轮表格已清空，完整信息流开启时状态行的条数随之归零。
    updateEtwFullStreamStatus(true);

    // 每轮监听开始前刷新一次 schema 缓存：
    // - 这样可以保证本轮会话基于最新事件布局重新建模；
    // - 后续同类型事件直接走缓存，不再重复调用 TDH。
    clearEtwSchemaCache();

    m_etwCaptureRunning.store(true);
    m_etwCapturePaused.store(false);
    m_etwTimelinePauseTime100ns = 0;
    m_etwCaptureStopFlag.store(false);
    m_etwSessionHandle.store(0);
    m_etwTraceHandle.store(0);
    m_etwSessionStopStatus.store(ERROR_SUCCESS);
    stopActiveKswordTraceSessionsByPrefix(QStringList{ QStringLiteral("KswordEtw") });
    m_etwSessionName = QStringLiteral("KswordEtw");

    if (m_etwCaptureProgressPid == 0)
    {
        m_etwCaptureProgressPid = kPro.addReusable(this, "监控", "ETW监听");
    }
    kPro.set(m_etwCaptureProgressPid, "准备ETW实时会话", 0, kProgress::kIndeterminateProgress);

    // 页内进度行：插在 ETW 控制栏之后，只覆盖“启动会话 → 启用 Provider → 打开事件流”，
    // 开始接收事件后收起；取消等同于停止监听，后台在逐个启用 Provider 之间检查停止标记。
    const quint64 progressRun = beginMonitorPageProgress(
        m_etwPage,
        QStringLiteral("etw_capture_progress"),
        pageRowWidget(m_etwPage, m_etwCaptureStatusLabel),
        QStringLiteral("etw_capture"),
        QStringLiteral("正在启动 ETW 会话"),
        0);
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_etwPage, QStringLiteral("etw_capture_progress")))
    {
        if (ks::ui::IsInlineProgressRunCurrent(strip, progressRun))
        {
            strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止启动 ETW 监听")));
            strip->setCancelHandler([this]() {
                stopEtwCapture();
            });
        }
    }

    m_etwCaptureStatusLabel->setText(QStringLiteral("● 监听中"));
    ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Info);
    updateEtwCaptureActionState();

    if (m_etwUiUpdateTimer != nullptr && !m_etwUiUpdateTimer->isActive())
    {
        m_etwUiUpdateTimer->start();
    }

    // 级别与关键字掩码来自捕获参数分区：级别为命名选项或 1~255 原始值（不合法时沿用最近一次合法级别），
    // 掩码为位编辑器最近一次合法值（原始框按十六进制解析，与改版前一致）。
    const UCHAR traceLevel = static_cast<UCHAR>(m_etwCaptureParameterPanel->traceLevel());
    const ULONGLONG keywordMask = static_cast<ULONGLONG>(m_etwCaptureParameterPanel->keywordMask());
    const ULONG bufferSizeKb = static_cast<ULONG>(m_etwBufferSizeSpin->value());
    const ULONG minBuffer = static_cast<ULONG>(m_etwMinBufferSpin->value());
    const ULONG maxBuffer = static_cast<ULONG>(m_etwMaxBufferSpin->value());

    {
        kLogEvent event;
        info << event
            << "[MonitorDock] 启动ETW监听, providerCount="
            << selectedProviders.size()
            << ", level="
            << static_cast<int>(traceLevel)
            << ", keywordMask=0x"
            << QString::number(static_cast<qulonglong>(keywordMask), 16).toUpper().toStdString()
            << ", bufferSizeKb="
            << bufferSizeKb
            << ", minBuffer="
            << minBuffer
            << ", maxBuffer="
            << maxBuffer
            << eol;
    }

    QPointer<MonitorDock> guardThis(this);
    m_etwCaptureThread = std::make_unique<std::thread>(
        [guardThis, selectedProviders, legacyKernelEnableFlags, traceLevel, keywordMask, bufferSizeKb, minBuffer, maxBuffer, progressRun]() {
        if (guardThis == nullptr)
        {
            return;
        }

        // postCaptureProgress：从采集线程回投启动阶段到界面线程；stageSource 为阶段中文源文，
        // done/total 为计数（total <= 0 表示忙碌滑块）；finish 为 true 时直接收起本轮进度行。
        const auto postCaptureProgress = [guardThis, progressRun](
            const QString& stageSource, const qint64 done, const qint64 total, const bool finish)
        {
            QMetaObject::invokeMethod(qApp, [guardThis, progressRun, stageSource, done, total, finish]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                if (finish)
                {
                    finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_capture_progress"), progressRun);
                    return;
                }
                updateMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_capture_progress"), progressRun,
                    stageSource, done, total);
            }, Qt::QueuedConnection);
        };

        const auto reportStopped = [guardThis, progressRun]()
        {
            QMetaObject::invokeMethod(qApp, [guardThis, progressRun]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                finishMonitorPageProgress(guardThis->m_etwPage, QStringLiteral("etw_capture_progress"), progressRun);
                const bool wasPaused = guardThis->m_etwCapturePaused.load();
                const std::uint64_t pauseEnd100ns = guardThis->m_etwTimelinePauseTime100ns;
                guardThis->m_etwCaptureRunning.store(false);
                guardThis->m_etwCapturePaused.store(false);
                if (guardThis->m_etwCaptureStopTime100ns == 0)
                {
                    guardThis->m_etwCaptureStopTime100ns = wasPaused && pauseEnd100ns != 0
                        ? pauseEnd100ns
                        : currentSystemTime100ns();
                }
                if (wasPaused && pauseEnd100ns != 0)
                {
                    guardThis->closeEtwTimelinePauseInterval(pauseEnd100ns);
                }
                guardThis->m_etwTimelinePauseTime100ns = 0;

                const std::uint64_t eventsLost = guardThis->m_etwSourceEventsLost.load(std::memory_order_relaxed);
                const bool archiveFailed = guardThis->m_etwArchiveWriteFailed.load(std::memory_order_relaxed);
                if (guardThis->m_etwCaptureStatusLabel != nullptr)
                {
                    guardThis->m_etwCaptureStatusLabel->setText(archiveFailed
                        ? QStringLiteral("● ETW归档写入失败")
                        : (eventsLost == 0
                            ? QStringLiteral("● 已停止")
                            : QStringLiteral("● ETW源事件丢失:%1").arg(static_cast<qulonglong>(eventsLost))));
                    ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel,
                        !archiveFailed && eventsLost == 0 ? ks::ui::StatusRole::Idle : ks::ui::StatusRole::Error);
                    const auto stopStatus = guardThis->m_etwSessionStopStatus.load(); // 提前取消路径也保留原logger的清退错误。
                    if (!archiveFailed && stopStatus != ERROR_SUCCESS)
                    {
                        guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 处理结束:%1").arg(stopStatus));
                        ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
                    }
                }
                guardThis->updateEtwCaptureActionState();
                if (guardThis->m_etwUiUpdateTimer != nullptr && guardThis->m_etwUiUpdateTimer->isActive())
                {
                    guardThis->m_etwUiUpdateTimer->stop();
                }
                guardThis->flushEtwPendingRows(true);
                guardThis->scheduleEtwArchiveFilterRebuild();
                kPro.set(guardThis->m_etwCaptureProgressPid, "ETW监听结束", 0, 100.0f);
            }, Qt::QueuedConnection);
        };

        const std::wstring sessionNameWide = guardThis->m_etwSessionName.toStdWString();
        const ULONG propertyBufferSize = static_cast<ULONG>(
            sizeof(EVENT_TRACE_PROPERTIES) + (sessionNameWide.size() + 1) * sizeof(wchar_t));
        std::vector<unsigned char> propertyBuffer(propertyBufferSize, 0);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());

        properties->Wnode.BufferSize = propertyBufferSize;
        properties->Wnode.ClientContext = 2; // 2=SystemTime（100ns）。
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        if (legacyKernelEnableFlags != 0)
        {
            // Kernel-Thread 与 Kernel-Image 是经典内核事件，不会出现在
            // TdhEnumerateProviders 的清单中。以私有 SystemTraceProvider 会话启用它们，
            // 同时保留普通 manifest Provider 的 EnableTraceEx2 订阅能力。
            properties->Wnode.Guid = kKswordEtwKernelSessionGuid;
            properties->LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            // 这里只建立同一系统logger；消费者准备后再UPDATE经典内核标志，避免StartTrace即产生积压。
            properties->EnableFlags = 0;
        }
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        properties->BufferSize = bufferSizeKb;
        properties->MinimumBuffers = minBuffer;
        properties->MaximumBuffers = maxBuffer;

        wchar_t* loggerNamePtr = reinterpret_cast<wchar_t*>(propertyBuffer.data() + properties->LoggerNameOffset);
        if (!sessionNameWide.empty())
        {
            ::wcscpy_s(loggerNamePtr, sessionNameWide.size() + 1, sessionNameWide.c_str());
        }

        TRACEHANDLE sessionHandle = 0;
        ULONG startStatus = ::StartTraceW(&sessionHandle, loggerNamePtr, properties);
        if (startStatus == ERROR_ALREADY_EXISTS)
        {
            ::ControlTraceW(0, loggerNamePtr, properties, EVENT_TRACE_CONTROL_STOP);
            startStatus = ::StartTraceW(&sessionHandle, loggerNamePtr, properties);
        }

        if (startStatus != ERROR_SUCCESS)
        {
            guardThis->finishEtwArchiveSession();
            postCaptureProgress(QString(), 0, 0, true);
            QMetaObject::invokeMethod(qApp, [guardThis, startStatus]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                guardThis->m_etwCaptureRunning.store(false);
                guardThis->m_etwCapturePaused.store(false);
                guardThis->m_etwTimelinePauseTime100ns = 0;
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 启动失败:%1").arg(startStatus));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
                guardThis->updateEtwCaptureActionState();
                kPro.set(guardThis->m_etwCaptureProgressPid, "ETW会话启动失败", 0, 100.0f);
            }, Qt::QueuedConnection);
            return;
        }

        guardThis->m_etwSessionHandle.store(static_cast<std::uint64_t>(sessionHandle));
        if (guardThis->m_etwCaptureStopFlag.load())
        {
            guardThis->stopOwnedEtwSession();
            guardThis->finishEtwArchiveSession();
            reportStopped();
            return;
        }

        postCaptureProgress(QStringLiteral("正在打开实时事件流"), 0, 0, false);
        // 先打开本logger的实时消费者；回调、筛选与原归档入口保持同一份实例。
        EVENT_TRACE_LOGFILEW logFile{};
        logFile.LoggerName = loggerNamePtr;
        logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logFile.EventRecordCallback = &MonitorDock::etwEventRecordCallback;
        logFile.Context = guardThis.data();

        TRACEHANDLE traceHandle = ::OpenTraceW(&logFile);
        if (traceHandle == INVALID_PROCESSTRACE_HANDLE)
        {
            const ULONG lastError = ::GetLastError(); // 在Stop或归档IO前冻结OpenTrace原错误。
            guardThis->stopOwnedEtwSession();
            guardThis->finishEtwArchiveSession();

            if (guardThis->m_etwCaptureStopFlag.load())
            {
                reportStopped(); // 用户取消先于OpenTrace完成，不把已停止会话的Open失败误报为启动失败。
                return;
            }
            postCaptureProgress(QString(), 0, 0, true);
            QMetaObject::invokeMethod(qApp, [guardThis, lastError]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                guardThis->m_etwCaptureRunning.store(false);
                guardThis->m_etwCapturePaused.store(false);
                guardThis->m_etwTimelinePauseTime100ns = 0;
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● OpenTrace失败:%1").arg(lastError));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
                guardThis->updateEtwCaptureActionState();
                kPro.set(guardThis->m_etwCaptureProgressPid, "OpenTrace失败", 0, 100.0f);
            }, Qt::QueuedConnection);
            return;
        }

        guardThis->m_etwTraceHandle.store(static_cast<std::uint64_t>(traceHandle));
        if (guardThis->m_etwCaptureStopFlag.load())
        {
            guardThis->stopOwnedEtwSession(); // 取消发生在OpenTrace发布前后均由原worker结清。
            const std::uint64_t ownedTraceHandle = guardThis->m_etwTraceHandle.exchange(0);
            if (ownedTraceHandle != 0)
            {
                ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
            }
            guardThis->finishEtwArchiveSession();
            reportStopped();
            return;
        }

        // 原worker管理唯一logger，子线程只消费这个OpenTrace句柄，启用Provider前等待其读取准备完成。
        std::mutex consumerMutex; // 保护准备信号，禁止依赖固定延时猜测消费者已启动。
        std::condition_variable consumerCondition; // 原worker等待消费线程准备，不阻塞GUI线程。
        bool consumerPrepared = false; // 只表示即将调用ProcessTrace，不冒充收到首包或无损保证。
        std::atomic_bool consumerFinished{ false }; // 消费异常提前返回时停止继续启用Provider。
        ULONG processStatus = ERROR_GEN_FAILURE; // join后读取ProcessTrace原码；未能创建线程则保留失败，实际错误单独记日志。
        std::thread consumerThread; // 本轮消费者随原worker退出而join，不detach、不另开采集源。
        auto cleanupConsumer = qScopeGuard([&]() {
            // 异常离栈也先释放logger，再关闭唯一消费句柄，最后join，避免悬挂回调访问已失效局部量。
            guardThis->stopOwnedEtwSession();
            const auto ownedTrace = guardThis->m_etwTraceHandle.exchange(0);
            if (ownedTrace != 0)
            {
                ::CloseTrace(static_cast<TRACEHANDLE>(ownedTrace));
            }
            if (consumerThread.joinable())
            {
                consumerThread.join();
            }
        });
        try
        {
            consumerThread = std::thread([&]() {
                {
                    const std::lock_guard<std::mutex> lock(consumerMutex);
                    consumerPrepared = true;
                }
                consumerCondition.notify_one();
                processStatus = ::ProcessTrace(&traceHandle, 1, nullptr, nullptr);
                consumerFinished.store(true);
            });
        }
        catch (const std::system_error& error)
        {
            kLogEvent consumerEvent; // 线程创建失败沿原清退与结束状态报告，不允许无消费者启用Provider。
            err << consumerEvent << "[MonitorDock] ETW消费线程创建失败, status=" << error.code().value() << eol;
        }

        int enableSuccessCount = 0; // 只计入消费者已准备后实际启用成功的Provider。
        if (consumerThread.joinable())
        {
            std::unique_lock<std::mutex> lock(consumerMutex); // 建立准备信号的可见性后再开始Provider订阅。
            consumerCondition.wait(lock, [&]() { return consumerPrepared; });
            lock.unlock();
            kPro.set(guardThis->m_etwCaptureProgressPid, "启用Provider", 0, 30.0f);
            if (legacyKernelEnableFlags != 0 && !guardThis->m_etwCaptureStopFlag.load() && !consumerFinished.load())
            {
                // UPDATE只传原内核标志与实时模式；其余字段为零表示不更新，保留用户已有缓冲配置。
                EVENT_TRACE_PROPERTIES kernelProperties{}; // 同一SystemTraceProvider会话的局部更新，不改StartTrace参数。
                kernelProperties.Wnode.BufferSize = sizeof(kernelProperties);
                kernelProperties.Wnode.Guid = kKswordEtwKernelSessionGuid;
                kernelProperties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                kernelProperties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                kernelProperties.EnableFlags = legacyKernelEnableFlags;
                const ULONG enableStatus = ::ControlTraceW(sessionHandle, nullptr, &kernelProperties, EVENT_TRACE_CONTROL_UPDATE);
                if (enableStatus == ERROR_SUCCESS)
                {
                    ++enableSuccessCount;
                }
                else
                {
                    kLogEvent enableEvent;
                    warn << enableEvent << "[MonitorDock] ETW内核标志启用失败, status=" << enableStatus << eol;
                }
            }
            // enabledIndex/providerTotal：已处理与待启用的 Provider 数，进度行显示真实计数。
            qint64 enabledIndex = 0;
            const qint64 providerTotal = static_cast<qint64>(selectedProviders.size());
            for (const ProviderSelection& provider : selectedProviders)
            {
                if (guardThis->m_etwCaptureStopFlag.load() || consumerFinished.load())
                {
                    break;
                }
                postCaptureProgress(QStringLiteral("正在启用 ETW Provider"), enabledIndex, providerTotal, false);
                ++enabledIndex;
                const ULONG enableStatus = ::EnableTraceEx2(sessionHandle, &provider.guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER, traceLevel, keywordMask, 0, 0, nullptr);
                if (enableStatus == ERROR_SUCCESS)
                {
                    ++enableSuccessCount;
                }
                else
                {
                    kLogEvent enableEvent; // 单项原码继续照录，未启用成功不能算作覆盖。
                    warn << enableEvent << "[MonitorDock] EnableTraceEx2失败 provider="
                        << provider.name.toStdString() << ", status=" << enableStatus << eol;
                }
            }
        }

        // 启动阶段到此结束：无论开始接收还是即将停止，都收起本轮启动进度行，持续监听不再占用进度行。
        postCaptureProgress(QString(), 0, 0, true);

        // 无可用Provider、取消或消费者提前退出时停止本logger，正常监听则由原停止入口触发结束。
        if (enableSuccessCount == 0 || guardThis->m_etwCaptureStopFlag.load() || consumerFinished.load())
        {
            if (!guardThis->stopOwnedEtwSession())
            {
                const auto ownedTrace = guardThis->m_etwTraceHandle.exchange(0); // Stop失败时打断ProcessTrace，原句柄仍留待清退。
                if (ownedTrace != 0)
                {
                    ::CloseTrace(static_cast<TRACEHANDLE>(ownedTrace));
                }
            }
        }
        else
        {
            kPro.set(guardThis->m_etwCaptureProgressPid, "ETW事件接收中", 0, 55.0f);
        }
        if (consumerThread.joinable())
        {
            consumerThread.join(); // 最后一个原回调结束后才能读logFile、关闭消费句柄并封存归档。
        }
        guardThis->stopOwnedEtwSession();
        guardThis->retainEtwLossCounts(logFile.EventsLost, 0, 0); // 不用消费端较小值覆盖Stop返回的真实累计数。
        const auto ownedTraceHandle = guardThis->m_etwTraceHandle.exchange(0);
        if (ownedTraceHandle != 0)
        {
            ::CloseTrace(static_cast<TRACEHANDLE>(ownedTraceHandle));
        }
        guardThis->finishEtwArchiveSession();
        cleanupConsumer.dismiss(); // 正常清退已完成；发布结束状态后不再做隐式Stop或修改计数。

        QMetaObject::invokeMethod(qApp, [guardThis, processStatus, enableSuccessCount]() {
            if (guardThis == nullptr)
            {
                return;
            }
            const bool wasPaused = guardThis->m_etwCapturePaused.load();
            const std::uint64_t pauseEnd100ns = guardThis->m_etwTimelinePauseTime100ns;
            guardThis->m_etwCaptureRunning.store(false);
            guardThis->m_etwCapturePaused.store(false);
            if (guardThis->m_etwCaptureStopTime100ns == 0)
            {
                guardThis->m_etwCaptureStopTime100ns = wasPaused && pauseEnd100ns != 0
                    ? pauseEnd100ns
                    : currentSystemTime100ns();
            }
            if (wasPaused && pauseEnd100ns != 0)
            {
                guardThis->closeEtwTimelinePauseInterval(pauseEnd100ns);
            }
            guardThis->m_etwTimelinePauseTime100ns = 0;

            // GUI停止入口可能正在完成同一次ControlTrace；在它返回后的队列回调中读取最终累计值。
            const auto eventsLost = guardThis->m_etwSourceEventsLost.load(std::memory_order_relaxed);
            const auto stopStatus = guardThis->m_etwSessionStopStatus.load(); // 消费结束不代表logger停止必然成功。
            if (guardThis->m_etwArchiveWriteFailed.load(std::memory_order_relaxed))
            {
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● ETW归档写入失败"));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
            else if (stopStatus != ERROR_SUCCESS)
            {
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 处理结束:%1").arg(stopStatus));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
            else if (eventsLost != 0)
            {
                guardThis->m_etwCaptureStatusLabel->setText(
                    QStringLiteral("● ETW源事件丢失:%1").arg(eventsLost));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
            else if (enableSuccessCount == 0 && !guardThis->m_etwCaptureStopFlag.load() && processStatus == ERROR_SUCCESS)
            {
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 无可用Provider"));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
            else if (processStatus == ERROR_SUCCESS)
            {
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 已停止"));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Idle);
            }
            else
            {
                guardThis->m_etwCaptureStatusLabel->setText(QStringLiteral("● 处理结束:%1").arg(processStatus));
                ks::ui::ApplyStatusRole(guardThis->m_etwCaptureStatusLabel, ks::ui::StatusRole::Warning);
            }
            guardThis->updateEtwCaptureActionState();
            if (guardThis->m_etwUiUpdateTimer != nullptr && guardThis->m_etwUiUpdateTimer->isActive())
            {
                guardThis->m_etwUiUpdateTimer->stop();
            }
            guardThis->flushEtwPendingRows(true);
            guardThis->scheduleEtwArchiveFilterRebuild();
            if (eventsLost != 0)
            {
                kLogEvent lostEvent;
                err << lostEvent
                    << "[MonitorDock] ETW源报告事件丢失, eventsLost="
                    << eventsLost
                    << eol;
            }
            kPro.set(guardThis->m_etwCaptureProgressPid, "ETW监听结束", 0, 100.0f);
        }, Qt::QueuedConnection);
    });
}

void MonitorDock::stopEtwCapture()
{
    // 用户停止：监听启动进度行立即收起（之后迟到的阶段更新因轮次已结束被丢弃）。
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_etwPage, QStringLiteral("etw_capture_progress")))
    {
        ks::ui::FinishInlineProgressOwner(strip, QStringLiteral("etw_capture"));
    }
    stopEtwCaptureInternal(false);
}

// 输入三项同logger累计数，供原消费与停止路径调用；输出仅更新事实，不推算未报告的事件损失。
void MonitorDock::retainEtwLossCounts(const std::uint64_t eventsLost,
    const std::uint64_t logBuffersLost, const std::uint64_t realtimeBuffersLost)
{
    const auto retainMaximum = [](std::atomic<std::uint64_t>& counter, const std::uint64_t observed) {
        auto previous = counter.load(std::memory_order_relaxed); // 各来源报告同一累计计数，使用原子最大值避免回退或重复相加。
        while (previous < observed && !counter.compare_exchange_weak(previous, observed, std::memory_order_relaxed))
        {
        }
    };
    retainMaximum(m_etwSourceEventsLost, eventsLost);
    retainMaximum(m_etwSourceLogBuffersLost, logBuffersLost);
    retainMaximum(m_etwSourceRealtimeBuffersLost, realtimeBuffersLost);
}

// 原worker及停止按钮共用的logger清退入口；返回停止是否成功，失败仍保留本页句柄供后续重试。
bool MonitorDock::stopOwnedEtwSession()
{
    const std::lock_guard<std::mutex> lock(m_etwSessionStopMutex); // 原worker需等停止入口完整保存统计再结束这一轮。
    const auto ownedSession = m_etwSessionHandle.exchange(0); // 只领取本页当前会话，不按名字停止另一个新logger。
    if (ownedSession == 0)
    {
        return true;
    }
    const std::wstring sessionNameWide = m_etwSessionName.toStdWString(); // 同一轮会话的稳定logger名称。
    std::vector<unsigned char> propertyBuffer(sizeof(EVENT_TRACE_PROPERTIES)
        + (sessionNameWide.size() + 1) * sizeof(wchar_t), 0); // Stop返回实际累计丢失计数的缓冲区。
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propertyBuffer.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(propertyBuffer.size());
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    auto* loggerNamePtr = reinterpret_cast<wchar_t*>(propertyBuffer.data() + properties->LoggerNameOffset);
    ::wcscpy_s(loggerNamePtr, sessionNameWide.size() + 1, sessionNameWide.c_str());

    const ULONG stopStatus = ::ControlTraceW(static_cast<TRACEHANDLE>(ownedSession), nullptr,
        properties, EVENT_TRACE_CONTROL_STOP); // 成功Stop让原ProcessTrace自然排空退出，随后原worker负责join。
    if (stopStatus == ERROR_SUCCESS)
    {
        m_etwSessionStopStatus.store(ERROR_SUCCESS);
        retainEtwLossCounts(properties->EventsLost, properties->LogBuffersLost, properties->RealTimeBuffersLost);
        kLogEvent stopEvent; // 原生事件损失与两类缓冲损失分别记录，不把缺失写成零或相加成事件条数。
        info << stopEvent << "[MonitorDock] ETW会话停止, eventsLost=" << properties->EventsLost
            << ", logBuffersLost=" << properties->LogBuffersLost
            << ", realtimeBuffersLost=" << properties->RealTimeBuffersLost << eol;
        return true;
    }
    if (stopStatus == ERROR_WMI_INSTANCE_NOT_FOUND)
    {
        m_etwSessionStopStatus.store(ERROR_SUCCESS);
        return true; // 会话已经退出，不能使用本次未返回的properties覆盖既有丢失值。
    }

    std::uint64_t empty = 0; // 真正失败保留原句柄，不能把未释放会话静默报告为已释放。
    m_etwSessionHandle.compare_exchange_strong(empty, ownedSession);
    m_etwSessionStopStatus.store(stopStatus);
    kLogEvent stopEvent;
    err << stopEvent << "[MonitorDock] ETW会话停止失败, status=" << stopStatus << eol;
    return false;
}

void MonitorDock::stopEtwCaptureInternal(bool waitForThread)
{
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] 停止ETW请求, waitForThread="
            << (waitForThread ? "true" : "false")
            << eol;
    }

    m_etwCaptureStopFlag.store(true);
    if (m_etwCaptureRunning.load() && m_etwCaptureStopTime100ns == 0)
    {
        // 停止按钮按下时立即冻结时间轴右边界，避免等待后台线程退出期间继续扩大窗口。
        m_etwCaptureStopTime100ns = m_etwCapturePaused.load() && m_etwTimelinePauseTime100ns != 0
            ? m_etwTimelinePauseTime100ns
            : currentSystemTime100ns();
        refreshEtwTimelineRange(true);
    }

    // 先Stop同一logger并保留其计数，让消费者完成末尾缓冲处理；正常路径由原worker在join后CloseTrace。
    if (!stopOwnedEtwSession())
    {
        const auto ownedTrace = m_etwTraceHandle.exchange(0); // Stop真实失败时才强制打断读取，原worker仍会重试会话清退。
        if (ownedTrace != 0)
        {
            ::CloseTrace(static_cast<TRACEHANDLE>(ownedTrace));
        }
    }

    if (m_etwCaptureThread == nullptr || !m_etwCaptureThread->joinable())
    {
        // 没有后台线程时也可能处于暂停状态，停止边界应沿用暂停冻结点。
        const bool wasPaused = m_etwCapturePaused.load();
        const std::uint64_t pauseEnd100ns = m_etwTimelinePauseTime100ns;
        if (m_etwCaptureStopTime100ns == 0 && wasPaused && pauseEnd100ns != 0)
        {
            m_etwCaptureStopTime100ns = pauseEnd100ns;
        }
        if (wasPaused && pauseEnd100ns != 0)
        {
            closeEtwTimelinePauseInterval(pauseEnd100ns);
        }
        m_etwCaptureThread.reset();
        m_etwCaptureRunning.store(false);
        m_etwCapturePaused.store(false);
        m_etwTimelinePauseTime100ns = 0;
        if (m_etwCaptureStatusLabel != nullptr)
        {
            const std::uint64_t eventsLost = m_etwSourceEventsLost.load(std::memory_order_relaxed);
            const bool archiveFailed = m_etwArchiveWriteFailed.load(std::memory_order_relaxed);
            m_etwCaptureStatusLabel->setText(archiveFailed
                ? QStringLiteral("● ETW归档写入失败")
                : (eventsLost == 0
                    ? QStringLiteral("● 已停止")
                    : QStringLiteral("● ETW源事件丢失:%1").arg(static_cast<qulonglong>(eventsLost))));
            ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel,
                !archiveFailed && eventsLost == 0 ? ks::ui::StatusRole::Idle : ks::ui::StatusRole::Error);
            const auto stopStatus = m_etwSessionStopStatus.load(); // 无后台线程也不能把遗留logger清退失败显示为已停止。
            if (!archiveFailed && stopStatus != ERROR_SUCCESS)
            {
                m_etwCaptureStatusLabel->setText(QStringLiteral("● 处理结束:%1").arg(stopStatus));
                ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
        }
        if (m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->stop();
        }
        flushEtwPendingRows(true);
        scheduleEtwArchiveFilterRebuild();
        updateEtwCaptureActionState();
        kLogEvent event;
        dbg << event
            << "[MonitorDock] 停止ETW：当前无活动线程。"
            << eol;
        return;
    }

    if (waitForThread)
    {
        // 同步停止可能来自析构路径，先保存暂停边界再清除暂停状态。
        const bool wasPaused = m_etwCapturePaused.load();
        const std::uint64_t pauseEnd100ns = m_etwTimelinePauseTime100ns;
        if (m_etwCaptureStopTime100ns == 0 && wasPaused && pauseEnd100ns != 0)
        {
            m_etwCaptureStopTime100ns = pauseEnd100ns;
        }
        if (wasPaused && pauseEnd100ns != 0)
        {
            closeEtwTimelinePauseInterval(pauseEnd100ns);
        }
        // 析构路径：同步等待线程退出，确保对象销毁前完全回收 ETW 线程。
        m_etwCaptureThread->join();
        m_etwCaptureThread.reset();
        m_etwCaptureRunning.store(false);
        m_etwCapturePaused.store(false);
        m_etwTimelinePauseTime100ns = 0;
        if (m_etwCaptureStatusLabel != nullptr)
        {
            const std::uint64_t eventsLost = m_etwSourceEventsLost.load(std::memory_order_relaxed);
            const bool archiveFailed = m_etwArchiveWriteFailed.load(std::memory_order_relaxed);
            m_etwCaptureStatusLabel->setText(archiveFailed
                ? QStringLiteral("● ETW归档写入失败")
                : (eventsLost == 0
                    ? QStringLiteral("● 已停止")
                    : QStringLiteral("● ETW源事件丢失:%1").arg(static_cast<qulonglong>(eventsLost))));
            ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel,
                !archiveFailed && eventsLost == 0 ? ks::ui::StatusRole::Idle : ks::ui::StatusRole::Error);
            const auto stopStatus = m_etwSessionStopStatus.load(); // 同步join后使用原worker最后一次清退状态。
            if (!archiveFailed && stopStatus != ERROR_SUCCESS)
            {
                m_etwCaptureStatusLabel->setText(QStringLiteral("● 处理结束:%1").arg(stopStatus));
                ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Error);
            }
        }
        if (m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->stop();
        }
        flushEtwPendingRows(true);
        scheduleEtwArchiveFilterRebuild();
        updateEtwCaptureActionState();
        kLogEvent event;
        info << event
            << "[MonitorDock] 停止ETW：同步等待线程结束完成。"
            << eol;
        return;
    }

    // 交互路径只请求停止，线程所有权必须保留给析构路径。
    if (m_etwCaptureStatusLabel != nullptr)
    {
        m_etwCaptureStatusLabel->setText(QStringLiteral("● 停止中..."));
        ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Warning);
    }
    if (m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
    {
        m_etwUiUpdateTimer->stop();
    }
    updateEtwCaptureActionState();
}

void MonitorDock::setEtwCapturePaused(bool paused)
{
    if (!m_etwCaptureRunning.load())
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] 忽略ETW暂停操作：监听未运行。"
            << eol;
        return;
    }

    if (paused)
    {
        if (m_etwCapturePaused.load() && m_etwTimelinePauseTime100ns != 0)
        {
            return;
        }
        // 暂停时记录原始时间点，时间轴坐标会在映射时扣除这段等待时间。
        m_etwTimelinePauseTime100ns = currentSystemTime100ns();
        if (m_etwTimelinePauseTime100ns <= m_etwCaptureStartTime100ns)
        {
            m_etwTimelinePauseTime100ns = m_etwCaptureStartTime100ns + 1;
        }
        m_etwCapturePaused.store(true);
        // 立即冻结 UI 镜像。待刷新队列完整保留，继续监听后再恢复分批显示。
        if (m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->stop();
        }
        m_etwArchiveFilterTicket.fetch_add(1, std::memory_order_relaxed);
        if (m_etwArchiveFilterDebounceTimer != nullptr)
        {
            m_etwArchiveFilterDebounceTimer->stop();
        }
        refreshEtwTimelineRange(false);
        m_etwCaptureStatusLabel->setText(QStringLiteral("● 已暂停"));
        ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Warning);
    }
    else
    {
        // 继续监听时固化暂停区间；后续时间轴把该区间从可见时长中扣除。
        const std::uint64_t resumeTime100ns = currentSystemTime100ns();
        closeEtwTimelinePauseInterval(resumeTime100ns);
        m_etwCapturePaused.store(false);
        m_etwTimelinePauseTime100ns = 0;
        if (m_etwUiUpdateTimer != nullptr && !m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->start();
        }
        refreshEtwTimelineRange(false);
        refreshEtwTimelinePoints();
        if (m_etwPostSimpleFilterCompiled.hasAnyCondition()
            || !m_etwPostFilterCompiledGroupList.empty()
            || isEtwTimelineFilterActive())
        {
            scheduleEtwArchiveFilterRebuild();
        }
        m_etwCaptureStatusLabel->setText(QStringLiteral("● 监听中"));
        ks::ui::ApplyStatusRole(m_etwCaptureStatusLabel, ks::ui::StatusRole::Info);
    }
    updateEtwCaptureActionState();

    kLogEvent event;
    info << event
        << "[MonitorDock] ETW暂停状态变更, paused="
        << (paused ? "true" : "false")
        << eol;
}

void MonitorDock::updateEtwCaptureActionState()
{
    const bool running = m_etwCaptureRunning.load();
    const bool paused = m_etwCapturePaused.load();

    if (m_etwStartButton != nullptr)
    {
        m_etwStartButton->setEnabled(!running || paused);
        m_etwStartButton->setIcon(QIcon(paused
            ? QStringLiteral(":/Icon/process_resume.svg")
            : QStringLiteral(":/Icon/process_start.svg")));
        m_etwStartButton->setToolTip(paused
            ? QStringLiteral("继续监听")
            : QStringLiteral("开始监听"));
    }

    if (m_etwStopButton != nullptr)
    {
        m_etwStopButton->setEnabled(running);
    }

    if (m_etwPauseButton != nullptr)
    {
        m_etwPauseButton->setEnabled(running && !paused);
        m_etwPauseButton->setIcon(QIcon(QStringLiteral(":/Icon/process_pause.svg")));
        m_etwPauseButton->setToolTip(QStringLiteral("暂停监听"));
    }
}

void MonitorDock::flushEtwPendingRows(const bool captureFinished)
{
    if (!m_etwEventTable || !m_etwEventTable->isVisible()) return;
    if (m_etwSnapshotProjection) { scheduleEtwSnapshotProjection(); return; }
    if (!captureFinished && m_etwCapturePaused.load())
    {
        // 防止暂停前已经投递到事件循环的最后一次 timeout 继续排空队列。
        return;
    }

    // 菜单屏障必须位于 pending drain 和时间轴/表格任何变更之前。周期 timeout
    // 只保留最新重试；captureFinished 也随最后一次重试传递。
    const QPointer<MonitorDock> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        captureFinished
            ? QStringLiteral("monitor-etw-event-flush-final")
            : QStringLiteral("monitor-etw-event-flush-periodic"),
        { m_etwEventTable },
        [guardThis, captureFinished]()
        {
            if (!guardThis.isNull())
            {
                guardThis->flushEtwPendingRows(captureFinished);
            }
        }))
    {
        return;
    }

    // 每 50ms 最多创建 32 行（224 个 QTableWidgetItem），将主线程表格构造控制在约 640 行/秒。
    // UI 队列只承担实时镜像，未显示事件仍完整保存在磁盘归档中。
    // 表格行数上限见 kEtwLiveRowLimit / kEtwLiveTrimThresholdRows；完整信息流开启时不裁剪，每批处理量仍是 32 行。
    constexpr std::size_t kMaxRowsPerFlush = 32;
    // fullStreamEnabled：本次刷新使用的完整信息流开关快照（UI 线程）。
    const bool fullStreamEnabled = m_etwFullStreamEnabled.load(std::memory_order_acquire);

    std::vector<EtwCapturedEventRow> rows;
    // pendingRowsAfterTake：取走本批后主队列剩余条数，用于判断停止后的分帧排空是否已到最后一批。
    std::size_t pendingRowsAfterTake = 0;
    {
        std::lock_guard<std::mutex> lock(m_etwPendingMutex);
        // 先把完整信息流中转队列按顺序接到主队列尾部（中转为空时只读一个原子计数）。
        absorbEtwFullStreamSpillLocked();
        const std::size_t flushCount = std::min(kMaxRowsPerFlush, m_etwPendingRows.size());
        rows.reserve(flushCount);
        for (std::size_t rowIndex = 0; rowIndex < flushCount; ++rowIndex)
        {
            rows.push_back(std::move(m_etwPendingRows.front()));
            m_etwPendingRows.pop_front();
        }
        pendingRowsAfterTake = m_etwPendingRows.size();
    }

    // 当前规则可能在事件进入 UI 队列后发生变化。只筛选本帧的少量镜像行，
    // 全量结果仍由后台归档扫描负责，避免在主线程反复遍历历史表格。
    const bool hasPostRules = m_etwPostSimpleFilterCompiled.hasAnyCondition()
        || !m_etwPostFilterCompiledGroupList.empty();
    const bool timelineFilterActive = isEtwTimelineFilterActive();
    if (hasPostRules || timelineFilterActive)
    {
        rows.erase(
            std::remove_if(
                rows.begin(),
                rows.end(),
                [this, timelineFilterActive](const EtwCapturedEventRow& rowData) {
                    bool matches = etwFilterStageMatches(
                        m_etwPostSimpleFilterCompiled,
                        m_etwPostFilterCompiledGroupList,
                        rowData);
                    if (matches && timelineFilterActive)
                    {
                        const std::uint64_t timestamp100ns = etwRawTimestampToTimelineTimestamp(
                            rowData.timestampValue);
                        matches = timestamp100ns >= m_etwTimelineSelectionStart100ns
                            && timestamp100ns <= m_etwTimelineSelectionEnd100ns;
                    }
                    return !matches;
                }),
            rows.end());
    }

    // 时间轴重推间隔：关闭完整信息流时固定 250ms；开启且点数很多时按点数放宽（见 etwTimelineRefreshIntervalMs）。
    const bool timelineIntervalExpired = !m_etwTimelineRefreshTimer.isValid()
        || m_etwTimelineRefreshTimer.hasExpired(etwTimelineRefreshIntervalMs());
    // 停止后的分帧排空：关闭时沿用原规则每批都刷新；开启时只在最后一批强制刷新，
    // 避免积压很多时每 16ms 复制一次全量点集卡住界面。
    const bool refreshTimeline = timelineIntervalExpired
        || (captureFinished && (!fullStreamEnabled || pendingRowsAfterTake == 0));

    if (rows.empty())
    {
        // 空刷新在暂停时不推进范围、不重推点集，防止瀑布流右边界持续压缩既有事件。
        const bool paused = m_etwCapturePaused.load();
        if (refreshTimeline && (captureFinished || !paused))
        {
            refreshEtwTimelineRange(captureFinished);
            refreshEtwTimelinePoints();
            m_etwTimelineRefreshTimer.restart();
        }
        // 全表重算筛选：关闭时沿用原规则；完整信息流开启且表格超过原上限时跳过，
        // 新行进表前已按当前筛选过滤，规则或时间窗变化会走后台归档重建，结果不受影响。
        const bool tableWithinOriginalLimit = m_etwEventTable->model()->rowCount() <= kEtwLiveRowLimit;
        if ((!fullStreamEnabled || tableWithinOriginalLimit)
            && (captureFinished || (!paused && isEtwTimelineFilterActive())))
        {
            applyEtwPostFilterToTable();
        }

        if (captureFinished && m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->stop();
        }
        updateEtwFullStreamStatus(captureFinished);
        return;
    }

    // 一次只追加受限批次。setUpdatesEnabled 仅抑制重绘，真正的限流由 kMaxRowsPerFlush 完成。
    m_etwEventTable->setUpdatesEnabled(false);

    // 先腾出固定结果窗口空间，再批量扩展行数，避免 insertRow/removeRow 循环触发大量模型和布局更新。
    // 完整信息流开启时不裁剪旧行。
    const int projectedRowCount = m_etwEventTable->model()->rowCount() + static_cast<int>(rows.size());
    const int overflowCount = (!fullStreamEnabled && projectedRowCount > kEtwLiveTrimThresholdRows)
        ? projectedRowCount - kEtwLiveRowLimit
        : 0;
    if (overflowCount > kEtwLiveRowLimit)
    {
        // 刚关闭完整信息流、表格仍有大量旧行时：整体换成最新的若干行，旧行交给线程池释放，
        // 不在界面线程逐行移出几十万行。
        trimEtwLiveRowsToCount(kEtwLiveRowLimit - static_cast<int>(rows.size()));
    }
    else if (overflowCount > 0)
    {
        static_cast<EtwEventTableModel*>(m_etwEventTable->model())->trimFront(overflowCount);
        for (int rowIndex = 0; rowIndex < overflowCount && !m_etwTimelineEventPoints.empty(); ++rowIndex)
        {
            m_etwTimelineEventPoints.pop_front();
        }
    }

    auto* eventModel = static_cast<EtwEventTableModel*>(m_etwEventTable->model());
    eventModel->beginAppend(static_cast<int>(rows.size()));
    for (std::size_t rowIndex = 0; rowIndex < rows.size(); ++rowIndex)
    {
        EtwCapturedEventRow& rowData = rows[rowIndex];
        m_etwCapturedRows.push_back(std::move(rowData));
        EtwCapturedEventRow& captured = m_etwCapturedRows.back();

        // 时间轴使用宿主转换后的有效运行时间，机器身份不借翻译后的类别词。
        ProcessTraceTimelineEventPoint pointValue = ks::ui::MakeEtwTimelinePoint(
            etwRawTimestampToTimelineTimestamp(captured.timestampValue),
            etwProviderDisplayName(captured.providerGuid, captured.providerName, captured.opcode),
            captured.eventName, etwTimelineTypeFromCapturedRow(captured));
        m_etwTimelineEventPoints.push_back(std::move(pointValue));
    }

    eventModel->endAppend();
    // m_etwCapturedRows 与 m_etwTimelineEventPoints 已在追加前同步批量裁剪，
    // 行号仍能一一对应，无需逐行 erase(begin())。
    if (refreshTimeline)
    {
        refreshEtwTimelineRange(captureFinished);
        refreshEtwTimelinePoints();
        m_etwTimelineRefreshTimer.restart();
    }
    m_etwEventTable->setUpdatesEnabled(true);
    m_etwEventTable->scrollToBottom();
    m_etwEventTable->viewport()->update();

    updateEtwFullStreamStatus(false);

    if (captureFinished)
    {
        bool hasPendingRows = false;
        {
            std::lock_guard<std::mutex> lock(m_etwPendingMutex);
            // 中转队列里尚未接回的事件同样算作待排空。
            hasPendingRows = !m_etwPendingRows.empty()
                || m_etwFullStreamSpillRowCount.load(std::memory_order_acquire) != 0;
        }

        // 停止监听后仍可能有一个批次在队列中。分帧排空，避免“停止”操作再次卡住 UI。
        if (hasPendingRows && !m_etwCaptureRunning.load())
        {
            QTimer::singleShot(16, this, [this]() {
                if (!m_etwCaptureRunning.load())
                {
                    flushEtwPendingRows(true);
                }
            });
        }
        else if (!hasPendingRows && m_etwUiUpdateTimer != nullptr && m_etwUiUpdateTimer->isActive())
        {
            m_etwUiUpdateTimer->stop();
        }
    }
}

void MonitorDock::trimEtwLiveRowsToCount(const int keepRowCount)
{
    // 后台筛选结果正在分批投影时，投影游标依赖当前表格行号，此时不能改表；投影结束时会再次调用本函数。
    if (m_etwEventTable == nullptr || m_etwSnapshotProjection)
    {
        return;
    }

    // keepCount：实际保留的最新行数；负数按 0 处理。
    const std::size_t keepCount = static_cast<std::size_t>(std::max(0, keepRowCount));
    if (m_etwCapturedRows.size() <= keepCount)
    {
        return;
    }

    // 第一步：把最新的 keepCount 行移到新容器；其余旧行随原容器整体交给线程池释放（见模型 replace）。
    std::deque<EtwCapturedEventRow> keptRows;
    const auto keptRowBegin = m_etwCapturedRows.end() - static_cast<std::ptrdiff_t>(keepCount);
    for (auto rowIterator = keptRowBegin; rowIterator != m_etwCapturedRows.end(); ++rowIterator)
    {
        keptRows.push_back(std::move(*rowIterator));
    }
    static_cast<EtwEventTableModel*>(m_etwEventTable->model())->replace(std::move(keptRows));

    // 第二步：时间轴点与表格行一一对应，同样只保留最新的 keepCount 个，旧点交给线程池释放。
    if (m_etwTimelineEventPoints.size() > keepCount)
    {
        // keptPoints：保留下来的最新时间轴点。
        std::deque<ProcessTraceTimelineEventPoint> keptPoints;
        const auto keptPointBegin = m_etwTimelineEventPoints.end() - static_cast<std::ptrdiff_t>(keepCount);
        for (auto pointIterator = keptPointBegin; pointIterator != m_etwTimelineEventPoints.end(); ++pointIterator)
        {
            keptPoints.push_back(std::move(*pointIterator));
        }
        // retiredPoints：被淘汰的旧点容器，离开界面线程后析构。
        auto retiredPoints = std::make_shared<std::deque<ProcessTraceTimelineEventPoint>>();
        retiredPoints->swap(m_etwTimelineEventPoints);
        m_etwTimelineEventPoints.swap(keptPoints);
        QThreadPool::globalInstance()->start([retiredPoints = std::move(retiredPoints)]() {});
    }

    // 第三步：表格已整体替换，滚到最新一行；时间轴点集随下一次节流刷新重推。
    m_etwEventTable->scrollToBottom();

    kLogEvent event;
    info << event
        << "[MonitorDock] ETW表格按原上限裁剪, keepRows="
        << keepCount
        << eol;
}

void MonitorDock::applyEtwTimelineSelection(
    const std::uint64_t start100ns,
    const std::uint64_t end100ns)
{
    // 时间轴控件只解释鼠标/滚轮动作，表格可见性仍交给 ETW 后置筛选统一处理。
    // 这里保存的是“扣除暂停段后的有效时间戳”，表格筛选时会把事件原始时间映射后比较。
    m_etwTimelineSelectionStart100ns = std::min(start100ns, end100ns);
    m_etwTimelineSelectionEnd100ns = std::max(start100ns, end100ns);
    m_etwTimelineUserSelectionActive = m_etwTimelineWidget != nullptr
        && m_etwTimelineWidget->hasUserAdjustedSelection();
    scheduleEtwArchiveFilterRebuild();
}

std::uint64_t MonitorDock::etwRawTimestampToTimelineTimestamp(const std::uint64_t rawTimestamp100ns) const
{
    if (m_etwCaptureStartTime100ns == 0 || rawTimestamp100ns <= m_etwCaptureStartTime100ns)
    {
        return m_etwCaptureStartTime100ns;
    }

    // pausedDuration100ns 统计 rawTimestamp100ns 之前已经消耗在暂停状态里的时长。
    std::uint64_t pausedDuration100ns = 0;
    for (const auto& pauseInterval : m_etwTimelinePauseIntervals)
    {
        const std::uint64_t pauseStart100ns = pauseInterval.first;
        const std::uint64_t pauseEnd100ns = pauseInterval.second;
        if (pauseEnd100ns <= pauseStart100ns || rawTimestamp100ns <= pauseStart100ns)
        {
            continue;
        }

        const std::uint64_t effectivePauseEnd100ns = std::min(rawTimestamp100ns, pauseEnd100ns);
        pausedDuration100ns += effectivePauseEnd100ns - pauseStart100ns;
    }

    // 当前仍处于暂停时，把暂停起点到当前边界这段也从右边界显示时间里扣掉。
    if (m_etwCapturePaused.load() && m_etwTimelinePauseTime100ns != 0 && rawTimestamp100ns > m_etwTimelinePauseTime100ns)
    {
        pausedDuration100ns += rawTimestamp100ns - m_etwTimelinePauseTime100ns;
    }

    const std::uint64_t rawElapsed100ns = rawTimestamp100ns - m_etwCaptureStartTime100ns;
    const std::uint64_t effectiveElapsed100ns = rawElapsed100ns > pausedDuration100ns
        ? rawElapsed100ns - pausedDuration100ns
        : 0;
    return m_etwCaptureStartTime100ns + effectiveElapsed100ns;
}

void MonitorDock::closeEtwTimelinePauseInterval(const std::uint64_t resumeTime100ns)
{
    if (m_etwTimelinePauseTime100ns == 0 || resumeTime100ns <= m_etwTimelinePauseTime100ns)
    {
        return;
    }

    // 区间保存原始 ETW 绝对时间，映射函数统一把其换算为有效运行时间。
    m_etwTimelinePauseIntervals.emplace_back(m_etwTimelinePauseTime100ns, resumeTime100ns);
}

void MonitorDock::refreshEtwTimelineRange(const bool captureFinished)
{
    if (m_etwTimelineWidget == nullptr || m_etwCaptureStartTime100ns == 0)
    {
        return;
    }

    // captureEndRaw100ns：
    // - 停止后固定到停止瞬间，避免用户复查时选区继续漂移；
    // - 暂停时固定到暂停瞬间，避免瀑布流在无新事件时被不断压缩；
    // - 正常监听时才使用当前系统时间推进右边界。
    std::uint64_t captureEndRaw100ns = currentSystemTime100ns();
    if (captureFinished && m_etwCaptureStopTime100ns != 0)
    {
        captureEndRaw100ns = m_etwCaptureStopTime100ns;
    }
    else if (m_etwCapturePaused.load() && m_etwTimelinePauseTime100ns != 0)
    {
        captureEndRaw100ns = m_etwTimelinePauseTime100ns;
    }
    if (captureEndRaw100ns <= m_etwCaptureStartTime100ns)
    {
        captureEndRaw100ns = m_etwCaptureStartTime100ns + 1;
    }

    std::uint64_t captureEnd100ns = etwRawTimestampToTimelineTimestamp(captureEndRaw100ns);
    if (captureEnd100ns <= m_etwCaptureStartTime100ns)
    {
        captureEnd100ns = m_etwCaptureStartTime100ns + 1;
    }

    m_etwTimelineWidget->setCaptureRange(m_etwCaptureStartTime100ns, captureEnd100ns);
    m_etwTimelineSelectionStart100ns = m_etwTimelineWidget->selectionStart100ns();
    m_etwTimelineSelectionEnd100ns = m_etwTimelineWidget->selectionEnd100ns();
}

void MonitorDock::refreshEtwTimelinePoints()
{
    if (m_etwTimelineWidget == nullptr)
    {
        return;
    }

    // 控件保留 vector API，ETW 侧使用 deque 以便 O(1) 淘汰最旧事件。
    // 时间轴按节流周期刷新，避免每个 UI 批次复制并重绘完整点集。
    std::vector<ProcessTraceTimelineEventPoint> pointSnapshot;
    pointSnapshot.reserve(m_etwTimelineEventPoints.size());
    pointSnapshot.insert(
        pointSnapshot.end(),
        m_etwTimelineEventPoints.begin(),
        m_etwTimelineEventPoints.end());
    m_etwTimelineWidget->setEventPoints(pointSnapshot);
}

bool MonitorDock::isEtwTimelineFilterActive() const
{
    if (m_etwCaptureStartTime100ns == 0
        || !m_etwTimelineUserSelectionActive
        || m_etwTimelineSelectionStart100ns == 0
        || m_etwTimelineSelectionEnd100ns == 0
        || m_etwTimelineSelectionEnd100ns <= m_etwTimelineSelectionStart100ns)
    {
        return false;
    }

    std::uint64_t effectiveEndRaw100ns = currentSystemTime100ns();
    if (m_etwCaptureStopTime100ns != 0)
    {
        effectiveEndRaw100ns = m_etwCaptureStopTime100ns;
    }
    else if (m_etwCapturePaused.load() && m_etwTimelinePauseTime100ns != 0)
    {
        effectiveEndRaw100ns = m_etwTimelinePauseTime100ns;
    }
    std::uint64_t effectiveEnd100ns = etwRawTimestampToTimelineTimestamp(effectiveEndRaw100ns);
    if (effectiveEnd100ns <= m_etwCaptureStartTime100ns)
    {
        return false;
    }

    // 全范围选区不是筛选条件；只有用户主动缩小或平移窗口后才隐藏时间窗口外的事件。
    return m_etwTimelineSelectionStart100ns > m_etwCaptureStartTime100ns
        || m_etwTimelineSelectionEnd100ns < effectiveEnd100ns;
}



void MonitorDock::exportEtwRowsToTsv(const bool visibleOnly)
{
    const auto archiveMetadata = m_etwArchiveMetadata.snapshot();
    const bool hasArchiveRows = !archiveMetadata.directory.trimmed().isEmpty()
        && archiveMetadata.acceptedSequence != 0;

    if (hasArchiveRows)
    {
        const QString defaultName = QStringLiteral("etw_events_%1.tsv")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss")));
        const QString path = QFileDialog::getSaveFileName(
            this,
            QStringLiteral("导出ETW结果"),
            defaultName,
            QStringLiteral("TSV文件 (*.tsv);;文本文件 (*.txt)"));
        if (path.trimmed().isEmpty())
        {
            return;
        }

        QStringList header;
        if (m_etwEventTable != nullptr)
        {
            for (int col = 0; col < m_etwEventTable->model()->columnCount(); ++col)
            {
                header << m_etwEventTable->model()->headerData(col, Qt::Horizontal).toString();
            }
        }
        if (header.isEmpty())
        {
            header = QStringList{
                QStringLiteral("时间"), QStringLiteral("Provider"), QStringLiteral("事件ID"),
                QStringLiteral("事件名称"), QStringLiteral("关联PID/TID"), QStringLiteral("详情"),
                QStringLiteral("ActivityId")
            };
        }

        const EtwSimpleFilterCompiled postSimpleFilter = m_etwPostSimpleFilterCompiled;
        const std::vector<EtwFilterRuleGroupCompiled> postFilterGroups = m_etwPostFilterCompiledGroupList;
        const bool timelineFilterActive = visibleOnly && isEtwTimelineFilterActive();
        const std::uint64_t captureStart100ns = m_etwCaptureStartTime100ns;
        const std::uint64_t selectionStart100ns = m_etwTimelineSelectionStart100ns;
        const std::uint64_t selectionEnd100ns = m_etwTimelineSelectionEnd100ns;
        const std::vector<std::pair<std::uint64_t, std::uint64_t>> pauseIntervals =
            m_etwTimelinePauseIntervals;
        const bool capturePaused = m_etwCapturePaused.load();
        const std::uint64_t activePauseStart100ns = m_etwTimelinePauseTime100ns;
        const std::uint64_t sessionGeneration = m_etwArchiveSessionGeneration.load(
            std::memory_order_relaxed);

        if (!beginEtwArchiveBackgroundTask())
        {
            return;
        }
        MonitorDock* taskOwner = this;
        const auto taskCompletion = std::shared_ptr<void>(
            reinterpret_cast<void*>(1),
            [taskOwner](void*) {
                taskOwner->endEtwArchiveBackgroundTask();
            });
        QPointer<MonitorDock> guardThis(this);

        // 页面内进度：导出进度行在控制栏下方；用户取消时只放弃本次写入（临时文件不提交），
        // 与会话代次变化时的既有取消路径一致，不影响归档与正在进行的监听。
        const auto exportCancelRequested = std::make_shared<std::atomic_bool>(false);
        const QPointer<ks::monitor::EtwCaptureArchiveProgress> progressTarget(m_etwArchiveExportProgress);
        std::uint64_t progressRunId = 0;
        if (m_etwArchiveExportProgress != nullptr)
        {
            progressRunId = m_etwArchiveExportProgress->beginRun(
                QStringLiteral("正在导出 ETW 事件"),
                [exportCancelRequested]() {
                    exportCancelRequested->store(true, std::memory_order_relaxed);
                });
        }

        // 任何退出路径（完成、失败、取消、会话切换）都在工作线程结束时收起本次进度行。
        const auto progressCompletion = std::shared_ptr<void>(
            reinterpret_cast<void*>(1),
            [progressTarget, progressRunId](void*) {
                ks::monitor::EtwCaptureArchiveProgress::postFinish(progressTarget, progressRunId);
            });
        std::thread([
            taskOwner,
            taskCompletion,
            guardThis,
            exportCancelRequested,
            progressTarget,
            progressRunId,
            progressCompletion,
            path,
            header,
            visibleOnly,
            postSimpleFilter,
            postFilterGroups,
            timelineFilterActive,
            captureStart100ns,
            selectionStart100ns,
            selectionEnd100ns,
            pauseIntervals,
            capturePaused,
            activePauseStart100ns,
            sessionGeneration]() {
            const auto shouldCancel = [taskOwner, sessionGeneration, exportCancelRequested]() {
                return taskOwner->m_etwArchiveSessionGeneration.load(std::memory_order_relaxed)
                    != sessionGeneration
                    || exportCancelRequested->load(std::memory_order_relaxed);
            };
            const auto rawToTimelineTimestamp = [
                captureStart100ns,
                pauseIntervals,
                capturePaused,
                activePauseStart100ns](const std::uint64_t rawTimestamp100ns) {
                if (captureStart100ns == 0 || rawTimestamp100ns <= captureStart100ns)
                {
                    return captureStart100ns;
                }
                std::uint64_t pausedDuration100ns = 0;
                for (const auto& pauseInterval : pauseIntervals)
                {
                    if (pauseInterval.second <= pauseInterval.first
                        || rawTimestamp100ns <= pauseInterval.first)
                    {
                        continue;
                    }
                    pausedDuration100ns += std::min(rawTimestamp100ns, pauseInterval.second)
                        - pauseInterval.first;
                }
                if (capturePaused
                    && activePauseStart100ns != 0
                    && rawTimestamp100ns > activePauseStart100ns)
                {
                    pausedDuration100ns += rawTimestamp100ns - activePauseStart100ns;
                }
                const std::uint64_t elapsed100ns = rawTimestamp100ns - captureStart100ns;
                return captureStart100ns
                    + (elapsed100ns > pausedDuration100ns
                        ? elapsed100ns - pausedDuration100ns
                        : 0);
            };

            if (shouldCancel())
            {
                return;
            }
            taskOwner->finishEtwArchiveSession();
            if (shouldCancel())
            {
                return;
            }

            QStringList segmentPaths;
            bool archiveWriteFailed = false;
            {
                std::lock_guard<std::mutex> lock(taskOwner->m_etwArchiveMutex);
                segmentPaths = taskOwner->m_etwArchiveClosedSegmentPaths;
                archiveWriteFailed = taskOwner->m_etwArchiveWriteFailed;
            }

            QString errorText;
            std::uint64_t exportedRows = 0;
            std::uint64_t scannedRows = 0;
            std::uint64_t maxSequence = 0;

            // 进度总量：封存后已接收的归档事件数（原子快照）；已扫描行数约 100ms 投递一次。
            const qint64 progressTotal = static_cast<qint64>(taskOwner->m_etwArchiveMetadata.snapshot().acceptedSequence);
            ks::monitor::EtwProgressThrottle progressThrottle;
            const auto reportProgress = [&]() {
                if (!progressThrottle.shouldReport())
                {
                    return;
                }
                const qint64 doneRows = static_cast<qint64>(scannedRows);
                ks::monitor::EtwCaptureArchiveProgress::postProgress(
                    progressTarget,
                    progressRunId,
                    doneRows,
                    std::max(progressTotal, doneRows));
            };

            QSaveFile file(path);
            if (archiveWriteFailed)
            {
                errorText = QStringLiteral("ETW 全量归档写入失败，无法保证导出完整性。");
            }
            else if (!file.open(QIODevice::WriteOnly | QIODevice::Text))
            {
                errorText = QStringLiteral("无法写入文件：%1").arg(path);
            }

            bool streamWriteFailed = false;
            if (errorText.isEmpty())
            {
                QTextStream out(&file);
                out << header.join(QChar(u'\t')) << QChar(u'\n');
                const auto cleanTsvField = [](QString value) {
                    value.replace(QChar(u'\t'), QChar(u' '));
                    value.replace(QChar(u'\r'), QChar(u' '));
                    value.replace(QChar(u'\n'), QChar(u' '));
                    return value;
                };
                const auto rowVisitor = [&](const EtwCapturedEventRow& row) {
                    // 每 1024 行检查一次是否到了投递进度的时间，避免逐行读时钟。
                    if ((scannedRows % 1024U) == 0U)
                    {
                        reportProgress();
                    }
                    bool matches = !visibleOnly
                        || etwFilterStageMatches(postSimpleFilter, postFilterGroups, row);
                    if (matches && timelineFilterActive)
                    {
                        const std::uint64_t timelineTimestamp100ns = rawToTimelineTimestamp(row.timestampValue);
                        matches = timelineTimestamp100ns >= selectionStart100ns
                            && timelineTimestamp100ns <= selectionEnd100ns;
                    }
                    if (!matches)
                    {
                        return true;
                    }

                    const QStringList values{
                        cleanTsvField(row.timestampText),
                        cleanTsvField(row.providerName),
                        QString::number(row.eventId),
                        cleanTsvField(row.eventName),
                        cleanTsvField(row.pidTidText),
                        cleanTsvField(row.detailSummary),
                        cleanTsvField(row.activityId)
                    };
                    out << values.join(QChar(u'\t')) << QChar(u'\n');
                    ++exportedRows;
                    if (out.status() != QTextStream::Ok)
                    {
                        streamWriteFailed = true;
                        return false;
                    }
                    return true;
                };

                for (const QString& segmentPath : segmentPaths)
                {
                    if (shouldCancel())
                    {
                        break;
                    }
                    if (!scanEtwArchiveFile(
                        segmentPath,
                        rowVisitor,
                        shouldCancel,
                        &scannedRows,
                        &maxSequence,
                        &errorText))
                    {
                        break;
                    }
                    if (streamWriteFailed)
                    {
                        errorText = QStringLiteral("写入 ETW 导出文件失败：%1").arg(path);
                        break;
                    }
                    // 每个分段写完后也尝试投递一次进度。
                    reportProgress();
                }
                out.flush();
                if (out.status() != QTextStream::Ok)
                {
                    errorText = QStringLiteral("写入 ETW 导出文件失败：%1").arg(path);
                }
            }

            bool committed = false;
            if (!shouldCancel() && errorText.isEmpty())
            {
                committed = file.commit();
                if (!committed)
                {
                    errorText = QStringLiteral("提交 ETW 导出文件失败：%1").arg(path);
                }
            }
            else
            {
                file.cancelWriting();
            }
            // 会话切换时与改版前一样静默结束；用户取消且文件未提交时也静默结束（进度行已收起）。
            // 用户恰好在提交完成后才点取消时，文件已完整写出，仍照常提示导出完成。
            const bool sessionChanged = taskOwner->m_etwArchiveSessionGeneration.load(std::memory_order_relaxed)
                != sessionGeneration;
            if (sessionChanged || (!committed && exportCancelRequested->load(std::memory_order_relaxed)))
            {
                return;
            }

            QMetaObject::invokeMethod(qApp, [
                guardThis,
                progressTarget,
                progressRunId,
                path,
                exportedRows,
                scannedRows,
                committed,
                errorText]() {
                if (guardThis == nullptr)
                {
                    return;
                }
                // 先收起进度行，再弹出结果提示，避免提示框后面仍显示进行中。
                if (progressTarget != nullptr)
                {
                    progressTarget->finishRun(progressRunId);
                }
                if (!committed)
                {
                    QMessageBox::warning(
                        guardThis,
                        QStringLiteral("导出ETW"),
                        errorText.isEmpty() ? QStringLiteral("ETW 导出失败。") : errorText);
                    return;
                }

                kLogEvent event;
                info << event
                    << "[MonitorDock] ETW全量归档导出完成, path="
                    << path.toStdString()
                    << ", exportedRows="
                    << exportedRows
                    << ", scannedRows="
                    << scannedRows
                    << eol;
                QMessageBox::information(
                    guardThis,
                    QStringLiteral("导出ETW"),
                    QStringLiteral("导出完成：%1 条事件 -> %2")
                        .arg(static_cast<qulonglong>(exportedRows))
                        .arg(path));
            }, Qt::QueuedConnection);
        }).detach();
        return;
    }

    if (m_etwEventTable == nullptr || m_etwEventTable->model()->rowCount() == 0)
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW导出取消：无可导出事件。"
            << eol;
        QMessageBox::information(this, QStringLiteral("导出ETW"), QStringLiteral("当前没有可导出的事件。"));
        return;
    }

    int exportableCount = 0;
    for (int row = 0; row < m_etwEventTable->model()->rowCount(); ++row)
    {
        if (!visibleOnly || !m_etwEventTable->isRowHidden(row))
        {
            ++exportableCount;
        }
    }
    if (exportableCount == 0)
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW导出取消：当前导出范围为空。"
            << eol;
        QMessageBox::information(this, QStringLiteral("导出ETW"), QStringLiteral("当前导出范围为空，没有可导出的ETW事件。"));
        return;
    }

    const QString defaultName = QStringLiteral("etw_events_%1.tsv")
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss")));

    const QString path = QFileDialog::getSaveFileName(
        this,
        QStringLiteral("导出ETW结果"),
        defaultName,
        QStringLiteral("TSV文件 (*.tsv);;文本文件 (*.txt)"));

    if (path.trimmed().isEmpty())
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW导出取消：用户未选择路径。"
            << eol;
        return;
    }

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate))
    {
        kLogEvent event;
        err << event
            << "[MonitorDock] ETW导出失败：无法写入文件, path="
            << path.toStdString()
            << eol;
        QMessageBox::warning(this, QStringLiteral("导出ETW"), QStringLiteral("无法写入文件：%1").arg(path));
        return;
    }

    QTextStream out(&file);

    QStringList header;
    for (int col = 0; col < m_etwEventTable->model()->columnCount(); ++col)
    {
        header << m_etwEventTable->model()->headerData(col, Qt::Horizontal).toString();
    }
    out << header.join('\t') << '\n';

    for (int row = 0; row < m_etwEventTable->model()->rowCount(); ++row)
    {
        if (visibleOnly && m_etwEventTable->isRowHidden(row))
        {
            continue;
        }

        QStringList values;
        for (int col = 0; col < m_etwEventTable->model()->columnCount(); ++col)
        {
            values << m_etwEventTable->model()->index(row, col).data().toString().replace('\t', ' ');
        }
        out << values.join('\t') << '\n';
    }

    file.close();

    kLogEvent event;
    info << event
        << "[MonitorDock] ETW导出完成:"
        << path.toStdString()
        << ", exportedRows="
        << exportableCount
        << ", visibleOnly="
        << (visibleOnly ? "true" : "false")
        << eol;
    QMessageBox::information(this, QStringLiteral("导出ETW"), QStringLiteral("导出完成：%1").arg(path));
}

void MonitorDock::openEtwEventDetailViewerForRow(const int row) const
{
    const auto detailText = buildEtwRowDetailText(m_etwEventTable, row);
    if (detailText.isEmpty())
    {
        return;
    }

    QString eventNameText;
    if (m_etwEventTable != nullptr)
    {
        eventNameText = m_etwEventTable->model()->index(row, 3).data().toString().trimmed();
    }

    monitor_text_viewer::showReadOnlyDocumentWindow(
        const_cast<MonitorDock*>(this),
        QStringLiteral("ETW 返回详情 - %1").arg(eventNameText.isEmpty() ? QStringLiteral("事件") : eventNameText),
        detailText,
        QStringLiteral("monitor://etw/row-%1.txt").arg(row + 1));
}

void MonitorDock::showEtwEventContextMenu(const QPoint& position)
{
    const QModelIndex index = m_etwEventTable->indexAt(position);
    if (!index.isValid())
    {
        return;
    }

    const int row = index.row();
    const int col = index.column();

    QMenu menu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* viewDetailAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("查看返回详情"));
    menu.addSeparator();
    QAction* copyDetailAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制返回详情文本"));
    QAction* copyCellAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制单元格"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = menu.addAction(QIcon(":/Icon/log_clipboard.svg"), QStringLiteral("复制整行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    menu.addSeparator();
    QAction* gotoProcessAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("转到进程详细信息"));
    std::uint32_t relatedPid = 0;
    const QModelIndex relatedPidItem = m_etwEventTable->model()->index(row, 4);
    gotoProcessAction->setEnabled(relatedPidItem.isValid()
        && parsePid(relatedPidItem.data().toString(), relatedPid) && relatedPid != 0);
    ks::online_scan::addVirusTotalSandboxMenu(
        &menu,
        this,
        [this, row]() -> ks::online_scan::SandboxUploadTarget {
            // 输入：ETW 事件表当前右键行。
            // 处理：从 PID/TID 列解析 PID，并查询该进程 EXE 路径。
            // 返回：VT 上传目标；解析失败时由统一 helper 显示错误。
            const QModelIndex pidItem = m_etwEventTable != nullptr
                ? m_etwEventTable->model()->index(row, 4) : QModelIndex();
            std::uint32_t pidValue = 0;
            if (!pidItem.isValid() || !ks::online_scan::tryParsePidFromText(pidItem.data().toString(), &pidValue)
                || pidValue == 0)
            {
                return {
                    QString(),
                    QStringLiteral("ETW 事件"),
                    QStringLiteral("当前 ETW 事件行未解析出有效 PID，无法上传发起进程文件。")
                };
            }

            const QString processPath = QString::fromStdString(ks::process::QueryProcessPathByPid(pidValue)).trimmed();
            if (processPath.isEmpty())
            {
                return {
                    QString(),
                    QStringLiteral("ETW 事件 PID=%1").arg(pidValue),
                    QStringLiteral("无法解析 PID=%1 的进程镜像路径。进程可能已退出，或当前权限不足。").arg(pidValue)
                };
            }

            return {
                processPath,
                QStringLiteral("ETW 事件 PID=%1").arg(pidValue),
                QString()
            };
        });

    // etwJumpFilePath / etwJumpRegistryPath：本行事件涉及的文件与注册表键，弹出菜单前一次取好；
    // 表格模型直接包着 m_etwCapturedRows，显示行号就是缓存下标。取不到时对应菜单项置灰。
    QString etwJumpFilePath;
    QString etwJumpRegistryPath;
    if (row >= 0 && static_cast<std::size_t>(row) < m_etwCapturedRows.size())
    {
        // capturedRow：右键所在行的已解码事件，文件、映像、注册表字段在采集时已经提取好。
        const EtwCapturedEventRow& capturedRow = m_etwCapturedRows[static_cast<std::size_t>(row)];
        // 文件：优先取事件里的文件路径，其次取映像路径（映像加载、进程创建事件）。
        etwJumpFilePath = ks::monitor::ResultJumpFilePath(capturedRow.filePathText);
        if (etwJumpFilePath.isEmpty())
        {
            etwJumpFilePath = ks::monitor::ResultJumpFilePath(capturedRow.imagePathText);
        }
        // 注册表：只认注册表类事件的键路径；其它类别的 objectname/path 字段多半是文件或对象名。
        if (capturedRow.resourceTypeText == QStringLiteral("注册表"))
        {
            etwJumpRegistryPath = ks::monitor::ResultJumpRegistryKeyPath(capturedRow.registryKeyPathText);
        }
    }
    menu.addSeparator();
    // gotoFileAction / gotoRegistryAction：追加在菜单末尾的两个跳转项，本行没有对应目标时置灰。
    QAction* gotoFileAction = menu.addAction(
        QIcon(":/Icon/process_details.svg"),
        ks::i18n::sourceText(QStringLiteral("转到文件")));
    gotoFileAction->setEnabled(!etwJumpFilePath.isEmpty());
    QAction* gotoRegistryAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到注册表")));
    gotoRegistryAction->setEnabled(!etwJumpRegistryPath.isEmpty());

    QAction* action = menu.exec(m_etwEventTable->viewport()->mapToGlobal(position));
    if (action == nullptr)
    {
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW事件右键菜单取消。"
            << eol;
        return;
    }

    // 跳转动作：打开文件详情或定位注册表键，跳转本身由主窗口异步完成。
    if (action == gotoFileAction)
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] ETW事件右键操作：转到文件, path="
            << etwJumpFilePath.toStdString()
            << eol;
        ks::ui::RequestOpenFileDetailByPath(etwJumpFilePath);
        return;
    }
    if (action == gotoRegistryAction)
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] ETW事件右键操作：转到注册表, key="
            << etwJumpRegistryPath.toStdString()
            << eol;
        ks::ui::RequestFocusRegistryPath(etwJumpRegistryPath);
        return;
    }

    if (action == viewDetailAction)
    {
        kLogEvent event;
        info << event
            << "[MonitorDock] ETW事件右键操作：查看返回详情, row="
            << row
            << eol;
        openEtwEventDetailViewerForRow(row);
        return;
    }

    if (action == copyDetailAction)
    {
        const auto detailText = buildEtwRowDetailText(m_etwEventTable, row);
        QApplication::clipboard()->setText(detailText.toPlainText());
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW事件右键操作：复制返回详情文本, row="
            << row
            << eol;
        return;
    }

    if (action == copyCellAction)
    {
        const QModelIndex item = m_etwEventTable->model()->index(row, col);
        if (item.isValid()) QApplication::clipboard()->setText(item.data().toString());
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW事件右键操作：复制单元格, row="
            << row
            << ", col="
            << col
            << eol;
        return;
    }

    if (action == copyRowAction)
    {
        QStringList values;
        for (int i = 0; i < m_etwEventTable->model()->columnCount(); ++i)
        {
            values << m_etwEventTable->model()->index(row, i).data().toString();
        }
        QApplication::clipboard()->setText(values.join('\t'));
        kLogEvent event;
        dbg << event
            << "[MonitorDock] ETW事件右键操作：复制整行, row="
            << row
            << eol;
        return;
    }

    if (action == gotoProcessAction)
    {
        const QModelIndex pidItem = m_etwEventTable->model()->index(row, 4);
        if (!pidItem.isValid())
        {
            return;
        }

        std::uint32_t pid = 0;
        if (!parsePid(pidItem.data().toString(), pid))
        {
            kLogEvent event;
            warn << event
                << "[MonitorDock] ETW事件右键操作失败：PID解析失败, text="
                << pidItem.data().toString().toStdString()
                << eol;
            QMessageBox::information(this, QStringLiteral("ETW事件"), QStringLiteral("未解析到有效PID。"));
            return;
        }
        kLogEvent event;
        info << event
            << "[MonitorDock] ETW事件右键操作：转到进程详情, pid="
            << pid
            << eol;
        openProcessDetail(this, pid);
    }
}
