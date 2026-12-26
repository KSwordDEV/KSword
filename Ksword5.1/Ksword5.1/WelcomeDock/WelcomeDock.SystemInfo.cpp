#include "WelcomeDock.h"

// ============================================================
// WelcomeDock.SystemInfo.cpp
// 作用：首页“实时性能”卡片与“系统信息”网格的数据回填，从 WelcomeDock.cpp 原样拆出，
//      控制单文件长度；采样来源仍是 HardwareDock，行为不变。
// ============================================================

#include "../HardwareDock/HardwareDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/PerformanceNavCard.h"
#include "../theme.h"

#include <QDateTime>
#include <QGridLayout>
#include <QGuiApplication>
#include <QLabel>
#include <QScreen>
#include <QStorageInfo>
#include <QStringList>
#include <QSysInfo>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>

namespace
{
    QString formatRate(const double bytesPerSec)
    {
        const double value = std::max(0.0, bytesPerSec);
        if (value >= 1024.0 * 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 GB/s").arg(value / (1024.0 * 1024.0 * 1024.0), 0, 'f', 1);
        }
        if (value >= 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 MB/s").arg(value / (1024.0 * 1024.0), 0, 'f', 1);
        }
        if (value >= 1024.0)
        {
            return QStringLiteral("%1 KB/s").arg(value / 1024.0, 0, 'f', 1);
        }
        return QStringLiteral("%1 B/s").arg(value, 0, 'f', 0);
    }

    QString formatGiB(const quint64 bytes)
    {
        return QStringLiteral("%1 GB").arg(
            static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 1);
    }

    QStringList overviewSectionValues(const ks::ui::FieldDocument& overview, const QString& sectionName)
    {
        QStringList values;
        for (const auto& section : overview.nodes)
        {
            if (section.kind != ks::ui::FieldNode::Kind::Section || section.name != sectionName) continue;
            for (const auto& record : section.children)
            {
                if (record.kind != ks::ui::FieldNode::Kind::Section) continue;
                QStringList fields;
                for (const auto& field : record.children)
                    if (field.kind == ks::ui::FieldNode::Kind::Field && !field.value.isEmpty()
                        && field.value != QStringLiteral("null")) fields.append(field.value);
                if (!fields.isEmpty()) values.append(fields.join(QLatin1Char(' ')));
            }
        }
        return values;
    }

    QString firstOverviewValue(const ks::ui::FieldDocument& overview, const QString& sectionName)
    {
        const auto values = overviewSectionValues(overview, sectionName);
        return values.isEmpty() ? QStringLiteral("N/A") : values.front();
    }

    QString secondOverviewValue(const ks::ui::FieldDocument& overview, const QString& sectionName)
    {
        const auto values = overviewSectionValues(overview, sectionName);
        return values.size() > 1 ? values.at(1) : QStringLiteral("N/A");
    }
}

void WelcomeDock::setHardwareDock(HardwareDock* hardwareDock)
{
    if (m_hardwareDock == hardwareDock)
    {
        return;
    }
    if (m_hardwareDock != nullptr)
    {
        disconnect(m_hardwareDock, nullptr, this, nullptr);
    }
    m_hardwareDock = hardwareDock;
    if (m_hardwareDock == nullptr)
    {
        return;
    }
    connect(m_hardwareDock, &HardwareDock::performanceSnapshotChanged,
        this, &WelcomeDock::updatePerformanceSnapshot);
    connect(m_hardwareDock, &HardwareDock::staticOverviewFieldsChanged,
        this, &WelcomeDock::updateSystemInfoFromHardwareFields);
    // 首页性能卡片不需要 GPU 节点时钟、CPU 传感器或 R0 健康探测。
    m_hardwareDock->startPerformanceSampling(HardwareDock::SamplingScope::WelcomeOverview);
}

void WelcomeDock::updatePerformanceSnapshot(
    const double cpuUsagePercent, const double memoryUsagePercent,
    const double diskReadBytesPerSec, const double diskWriteBytesPerSec,
    const double networkRxBytesPerSec, const double networkTxBytesPerSec,
    const double gpuUsagePercent)
{
    if (m_performanceCards.size() < 5)
    {
        return;
    }
    MEMORYSTATUSEX memoryStatus{};
    memoryStatus.dwLength = sizeof(memoryStatus);
    ::GlobalMemoryStatusEx(&memoryStatus);
    const double usedMemoryGiB = static_cast<double>(
        memoryStatus.ullTotalPhys - memoryStatus.ullAvailPhys) / (1024.0 * 1024.0 * 1024.0);
    const double totalMemoryGiB = static_cast<double>(memoryStatus.ullTotalPhys) /
        (1024.0 * 1024.0 * 1024.0);

    m_performanceCards[0]->setSubtitleText(QStringLiteral("%1%").arg(cpuUsagePercent, 0, 'f', 0));
    m_performanceCards[0]->appendSample(cpuUsagePercent);
    m_performanceCards[1]->setSubtitleText(QStringLiteral("用 %1/%2 GB / 余 %3%")
        .arg(usedMemoryGiB, 0, 'f', 1).arg(totalMemoryGiB, 0, 'f', 1)
        .arg(std::clamp(100.0 - memoryUsagePercent, 0.0, 100.0), 0, 'f', 0));
    m_performanceCards[1]->appendSample(memoryUsagePercent);
    m_performanceCards[2]->setSubtitleText(QStringLiteral("%1% 综合").arg(gpuUsagePercent, 0, 'f', 0));
    m_performanceCards[2]->appendSample(gpuUsagePercent);

    const double diskTotal = std::max(0.0, diskReadBytesPerSec) + std::max(0.0, diskWriteBytesPerSec);
    m_diskDisplayScale = std::max(1024.0 * 1024.0,
        std::max(m_diskDisplayScale * 0.92, diskTotal * 1.25));
    m_performanceCards[3]->setSubtitleText(QStringLiteral("读 %1 / 写 %2")
        .arg(formatRate(diskReadBytesPerSec), formatRate(diskWriteBytesPerSec)));
    m_performanceCards[3]->appendSample(std::clamp(diskTotal / m_diskDisplayScale * 100.0, 0.0, 100.0));

    const double networkTotal = std::max(0.0, networkRxBytesPerSec) + std::max(0.0, networkTxBytesPerSec);
    m_networkDisplayScale = std::max(1024.0 * 1024.0,
        std::max(m_networkDisplayScale * 0.92, networkTotal * 1.25));
    m_performanceCards[4]->setSubtitleText(QStringLiteral("下 %1 / 上 %2")
        .arg(formatRate(networkRxBytesPerSec), formatRate(networkTxBytesPerSec)));
    m_performanceCards[4]->appendSample(std::clamp(networkTotal / m_networkDisplayScale * 100.0, 0.0, 100.0));
}

void WelcomeDock::updateSystemInfoFromHardwareFields(const ks::ui::FieldDocument& overviewFields)
{
    MEMORYSTATUSEX memoryStatus{};
    memoryStatus.dwLength = sizeof(memoryStatus);
    ::GlobalMemoryStatusEx(&memoryStatus);
    const QStorageInfo systemStorage = QStorageInfo::root();
    const QString monitorText = QGuiApplication::primaryScreen() != nullptr
        ? QStringLiteral("%1 (%2 x %3)")
            .arg(QGuiApplication::primaryScreen()->name())
            .arg(QGuiApplication::primaryScreen()->size().width())
            .arg(QGuiApplication::primaryScreen()->size().height())
        : QStringLiteral("N/A");
    const QString cpuText = firstOverviewValue(overviewFields, QStringLiteral("处理器"));
    const QString boardText = firstOverviewValue(overviewFields, QStringLiteral("主板"));
    const QString biosText = firstOverviewValue(overviewFields, QStringLiteral("BIOS"));
    const QString gpuText = firstOverviewValue(overviewFields, QStringLiteral("显卡设备"));
    const QString secondGpuText = secondOverviewValue(overviewFields, QStringLiteral("显卡设备"));
    const QString networkText = firstOverviewValue(overviewFields, QStringLiteral("网卡设备(物理)"));
    const QString logicalProcessorText = QString::number(::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    const QString bootTimeText = QDateTime::fromMSecsSinceEpoch(
        QDateTime::currentMSecsSinceEpoch() - static_cast<qint64>(::GetTickCount64()))
        .toString(Qt::ISODate);
    struct SystemInfoRow
    {
        QString label;
        QString value;
    };
    const auto translatedLabel = [](const QString& key, const QString& fallback) {
        return ks::i18n::contextText(key, fallback);
    };
    const QString pendingCollection = ks::i18n::contextText(
        QStringLiteral("待采集"), QStringLiteral("待采集"));
    const std::array<SystemInfoRow, 18> rows = {{
        {translatedLabel(QStringLiteral("welcome.hardware.field.system_version"), QStringLiteral("系统版本：")), QSysInfo::prettyProductName()},
        {translatedLabel(QStringLiteral("welcome.hardware.field.internal_version"), QStringLiteral("内部版本：")), QSysInfo::kernelVersion()},
        {translatedLabel(QStringLiteral("welcome.hardware.field.cpu"), QStringLiteral("CPU：")), cpuText == QStringLiteral("N/A") ? pendingCollection : cpuText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.cpu_threads"), QStringLiteral("CPU核心/线程：")), logicalProcessorText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.memory_usage"), QStringLiteral("内存：")), QStringLiteral("%1%").arg(memoryStatus.dwMemoryLoad)},
        {translatedLabel(QStringLiteral("welcome.hardware.field.memory_total"), QStringLiteral("物理内存总量：")), formatGiB(memoryStatus.ullTotalPhys)},
        {translatedLabel(QStringLiteral("welcome.hardware.field.bios"), QStringLiteral("BIOS：")), biosText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.motherboard"), QStringLiteral("主板：")), boardText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.gpu0"), QStringLiteral("显卡0：")), gpuText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.gpu1"), QStringLiteral("显卡1：")), secondGpuText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.monitor"), QStringLiteral("显示器：")), monitorText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.system_drive"), QStringLiteral("系统盘：")), QStringLiteral("%1  %2/%3 GB").arg(systemStorage.rootPath()).arg(formatGiB(systemStorage.bytesAvailable())).arg(formatGiB(systemStorage.bytesTotal()))},
        {translatedLabel(QStringLiteral("welcome.hardware.field.network"), QStringLiteral("网络接口：")), networkText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.computer_name"), QStringLiteral("计算机名：")), QSysInfo::machineHostName()},
        {translatedLabel(QStringLiteral("welcome.hardware.field.kernel_type"), QStringLiteral("内核类型：")), QSysInfo::kernelType()},
        {translatedLabel(QStringLiteral("welcome.hardware.field.system_architecture"), QStringLiteral("系统架构：")), QSysInfo::currentCpuArchitecture()},
        {translatedLabel(QStringLiteral("welcome.hardware.field.system_boot"), QStringLiteral("系统启动：")), bootTimeText},
        {translatedLabel(QStringLiteral("welcome.hardware.field.qt_version"), QStringLiteral("Qt版本：")), QStringLiteral(QT_VERSION_STR)},
    }};
    if (m_systemInfoLayout != nullptr)
    {
        while (QLayoutItem* item = m_systemInfoLayout->takeAt(0))
        {
            if (QWidget* widget = item->widget())
            {
                delete widget;
            }
            delete item;
        }

        int rowIndex = 0;
        for (const SystemInfoRow& row : rows)
        {
            QLabel* nameLabel = new QLabel(row.label, m_systemInfoPanel);
            nameLabel->setAlignment(Qt::AlignLeft | Qt::AlignTop);
            nameLabel->setContentsMargins(0, 0, 0, 0);
            nameLabel->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
            nameLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;")
                .arg(KswordTheme::TextSecondaryHex()));
            QLabel* valueLabel = new QLabel(row.value, m_systemInfoPanel);
            // 异步硬件详情比首屏占位值长得多；若允许换行，详情到达时会突然把
            // 左下信息区撑高。固定单行高度，完整文本则通过悬浮提示保留。
            valueLabel->setWordWrap(false);
            valueLabel->setAlignment(Qt::AlignLeft | Qt::AlignTop);
            valueLabel->setContentsMargins(0, 0, 0, 0);
            valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
            valueLabel->setToolTip(row.value);
            valueLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
            valueLabel->setStyleSheet(QStringLiteral("color:%1;")
                .arg(KswordTheme::TextPrimaryHex()));
            const int rowHeight = std::max(nameLabel->fontMetrics().height(),
                valueLabel->fontMetrics().height()) + 2;
            nameLabel->setFixedHeight(rowHeight);
            valueLabel->setFixedHeight(rowHeight);
            // 不要给网格单元格设置 AlignLeft：那会令 QLabel 仅按内容宽度占位，
            // 使右列无法获得左下区域的剩余宽度，硬件型号会被过早换行。
            // 文本自身已通过 QLabel::setAlignment 左对齐，单元格应横向填满。
            m_systemInfoLayout->addWidget(nameLabel, rowIndex, 0, Qt::AlignTop);
            m_systemInfoLayout->addWidget(valueLabel, rowIndex, 1, Qt::AlignTop);
            ++rowIndex;
        }
        m_systemInfoLayout->invalidate();
        m_systemInfoPanel->updateGeometry();
    }
}

