#include "SoundSourcePage.h"
#include "../../UI/ToolbarMetrics.h"
#include "../../UI/VisibleTableWidget.h"
#include "../../UI/FlatButtonTheme.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/TableInteractionSupport.h"
#include "../../UI/MainWindowNavigation.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/PageTourDemo.h"
#include "../../Internationalization/LanguageManager.h"

#include "../../theme.h"

#include <QAbstractButton>
#include <QButtonGroup>
#include <QCheckBox>
#include <QDateTime>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QHideEvent>
#include <QLabel>
#include <QMenu>
#include <QMetaObject>
#include <QPointer>
#include <QRunnable>
#include <QSet>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QItemSelectionModel>
#include <QTableWidget>
#include <QThreadPool>
#include <QTimer>
#include <QToolButton>
#include "../../UI/SegmentedControl.h"
#include <QVBoxLayout>

#include <algorithm>

// ============================================================
// SoundSourcePage.cpp
// 作用：
// - 展示“谁正在发声”的 R3 实时结论；
// - 展示 R0 对会话 PID 的多源身份核验；
// - 通过 A/B/C 互补列组控制高密度证据表。
// ============================================================

namespace
{
    constexpr int kAutoRefreshIntervalMs = 1500;
    constexpr int kSoundSourceIdentityRole = Qt::UserRole + 73;
    constexpr std::int64_t kRecentAudibleRetentionMs = 5000;

    enum class SoundSourceBodyText
    {
        Title, AutoRefresh, ShowSilent, OverviewPreset, AudioPreset, KernelPreset,
        Summary, Status
    };
    struct SoundSourceBodyEntry
    {
        const char* target;
        const char* source;
        bool mnemonic;
    };
    // Controls keep their original source text; cold search translates these
    // same definitions through the existing compatibility translation path.
    constexpr SoundSourceBodyEntry kSoundSourceBody[] = {
        {"ks_sound_source_title", "声音来源", false},
        {"ks_sound_source_auto_refresh", "自动刷新", true},
        {"ks_sound_source_show_silent", "显示静默会话", true},
        {"ks_sound_source_overview_preset", "A", true},
        {"ks_sound_source_audio_preset", "B", true},
        {"ks_sound_source_kernel_preset", "C", true},
        {"ks_sound_source_summary", "尚未采样声音来源。", false},
        {"ks_sound_source_status", "等待刷新", false}
    };
    constexpr char kSoundSourceTableTarget[] = "ks_sound_source_table";
    const SoundSourceBodyEntry& soundSourceBodyEntry(SoundSourceBodyText id)
    {
        return kSoundSourceBody[static_cast<int>(id)];
    }
    QString soundSourceBodySource(SoundSourceBodyText id)
    {
        return QString::fromUtf8(soundSourceBodyEntry(id).source);
    }
    QString soundSourceBodyTarget(SoundSourceBodyText id)
    {
        return QString::fromLatin1(soundSourceBodyEntry(id).target);
    }

    enum SoundSourceColumn
    {
        ColumnVerdict = 0,
        ColumnProcess,
        ColumnPid,
        ColumnPeakMaximum,
        ColumnPeakAverage,
        ColumnSessionState,
        ColumnEndpoint,
        ColumnEndpointPeak,
        ColumnEndpointRole,
        ColumnSessionVolume,
        ColumnMuted,
        ColumnSessionName,
        ColumnSessionInstance,
        ColumnImagePath,
        ColumnCreationTime,
        ColumnKernelVerdict,
        ColumnKernelSources,
        ColumnKernelConfidence,
        ColumnKernelAnomaly,
        ColumnKernelObjects,
        ColumnEvidenceDetail,
        ColumnCount
    };

    // tableHeaders：集中维护列标题，避免列索引与显示文本错位。
    QStringList tableHeaders()
    {
        return {
            QStringLiteral("结论"),
            QStringLiteral("进程"),
            QStringLiteral("PID"),
            QStringLiteral("会话峰值"),
            QStringLiteral("平均峰值"),
            QStringLiteral("会话状态"),
            QStringLiteral("输出端点"),
            QStringLiteral("端点峰值"),
            QStringLiteral("默认角色"),
            QStringLiteral("会话音量"),
            QStringLiteral("静音"),
            QStringLiteral("会话名称"),
            QStringLiteral("会话实例"),
            QStringLiteral("映像路径"),
            QStringLiteral("R3 创建时间"),
            QStringLiteral("R0 结论"),
            QStringLiteral("R0 来源"),
            QStringLiteral("R0 置信度"),
            QStringLiteral("R0 异常"),
            QStringLiteral("R0 对象"),
            QStringLiteral("证据说明")
        };
    }

    // kernelSourceText：把共享协议来源位展开成人可读矩阵。
    QString kernelSourceText(const std::uint32_t sourceMask)
    {
        QStringList sourceNames;
        if ((sourceMask & KSWORD_ARK_CROSSVIEW_SOURCE_PUBLIC_WALK) != 0U)
        {
            sourceNames.push_back(QStringLiteral("Public API"));
        }
        if ((sourceMask & KSWORD_ARK_CROSSVIEW_SOURCE_ACTIVE_LIST) != 0U)
        {
            sourceNames.push_back(QStringLiteral("ActiveProcessLinks"));
        }
        if ((sourceMask & KSWORD_ARK_CROSSVIEW_SOURCE_CID_TABLE) != 0U)
        {
            sourceNames.push_back(QStringLiteral("PspCidTable"));
        }
        return sourceNames.isEmpty()
            ? QStringLiteral("不可用")
            : sourceNames.join(QStringLiteral(" + "));
    }

    // percentText：把 0.0~1.0 音频量转换成紧凑百分比。
    QString percentText(const float value, const int decimals)
    {
        return QStringLiteral("%1%")
            .arg(static_cast<double>(value) * 100.0, 0, 'f', decimals);
    }

    // addressText：0 表示字段不可用，非 0 使用稳定十六进制展示。
    QString addressText(const std::uint64_t address)
    {
        if (address == 0U)
        {
            return QStringLiteral("不可用");
        }
        return QStringLiteral("0x%1").arg(address, 0, 16).toUpper();
    }
}

namespace ks::misc
{
    QVector<ks::ui::PageSearchBodyText> SoundSourcePage::coldSearchBody()
    {
        QVector<ks::ui::PageSearchBodyText> body;
        body.reserve(31);
        // Layout reparenting leaves the overview controls first, then the
        // root-owned status label before the table, despite its footer position.
        for (const auto& entry : kSoundSourceBody)
        {
            body.append({ks::i18n::sourceText(QString::fromUtf8(entry.source)),
                QString::fromLatin1(entry.target), {}, entry.mnemonic});
        }
        // GlobalUiSearch reads every horizontal header before table descendants,
        // including columns hidden by the initial A preset. No rows exist yet.
        for (const auto& header : tableHeaders())
        {
            body.append({ks::i18n::sourceText(header),
                QString::fromLatin1(kSoundSourceTableTarget), {}, false});
        }
        body += ks::ui::ColdCompactTableActionBody(QStringLiteral("ks_sound_source_actions"));
        return body;
    }

    SoundSourcePage::SoundSourcePage(
        const std::uint32_t processIdFilter,
        const std::uint64_t expectedCreationTime100ns,
        QWidget* const parent)
        : QWidget(parent)
        , m_processIdFilter(processIdFilter)
        , m_expectedCreationTime100ns(expectedCreationTime100ns)
    {
        initializeUi();
        initializeConnections();
        applyColumnPreset(ColumnPreset::Overview);
        applyThemeStyle();
    }

    void SoundSourcePage::showEvent(QShowEvent* const event)
    {
        QWidget::showEvent(event);
        if (m_tableDirty)
        {
            rebuildTable();
        }
        if (m_autoRefreshCheck != nullptr &&
            m_autoRefreshCheck->isChecked() &&
            m_refreshTimer != nullptr)
        {
            m_refreshTimer->start();
        }
        if (m_records.empty() && !m_refreshing)
        {
            requestRefresh(false);
        }
    }

    void SoundSourcePage::hideEvent(QHideEvent* const event)
    {
        if (m_refreshTimer != nullptr)
        {
            m_refreshTimer->stop();
        }
        QWidget::hideEvent(event);
    }

    void SoundSourcePage::changeEvent(QEvent* const event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr &&
            (event->type() == QEvent::PaletteChange ||
             event->type() == QEvent::StyleChange ||
             event->type() == QEvent::ApplicationPaletteChange))
        {
            applyThemeStyle();
            rebuildTable();
        }
        if (event != nullptr &&
            (event->type() == QEvent::FontChange ||
             event->type() == QEvent::ApplicationFontChange))
        {
            m_columnsSized = false;
            rebuildTable();
        }
    }

    void SoundSourcePage::initializeUi()
    {
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setSpacing(8);
        ks::ui::StyleWorkspacePage(this);

        // 采样概览与会话列表分层；不改动专用 A/B/C 列组和短周期采样逻辑。
        auto* overviewPanel = new QWidget(this); // 标题、工具和采样摘要共用中性色面。
        auto* overviewLayout = new QVBoxLayout(overviewPanel);
        overviewLayout->setContentsMargins(16, 16, 16, 16);
        overviewLayout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(overviewPanel, false);
        rootLayout->addWidget(overviewPanel);

        m_titleLabel = new QLabel(
            m_processIdFilter == 0U
                ? soundSourceBodySource(SoundSourceBodyText::Title)
                : QStringLiteral("当前进程的声音来源"),
            this);
        m_titleLabel->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::Title));
        m_titleLabel->setToolTip(
            QStringLiteral("R3 采样 Core Audio 会话峰值、状态、音量与端点；R0 多源交叉核验会话 PID，只佐证进程身份，不读取或修改音频流。"));
        overviewLayout->addWidget(m_titleLabel);

        auto* toolbarLayout = new QHBoxLayout();
        toolbarLayout->setSpacing(6);
        m_refreshButton = new QToolButton(this);
        m_refreshButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_refreshButton->setToolTip(QStringLiteral("立即重新采样声音来源，并重试 R0 证据"));
        toolbarLayout->addWidget(m_refreshButton);

        m_autoRefreshCheck = new QCheckBox(soundSourceBodySource(SoundSourceBodyText::AutoRefresh), this);
        m_autoRefreshCheck->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::AutoRefresh));
        m_autoRefreshCheck->setChecked(true);
        m_autoRefreshCheck->setToolTip(
            QStringLiteral("页面可见时每 1.5 秒执行一次短时峰值采样"));
        toolbarLayout->addWidget(m_autoRefreshCheck);

        m_showSilentCheck = new QCheckBox(soundSourceBodySource(SoundSourceBodyText::ShowSilent), this);
        m_showSilentCheck->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::ShowSilent));
        m_showSilentCheck->setChecked(false);
        m_showSilentCheck->setToolTip(
            QStringLiteral("显示当前未检测到波形的全部输出音频会话"));
        toolbarLayout->addWidget(m_showSilentCheck);
        // 列预设是紧贴的一组；外层只提供标准组间距。
        auto* presetLayout = new QHBoxLayout();
        presetLayout->setContentsMargins(0, 0, 0, 0);
        presetLayout->setSpacing(0);

        m_columnPresetGroup = new QButtonGroup(this);
        m_columnPresetGroup->setExclusive(true);
        m_overviewPresetButton = new QToolButton(this);
        m_audioPresetButton = new QToolButton(this);
        m_kernelPresetButton = new QToolButton(this);
        m_overviewPresetButton->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::OverviewPreset));
        m_audioPresetButton->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::AudioPreset));
        m_kernelPresetButton->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::KernelPreset));
        const QList<QToolButton*> presetButtons = {
            m_overviewPresetButton,
            m_audioPresetButton,
            m_kernelPresetButton
        };
        const QStringList presetNames = {
            soundSourceBodySource(SoundSourceBodyText::OverviewPreset),
            soundSourceBodySource(SoundSourceBodyText::AudioPreset),
            soundSourceBodySource(SoundSourceBodyText::KernelPreset)
        };
        const QStringList presetTooltips = {
            QStringLiteral("A：发声进程概览"),
            QStringLiteral("B：Core Audio 会话与端点链路"),
            QStringLiteral("C：R0 多源进程身份核验证据")
        };
        for (int buttonIndex = 0; buttonIndex < presetButtons.size(); ++buttonIndex)
        {
            QToolButton* const presetButton = presetButtons.at(buttonIndex);
            presetButton->setText(presetNames.at(buttonIndex));
            presetButton->setCheckable(true);
            presetButton->setToolTip(presetTooltips.at(buttonIndex));
            presetButton->setFixedSize(30, 26);
            m_columnPresetGroup->addButton(presetButton, buttonIndex);
            presetLayout->addWidget(presetButton);
        }
        ks::ui::NormalizeToolbarRow(presetLayout, 0);
        ks::ui::InstallSegmentedButtons(presetLayout, {m_overviewPresetButton, m_audioPresetButton, m_kernelPresetButton});
        toolbarLayout->addLayout(presetLayout);
        toolbarLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(toolbarLayout);
        overviewLayout->addLayout(toolbarLayout);

        // 采样进度行：放在工具行下方，默认隐藏不占位；只在首次采样与手动刷新时出现，
        // 自动刷新的周期采样不显示，短于约 400ms 的采样也不会闪现。
        m_progressStrip = new ks::ui::InlineProgressStrip(this);
        overviewLayout->addWidget(m_progressStrip);

        m_summaryLabel = new QLabel(
            soundSourceBodySource(SoundSourceBodyText::Summary),
            this);
        m_summaryLabel->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::Summary));
        m_summaryLabel->setWordWrap(true);
        overviewLayout->addWidget(m_summaryLabel);

        m_statusLabel = new QLabel(soundSourceBodySource(SoundSourceBodyText::Status), this);
        m_statusLabel->setObjectName(soundSourceBodyTarget(SoundSourceBodyText::Status));
        m_statusLabel->setWordWrap(true);

        m_table = new QTableWidget(this);
        m_table->setObjectName(QString::fromLatin1(kSoundSourceTableTarget));
        // 音频会话短周期峰值已有专用列视图，保留复制导出，收拢快照条。
        ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Compact);
        ks::ui::SetCompactTableSearchTargetPrefix(m_table, QStringLiteral("ks_sound_source_actions"));
        m_table->setColumnCount(ColumnCount);
        m_table->setHorizontalHeaderLabels(tableHeaders());
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_table->setAlternatingRowColors(true);
        m_table->setSortingEnabled(false);
        m_table->verticalHeader()->setVisible(false);
        m_table->horizontalHeader()->setSectionsMovable(true);
        m_table->horizontalHeader()->setContextMenuPolicy(Qt::CustomContextMenu);
        m_table->horizontalHeader()->setToolTip(
            QStringLiteral("右键表头可逐列显示或隐藏；手动调整后进入自定义列布局"));
        // 会话行右键提供进程跳转；共享表格层会在页面菜单后补齐复制与导出。
        m_table->setContextMenuPolicy(Qt::CustomContextMenu);
        rootLayout->addWidget(m_table, 1);
        // 进度与失败说明保留独立状态行，结果区域获得全部剩余高度。
        rootLayout->addWidget(m_statusLabel);

        m_refreshTimer = new QTimer(this);
        m_refreshTimer->setInterval(kAutoRefreshIntervalMs);
        m_refreshTimer->setTimerType(Qt::CoarseTimer);

        // 逐页引导讲到 A/B/C 时直接切给用户看；引导开始前是自定义列时，结束后改回自定义状态。
        ks::ui::RegisterColumnPresetTourDemo(
            m_overviewPresetButton,
            {m_overviewPresetButton, m_audioPresetButton, m_kernelPresetButton},
            {m_table},
            [this]() { setCustomColumnLayout(); });
    }

    void SoundSourcePage::initializeConnections()
    {
        // The global one-shot header sorter can reorder items even while sortingEnabled is false.
        // After the first explicit header order, let Qt retain that order across value updates.
        connect(m_table->horizontalHeader(), &QHeaderView::sortIndicatorChanged,
            this, [this](int, Qt::SortOrder) {
                if (!m_table->isSortingEnabled()) m_table->setSortingEnabled(true);
            });
        connect(m_refreshButton, &QToolButton::clicked, this, [this]()
        {
            requestRefresh(true);
        });
        connect(m_refreshTimer, &QTimer::timeout, this, [this]()
        {
            requestRefresh(false);
        });
        connect(m_autoRefreshCheck, &QCheckBox::toggled, this, [this](const bool enabled)
        {
            if (enabled && isVisible())
            {
                m_refreshTimer->start();
            }
            else
            {
                m_refreshTimer->stop();
            }
        });
        connect(m_showSilentCheck, &QCheckBox::toggled, this, [this]()
        {
            rebuildTable();
        });
        connect(m_columnPresetGroup, &QButtonGroup::idClicked, this, [this](const int presetId)
        {
            if (presetId == 0)
            {
                applyColumnPreset(ColumnPreset::Overview);
            }
            else if (presetId == 1)
            {
                applyColumnPreset(ColumnPreset::AudioPath);
            }
            else if (presetId == 2)
            {
                applyColumnPreset(ColumnPreset::KernelEvidence);
            }
        });
        connect(
            m_table->horizontalHeader(),
            &QHeaderView::customContextMenuRequested,
            this,
            [this](const QPoint& position)
            {
                showHeaderContextMenu(position);
            });
        connect(
            m_table,
            &QWidget::customContextMenuRequested,
            this,
            [this](const QPoint& position)
            {
                showTableContextMenu(position);
            });
    }

    void SoundSourcePage::requestRefresh(const bool manualRequest)
    {
        if (m_refreshing)
        {
            return;
        }
        if (manualRequest)
        {
            // 手动刷新是用户明确重试动作，允许重新探测此前不可用的 R0。
            m_autoKernelProbeEnabled = true;
        }

        m_refreshing = true;
        m_refreshButton->setEnabled(false);
        m_statusLabel->setText(QStringLiteral("正在连续采样 Core Audio 会话峰值…"));
        const std::uint64_t ticket = ++m_refreshTicket;

        // showProgress：只有首次采样与用户手动刷新才显示进度行，周期采样保持安静。
        // 单次采样是一个不可拆分的后台调用，不提供取消；总量未知时显示忙碌滑块。
        const bool showProgress = manualRequest || !m_initialSampleRequested;
        m_initialSampleRequested = true;
        if (showProgress && m_progressStrip != nullptr)
        {
            m_progressStrip->start(QStringLiteral("正在采样声音来源"), 0);
        }

        SoundSourceScanOptions options;
        options.processIdFilter = m_processIdFilter;
        options.expectedCreationTime100ns = m_expectedCreationTime100ns;
        options.includeKernelEvidence = m_autoKernelProbeEnabled;
        options.sampleCount = 6;
        options.sampleIntervalMs = 40;

        const QPointer<SoundSourcePage> guardedPage(this);
        QRunnable* const task = QRunnable::create(
            [guardedPage, options, ticket]()
            {
                SoundSourceScanResult result = detectSoundSources(options);
                SoundSourcePage* const contextObject = guardedPage.data();
                if (contextObject == nullptr)
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    contextObject,
                    [guardedPage, ticket, result = std::move(result)]() mutable
                    {
                        if (!guardedPage.isNull())
                        {
                            guardedPage->applyScanResult(ticket, result);
                        }
                    },
                    Qt::QueuedConnection);
            });
        QThreadPool::globalInstance()->start(task);
    }

    void SoundSourcePage::applyScanResult(
        const std::uint64_t ticket,
        const SoundSourceScanResult& result)
    {
        if (ticket != m_refreshTicket)
        {
            return;
        }

        m_refreshing = false;
        m_refreshButton->setEnabled(true);
        // 本轮采样结果已到：收起进度行（周期采样没有显示进度行，finish 可重复调用）。
        if (m_progressStrip != nullptr)
        {
            m_progressStrip->finish();
        }
        if (result.kernelAttempted && !result.kernelAvailable)
        {
            // 自动刷新不重复触发 R0 不可用提示；用户点击刷新时仍可显式重试。
            m_autoKernelProbeEnabled = false;
        }

        std::vector<SoundSourceRecord> mergedRecords = result.records;
        mergeRecentHistory(mergedRecords);
        m_records = std::move(mergedRecords);
        rebuildTable();
        updateSummary(result);
    }

    void SoundSourcePage::mergeRecentHistory(
        std::vector<SoundSourceRecord>& records)
    {
        const std::int64_t nowUnixMs = QDateTime::currentMSecsSinceEpoch();
        QSet<QString> currentKeys;
        for (SoundSourceRecord& record : records)
        {
            const QString key = recordKey(record);
            currentKeys.insert(key);
            if (record.currentlyAudible)
            {
                record.lastAudibleUnixMs = nowUnixMs;
                m_recentRecords.insert(key, record);
                continue;
            }

            const auto recentIterator = m_recentRecords.constFind(key);
            if (recentIterator != m_recentRecords.constEnd() &&
                nowUnixMs - recentIterator->lastAudibleUnixMs <=
                    kRecentAudibleRetentionMs)
            {
                record.recentlyAudible = true;
                record.lastAudibleUnixMs = recentIterator->lastAudibleUnixMs;
                const double elapsedSeconds =
                    static_cast<double>(nowUnixMs - record.lastAudibleUnixMs) /
                    1000.0;
                record.verdictText =
                    QStringLiteral("最近发声（%1 秒前）").arg(elapsedSeconds, 0, 'f', 1);
            }
        }

        for (auto iterator = m_recentRecords.begin();
             iterator != m_recentRecords.end();)
        {
            const std::int64_t elapsedMs =
                nowUnixMs - iterator->lastAudibleUnixMs;
            if (elapsedMs > kRecentAudibleRetentionMs)
            {
                iterator = m_recentRecords.erase(iterator);
                continue;
            }
            if (!currentKeys.contains(iterator.key()))
            {
                SoundSourceRecord recentRecord = iterator.value();
                recentRecord.currentlyAudible = false;
                recentRecord.recentlyAudible = true;
                const double elapsedSeconds =
                    static_cast<double>(elapsedMs) / 1000.0;
                recentRecord.verdictText =
                    QStringLiteral("最近发声（%1 秒前）").arg(elapsedSeconds, 0, 'f', 1);
                records.push_back(std::move(recentRecord));
            }
            ++iterator;
        }

        std::stable_sort(
            records.begin(),
            records.end(),
            [](const SoundSourceRecord& left, const SoundSourceRecord& right)
            {
                if (left.currentlyAudible != right.currentlyAudible)
                {
                    return left.currentlyAudible;
                }
                if (left.recentlyAudible != right.recentlyAudible)
                {
                    return left.recentlyAudible;
                }
                return left.peakMaximum > right.peakMaximum;
            });
    }

    void SoundSourcePage::rebuildTable()
    {
        m_tableDirty = true;
        if (!isVisible())
        {
            return;
        }
        m_tableDirty = false;
        const bool showSilentSessions =
            m_showSilentCheck != nullptr && m_showSilentCheck->isChecked();
        std::vector<const SoundSourceRecord*> visibleRecords;
        for (const SoundSourceRecord& record : m_records)
        {
            if (showSilentSessions ||
                record.currentlyAudible ||
                record.recentlyAudible)
            {
                visibleRecords.push_back(&record);
            }
        }

        QStringList nextKeys;
        for (const SoundSourceRecord* record : visibleRecords)
        {
            nextKeys.push_back(recordKey(*record));
        }
        QStringList currentKeys;
        for (int row = 0; row < m_table->rowCount(); ++row)
        {
            const QTableWidgetItem* anchor = m_table->item(row, ColumnVerdict);
            currentKeys.push_back(anchor ? anchor->data(kSoundSourceIdentityRole).toString() : QString());
        }
        const bool structureChanged = nextKeys != currentKeys;
        QSet<QString> selectedKeys;
        QString currentKey;
        const int currentColumn = m_table->currentColumn();
        for (const QModelIndex& index : m_table->selectionModel()->selectedRows())
        {
            const QTableWidgetItem* anchor = m_table->item(index.row(), ColumnVerdict);
            if (anchor) selectedKeys.insert(anchor->data(kSoundSourceIdentityRole).toString());
        }
        if (const QTableWidgetItem* anchor = m_table->item(m_table->currentRow(), ColumnVerdict))
        {
            currentKey = anchor->data(kSoundSourceIdentityRole).toString();
        }
        const bool restoreSorting = m_table->isSortingEnabled();
        const int sortColumn = m_table->horizontalHeader()->sortIndicatorSection();
        const Qt::SortOrder sortOrder = m_table->horizontalHeader()->sortIndicatorOrder();
        m_table->setSortingEnabled(false);
        const QSignalBlocker tableSignals(m_table);
        const bool updatesEnabled = m_table->updatesEnabled();
        m_table->setUpdatesEnabled(false);
        if (structureChanged)
        {
            // Reorder existing session items rather than deleting and allocating 21 cells per tick.
            QHash<QString, QList<QTableWidgetItem*>> oldRows;
            for (int row = 0; row < m_table->rowCount(); ++row)
            {
                QList<QTableWidgetItem*> cells;
                for (int column = 0; column < ColumnCount; ++column)
                {
                    cells.push_back(m_table->takeItem(row, column));
                }
                oldRows.insert(currentKeys.value(row), cells);
            }
            m_table->setRowCount(static_cast<int>(visibleRecords.size()));
            for (int row = 0; row < nextKeys.size(); ++row)
            {
                const QList<QTableWidgetItem*> cells = oldRows.take(nextKeys.at(row));
                for (int column = 0; column < cells.size(); ++column)
                {
                    m_table->setItem(row, column, cells.at(column));
                }
            }
            for (const auto& cells : oldRows)
            {
                qDeleteAll(cells);
            }
        }
        for (int rowIndex = 0; rowIndex < static_cast<int>(visibleRecords.size()); ++rowIndex)
        {
            const SoundSourceRecord& record = *visibleRecords[static_cast<std::size_t>(rowIndex)];
            const QString kernelObjectText =
                QStringLiteral("EPROCESS=%1；ObjectTable=%2")
                .arg(addressText(record.kernel.processObjectAddress))
                .arg(addressText(record.kernel.objectTableAddress));
            const QString creationTimeText = record.creationTime100ns == 0U
                ? QStringLiteral("不可用")
                : QStringLiteral("0x%1").arg(record.creationTime100ns, 0, 16).toUpper();
            const QString anomalyText = record.kernel.attempted
                ? QStringLiteral("0x%1").arg(record.kernel.anomalyFlags, 0, 16).toUpper()
                : QStringLiteral("未采样");
            const QString confidenceText = record.kernel.attempted
                ? QStringLiteral("%1").arg(record.kernel.confidence)
                : QStringLiteral("未采样");
            const QStringList values = {
                record.verdictText,
                record.processName,
                QString::number(record.processId),
                percentText(record.peakMaximum, 3),
                percentText(record.peakAverage, 3),
                record.stateText,
                record.endpointName,
                percentText(record.endpointPeakMaximum, 3),
                record.endpointRoleText,
                record.volumeAvailable
                    ? percentText(record.sessionVolume, 1)
                    : QStringLiteral("不可用"),
                record.muted ? QStringLiteral("是") : QStringLiteral("否"),
                record.sessionName,
                record.sessionInstanceId,
                record.imagePath,
                creationTimeText,
                record.kernel.attempted
                    ? record.kernel.statusText
                    : QStringLiteral("未采样"),
                record.kernel.attempted
                    ? kernelSourceText(record.kernel.sourceMask)
                    : QStringLiteral("未采样"),
                confidenceText,
                anomalyText,
                record.kernel.attempted
                    ? kernelObjectText
                    : QStringLiteral("未采样"),
                record.kernel.detailText
            };

            for (int columnIndex = 0; columnIndex < ColumnCount; ++columnIndex)
            {
                QTableWidgetItem* item = m_table->item(rowIndex, columnIndex);
                if (item == nullptr)
                {
                    item = new QTableWidgetItem;
                    if (columnIndex == ColumnPid)
                    {
                        item->setTextAlignment(Qt::AlignCenter);
                    }
                    m_table->setItem(rowIndex, columnIndex, item);
                }
                if (columnIndex == ColumnVerdict
                    && item->data(kSoundSourceIdentityRole).toString() != nextKeys.at(rowIndex))
                {
                    item->setData(kSoundSourceIdentityRole, nextKeys.at(rowIndex));
                }
                const QString& value = values.at(columnIndex);
                if (item->text() != value)
                {
                    item->setText(value);
                    item->setToolTip(value);
                }
                const QBrush background = record.currentlyAudible
                    ? QBrush(KswordTheme::SuccessBackgroundColor())
                    : record.recentlyAudible
                        ? QBrush(KswordTheme::WarningBackgroundColor())
                        : QBrush();
                if (item->background() != background)
                {
                    item->setBackground(background);
                }
            }
        }
        if (restoreSorting && sortColumn >= 0)
        {
            m_table->horizontalHeader()->setSortIndicator(sortColumn, sortOrder);
            m_table->setSortingEnabled(true);
        }
        if (structureChanged || restoreSorting)
        {
            m_table->clearSelection();
            m_table->selectionModel()->clearCurrentIndex();
            for (int row = 0; row < m_table->rowCount(); ++row)
            {
                const QTableWidgetItem* anchor = m_table->item(row, ColumnVerdict);
                const QString key = anchor ? anchor->data(kSoundSourceIdentityRole).toString() : QString();
                if (selectedKeys.contains(key))
                {
                    m_table->selectionModel()->select(
                        m_table->model()->index(row, 0),
                        QItemSelectionModel::Select | QItemSelectionModel::Rows);
                }
                if (!currentKey.isEmpty() && key == currentKey)
                {
                    m_table->setCurrentCell(row, std::max(0, currentColumn),
                        QItemSelectionModel::NoUpdate);
                }
            }
        }
        if (!m_columnsSized && !visibleRecords.empty())
        {
            m_table->resizeColumnsToContents();
            m_columnsSized = true;
        }
        m_table->setUpdatesEnabled(updatesEnabled);
    }

    void SoundSourcePage::updateSummary(const SoundSourceScanResult& result)
    {
        if (!result.audioQueryOk)
        {
            m_summaryLabel->setText(
                m_processIdFilter == 0U
                    ? QStringLiteral("未能读取系统输出音频会话。")
                    : QStringLiteral("未能读取当前进程的输出音频会话。"));
            m_statusLabel->setText(result.diagnosticText);
            return;
        }

        QSet<QString> currentSourceKeys;
        QSet<QString> recentSourceKeys;
        int activeSessionCount = 0;
        int corroboratedCount = 0;
        for (const SoundSourceRecord& record : m_records)
        {
            const QString sourceKey = record.processId == 0U
                ? record.processName
                : QString::number(record.processId);
            if (record.currentlyAudible)
            {
                currentSourceKeys.insert(sourceKey);
            }
            else if (record.recentlyAudible)
            {
                recentSourceKeys.insert(sourceKey);
            }
            if (record.sessionActive)
            {
                ++activeSessionCount;
            }
            if (record.currentlyAudible && record.kernel.corroborated)
            {
                ++corroboratedCount;
            }
        }

        if (m_processIdFilter != 0U &&
            currentSourceKeys.isEmpty() &&
            recentSourceKeys.isEmpty())
        {
            m_summaryLabel->setText(
                QStringLiteral("当前进程在本次采样窗口内没有发声。"));
        }
        else
        {
            m_summaryLabel->setText(
                QStringLiteral(
                    "确认正在发声：%1 个进程；最近发声：%2 个进程；活动会话：%3；其中 R0 多源一致：%4。")
                .arg(currentSourceKeys.size())
                .arg(recentSourceKeys.size())
                .arg(activeSessionCount)
                .arg(corroboratedCount));
        }

        QString statusText = QStringLiteral("Core Audio 采样窗口：%1 ms。")
            .arg(result.sampleWindowMs);
        if (result.kernelAttempted && !result.kernelAvailable)
        {
            statusText += QStringLiteral(
                " R0 当前不可用，自动刷新将继续保留 R3 检测；点击刷新按钮可重新尝试 R0。");
            if (!result.kernelDiagnosticText.isEmpty())
            {
                statusText += QStringLiteral(" ") + result.kernelDiagnosticText;
            }
        }
        else if (result.kernelAvailable)
        {
            statusText += QStringLiteral(" R0 进程身份核验已完成。");
            if (!result.kernelDiagnosticText.isEmpty())
            {
                statusText += QStringLiteral(" ") + result.kernelDiagnosticText;
            }
        }
        else
        {
            statusText += QStringLiteral(" 本轮没有需要 R0 核验的活动 PID。");
        }
        m_statusLabel->setText(statusText);
    }

    void SoundSourcePage::applyColumnPreset(const ColumnPreset preset)
    {
        QSet<int> visibleColumns;
        if (preset == ColumnPreset::Overview)
        {
            visibleColumns = {
                ColumnVerdict,
                ColumnProcess,
                ColumnPid,
                ColumnPeakMaximum,
                ColumnEndpoint,
                ColumnKernelVerdict
            };
        }
        else if (preset == ColumnPreset::AudioPath)
        {
            visibleColumns = {
                ColumnVerdict,
                ColumnProcess,
                ColumnPid,
                ColumnPeakMaximum,
                ColumnSessionState,
                ColumnEndpoint,
                ColumnEndpointRole,
                ColumnSessionVolume,
                ColumnMuted,
                ColumnSessionName
            };
        }
        else if (preset == ColumnPreset::KernelEvidence)
        {
            visibleColumns = {
                ColumnVerdict,
                ColumnProcess,
                ColumnPid,
                ColumnKernelVerdict,
                ColumnKernelSources,
                ColumnKernelConfidence,
                ColumnKernelAnomaly,
                ColumnKernelObjects,
                ColumnEvidenceDetail
            };
        }
        else
        {
            return;
        }

        for (int columnIndex = 0; columnIndex < ColumnCount; ++columnIndex)
        {
            m_table->setColumnHidden(
                columnIndex,
                !visibleColumns.contains(columnIndex));
        }
        m_columnPreset = preset;
        m_overviewPresetButton->setChecked(preset == ColumnPreset::Overview);
        m_audioPresetButton->setChecked(preset == ColumnPreset::AudioPath);
        m_kernelPresetButton->setChecked(preset == ColumnPreset::KernelEvidence);
        m_table->resizeColumnsToContents();
    }

    void SoundSourcePage::showHeaderContextMenu(const QPoint& position)
    {
        QMenu menu(this);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        const QStringList headers = tableHeaders();
        for (int columnIndex = 0; columnIndex < ColumnCount; ++columnIndex)
        {
            QAction* const columnAction = menu.addAction(headers.at(columnIndex));
            columnAction->setCheckable(true);
            columnAction->setChecked(!m_table->isColumnHidden(columnIndex));
            columnAction->setData(columnIndex);
        }

        QAction* const selectedAction = menu.exec(
            m_table->horizontalHeader()->mapToGlobal(position));
        if (selectedAction == nullptr)
        {
            return;
        }
        const int columnIndex = selectedAction->data().toInt();
        if (columnIndex < 0 || columnIndex >= ColumnCount)
        {
            return;
        }
        m_table->setColumnHidden(columnIndex, !selectedAction->isChecked());
        setCustomColumnLayout();
    }

    void SoundSourcePage::showTableContextMenu(const QPoint& position)
    {
        // ---- 冻结右键所在会话：按行身份键找到缓存记录并复制跳转目标 ----
        // clickedItem：右键命中的单元格；点在空白处时为空，跳转项全部禁用。
        const QTableWidgetItem* const clickedItem = m_table->itemAt(position);
        // anchorItem：同一行“结论”列单元格，保存着 endpoint + 会话实例 + PID + 创建时间组成的身份键。
        const QTableWidgetItem* const anchorItem = clickedItem != nullptr
            ? m_table->item(clickedItem->row(), ColumnVerdict)
            : nullptr;
        // identityKey：右键行的身份键；表格排序或定时刷新重排后仍能找到同一条记录。
        const QString identityKey = anchorItem != nullptr
            ? anchorItem->data(kSoundSourceIdentityRole).toString()
            : QString();

        // processId / creationTime100ns / imagePath / processName：弹菜单前复制的目标身份。
        quint32 processId = 0U;
        quint64 creationTime100ns = 0U;
        QString imagePath;
        QString processName;
        if (!identityKey.isEmpty())
        {
            for (const SoundSourceRecord& record : m_records)
            {
                if (recordKey(record) != identityKey)
                {
                    continue;
                }
                processId = record.processId;
                creationTime100ns = record.creationTime100ns;
                imagePath = record.imagePath.trimmed();
                processName = record.processName;
                break;
            }
        }

        // ---- 菜单显式套用不透明主题样式，避免继承透明背景导致浅色下黑底黑字 ----
        QMenu menu(this);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        menu.setToolTipsVisible(true);

        // 打开进程详情：进程详情页内嵌的本页已经属于该进程，不再重复提供。
        QAction* openDetailAction = nullptr;
        if (m_processIdFilter == 0U)
        {
            openDetailAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/process_details.svg")),
                ks::i18n::sourceText(QStringLiteral("打开进程详情")));
            openDetailAction->setEnabled(processId != 0U);
            if (processId == 0U)
            {
                // 系统声音等会话没有归属 PID，或点在空白处。
                openDetailAction->setToolTip(
                    ks::i18n::sourceText(QStringLiteral("此行没有对应的进程")));
            }
            else if (creationTime100ns != 0U)
            {
                openDetailAction->setToolTip(
                    ks::i18n::sourceText(QStringLiteral("打开 %1（PID %2）的进程详情"))
                    .arg(processName)
                    .arg(processId));
            }
            else
            {
                // 读不到创建时间时只能按 PID 打开当前占用它的进程。
                openDetailAction->setToolTip(
                    ks::i18n::sourceText(QStringLiteral("按 PID 打开当前进程，进程可能已退出或 PID 已被复用")));
            }
        }

        // 在文件页定位进程映像：使用采样时记录的映像路径，不按 PID 重新查询。
        QAction* const locateImageAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
            ks::i18n::sourceText(QStringLiteral("在文件页定位进程映像")));
        locateImageAction->setEnabled(!imagePath.isEmpty());
        locateImageAction->setToolTip(!imagePath.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("在文件页打开 %1 所在目录并选中它")).arg(imagePath)
            : ks::i18n::sourceText(QStringLiteral("此行没有记录映像路径")));

        // selectedAction：用户点中的动作；共享层追加的复制与导出项由它们自己的信号处理。
        const QAction* const selectedAction = menu.exec(m_table->viewport()->mapToGlobal(position));
        if (selectedAction == nullptr)
        {
            return;
        }
        if (openDetailAction != nullptr && selectedAction == openDetailAction && processId != 0U)
        {
            // 有创建时间时按 PID+创建时间打开，进程已退出或 PID 被复用会被拒绝。
            ks::ui::RequestOpenProcessDetail(processId, creationTime100ns);
            return;
        }
        if (selectedAction == locateImageAction && !imagePath.isEmpty())
        {
            ks::ui::RequestLocateFileInFileDock(imagePath);
        }
    }

    void SoundSourcePage::setCustomColumnLayout()
    {
        m_columnPreset = ColumnPreset::Custom;
        m_columnPresetGroup->setExclusive(false);
        m_overviewPresetButton->setChecked(false);
        m_audioPresetButton->setChecked(false);
        m_kernelPresetButton->setChecked(false);
        m_columnPresetGroup->setExclusive(true);
    }

    void SoundSourcePage::applyThemeStyle()
    {
        m_titleLabel->setStyleSheet(
            QStringLiteral("font-size:16px;font-weight:700;color:%1;")
            .arg(KswordTheme::TextPrimaryColorHex()));
        m_summaryLabel->setStyleSheet(
            QStringLiteral("font-weight:400;color:%1;")
            .arg(KswordTheme::TextPrimaryColorHex()));
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;")
            .arg(KswordTheme::TextSecondaryColorHex()));

        // 列组底面和动画由 SegmentedControl 唯一绘制；主题刷新只处理独立刷新动作。
        m_refreshButton->setStyleSheet(
            ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid)
            + QStringLiteral("QToolButton{border-radius:5px;}"));
    }

    QString SoundSourcePage::recordKey(
        const SoundSourceRecord& record) const
    {
        QString sessionKey = record.sessionInstanceId;
        if (sessionKey.trimmed().isEmpty())
        {
            sessionKey = record.sessionIdentifier;
        }
        if (sessionKey.trimmed().isEmpty())
        {
            sessionKey = QStringLiteral("pid:%1").arg(record.processId);
        }
        return record.endpointId + QStringLiteral("|") + sessionKey
            + QStringLiteral("|%1|%2").arg(record.processId).arg(record.creationTime100ns);
    }
}
