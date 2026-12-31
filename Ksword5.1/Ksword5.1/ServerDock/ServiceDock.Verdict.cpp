#include "ServiceDock.Internal.h"
#include "ServiceVerdict.h"

// ============================================================
// ServiceDock.Verdict.cpp
// 作用：服务列表接入统一列表骨架——判定列、带计数的筛选标签、被标出服务的“原因 / 建议”说明条、
//      浮在服务表底部的采集摘要覆盖层（本页唯一的刷新状态文字）、主题切换后的运行状态底色重设，以及带筛选跳转。
// 约定：
// - 判定类别来自 ServiceVerdict（只读后台已采集的证据）；“需关注”统一由 ks::ui::IsAttentionVerdict 判断；
// - 计数按全部服务统计，不受搜索框与“运行中 / 自动启动”两个开关影响；开关藏起的需关注服务由摘要行写明条数；
// - 疑似隐藏、可疑失败命令、签名不可信三类行用判定淡底色，其余行保留运行中 / 过渡态 / 自动启动底色；
// - 工具栏标签只保留配置写入回执，没有回执时隐藏；处置动作只走原右键菜单，说明条不放按钮。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "../UI/VerdictTableSupport.h"
#include "../theme.h"

#include <QBrush>
#include <QColor>
#include <QEvent>
#include <QHeaderView>
#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <array>
#include <cstddef>

// kServiceSourceIndexRole、isServiceStatePending 定义在 service_dock_detail 命名空间（ServiceDock.Internal.h）。
using namespace service_dock_detail;

namespace
{
    // service_ui：服务判定函数所在命名空间的简写。
    namespace service_ui = ks::service_ui;

    // 判定筛选 id：与进程页、启动项页及首页跳转的命名一致。
    const QString kFilterAll = QString::fromLatin1(ks::ui::kVerdictFilterAll);
    const QString kFilterAttention = QString::fromLatin1(ks::ui::kVerdictFilterAttention);
    const QString kFilterHidden = QStringLiteral("hidden");
    const QString kFilterUntrusted = QStringLiteral("untrusted");
    const QString kFilterUnsigned = QStringLiteral("unsigned");

    // kVerdictColumnWidth：判定列初始宽度（像素），容纳“可疑失败命令”等最长判定名。
    constexpr int kVerdictColumnWidth = 104;

    // isServiceAttention 作用：判断服务判定是否计入“需关注”。
    // - 调用方式：筛选、计数与摘要共用；纯计算；
    // - 传入：kind 为 ClassifyServiceVerdict 的结果；
    // - 传出：判定等级为可疑或高危时为 true，规则与首页及其它列表页相同。
    bool isServiceAttention(const service_ui::ServiceVerdictKind kind)
    {
        return ks::ui::IsAttentionVerdict(service_ui::ServiceVerdictLevel(kind));
    }

    // runningTintColor / pendingTintColor / autoStartTintColor 作用：运行状态底色（当前主题），绘制前按需取值，不缓存。
    QColor runningTintColor()
    {
        return KswordTheme::WithAlpha(KswordTheme::SuccessColor(), 70);
    }

    QColor pendingTintColor()
    {
        return KswordTheme::WithAlpha(KswordTheme::WarningColor(), 70);
    }

    QColor autoStartTintColor()
    {
        return KswordTheme::WithAlpha(KswordTheme::AccentColor(KswordTheme::AccentRole::Blue), 45);
    }

    // serviceStateRowColor 作用：未标出行的运行状态底色。
    // 入参 entry：服务记录；返回：运行中绿、过渡态橙、自动启动蓝，其余返回无效颜色（不着底色）。
    QColor serviceStateRowColor(const ServiceDock::ServiceEntry& entry)
    {
        if (entry.currentState == SERVICE_RUNNING)
        {
            return runningTintColor();
        }
        if (isServiceStatePending(entry.currentState))
        {
            return pendingTintColor();
        }
        if (entry.startTypeValue == SERVICE_AUTO_START)
        {
            return autoStartTintColor();
        }
        return QColor();
    }

    // currentServiceStateTintColors 作用：当前主题下三种运行状态底色的快照，判断主题是否真的变了。
    // 返回：固定顺序的 ARGB 值——运行中、过渡态、自动启动。
    std::array<QRgb, 3> currentServiceStateTintColors()
    {
        return {
            runningTintColor().rgba(),
            pendingTintColor().rgba(),
            autoStartTintColor().rgba()
        };
    }
}

void ServiceDock::initializeServiceVerdictUi()
{
    if (m_serviceTable == nullptr || m_toolbarLayout == nullptr || m_rootLayout == nullptr
        || m_serviceListPanelLayout == nullptr)
    {
        return;
    }

    // 判定列：逻辑列在最后（不改其它列号），显示时移到服务名右侧；着色文字由判定委托在绘制时取色。
    const int verdictColumn = toServiceColumn(ServiceColumn::Verdict);
    m_serviceTable->setItemDelegateForColumn(verdictColumn, new ks::ui::VerdictBadgeDelegate(m_serviceTable));
    QHeaderView* header = m_serviceTable->horizontalHeader();
    header->moveSection(header->visualIndex(verdictColumn), 1);
    m_serviceTable->setColumnWidth(verdictColumn, kVerdictColumnWidth);
    // 可疑行淡底色的主题切换由共享监听负责；运行状态底色由 changeEvent 另行重设。
    ks::ui::InstallVerdictRowTintRefresh(m_serviceTable, verdictColumn);

    // 筛选标签：紧跟搜索框；第一个“全部”为默认，与原来不筛选的默认视图一致。
    // “签名不可信”“无签名”按签名结论筛选，同时疑似隐藏的服务也会列出。
    m_serviceVerdictFilterBar = new ks::ui::ResultFilterBar(m_toolbarWidget);
    m_serviceVerdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("疑似隐藏、可疑失败命令或签名不可信的服务"))},
        // “隐藏”在这里是筛选名（名词，英文 Hidden）：一并给出源串与语境词条键，切换语言时按词条重新翻译。
        {kFilterHidden, ks::ui::HiddenVerdictText(),
            ks::i18n::sourceText(QStringLiteral("注册表与服务管理器只有一方能看到")),
            ks::ui::HiddenVerdictSourceText(),
            ks::ui::HiddenVerdictContextKey()},
        {kFilterUntrusted, ks::i18n::sourceText(QStringLiteral("签名不可信")),
            ks::i18n::sourceText(QStringLiteral("有签名但校验失败"))},
        {kFilterUnsigned, ks::i18n::sourceText(QStringLiteral("无签名")),
            ks::i18n::sourceText(QStringLiteral("映像没有签名"))}
    });
    const int filterEditIndex = m_toolbarLayout->indexOf(m_filterEdit);
    m_toolbarLayout->insertWidget(filterEditIndex + 1, m_serviceVerdictFilterBar);

    // 说明条放在服务表格下方（左侧面板内），默认隐藏，只在选中被标出的服务时出现。
    m_serviceGuidanceStrip = new ks::ui::VerdictGuidanceStrip(m_serviceListPanelLayout->parentWidget());
    m_serviceListPanelLayout->addWidget(m_serviceGuidanceStrip, 0);

    // 摘要行不进页面布局：浮在服务表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要。先写空闲文字再接入，覆盖层首次布局即按文字定宽。
    m_serviceSummaryLine = new ks::ui::CollectionSummaryLine(m_serviceTable);
    m_serviceSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载服务列表。")));
    ks::ui::AttachCollectionSummaryOverlay(m_serviceSummaryLine, m_serviceTable);

    // 筛选变化：走原有的筛选流程（判定筛选与开关、搜索词叠加），末尾刷新计数、摘要与说明条。
    connect(m_serviceVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]()
        {
            applyServiceTableFilter();
        });
}

ks::ui::VerdictLevel ServiceDock::stampServiceVerdictCell(const int rowIndex, const ServiceEntry& entry)
{
    // kind/level：该服务的判定类别与等级；判定只读后台已采集的证据，界面线程直接计算。
    const service_ui::ServiceVerdictKind kind = service_ui::ClassifyServiceVerdict(entry);
    const ks::ui::VerdictLevel level = service_ui::ServiceVerdictLevel(kind);
    if (m_serviceTable != nullptr)
    {
        // 判定单元格：已有时原位更新，否则新建只读的判定单元格；点表头排序时按严重度排列。
        ks::ui::ApplyVerdictCell(m_serviceTable, rowIndex, toServiceColumn(ServiceColumn::Verdict), level,
            service_ui::ServiceVerdictText(kind), service_ui::ServiceVerdictReason(kind, entry));
    }
    return level;
}

void ServiceDock::applyServiceRowBackground(
    const int rowIndex,
    const ServiceEntry& entry,
    const ks::ui::VerdictLevel level)
{
    if (m_serviceTable == nullptr || rowIndex < 0 || rowIndex >= m_serviceTable->rowCount())
    {
        return;
    }

    // 可疑行：整行判定淡底色；clearWhenNone 传 false，非可疑行的底色由本页自己写。
    if (ks::ui::IsAttentionVerdict(level))
    {
        ks::ui::ApplyVerdictRowTint(m_serviceTable, rowIndex, level, false);
        return;
    }

    // 其余行：运行中 / 过渡态 / 自动启动底色；没有状态底色时清回默认，底色没变的单元格不重写。
    const QColor stateColor = serviceStateRowColor(entry);
    const QBrush stateBrush = stateColor.isValid() ? QBrush(stateColor) : QBrush();
    for (int columnIndex = 0; columnIndex < m_serviceTable->columnCount(); ++columnIndex)
    {
        QTableWidgetItem* rowItem = m_serviceTable->item(rowIndex, columnIndex);
        if (rowItem != nullptr && rowItem->background() != stateBrush)
        {
            rowItem->setBackground(stateBrush);
        }
    }
}

bool ServiceDock::serviceMatchesVerdictFilter(const ServiceEntry& entry) const
{
    // 未创建筛选栏或选中“全部”时不过滤。
    if (m_serviceVerdictFilterBar == nullptr)
    {
        return true;
    }
    const QString filterId = m_serviceVerdictFilterBar->currentFilter();
    if (filterId.isEmpty() || filterId == kFilterAll)
    {
        return true;
    }

    // “需关注”按最终判定；其余三个标签按证据本身，一项服务可以同时出现在多个标签里。
    if (filterId == kFilterAttention)
    {
        return isServiceAttention(service_ui::ClassifyServiceVerdict(entry));
    }
    if (filterId == kFilterHidden)
    {
        return service_ui::ServiceIsHidden(entry);
    }
    if (filterId == kFilterUntrusted)
    {
        return service_ui::ServiceHasUntrustedSignature(entry);
    }
    if (filterId == kFilterUnsigned)
    {
        return service_ui::ServiceIsUnsigned(entry);
    }
    return true;
}

void ServiceDock::updateSummaryText()
{
    if (m_serviceVerdictFilterBar == nullptr || m_serviceSummaryLine == nullptr)
    {
        return;
    }

    // 计数按全部服务统计（不受搜索框和“运行中 / 自动启动”开关影响），与筛选标签的计数规则一致。
    int total = 0;                    // total：服务总数。
    int attention = 0;                // attention：需关注的服务数（疑似隐藏、可疑失败命令、签名不可信）。
    int hiddenCount = 0;              // hiddenCount：仅注册表或仅 SCM 的服务数（“隐藏”标签）。
    int untrustedCount = 0;           // untrustedCount：签名不可信的服务数（按签名结论，含同时隐藏的服务）。
    int unsignedCount = 0;            // unsignedCount：无签名的服务数（按签名结论）。
    int failureCommandCount = 0;      // failureCommandCount：带可疑失败命令的服务数。
    int fileMissingCount = 0;         // fileMissingCount：程序文件或 ServiceDll 找不到的服务数。
    int unverifiableCount = 0;        // unverifiableCount：判定为无法检查的服务数。
    int configReadFailedCount = 0;    // configReadFailedCount：读取服务配置失败的服务数（结果不完整）。
    int crossCheckSkippedCount = 0;   // crossCheckSkippedCount：没有完成注册表交叉检查的服务数。
    int attentionHiddenByToggles = 0; // attentionHiddenByToggles：符合当前判定筛选、却被开关藏起的需关注服务数。
    bool runningToggleHides = false;  // runningToggleHides：“运行中”开关是否藏起了需关注服务。
    bool autoStartToggleHides = false; // autoStartToggleHides：“仅自动启动”开关是否藏起了需关注服务。

    // runningOnly/autoStartOnly：两个状态开关的当前勾选，用于统计被它们藏起的需关注服务。
    const bool runningOnly = m_runningOnlyButton != nullptr && m_runningOnlyButton->isChecked();
    const bool autoStartOnly = m_autoStartOnlyButton != nullptr && m_autoStartOnlyButton->isChecked();

    for (const ServiceEntry& entry : m_serviceList)
    {
        ++total;
        const service_ui::ServiceVerdictKind kind = service_ui::ClassifyServiceVerdict(entry);
        const bool entryNeedsAttention = isServiceAttention(kind);
        if (entryNeedsAttention)
        {
            ++attention;
        }
        // 隐藏、签名不可信、无签名按证据计数，与对应筛选标签列出的行数一致。
        if (service_ui::ServiceIsHidden(entry))
        {
            ++hiddenCount;
        }
        if (service_ui::ServiceHasUntrustedSignature(entry))
        {
            ++untrustedCount;
        }
        if (service_ui::ServiceIsUnsigned(entry))
        {
            ++unsignedCount;
        }
        if (entry.suspiciousFailureCommand)
        {
            ++failureCommandCount;
        }
        if (service_ui::ServiceHasMissingFile(entry))
        {
            ++fileMissingCount;
        }
        if (kind == service_ui::ServiceVerdictKind::Unverifiable)
        {
            ++unverifiableCount;
        }
        // 读取配置失败与未交叉检查都说明本次结果不完整。
        if (!entry.configReadOk)
        {
            ++configReadFailedCount;
        }
        if (!entry.registryScanCompleted)
        {
            ++crossCheckSkippedCount;
        }

        // 需关注服务被开关藏起：只统计当前判定筛选本应列出的，摘要行据此说明标签计数与显示行数的差。
        if (entryNeedsAttention && serviceMatchesVerdictFilter(entry))
        {
            const bool hiddenByRunning = runningOnly && entry.currentState != SERVICE_RUNNING;
            const bool hiddenByAutoStart = autoStartOnly && entry.startTypeValue != SERVICE_AUTO_START;
            if (hiddenByRunning || hiddenByAutoStart)
            {
                ++attentionHiddenByToggles;
                runningToggleHides = runningToggleHides || hiddenByRunning;
                autoStartToggleHides = autoStartToggleHides || hiddenByAutoStart;
            }
        }
    }

    m_serviceVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterHidden, hiddenCount},
        {kFilterUntrusted, untrustedCount},
        {kFilterUnsigned, unsignedCount}
    });

    // 刷新进行中：摘要行显示“正在采集…”，阶段与用时由工具栏下方的刷新进度行显示。
    if (m_refreshOutcome == ServiceRefreshOutcome::Collecting)
    {
        // collectingNote：已记录新的刷新请求时附上的说明，没有时为空。
        const QString collectingNote = m_refreshQueued.load()
            ? ks::i18n::sourceText(QStringLiteral("已记录刷新请求，本轮结束后再刷新"))
            : QString();
        m_serviceSummaryLine->setCollecting(collectingNote);
        return;
    }
    if (m_refreshOutcome == ServiceRefreshOutcome::HostClosing)
    {
        m_serviceSummaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("宿主正在关闭，服务刷新未提交。")));
        return;
    }
    if (m_refreshOutcome == ServiceRefreshOutcome::Failed)
    {
        // failureText：服务管理器枚举失败时后台返回的错误原文，按当前语言显示。
        const QString failureText = m_refreshOutcomeText.trimmed();
        m_serviceSummaryLine->setFailed(failureText.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("服务刷新未返回有效结果"))
            : ks::i18n::displayText(failureText));
        return;
    }
    // 表中还没有任何服务：还没刷新过时保持提示；停止或没有返回结果时写明原因。
    if (total == 0 && m_refreshOutcome == ServiceRefreshOutcome::None)
    {
        m_serviceSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("打开该页时加载服务列表。")));
        return;
    }
    if (total == 0 && m_refreshOutcome == ServiceRefreshOutcome::Stopped)
    {
        m_serviceSummaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("服务刷新已停止")));
        return;
    }
    if (total == 0 && m_refreshOutcome == ServiceRefreshOutcome::Dropped)
    {
        m_serviceSummaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("服务刷新未返回有效结果")));
        return;
    }

    // summary：完成或不完整的摘要；分项顺序为可疑类、无法检查、提示类，最后是开关说明。
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    if (hiddenCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("疑似隐藏 %1")).arg(hiddenCount);
    }
    if (failureCommandCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑失败命令 %1")).arg(failureCommandCount);
    }
    if (untrustedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("签名不可信 %1")).arg(untrustedCount);
    }
    if (unverifiableCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiableCount);
    }
    if (unsignedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无签名 %1")).arg(unsignedCount);
    }
    if (fileMissingCount > 0)
    {
        // 与判定列“文件不存在”同一措辞（英文也保持一致），用户能把计数与判定对上。
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("文件不存在 %1")).arg(fileMissingCount);
    }
    // 勾选“运行中 / 仅自动启动”藏起了需关注服务：写明条数和开关名，不替用户改开关。
    if (attentionHiddenByToggles > 0)
    {
        // toggleNames：藏起需关注服务的开关名，与工具栏开关文字相同。
        QStringList toggleNames;
        if (runningToggleHides)
        {
            toggleNames << ks::i18n::sourceText(QStringLiteral("运行中"));
        }
        if (autoStartToggleHides)
        {
            toggleNames << ks::i18n::sourceText(QStringLiteral("仅自动启动"));
        }
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("%1 项需关注因勾选“%2”未显示"))
            .arg(QString::number(attentionHiddenByToggles), toggleNames.join(QStringLiteral(" / ")));
    }
    // 列表等待重建（页面隐藏期间换了新列表）时显示行数还没算，先不显示这一段。
    summary.shown = m_serviceRowsDirty ? -1 : m_visibleServiceCount;
    summary.sampledAt = m_serviceListSampledAt;
    summary.elapsedMs = m_serviceRefreshElapsedMs;

    // partialReasons：本次结果不完整的原因，按“刷新中断 → 注册表交叉检查 → 读取配置失败”的顺序拼接。
    QStringList partialReasons;
    if (m_refreshOutcome == ServiceRefreshOutcome::Stopped)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("已停止，表中仍是上次结果"));
    }
    else if (m_refreshOutcome == ServiceRefreshOutcome::Dropped)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("服务刷新未返回有效结果"));
    }
    // crossCheckErrorText：本轮注册表独立扫描失败时后台返回的说明；服务管理器的行仍然有效，按不完整显示。
    const QString crossCheckErrorText = m_refreshOutcomeText.trimmed();
    if (m_refreshOutcome == ServiceRefreshOutcome::Completed && !crossCheckErrorText.isEmpty())
    {
        partialReasons << ks::i18n::displayText(crossCheckErrorText);
    }
    else if (crossCheckSkippedCount > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("注册表扫描失败（未交叉验证）"));
    }
    // 读取配置失败：这些服务不一定都计入“无法检查 N”（隐藏或带可疑失败命令的会按更重的判定归类），
    // 单独写出原因，避免摘要只标“不完整”却没有说明。
    if (configReadFailedCount > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("读取服务配置失败"));
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    m_serviceSummaryLine->setSummary(summary);
}

void ServiceDock::refreshServiceGuidance()
{
    if (m_serviceGuidanceStrip == nullptr || m_serviceTable == nullptr)
    {
        return;
    }

    // guidanceLevel/guidance：选中服务的判定与页内说明；可信或没有选中时说明为空，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    service_ui::ServiceVerdictGuidance guidance;
    // currentRow/rowSelected：当前行，以及它是否真正被选中且没有被筛掉。
    const int currentRow = m_serviceTable->currentRow();
    const bool rowSelected = currentRow >= 0
        && !m_serviceTable->selectedItems().isEmpty()
        && !ks::ui::IsTableRowExcludedByFilter(m_serviceTable, currentRow);
    if (rowSelected)
    {
        // 按服务名找记录（不依赖行上的下标），列表等待重建时也能取到最新记录。
        const int entryIndex = findServiceIndexByName(selectedServiceName());
        if (entryIndex >= 0 && entryIndex < static_cast<int>(m_serviceList.size()))
        {
            const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(entryIndex)];
            const service_ui::ServiceVerdictKind kind = service_ui::ClassifyServiceVerdict(entry);
            guidanceLevel = service_ui::ServiceVerdictLevel(kind);
            guidance = service_ui::BuildServiceVerdictGuidance(kind, entry);
        }
    }
    // 传入服务表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_serviceGuidanceStrip->setGuidance(guidanceLevel, guidance.why, guidance.advice, m_serviceTable);
}

void ServiceDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event == nullptr)
    {
        return;
    }

    // 主题切换：运行状态底色是按当时主题写进单元格的画刷，需要重设；调色板事件可能连续到达，只排队一次。
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange)
    {
        scheduleServiceRowThemeRefresh();
        return;
    }
    if (event->type() != QEvent::LanguageChange)
    {
        return;
    }

    // 语言切换：判定文字与悬停提示按新语言重写；保留右侧属性页未保存的修改。
    // 页面隐藏时重建推迟到下次显示，摘要与说明条在这里直接按当前状态重新生成。
    rebuildServiceTable(true);
    updateSummaryText();
    refreshServiceGuidance();
}

void ServiceDock::scheduleServiceRowThemeRefresh()
{
    // 已经排队：不再重复排队。
    if (m_serviceRowThemeRefreshScheduled)
    {
        return;
    }
    m_serviceRowThemeRefreshScheduled = true;
    // 下一拍再执行：此时调色板传播已经结束，主题颜色已是新值；页面销毁时计时器随之取消。
    QTimer::singleShot(0, this, [this]()
        {
            refreshServiceRowTheme();
        });
}

void ServiceDock::refreshServiceRowTheme()
{
    m_serviceRowThemeRefreshScheduled = false;
    if (m_serviceTable == nullptr)
    {
        return;
    }
    // 列表等待重建：行上的下标可能已过期，重建时会按当前主题写底色，这里不遍历行。
    // 同时清空颜色快照：重建写入的是届时主题的颜色，快照若仍是旧主题，切回旧主题时会被误判为“没变”而跳过重设。
    // 清空后的全零值不会等于任何实际底色（三种底色都带非零透明度），下一次调色板事件必定重设。
    if (m_serviceRowsDirty)
    {
        m_appliedServiceStateTintColors = {};
        return;
    }

    // stateTintColors：当前主题的运行状态底色；与上次重设时相同说明主题没变，直接返回。
    const std::array<QRgb, 3> stateTintColors = currentServiceStateTintColors();
    if (stateTintColors == m_appliedServiceStateTintColors)
    {
        return;
    }

    {
        // 只改颜色：屏蔽表格信号，单元格文字、判定排序键和选中行保持不变。
        const QSignalBlocker tableSignals(m_serviceTable);
        const int nameColumn = toServiceColumn(ServiceColumn::Name);
        const int verdictColumn = toServiceColumn(ServiceColumn::Verdict);
        for (int rowIndex = 0; rowIndex < m_serviceTable->rowCount(); ++rowIndex)
        {
            // nameItem/entryIndex：该行对应的服务记录下标（重建时写在服务名单元格上）。
            const QTableWidgetItem* nameItem = m_serviceTable->item(rowIndex, nameColumn);
            if (nameItem == nullptr)
            {
                continue;
            }
            const int entryIndex = nameItem->data(kServiceSourceIndexRole).toInt();
            if (entryIndex < 0 || entryIndex >= static_cast<int>(m_serviceList.size()))
            {
                continue;
            }
            // 可疑行底色由共享监听（InstallVerdictRowTintRefresh）重设，这里只改运行状态底色。
            const ks::ui::VerdictLevel level = ks::ui::VerdictLevelOfCell(m_serviceTable->item(rowIndex, verdictColumn));
            if (ks::ui::IsAttentionVerdict(level))
            {
                continue;
            }
            applyServiceRowBackground(rowIndex, m_serviceList[static_cast<std::size_t>(entryIndex)], level);
        }
    }
    m_serviceTable->viewport()->update();

    // 记录本次重设的颜色，后续颜色没变的调色板事件不再遍历。
    m_appliedServiceStateTintColors = stateTintColors;
}

void ServiceDock::showConfigReceipt(const QString& text, const ks::ui::StatusRole role)
{
    if (m_configReceiptLabel == nullptr)
    {
        return;
    }
    // 没有回执：清空并隐藏标签，不在工具栏留空白。
    if (text.trimmed().isEmpty())
    {
        m_configReceiptLabel->clear();
        ks::ui::ApplyStatusRole(m_configReceiptLabel, ks::ui::StatusRole::None);
        m_configReceiptLabel->setVisible(false);
        return;
    }
    // 有回执：文字颜色走全局语义状态色，主题切换自动跟随。
    m_configReceiptLabel->setText(text);
    ks::ui::ApplyStatusRole(m_configReceiptLabel, role);
    m_configReceiptLabel->setVisible(true);
}

bool ServiceDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 服务列表由右侧五个属性页共用：任意 service.* 页都对应同一张列表。
    if (!pageId.startsWith(QStringLiteral("service.")) || m_serviceVerdictFilterBar == nullptr)
    {
        return false;
    }
    // knownFilter：筛选 id 是否属于本页的判定筛选标签；不认识的 id 不处理，也不动搜索框。
    const bool knownFilter = filterId == kFilterAll
        || filterId == kFilterAttention
        || filterId == kFilterHidden
        || filterId == kFilterUntrusted
        || filterId == kFilterUnsigned;
    if (!knownFilter)
    {
        return false;
    }

    // 跳转来源的计数不受搜索影响：先清空残留的搜索词，停掉去抖计时，筛选马上按空搜索词执行。
    // “运行中 / 自动启动”保持用户的选择，藏起的需关注服务由摘要行写明条数。
    if (m_filterEdit != nullptr && !m_filterEdit->text().isEmpty())
    {
        m_filterEdit->clear();
        if (m_filterDebounceTimer != nullptr)
        {
            m_filterDebounceTimer->stop();
        }
    }

    // filterChanged：标签切换会发出变化信号，由信号处理执行筛选；标签没变时这里手动执行一次。
    const bool filterChanged = m_serviceVerdictFilterBar->currentFilter() != filterId;
    const bool applied = m_serviceVerdictFilterBar->setCurrentFilter(filterId);
    if (!filterChanged || !applied)
    {
        applyServiceTableFilter();
    }
    return applied;
}
