#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "LiveEtwCapture.h"
#include "PassiveApiCapturePane.h"

#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ShortcutRegistry.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAbstractButton>
#include <QDialog>
#include <QFont>
#include <QHBoxLayout>
#include <QKeySequence>
#include <QLabel>
#include <QLayout>
#include <QPushButton>
#include <QShortcut>
#include <QSignalBlocker>
#include <QVBoxLayout>
#include <algorithm>

// ============================================================
// OfflineSegmentOverview.SessionBar.cpp
// 作用：
// 1) 页内“会话行”：返回结果、导出报告、新的监控、添加目标、暂停全部、继续全部、结束监控、恢复实时、
//    关系图、会话详情、调试工具条——每个按钮只在所属的屏出现（见 OfflineSegmentOverview.Screens.cpp）；
// 2) 浮动调试工具条改为用户手动打开（会话行按钮或 Ctrl+Shift+D），关掉后可从页内找回；
// 3) 事件区的空态面板：运行屏里当前监控还没有事件时显示监控状态；读取失败时给出重新读取入口；
// 4) 高危会话动作的统一确认，以及“已挂起 N 个进程”状态。
// 调用方式：构造函数末尾 insertWidget(createSessionBar())、证据页加入 createEmptyState()；
//          updateLiveControls/updateApiSessionActions 调 updateSessionBar；updateText 与 applyScreen 调 updateEmptyState。
// ============================================================

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        const auto kDebugToolbarShortcutId = QStringLiteral("behavior-analysis.overview.debug-toolbar"); // 快捷键目录中的稳定 ID。
    }

    // 创建页内会话行，把已创建的会话按钮按使用顺序排进同一工具行。
    // 返回值：会话行控件；调用方放在归档工具行下方。
    QWidget* OfflineSegmentOverview::createSessionBar()
    {
        m_sessionBar = new QWidget(this);
        m_sessionBar->setObjectName(QStringLiteral("aa_overview_session_bar"));
        ks::ui::StylePrimaryToolbar(m_sessionBar);
        auto* row = new ks::ui::FlowLayout(m_sessionBar, 8, 8, 6); // 窄窗自动换行。

        // 会话行自有的三个控件：会话详情、调试工具条开关、挂起状态。
        m_sessionDetails = new QPushButton(sourceText(QStringLiteral("会话详情")), m_sessionBar);
        m_sessionDetails->setObjectName(QStringLiteral("aa_overview_session_details"));
        ks::ui::SetThemeButtonIcon(m_sessionDetails, QIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_debugToolbarToggle = new QPushButton(sourceText(QStringLiteral("调试工具条")), m_sessionBar);
        m_debugToolbarToggle->setObjectName(QStringLiteral("aa_overview_debug_toolbar"));
        m_debugToolbarToggle->setCheckable(true);
        ks::ui::SetThemeButtonIcon(m_debugToolbarToggle, QIcon(QStringLiteral(":/Icon/behavior_analysis_step.svg")));
        m_suspendedStatus = new QLabel(m_sessionBar);
        m_suspendedStatus->setObjectName(QStringLiteral("aa_overview_suspended_status"));
        m_suspendedStatus->setTextFormat(Qt::PlainText);
        m_suspendedStatus->hide();
        createScreenActions(m_sessionBar); // 三屏专用的“返回结果”“导出报告”。

        // 按“返回/导出/新的监控 → 添加 → 暂停/继续 → 结束 → 查看”的顺序排列；addWidget 会把按钮移到会话行。
        // 先全部加入再统一度量，之后由 applyScreen 按当前屏只保留要显示的按钮。
        const QList<QPushButton*> buttons{m_returnToResults, m_exportReport, m_apiCaptureToggle, m_addTarget,
            m_pauseCapture, m_continueCapture, m_endCapture, m_followLive, m_fullscreenGraph, m_sessionDetails,
            m_debugToolbarToggle}; // 会话行按钮顺序。
        m_sessionRowManaged.clear();
        for (auto* button : buttons)
        {
            if (!button)
            {
                continue;
            }
            button->setIconSize(KswordTheme::StandardIconSize());
            row->addWidget(button);
            m_sessionRowManaged.append(button);
        }
        row->addWidget(m_suspendedStatus); // 挂起状态始终留在行尾，显隐由 updateSessionBar 决定。
        ks::ui::NormalizeToolbarLayout(row);

        // 会话详情与调试工具条开关。
        connect(m_sessionDetails, &QPushButton::clicked, this, &OfflineSegmentOverview::showSessionDetails);
        connect(m_debugToolbarToggle, &QPushButton::toggled, this, [this](bool visible)
        {
            setDebugToolbarVisible(visible);
        });

        // 快捷键：显示调试工具条并把焦点移进去；登记到快捷键目录，用户可改绑。
        m_debugToolbarShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_D), this);
        m_debugToolbarShortcut->setContext(Qt::WidgetWithChildrenShortcut);
        auto& shortcuts = ks::ui::ShortcutRegistry::instance(); // 全局快捷键目录。
        shortcuts.bindShortcut(kDebugToolbarShortcutId, QStringLiteral("显示并聚焦调试工具条"),
            QStringLiteral("行为分析监控与事件"), m_debugToolbarShortcut);
        shortcuts.setShortcutHint(kDebugToolbarShortcutId, m_debugToolbarToggle,
            QStringLiteral("显示或隐藏浮动调试工具条：断点命中后的继续、单步、转储等。"));
        connect(m_debugToolbarShortcut, &QShortcut::activated, this, &OfflineSegmentOverview::focusDebugToolbar);
        updateSessionBar();
        return m_sessionBar;
    }

    // 刷新会话行：会话详情可用性、挂起状态；按钮文字与资格由各自的更新函数负责。
    void OfflineSegmentOverview::updateSessionBar()
    {
        if (!m_sessionBar || !m_apiCapture)
        {
            return; // 构造期间会话行尚未创建。
        }
        const bool hasSession = m_apiCapture->hasSessionDetails(); // 开始过至少一次监控才有会话详情。
        m_sessionDetails->setText(sourceText(QStringLiteral("会话详情")));
        m_sessionDetails->setAccessibleName(m_sessionDetails->text());
        m_sessionDetails->setEnabled(hasSession);
        m_sessionDetails->setToolTip(hasSession
            ? sourceText(QStringLiteral("查看当前监控的状态、网络和目标进程。"))
            : sourceText(QStringLiteral("还没有开始监控，暂无会话详情。")));
        m_debugToolbarToggle->setText(sourceText(QStringLiteral("调试工具条")));
        m_debugToolbarToggle->setAccessibleName(m_debugToolbarToggle->text());

        // “暂停全部”之后显示挂起数量与恢复入口（“继续全部”就在同一行）；只在运行屏显示。
        const auto state = m_apiCapture->toolbarState(); // 原控制器的暂停/继续资格。
        const bool paused = state.canContinue && apiSessionMatchesSelection() &&
            m_screen == OverviewScreen::Monitoring; // 存在可恢复的暂停。
        if (paused)
        {
            int suspended = 0; // 当前采样中已挂起的目标进程数。
            captureMemberLabels(&suspended);
            m_suspendedStatus->setText(suspended > 0
                ? sourceText(QStringLiteral("已挂起 %1 个进程，点“继续全部”恢复")).arg(suspended)
                : sourceText(QStringLiteral("目标进程已暂停，点“继续全部”恢复")));
            ks::ui::ApplyStatusRole(m_suspendedStatus, ks::ui::StatusRole::Warning);
        }
        m_suspendedStatus->setVisible(paused);
    }

    // 创建空态面板：标题 + 下一步说明 + 两个动作按钮；默认隐藏，由 updateEmptyState 切换。
    QWidget* OfflineSegmentOverview::createEmptyState(QWidget* parent)
    {
        m_emptyState = new QWidget(parent);
        m_emptyState->setObjectName(QStringLiteral("aa_overview_empty_state"));
        ks::ui::StylePrimaryContentPanel(m_emptyState, false);
        auto* layout = new QVBoxLayout(m_emptyState); // 内容居中，四边留白与卡片一致。
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(8);
        m_emptyTitle = new QLabel(m_emptyState);
        m_emptyTitle->setTextFormat(Qt::PlainText);
        m_emptyTitle->setAlignment(Qt::AlignHCenter);
        QFont titleFont = m_emptyTitle->font(); // 标题只加粗，字号沿用应用字体。
        titleFont.setBold(true);
        m_emptyTitle->setFont(titleFont);
        m_emptyText = new QLabel(m_emptyState);
        m_emptyText->setTextFormat(Qt::PlainText);
        m_emptyText->setWordWrap(true);
        m_emptyText->setAlignment(Qt::AlignHCenter);
        auto* buttonRow = new QWidget(m_emptyState); // 两个动作按钮同一行居中。
        auto* buttons = new QHBoxLayout(buttonRow);
        buttons->setContentsMargins(0, 0, 0, 0);
        m_emptyPrimary = new QPushButton(buttonRow);
        m_emptyPrimary->setObjectName(QStringLiteral("aa_overview_empty_primary"));
        ks::ui::ApplyFlatButtonTheme(m_emptyPrimary, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_emptySecondary = new QPushButton(buttonRow);
        m_emptySecondary->setObjectName(QStringLiteral("aa_overview_empty_secondary"));
        buttons->addStretch(1);
        buttons->addWidget(m_emptyPrimary);
        buttons->addWidget(m_emptySecondary);
        buttons->addStretch(1);
        ks::ui::NormalizeToolbarRow(buttons);
        layout->addStretch(1);
        layout->addWidget(m_emptyTitle);
        layout->addWidget(m_emptyText);
        layout->addWidget(buttonRow);
        layout->addStretch(2);

        // 主动作：有项目时开始监控；没有项目时新建项目；读取失败时重新读取。
        connect(m_emptyPrimary, &QPushButton::clicked, this, [this]()
        {
            if (!m_lastPath.isEmpty() && !m_snapshot)
            {
                m_retry->click();
            }
            else if (!m_projectManifest.isEmpty() || !requestCreateProject)
            {
                focusScanTarget();
            }
            else
            {
                requestCreateProject();
            }
        });
        // 次动作：有项目时查看采样；没有项目时打开项目。
        connect(m_emptySecondary, &QPushButton::clicked, this, [this]()
        {
            if (!m_projectManifest.isEmpty())
            {
                if (requestShowSamples)
                {
                    requestShowSamples();
                }
            }
            else if (requestOpenProject)
            {
                requestOpenProject();
            }
        });
        m_emptyState->hide();
        return m_emptyState;
    }

    // 切换事件区的空态面板：运行屏里当前监控还没有事件时显示监控状态；
    // 没有结果且不在读取时显示空态（读取失败给重新读取）；其余显示事件区。
    void OfflineSegmentOverview::updateEmptyState()
    {
        if (!m_emptyState || !m_evidenceBody)
        {
            return;
        }
        const bool pending = captureViewPending(); // 运行屏：本次监控的事件还没到，不显示开始前的旧结果。
        const bool empty = pending || (!m_snapshot && !m_reading); // 没有可显示的结果。
        m_emptyState->setVisible(empty);
        m_evidenceBody->setVisible(!empty);
        if (!empty)
        {
            return;
        }
        if (pending)
        {
            // 标题写监控所处阶段，正文写当前监控状态与下一步；会话控制都在上方会话行。
            // 结束阶段与会话行、结束进度行共用 captureEndView：采集线程仍在的收尾待重试也算作结束中。
            const auto end = captureEndView(); // 结束阶段、当前步骤。
            const bool stopping = end.phase == CaptureEndPhase::Stopping ||
                end.phase == CaptureEndPhase::CleanupRetrying; // 正在结束或正在重试收尾。
            const bool cleanupPending = end.phase == CaptureEndPhase::CleanupPending; // 收尾待重试。
            bool starting = false; // 还在启动（准备目标、注入、等组件就绪）。
            if (!stopping && !cleanupPending)
            {
                if (apiSessionActive())
                {
                    const auto& receipt = m_apiCapture->currentReceipt(); // 本轮请求的启动回执。
                    starting = !m_apiCapture->busy() || (!receipt.agentReady && receipt.recordedRows == 0);
                }
                else
                {
                    starting = m_liveBusy && !(m_live && m_live->running());
                }
            }
            if (stopping || cleanupPending)
            {
                // 结束中：正文只写当前步骤（已等待的秒数在上方结束进度行）；收尾待重试：没完成的项在上方说明区。
                m_emptyTitle->setText(stopping ? sourceText(QStringLiteral("正在结束监控"))
                    : sourceText(QStringLiteral("监控已停止")));
                m_emptyText->setText(stopping ? sourceText(QStringLiteral("当前步骤：%1")).arg(end.step)
                    : sourceText(QStringLiteral("没完成的收尾项列在上方；点“重试收尾”再试一次。")));
                m_emptyPrimary->hide();
                m_emptySecondary->hide();
                return;
            }
            QString hint; // 状态下方的下一步说明。
            if (starting)
            {
                m_emptyTitle->setText(sourceText(QStringLiteral("正在启动监控…")));
                hint = sourceText(QStringLiteral("启动完成后这里显示实时事件；点“结束监控”可以取消。"));
            }
            else
            {
                m_emptyTitle->setText(sourceText(QStringLiteral("正在等待第一批记录")));
                hint = sourceText(QStringLiteral("记录到的事件会显示在这里。"));
            }
            QStringList lines; // 非空的状态与说明，各占一行。
            auto status = captureSessionStatus(); // 当前监控的状态：首行是结论，后面是收尾与目标等补充行。
            // 启动步骤已在会话行下方的进度行显示（updateCaptureStartPresentation）时，不再重复首行“正在启动监控 · 第 k/9 步…”，
            // 只保留目标与收尾等补充行。
            const bool stepsShown = starting && apiSessionActive() && m_screen == OverviewScreen::Monitoring &&
                m_apiCapture->startupProgress().total > 0; // 启动进度行此刻是否显示。
            if (stepsShown)
            {
                status = status.section(u'\n', 1);
            }
            if (!status.isEmpty())
            {
                lines << status;
            }
            if (!hint.isEmpty())
            {
                lines << hint;
            }
            m_emptyText->setText(lines.join(u'\n'));
            m_emptyPrimary->hide();
            m_emptySecondary->hide();
            return;
        }
        m_emptyPrimary->show();
        const bool hasProject = !m_projectManifest.isEmpty(); // 是否已打开项目。
        if (!m_lastPath.isEmpty())
        {
            // 读过但失败：原因见上方状态区，这里给出恢复入口。
            m_emptyTitle->setText(sourceText(QStringLiteral("没有读取到采样")));
            m_emptyText->setText(sourceText(QStringLiteral("原因见上方的读取状态；可以重新读取，或回到项目页重新选择采样。")));
            m_emptyPrimary->setText(sourceText(QStringLiteral("重新读取")));
            m_emptyPrimary->setEnabled(m_retry->isEnabled());
            m_emptySecondary->setText(sourceText(QStringLiteral("查看采样")));
            m_emptySecondary->setVisible(hasProject && bool(requestShowSamples));
        }
        // 以下两支只在开始表单被“添加目标”弹窗借走的短暂时刻可见；平时没有结果时显示的是开始表单屏。
        else if (hasProject)
        {
            m_emptyTitle->setText(sourceText(QStringLiteral("还没有打开采样")));
            m_emptyText->setText(sourceText(QStringLiteral("开始监控会生成新的采样；也可以到项目页打开以前的采样。")));
            m_emptyPrimary->setText(sourceText(QStringLiteral("开始监控")));
            m_emptyPrimary->setEnabled(true);
            m_emptySecondary->setText(sourceText(QStringLiteral("查看采样")));
            m_emptySecondary->setVisible(bool(requestShowSamples));
        }
        else
        {
            m_emptyTitle->setText(sourceText(QStringLiteral("还没有打开项目")));
            m_emptyText->setText(requestCreateProject
                ? sourceText(QStringLiteral("监控结果保存在项目里。先新建或打开一个项目，再开始监控。"))
                : sourceText(QStringLiteral("没有打开项目时也可以开始监控，但结果只显示、不保存。")));
            m_emptyPrimary->setText(requestCreateProject ? sourceText(QStringLiteral("新建项目"))
                : sourceText(QStringLiteral("开始监控")));
            m_emptyPrimary->setEnabled(true);
            m_emptySecondary->setText(sourceText(QStringLiteral("打开项目")));
            m_emptySecondary->setVisible(bool(requestOpenProject));
        }
        m_emptyPrimary->setToolTip(m_emptyPrimary->text());
        m_emptySecondary->setToolTip(m_emptySecondary->text());
    }

    // 显示或隐藏浮动调试工具条；只由用户操作触发，会话开始时不自动弹出。
    // 入参 visible：目标状态。页面不可见时只记住意图，回到本页再显示。
    void OfflineSegmentOverview::setDebugToolbarVisible(bool visible)
    {
        if (visible)
        {
            if (!m_actionWindow || !m_actionWindow->isVisible())
            {
                toggleActionToolbar(); // 首次创建工具窗并借入调试动作带。
            }
        }
        else if (m_actionWindow && m_actionWindow->isVisible())
        {
            m_actionWindow->hide(); // 只隐藏，不结束任何会话。
        }
        if (m_debugToolbarToggle && m_debugToolbarToggle->isChecked() != visible)
        {
            const QSignalBlocker guard(m_debugToolbarToggle); // 只同步按钮状态。
            m_debugToolbarToggle->setChecked(visible);
        }
        updateSessionBar();
    }

    // 快捷键入口：显示调试工具条，激活它并把焦点放到第一个可用按钮，方便键盘操作。
    void OfflineSegmentOverview::focusDebugToolbar()
    {
        setDebugToolbarVisible(true);
        if (!m_actionWindow || !m_actionWindow->isVisible())
        {
            return;
        }
        m_actionWindow->raise();
        m_actionWindow->activateWindow();
        auto* strip = m_actionStrip ? m_actionStrip->layout() : nullptr; // 浮出后的动作带布局，顺序即视觉顺序。
        if (!strip)
        {
            return;
        }
        for (int index = 0; index < strip->count(); ++index)
        {
            auto* button = qobject_cast<QAbstractButton*>(strip->itemAt(index)->widget()); // 当前动作按钮。
            if (button && button->isVisible() && button->isEnabled())
            {
                button->setFocus(Qt::ShortcutFocusReason);
                break;
            }
        }
    }

    // 打开会话详情窗口：复用被动 API 采集控制器的“会话详情”（状态、来源、目标与规则命中）；只读，不执行控制。
    void OfflineSegmentOverview::showSessionDetails()
    {
        if (m_apiCapture && m_apiCapture->hasSessionDetails())
        {
            m_apiCapture->showSessionDetails(this); // 已打开时由控制器置前，不重复创建窗口。
        }
    }

    // 列出当前采样中由本次监控接管的进程，返回“名称 (PID n)”；suspended 返回其中已挂起的数量。
    // 只遍历已发布快照里的进程资料，并用原控制器核对归属，不查询现场。
    QStringList OfflineSegmentOverview::captureMemberLabels(int* suspended) const
    {
        if (suspended)
        {
            *suspended = 0;
        }
        QStringList labels; // 目标进程显示名。
        if (!m_apiCapture || !m_snapshot)
        {
            return labels;
        }
        for (const auto& [instance, entry] : m_snapshot->processImages)
        {
            const auto pid = instance.first; // 进程 PID。
            const auto creation = instance.second; // 与 PID 成对的启动时间。
            if (!m_apiCapture->captureOwnsTarget(pid, creation))
            {
                continue; // 只列出本次监控接管的进程。
            }
            const auto name = entry.image && !entry.image->name.empty()
                ? QString::fromStdString(entry.image->name) : QString(); // 已采映像名。
            labels << (name.isEmpty() ? QStringLiteral("PID %1").arg(pid) : QStringLiteral("%1 (PID %2)").arg(name).arg(pid));
            if (suspended)
            {
                const auto member = m_apiCapture->transferMember(pid, creation); // 原控制器发布的成员状态。
                if (member && member->member.active && !member->member.pausePending &&
                    (member->member.globalPauseRequested || member->member.memberPauseRequested))
                {
                    ++*suspended;
                }
            }
        }
        return labels;
    }

    // 高危会话动作的统一确认：写明作用于哪些进程、会发生什么、怎么恢复；默认按钮落在“取消”。
    bool OfflineSegmentOverview::confirmSessionAction(const QString& action, const QString& headline, const QString& risk)
    {
        const auto members = captureMemberLabels(); // 作用对象清单。
        constexpr qsizetype kShown = 8; // 确认框正文最多列出的进程数，其余放进详细信息。
        QStringList lines = members.mid(0, kShown);
        if (members.size() > kShown)
        {
            lines << sourceText(QStringLiteral("…共 %1 个进程")).arg(members.size());
        }
        ks::ui::DestructiveConfirmRequest request; // 共享确认框的全部文字。
        request.windowTitle = action;
        request.headline = headline;
        request.actionTitle = action;
        request.targetDescription = members.isEmpty()
            ? sourceText(QStringLiteral("作用于当前监控中的全部目标进程。"))
            : sourceText(QStringLiteral("作用于：\n%1")).arg(lines.join(u'\n'));
        request.riskDescription = risk;
        if (members.size() > kShown)
        {
            request.detailedText = members.join(u'\n');
        }
        return ks::ui::confirmDestructiveAction(this, request);
    }
}
