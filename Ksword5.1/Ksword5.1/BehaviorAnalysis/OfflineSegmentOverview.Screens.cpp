#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisStartPanel.h"
#include "BehaviorReportExport.h"
#include "DataWriteWatchPage.h"
#include "LiveEtwCapture.h"
#include "PassiveApiCapturePane.h"
#include "ProcessGroupPage.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ThemeAccentIcon.h"

#include <QBoxLayout>
#include <QDialog>
#include <QLabel>
#include <QList>
#include <QMetaObject>
#include <QPair>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <algorithm>
#include <initializer_list>
#include <utility>

// ============================================================
// OfflineSegmentOverview.Screens.cpp
// 作用：“监控与事件”页按使用阶段分三屏，只调整控件的显示时机和位置，不改变任何业务路径：
// 1) 开始表单屏（Setup）：整页是开始表单；顶部工具行与会话按钮全部收起，
//    只在有可返回的结果时留一个“返回结果”；
// 2) 运行屏（Monitoring）：实时事件区与添加目标、暂停全部、继续全部、结束监控、恢复实时、
//    关系图、会话详情、调试工具条；开始表单收起（“添加目标”时借同一面板弹窗打开）；
// 3) 结果屏（Results）：本次采样的事件、详情、关系图，加“导出报告”和“新的监控”。
// 判定是 ToolbarCapabilities 的纯函数 EvaluateOverviewScreen；本文件收集状态量并应用显隐。
// 运行屏的启动阶段在会话行下方显示分步骤启动进度（updateCaptureStartPresentation），就绪后收起。
// 调用方式：updateLiveControls 末尾调 applyScreen（所有状态变化都经过那里）；
//          createSessionBar 调 createScreenActions 创建两个新按钮；
//          启动步骤变化时 PassiveApiCapturePane::startupProgressChanged 直接调 updateCaptureStartPresentation。
// ============================================================

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        constexpr char kReportProgressSlot[] = "behavior_report_export"; // 导出报告进度行的槽位标识。
        constexpr char kCaptureStartProgressSlot[] = "behavior_capture_start"; // 运行屏启动进度行的槽位标识。

        // CaptureStartRunOwner 作用：启动进度行本轮使用的所有者标签；同一次启动内换步骤不重置已等待秒数。
        QString CaptureStartRunOwner()
        {
            return QStringLiteral("behavior_capture_start");
        }
    }

    // 运行屏的启动进度行：API 监控已受理、尚未就绪时，在会话行下方显示“第 k/9 步：阶段”、进度条、已等待秒数与取消；
    // 就绪、出错、开始停止或离开运行屏时收起。步骤与开始表单里的进度行同一来源（PassiveApiCapturePane::startupProgress），
    // 取消也走同一入口（cancelStartup）。只改显示，不发起启动或停止。
    void OfflineSegmentOverview::updateCaptureStartPresentation()
    {
        if (!m_sessionBar || !m_apiCapture)
        {
            return; // 构造期间会话行尚未创建。
        }
        const auto progress = m_apiCapture->startupProgress(); // 当前启动步骤；total 为 0 表示不在启动阶段。
        const bool starting = m_screen == OverviewScreen::Monitoring && progress.total > 0; // 是否显示进度行。
        if (!starting)
        {
            // 没有在启动（或不在运行屏）：本轮进度行收起；行从未创建过时什么都不做。
            if (auto* strip = ks::ui::FindInlineProgressSlot(this, kCaptureStartProgressSlot))
            {
                ks::ui::FinishInlineProgressOwner(strip, CaptureStartRunOwner());
            }
            return;
        }
        auto* rootLayout = qobject_cast<QBoxLayout*>(layout()); // 页根纵向布局，进度行插在会话行下方。
        auto* strip = ks::ui::EnsureInlineProgressSlot(this, rootLayout, m_sessionBar, kCaptureStartProgressSlot);
        if (!strip)
        {
            return;
        }
        const auto stage = sourceText(QStringLiteral("第 %1/%2 步：%3"))
            .arg(progress.step).arg(progress.total).arg(progress.stage); // 与开始表单进度行同一写法。
        if (!strip->isActive() || ks::ui::InlineProgressRunOwner(strip) != CaptureStartRunOwner())
        {
            // 新一轮启动：立即显示（与开始表单一致），总量为步骤数，可取消。
            strip->setShowDelay(0);
            ks::ui::BeginInlineProgressRun(strip, CaptureStartRunOwner(), stage, progress.total);
            const QPointer<OfflineSegmentOverview> alive(this); // 取消回调只在页面仍存活时生效。
            strip->setCancelHandler([alive]()
            {
                if (alive && alive->m_apiCapture)
                {
                    alive->m_apiCapture->cancelStartup(); // 请求原会话停止并撤销已做的准备。
                }
            });
            strip->setCancelToolTip(sourceText(QStringLiteral("停止这次启动，已做的准备会被撤销。")));
        }
        strip->setStage(stage);
        strip->setProgress(progress.step, progress.total);
    }

    // 创建“返回结果”和“导出报告”两个按钮（先挂在会话行上，由 createSessionBar 统一排列），并接上点击与导出器通知。
    // 入参 bar：会话行控件，两个按钮的父对象。
    void OfflineSegmentOverview::createScreenActions(QWidget* bar)
    {
        // “返回结果”：开始表单屏里回到刚才查看的结果，表单草稿原样保留。
        m_returnToResults = new QPushButton(sourceText(QStringLiteral("返回结果")), bar);
        m_returnToResults->setObjectName(QStringLiteral("aa_overview_return_results"));
        ks::ui::SetThemeButtonIcon(m_returnToResults, QIcon(QStringLiteral(":/Icon/file_nav_back.svg")));
        m_returnToResults->hide();

        // “导出报告”：结果屏的主动作，强调色实底，图标沿用现有导出图标。
        m_exportReport = new QPushButton(sourceText(QStringLiteral("导出报告")), bar);
        m_exportReport->setObjectName(QStringLiteral("aa_overview_export_report"));
        ks::ui::ApplyFlatButtonTheme(m_exportReport, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        ks::ui::SetThemeButtonIcon(m_exportReport, QIcon(QStringLiteral(":/Icon/log_export.svg")));
        m_exportReport->hide();

        // 返回结果：取消“新的监控”开关，开关的原有槽函数负责刷新并切回结果屏。
        connect(m_returnToResults, &QPushButton::clicked, this, [this]()
        {
            if (m_apiCaptureToggle && m_apiCaptureToggle->isChecked())
            {
                m_apiCaptureToggle->setChecked(false);
            }
        });
        connect(m_exportReport, &QPushButton::clicked, this, &OfflineSegmentOverview::exportReport);

        // 导出开始或结束时刷新按钮；导出器是项目页、监控页、规则命中页共用的唯一实例。
        auto* exporter = report::BehaviorReportExporter::shared(); // 首次调用时创建，由 qApp 拥有。
        connect(exporter, &report::BehaviorReportExporter::busyChanged, this, [this]()
        {
            updateReportAction();
        });

        // 启动步骤变化时刷新运行屏的启动进度行；控制器在构造函数前段（createApiCaptureControls）已创建。
        if (m_apiCapture)
        {
            m_apiCapture->startupProgressChanged = [this]()
            {
                updateCaptureStartPresentation();
            };
        }
    }

    // 只读成员：API 监控（准备目标、运行、停止、收尾待重试）或“仅 ETW”监控（运行、停止、收尾待重试）。
    bool OfflineSegmentOverview::captureSessionActive() const
    {
        return apiSessionActive() || m_liveBusy || m_liveStopping || m_liveRecovery;
    }

    // 只读成员：API 控制器忙碌、正在准备目标，或上次监控的收尾仍等待用户点“重试收尾”。
    // 收尾待重试仍留在运行屏：会话行下方的收尾说明区列出没完成的项，“结束监控”按钮换成“重试收尾”。
    bool OfflineSegmentOverview::apiSessionActive() const
    {
        if (!m_apiCapture)
        {
            return false;
        }
        return m_apiCapture->busy() || m_apiCapture->targetPreparationPending() ||
            m_apiCapture->currentReceipt().captureRecoveryPending;
    }

    // 运行屏里还没有当前监控的事件可显示：没有任何结果，或页面仍停在开始监控之前的旧结果上。
    // 正在读取时返回 false，让证据页显示读取进度。
    bool OfflineSegmentOverview::captureViewPending() const
    {
        if (!captureSessionActive() || m_reading)
        {
            return false;
        }
        if (!m_snapshot)
        {
            return true;
        }
        if (apiSessionActive())
        {
            // 新开始的 API 监控在第一批记录打开前，不拿开始前的旧结果冒充本次监控；
            // 用户主动打开别的采样时 m_openStartedSample 已清除，照常显示那份结果。
            return m_openStartedSample;
        }
        // 仅 ETW：允许实时预览期间，已读取的归档结果不属于本次监控。
        return m_livePreviewEnabled && !m_snapshot->live;
    }

    // 当前监控的一行状态，供运行屏空态正文使用；没有内容时返回空串。
    QString OfflineSegmentOverview::captureSessionStatus() const
    {
        if (apiSessionActive())
        {
            // 只在准备目标、启动还没被受理时，控制器摘要仍是上一次监控的结果，这时不显示，避免误读。
            const bool preparingOnly = !m_apiCapture->busy() && !m_apiCapture->currentReceipt().captureRecoveryPending;
            return preparingOnly ? QString() : m_apiCapture->summary();
        }
        return m_liveFeedback;
    }

    // 断点调试（原生步进）仍持有目标，或进程集合有可用动作时，浮动调试工具条在非运行屏也保留入口。
    bool OfflineSegmentOverview::debugToolbarRelevant() const
    {
        if (m_nativeWatch && m_nativeWatch->state.active)
        {
            return true;
        }
        if (m_processGroupToolbar)
        {
            const auto& enabled = m_processGroupToolbar->state.enabled; // 集合页回投的各动作资格。
            return std::any_of(enabled.cbegin(), enabled.cend(), [](bool value) { return value; });
        }
        return false;
    }

    // 显示的结果与 API 控制器当前或最近一次回执是同一个项目采样时返回 true。
    bool OfflineSegmentOverview::resultIsLatestCapture() const
    {
        if (!m_snapshot || !m_apiCapture || !m_apiCapture->hasSessionDetails() || m_snapshot->sampleId.isEmpty())
        {
            return false;
        }
        // 两份回执都要看：current 是本轮请求，archive 是最近一次已归档结果。
        for (const PassiveApiCaptureReceipt* receipt : {&m_apiCapture->currentReceipt(), &m_apiCapture->archiveReceipt()})
        {
            if (receipt->sample && receipt->sample->projectId == m_snapshot->projectId &&
                receipt->sample->sample.id == m_snapshot->sampleId)
            {
                return true;
            }
        }
        return false;
    }

    // 返回当前显示结果的项目采样身份：归档视图核对已发布身份与快照段头一致；
    // “仅 ETW”刚结束仍在看实时窗口时，取该会话已登记到项目的采样。其余情况返回空。
    std::optional<SampleRequest> OfflineSegmentOverview::reportSample() const
    {
        if (!m_snapshot || m_snapshot->sampleId.isEmpty())
        {
            return std::nullopt;
        }
        if (!m_snapshot->live)
        {
            // 与网络记录导出相同的核对：目录身份必须和快照段头的项目、采样、描述散列逐项一致。
            const bool matches = m_activeArchiveSample &&
                m_snapshot->projectId == m_activeArchiveSample->projectId &&
                m_snapshot->sampleId == m_activeArchiveSample->sample.id &&
                m_snapshot->sampleDescriptionHash == m_activeArchiveSample->sample.descriptionHash;
            return matches ? m_activeArchiveSample : std::nullopt;
        }
        if (m_live)
        {
            const auto registered = m_live->registeredSample(); // 实时会话真正写进项目目录的采样行。
            if (registered && registered->projectId == m_snapshot->projectId &&
                registered->sample.id == m_snapshot->sampleId)
            {
                return registered;
            }
        }
        return std::nullopt;
    }

    // 刷新“导出报告”：先写阻塞原因（读取中、没有结果、不在项目里、导出器忙碌），都没有时可用。
    void OfflineSegmentOverview::updateReportAction()
    {
        if (!m_exportReport)
        {
            return;
        }
        auto* exporter = report::BehaviorReportExporter::shared(); // 三个入口共用的导出器。
        QString reason; // 不可用原因；空串表示可用。
        if (m_reading)
        {
            reason = sourceText(QStringLiteral("正在读取采样，完成后再试。"));
        }
        else if (!m_snapshot)
        {
            reason = sourceText(QStringLiteral("先打开一个采样，才能导出报告。"));
        }
        else if (!reportSample())
        {
            reason = sourceText(QStringLiteral("这份结果不在项目里，无法导出报告。请从项目页打开采样后再试。"));
        }
        else
        {
            reason = exporter->disabledReason();
            if (reason.isEmpty() && exporter->busy())
            {
                reason = sourceText(QStringLiteral("正在导出报告，完成后再试。"));
            }
        }
        m_exportReport->setText(sourceText(QStringLiteral("导出报告")));
        m_exportReport->setAccessibleName(m_exportReport->text());
        m_exportReport->setEnabled(reason.isEmpty());
        m_exportReport->setToolTip(reason.isEmpty()
            ? sourceText(QStringLiteral("把这次采样的概要、进程和规则命中整理成报告文件。"))
            : reason);
    }

    // 点击“导出报告”：重新核对资格，冻结采样身份和项目标题后交给导出器；保存框与后台任务由导出器负责。
    void OfflineSegmentOverview::exportReport()
    {
        updateReportAction();
        const auto sample = reportSample(); // 点击时冻结，后续切换结果不改变本次请求。
        if (!m_exportReport || !m_exportReport->isEnabled() || !sample)
        {
            return;
        }
        report::ReportRequest request; // 只含值的导出请求，其余选项用接口默认值。
        request.sample = *sample;
        request.projectTitle = sample->projectId == m_projectId ? m_projectTitle : QString(); // 只填写同一项目的标题。
        // 进度行放在会话行下方，三屏切换时仍可见；首次导出时创建，之后复用同一槽位。
        auto* rootLayout = qobject_cast<QBoxLayout*>(layout()); // 页根的纵向布局。
        auto* strip = ks::ui::EnsureInlineProgressSlot(this, rootLayout, m_sessionBar, kReportProgressSlot);
        const QPointer<OfflineSegmentOverview> alive(this); // 保存框会运行嵌套消息循环，返回后先核对页面仍在。
        // 返回值表示是否受理（用户取消保存框时为 false）；两种情况都只需刷新按钮，导出开始后还会收到 busyChanged。
        static_cast<void>(report::BehaviorReportExporter::shared()->exportSample(this, request, strip));
        if (alive)
        {
            updateReportAction();
        }
    }

    // 收集同一时刻的状态量并判定当前屏。
    OverviewScreen OfflineSegmentOverview::currentScreen() const
    {
        OverviewScreenState state; // 判定输入，全部来自已发布的内存状态。
        state.captureActive = captureSessionActive();
        state.setupRequested = m_apiCaptureToggle && m_apiCaptureToggle->isChecked();
        state.hasResult = bool(m_snapshot);
        state.readActivity = m_reading || !m_lastPath.isEmpty();
        return EvaluateOverviewScreen(state);
    }

    // 会话行只保留要显示的按钮：FlowLayout 会给隐藏项也留出间距，这里把隐藏按钮移出布局（仍归会话行所有）。
    // 入参 visible：按显示顺序排列的可见按钮；与当前布局一致时不做任何改动。
    void OfflineSegmentOverview::syncSessionRow(const QList<QWidget*>& visible)
    {
        // 会话行的布局由 createSessionBar 创建为 FlowLayout（该类没有 Q_OBJECT，不能用 qobject_cast）。
        auto* row = m_sessionBar ? static_cast<ks::ui::FlowLayout*>(m_sessionBar->layout()) : nullptr;
        if (!row)
        {
            return;
        }
        // 读出布局里现有的受管按钮顺序；挂起状态标签始终留在行尾，不参与比较。
        QList<QWidget*> current; // 布局里当前的受管按钮。
        for (int index = 0; index < row->count(); ++index)
        {
            QWidget* widget = row->itemAt(index)->widget(); // 当前布局项的控件。
            if (widget && m_sessionRowManaged.contains(widget))
            {
                current.append(widget);
            }
        }
        if (current == visible)
        {
            return;
        }
        // 全部移出后按顺序插回可见按钮；移出不改变控件的显隐、连接和对象名。
        for (QWidget* widget : std::as_const(m_sessionRowManaged))
        {
            row->removeWidget(widget);
        }
        for (int index = 0; index < visible.size(); ++index)
        {
            row->insertWidget(index, visible.at(index));
        }
    }

    // 应用当前屏：决定正文页、顶部工具行、会话行按钮的显隐，并处理进入/离开运行屏的收尾。
    // 只改显示，不取消读取、不停止采集、不清空开始表单草稿。
    void OfflineSegmentOverview::applyScreen()
    {
        if (m_applyingScreen || !m_header || !m_sessionBar || !m_captureContent || !m_startPanel || !m_apiCapture ||
            !m_apiCaptureToggle || !m_returnToResults || !m_exportReport)
        {
            return; // 构造期间控件尚未齐全，或正在应用中。
        }
        m_applyingScreen = true;
        const OverviewScreen previous = m_screen; // 上一次应用的屏，用于识别进入/离开运行屏。
        const bool firstApply = !m_screenApplied; // 首次应用不做离开运行屏的收尾。
        OverviewScreen target = currentScreen(); // 本次要显示的屏。

        // 1) 运行屏：开始表单收起。只复位开关状态，不触发它的槽（不抢焦点、不重读）。
        if (target == OverviewScreen::Monitoring)
        {
            if (m_apiCaptureToggle->isChecked())
            {
                const QSignalBlocker guard(m_apiCaptureToggle);
                m_apiCaptureToggle->setChecked(false);
            }
            if (firstApply || previous != OverviewScreen::Monitoring)
            {
                m_monitoringEntryRevision = m_snapshotRevision; // 记下进入时的结果版本。
            }
        }
        else if (!firstApply && previous == OverviewScreen::Monitoring && target == OverviewScreen::Results)
        {
            // 2) 刚离开运行屏：这次监控没有产生结果（启动失败、没有记录）时回到开始表单，
            //    原因写在表单的状态行；有新结果、正在读取，或已保存的第一批记录即将打开时留在结果屏。
            const bool firstSegmentComing = m_pendingStartedSample.has_value() &&
                m_apiCapture->currentReceipt().segment != 0; // 监控结束时已有保存的段，随后由待打开请求读入。
            const bool etwRowsComing = m_live && m_liveHasRows && m_livePreviewEnabled; // “仅 ETW”有记录，最后一批预览可能稍后提交。
            const bool produced = m_snapshotRevision != m_monitoringEntryRevision || m_reading ||
                firstSegmentComing || etwRowsComing;
            if (!produced)
            {
                const QSignalBlocker guard(m_apiCaptureToggle);
                m_apiCaptureToggle->setChecked(true);
                target = OverviewScreen::Setup;
            }
        }
        m_screen = target;
        m_screenApplied = true;
        if (!firstApply && previous != target)
        {
            m_endActionFeedback.clear(); // 换屏后上一条“结束监控”点击原因不再适用。
        }
        const bool setup = target == OverviewScreen::Setup; // 开始表单屏。
        const bool monitoring = target == OverviewScreen::Monitoring; // 运行屏。
        const bool results = target == OverviewScreen::Results; // 结果屏。

        // 3) 离开运行屏的收尾：“添加目标”弹窗只属于运行屏，排队关闭让面板回到页面（草稿保留）；
        //    没有断点调试或进程集合在用时收起浮动调试工具条（只隐藏，不结束任何会话）。
        if (!monitoring && (firstApply || previous == OverviewScreen::Monitoring))
        {
            if (m_startPanelWindow)
            {
                QMetaObject::invokeMethod(this, [this]()
                {
                    if (m_startPanelWindow && m_screen != OverviewScreen::Monitoring)
                    {
                        m_startPanelWindow->reject(); // finished 槽把面板归还页面并重新应用屏。
                    }
                }, Qt::QueuedConnection);
            }
            if (!debugToolbarRelevant() && m_debugToolbarToggle && m_debugToolbarToggle->isChecked())
            {
                setDebugToolbarVisible(false);
            }
        }

        // 4) 正文：开始表单屏显示开始面板（被“添加目标”弹窗借走时暂显示证据页）；其余两屏显示证据页。
        QWidget* evidencePage = m_captureContent->widget(0); // 构造时第一个加入的证据页。
        const bool panelHome = !m_startPanelWindow && m_captureContent->indexOf(m_startPanel) >= 0; // 面板在页面里。
        QWidget* page = setup && panelHome ? static_cast<QWidget*>(m_startPanel) : evidencePage; // 本屏正文。
        if (page && m_captureContent->currentWidget() != page)
        {
            m_captureContent->setCurrentWidget(page);
        }
        // 顶部归档与筛选工具行只服务事件浏览，开始表单屏整行收起。
        m_header->setVisible(!setup);

        // 5) 会话行：每个按钮只在所属的屏出现，可用/灰显仍由原有资格函数决定。
        const bool pending = captureViewPending(); // 运行屏里还没有本次监控的事件。
        const bool apiSession = apiSessionActive(); // 暂停/继续/添加目标只属于 API 监控。
        // API 监控正在结束或收尾待重试时，添加目标、暂停、继续都用不上，只留“结束监控/重试收尾”与会话详情。
        const bool apiEnding = apiSession && m_apiCapture->endPhase() != CaptureEndPhase::None;
        const bool returnable = bool(m_snapshot) || m_reading || !m_lastPath.isEmpty(); // 有可返回的结果屏。
        const bool showReturn = setup && returnable;
        const bool showExport = results;
        const bool showNewCapture = results;
        const bool showAddTarget = monitoring && apiSession && !apiEnding;
        const bool showPause = monitoring && apiSession && !apiEnding;
        const bool showContinue = monitoring && apiSession && !apiEnding;
        const bool showEnd = monitoring;
        const bool showFollow = monitoring && !pending;
        const bool showGraph = !setup && bool(m_snapshot) && !pending;
        const bool showDetails = (monitoring && apiSession) || (results && resultIsLatestCapture());
        const bool showDebug = monitoring || debugToolbarRelevant();
        // 按会话行的显示顺序列出（按钮, 是否显示）。
        const QList<QPair<QWidget*, bool>> plan{
            {m_returnToResults, showReturn}, {m_exportReport, showExport}, {m_apiCaptureToggle, showNewCapture},
            {m_addTarget, showAddTarget}, {m_pauseCapture, showPause}, {m_continueCapture, showContinue},
            {m_endCapture, showEnd}, {m_followLive, showFollow}, {m_fullscreenGraph, showGraph},
            {m_sessionDetails, showDetails}, {m_debugToolbarToggle, showDebug}};
        QList<QWidget*> visible; // 本屏要显示的按钮，按顺序。
        for (const auto& [widget, shown] : plan)
        {
            if (!widget)
            {
                continue;
            }
            widget->setVisible(shown);
            if (shown)
            {
                visible.append(widget);
            }
        }
        if (!monitoring && m_suspendedStatus)
        {
            m_suspendedStatus->hide(); // 挂起数量只在运行屏显示。
        }
        syncSessionRow(visible);
        const bool suspendedShown = m_suspendedStatus && !m_suspendedStatus->isHidden(); // 挂起状态是否显示。
        m_sessionBar->setVisible(!visible.isEmpty() || suspendedShown);

        // 6) 三屏专用按钮的文字与悬停说明（语言切换也经此刷新）。
        m_apiCaptureToggle->setText(sourceText(QStringLiteral("新的监控")));
        m_apiCaptureToggle->setAccessibleName(m_apiCaptureToggle->text());
        m_apiCaptureToggle->setToolTip(sourceText(QStringLiteral("回到开始表单，选择监控方式和目标后开始新的监控。")));
        m_returnToResults->setText(sourceText(QStringLiteral("返回结果")));
        m_returnToResults->setAccessibleName(m_returnToResults->text());
        m_returnToResults->setToolTip(sourceText(QStringLiteral("回到刚才查看的结果，开始表单里填写的内容会保留。")));
        updateReportAction();
        updateEmptyState(); // 运行屏的启动状态随监控进度更新，不只在读取发布时刷新。
        updateCaptureEndPresentation(); // 结束进度行与收尾说明随结束阶段和当前屏切换。
        updateCaptureStartPresentation(); // 启动进度行只在运行屏的启动阶段显示。
        m_applyingScreen = false;
    }
}
