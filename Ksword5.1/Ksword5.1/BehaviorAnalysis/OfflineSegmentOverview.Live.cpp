#include "OfflineSegmentOverview.h"
#include "LiveEtwCapture.h"
#include "PassiveApiCapturePane.h"
#include "BehaviorAnalysisStartPanel.h"
#include "ToolbarCapabilities.h"
#include "DataWriteWatchPage.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ResultTableHost.h"
#include "../UI/ThemeAccentIcon.h"
#include "../theme.h"

#include <QLineEdit>
#include <QDialog>
#include <QPushButton>
#include <QStackedWidget>
#include <QTableView>
#include <QTimer>
#include <limits>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;
namespace
{
    // 从原worker规范回执读取已发布附属流水位；仅用于通知重读，不授予记录核验资格。
    quint64 PublishedCompanionOrdinal(const QString& document, const char* expectedStream)
    {
        const auto parsed = Ksword::Evidence::ParseJson(document.toStdString()); // 现有小型来源回执。
        const auto* published = parsed.ok() ? parsed.value.find("published") : nullptr; // 尚无提交时为null。
        const auto* stream = published ? published->find("stream") : nullptr; // 明确区分网络和ETW目录。
        const auto* ordinal = published ? published->find("segmentOrdinal") : nullptr; // 无损字符串或整数。
        std::string name; // 回执声明的真实通道名。
        std::uint64_t value = 0; // 已发布段号，缺失时保持零。
        return stream && stream->tryGetString(name) && name == expectedStream && ordinal && ordinal->tryGetU64(value)
            ? value : 0;
    }

    // 将资格阶段转成当前语言的悬停说明。reason 来自工具条共用判定器。
    QString CaptureActionDisabledText(ToolbarDisabledReason reason)
    {
        switch (reason)
        {
        case ToolbarDisabledReason::CaptureAlreadyInProgress:
            return sourceText(QStringLiteral("已有监控会话在运行或启动中。"));
        case ToolbarDisabledReason::CaptureStopping:
            return sourceText(QStringLiteral("正在停止监控。"));
        case ToolbarDisabledReason::CaptureCleanupPending:
            return sourceText(QStringLiteral("请先完成上一次监控的清退。"));
        case ToolbarDisabledReason::ArchiveReadInProgress:
            return sourceText(QStringLiteral("正在读取归档。"));
        // 已在跟随和等待下一次发布都不需要用户重复启动跟随。
        case ToolbarDisabledReason::AlreadyFollowing:
            return sourceText(QStringLiteral("正在跟随实时记录。"));
        case ToolbarDisabledReason::FollowingAwaitingPreview:
            return sourceText(QStringLiteral("正在等待本次监控的实时记录。"));
        case ToolbarDisabledReason::PreviewUnavailable:
            return sourceText(QStringLiteral("没有可显示的实时窗口。"));
        case ToolbarDisabledReason::CaptureUnavailable:
            return sourceText(QStringLiteral("当前无法启动监控。"));
        default:
            return sourceText(QStringLiteral("当前没有可停止的监控会话。"));
        }
    }

    // 将归档收尾与活动会话状态分开报告；分段回读不代表已发布双流检查点。
    QString ArchiveText(bool hasProject, const LiveArchiveStatus& archive)
    {
        if (!hasProject)
        {
            return sourceText(QStringLiteral("未归档"));
        }
        if (!archive.error.isEmpty())
        {
            return sourceText(QStringLiteral("归档失败，已核验 %1 段：%2")).arg(archive.verifiedSegments).arg(archive.error);
        }
        return (archive.finished
            ? sourceText(QStringLiteral("归档已收尾 · 已核验 %1 个原始段 · 未归档记录 %2 条"))
            : sourceText(QStringLiteral("归档中 · 已核验 %1 个原始段 · 队列丢失 %2 条")))
            .arg(archive.verifiedSegments).arg(archive.dropped);
    }
}

// 组装共享工具带和后台任务登记。显隐只影响实时投影，不改变原生所有权。
void OfflineSegmentOverview::createLiveControls(ks::ui::FlowLayout* parameters, ks::ui::FlowLayout* actions)
{
    // 采样参数保持在工作台，浮窗只承载操作按钮。
    auto* inputBand = parameters->parentWidget(); // 参数输入随总览布局换行。
    auto* actionBand = actions->parentWidget(); // 浮出时保留原按钮的身份与连接。
    m_pidInput = new QLineEdit(inputBand);
    m_pidInput->setObjectName(QStringLiteral("behavior_analysis_target_pid"));
    m_pidInput->setMaxLength(10);
    m_pidInput->setMaximumWidth(132);
    m_providerInput = new QLineEdit(inputBand);
    m_providerInput->setObjectName(QStringLiteral("behavior_analysis_etw_provider"));
    m_providerInput->setMaxLength(38);
    m_startLive = new QPushButton(actionBand);
    m_startLive->setObjectName(QStringLiteral("behavior_analysis_start"));
    m_stopLive = new QPushButton(actionBand);
    m_stopLive->setObjectName(QStringLiteral("behavior_analysis_stop"));
    m_followLive = new QPushButton(actionBand);
    m_followLive->setObjectName(QStringLiteral("behavior_analysis_follow_live"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_followLive);
    ks::ui::SetThemeButtonIcon(m_followLive, QIcon(QStringLiteral(":/Icon/behavior_analysis_global_continue.svg"))); // 沿用现有恢复实时动作图标。
    m_captureArchive = new QPushButton(actionBand);
    m_captureArchive->setObjectName(QStringLiteral("behavior_analysis_open_capture_archive"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_captureArchive);
    ks::ui::SetThemeButtonIcon(m_captureArchive, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    m_breakpointPage = new QPushButton(actionBand);
    m_breakpointPage->setObjectName(QStringLiteral("behavior_analysis_open_breakpoints"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_breakpointPage);
    ks::ui::SetThemeButtonIcon(m_breakpointPage, QIcon(QStringLiteral(":/Icon/window_picker_target.svg")));
    ks::ui::ApplyFlatButtonTheme(m_startLive, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    ks::ui::SetThemeButtonIcon(m_startLive, QIcon(QStringLiteral(":/Icon/process_resume.svg")));
    ks::ui::SetThemeButtonIcon(m_stopLive, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
    KswordTheme::ApplyStandardIconButtonMetrics(m_startLive);
    KswordTheme::ApplyStandardIconButtonMetrics(m_stopLive);
    parameters->addWidget(m_pidInput);
    parameters->addExpandingWidget(m_providerInput, 185);
    actions->addWidget(m_startLive);
    actions->addWidget(m_stopLive);
    actions->addWidget(m_captureArchive);
    actions->addWidget(m_followLive);
    actions->addWidget(m_breakpointPage);

    // 实时会话由独立后台操作负责，轮询只在界面线程发布值化快照。
    m_liveOperation = new ks::ui::AsyncOperation(this);
    m_liveTimer = new QTimer(this);
    m_liveTimer->setInterval(250);
    ks::ui::BackgroundTaskRegistry::Policy policy; // 可调整展示间隔，采集本身独立运行。
    policy.canPause = false;
    policy.restriction = sourceText(QStringLiteral("仅调整总览刷新间隔，不影响采集与归档。"));
    policy.eligible = [this]() { return m_liveBusy; };
    auto& registry = ks::ui::BackgroundTaskRegistry::instance(); // 两个登记项共用同一采集所有者。
    const auto id = QStringLiteral("monitor.behavior_analysis.etw_preview"); // 真实工作台仅有一个实例。
    const bool timerRegistered = registry.addTimer(id, sourceText(QStringLiteral("行为分析")),
        sourceText(QStringLiteral("监控")), m_liveTimer, std::move(policy));
    ks::ui::BackgroundTaskRegistry::External session; // 原生任务只提供实际运行状态。
    session.running = [this]() { return m_live && m_live->running(); };
    m_liveRegistered = timerRegistered && registry.addExternal(QStringLiteral("monitor.behavior_analysis.capture"),
        sourceText(QStringLiteral("进程活动分析")), sourceText(QStringLiteral("监控")), this, std::move(session),
        sourceText(QStringLiteral("请在行为分析总览停止采样。")));
    connect(m_liveTimer, &QTimer::timeout, this, [this]() { refreshLive(); });
    connect(m_startLive, &QPushButton::clicked, this, &OfflineSegmentOverview::focusScanTarget); // 正式开始统一进入五种起点。
    connect(m_stopLive, &QPushButton::clicked, this, &OfflineSegmentOverview::stopLive);
    connect(m_captureArchive, &QPushButton::clicked, this, &OfflineSegmentOverview::openCapturedArchive);
    connect(m_followLive, &QPushButton::clicked, this, &OfflineSegmentOverview::followLive);
    connect(m_breakpointPage, &QPushButton::clicked, this, [this]() {
        // 入口仅切换工作台页签，不应用表单草稿。
        if (toolbarCapabilities().openBreakpointDefinitions.enabled())
        {
            openBreakpointPage();
        }
    });
}

// 在可浮出的现有工具条增加明确的 API 入口。归档读写仍由原工作台和异步所有者负责。
void OfflineSegmentOverview::createApiCaptureControls(ks::ui::FlowLayout* actions)
{
    m_apiCaptureToggle = new QPushButton(actions->parentWidget());
    m_apiCaptureToggle->setObjectName(QStringLiteral("behavior_analysis_api_capture"));
    m_apiCaptureToggle->setCheckable(true);
    KswordTheme::ApplyStandardIconButtonMetrics(m_apiCaptureToggle);
    ks::ui::SetThemeButtonIcon(m_apiCaptureToggle, QIcon(QStringLiteral(":/Icon/process_start.svg"))); // 正式唯一启动页入口沿现有play图标。
    actions->addWidget(m_apiCaptureToggle);
    m_apiCapture = new PassiveApiCapturePane(this); // 只保留原采样控制器与配置所有者，不再把旧四来源巨页登记为导航正文。
    m_apiCapture->hide();
    m_startPanel = new BehaviorAnalysisStartPanel(m_captureContent); // 导航：行为分析→启动监控，复用ParameterWorkspace。
    m_startPanel->addCaptureOptions(m_apiCapture->takeLiveOptions(m_startPanel)); // 原配置控件仍由原采样页拥有业务。
    m_captureContent->addWidget(m_startPanel);
    m_startPanel->startRequested = [this](const AnalysisStartDraft& draft)
    {
        if (!m_apiCapture->busy())
        {
            m_pendingStartedSample.reset(); // 新请求不继承上一轮尚未发布首段的导航意图。
        }
        m_openStartedSample = !m_apiCapture->busy(); // 运行中添加不切走用户正在查看的历史记录。
        m_apiCapture->submitStartDraft(draft);
    };
    m_apiCapture->targetContextDisabledReason = [this]() -> QString
    {
        if (m_apiCapture->busy() && !apiSessionMatchesSelection())
        {
            return sourceText(QStringLiteral("当前显示的采样与活动会话不匹配，请返回当前活动采样后操作。"));
        }
        return {}; // 空闲时允许在当前项目开始新采样；活动追加必须属于正在查看的同一会话。
    };
    createApiSessionActions(actions);
    // 回执只通知当前工作台；查看归档走已有的样本身份核验和后台读取。
    m_apiCapture->registered = [this](const SampleRequest& sample) {
        if (m_openStartedSample)
        {
            m_pendingStartedSample = PendingCaptureSample{sample}; // 等真实首段发布，不在空目录上反复读回。
        }
        if (liveSampleRegistered)
        {
            liveSampleRegistered(sample.manifestPath, sample.projectId);
        }
    };
    m_apiCapture->openArchive = [this](const SampleRequest& sample) {
        if (openSampleArchive(sample) && activateOverview)
        {
            activateOverview();
        }
    };
    m_apiCapture->statusChanged = [this]() {
        updateLiveControls();
        openPendingStartedSample(); // 进度到达和读槽释放共用同一请求消费路径。
        followCommittedApiPrefix();
    };
    connect(m_apiCaptureToggle, &QPushButton::toggled, this, [this](bool api) {
        if (api && m_startPanelWindow)
        {
            m_startPanelWindow->show();
            m_startPanelWindow->raise();
        }
        else
        {
            m_captureContent->setCurrentWidget(api ? static_cast<QWidget*>(m_startPanel) : m_captureContent->widget(0));
        }
        m_pidInput->hide(); // 目标身份由正式起点选择器冻结，不在工具条重复手填。
        m_providerInput->hide(); // ETW订阅与规则由原筛选页及混采配置拥有。
        if (api && activateOverview)
        {
            activateOverview();
        }
        updateLiveControls();
        if (!api)
        {
            refreshLive();
            followCommittedApiPrefix();
        }
    });
}

// 首段状态可能先于历史读取结束；在进度通知或读槽释放后调用，不创建轮询或第二读取槽。
// 返回true只表示原归档读取已受理，不表示内容核验或采集完整。
bool OfflineSegmentOverview::openPendingStartedSample()
{
    if (!m_apiCapture || !m_pendingStartedSample)
    {
        return false;
    }
    const auto pending = *m_pendingStartedSample; // 采样和原占用者一起冻结，不跨通知借用页面当前owner。
    std::optional<PassiveApiCaptureReceipt> receipt; // 只接受原请求来源的已发布回执，不用最近归档补齐。
    if (pending.ownerPid && pending.ownerCreation)
    {
        receipt = m_apiCapture->captureOwnerReceipt(pending.ownerPid, pending.ownerCreation);
    }
    else
    {
        receipt = m_apiCapture->currentReceipt(); // 普通开始尚无目标实例时，仍使用原当前请求回执。
    }
    if (!receipt || (!m_apiCapture->busy() && !receipt->segment))
    {
        m_pendingStartedSample.reset(); // 首段未发布即结束时保留旧结果和原失败回执。
        m_openStartedSample = false;
        return false;
    }
    if (m_reading || !receipt->sample || !receipt->segment)
    {
        return false; // 保留原意图，等读槽释放或已有进度通知再消费，不读空目录。
    }
    const auto& sample = pending.sample; // 原开始或显式返回动作冻结的目标，不取当前目录选中行。
    if (receipt->sample->manifestPath != sample.manifestPath || receipt->sample->projectId != sample.projectId ||
        receipt->sample->sample.id != sample.sample.id ||
        receipt->sample->sample.descriptionHash != sample.sample.descriptionHash ||
        sample.manifestPath != m_projectManifest || sample.projectId != m_projectId)
    {
        return false; // 切换项目或换owner不授予原等待请求展示权。
    }
    m_pendingStartedSample.reset();
    m_openStartedSample = false;
    // 首段迟到与已发布时的显式返回走同一导航：恢复跟随并清除已应用范围，未应用草稿仍保留。
    // 仍由原单读档槽核验同次采样的API、ETW及网络，不启动采集或消费任何控制票据。
    return followApiSample(*receipt, pending.ownerPid, pending.ownerCreation);
}

// 只有用户已明确打开的同一采样可自动推进。进度只触发读取，后台仍核对每个段。
void OfflineSegmentOverview::followCommittedApiPrefix()
{
    if (!m_allowApiPrefixFollow || !m_followingLive || liveViewInteracting() || m_reading || m_livePreviewEnabled || !isVisible() ||
        !m_lastSampleRequest)
    {
        return;
    }
    // API采样面板是否展开只控制参数区显示；已打开的活动采样仍须追读新归档段。
    std::optional<PassiveApiCaptureReceipt> origin; // 显式返回时只接收原强实例的已发布水位。
    if (m_apiFollowOrigin)
    {
        origin = m_apiCapture->captureOwnerReceipt(m_apiFollowOrigin->ownerPid, m_apiFollowOrigin->ownerCreation);
        if (!origin)
        {
            return; // 原owner已释放则保留已读归档，不借另一轮回执继续跟随。
        }
    }
    const auto& current = origin ? *origin : m_apiCapture->busy() ? m_apiCapture->currentReceipt()
        : m_apiCapture->archiveReceipt(); // 普通浏览维持原路径；显式返回始终优先原占用者。
    const auto& requested = *m_lastSampleRequest; // 用户打开时冻结的目录行。
    if (!current.sample || current.sample->manifestPath != requested.manifestPath ||
        current.sample->projectId != requested.projectId || current.sample->sample.id != requested.sample.id ||
        current.sample->sample.descriptionHash != requested.sample.descriptionHash ||
        requested.manifestPath != m_projectManifest)
    {
        return;
    }
    // API没有新包时，网络或ETW仍会独立封段；复用原通知和单个在途读任务。
    const auto networkOrdinal = PublishedCompanionOrdinal(current.networkTraffic, "raw-network"); // 网络自己的段号。
    const auto etwOrdinal = PublishedCompanionOrdinal(current.agentEtw, "raw-etw"); // 配套ETW自己的段号。
    const bool apiAdvanced = current.segment > m_apiPrefixAttempt && current.segment > m_latestVerifiedOrdinal;
    const bool networkAdvanced = networkOrdinal > m_networkPrefixAttempt &&
        (!m_latestNetwork || networkOrdinal > m_latestNetwork->lastOrdinal);
    const bool etwAdvanced = etwOrdinal > m_etwPrefixAttempt &&
        (!m_latestMixed || etwOrdinal > m_latestMixed->etwLastOrdinal);
    const bool filesAdvanced = current.fileArtifactCount > m_filePrefixAttempt; // 文件快照可晚于其API检查点发布。
    if (!apiAdvanced && !networkAdvanced && !etwAdvanced && !filesAdvanced)
    {
        return;
    }
    m_apiPrefixAttempt = current.segment;
    m_networkPrefixAttempt = networkOrdinal;
    m_etwPrefixAttempt = etwOrdinal;
    m_filePrefixAttempt = current.fileArtifactCount;
    const auto clue = m_lastClue; // 只沿用尚未定位、也未被用户改选的已冻结线索。
    openSegment(m_lastPath, requested, clue ? &*clue : nullptr, true);
}

// 只在确有 API 会话或当前查看其回执时显示 API 状态，否则使用原监控回执。
void OfflineSegmentOverview::publishSessionStatus()
{
    if (!sessionStatusChanged)
    {
        return;
    }
    const auto api = m_apiCapture && (m_apiCapture->busy() || m_apiCaptureToggle->isChecked())
        ? m_apiCapture->summary() : QString(); // 旧 API 结果不覆盖后续 ETW 回执。
    sessionStatusChanged(api.isEmpty() ? m_liveFeedback : api);
}

// 从项目页转到现有采样草稿，复用 PID 控件的原访问和校验行为。
void OfflineSegmentOverview::focusScanTarget()
{
    m_apiCaptureToggle->setChecked(true); // 新建扫描与已有采样均定位原API采样入口。
    if (m_startPanelWindow)
    {
        m_startPanelWindow->show();
        m_startPanelWindow->raise();
    }
    else
    {
        m_captureContent->setCurrentWidget(m_startPanel); // 显式打开五种起点草稿，保持上次模式和参数。
    }
}

// 显式启动常驻采集，冻结项目和过滤参数；开始失败仍保留上一份证据。
void OfflineSegmentOverview::startLive()
{
    if (m_apiCaptureToggle->isChecked() || m_apiCapture->busy() || !toolbarCapabilities().startCapture.enabled())
    {
        return;
    }
    // 读取草稿并冻结目标与 provider。错误会保留之前的结果和筛选。
    bool pidValid = false; // 十进制 32 位进程号。
    const auto pid = m_pidInput->text().toULongLong(&pidValid);
    const auto providerText = m_providerInput->text().trimmed(); // 留空时只采样目标活动。
    const QUuid provider(providerText); // 非空文本必须是有效 provider GUID。
    if (!pidValid || !pid || pid > (std::numeric_limits<quint32>::max)() || (!providerText.isEmpty() && provider.isNull()))
    {
        m_liveFeedback = sourceText(QStringLiteral("请输入有效的 PID。ETW Provider GUID 可以留空。"));
        updateText();
        return;
    }
    // 仅限制行为分析的手工入口。按解析后的 GUID 比较，大小写和大括号不影响结果。
    static const QUuid kSysmonEtwProvider(QStringLiteral("{5770385f-c22a-43e0-bf4c-06f5698ffbd9}")); // Sysmon 的 ETW 提供者身份。
    if (provider == kSysmonEtwProvider)
    {
        m_liveFeedback = sourceText(QStringLiteral("行为分析不支持 Sysmon ETW 提供者。"));
        updateText();
        return;
    }

    // 来源校验通过后才冻结草稿并创建后台会话。
    m_liveManifest = m_projectManifest;
    m_liveProjectId = m_projectId;
    m_announcedSample.clear();
    m_live = std::make_shared<LiveEtwCapture>(LiveArchiveProject{m_liveManifest, m_liveProjectId, m_projectRevision},
        static_cast<quint32>(pid), provider);
    m_liveBusy = true;
    m_liveStopping = false;
    m_liveHasRows = false;
    m_followingLive = true;
    m_livePreviewEnabled = true;
    m_liveFeedback = sourceText(QStringLiteral("正在启动监控与预设分析。"));
    m_liveTimer->start();
    const auto accepted = m_liveOperation->submit<std::shared_ptr<LiveEtwCapture>, LiveEtwReceipt>(m_live,
        [](const auto& capture, const ks::ui::AsyncOperationToken& token) { return capture->collect(token); },
        [this](const LiveEtwReceipt& result, quint64) { finishLive(result); return true; },
        [this](std::exception_ptr) { finishLive({false, true, sourceText(QStringLiteral("ETW 采样未能正常结束。"))}); });
    if (!accepted)
    {
        finishLive({false, false, sourceText(QStringLiteral("ETW 采样未能正常结束。"))});
    }
    updateText();
}

// 发给原始所有者停止意图；清退失败时重试原会话，绝不另开采样。
void OfflineSegmentOverview::stopLive()
{
    if (!toolbarCapabilities().stopCapture.enabled())
    {
        return;
    }
    // 请求收尾时原所有者仍负责排空。失败后的重试只能使用原会话。
    m_liveStopping = true;
    m_liveFeedback = sourceText(QStringLiteral("正在停止监控。"));
    if (m_liveRecovery && !m_liveBusy)
    {
        m_liveBusy = true;
        const auto accepted = m_liveOperation->submit<std::shared_ptr<LiveEtwCapture>, LiveEtwReceipt>(m_live,
            [](const auto& capture, const ks::ui::AsyncOperationToken&) { return capture->recover(); },
            [this](const LiveEtwReceipt& result, quint64) { finishLive(result); return true; },
            [this](std::exception_ptr) { finishLive({false, true, sourceText(QStringLiteral("ETW 采样未能正常结束。"))}); });
        if (!accepted)
        {
            finishLive({false, true, sourceText(QStringLiteral("ETW 采样未能正常结束。"))});
        }
    }
    else if (m_liveBusy)
    {
        m_live->requestStop();
    }
    updateText();
}

// 回读状态可跨 Tab，重建表与轴仅在页面可见且跟随时进行。
void OfflineSegmentOverview::refreshLive(bool final)
{
    if (!m_live)
    {
        return;
    }
    const auto registered = m_live->registeredSample(); // 只有真实磁盘登记才刷新项目目录。
    if (registered && registered->sample.id != m_announcedSample)
    {
        m_announcedSample = registered->sample.id;
        if (liveSampleRegistered)
        {
            liveSampleRegistered(m_liveManifest, m_liveProjectId);
        }
    }
    updateCapturedArchiveAction();
    // 有新结果才替换前次采样。即使表格不变也回读 ETW 独立状态。
    if (!m_liveStopping && !final && m_live->running())
    {
        const QString coverage = [this]() {
            switch (m_live->coverage())
            {
            case EtwCoverage::Disabled: return sourceText(QStringLiteral("ETW 未启用"));
            case EtwCoverage::Starting: return sourceText(QStringLiteral("ETW 启动中"));
            case EtwCoverage::Active: return sourceText(QStringLiteral("ETW 采集中"));
            case EtwCoverage::Unavailable: return sourceText(QStringLiteral("ETW 不可用"));
            }
            return QString();
        }();
        const auto feedback = sourceText(QStringLiteral("正在监控 · 进程活动分析 · %1 · %2"))
            .arg(coverage, ArchiveText(!m_liveManifest.isEmpty(), m_live->archiveStatus()));
        if (feedback != m_liveFeedback)
        {
            m_liveFeedback = feedback;
            publishSessionStatus();
        }
    }
    if (!m_livePreviewEnabled || m_reading || !isVisible() || m_apiCaptureToggle->isChecked() || !m_followingLive || liveViewInteracting())
    {
        return;
    }
    const bool live = m_snapshot && m_snapshot->live; // 当前可见来源。
    const auto next = m_live->preview(live ? m_snapshot->sampleId : QString(), live ? m_snapshot->liveRevision : 0,
        m_snapshot && !m_snapshot->rows.isEmpty());
    if (!next)
    {
        return;
    }
    // 菜单等操作锁住模型期间，按同一通道延迟提交最新快照。
    const auto owner = m_live; // 延迟回调只允许当前会话覆写当前模型。
    const auto readGeneration = m_read->generation(); // 其后用户发起的归档读取才拥有展示权。
    ks::ui::ResultTableHost::submitGroup(this, QStringLiteral("behavior_analysis_live"), {m_host},
        [this, owner, readGeneration, snapshot = *next]() {
            if (owner != m_live || !m_livePreviewEnabled || m_reading || readGeneration != m_read->generation() || !isVisible() ||
                m_apiCaptureToggle->isChecked() ||
                !m_followingLive || liveViewInteracting())
            {
                return;
            }
            if (m_snapshot && m_snapshot->live && m_snapshot->sampleId == snapshot.sampleId &&
                m_snapshot->liveRevision >= snapshot.liveRevision)
            {
                return;
            }
            setActiveSnapshot(snapshot);
            if (m_followingLive && m_table->model()->rowCount())
            {
                m_table->scrollToBottom();
            }
        });
}

// 采集终态与归档状态独立发布；当前暂停的时间轴不被收尾刷新重置。
void OfflineSegmentOverview::finishLive(const LiveEtwReceipt& result)
{
    // 先接收最终记录，再发布实际清退状态。未知损失保持空缺。
    refreshLive(true);
    m_liveTimer->stop();
    m_liveBusy = false;
    m_liveStopping = false;
    m_liveRecovery = result.recovery;
    m_liveHasRows = m_liveHasRows || result.hasRows;
    if (result.recovery)
    {
        m_liveFeedback = sourceText(QStringLiteral("ETW 采样清退未完成：%1")).arg(result.error);
    }
    else if (!result.error.isEmpty())
    {
        m_liveFeedback = sourceText(QStringLiteral("监控启动失败：%1")).arg(result.error);
    }
    else if (result.processError)
    {
        m_liveFeedback = sourceText(QStringLiteral("进程活动采样中断（Windows %1）· 已保留结果"))
            .arg(result.processError);
    }
    else
    {
        const auto loss = result.loss ? QString::number(*result.loss) : QStringLiteral("—"); // ETW 尚无统计时不填零。
        m_liveFeedback = sourceText(QStringLiteral("监控已停止 · ETW 丢失事件 %1 · 实时窗口移出旧记录 %2"))
            .arg(loss, QString::number(result.evicted));
        if (result.end == CaptureEnd::TargetExited)
        {
            m_liveFeedback += u' ' + sourceText(QStringLiteral("目标进程已退出。"));
        }
        if (!result.hasRows)
        {
            m_liveFeedback += u' ' + sourceText(QStringLiteral("本次未产生记录。"));
        }
    }
    if (!result.etwIssue.isEmpty() && !result.recovery)
    {
        m_liveFeedback += u' ' + sourceText(QStringLiteral("ETW 来源受限：%1")).arg(result.etwIssue);
    }
    if (result.error.isEmpty() || result.recovery)
    {
        m_liveFeedback += u' ' + ArchiveText(!m_liveManifest.isEmpty(), result.archive);
    }
    updateText();
}

// 原采集和断点返回共用明确回执导航；返回false时不清除范围或替换原结果。
bool OfflineSegmentOverview::followApiSample(const PassiveApiCaptureReceipt& api,
    std::uint32_t ownerPid, std::uint64_t ownerCreation)
{
    if (api.sample && (api.segment || m_apiCapture->busy()) && !m_reading &&
        api.sample->manifestPath == m_projectManifest && api.sample->projectId == m_projectId)
    {
        const auto sample = *api.sample; // 修改控件可能同步回投状态；在任何UI变化前冻结实际导航身份。
        if (!api.segment)
        {
            m_pendingStartedSample = PendingCaptureSample{sample, ownerPid, ownerCreation}; // 首段等待保留原占用者身份。
            m_openStartedSample = true;
            updateText(); // 仍显示原历史和实际启动状态，采集继续。
            return true;
        }
        // 显式恢复实时只清除已应用范围；正在编辑但尚未应用的时间草稿继续保留。
        if (m_start->text().trimmed() == (m_lower ? QString::number(*m_lower) : QString()) &&
            m_end->text().trimmed() == (m_upper ? QString::number(*m_upper) : QString()))
        {
            m_start->clear();
            m_end->clear();
        }
        m_lower.reset();
        m_upper.reset();
        m_invalidRange = false;
        m_livePreviewEnabled = false; // 当前正文切到API归档，旧ETW预览不再持有展示权。
        m_followingLive = true; // 恢复当前API采样的视图追读，不新建采集会话。
        if (ownerPid && ownerCreation)
        {
            m_apiFollowOrigin = PendingCaptureSample{sample, ownerPid, ownerCreation}; // 后续封段通知沿用本次返回来源。
        }
        else
        {
            m_apiFollowOrigin.reset(); // 普通恢复明确返回当前或最近采样，不继承此前的占用者。
        }
        const bool samePrefix = m_followReadSession && m_lastSampleRequest &&
            m_lastSampleRequest->manifestPath == sample.manifestPath && m_lastSampleRequest->projectId == sample.projectId &&
            m_lastSampleRequest->sample.id == sample.sample.id &&
            m_lastSampleRequest->sample.descriptionHash == sample.sample.descriptionHash;
        if (samePrefix)
        {
            m_allowApiPrefixFollow = true;
            m_pendingStartedSample.reset();
            m_openStartedSample = false;
            return openSegment(SampleRawSegmentPath(sample), sample, nullptr, true); // 恢复显示只追新增段，不冒充手动完整重读。
        }
        return openSampleArchive(sample);
    }
    return false;
}

// 恢复最近窗口时只清除已提交时间范围，不覆盖尚未提交的输入草稿。
void OfflineSegmentOverview::followLive()
{
    const auto& api = m_apiCapture->busy() ? m_apiCapture->currentReceipt()
        : m_apiCapture->archiveReceipt(); // 普通恢复仍允许返回最近已核验采样，断点返回明确指定原owner。
    if (followApiSample(api))
    {
        return;
    }
    if (m_apiCapture->busy())
    {
        return; // 当前API尚无可定位身份时，不把旧ETW窗口当作本次监控。
    }
    // 从归档返回时，保留归档结果，直至同一采样有可提交的实时快照。
    if (!toolbarCapabilities().followLive.enabled())
    {
        return;
    }
    m_apiCaptureToggle->setChecked(false); // 恢复的是原监控实时窗口，不更改 API 读端。
    m_livePreviewEnabled = true;
    m_followingLive = true;
    if (m_snapshot && m_snapshot->live)
    {
        if (m_start->text().trimmed() == (m_lower ? QString::number(*m_lower) : QString()) &&
            m_end->text().trimmed() == (m_upper ? QString::number(*m_upper) : QString()))
        {
            m_start->clear();
            m_end->clear();
        }
        m_lower.reset();
        m_upper.reset();
        m_invalidRange = false;
        applyFilters();
        m_table->scrollToBottom();
    }
    refreshLive();
    updateText();
}

// 工具条点击时冻结真实采样，调用共用后台回读。成功受理后由工作台定位总览，无返回值。
void OfflineSegmentOverview::openCapturedArchive()
{
    const auto& api = m_apiCapture->busy() ? m_apiCapture->currentReceipt()
        : m_apiCapture->archiveReceipt(); // 当前与最近归档分别取自对应owner，不在启动期借旧结果。
    if (api.sample && api.segment && !m_reading)
    {
        const auto sample = *api.sample; // 保存选择器或导航重入不能改写这个请求。
        if (openSampleArchive(sample) && activateOverview)
        {
            activateOverview();
        }
        return;
    }
    if (m_apiCapture->busy())
    {
        return; // 首段尚未发布时保留当前结果，不退到上一轮ETW归档。
    }
    // 首段已经写入并回读后才可重开，方便区分正在等首段和读档过程中遇到异常。
    if (!toolbarCapabilities().openCaptureArchive.enabled())
    {
        return;
    }
    const auto sample = m_live->registeredSample(); // 按采集 owner 确定项目、目录行和描述散列。
    if (sample && openSampleArchive(*sample) && activateOverview)
    {
        activateOverview();
    }
}

// 根据采样的刷盘回执同步当前按钮资格和提示。此函数只读取现有内存状态。
void OfflineSegmentOverview::updateCapturedArchiveAction()
{
    const bool apiBusy = m_apiCapture->busy(); // 启动期只按当前owner的实际前缀计算入口资格。
    const auto& api = apiBusy ? m_apiCapture->currentReceipt() : m_apiCapture->archiveReceipt();
    if (api.sample && api.segment)
    {
        const auto title = sourceText(QStringLiteral("打开本次监控归档")); // 复用同一动作名称和图标。
        m_captureArchive->setAccessibleName(title);
        m_captureArchive->setEnabled(!m_reading);
        m_captureArchive->setToolTip(m_reading ? sourceText(QStringLiteral("正在读取归档。")) : title);
        return;
    }
    if (apiBusy)
    {
        m_captureArchive->setAccessibleName(sourceText(QStringLiteral("打开本次监控归档")));
        m_captureArchive->setEnabled(false);
        m_captureArchive->setToolTip(sourceText(QStringLiteral("尚无已核验的监控归档段。")));
        return;
    }
    const auto eligibility = toolbarCapabilities().openCaptureArchive; // 与点击守卫使用同一会话快照。
    m_captureArchive->setEnabled(eligibility.enabled());
    const auto title = sourceText(QStringLiteral("打开本次监控归档")); // 内嵌和浮窗共用的动作名称。
    m_captureArchive->setAccessibleName(title);
    QString hint = title; // 已有归档时用动作名，禁用时说明当前阻塞原因。
    if (eligibility.reason == ToolbarDisabledReason::CaptureProjectMissing)
    {
        hint = sourceText(QStringLiteral("在已打开的项目中开始监控后可查看归档。"));
    }
    else if (eligibility.reason == ToolbarDisabledReason::ArchiveReadInProgress)
    {
        hint = sourceText(QStringLiteral("正在读取归档。"));
    }
    else if (eligibility.reason == ToolbarDisabledReason::CaptureArchiveUnverified)
    {
        const auto archive = m_live->archiveStatus(); // 可安全回读当前所有者的首个写入诊断。
        hint = archive.error.isEmpty() ? sourceText(QStringLiteral("尚无已核验的监控归档段。")) : archive.error;
    }
    m_captureArchive->setToolTip(hint);
}

// 读取会话和表格的真实状态，返回按钮可用性。无文件查询或 UI 修改。
ToolbarOverviewCapabilities OfflineSegmentOverview::toolbarCapabilities() const
{
    ToolbarOverviewState state; // 原所有者、归档读入和显示状态保持为不同字段。
    if (m_liveStopping)
    {
        state.capturePhase = ToolbarCapturePhase::Stopping;
    }
    else if (m_liveBusy)
    {
        state.capturePhase = m_live && m_live->running() ? ToolbarCapturePhase::Capturing : ToolbarCapturePhase::Starting;
    }
    else if (m_liveRecovery)
    {
        state.capturePhase = ToolbarCapturePhase::CleanupPending;
    }
    else if (m_live)
    {
        state.capturePhase = ToolbarCapturePhase::Ended;
    }
    // 即使正在浏览其他项目，当前采样仍然归属于启动时冻结的项目。
    state.captureRegistered = m_liveRegistered;
    state.hasCaptureOwner = bool(m_live);
    state.captureHasPreviewRows = m_liveHasRows;
    if (m_live)
    {
        state.captureSample = {m_liveProjectId, m_live->sampleId()};
        state.verifiedCaptureArchive = m_live->archiveStatus().verifiedSegments != 0;
    }
    state.readingArchive = m_reading;
    if (m_snapshot)
    {
        state.viewSource = m_snapshot->live ? ToolbarViewSource::Live : ToolbarViewSource::Archive;
        state.viewSample = {m_snapshot->projectId, m_snapshot->sampleId};
    }
    // 暂停跟随只影响预览，不改变底层会话阶段或采样归属。
    state.livePreviewEnabled = m_livePreviewEnabled;
    state.followingLive = m_followingLive;
    state.breakpointPageAvailable = bool(openBreakpointPage);
    return EvaluateToolbarOverview(state);
}

// 更新语言与实际资格；图标按钮同时提供可访问名称及操作提示。
void OfflineSegmentOverview::updateLiveControls()
{
    // 语言变化与进度更新都复用同一套动作说明与可用性逻辑。
    m_pidInput->setPlaceholderText(sourceText(QStringLiteral("目标 PID")));
    m_pidInput->setAccessibleName(m_pidInput->placeholderText());
    m_providerInput->setAccessibleName(QStringLiteral("ETW Provider GUID"));
    m_providerInput->setPlaceholderText(sourceText(QStringLiteral("ETW Provider GUID（可选）")));
    m_providerInput->setToolTip(sourceText(QStringLiteral("留空时只分析进程活动。辅助采集 Kernel-File 需要系统授权。")));
    const bool apiView = m_apiCaptureToggle->isChecked(); // API 与原证据共同占用总览正文。
    const bool apiBusy = m_apiCapture->busy(); // 独立采样未退出时 ETW 不取第二个项目写租约。
    m_apiCapture->setContext(m_projectManifest, m_projectId, m_projectRevision, m_liveBusy || m_liveRecovery, m_reading);
    m_apiCaptureToggle->setAccessibleName(sourceText(QStringLiteral("开始监控")));
    m_apiCaptureToggle->setToolTip(apiView ? sourceText(QStringLiteral("返回行为分析证据视图"))
        : sourceText(QStringLiteral("开始监控")));
    m_pidInput->hide(); // 旧活动采集控件不作为第二套分析起点暴露。
    m_providerInput->hide();
    // 只呈现当前来源的启动动作；旧 ETW 仍占用时保留原所有者的停止入口。
    m_startLive->hide(); // 原ETW单来源启动不再是正式分析流程的第二入口。
    m_stopLive->setVisible(m_liveBusy || m_liveRecovery); // 仅仍有旧原生会话清退责任时保留停止入口。
    const auto capabilities = toolbarCapabilities(); // 按钮状态和点击守卫使用同一规则。
    m_startLive->setAccessibleName(sourceText(QStringLiteral("开始监控")));
    const QString startHint = m_projectManifest.isEmpty()
        ? sourceText(QStringLiteral("开始监控。持续采集到手动停止或目标退出；未打开项目，仅保留实时窗口。"))
        : sourceText(QStringLiteral("开始监控并保存到当前项目：%1。持续采集到手动停止或目标退出。")).arg(m_projectManifest);
    m_startLive->setToolTip(apiBusy ? sourceText(QStringLiteral("已有监控会话在运行或启动中。"))
        : apiView ? sourceText(QStringLiteral("返回行为分析证据视图")) : capabilities.startCapture.enabled()
            ? startHint : CaptureActionDisabledText(capabilities.startCapture.reason));
    m_stopLive->setAccessibleName(sourceText(QStringLiteral("停止监控")));
    m_stopLive->setToolTip(!capabilities.stopCapture.enabled() ? CaptureActionDisabledText(capabilities.stopCapture.reason)
        : m_liveRecovery ? sourceText(QStringLiteral("重试清退原 ETW 会话。")) : m_stopLive->accessibleName());
    m_followLive->setAccessibleName(sourceText(QStringLiteral("恢复实时"))); // 刷新状态不重新写按钮文字，浮出时保持纯图标。
    m_breakpointPage->setAccessibleName(sourceText(QStringLiteral("打开全局断点")));
    m_breakpointPage->setToolTip(m_breakpointPage->accessibleName());
    m_breakpointPage->setEnabled(capabilities.openBreakpointDefinitions.enabled());
    updateActionToolbarText();
    updateNativeWatchToolbar();
    if (m_nativeWatch && m_nativeWatch->captureChanged)
    {
        m_nativeWatch->captureChanged(); // 采集进度及切换历史共用此刷新，及时撤销旧按钮资格。
    }
    updateProcessGroupToolbar();
    updateCapturedArchiveAction();
    const bool archiveView = m_snapshot && !m_snapshot->live; // 当前可见结果来自归档。
    const auto& apiCurrent = m_apiCapture->busy() ? m_apiCapture->currentReceipt()
        : m_apiCapture->archiveReceipt(); // 与点击守卫共用身份，启动中不借旧采样冒充本次。
    const bool canFollowApi = apiCurrent.sample && (apiCurrent.segment || apiBusy) && !m_reading &&
        apiCurrent.sample->manifestPath == m_projectManifest;
    const bool canFollowEtw = !apiBusy && capabilities.followLive.enabled(); // 当前API启动不能借旧ETW取得返回资格。
    const auto followHint = canFollowApi && !apiCurrent.segment ? sourceText(QStringLiteral("正在等待本次监控的实时记录。"))
        : canFollowApi ? sourceText(QStringLiteral("返回最近一次监控的实时窗口。")) : !canFollowEtw ? CaptureActionDisabledText(apiBusy
            ? ToolbarDisabledReason::FollowingAwaitingPreview : capabilities.followLive.reason)
        : archiveView ? sourceText(QStringLiteral("返回最近一次监控的实时窗口。"))
        : sourceText(QStringLiteral("清除时间范围并继续跟随最新事件。")); // 仍显示原会话的实际依赖或恢复语义。
    m_followLive->setToolTip(m_followLive->accessibleName() + QLatin1Char('\n') + followHint);
    const bool canStart = !apiView && !apiBusy && capabilities.startCapture.enabled(); // 不以 ETW 资格代替 API 资格。
    m_startLive->setEnabled(canStart);
    m_stopLive->setEnabled(capabilities.stopCapture.enabled());
    m_followLive->setEnabled(canFollowApi || canFollowEtw);
    m_pidInput->setEnabled(canStart);
    m_providerInput->setEnabled(canStart);
    updateApiSessionActions(); // 项目/修订更新后同步新启动页资格，不能等待下一条事件才启用。
    const bool sessionActive = apiBusy || m_liveBusy || m_liveRecovery; // 仅观察原会话，不创建新的运行状态。
    const bool previousActive = m_actionDock->property("ksword_toolbar_session_active").toBool(); // 上次已发布的会话活动态。
    if (sessionActive != previousActive)
    {
        m_actionDock->setProperty("ksword_toolbar_session_active", sessionActive);
        if (sessionActive && isVisible() && (!m_actionWindow || !m_actionWindow->isVisible()))
        {
            toggleActionToolbar(); // 本页启动新会话时补显；用户关闭后普通进度刷新不会反复弹回。
        }
    }
    publishSessionStatus();
}
}
