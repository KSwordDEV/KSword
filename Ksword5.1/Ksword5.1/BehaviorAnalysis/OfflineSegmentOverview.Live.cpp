#include "OfflineSegmentOverview.h"
#include "LiveEtwCapture.h"
#include "PassiveApiCapturePane.h"
#include "BehaviorAnalysisStartPanel.h"
#include "ToolbarCapabilities.h"
#include "DataWriteWatchPage.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/process/process.h"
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
            return sourceText(QStringLiteral("已有监控在运行，先结束它再开始新的。"));
        case ToolbarDisabledReason::CaptureStopping:
            return sourceText(QStringLiteral("正在结束监控，请稍候。"));
        case ToolbarDisabledReason::CaptureCleanupPending:
            return sourceText(QStringLiteral("上次监控还在收尾，完成后再试。"));
        case ToolbarDisabledReason::ArchiveReadInProgress:
            return sourceText(QStringLiteral("正在读取采样，完成后再试。"));
        // 已在跟随和等待下一次发布都不需要用户重复启动跟随。
        case ToolbarDisabledReason::AlreadyFollowing:
            return sourceText(QStringLiteral("已经在显示最新记录。"));
        case ToolbarDisabledReason::FollowingAwaitingPreview:
            return sourceText(QStringLiteral("正在等待本次监控的第一批记录。"));
        case ToolbarDisabledReason::PreviewUnavailable:
            return sourceText(QStringLiteral("没有正在进行的监控。"));
        case ToolbarDisabledReason::CaptureUnavailable:
            return sourceText(QStringLiteral("现在无法开始监控。"));
        default:
            return sourceText(QStringLiteral("没有正在进行的监控。"));
        }
    }

    // 把 ETW 会话返回的技术错误转成“发生了什么，怎么办（原始码）”；不认识的错误原样放进括号。
    // 入参 raw：LiveEtwReceipt::error 原文（如“OpenProcess/GetProcessTimes: 5”）。
    QString LiveEtwErrorText(const QString& raw)
    {
        const auto code = raw.section(u':', -1).trimmed(); // 冒号后的 Win32 码。
        if (raw.startsWith(QStringLiteral("OpenProcess/GetProcessTimes:")))
        {
            return sourceText(QStringLiteral("无法打开目标进程：它可能已经退出，或需要以管理员身份运行 KSword。（Win32 %1）")).arg(code);
        }
        if (raw.startsWith(QStringLiteral("WaitForSingleObject:")))
        {
            return sourceText(QStringLiteral("目标进程已经退出，没有开始记录。（Win32 %1）")).arg(code);
        }
        if (raw.startsWith(QStringLiteral("GetProcessTimes:")))
        {
            return sourceText(QStringLiteral("读取目标进程信息失败，请重新选择进程后再试。（Win32 %1）")).arg(code);
        }
        if (raw.startsWith(QStringLiteral("StartTrace=")))
        {
            return sourceText(QStringLiteral("ETW 会话没有正常运行，可能需要以管理员身份运行 KSword。（%1）")).arg(raw);
        }
        return raw;
    }

    // 将归档收尾与活动会话状态分开报告；分段回读不代表已发布双流检查点。
    QString ArchiveText(bool hasProject, const LiveArchiveStatus& archive)
    {
        if (!hasProject)
        {
            return sourceText(QStringLiteral("未保存到项目"));
        }
        if (!archive.error.isEmpty())
        {
            return sourceText(QStringLiteral("保存失败：%2（已保存 %1 段）")).arg(archive.verifiedSegments).arg(archive.error);
        }
        return (archive.finished
            ? sourceText(QStringLiteral("已保存 · 共 %1 段 · 未保存的记录 %2 条"))
            : sourceText(QStringLiteral("保存中 · 已保存 %1 段 · 丢失 %2 条")))
            .arg(archive.verifiedSegments).arg(archive.dropped);
    }
}

// 组装共享工具带和后台任务登记。显隐只影响实时投影，不改变原生所有权。
void OfflineSegmentOverview::createLiveControls(ks::ui::FlowLayout* parameters, ks::ui::FlowLayout* actions)
{
    // 旧的“手填 PID / Provider GUID”输入已删除：“仅 ETW”方式改由开始面板选进程和提供程序，
    // 再调用 startEtwOnlyCapture；结束 ETW 监控与 API 监控共用会话行的“结束监控”。
    Q_UNUSED(parameters);
    auto* actionBand = actions->parentWidget(); // 调试工具条的动作带，浮出时保留原按钮的身份与连接。
    // “恢复实时”属于常用会话动作，由 createSessionBar 放进页内会话行，带文字。
    m_followLive = new QPushButton(sourceText(QStringLiteral("恢复实时")), actionBand);
    m_followLive->setObjectName(QStringLiteral("behavior_analysis_follow_live"));
    ks::ui::SetThemeButtonIcon(m_followLive, QIcon(QStringLiteral(":/Icon/log_track.svg"))); // “跟随最新”，与继续类动作区分。
    m_captureArchive = new QPushButton(actionBand);
    m_captureArchive->setObjectName(QStringLiteral("behavior_analysis_open_capture_archive"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_captureArchive);
    ks::ui::SetThemeButtonIcon(m_captureArchive, QIcon(QStringLiteral(":/Icon/disk_storage.svg"))); // 与“打开项目”的文件夹图标区分。
    m_breakpointPage = new QPushButton(actionBand);
    m_breakpointPage->setObjectName(QStringLiteral("behavior_analysis_open_breakpoints"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_breakpointPage);
    ks::ui::SetThemeButtonIcon(m_breakpointPage, QIcon(QStringLiteral(":/Icon/window_picker_target.svg")));
    actions->addWidget(m_captureArchive);
    actions->addWidget(m_breakpointPage);

    // 实时会话由独立后台操作负责，轮询只在界面线程发布值化快照。
    m_liveOperation = new ks::ui::AsyncOperation(this);
    m_liveTimer = new QTimer(this);
    m_liveTimer->setInterval(250);
    ks::ui::BackgroundTaskRegistry::Policy policy; // 可调整展示间隔，采集本身独立运行。
    policy.canPause = false;
    policy.restriction = sourceText(QStringLiteral("只调整列表刷新间隔，不影响监控和保存。"));
    policy.eligible = [this]() { return m_liveBusy; };
    auto& registry = ks::ui::BackgroundTaskRegistry::instance(); // 两个登记项共用同一采集所有者。
    const auto id = QStringLiteral("monitor.behavior_analysis.etw_preview"); // 真实工作台仅有一个实例。
    // 列表刷新定时器用具体名称，和下面的“仅 ETW 监控”会话对应，任务中心里一眼能分清。
    const bool timerRegistered = registry.addTimer(id, sourceText(QStringLiteral("仅 ETW 监控列表刷新")),
        sourceText(QStringLiteral("监控")), m_liveTimer, std::move(policy));
    ks::ui::BackgroundTaskRegistry::External session; // 原生任务只提供实际运行状态。
    session.running = [this]() { return m_live && m_live->running(); };
    // 会话登记单独进行，不因定时器登记失败而被短路跳过；m_liveRegistered 仍表示两条都已登记。
    const bool sessionRegistered = registry.addExternal(QStringLiteral("monitor.behavior_analysis.capture"),
        sourceText(QStringLiteral("仅 ETW 监控")), sourceText(QStringLiteral("监控")), this, std::move(session),
        sourceText(QStringLiteral("请在“监控与事件”页结束监控。")));
    m_liveRegistered = timerRegistered && sessionRegistered;
    connect(m_liveTimer, &QTimer::timeout, this, [this]() { refreshLive(); });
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
    // 勾选状态表示“用户要看开始表单”；按钮本身只在结果屏显示为“新的监控”（开始表单里的“开始监控”才是主动作，
    // 结果屏的主动作是“导出报告”），因此这里用中性按钮外观。由 createSessionBar 放进会话行。
    m_apiCaptureToggle = new QPushButton(sourceText(QStringLiteral("新的监控")), actions->parentWidget());
    m_apiCaptureToggle->setObjectName(QStringLiteral("behavior_analysis_api_capture"));
    m_apiCaptureToggle->setCheckable(true);
    ks::ui::ApplyFlatButtonTheme(m_apiCaptureToggle, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Auto);
    ks::ui::SetThemeButtonIcon(m_apiCaptureToggle, QIcon(QStringLiteral(":/Icon/process_start.svg"))); // 正式唯一启动页入口沿现有play图标。
    m_apiCapture = new PassiveApiCapturePane(this); // 只保留原采样控制器与配置所有者，不再把旧四来源巨页登记为导航正文。
    m_apiCapture->hide();
    m_startPanel = new BehaviorAnalysisStartPanel(m_captureContent); // 导航：行为分析→启动监控，复用ParameterWorkspace。
    m_startPanel->addCaptureOptions(m_apiCapture->takeLiveOptions(m_startPanel)); // 原配置控件仍由原采样页拥有业务。
    m_captureContent->addWidget(m_startPanel);
    m_startPanel->startRequested = [this](const AnalysisStartDraft& draft)
    {
        if (draft.kind == AnalysisStartKind::EtwProvider)
        {
            // “仅 ETW”不经过被动 API 采集控制器，直接走单源 ETW 会话；不注入目标。
            startEtwOnlyCapture(draft.pid, draft.processCreation, QUuid(draft.etwProvider), draft.processName);
            return;
        }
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
            return sourceText(QStringLiteral("正在查看的不是当前监控的采样；点“恢复实时”回到当前监控后再操作。"));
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
        if (api && activateOverview)
        {
            activateOverview();
        }
        updateLiveControls(); // 末尾 applyScreen 按新状态切到开始表单屏或结果屏，正文页由它统一设置。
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
    if (captureSessionActive())
    {
        // 监控进行中：开始表单只用于给当前监控添加目标，借同一面板打开“添加目标”窗口；不满足条件时不打开。
        showAddTarget();
        return;
    }
    m_apiCaptureToggle->setChecked(true); // 新建扫描与已有采样均定位原API采样入口。
    if (m_startPanelWindow)
    {
        m_startPanelWindow->show();
        m_startPanelWindow->raise();
    }
    applyScreen(); // 开关原本已勾选时不会触发槽，这里确保显示开始表单，保持上次模式和参数。
}

// 导航：行为分析→监控与事件→开始监控→“仅 ETW（单个提供程序）”。
// 只记录一个 ETW 提供程序的事件、不注入目标，因此不需要确认框；条件不满足时把原因写进开始面板状态行。
// 复用原有 LiveEtwCapture 单源会话：m_live + m_liveOperation + finishLive，结束沿“结束监控”→ stopLive。
bool OfflineSegmentOverview::startEtwOnlyCapture(quint32 pid, quint64 creationTime, const QUuid& provider,
    const QString& processName)
{
    // 统一的拒绝出口：写入会话状态并同步到开始面板，返回 false。
    const auto reject = [this](const QString& reason)
    {
        m_liveFeedback = reason;
        if (m_startPanel)
        {
            m_startPanel->setStatusText(reason);
        }
        publishSessionStatus();
        return false;
    };
    if (m_apiCapture && (m_apiCapture->busy() || m_apiCapture->targetPreparationPending()))
    {
        return reject(sourceText(QStringLiteral("已有监控在运行，先结束它再开始“仅 ETW”监控。")));
    }
    const auto capabilities = toolbarCapabilities(); // 与旧入口相同的会话阶段判定。
    if (!capabilities.startCapture.enabled())
    {
        return reject(CaptureActionDisabledText(capabilities.startCapture.reason));
    }
    if (!pid || provider.isNull())
    {
        return reject(sourceText(QStringLiteral("请先选择目标进程和要记录的 ETW 提供程序。")));
    }
    // 不支持 Sysmon 的提供程序（与旧入口相同的限制）；按 GUID 比较，大小写和大括号不影响结果。
    static const QUuid kSysmonEtwProvider(QStringLiteral("{5770385f-c22a-43e0-bf4c-06f5698ffbd9}")); // Sysmon 的 ETW 提供程序。
    if (provider == kSysmonEtwProvider)
    {
        return reject(sourceText(QStringLiteral("不支持记录 Sysmon 的 ETW 提供程序，请选择其它提供程序。")));
    }
    // 启动前再确认一次 PID 仍属于面板里选中的那个进程，避免 PID 被复用后记录到别的进程。
    std::uint64_t currentCreation = 0; // 当前占用此 PID 的进程启动时间。
    if (!ks::process::QueryProcessCreationTimeByPid(pid, &currentCreation) || (creationTime && currentCreation != creationTime))
    {
        return reject(sourceText(QStringLiteral("所选进程已经退出或 PID 已被其它进程使用，请在“目标进程”里重新选择。")));
    }

    // 条件满足：冻结项目并创建后台会话，结束与清退沿用原有 finishLive / stopLive。
    m_liveManifest = m_projectManifest;
    m_liveProjectId = m_projectId;
    m_announcedSample.clear();
    m_live = std::make_shared<LiveEtwCapture>(LiveArchiveProject{m_liveManifest, m_liveProjectId, m_projectRevision},
        pid, provider);
    m_live->setFullStream(m_fullEventStream); // 新会话沿用当前“完整信息流”开关，只影响实时预览窗口。
    m_liveBusy = true;
    m_liveStopping = false;
    m_liveHasRows = false;
    m_followingLive = true;
    m_livePreviewEnabled = true;
    const auto target = processName.isEmpty() ? QStringLiteral("PID %1").arg(pid)
        : QStringLiteral("%1 (PID %2)").arg(processName).arg(pid); // 状态文字里的目标。
    m_liveFeedback = sourceText(QStringLiteral("正在开始“仅 ETW”监控：%1")).arg(target);
    m_liveTimer->start();
    const auto accepted = m_liveOperation->submit<std::shared_ptr<LiveEtwCapture>, LiveEtwReceipt>(m_live,
        [](const auto& capture, const ks::ui::AsyncOperationToken& token) { return capture->collect(token); },
        [this](const LiveEtwReceipt& result, quint64) { finishLive(result); return true; },
        [this](std::exception_ptr) { finishLive({false, true, sourceText(QStringLiteral("ETW 监控没有正常结束。"))}); });
    if (!accepted)
    {
        finishLive({false, false, sourceText(QStringLiteral("ETW 监控没有正常结束。"))});
        return false;
    }
    m_apiCaptureToggle->setChecked(false); // 回到事件列表，实时显示这个提供程序的事件。
    updateText();
    return true;
}

// 发给原始所有者停止意图；清退失败时重试原会话，绝不另开采样。
void OfflineSegmentOverview::stopLive()
{
    const auto stopEligibility = toolbarCapabilities().stopCapture; // 与按钮资格同一判定。
    if (!stopEligibility.enabled())
    {
        // 不能执行时把原因写进会话行下方的说明区（正在结束、没有进行中的监控等），不静默丢弃点击。
        showCaptureEndFeedback(CaptureActionDisabledText(stopEligibility.reason));
        return;
    }
    m_endActionFeedback.clear(); // 本次点击已执行，上一条原因不再适用；下方 updateText 会刷新说明区。
    // 请求收尾时原所有者仍负责排空。失败后的重试只能使用原会话。
    m_liveStopping = true;
    m_liveFeedback = sourceText(QStringLiteral("正在停止监控。"));
    if (m_liveRecovery && !m_liveBusy)
    {
        m_liveBusy = true;
        const auto accepted = m_liveOperation->submit<std::shared_ptr<LiveEtwCapture>, LiveEtwReceipt>(m_live,
            [](const auto& capture, const ks::ui::AsyncOperationToken&) { return capture->recover(); },
            [this](const LiveEtwReceipt& result, quint64) { finishLive(result); return true; },
            [this](std::exception_ptr) { finishLive({false, true, sourceText(QStringLiteral("ETW 监控没有正常结束。"))}); });
        if (!accepted)
        {
            finishLive({false, true, sourceText(QStringLiteral("ETW 监控没有正常结束。"))});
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
            case EtwCoverage::Starting: return sourceText(QStringLiteral("ETW 正在开始"));
            case EtwCoverage::Active: return sourceText(QStringLiteral("ETW 记录中"));
            case EtwCoverage::Unavailable: return sourceText(QStringLiteral("ETW 没有记录，可能需要管理员权限"));
            }
            return QString();
        }();
        const auto feedback = sourceText(QStringLiteral("正在“仅 ETW”监控 · %1 · %2"))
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
    // 同时比较行数：关闭完整信息流后采集端裁回窗口，修订号不变但行数变少，也要换成新投影。
    const auto next = m_live->preview(live ? m_snapshot->sampleId : QString(), live ? m_snapshot->liveRevision : 0,
        m_snapshot && !m_snapshot->rows.isEmpty(), live ? m_snapshot->rows.size() : qsizetype(-1));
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
            // 修订更新才替换；修订相同但行数不同（裁回窗口）同样替换，其余视为迟到的旧投影。
            if (m_snapshot && m_snapshot->live && m_snapshot->sampleId == snapshot.sampleId &&
                (m_snapshot->liveRevision > snapshot.liveRevision ||
                    (m_snapshot->liveRevision == snapshot.liveRevision && m_snapshot->rows.size() == snapshot.rows.size())))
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
        // 收尾待重试时“结束监控”按钮显示为“重试收尾”，说明与按钮文字一致。
        m_liveFeedback = sourceText(QStringLiteral("ETW 监控没有正常停止，点“重试收尾”再试一次：%1")).arg(LiveEtwErrorText(result.error));
    }
    else if (!result.error.isEmpty())
    {
        m_liveFeedback = sourceText(QStringLiteral("监控没有开始：%1")).arg(LiveEtwErrorText(result.error));
    }
    else if (result.processError)
    {
        m_liveFeedback = sourceText(QStringLiteral("进程活动记录中断，已保留结果（Win32 %1）"))
            .arg(result.processError);
    }
    else
    {
        const auto loss = result.loss ? QString::number(*result.loss) : QStringLiteral("—"); // ETW 尚无统计时不填零。
        m_liveFeedback = sourceText(QStringLiteral("监控已停止 · ETW 丢失 %1 条 · 实时列表移出旧记录 %2 条"))
            .arg(loss, QString::number(result.evicted));
        if (result.end == CaptureEnd::TargetExited)
        {
            m_liveFeedback += u' ' + sourceText(QStringLiteral("目标进程已退出。"));
        }
        if (!result.hasRows)
        {
            m_liveFeedback += u' ' + sourceText(QStringLiteral("这次没有产生记录。"));
        }
    }
    if (!result.etwIssue.isEmpty() && !result.recovery)
    {
        m_liveFeedback += u' ' + LiveEtwErrorText(result.etwIssue);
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
        if (timeDraftMatchesApplied())
        {
            m_exactStart.reset();
            m_exactEnd.reset();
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
        if (timeDraftMatchesApplied())
        {
            m_exactStart.reset();
            m_exactEnd.reset();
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
        const auto title = sourceText(QStringLiteral("打开本次监控记录")); // 复用同一动作名称和图标。
        m_captureArchive->setAccessibleName(title);
        m_captureArchive->setEnabled(!m_reading);
        m_captureArchive->setToolTip(m_reading ? sourceText(QStringLiteral("正在读取采样，完成后再试。")) : title);
        return;
    }
    if (apiBusy)
    {
        m_captureArchive->setAccessibleName(sourceText(QStringLiteral("打开本次监控记录")));
        m_captureArchive->setEnabled(false);
        m_captureArchive->setToolTip(sourceText(QStringLiteral("本次监控还没有保存记录，稍后再试。")));
        return;
    }
    const auto eligibility = toolbarCapabilities().openCaptureArchive; // 与点击守卫使用同一会话快照。
    m_captureArchive->setEnabled(eligibility.enabled());
    const auto title = sourceText(QStringLiteral("打开本次监控记录")); // 内嵌和浮窗共用的动作名称。
    m_captureArchive->setAccessibleName(title);
    QString hint = title; // 已有归档时用动作名，禁用时说明当前阻塞原因。
    if (eligibility.reason == ToolbarDisabledReason::CaptureProjectMissing)
    {
        hint = sourceText(QStringLiteral("先打开项目并开始监控，才有记录可看。"));
    }
    else if (eligibility.reason == ToolbarDisabledReason::ArchiveReadInProgress)
    {
        hint = sourceText(QStringLiteral("正在读取采样，完成后再试。"));
    }
    else if (eligibility.reason == ToolbarDisabledReason::CaptureArchiveUnverified)
    {
        const auto archive = m_live->archiveStatus(); // 可安全回读当前所有者的首个写入诊断。
        hint = archive.error.isEmpty() ? sourceText(QStringLiteral("本次监控还没有保存记录，稍后再试。")) : archive.error;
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
    const bool apiBusy = m_apiCapture->busy(); // 独立采样未退出时 ETW 不取第二个项目写租约。
    m_apiCapture->setContext(m_projectManifest, m_projectId, m_projectRevision, m_liveBusy || m_liveRecovery, m_reading);
    // “新的监控”开关的文字与显隐随三屏变化，由末尾的 applyScreen 设置。
    const auto capabilities = toolbarCapabilities(); // 按钮状态和点击守卫使用同一规则。
    m_followLive->setText(sourceText(QStringLiteral("恢复实时")));
    m_followLive->setAccessibleName(m_followLive->text());
    m_breakpointPage->setAccessibleName(sourceText(QStringLiteral("打开断点页")));
    m_breakpointPage->setToolTip(capabilities.openBreakpointDefinitions.enabled()
        ? sourceText(QStringLiteral("切到断点页，管理断点或开始调试。"))
        : sourceText(QStringLiteral("断点页暂不可用。")));
    m_breakpointPage->setEnabled(capabilities.openBreakpointDefinitions.enabled());
    updateActionToolbarText();
    updateNativeWatchToolbar();
    if (m_nativeWatch && m_nativeWatch->captureChanged)
    {
        m_nativeWatch->captureChanged(); // 采集进度及切换历史共用此刷新，及时撤销旧按钮资格。
    }
    updateProcessGroupToolbar();
    updateCapturedArchiveAction();
    // “恢复实时”：回到当前或最近一次监控并继续显示最新记录。
    const bool archiveView = m_snapshot && !m_snapshot->live; // 当前可见结果来自归档。
    const auto& apiCurrent = m_apiCapture->busy() ? m_apiCapture->currentReceipt()
        : m_apiCapture->archiveReceipt(); // 与点击守卫共用身份，启动中不借旧采样冒充本次。
    const bool canFollowApi = apiCurrent.sample && (apiCurrent.segment || apiBusy) && !m_reading &&
        apiCurrent.sample->manifestPath == m_projectManifest;
    const bool canFollowEtw = !apiBusy && capabilities.followLive.enabled(); // 当前API启动不能借旧ETW取得返回资格。
    const auto followHint = canFollowApi && !apiCurrent.segment ? sourceText(QStringLiteral("正在等待本次监控的第一批记录。"))
        : canFollowApi ? sourceText(QStringLiteral("回到最近一次监控，继续显示最新记录。")) : !canFollowEtw ? CaptureActionDisabledText(apiBusy
            ? ToolbarDisabledReason::FollowingAwaitingPreview : capabilities.followLive.reason)
        : archiveView ? sourceText(QStringLiteral("回到最近一次监控，继续显示最新记录。"))
        : sourceText(QStringLiteral("清除时间范围，继续显示最新事件。")); // 仍显示原会话的实际依赖或恢复语义。
    m_followLive->setToolTip(followHint);
    m_followLive->setEnabled(canFollowApi || canFollowEtw);
    updateApiSessionActions(); // 项目/修订更新后同步新启动页资格，不能等待下一条事件才启用。
    // 浮动调试工具条只由用户手动打开（会话行“调试工具条”按钮或快捷键），会话开始时不再自动弹出。
    updateSessionBar();
    publishSessionStatus();
    // 所有状态变化都经过这里：最后按开始表单 / 运行中 / 结果三屏设置显隐（OfflineSegmentOverview.Screens.cpp）。
    applyScreen();
}
}
