#include "../Framework.h"
#include "PassiveApiCapturePane.h"
#include <algorithm>
#include "ApiTransferPresentation.h"
#include "PassiveApiCaptureErrorText.h"
#include "../MonitorDock/MonitorDock.h"

#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/RetainedCleanupJob.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemedMessageBox.h"
#include "../theme.h"

#include <QEvent>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QFileInfo>
#include <QGroupBox>
#include <QLabel>
#include <QPointer>
#include <QSpinBox>
#include <QCheckBox>
#include <QComboBox>
#include <QTimeZone>
#include <QTimer>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;
namespace
{
    // 沿页面父链取得真实监控Dock，不创建第二个规则模型或采集器。
    MonitorDock* ParentMonitorDock(QWidget* page)
    {
        for (auto* parent = page ? page->parentWidget() : nullptr; parent; parent = parent->parentWidget())
        {
            if (auto* monitor = qobject_cast<MonitorDock*>(parent))
            {
                return monitor;
            }
        }
        return nullptr;
    }

    // 依据真实读端状态给出可读描述；待续写、截尾与失败不冒充成功空结果。
    QString SourceState(const QString& state)
    {
        if (state == QStringLiteral("at-tail"))
        {
            return sourceText(QStringLiteral("已读到文件末尾，等待新内容"));
        }
        if (state == QStringLiteral("partial-line"))
        {
            return sourceText(QStringLiteral("等待写入方写完最后一行"));
        }
        if (state == QStringLiteral("reading"))
        {
            return sourceText(QStringLiteral("正在读取日志"));
        }
        if (state == QStringLiteral("cutoff"))
        {
            return sourceText(QStringLiteral("已读到停止位置"));
        }
        return state;
    }

    // 输入控制器已经完成的阶段，返回当前语言的短标签；不按本端时间或模块存在猜测阶段。
    QString StartupStageText(ks::winapi_monitor::CaptureStartupStage stage)
    {
        using Stage = ks::winapi_monitor::CaptureStartupStage; // 后端唯一阶段定义。
        switch (stage)
        {
        case Stage::IdentityVerified:
            return sourceText(QStringLiteral("已确认目标进程"));
        case Stage::AgentResolved:
            return sourceText(QStringLiteral("已找到监控组件"));
        case Stage::ConfigPublished:
            return sourceText(QStringLiteral("已准备监控配置"));
        case Stage::AgentLoadStarted:
            return sourceText(QStringLiteral("正在装入监控组件"));
        case Stage::AgentModuleVerified:
            return sourceText(QStringLiteral("监控组件已装入"));
        // 三项连接阶段分别显示，只有原 Ready 回调能够改变正在采样的状态。
        case Stage::PipeConnected:
            return sourceText(QStringLiteral("已连接监控组件"));
        case Stage::SessionReady:
            return sourceText(QStringLiteral("监控会话已建立"));
        case Stage::HooksInstalled:
            return sourceText(QStringLiteral("API 拦截已安装"));
        case Stage::Ready:
            return sourceText(QStringLiteral("监控已就绪"));
        }
        return {};
    }

    // 启动阶段总数（与 CaptureStartupStage 的成员数一致）。
    constexpr int kStartupStageCount = 9;

    // StartupStepText 作用：返回“第 k/9 步：阶段”；无快照返回空串。
    QString StartupStepText(const std::optional<ks::winapi_monitor::CaptureStartupProgress>& startup)
    {
        if (!startup)
        {
            return {};
        }
        return sourceText(QStringLiteral("第 %1/%2 步：%3"))
            .arg(static_cast<int>(startup->stage) + 1).arg(kStartupStageCount).arg(StartupStageText(startup->stage));
    }

    // EvidenceLevelText 作用：把行为命中的证据级别机器码翻成术语表写法，未知值原样返回。
    QString EvidenceLevelText(const QString& evidence)
    {
        if (evidence == QLatin1String("reported-api-return"))
        {
            return sourceText(QStringLiteral("API 返回确认"));
        }
        if (evidence == QLatin1String("classified-api-observation"))
        {
            return sourceText(QStringLiteral("调用观察"));
        }
        if (evidence == QLatin1String("sandbox-rule-signal"))
        {
            return sourceText(QStringLiteral("规则信号"));
        }
        if (evidence == QLatin1String("api-caller-anomaly"))
        {
            return sourceText(QStringLiteral("调用方异常"));
        }
        return evidence;
    }

    // LocalTime 作用：FILETIME（100ns，UTC）转本地时间文字；0 返回“—”。
    QString LocalTime(quint64 filetime)
    {
        if (filetime == 0)
        {
            return QStringLiteral("—");
        }
        constexpr qint64 epochOffsetMillis = 11644473600000; // FILETIME 与 Unix 纪元的毫秒差。
        const auto utc = QDateTime::fromMSecsSinceEpoch(
            static_cast<qint64>(filetime / 10000) - epochOffsetMillis, QTimeZone::utc());
        return utc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    // DurationText 作用：监控时长的显示文字；0 表示一直监控。
    QString DurationText(quint32 durationMs)
    {
        return durationMs == 0 ? sourceText(QStringLiteral("一直监控，直到手动停止"))
            : sourceText(QStringLiteral("%1 秒")).arg(durationMs / 1000);
    }

    // 将可选启动快照追加到现有规范文档；无快照表示尚无已完成阶段，不伪造初始成功。
    void AppendStartupProgress(ks::ui::FieldDocument& document,
        const std::optional<ks::winapi_monitor::CaptureStartupProgress>& startup)
    {
        if (!startup)
        {
            return;
        }
        document.field(QStringLiteral("启动进度"), StartupStepText(startup))
            .field(QStringLiteral("启动耗时（毫秒）"), QString::number(startup->elapsedMs));
    }
}

// 只建立采集选项控件、后台登记与定时刷新；界面由开始面板和会话详情窗口承载。
PassiveApiCapturePane::PassiveApiCapturePane(QWidget* parent) : QWidget(parent)
{
    // 采集选项：时长、网络、ETW、自动跟踪；takeLiveOptions 把它们放进开始面板的“采集选项”分区。
    m_durationLabel = new QLabel(this);
    m_durationLabel->setWordWrap(true);
    m_duration = new QSpinBox(this);
    m_duration->setObjectName(QStringLiteral("behavior_analysis_api_duration"));
    m_duration->setRange(0, static_cast<int>(MAXDWORD / 1000));
    m_durationLabel->setBuddy(m_duration);
    m_networkTrafficLabel = new QLabel(this);
    m_networkTrafficLabel->setWordWrap(true);
    m_networkTraffic = new QComboBox(this);
    m_networkTraffic->setObjectName(QStringLiteral("behavior_analysis_api_network_traffic"));
    m_networkTraffic->addItem(QString()); // 0：关闭，作为首次默认值。
    m_networkTraffic->addItem(QString()); // 1：抓取原始报文（RawSocket 来源）。
    m_networkTraffic->addItem(QString()); // 2：读取防火墙记录（既有 WFP 来源）。
    m_networkTrafficLabel->setBuddy(m_networkTraffic);
    m_captureAgentEtw = new QCheckBox(this);
    m_captureAgentEtw->setObjectName(QStringLiteral("behavior_analysis_api_capture_agent_etw"));
    m_captureAgentEtw->setChecked(true); // 默认沿用 ETW 监控页的订阅与前置规则。
    m_autoTransfer = new QCheckBox(this);
    m_autoTransfer->setObjectName(QStringLiteral("behavior_analysis_api_auto_transfer"));

    // 后台注册分开报告真实所有者与轻量回执计时器；管理器不可暂停文件收尾。
    m_operation = new ks::ui::AsyncOperation(this);
    m_targetOperation = new ks::ui::AsyncOperation(this); // 仅解析明确用户输入，和活采worker没有所有权重叠。
    m_preview = new QTimer(this);
    m_preview->setInterval(250);
    auto& registry = ks::ui::BackgroundTaskRegistry::instance(); // 唯一真实监控工作台。
    const auto title = sourceText(QStringLiteral("行为监控")); // 后台任务列表里的名称。
    const auto group = sourceText(QStringLiteral("监控")); // 与现有监控任务同组。
    const auto restriction = sourceText(QStringLiteral("请在“行为分析 › 监控与事件”页停止监控。")); // 不能在任务列表里暂停。
    ks::ui::BackgroundTaskRegistry::External external; // 只回读本端所有者的真实运行态。
    external.running = [this]() { return m_owner && m_owner->running(); };
    ks::ui::BackgroundTaskRegistry::Policy policy; // GUI 只观察同一会话，不另开 worker。
    policy.canPause = false;
    policy.canChangeInterval = false;
    policy.restriction = restriction;
    policy.eligible = [this]() { return m_busy; };
    // previewTitle：列表刷新定时器的名称，与会话名区分，任务中心里不再出现两行同名“行为监控”。
    const auto previewTitle = sourceText(QStringLiteral("行为监控列表刷新"));
    // 两条登记各自进行：前一条失败不影响后一条出现在任务中心；m_registered 仍表示两条都已登记。
    const bool sessionRegistered = registry.addExternal(QStringLiteral("monitor.behavior_analysis.api_jsonl"), title, group,
        this, std::move(external), restriction);
    const bool previewRegistered = registry.addTimer(
        QStringLiteral("monitor.behavior_analysis.api_jsonl_preview"), previewTitle, group, m_preview, std::move(policy));
    m_registered = sessionRegistered && previewRegistered;

    connect(m_preview, &QTimer::timeout, this, &PassiveApiCapturePane::readProgress);
    retranslate();
}

// 页面隐藏只影响显示；真实销毁才请求后台读取收尾。
PassiveApiCapturePane::~PassiveApiCapturePane()
{
    m_targetOperation->close(); // 先阻断迟到目标解析回投，不能在页面析构期间再创建采样。
    m_operation->close();
    if (m_owner)
    {
        m_owner->requestStop();
    }
}

// 冻结项目归属在 start 时完成，当前目录读取不改写已运行的所有者。
void PassiveApiCapturePane::setContext(const QString& manifest, const QString& projectId, const QString& revisionId,
    bool etwBusy, bool readingArchive)
{
    m_context.manifest = manifest;
    m_context.projectId = projectId;
    m_context.revisionId = revisionId;
    m_etwBusy = etwBusy;
    m_readingArchive = readingArchive;
    updateControls();
}

// 用开始面板冻结的草稿组成请求；后端只在同一个 worker 执行 BeginProject、Tick 和 Finish。
void PassiveApiCapturePane::start()
{
    const QString disabled = startDisabledReason(); // 准备目标期间状态可能已变化，开始前再查一次。
    if (!disabled.isEmpty() || !m_startDraft)
    {
        m_startDraft.reset();
        m_startTarget.reset();
        if (!disabled.isEmpty())
        {
            m_startError = disabled; // 写进状态行，不静默丢弃这次点击。
            updateControls();
            if (statusChanged)
            {
                statusChanged();
            }
        }
        return;
    }
    auto request = m_context; // 冻结工作台实际选中的清单和修订。
    request.attachmentConfirmed = false; // 确认只属于本次点击，不继承上下文或上一轮值。
    const auto draft = *m_startDraft; // 本次起点，用完即清，后续入口不能继承。
    m_startDraft.reset();
    const bool follow = draft.kind == AnalysisStartKind::JsonlFollow; // 跟随 API 日志。
    request.cooperative = draft.kind == AnalysisStartKind::CooperativeProcess;
    request.launched = draft.kind == AnalysisStartKind::PortableExecutable || draft.kind == AnalysisStartKind::PowerShell;
    request.explicitAttachment = !request.launched && !request.cooperative && !follow;
    request.executable = draft.kind == AnalysisStartKind::PortableExecutable ? draft.executable : QString();
    request.powerShellCommand = draft.kind == AnalysisStartKind::PowerShell ? draft.command : QString();
    request.arguments = draft.withArguments ? draft.arguments : QString();
    request.administrator = draft.administrator;
    request.explorerParent = draft.explorerParent;
    request.holdAtStart = draft.holdAtStart;
    request.explicitLaunchIdentity = !request.cooperative && !follow; // 与原五种起点一致；连接和跟随沿用旧入口语义。
    request.entryRva.reset(); // 桌面默认PE入口，不继承上下文或其它来源的隐藏位置。
    request.pid = request.launched ? 0 : draft.pid;
    request.creationTime = request.launched ? 0 : draft.processCreation;
    request.initialTarget = m_startTarget;
    m_startTarget.reset();
    request.path = follow ? draft.jsonlPath : QString();
    request.sessionId = follow ? draft.sessionId : 0;
    const bool live = !follow; // 实时监控（启动、附加、连接）与文件跟随的选项不同。
    request.durationMs = live ? static_cast<quint32>(m_duration->value()) * 1000 : 0;
    request.autoTransfer = live && m_autoTransfer->isChecked(); // 文件跟随不授予原生控制策略。
    request.captureAgentEtw = live && m_captureAgentEtw->isChecked(); // 文件跟随只保留勾选草稿，不提交ETW来源。
    if (live && request.captureAgentEtw)
    {
        const auto* monitor = ParentMonitorDock(this); // 从正式监控Dock冻结已应用的前置规则。
        const auto etwFilter = monitor ? monitor->etwFilterSnapshot(MonitorDock::EtwFilterStage::Pre)
            : MonitorDock::EtwFilterStageCompiledSnapshot{};
        request.etwAcceptRecord = [etwFilter](const EVENT_RECORD& record)
        {
            // 冻结规则无条件时直接放行；有条件复用原报头预判及按需payload解码，不访问UI。
            return MonitorDock::matchesEtwRecordFilter(etwFilter, &record);
        };
    }
    request.networkTraffic.reset(); // 文件跟随不提交网络策略，控件中的上一份草稿继续保留。
    if (live)
    {
        using Backend = Ksword::BehaviorAnalysis::NetworkTrafficBackend; // 共用后端枚举，不在UI重复定义来源。
        if (m_networkTraffic->currentIndex() == 1)
        {
            request.networkTraffic = Backend::RawSocket;
        }
        else if (m_networkTraffic->currentIndex() == 2)
        {
            request.networkTraffic = Backend::ExistingWfp;
        }
    }
    // 复用主程序原配置落点；不存在时保留原采集，不能为默认筛选创建配置文件。
    const QDir applicationDirectory(QCoreApplication::applicationDirPath()); // 与原API/流量页一致的exe目录。
    const auto apiFilterPath = applicationDirectory.filePath(QStringLiteral("config/winapi-filter.cfg")); // 原API已应用规则。
    const auto networkFilterPath = applicationDirectory.filePath(QStringLiteral("config/wireshark.cfg")); // 原流量组配置。
    request.filterFile = QFileInfo::exists(apiFilterPath) ? apiFilterPath : QString();
    request.networkFilterFile = request.networkTraffic && QFileInfo::exists(networkFilterPath) ? networkFilterPath : QString();
    // 采样名称与目标一同冻结，项目页“名称”列直接显示方式和目标；切换语言不改变已保存的名称。
    if (live)
    {
        const QString target = draft.processName.isEmpty()
            ? QStringLiteral("PID %1").arg(request.pid)
            : QStringLiteral("%1 (PID %2)").arg(draft.processName).arg(request.pid); // 附加类目标的显示名。
        request.cooperativeTitle = draft.kind == AnalysisStartKind::PowerShell ? sourceText(QStringLiteral("运行 PowerShell"))
            : request.launched ? sourceText(QStringLiteral("启动 %1")).arg(QFileInfo(request.executable).fileName())
            : request.cooperative ? sourceText(QStringLiteral("连接 %1")).arg(target)
            : sourceText(QStringLiteral("附加到 %1")).arg(target);
    }
    const bool invalidSource = request.launched ? request.executable.isEmpty() && request.powerShellCommand.isEmpty()
        : live ? request.pid <= 4 || request.pid == GetCurrentProcessId()
        : request.path.isEmpty() || !request.sessionId || !request.pid;
    if (invalidSource || (!request.launched && !request.creationTime))
    {
        // 开始面板已先校验；这里兜住面板以外的入口，失败写进状态行。
        m_startError = sourceText(QStringLiteral("目标信息不完整，请重新选择目标后再开始。"));
        m_failed = true;
        updateControls();
        if (statusChanged)
        {
            statusChanged();
        }
        return;
    }
    request.attachmentConfirmed = request.explicitAttachment; // 开始面板已就本次目标弹出注入确认。
    beginRequest(std::move(request)); // 新旧起点沿相同异步owner与失败恢复，不重复写租约。
}

// 输入完整冻结请求；输出通过既有进度/结束回调发布，不清除用户下一轮草稿。
void PassiveApiCapturePane::beginRequest(PassiveApiCaptureRequest request)
{
    // 在新采样真正登记前保留上一份回执；失败不能重写旧结果的归属。
    m_owner = std::make_shared<PassiveApiCaptureOwner>(std::move(request));
    const auto owner = m_owner; // 纯值owner进入已有清退登记，闭包不借用页面。
    m_cleanupJob = ks::ui::RetainedCleanupJob::create(
        [owner] { return owner->retryRetainedCleanup(); }, 0, [owner] { owner->requestStop(); });
    if (!m_cleanupJob)
    {
        owner->notifyCollectionFinished(); // 尚未启动业务，登记失败不留下原生资源。
        finish({}, true);
        return;
    }
    m_currentReceipt = {}; // 新启动回执与仍可打开的上次归档分别保存。
    m_liveCoverageRevision = 0;
    m_announced.clear();
    m_startError.clear();
    m_failed = false;
    m_busy = true;
    m_preview->start();
    const auto accepted = m_operation->submitTransaction<std::shared_ptr<PassiveApiCaptureOwner>, PassiveApiCaptureReceipt>(m_owner,
        [](const auto& owner) { return owner->collect(); },
        [this](const PassiveApiCaptureReceipt& result, quint64) { finish(result); return true; },
        [this](std::exception_ptr) { finish(m_owner->receipt(), true); }); // 保留异常前最后发布的水位。
    if (!accepted)
    {
        owner->notifyCollectionFinished(); // 提交被拒，清退登记无需等待一个从未运行的worker。
        finish({}, true);
        return;
    }
    renderReceipt();
    updateControls();
    if (statusChanged)
    {
        statusChanged();
    }
}

// 发出一次停止请求，继续显示同一会话，直到 worker 交还写租约；收尾未确认时用于重试。
void PassiveApiCapturePane::stop()
{
    const bool retry = m_currentReceipt.captureRecoveryPending && !m_currentReceipt.captureRecoveryInProgress;
    if (!m_owner || (!m_busy && !retry) || (m_stopping && !retry))
    {
        return;
    }
    m_stopping = true;
    if (m_busy)
    {
        m_owner->requestStop(); // 原worker仍在，仅发布本次显式恢复意图。
    }
    else if (m_cleanupJob)
    {
        m_cleanupJob->requestCleanup(); // 异常退出后沿已登记的同一owner后台恢复。
    }
    if (retry)
    {
        m_currentReceipt.captureRecoveryInProgress = true; // 本地立即关重入，原owner发布实际完成状态。
        m_currentReceipt.cleanupInProgress = true;
    }
    updateControls();
    if (statusChanged)
    {
        statusChanged();
    }
}

// 回执只在值变化时投影。第一次获得目录行后通知同一个项目工作台。
void PassiveApiCapturePane::readProgress()
{
    const auto current = m_owner->receipt(); // 已发布值，不发起后端查询。
    const bool currentChanged = current != m_currentReceipt; // 无采样的启动失败也有独立字段。
    m_currentReceipt = current;
    if (!m_busy && !current.captureRecoveryPending)
    {
        m_preview->stop(); // 异常worker后的恢复也只复用原值刷新，不增加定时器。
        m_stopping = false;
        if (!current.cleanupUnconfirmed)
        {
            m_cleanupJob.reset(); // 已有登记确认清洁后才释放页面侧引用。
        }
    }
    const bool readyChanged = current.readyCoverageRevision != m_liveCoverageRevision; // 同一轮可能收到就绪与首段。
    m_liveCoverageRevision = current.readyCoverageRevision;
    if (!current.sample)
    {
        // 启动时先更新状态；旧归档仍可通过原回执读取。
        if (readyChanged || currentChanged)
        {
            renderReceipt();
            updateControls();
            if (statusChanged)
            {
                statusChanged();
            }
        }
        return;
    }
    if (current == m_receipt)
    {
        if (currentChanged)
        {
            updateControls(); // 只刷新启动进度与按钮资格。
        }
        return;
    }
    m_receipt = current;
    m_resultOwner = m_owner;
    renderReceipt();
    updateControls();
    if (m_receipt.sample && m_receipt.sample->sample.id != m_announced)
    {
        m_announced = m_receipt.sample->sample.id;
        if (registered)
        {
            registered(*m_receipt.sample);
        }
    }
    if (statusChanged)
    {
        statusChanged();
    }
}

// 终态到达前不开放新采样；异常也保留能确认的旧前缀。
void PassiveApiCapturePane::finish(const PassiveApiCaptureReceipt& receipt, bool abnormal)
{
    if (!receipt.cleanupUnconfirmed)
    {
        m_cleanupJob.reset(); // 原worker已结束且确认清洁，后台仅归还原lease。
    }
    if (!receipt.captureRecoveryPending)
    {
        m_preview->stop();
    }
    m_busy = false;
    m_stopping = false;
    const auto targets = m_owner ? m_owner->targetStates() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{}; // 原集合终态独立于根采样。
    const bool unresolved = std::any_of(targets.begin(), targets.end(),
        [](const auto& target) { return !target.cleanupComplete; }); // 任一追加责任未清都不能按成功结束展示。
    m_failed = abnormal || receipt.cleanupUnconfirmed || unresolved || (!receipt.sample && !receipt.error.isEmpty());
    m_currentReceipt = receipt; // 未登记采样也保留本次身份、装载和失败事实。
    m_currentReceipt.cleanupInProgress = false; // 结束回调已到，不把异常前的closing投影为仍在清退。
    if (abnormal && m_currentReceipt.error.isEmpty() && m_owner)
    {
        m_currentReceipt.error = QStringLiteral("capture-worker-exception"); // 无首错回执时标明异常结束，显示时再翻译。
    }
    m_startError = DescribeCaptureError(m_currentReceipt.error); // 已翻译的失败说明，没有错误时为空。
    if (receipt.sample)
    {
        m_receipt = m_currentReceipt; // 同一终态保留异常诊断；没有新采样时仍不覆盖旧归档。
        m_resultOwner = m_owner;
    }
    renderReceipt();
    updateControls();
    if (receipt.sample && registered)
    {
        // 收尾后再刷新一次目录，覆盖运行期同时读取旧目录的情况。
        m_announced = receipt.sample->sample.id;
        registered(*receipt.sample);
    }
    if (statusChanged)
    {
        statusChanged();
    }
}

// 一行摘要：结论在前，细节（收尾、追加目标）另起一行。
QString PassiveApiCapturePane::summary() const
{
    if (!m_owner)
    {
        return m_startError; // 首次准备失败也须在开始面板可见，不能依赖旧回执。
    }
    const auto& request = m_owner->request(); // 本轮冻结请求。
    if (request.cooperative || request.explicitAttachment || request.launched)
    {
        // withDetails：在结论后追加收尾状态、追加目标状态和追加失败原因。
        const auto withDetails = [&](QString text) {
            const auto cleanup = cleanupSummary(); // 与详情使用同一收尾事实，成功不覆盖失败原因。
            if (!cleanup.isEmpty())
            {
                text += u'\n' + cleanup;
            }
            const auto target = targetSummary(); // 显式起点和追加目标沿同一原worker状态显示。
            if (!target.isEmpty())
            {
                text += u'\n' + target;
            }
            if (m_busy && !m_startError.isEmpty() && m_startError != DescribeCaptureError(m_currentReceipt.error))
            {
                text += u'\n' + m_startError; // 追加失败不覆盖正在进行的采样。
            }
            return text;
        };
        if (!m_currentReceipt.error.isEmpty())
        {
            return withDetails(sourceText(QStringLiteral("监控没有完成：%1")).arg(DescribeCaptureError(m_currentReceipt.error)));
        }
        if (m_currentReceipt.captureRecoveryPending && !m_currentReceipt.captureRecoveryInProgress)
        {
            return withDetails(sourceText(QStringLiteral("监控已停止，还有收尾没完成"))); // 采集线程仍在时也属于收尾待重试。
        }
        if (const auto step = endStepText(); !step.isEmpty())
        {
            return withDetails(sourceText(QStringLiteral("正在结束监控：%1")).arg(step)); // 正在结束或正在重试收尾，写出当前步骤。
        }
        if (!m_busy && m_currentReceipt.cleanupUnconfirmed)
        {
            return withDetails(sourceText(QStringLiteral("监控已停止，但收尾没有完成")));
        }
        if (m_stopping || m_currentReceipt.cleanupInProgress)
        {
            return withDetails(sourceText(QStringLiteral("正在停止并保存…")));
        }
        if (m_busy)
        {
            if (m_liveCoverageRevision)
            {
                return withDetails(sourceText(QStringLiteral("正在监控 · 已记录 %1 条"))
                    .arg(static_cast<qulonglong>(m_currentReceipt.recordedRows)));
            }
            return withDetails(m_currentReceipt.startup
                ? sourceText(QStringLiteral("正在启动监控 · %1")).arg(StartupStepText(m_currentReceipt.startup))
                : sourceText(QStringLiteral("正在启动监控…")));
        }
        if (!m_startError.isEmpty() && (m_failed || !m_currentReceipt.agentReady))
        {
            return withDetails(sourceText(QStringLiteral("监控没有完成：%1")).arg(m_startError));
        }
        if (m_resultOwner != m_owner)
        {
            return withDetails(sourceText(QStringLiteral("监控没有开始")));
        }
        return withDetails((m_receipt.incomplete ? sourceText(QStringLiteral("监控已结束（部分结果）· 已保存 %1 条记录"))
            : sourceText(QStringLiteral("监控已结束 · 已保存 %1 条记录"))).arg(static_cast<qulonglong>(m_receipt.recordedRows)));
    }
    // 跟随 API 日志的状态。
    if (m_stopping)
    {
        return sourceText(QStringLiteral("正在停止跟随 API 日志…"));
    }
    if (m_busy)
    {
        return m_resultOwner == m_owner
            ? sourceText(QStringLiteral("正在跟随 API 日志 · 已保存 %1 条 · 规则命中 %2 条"))
                .arg(static_cast<qulonglong>(m_receipt.recordedRows)).arg(static_cast<qulonglong>(m_receipt.ruleMatches))
            : sourceText(QStringLiteral("正在打开 API 日志…"));
    }
    if (m_failed)
    {
        return m_startError.isEmpty() ? sourceText(QStringLiteral("跟随 API 日志意外结束"))
            : sourceText(QStringLiteral("无法跟随 API 日志：%1")).arg(m_startError);
    }
    if (m_resultOwner != m_owner)
    {
        return sourceText(QStringLiteral("已停止跟随 API 日志，没有保存采样"));
    }
    if (m_receipt.incomplete)
    {
        const auto reason = !m_receipt.error.isEmpty() ? DescribeCaptureError(m_receipt.error) : m_receipt.partialLineBytes
            ? sourceText(QStringLiteral("最后一行没有写完（%1 字节）")).arg(static_cast<qulonglong>(m_receipt.partialLineBytes))
            : SourceState(m_receipt.sourceState); // 根据本端实际停止边界说明缺口。
        return sourceText(QStringLiteral("已停止跟随 API 日志，结果不完整：%1")).arg(reason);
    }
    return sourceText(QStringLiteral("已停止跟随 API 日志 · 已保存 %1 条 · 规则命中 %2 条"))
        .arg(static_cast<qulonglong>(m_receipt.recordedRows)).arg(static_cast<qulonglong>(m_receipt.ruleMatches));
}

// 按实际互斥状态开放下一次开始；原因直接显示在开始按钮旁。
QString PassiveApiCapturePane::startDisabledReason() const
{
    if (!m_busy && m_currentReceipt.cleanupUnconfirmed)
    {
        return sourceText(QStringLiteral("上次监控的收尾还没有完成，暂时不能开始新的监控。"));
    }
    if (!m_busy && m_owner)
    {
        const auto targets = m_owner->targetStates(); // 新一轮开始前核对原集合，不因根API已收尾丢掉追加责任。
        if (std::any_of(targets.begin(), targets.end(), [](const auto& target) { return !target.cleanupComplete; }))
        {
            return sourceText(QStringLiteral("上次监控的收尾还没有完成，暂时不能开始新的监控。"));
        }
    }
    if (!m_registered)
    {
        return sourceText(QStringLiteral("后台任务登记失败，暂时无法开始监控，请重启 KSword 后再试。"));
    }
    if (m_busy || m_etwBusy || m_resolvingTarget)
    {
        return sourceText(QStringLiteral("已有监控正在进行或启动中。"));
    }
    if (m_context.manifest.isEmpty() || m_context.projectId.isEmpty() || m_context.revisionId.isEmpty())
    {
        return sourceText(QStringLiteral("请先新建或打开项目。"));
    }
    return {};
}

// 档案动作始终使用结果身份，且只读本端已经发布的项目检查点。
bool PassiveApiCapturePane::canOpenArchive() const
{
    return bool(openArchive) && !m_readingArchive && m_receipt.sample && m_receipt.segment > 0;
}

// 计算暂停/继续/停止资格，冻结运行中的采集选项，并把启动进度与收尾入口推给开始面板。
void PassiveApiCapturePane::updateControls()
{
    const auto targetStates = m_owner ? m_owner->targetStates() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{}; // 原worker的显式目标，不查现场。
    const bool heldTarget = std::any_of(targetStates.cbegin(), targetStates.cend(),
        PassiveApiCaptureOwner::canReleaseTarget); // WaitingOwner内的真实Ready保留与owner入口使用同一资格。
    const bool activeTarget = std::any_of(targetStates.cbegin(), targetStates.cend(),
        [](const auto& target) { return target.active && !target.error; }); // 已结束的请求只保留摘要，不授予动作。
    const bool transferControls = m_busy && !m_stopping && !m_currentReceipt.cleanupInProgress && m_owner && m_owner->running() &&
        (m_owner->request().autoTransfer || activeTarget || m_currentReceipt.actualPid || m_owner->request().pid); // 根API对象也支持显式挂起，不要求已发生迁移。
    const auto transferIntent = m_owner ? m_owner->transferIntent() : Ksword::BehaviorAnalysis::ApiTransferControl::Intent{};
    m_canPause = transferControls && !transferIntent.paused;
    m_canContinue = transferControls && (transferIntent.paused || heldTarget);
    m_canStop = (m_busy && !m_stopping) ||
        (m_currentReceipt.captureRecoveryPending && !m_currentReceipt.captureRecoveryInProgress);
    // 运行期间采集选项冻结，下一次开始时才生效。
    for (QWidget* option : {static_cast<QWidget*>(m_duration), static_cast<QWidget*>(m_networkTraffic),
        static_cast<QWidget*>(m_captureAgentEtw), static_cast<QWidget*>(m_autoTransfer)})
    {
        option->setEnabled(!m_busy);
    }
    if (m_optionsGroup != nullptr)
    {
        m_optionsGroup->setToolTip(m_busy ? sourceText(QStringLiteral("监控进行中，修改的选项在下一次开始时生效。")) : QString());
    }
    publishStartPanelState();
}

// 开始面板：项目是否已打开、收尾入口、启动进度（第 k/9 步，可取消）。
void PassiveApiCapturePane::publishStartPanelState()
{
    if (!m_startPanel)
    {
        return;
    }
    m_startPanel->setProjectAvailable(!m_context.manifest.isEmpty() && !m_context.projectId.isEmpty());
    // 收尾入口：可以直接重试时给“重试收尾”，否则指向后台任务。
    const auto targets = m_owner ? m_owner->targetStates() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{};
    const bool unresolved = std::any_of(targets.begin(), targets.end(), [](const auto& target) { return !target.cleanupComplete; });
    StartRecoveryAction recovery = StartRecoveryAction::None; // 本次要显示的恢复入口。
    if (!m_busy && m_currentReceipt.captureRecoveryPending && !m_currentReceipt.captureRecoveryInProgress)
    {
        recovery = StartRecoveryAction::RetryCleanup;
    }
    else if (!m_busy && m_owner && (m_currentReceipt.cleanupUnconfirmed || unresolved) && !m_currentReceipt.cleanupInProgress)
    {
        recovery = StartRecoveryAction::OpenBackgroundTasks;
    }
    m_startPanel->setRecoveryAction(recovery);
    // 启动进度：实时监控已受理、尚未就绪时显示。
    const bool live = m_owner && (m_owner->request().cooperative || m_owner->request().explicitAttachment || m_owner->request().launched);
    if (m_busy && live && !m_stopping && !m_currentReceipt.cleanupInProgress && !m_currentReceipt.agentReady
        && m_currentReceipt.error.isEmpty())
    {
        const int step = m_currentReceipt.startup ? static_cast<int>(m_currentReceipt.startup->stage) + 1 : 0; // 已完成的步骤数。
        const QString stage = m_currentReceipt.startup ? StartupStageText(m_currentReceipt.startup->stage)
            : sourceText(QStringLiteral("正在准备…"));
        m_startPanel->setStartupProgress(step, kStartupStageCount, stage, true);
    }
    else
    {
        m_startPanel->setStartupProgress(0, 0, {}, false);
    }
}

// 会话详情主文档：本次监控状态、请求或结果来源、规则命中；只使用已发布回执与冻结请求。
ks::ui::FieldDocument PassiveApiCapturePane::receiptDocument() const
{
    ks::ui::FieldDocument document; // 供共享字段视图搜索、复制、导出的唯一正文。
    document.title = QStringLiteral("会话详情");
    const auto yesNo = [](bool value) { return sourceText(value ? QStringLiteral("是") : QStringLiteral("否")); };
    if (!m_owner)
    {
        document.note(QStringLiteral("还没有开始过监控。"));
        return document;
    }
    // 本次监控状态：错误、收尾；新请求失败没有采样时也保留完整首错。
    document.section(QStringLiteral("本次监控"))
        .field(QStringLiteral("状态"), summary())
        .field(QStringLiteral("错误"), DescribeCaptureError(m_currentReceipt.error))
        .field(QStringLiteral("收尾状态"), cleanupSummary())
        .field(QStringLiteral("收尾时出错"), yesNo(m_currentReceipt.captureRecoveryException));
    appendPendingCleanup(document); // 收尾待重试时逐项列出没完成的收尾，与运行屏同一来源。
    if (!m_currentReceipt.captureRecovery.isEmpty())
    {
        document.section(QStringLiteral("收尾重试结果")).field(QStringLiteral("收尾状态"),
            m_currentReceipt.captureRecovery); // 与首次失败正文分别保留，可搜索复制完整内容。
    }
    if (m_resultOwner != m_owner &&
        (m_owner->request().explicitAttachment || m_owner->request().cooperative || m_owner->request().launched))
    {
        // 新请求无采样时单列本轮事实，下面仍保留旧结果的完整来源。
        const auto& request = m_owner->request(); // 本轮确认过的冻结实例和项目。
        const auto attachmentFact = [&](bool value) {
            return !value && m_busy ? sourceText(QStringLiteral("等待结果")) : yesNo(value);
        }; // 已发布的真值立即显示；尚未完成的事实在运行期间不能冒充已确认的否。
        const auto actualPid = request.launched ? m_currentReceipt.actualPid : request.pid; // 本轮冻结来源或真实创建PID。
        const auto actualCreation = request.launched ? m_currentReceipt.actualCreationTime : request.creationTime; // 同实例时间。
        document.section(request.launched ? QStringLiteral("本次启动程序") :
            request.explicitAttachment ? QStringLiteral("本次附加到进程") : QStringLiteral("本次连接已加载组件"))
            .field(QStringLiteral("项目文件"), QDir::toNativeSeparators(request.manifest))
            .field(QStringLiteral("目标 PID"), actualPid ? QString::number(actualPid) : QStringLiteral("—"))
            .field(QStringLiteral("目标启动时间"), LocalTime(actualCreation))
            .field(QStringLiteral("监控时长"), DurationText(request.durationMs));
        AppendStartupProgress(document, m_currentReceipt.startup);
        document.field(QStringLiteral("同时采集 ETW 事件"), yesNo(request.captureAgentEtw));
        if (!m_currentReceipt.networkTraffic.isEmpty())
        {
            document.field(QStringLiteral("网络记录状态（原始）"), m_currentReceipt.networkTraffic);
        }
        if (!m_currentReceipt.agentEtw.isEmpty())
        {
            document.field(QStringLiteral("ETW 记录状态（原始）"), m_currentReceipt.agentEtw); // 原规范全文留在唯一字段源。
        }
        if (request.launched)
        {
            document.field(QStringLiteral("启动的程序"), request.executable)
                .field(QStringLiteral("启动过程（原始）"), m_currentReceipt.launchProgress);
        }
        if (request.explicitAttachment || request.launched)
        {
            document.field(QStringLiteral("已确认目标进程"), attachmentFact(m_currentReceipt.attachmentIdentityVerified))
                .field(QStringLiteral("已尝试装入监控组件"), attachmentFact(m_currentReceipt.agentLoadAttempted))
                .field(QStringLiteral("监控组件已装入"), attachmentFact(m_currentReceipt.agentModuleVerified));
        }
        document.field(QStringLiteral("监控已就绪"), yesNo(m_currentReceipt.agentReady));
        if (!m_startError.isEmpty())
        {
            document.field(QStringLiteral("错误"), m_startError);
        }
        document.section(QStringLiteral("技术信息"))
            .field(QStringLiteral("目标启动时间（FILETIME）"), actualCreation ? QString::number(actualCreation) : QStringLiteral("—"))
            .field(QStringLiteral("拦截覆盖版本"), m_currentReceipt.readyCoverageRevision
                ? QString::number(m_currentReceipt.readyCoverageRevision) : QStringLiteral("—"))
            .field(QStringLiteral("原始错误"), m_currentReceipt.error);
        document.nodes.last().initiallyExpanded = false;
    }
    if (m_resultOwner && m_receipt.sample)
    {
        const auto& request = m_resultOwner->request(); // 不随草稿和当前目录变动。
        const bool live = request.cooperative || request.explicitAttachment || request.launched; // 回执使用实际请求。
        const auto pid = request.launched ? m_receipt.actualPid : request.pid; // 结果所属进程。
        const auto creation = request.launched ? m_receipt.actualCreationTime : request.creationTime; // 同一实例的启动时间。
        document.section(request.launched ? QStringLiteral("启动程序") : request.explicitAttachment ? QStringLiteral("附加到进程") :
            request.cooperative ? QStringLiteral("连接已加载组件") : QStringLiteral("API 日志"))
            .field(QStringLiteral("采样名称"), m_receipt.sample->sample.title)
            .field(QStringLiteral("项目文件"), QDir::toNativeSeparators(request.manifest))
            .field(QStringLiteral("目标 PID"), QString::number(pid))
            .field(QStringLiteral("目标启动时间"), LocalTime(creation));
        if (request.launched)
        {
            document.field(QStringLiteral("启动的程序"), request.executable)
                .field(QStringLiteral("启动过程（原始）"), m_receipt.launchProgress);
        }
        if (live)
        {
            AppendStartupProgress(document, m_receipt.startup);
            if (!m_receipt.targetExitJson.isEmpty())
            {
                document.field(QStringLiteral("目标退出（原始）"), m_receipt.targetExitJson); // 与CLI同文档，复制/导出保留null及查询错误。
            }
            if (!m_receipt.terminationJson.isEmpty())
            {
                document.field(QStringLiteral("结束原因（原始）"), m_receipt.terminationJson);
            }
            // 网络与 ETW 的原始状态由下方 AppendApiTransferProgress 统一追加，这里不再重复。
            document.field(QStringLiteral("同时采集 ETW 事件"), yesNo(m_receipt.captureAgentEtw));
            if (request.explicitAttachment || request.launched)
            {
                // 身份、装载与模块存在各自呈现；任一项均不能代替就绪和当前覆盖核验。
                const auto attachmentFact = [&](bool value) {
                    return !value && m_busy && m_resultOwner == m_owner
                        ? sourceText(QStringLiteral("等待结果")) : yesNo(value);
                }; // 同一运行回调确认后立即显示，未完成字段等待终态而不抢先判断失败。
                document.field(QStringLiteral("已确认目标进程"), attachmentFact(m_receipt.attachmentIdentityVerified))
                    .field(QStringLiteral("已尝试装入监控组件"), attachmentFact(m_receipt.agentLoadAttempted))
                    .field(QStringLiteral("监控组件已装入"), attachmentFact(m_receipt.agentModuleVerified));
            }
            document.field(QStringLiteral("监控时长"), DurationText(request.durationMs));
            if (!m_receipt.transferHandoff.isEmpty())
            {
                document.field(QStringLiteral("自动跟踪（原始）"), m_receipt.transferHandoff); // 单一规范文档供搜索/复制/导出。
            }
            document.field(QStringLiteral("会话 ID"), m_receipt.cooperativeSession ? QString::number(m_receipt.cooperativeSession) : QStringLiteral("—"))
                .field(QStringLiteral("监控已就绪"), yesNo(m_receipt.agentReady))
                .field(QStringLiteral("已卸下 API 拦截"), yesNo(m_receipt.hooksRemoved))
                .field(QStringLiteral("数据已完整读取"), yesNo(m_receipt.cleanPipeEof))
                .field(QStringLiteral("目标已退出"), yesNo(m_receipt.targetExited))
                .field(QStringLiteral("已收尾"), yesNo(m_receipt.cleanupComplete))
                .field(QStringLiteral("已确认的调用"), QString::number(m_receipt.validatedRows));
            AppendApiTransferProgress(document, m_receipt.transferCandidates, m_receipt.evictedTransferWrites,
                m_receipt.latestTransfer ? &*m_receipt.latestTransfer : nullptr,
                m_receipt.networkTraffic, m_receipt.agentEtw);
            // 同一规范文档承载 APC 摘要，显示的仍是已提交原回执。
            AppendApiApcProgress(document, m_receipt.apcTransferCandidates,
                m_receipt.latestApcTransfer ? &*m_receipt.latestApcTransfer : nullptr);
            // 继续使用已发布回执和同一字段宿主，草稿选择不会改变候选来源。
            AppendApiContextProgress(document, m_receipt.contextTransferCandidates,
                m_receipt.latestContextTransfer ? &*m_receipt.latestContextTransfer : nullptr);
        }
        else
        {
            document.field(QStringLiteral("API 日志文件"), QDir::toNativeSeparators(request.path))
                .field(QStringLiteral("会话 ID"), QString::number(request.sessionId))
                .field(QStringLiteral("文件 ID"), m_receipt.fileId)
                .field(QStringLiteral("会话代次"), m_receipt.epoch)
                .field(QStringLiteral("读取状态"), SourceState(m_receipt.sourceState))
                .field(QStringLiteral("已确认的日志行"), QString::number(m_receipt.validatedRows));
        }
        document.field(QStringLiteral("已保存记录"), QString::number(m_receipt.recordedRows))
            .field(QStringLiteral("已保存段数"), QString::number(m_receipt.segment));
        // 规则命中：状态、最近命中和行为释义。
        document.section(QStringLiteral("规则命中"))
            .field(QStringLiteral("命中记录数"), QString::number(m_receipt.ruleMatches))
            .field(QStringLiteral("规则状态"), !m_receipt.ruleConfigError.isEmpty() ? QStringLiteral("规则加载失败")
                : m_receipt.ruleFailed ? QStringLiteral("规则运行出错")
                : m_receipt.latestRuleId.isEmpty() ? QStringLiteral("暂无命中") : QStringLiteral("有命中"), true);
        if (!m_receipt.rulePresetSet.isEmpty())
        {
            document.field(QStringLiteral("规则集"), m_receipt.rulePresetSet);
            document.field(QStringLiteral("SHA-256"), m_receipt.ruleSourceSha256);
        }
        if (!m_receipt.ruleConfigError.isEmpty())
        {
            document.field(QStringLiteral("规则加载错误"), m_receipt.ruleConfigError);
        }
        const QString positionName = live ? QStringLiteral("命中位置（段 / 记录 / 来源序号）")
            : QStringLiteral("命中位置（段 / 记录 / 日志行）"); // 两种来源的第三个坐标含义不同。
        if (!m_receipt.latestRuleId.isEmpty())
        {
            document.field(QStringLiteral("最近命中的规则"), m_receipt.latestRuleId)
                .field(positionName, QStringLiteral("%1 / %2 / %3")
                    .arg(m_receipt.ruleSegment).arg(m_receipt.ruleRawSequence).arg(m_receipt.ruleSourceSequence));
            // 只展示这条坐标实际附带的释义；缺证据时不从普通归类补推断。
            if (m_receipt.latestBehaviors.isEmpty() && !m_receipt.latestBehaviorId.isEmpty())
            {
                document.field(QStringLiteral("行为规则 ID"), m_receipt.latestBehaviorId)
                    .field(QStringLiteral("证据级别"), EvidenceLevelText(m_receipt.latestBehaviorEvidence));
                // 在绘制时选取同一回执携带的语言文本，切换语言无需重新求值。
                const bool useChinese = ks::i18n::LanguageManager::instance().currentLanguageId()
                    .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
                const auto& behaviorSummary = useChinese && !m_receipt.latestBehaviorSummaryZh.isEmpty()
                    ? m_receipt.latestBehaviorSummaryZh : m_receipt.latestBehaviorSummary;
                if (!behaviorSummary.isEmpty())
                {
                    document.field(QStringLiteral("行为释义"), behaviorSummary);
                }
            }
        }
        document.field(QStringLiteral("行为命中数"), QString::number(m_receipt.behaviorMatches));
        document.field(QStringLiteral("只保留了最近部分命中"),
            m_receipt.behaviorMatches > m_receipt.behaviorWindowRows
                ? QStringLiteral("是") : QStringLiteral("否"), true);
        // 原共享字段文档承载全部窗口，搜索、复制和导出与屏幕展示保持一致。
        const bool historyChinese = ks::i18n::LanguageManager::instance().currentLanguageId()
            .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0; // 仅在 UI 线程选择显示语言。
        // 输入一条拥有型命中，向同一详情文档追加释义和来源；搜索、复制和导出保持完整。
        const auto appendBehavior = [&](const PassiveApiBehaviorMatch& behavior)
        {
            document.section(QStringLiteral("行为释义"));
            document.field(QStringLiteral("最近命中的规则"), behavior.ruleId);
            document.field(QStringLiteral("行为规则 ID"), behavior.behaviorId);
            document.field(positionName, QStringLiteral("%1 / %2 / %3")
                .arg(behavior.segment).arg(behavior.rawSequence).arg(behavior.sourceSequence));
            // 每条释义只使用自身原坐标，不把当前最终段或后续草稿挂到旧命中上。
            const auto& text = historyChinese && !behavior.summaryZh.isEmpty()
                ? behavior.summaryZh : behavior.summary; // 中文缺失时显示原默认释义。
            document.field(QStringLiteral("行为释义"), text);
            document.field(QStringLiteral("证据级别"), EvidenceLevelText(behavior.evidence));
            if (!behavior.source.isEmpty())
            {
                document.field(QStringLiteral("规则来源"), behavior.source);
            }
        };
        for (const auto& behavior : m_receipt.recentBehaviors) // 窗口按原包保留，包内规则全部呈现。
        {
            appendBehavior(behavior);
        }
        // 最新原包若已在历史窗口中，不再重复展示其规则；普通分类仍保留自己的原坐标。
        for (const auto& behavior : m_receipt.latestBehaviors) // 最新原包的所有独立命中。
        {
            const bool retained = std::any_of(m_receipt.recentBehaviors.cbegin(), m_receipt.recentBehaviors.cend(),
                [&](const PassiveApiBehaviorMatch& entry) // 通过原包和规则身份判重复，不比较显示文字。
                {
                    return entry.segment == behavior.segment && entry.rawSequence == behavior.rawSequence &&
                        entry.sourceSequence == behavior.sourceSequence && entry.behaviorId == behavior.behaviorId;
                });
            if (!retained)
            {
                appendBehavior(behavior);
            }
        }
        // 技术信息：采样 ID、启动时间原值、覆盖版本与原始错误，默认折叠。
        document.section(QStringLiteral("技术信息"))
            .field(QStringLiteral("采样 ID"), m_receipt.sample->sample.id)
            .field(QStringLiteral("目标启动时间（FILETIME）"), QString::number(creation))
            .field(QStringLiteral("拦截覆盖版本"), m_receipt.readyCoverageRevision ? QString::number(m_receipt.readyCoverageRevision) : QStringLiteral("—"))
            .field(QStringLiteral("原始错误"), m_receipt.error);
        document.nodes.last().initiallyExpanded = false;
    }
    return document;
}

// 语言变化时只重绘当前投影，不对输入值或已受理工作执行写操作。
void PassiveApiCapturePane::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_duration)
    {
        retranslate();
    }
}

// 采集选项的文字和悬停释义；网络选项不显示后端名，写成用户能理解的说法。
void PassiveApiCapturePane::retranslate()
{
    if (m_optionsGroup != nullptr)
    {
        m_optionsGroup->setTitle(sourceText(QStringLiteral("采集选项")));
    }
    m_durationLabel->setText(sourceText(QStringLiteral("监控时长（秒，0 表示一直监控）")));
    m_duration->setSpecialValueText(sourceText(QStringLiteral("一直监控")));
    m_duration->setToolTip(sourceText(QStringLiteral("从监控就绪起计时；0 表示一直监控，直到手动停止或目标退出。")));
    m_networkTrafficLabel->setText(sourceText(QStringLiteral("网络采集")));
    m_networkTraffic->setItemText(0, sourceText(QStringLiteral("不采集"))); // 选项含义是“不采集网络”，避免与“关闭”按钮同译。
    m_networkTraffic->setItemText(1, sourceText(QStringLiteral("抓取原始报文")));
    m_networkTraffic->setItemText(2, sourceText(QStringLiteral("读取防火墙记录")));
    m_networkTraffic->setAccessibleName(m_networkTrafficLabel->text()); // 辅助技术沿可见标签识别来源选择。
    m_networkTraffic->setToolTip(sourceText(QStringLiteral("网络记录与 API 记录保存在同一采样；报文按 PID 归到进程，不解密 HTTPS。")));
    m_captureAgentEtw->setText(sourceText(QStringLiteral("同时采集 ETW 事件")));
    m_captureAgentEtw->setToolTip(sourceText(QStringLiteral("订阅默认 ETW 来源和监控组件事件，沿用“ETW 监控”页的前置筛选；结果保存在同一采样。")));
    m_autoTransfer->setText(sourceText(QStringLiteral("自动跟踪被注入的目标")));
    m_autoTransfer->setToolTip(sourceText(QStringLiteral("目标向其它进程写入并执行代码时，自动在新目标设执行断点并加入监控；命中后保存现场并自动继续。")));
    renderReceipt();
    updateControls();
    if (statusChanged)
    {
        statusChanged();
    }
}
}
