#include "../Framework.h"
#include "PassiveApiCapturePane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ThemedMessageBox.h"

#include <QGroupBox>
#include <QVBoxLayout>
#include <QLabel>
#include <QSpinBox>
#include <QComboBox>
#include <QCheckBox>
#include <QPointer>
#include "../UI/ParameterWorkspace.h"
#include <algorithm>
#include <limits>
#include <vector>

namespace ks::behavior_analysis
{
    namespace
    {
        using Target = Ksword::BehaviorAnalysis::ApiTargetRequest;

        // 原异步任务的拥有型结果，解析失败保留输入草稿，不发生系统写操作。
        struct PreparedStart
        {
            AnalysisStartDraft draft; // 点击时冻结的全部起点参数。
            std::optional<Target> target; // 附加线程或shellcode的明确请求。
            QString error; // 原生解析或用户输入错误，回到原位显示。
        };

        // 输入用户十六进制字节；接受空白及0x前缀，拒绝奇数半字节或非字节内容。
        bool DecodeShellcode(const QString& text, std::vector<std::uint8_t>& bytes)
        {
            int high = -1; // 尚未拼成完整字节的高半字节。
            for (qsizetype index = 0; index < text.size(); ++index)
            {
                const auto character = text.at(index); // 当前原用户字符，不生成额外字节。
                if (character.isSpace() || character == u',' || character == u'{' || character == u'}')
                {
                    if (high >= 0)
                    {
                        return false;
                    }
                    continue;
                }
                if (high < 0 && character == u'0' && index + 1 < text.size() && text.at(index + 1).toLower() == u'x')
                {
                    ++index; // 只跳过完整字节之前的显式前缀。
                    continue;
                }
                const auto lower = character.toLower().unicode(); // 十六进制数字仅使用ASCII范围。
                const int digit = lower >= u'0' && lower <= u'9' ? lower - u'0'
                    : lower >= u'a' && lower <= u'f' ? lower - u'a' + 10 : -1;
                if (digit < 0)
                {
                    return false;
                }
                if (high < 0)
                {
                    high = digit;
                }
                else
                {
                    bytes.push_back(static_cast<std::uint8_t>((high << 4) | digit));
                    high = -1;
                }
            }
            return high < 0 && !bytes.empty();
        }
    }

    // 创建“采集选项”分区（时长、网络、ETW、窗口截图、自动跟踪）交给开始面板；只重排控件，不复制模型或配置格式。
    // parent 为开始面板时，同时接上启动进度的取消入口和“重试收尾”入口；只调用一次。
    QWidget* PassiveApiCapturePane::takeLiveOptions(QWidget* parent)
    {
        if (m_optionsGroup != nullptr)
        {
            return m_optionsGroup; // 选项控件只有一份，重复调用返回同一分区。
        }
        m_optionsGroup = new QGroupBox(parent); // 参数页共享分区，原控件自然高度排列。
        auto* layout = new QVBoxLayout(m_optionsGroup); // 只有该层负责采集选项的区内间距。
        for (auto* widget : {static_cast<QWidget*>(m_durationLabel), static_cast<QWidget*>(m_duration),
            static_cast<QWidget*>(m_networkTrafficLabel), static_cast<QWidget*>(m_networkTraffic),
            static_cast<QWidget*>(m_captureAgentEtw), static_cast<QWidget*>(m_captureScreenshots), static_cast<QWidget*>(m_autoTransfer)})
        {
            layout->addWidget(widget); // Qt从旧布局移除，仍保留控件身份与全部连接。
        }
        ks::ui::StyleParameterSection(m_optionsGroup);
        // 开始面板不是 Q_OBJECT 类，用 dynamic_cast 识别；其它宿主只拿到选项分区。
        m_startPanel = dynamic_cast<BehaviorAnalysisStartPanel*>(parent);
        if (m_startPanel)
        {
            const QPointer<PassiveApiCapturePane> guard(this); // 面板回调只在本控制器仍存活时生效。
            m_startPanel->retryCleanupRequested = [guard]()
            {
                if (guard)
                {
                    guard->stop(); // 收尾未确认时 stop() 走原会话的重试路径。
                }
            };
            m_startPanel->cancelStartRequested = [guard]()
            {
                if (guard)
                {
                    guard->cancelStartup(); // 启动阶段取消：请求原会话停止并撤销已做的准备（与运行屏进度行同一入口）。
                }
            };
        }
        retranslate(); // 分区标题与选项文字。
        return m_optionsGroup;
    }

    // 启动阶段取消：有进行中的监控且还没开始停止时，请求原会话停止并撤销已做的准备；其余情况不做任何事。
    void PassiveApiCapturePane::cancelStartup()
    {
        if (m_busy && !m_stopping)
        {
            stop();
        }
    }

    // 开始面板：项目是否已打开、收尾入口、启动进度（第 k/9 步，可取消）；启动进度变化时另行通知运行屏。
    void PassiveApiCapturePane::publishStartPanelState()
    {
        const auto progress = startupProgress(); // 开始面板与运行屏共用的启动进度；total 为 0 表示不在启动阶段。
        if (m_startPanel)
        {
            m_startPanel->setProjectAvailable(!m_context.manifest.isEmpty() && !m_context.projectId.isEmpty());
            // 收尾入口：可以直接重试时给“重试收尾”，否则指向后台任务。
            const auto targets = m_owner ? m_owner->targetStates() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{};
            const bool unresolved = std::any_of(targets.begin(), targets.end(),
                [](const auto& target) { return !target.cleanupComplete; }); // 是否有目标的收尾还没完成。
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
            // 启动进度：实时监控已受理、尚未就绪时显示“第 k/9 步”并可取消；total 为 0 时收起进度行。
            m_startPanel->setStartupProgress(progress.step, progress.total, progress.stage, progress.total > 0);
        }
        // 值变化才通知，避免每次刷新按钮资格都重排运行屏的进度行。
        if (progress != m_publishedStartupProgress)
        {
            m_publishedStartupProgress = progress;
            if (startupProgressChanged)
            {
                startupProgressChanged();
            }
        }
    }

    // 新采样和运行中追加都先解析冻结输入；现场纳入、注入和清退始终属于原采样worker。
    void PassiveApiCapturePane::submitStartDraft(const AnalysisStartDraft& draft)
    {
        if (!targetSubmissionDisabledReason().isEmpty())
        {
            return;
        }
        if (draft.kind == AnalysisStartKind::EtwProvider)
        {
            return; // “仅 ETW”由总览的单源 ETW 会话处理，不经过 API 采集控制器。
        }
        if (m_busy && (draft.kind == AnalysisStartKind::CooperativeProcess || draft.kind == AnalysisStartKind::JsonlFollow))
        {
            // 连接与跟随只能作为一次新监控开始，不能追加到正在进行的监控。
            consumeStartDraft(draft, {}, ks::i18n::sourceText(QStringLiteral("监控进行中只能添加启动、附加、Shellcode 或线程目标。")));
            return;
        }
        const auto requestId = ++m_nextTargetRequest; // 一次点击对应唯一请求号，原worker按号拒绝重放。
        const auto expectedOwner = m_owner; // 追加期间原会话退出后不能改成新采样。
        const bool adding = m_busy;
        const auto projectManifest = m_context.manifest; // 异步解析前冻结本次显式目标所属项目。
        const auto projectId = m_context.projectId;
        const auto revision = m_context.revisionId;
        m_resolvingTarget = true;
        updateControls();
        if (statusChanged)
        {
            statusChanged();
        }
        // 在UI线程冻结翻译，工作线程只格式化实际编号和错误码。
        const auto threadFailure = ks::i18n::sourceText(
            QStringLiteral("找不到线程 %1：线程可能已退出或没有权限，请刷新线程列表后重选（Win32 %2）。"));
        const auto threadMismatch = ks::i18n::sourceText(QStringLiteral("线程 %1 不属于所选进程，请重新选择线程。"));
        const auto shellcodeInvalid = ks::i18n::sourceText(
            QStringLiteral("输入的字节格式不对：只能是成对的十六进制数字，可用空格或逗号分隔。"));
        const bool accepted = m_targetOperation->submit<AnalysisStartDraft, PreparedStart>(draft,
            [requestId, threadFailure, threadMismatch, shellcodeInvalid](const AnalysisStartDraft& frozen,
                const ks::ui::AsyncOperationToken& token)
            {
                PreparedStart result{frozen}; // 工作线程只消费参数副本，不读取任何控件。
                if (token.isCanceled())
                {
                    return result;
                }
                using Kind = Ksword::BehaviorAnalysis::ApiTargetKind;
                if (frozen.kind == AnalysisStartKind::CooperativeProcess || frozen.kind == AnalysisStartKind::JsonlFollow)
                {
                    return result; // 连接与跟随没有初始目标请求，进程身份由开始请求本身携带。
                }
                if (frozen.kind == AnalysisStartKind::ExistingThread || frozen.kind == AnalysisStartKind::Shellcode ||
                    frozen.kind == AnalysisStartKind::AttachProcess)
                {
                    result.target.emplace();
                    auto& target = *result.target; // 同次请求的拥有型输入，尚未具备控制资格。
                    target.requestId = requestId;
                    target.kind = frozen.kind == AnalysisStartKind::ExistingThread ? Kind::Thread
                        : frozen.kind == AnalysisStartKind::Shellcode ? Kind::Shellcode : Kind::Process;
                    target.target.pid = frozen.pid;
                    target.target.processCreation = frozen.processCreation;
                    target.wholeProcess = frozen.monitorWholeProcess;
                    if (target.kind == Kind::Thread)
                    {
                        std::uint32_t error = 0; // 原线程句柄解析产生的准确Win32失败码。
                        if (!Ksword::BehaviorAnalysis::ResolveApiTargetThread(frozen.tid, target.target, error))
                        {
                            result.error = threadFailure.arg(frozen.tid).arg(error);
                            return result;
                        }
                        // 开始面板先选进程再选线程；解析出的所属进程必须就是所选进程。
                        if (frozen.pid != 0 && (target.target.pid != frozen.pid ||
                            (frozen.processCreation != 0 && target.target.processCreation != frozen.processCreation)))
                        {
                            result.error = threadMismatch.arg(frozen.tid);
                            return result;
                        }
                        result.draft.pid = target.target.pid;
                        result.draft.processCreation = target.target.processCreation;
                    }
                    if (target.kind == Kind::Shellcode && !DecodeShellcode(frozen.shellcode, target.shellcode))
                    {
                        result.error = shellcodeInvalid;
                    }
                }
                else
                {
                    // 开始与运行中添加共用完整草稿；首次PE/PS仍由原launch入口处理此选择。
                    result.target.emplace();
                    auto& target = *result.target; // 追加启动请求只在原采集worker创建进程。
                    target.requestId = requestId;
                    target.kind = frozen.kind == AnalysisStartKind::PowerShell ? Kind::PowerShell : Kind::LaunchImage;
                    target.executable = frozen.executable.toStdWString();
                    target.powerShellCommand = frozen.command.toStdWString();
                    target.launchOptions.arguments = frozen.withArguments ? frozen.arguments.toStdWString() : std::wstring();
                    target.launchOptions.administrator = frozen.administrator;
                    target.launchOptions.explorerParent = frozen.explorerParent;
                    target.launchOptions.explicitIdentity = true;
                    target.hold = frozen.holdAtStart;
                }
                return result;
            }, [this, expectedOwner, adding, projectManifest, projectId, revision](const PreparedStart& prepared, quint64)
            {
                m_resolvingTarget = false;
                const bool sameRequest = adding == m_busy && expectedOwner == m_owner && projectManifest == m_context.manifest &&
                    projectId == m_context.projectId && revision == m_context.revisionId;
                const auto viewReason = adding && targetContextDisabledReason
                    ? targetContextDisabledReason() : QString(); // 准备期间切到历史结果也撤销本次追加资格。
                consumeStartDraft(prepared.draft, prepared.target, !sameRequest
                    ? ks::i18n::sourceText(QStringLiteral("准备目标期间项目或监控状态已变化，请重新确认后再试。"))
                    : !viewReason.isEmpty() ? viewReason : prepared.error); // 不把迟到解析提交给新owner、项目或历史视图。
                return true;
            }, [this](std::exception_ptr)
            {
                m_resolvingTarget = false;
                consumeStartDraft({}, {}, ks::i18n::sourceText(QStringLiteral("准备监控目标时出错，请重试。")));
            });
        if (!accepted)
        {
            m_resolvingTarget = false;
            // 原异步入口拒绝也回投失败，保留草稿可重试。
            consumeStartDraft(draft, {}, ks::i18n::sourceText(QStringLiteral("准备监控目标时出错，请重试。")));
        }
    }

    // 消费一次后台解析结果；运行中添加只向原owner发布意图，首次开始沿原异步采集链。
    void PassiveApiCapturePane::consumeStartDraft(const AnalysisStartDraft& draft,
        std::optional<Target> target, const QString& error)
    {
        if (!error.isEmpty())
        {
            m_startError = error; // 调用方已按当前语言写好“发生了什么 + 怎么办”。
            m_failed = true;
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning,
                ks::i18n::sourceText(m_busy ? QStringLiteral("无法添加目标") : QStringLiteral("无法开始监控")), m_startError);
            updateControls();
            if (statusChanged)
            {
                statusChanged(); // 首次失败也更新正式启动页，旧采样回执继续保留。
            }
            return;
        }
        if (m_busy)
        {
            m_startError.clear(); // 下一次明确追加不继承上次提交失败。
            if (!m_owner || m_stopping || !target || !m_owner->requestTarget(std::move(*target)))
            {
                m_startError = ks::i18n::sourceText(QStringLiteral("正在进行的监控没有接受这个目标，请稍后重试。"));
                m_failed = true;
            }
            else
            {
                m_failed = false; // 新请求已被原worker接纳，先前输入失败不污染本次生命周期。
            }
            updateControls();
            if (statusChanged)
            {
                statusChanged();
            }
            return;
        }
        m_startDraft = draft; // 首次启动与原配置、归档和项目身份在start中一起冻结。
        const bool noInitialTarget = draft.kind == AnalysisStartKind::PortableExecutable
            || draft.kind == AnalysisStartKind::PowerShell || draft.kind == AnalysisStartKind::CooperativeProcess
            || draft.kind == AnalysisStartKind::JsonlFollow; // 这些方式没有额外的初始目标请求。
        m_startTarget = noInitialTarget ? std::nullopt : std::move(target); // 首次显式附加也纳入原控制集合；PE/PS不重复创建新进程。
        start();
    }

    // 输入来自本页现有生命周期与冻结项目；传出可直接用于禁用提示的原因，不访问现场。
    QString PassiveApiCapturePane::targetSubmissionDisabledReason() const
    {
        using ks::i18n::sourceText;
        if ((!m_busy && m_currentReceipt.cleanupUnconfirmed) || m_currentReceipt.cleanupInProgress)
        {
            return m_currentReceipt.cleanupInProgress
                ? sourceText(QStringLiteral("正在结束上次监控并恢复目标，请稍候。"))
                : sourceText(QStringLiteral("上次监控的收尾还没有完成，暂时不能开始新的监控。"));
        }
        if (m_owner)
        {
            const auto targets = m_owner->targetStates(); // 失败的追加请求仍由原owner收尾，完成前不能再次追加。
            if (std::any_of(targets.begin(), targets.end(), [](const auto& target)
                { return !target.cleanupComplete && (target.error || !target.active ||
                    target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending); }))
            {
                return sourceText(QStringLiteral("有目标的收尾还没有完成，暂时不能添加或开始。"));
            }
        }
        if (targetContextDisabledReason)
        {
            const auto reason = targetContextDisabledReason(); // 与点击和异步消费共用宿主已发布视图身份。
            if (!reason.isEmpty())
            {
                return reason;
            }
        }
        if (m_busy && m_owner && (m_owner->request().manifest != m_context.manifest ||
            m_owner->request().projectId != m_context.projectId))
        {
            return sourceText(QStringLiteral("正在进行的监控属于另一个项目，请切回那个项目后再添加目标。"));
        }
        if (m_stopping)
        {
            return sourceText(QStringLiteral("正在停止监控，请稍候。"));
        }
        if (m_resolvingTarget || m_etwBusy || (m_busy && (!m_owner || !m_owner->running())))
        {
            return sourceText(QStringLiteral("已有监控正在启动，请等它就绪后再操作。"));
        }
        if (!m_registered || m_nextTargetRequest == std::numeric_limits<quint64>::max())
        {
            return sourceText(QStringLiteral("后台任务登记失败，暂时无法开始监控，请重启 KSword 后再试。"));
        }
        if (m_context.manifest.isEmpty() || m_context.projectId.isEmpty() || m_context.revisionId.isEmpty())
        {
            return sourceText(QStringLiteral("请先新建或打开项目。"));
        }
        return {};
    }

    // 读取原控制器纯值；传出当前语言的目标摘要，原场景对象/句柄始终留在采样worker。
    QString PassiveApiCapturePane::targetSummary() const
    {
        using ks::i18n::sourceText;
        if (!m_owner)
        {
            return {};
        }
        const auto targets = m_owner->targetStates(); // 同轮已接纳目标，按请求号保存。
        if (targets.empty())
        {
            return {};
        }
        QStringList summaries; // 保留每次失败及未结清责任；后加目标成功不隐藏前一请求。
        for (const auto& target : targets)
        {
            using Stage = Ksword::BehaviorAnalysis::ApiTargetStage;
            if (&target != &targets.back() && !target.error && target.stage != Stage::Failed &&
                target.stage != Stage::Cancelled && target.stage != Stage::CleanupPending &&
                (m_busy || target.cleanupComplete))
            {
                continue;
            }
            QString stage; // 原状态枚举对应的可读文案，不解析JSON诊断字符串。
            switch (target.stage)
            {
            case Stage::Queued: stage = sourceText(QStringLiteral("排队中")); break;
            case Stage::Resolving: stage = sourceText(QStringLiteral("正在确认目标进程")); break;
            case Stage::Attaching: stage = sourceText(QStringLiteral("正在附加")); break;
            case Stage::WaitingOwner:
                stage = sourceText(!target.ownerReady ? QStringLiteral("等待调试就绪")
                    : !target.agentReady ? QStringLiteral("等待监控组件就绪") : QStringLiteral("已就绪"));
                break;
            case Stage::WaitingAgent: stage = sourceText(QStringLiteral("等待监控组件就绪")); break;
            case Stage::Ready: stage = sourceText(QStringLiteral("已就绪")); break;
            case Stage::Failed: stage = sourceText(QStringLiteral("准备失败")); break;
            case Stage::Cancelled: stage = sourceText(QStringLiteral("已取消")); break;
            case Stage::CleanupPending: stage = sourceText(QStringLiteral("收尾未完成")); break;
            }
            if ((!m_busy || !target.active) && target.stage != Stage::Failed && target.stage != Stage::Cancelled)
            {
                // worker已结束后不再显示等待或就绪；原目标仍保留独立的收尾责任。
                stage = sourceText(!target.cleanupComplete ? QStringLiteral("收尾未完成")
                    : m_currentReceipt.cleanupComplete ? QStringLiteral("已收尾") : QStringLiteral("已停止"));
            }
            // 目标身份来自创建/附加后的已确认回执；TID 为 0 表示整个进程，不显示。
            auto text = target.target.tid != 0
                ? sourceText(QStringLiteral("目标 #%1：PID %2 · TID %3 · %4"))
                    .arg(target.requestId).arg(target.target.pid).arg(target.target.tid).arg(stage)
                : sourceText(QStringLiteral("目标 #%1：PID %2 · %3"))
                    .arg(target.requestId).arg(target.target.pid).arg(stage);
            if (m_busy && !m_stopping && m_owner->running() && PassiveApiCaptureOwner::canReleaseTarget(target))
            {
                text += u'\n' + sourceText(QStringLiteral("按启动选项保持暂停中；点“继续全部成员”让它运行。"));
            }
            else if (m_busy && !m_stopping && m_owner->running() && target.active && target.heldForUser && !target.error)
            {
                text += u'\n' + sourceText(QStringLiteral("保持暂停中，等待目标准备完成。")); // 已暂停不代表调试与监控组件都已就绪。
            }
            if (target.error)
            {
                text += sourceText(QStringLiteral("（Win32 %1）")).arg(target.error);
            }
            if (!target.active && target.cleanupComplete &&
                (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
            {
                text += u'\n' + sourceText(QStringLiteral("这个目标已收尾。")); // 收尾完成不抹掉原准备失败或取消的原因。
            }
            if (!target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
            {
                text += u'\n' + sourceText(QStringLiteral("这个目标的收尾还没有完成。")); // 未确认事实不承诺不存在的重试入口。
            }
            summaries.push_back(text);
        }
        return summaries.join(u'\n');
    }

    // 输入原worker发布的本次回执；返回清退进度/确认/未确认，不把bootstrapClean当作全链clean。
    QString PassiveApiCapturePane::cleanupSummary() const
    {
        using ks::i18n::sourceText;
        QString text; // 本次恢复责任的显示值，未进入采集调用时保持为空。
        const auto targets = m_owner ? m_owner->targetStates() : std::vector<Ksword::BehaviorAnalysis::ApiTargetState>{};
        const bool unresolved = std::any_of(targets.begin(), targets.end(),
            [](const auto& target) { return !target.cleanupComplete; }); // 根回执不能覆盖原追加目标的清退责任。
        if (m_currentReceipt.captureRecoveryPending && !m_currentReceipt.captureRecoveryInProgress)
        {
            text = sourceText(QStringLiteral("收尾没有完成，可点“重试收尾”再试一次。"));
        }
        else if (m_currentReceipt.cleanupInProgress)
        {
            text = sourceText(QStringLiteral("正在结束并恢复目标…"));
        }
        else if (!m_busy && (m_currentReceipt.cleanupUnconfirmed || unresolved))
        {
            text = sourceText(QStringLiteral("收尾没有完成，可在“后台任务”里重试；完成前不能开始新的监控。"));
        }
        else if (!m_busy && !m_currentReceipt.cleanupUnconfirmed && (m_currentReceipt.cleanupComplete ||
            m_currentReceipt.launchCleanupComplete == true || !m_currentReceipt.captureRecovery.isEmpty()))
        {
            text = sourceText(QStringLiteral("已结束并恢复目标。"));
        }
        if (m_currentReceipt.launchCleanupError)
        {
            text += u'\n' + sourceText(QStringLiteral("恢复启动入口时出错（Win32 %1）。")).arg(m_currentReceipt.launchCleanupError);
        }
        return text;
    }
}
