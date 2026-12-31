#include "../Framework.h"
#include "PassiveApiCapturePane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ThemedMessageBox.h"

#include <QTabBar>
#include <QPushButton>
#include <QGroupBox>
#include <QVBoxLayout>
#include <QLabel>
#include <QSpinBox>
#include <QComboBox>
#include <QCheckBox>
#include "../UI/ParameterWorkspace.h"
#include <limits>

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

    // 返回原时限/来源策略控件的单一宿主；只重排控件，不复制模型或配置格式。
    QWidget* PassiveApiCapturePane::takeLiveOptions(QWidget* parent)
    {
        auto* group = new QGroupBox(parent); // 参数页共享分区，原控件自然高度排列。
        auto* layout = new QVBoxLayout(group); // 只有该层负责原来源参数的区内间距。
        for (auto* widget : {static_cast<QWidget*>(m_durationLabel), static_cast<QWidget*>(m_duration),
            static_cast<QWidget*>(m_networkTrafficLabel), static_cast<QWidget*>(m_networkTraffic),
            static_cast<QWidget*>(m_captureAgentEtw), static_cast<QWidget*>(m_autoTransfer)})
        {
            layout->addWidget(widget); // Qt从旧布局移除，仍保留控件身份与全部连接。
        }
        ks::ui::StyleParameterSection(group);
        m_sourceMode->setCurrentIndex(3); // 正式起点使用活采来源，旧JSONL仍可由CLI独立读回。
        return group;
    }

    // 新采样和运行中追加都先解析冻结输入；现场纳入、注入和清退始终属于原采样worker。
    void PassiveApiCapturePane::submitStartDraft(const AnalysisStartDraft& draft)
    {
        if (!targetSubmissionDisabledReason().isEmpty())
        {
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
        const auto threadFailure = ks::i18n::sourceText(QStringLiteral("ResolveApiTargetThread · Win32 %1")); // 在UI线程冻结翻译，工作线程只格式化实际错误码。
        const bool accepted = m_targetOperation->submit<AnalysisStartDraft, PreparedStart>(draft,
            [requestId, threadFailure](const AnalysisStartDraft& frozen, const ks::ui::AsyncOperationToken& token)
            {
                PreparedStart result{frozen}; // 工作线程只消费参数副本，不读取任何控件。
                if (token.isCanceled())
                {
                    return result;
                }
                using Kind = Ksword::BehaviorAnalysis::ApiTargetKind;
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
                            result.error = threadFailure.arg(error);
                            return result;
                        }
                        result.draft.pid = target.target.pid;
                        result.draft.processCreation = target.target.processCreation;
                    }
                    if (target.kind == Kind::Shellcode && !DecodeShellcode(frozen.shellcode, target.shellcode))
                    {
                        result.error = QStringLiteral("shellcode: invalid hexadecimal bytes");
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
                    ? QStringLiteral("analysis target context changed")
                    : !viewReason.isEmpty() ? viewReason : prepared.error); // 不把迟到解析提交给新owner、项目或历史视图。
                return true;
            }, [this](std::exception_ptr)
            {
                m_resolvingTarget = false;
                consumeStartDraft({}, {}, QStringLiteral("start target preparation failed"));
            });
        if (!accepted)
        {
            m_resolvingTarget = false;
            consumeStartDraft(draft, {}, QStringLiteral("start target preparation failed")); // 原异步入口拒绝也回投失败，保留草稿可重试。
        }
    }

    // 消费一次后台解析结果；运行中添加只向原owner发布意图，首次开始沿原异步采集链。
    void PassiveApiCapturePane::consumeStartDraft(const AnalysisStartDraft& draft,
        std::optional<Target> target, const QString& error)
    {
        if (!error.isEmpty())
        {
            m_startError = ks::i18n::sourceText(error); // 已格式化原生错误保留原文，其余固定失败提示按当前语言显示。
            m_failed = true;
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning,
                ks::i18n::sourceText(QStringLiteral("行为分析")), m_startError);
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
                m_startError = ks::i18n::sourceText(QStringLiteral("analysis target request rejected"));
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
        m_startTarget = draft.kind == AnalysisStartKind::PortableExecutable || draft.kind == AnalysisStartKind::PowerShell
            ? std::nullopt : std::move(target); // 首次显式附加也纳入原控制集合；PE/PS不重复创建新进程。
        m_sourceMode->setCurrentIndex(draft.kind == AnalysisStartKind::PortableExecutable ||
            draft.kind == AnalysisStartKind::PowerShell ? 3 : 2);
        start();
    }

    // 输入来自本页现有生命周期与冻结项目；传出可直接用于禁用提示的原因，不访问现场。
    QString PassiveApiCapturePane::targetSubmissionDisabledReason() const
    {
        using ks::i18n::sourceText;
        if ((!m_busy && m_currentReceipt.cleanupUnconfirmed) || m_currentReceipt.cleanupInProgress)
        {
            return sourceText(QStringLiteral("本次监控清退未确认，暂不能再次开始"));
        }
        if (m_owner)
        {
            const auto targets = m_owner->targetStates(); // 失败的追加请求仍由原owner清退，clean前不能再次追加。
            if (std::any_of(targets.begin(), targets.end(), [](const auto& target)
                { return !target.cleanupComplete && (target.error || !target.active ||
                    target.stage == Ksword::BehaviorAnalysis::ApiTargetStage::CleanupPending); }))
            {
                return sourceText(QStringLiteral("本次监控清退未确认，暂不能再次开始"));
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
            return sourceText(QStringLiteral("当前项目与活动采样不一致，请返回活动项目后添加目标。"));
        }
        if (m_stopping || m_resolvingTarget || m_confirming || m_etwBusy ||
            (m_busy && (!m_owner || !m_owner->running())))
        {
            return sourceText(QStringLiteral("已有监控会话在运行或启动中。"));
        }
        if (!m_registered || m_nextTargetRequest == std::numeric_limits<quint64>::max())
        {
            return sourceText(QStringLiteral("当前无法启动监控。"));
        }
        if (m_context.manifest.isEmpty() || m_context.projectId.isEmpty() || m_context.revisionId.isEmpty())
        {
            return sourceText(QStringLiteral("请先创建或打开行为分析项目。"));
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
            case Stage::Queued: stage = sourceText(QStringLiteral("已排队")); break;
            case Stage::Resolving: stage = sourceText(QStringLiteral("正在核验目标身份")); break;
            case Stage::Attaching: stage = sourceText(QStringLiteral("正在附加目标")); break;
            case Stage::WaitingOwner:
                stage = sourceText(!target.ownerReady ? QStringLiteral("等待调试就绪")
                    : !target.agentReady ? QStringLiteral("等待 Agent 就绪") : QStringLiteral("目标已就绪"));
                break;
            case Stage::WaitingAgent: stage = sourceText(QStringLiteral("等待 Agent 就绪")); break;
            case Stage::Ready: stage = sourceText(QStringLiteral("目标已就绪")); break;
            case Stage::Failed: stage = sourceText(QStringLiteral("目标准备失败")); break;
            case Stage::Cancelled: stage = sourceText(QStringLiteral("目标准备已取消")); break;
            case Stage::CleanupPending: stage = sourceText(QStringLiteral("目标清退未确认")); break;
            }
            if ((!m_busy || !target.active) && target.stage != Stage::Failed && target.stage != Stage::Cancelled)
            {
                // worker已结束后不再显示等待或Ready；原目标账仍保留独立未清责任。
                stage = sourceText(!target.cleanupComplete ? QStringLiteral("目标清退未确认")
                    : m_currentReceipt.cleanupComplete ? QStringLiteral("目标已清退") : QStringLiteral("目标已停止"));
            }
            auto text = sourceText(QStringLiteral("目标请求 %1 · PID %2 · TID %3 · %4"))
                .arg(target.requestId).arg(target.target.pid).arg(target.target.tid).arg(stage); // 身份来自创建/附加后的已核验回执。
            if (m_busy && !m_stopping && m_owner->running() && PassiveApiCaptureOwner::canReleaseTarget(target))
            {
                text += u'\n' + sourceText(QStringLiteral("已按启动选项保留挂起；请使用继续全部成员。"));
            }
            else if (m_busy && !m_stopping && m_owner->running() && target.active && target.heldForUser && !target.error)
            {
                text += u'\n' + sourceText(QStringLiteral("已保留挂起，等待目标准备完成。")); // bootstrap已持有不代表owner和Agent都Ready。
            }
            if (target.error)
            {
                text += sourceText(QStringLiteral(" · Win32 %1")).arg(target.error);
            }
            if (!target.active && target.cleanupComplete &&
                (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
            {
                text += u'\n' + sourceText(QStringLiteral("目标已清退")); // 清退完成不抹掉原准备失败或取消的原因。
            }
            if (!target.cleanupComplete && (target.stage == Stage::Failed || target.stage == Stage::Cancelled))
            {
                text += u'\n' + sourceText(QStringLiteral("目标清退未确认")); // 未确认事实不承诺不存在的清退重试入口。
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
            text = sourceText(QStringLiteral("原会话清退未确认，可再次点击停止重试"));
        }
        else if (m_currentReceipt.cleanupInProgress)
        {
            text = sourceText(QStringLiteral("正在清退本次监控"));
        }
        else if (!m_busy && (m_currentReceipt.cleanupUnconfirmed || unresolved))
        {
            text = sourceText(QStringLiteral("本次监控清退未确认，暂不能再次开始"));
        }
        else if (!m_busy && !m_currentReceipt.cleanupUnconfirmed && (m_currentReceipt.cleanupComplete ||
            m_currentReceipt.launchCleanupComplete == true || !m_currentReceipt.captureRecovery.isEmpty()))
        {
            text = sourceText(QStringLiteral("本次监控清退已确认"));
        }
        if (m_currentReceipt.launchCleanupError)
        {
            text += u'\n' + sourceText(QStringLiteral("入口清退错误 · Win32 %1")).arg(m_currentReceipt.launchCleanupError);
        }
        return text;
    }
}
