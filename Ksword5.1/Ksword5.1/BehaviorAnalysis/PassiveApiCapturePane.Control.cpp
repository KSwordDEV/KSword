#include "../Framework.h"
#include "PassiveApiCapturePane.h"

#include "../Internationalization/LanguageManager.h"

namespace ks::behavior_analysis
{
    // 只读查询转交同一实际owner；结果为占用而非新控制动作的授权。
    bool PassiveApiCapturePane::captureOwnsTarget(std::uint32_t pid, std::uint64_t creation) const
    {
        return (m_owner && m_owner->captureOwnsTarget(pid, creation)) ||
            (m_resultOwner && m_resultOwner != m_owner && m_resultOwner->captureOwnsTarget(pid, creation));
    }

    // 输入强实例，返回对应owner当前发布的拥有型回执；停止期间也保留真实sample及段水位。
    std::optional<PassiveApiCaptureReceipt> PassiveApiCapturePane::captureOwnerReceipt(
        std::uint32_t pid, std::uint64_t creation) const
    {
        if (m_owner)
        {
            const auto receipt = m_owner->captureOwnerReceipt(pid, creation); // 当前owner必须真实匹配才可返回。
            if (receipt)
            {
                return receipt;
            }
        }
        return m_resultOwner && m_resultOwner != m_owner
            ? m_resultOwner->captureOwnerReceipt(pid, creation) : std::nullopt;
    }

    // 输入为当前UI动作状态，输出值供总览工具条使用；状态不授予其它会话控制权。
    ApiCaptureToolbarState PassiveApiCapturePane::toolbarState() const
    {
        ApiCaptureToolbarState state; // 复用 updateControls 已按真实请求计算的资格。
        state.canPause = m_canPause;
        state.canContinue = m_canContinue;
        state.canStop = m_canStop;
        if (m_owner)
        {
            const auto network = m_owner->networkIsolationSnapshot(); // 同worker已发布的独立网络快照。
            state.canDisconnect = network.canDisconnect;
            state.canRestoreNetwork = network.canRestore;
            using ks::i18n::sourceText;
            state.networkStatus = network.cleanupPending
                ? sourceText(QStringLiteral("恢复网络没有完成，可再点“恢复分析目标网络”重试"))
                : network.pending ? sourceText(QStringLiteral("正在处理网络操作…"))
                : network.disconnected ? sourceText(QStringLiteral("分析目标已断网（新连接被阻止）"))
                : network.partial ? sourceText(QStringLiteral("部分分析目标已断网"))
                : sourceText(QStringLiteral("分析目标网络正常"));
            if (!network.success || !network.requestSucceeded)
            {
                state.networkStatus += sourceText(QStringLiteral(" · 网络操作失败（%2 · Win32 %1）"))
                    .arg(network.win32Error).arg(network.stage);
            }
        }
        return state;
    }

    // 总览和原按钮共用这一入口；动作受理后只更新意图，真实Held继续由后端回投。
    bool PassiveApiCapturePane::requestTransferPause(bool paused)
    {
        const auto state = toolbarState(); // 点击时冻结本轮可用性，避免旧工具条状态越权。
        if (!m_busy || m_stopping || !m_owner || !(paused ? state.canPause : state.canContinue))
        {
            return false;
        }
        const bool accepted = m_owner->requestTransferPause(paused); // 仍由同一个采样owner串行应用。
        updateControls();
        if (statusChanged)
        {
            statusChanged();
        }
        return accepted;
    }

    // 输入节点强实例，输出同一采样原owner发布的能力；历史结果保留但不授予控制权。
    std::optional<ApiCaptureMemberState> PassiveApiCapturePane::transferMember(quint32 pid, quint64 creationTime) const
    {
        if (!m_busy || m_stopping || !m_owner)
        {
            return std::nullopt;
        }
        const auto member = m_owner->transferMember(pid, creationTime); // 不执行I/O或现场枚举。
        if (!member || !member->active)
        {
            return std::nullopt;
        }
        const auto& request = m_owner->request(); // 与原owner相同寿命的冻结请求。
        return ApiCaptureMemberState{request.manifest, request.projectId, *member};
    }

    // 与 transferMember 同一资格：只返回原owner已发布且仍活动的成员，附本轮冻结的项目身份。
    QVector<ApiCaptureMemberState> PassiveApiCapturePane::transferMembers() const
    {
        QVector<ApiCaptureMemberState> result; // 全部活动成员的值副本。
        if (!m_busy || m_stopping || !m_owner)
        {
            return result;
        }
        const auto& request = m_owner->request(); // 与原owner相同寿命的冻结请求。
        for (const auto& member : m_owner->transferMembers())
        {
            if (member.active)
            {
                result.push_back(ApiCaptureMemberState{request.manifest, request.projectId, member});
            }
        }
        return result;
    }

    // 输入菜单点击时的成员归属和动作；当前项目草稿不能改写原请求目标。
    bool PassiveApiCapturePane::requestTransferMember(const ApiCaptureMemberState& expected,
        Ksword::BehaviorAnalysis::ApiTransferControl::MemberAction action)
    {
        if (!m_busy || m_stopping || !m_owner || m_owner->request().manifest != expected.manifest ||
            m_owner->request().projectId != expected.projectId)
        {
            return false;
        }
        const bool accepted = m_owner->requestTransferMember(expected.member, action); // 原owner再次校验代次。
        updateControls();
        if (statusChanged)
        {
            statusChanged();
        }
        return accepted;
    }

    // 输入完整线程/owner身份，返回本轮实际事实；历史结果没有独立控制权。
    std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState> PassiveApiCapturePane::transferThread(
        const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target) const
    {
        return m_busy && !m_stopping && m_owner ? m_owner->transferThread(target) : std::nullopt;
    }

    // 输入点击冻结的项目、成员和线程；目录及owner逐项匹配后才交给原owner发布意图。
    bool PassiveApiCapturePane::requestTransferThread(const ApiCaptureMemberState& expected,
        const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target,
        Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction action)
    {
        const auto& member = expected.member; // 调用方的强成员必须与线程目标完整一致。
        if (!m_busy || m_stopping || !m_owner || m_owner->request().manifest != expected.manifest ||
            m_owner->request().projectId != expected.projectId || member.pid != target.pid ||
            member.creationFileTime != target.processCreation || member.sampleId != target.sampleId ||
            member.sessionId != target.sessionId || member.epoch != target.epoch ||
            member.backendInstanceId != target.backendInstanceId)
        {
            return false;
        }
        const bool accepted = m_owner->requestTransferThread(target, action); // 原控制器再次核对当前owner。
        if (statusChanged)
        {
            statusChanged(); // 仅刷新既有状态入口，不另起轮询或控制任务。
        }
        return accepted;
    }

    // 编辑器只读原worker值邮箱；停止期间不向下一次动作授予旧成员资格。
    std::optional<CaptureExecutionSnapshot> PassiveApiCapturePane::captureExecution(
        quint32 pid, quint64 creationTime) const
    {
        return m_busy && !m_stopping && m_owner ? m_owner->captureExecution(pid, creationTime) : std::nullopt;
    }

    // 已提交请求在停止后仍回读结果owner；不使用该回执作为下一次动作的票据。
    std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState> PassiveApiCapturePane::captureExecutionState(
        const CaptureExecutionSnapshot& expected) const
    {
        if (m_owner)
        {
            const auto state = m_owner->captureExecutionState(expected); // 优先当前原worker的实际终态。
            if (state)
            {
                return state;
            }
        }
        return m_resultOwner ? m_resultOwner->captureExecutionState(expected) : std::nullopt;
    }

    // 请求冻结原项目和owner；实际执行仍通过采样任务原有串行消费路径。
    std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest> PassiveApiCapturePane::requestCaptureExecution(
        const CaptureExecutionSnapshot& expected,
        Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action, const QString& modulePath,
        std::optional<std::uint32_t> rva, const QString& exactExport)
    {
        if (!m_busy || m_stopping || !m_owner)
        {
            return std::nullopt;
        }
        const auto accepted = m_owner->requestCaptureExecution(expected, action, modulePath, rva, exactExport); // 原发布者返回的完整请求。
        if (statusChanged)
        {
            statusChanged(); // 沿已有进度通知刷新编辑器，不新增轮询。
        }
        return accepted;
    }

    // 与停止资格一致；收尾责任和是否能再次开始由原stop/finish路径管理。
    // 能执行时发出停止或重试收尾请求并返回空串；不能执行时按当前阶段返回原因，不静默丢弃点击。
    QString PassiveApiCapturePane::stopCapture()
    {
        using ks::i18n::sourceText;
        if (m_canStop)
        {
            stop();
            return {};
        }
        const auto phase = endPhase(); // 不能执行时按结束阶段说明在等什么。
        if (phase == CaptureEndPhase::Stopping)
        {
            return sourceText(QStringLiteral("监控正在结束，当前步骤：%1。")).arg(endStepText());
        }
        if (phase == CaptureEndPhase::CleanupRetrying)
        {
            return sourceText(QStringLiteral("正在重试收尾，请稍候。"));
        }
        if (m_resolvingTarget && !m_busy)
        {
            return sourceText(QStringLiteral("正在准备目标，准备完成后才能结束监控。"));
        }
        return sourceText(QStringLiteral("没有正在进行的监控。"));
    }

    // 兼容旧入口：监控方式统一在开始面板选择，这里不再切换来源或移动焦点。
    void PassiveApiCapturePane::focusExecutableSource()
    {
    }

    // 工具条只提交意图；实际策略、修订和清退均留在当前采样原worker。
    bool PassiveApiCapturePane::requestNetworkIsolation(bool disconnected)
    {
        if (!m_owner)
        {
            return false;
        }
        const bool accepted = m_owner->requestNetworkIsolation(disconnected); // 原owner再次核验活动轮次与目标。
        if (statusChanged)
        {
            statusChanged();
        }
        return accepted;
    }
}
