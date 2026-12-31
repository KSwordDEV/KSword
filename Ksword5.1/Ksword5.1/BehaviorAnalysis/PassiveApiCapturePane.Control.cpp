#include "../Framework.h"
#include "PassiveApiCapturePane.h"
#include "BehaviorAnalysisLogicHost.h"

#include <QPushButton>
#include <QTabBar>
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
        ApiCaptureToolbarState state; // 复用原参数页已按真实请求计算的资格。
        state.canPause = m_pauseTransfers->isEnabled();
        state.canContinue = m_resumeTransfers->isEnabled();
        state.canStop = m_stop->isEnabled();
        if (m_owner)
        {
            const auto network = m_owner->networkIsolationSnapshot(); // 同worker已发布的独立网络快照。
            state.canDisconnect = network.canDisconnect;
            state.canRestoreNetwork = network.canRestore;
            using ks::i18n::sourceText;
            state.networkStatus = network.cleanupPending
                ? sourceText(QStringLiteral("网络恢复待重试"))
                : network.pending ? sourceText(QStringLiteral("网络控制请求处理中"))
                : network.disconnected ? sourceText(QStringLiteral("本轮目标已阻断新连接"))
                : network.partial ? sourceText(QStringLiteral("部分目标已阻断新连接"))
                : sourceText(QStringLiteral("本轮未阻断目标连接"));
            if (!network.success || !network.requestSucceeded)
            {
                state.networkStatus += sourceText(QStringLiteral(" · 网络控制失败 %1：%2"))
                    .arg(network.win32Error).arg(network.stage);
            }
        }
        if (IsBehaviorAnalysisR3LogicMode())
        {
            state.canDisconnect = false;
            state.canRestoreNetwork = false;
            state.networkStatus = ks::i18n::sourceText(QStringLiteral("R3 逻辑模式不提供网络采集或连接策略操作。"));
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

    // 与原停止按钮一致；清退责任和是否能再次开始由原stop/finish路径管理。
    void PassiveApiCapturePane::stopCapture()
    {
        if (m_stop->isEnabled())
        {
            stop();
        }
    }

    // 从项目新建扫描进入EXE草稿，不自动选择文件、注入或执行目标。
    void PassiveApiCapturePane::focusExecutableSource()
    {
        if (!m_busy)
        {
            m_sourceMode->setCurrentIndex(3);
            m_executableBrowse->setFocus(Qt::OtherFocusReason);
        }
    }

    // 工具条只提交意图；实际策略、修订和清退均留在当前采样原worker。
    bool PassiveApiCapturePane::requestNetworkIsolation(bool disconnected)
    {
        if (IsBehaviorAnalysisR3LogicMode() || !m_owner)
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
