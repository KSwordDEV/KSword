#pragma once

#include "OfflineProjectReader.h"
#include "CaptureExecutionSnapshot.h"
#include "../../../KswordCLI/BehaviorAnalysis/Detection/ApiTransferChain.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ApiTransferControl.h"
#include "../../../shared/ApiMonitorCapture.h"
#include <evntcons.h> // 前置筛选签名直接声明EVENT_RECORD，不再依赖其它页面偶然先包含ETW系统头。

#include <atomic>
#include <memory>
#include <map>
#include <mutex>
#include <condition_variable>
#include <QVector>

namespace ks::ui
{
    class AsyncOperationToken;
}

namespace Ksword::BehaviorAnalysis { struct CooperativeApiControlProgress; struct CooperativeApiReceipt; }
namespace ks::cli::behavior_analysis::control { class OwnedNetworkIsolation; }

namespace ks::behavior_analysis
{
    // 启动时冻结用户明确选择的文件、来源及项目，不借用控件或活动目录。
    struct PassiveApiCaptureRequest
    {
        QString path; // 已授权的本地 JSONL 绝对路径。
        QString manifest; // 当前项目的清单路径。
        QString projectId; // 当前项目 UUID。
        QString revisionId; // 打开项目时读到的配置修订。
        quint64 sessionId = 0; // JSONL 来源会话 ID。
        quint32 pid = 0; // JSONL 来源 PID。
        quint64 creationTime = 0; // JSONL 来源进程创建 FILETIME。
        bool cooperative = false; // true 时只接收目标主动加载的产品 Agent。
        QString cooperativeTitle; // UI 线程冻结的本次合作采样标题，后台不访问翻译管理器。
        bool explicitAttachment = false; // 用户明确选择普通目标附加，与合作模式互斥。
        bool attachmentConfirmed = false; // UI 在冻结 PID 与创建时间后取得的本次附加确认。
        quint32 durationMs = 0; // 两种活采均从 Ready 起计时；零为持续到停止或目标退出。
        bool autoTransfer = false; // 本轮明确选择的自动跨进程执行接管策略。
        bool launched = false; // 第四来源：创建普通EXE并在入口交接到API Agent。
        QString executable; // 独立EXE草稿，不借用JSONL路径或手填身份。
        std::optional<std::uint32_t> entryRva; // 空值使用PE入口，供共享后端调用。
        QString arguments; // PE用户参数，未勾选携带参数时保持空值。
        QString powerShellCommand; // PowerShell模式原文，由共享启动后端编码传入系统映像。
        bool administrator = false; // 明确要求提升身份，与Explorer父进程独立选择。
        bool explorerParent = false; // 创建时指定真实父进程属性。
        bool holdAtStart = false; // Ready后仍保留本轮主线程挂起，等待显式继续。
        bool explicitLaunchIdentity = false; // 新起点页明确普通/管理员身份，旧入口保持兼容。
        std::optional<Ksword::BehaviorAnalysis::ApiTargetRequest> initialTarget; // 新采样明确线程/用户字节目标，在原writer Ready后接续。
        std::optional<Ksword::BehaviorAnalysis::NetworkTrafficBackend> networkTraffic; // 原worker同采样网络来源，空值关闭。
        bool captureAgentEtw = false; // 本轮冻结的自有Agent配套ETW策略，JSONL不得启用。
        bool captureScreenshots = false; // 保存目标窗口截图，JSONL不得启用。
        std::function<bool(const EVENT_RECORD&)> etwAcceptRecord; // 本轮冻结的同采样ETW前置条件。
        QString filterFile; // 已存在的原 winapi-filter.cfg；worker启动时校验并冻结前置规则，空值不筛选。
        QString networkFilterFile; // 已存在的原 wireshark.cfg；仅选择配套网络来源时读取，空值不筛选。
        std::map<std::wstring, std::wstring> rawOptions; // GUI线程冻结的四项Raw草稿；worker只消费此拥有型值。
    };

    // 单条已提交行为释义的拥有型快照；工作线程填充，界面仅按当前语言选择文本。
    struct PassiveApiBehaviorMatch
    {
        quint64 segment = 0; // 命中所属的实际 raw 段。
        quint64 rawSequence = 0; // 段内原包序号，不是界面行号。
        quint64 sourceSequence = 0; // 原普通包流水号或 JSONL 来源行。
        QString ruleId; // 原分类规则 ID。
        QString behaviorId; // 原行为释义规则 ID。
        QString evidence; // 该释义的证据级别。
        QString summary; // 冻结规则库的默认释义。
        QString summaryZh; // 同一释义的可选中文文本。
        QString source; // 规范规则来源JSON，保留原规则、版本、摘要和实际适用范围。

        bool operator==(const PassiveApiBehaviorMatch&) const = default;
    };

    // 网络策略的现场成员值；只有worker可登记，UI不能用历史选择改写身份。
    struct PassiveApiNetworkIsolationMember
    {
        quint32 pid = 0; // 已核验的现场进程号。
        quint64 creationTime = 0; // 该进程对象的创建FILETIME。
        QString policyId; // 本轮独占策略；空值表示没有策略责任。
        bool exited = false; // 固定进程句柄已退出。
        bool known = false; // 策略状态经过完整读回。
        bool blocked = false; // 本轮双向策略实际启用。
        quint32 win32Error = 0; // 成员读回或登记错误。
        bool operator==(const PassiveApiNetworkIsolationMember&) const = default;
    };

    // 一次请求的逐目标结果，不以首项成功替代整组成功。
    struct PassiveApiNetworkIsolationOutcome
    {
        quint32 pid = 0; // 请求时冻结的进程号。
        quint64 creationTime = 0; // 请求时冻结的创建代次。
        bool success = false; // 该目标实际动作和读回是否成功。
        quint32 win32Error = 0; // 该次动作的错误，不被随后Query清除。
        QString stage; // 稳定后端阶段，不在worker查询语言管理器。
        bool operator==(const PassiveApiNetworkIsolationOutcome&) const = default;
    };

    // GUI纯值快照：意图、实际策略、控制资格和清退责任分别显示。
    struct PassiveApiNetworkIsolationSnapshot
    {
        QString sampleId; // 本轮实际writer采样，不取页面当前选择。
        QString epoch; // 当前活采控制代次。
        quint64 revision = 0; // 共享控制器实际修订，由worker独占推进。
        quint64 requestedRevision = 0; // UI最后接纳请求的单调修订。
        quint64 appliedRevision = 0; // worker最后消费的请求，非“策略均成功”证明。
        bool requestedDisconnected = false; // 最后请求期望的状态。
        bool pending = false; // 尚有worker未消费的请求。
        bool active = false; // 当前轮次仍持有活控制worker。
        bool closing = false; // 已关闭新增断开准入。
        bool clean = true; // 本轮没有未撤销或未确认的策略ID。
        bool cleanupPending = false; // 已停止采集但恢复责任未清，worker仍保留。
        bool canDisconnect = false; // 有真实存活、已知且尚未阻断的成员。
        bool canRestore = false; // 有自有策略或可取消的在途断开意图。
        bool disconnected = false; // 所有当前存活成员均已读回为阻断。
        bool partial = false; // 仅部分存活成员被本轮策略阻断。
        bool success = true; // 最近共享控制器操作或读回结论。
        bool requestSucceeded = true; // 最近已消费请求的逐项汇总结论。
        quint32 win32Error = 0; // 最近共享后端错误。
        QString stage; // 最近共享后端阶段。
        quint32 firstRecoveryError = 0; // 首次清退失败保留到本轮终态，不被后续成功覆盖。
        QString firstRecoveryStage; // 与首次恢复错误同次的后端阶段。
        QVector<PassiveApiNetworkIsolationMember> members; // 本轮登记的真实强实例及策略状态。
        QVector<PassiveApiNetworkIsolationMember> rejectedTargets; // 活来源登记失败的原实例和错误。
        QVector<PassiveApiNetworkIsolationOutcome> outcomes; // 最近已消费请求的逐项原始结果。
        bool operator==(const PassiveApiNetworkIsolationSnapshot&) const = default;
    };

    // GUI 只读快照。数据水位与归档状态来自同一轮后端回读。
    struct PassiveApiCaptureReceipt
    {
        std::shared_ptr<const SampleRequest> sample; // 实际登记的目录行，存活到 UI 读回结束。
        QString sourceState; // 文件尾部状态，不表示目标连接状态。
        QString fileId; // 已固定的卷内文件标识。
        QString epoch; // 采集所有者的会话代次。
        QString rulePresetSet; // 本次规则求值使用的规则库标识。
        QString ruleSourceSha256; // 启动时冻结的实际规则内容摘要，规则故障时为空。
        QString ruleConfigError; // 规则库加载诊断，不改变归档状态。
        QString latestRuleId; // 最近已提交原包的规则 ID。
        QString latestBehaviorId; // 同一命中的可选行为规则，为空时仅有分类。
        QString latestBehaviorEvidence; // 行为释义依赖的证据级别。
        QString latestBehaviorSummary; // 规则库中的默认释义。
        QString latestBehaviorSummaryZh; // 同一释义的可选简体中文文本。
        quint64 behaviorMatches = 0; // 同次采样中实际附带释义的累计命中数。
        QVector<PassiveApiBehaviorMatch> recentBehaviors; // 最近至多32个行为原包的全命中，不裁剪包内规则。
        quint64 behaviorWindowRows = 0; // 保留行为的原包行数，与同包多规则命中数分开。
        QVector<PassiveApiBehaviorMatch> latestBehaviors; // 最新原包的全部规则，兼容摘要不代替此列表。
        QString error; // 后端阶段、失败细节及原生错误码。
        quint64 validatedRows = 0; // 已核验的来源行。
        quint64 preFilteredRows = 0; // 实时管道为前置拒收入档数，JSONL为保留原证据但排除派生规则的行数。
        quint64 recordedRows = 0; // 已提交且读回的原始包。
        quint64 partialLineBytes = 0; // 读到但仍未形成完整原包记录的末行字节。
        quint64 segment = 0; // 已核验的最后一个 raw 段。
        quint64 ruleMatches = 0; // 已提交证据中的命中行数。
        quint64 ruleSegment = 0; // 最近命中的段号。
        quint64 ruleRawSequence = 0; // 最近命中的 Stored 序号。
        quint64 ruleSourceSequence = 0; // 最近命中的原 JSONL 行号。
        bool ruleFailed = false; // 不把部分求值失败报告为无命中。
        bool incomplete = false; // 收尾后仍存在缺口。
        quint64 cooperativeSession = 0; // 通过管道身份核验后才能报告会话。
        quint64 readyCoverageRevision = 0; // 启动屏障确认的覆盖修订，零表示尚未就绪。
        bool agentReady = false; // 同一会话就绪并安装 Hook。
        bool cleanPipeEof = false; // 正常读到包边界 EOF。
        bool hooksRemoved = false; // Agent 确认停钩，与 EOF 独立。
        bool cleanupComplete = false; // 控制器已确认本轮清退。
        bool cleanupUnconfirmed = false; // 原调用已承担责任，尚未取得完整清退回执；终态仍为真时禁止覆盖owner。
        bool cleanupInProgress = false; // 原worker已经发布closing或入口清退，不从Ready或归档结果推断。
        bool captureRecoveryPending = false; // 原管道控制器仍由本worker持有，等待既有停止动作重试。
        bool captureRecoveryInProgress = false; // 本次显式重试正在执行，禁止重复点击。
        bool captureRecoveryException = false; // 最近一次恢复或正文投影抛出；不改写首次采集失败。
        QString captureRecovery; // 当前恢复全文；首次cleanupComplete/error及归档事实保持原值。
        std::optional<bool> launchCleanupComplete; // 入口创建对象的独立清退事实；空值表示尚未收到启动回调。
        quint32 launchCleanupError = 0; // 首个入口清退错误，与启动首错分别保留。
        bool targetExited = false; // 已冻结目标确实退出。
        QString targetExitJson; // 原目标保留句柄的规范退出事实，未观察时为空，退出码未知保持JSON null。
        QString terminationJson; // 共享后端终止依据及管道结清文档，不把退出写为停钩ACK。
        quint64 transferCandidates = 0; // 已发布原包中的写入到创建候选累计数。
        quint64 evictedTransferWrites = 0; // 最近写入状态窗口移出的数量。
        std::optional<Ksword::BehaviorAnalysis::Detection::ApiTransferLink> latestTransfer; // 同采样最近候选及双方坐标。
        quint64 apcTransferCandidates = 0; // 同一已提交前缀的独立 APC 累计候选数。
        std::optional<Ksword::BehaviorAnalysis::Detection::ApiApcTransferLink> latestApcTransfer; // 原回执最近 APC 候选，只用于显示。
        quint64 contextTransferCandidates = 0; // 同一已提交前缀的上下文候选独立累计数。
        std::optional<Ksword::BehaviorAnalysis::Detection::ApiContextTransferLink> latestContextTransfer; // 最近 write/context 候选原值。
        bool attachmentIdentityVerified = false; // 控制器已固定并核验本次普通目标实例。
        bool agentLoadAttempted = false; // 本轮是否尝试装载产品 Agent，与 Ready 独立。
        bool agentModuleVerified = false; // 已核验所选架构 Agent 模块，不代表 Hook 已就绪。
        std::optional<ks::winapi_monitor::CaptureStartupProgress> startup; // 同一次启动最后确认的阶段，终态保留失败前快照。
        QString transferHandoff; // 原后端规范JSON回执，供同一字段文档搜索/复制/导出。
        QString transferHandoffStatus; // 同一采集worker发布的活动快照；与终态回执及参数草稿分开。
        quint32 actualPid = 0; // 原worker发布的实际新建实例，不能用空手填PID替代。
        quint64 actualCreationTime = 0; // 同一创建对象的强实例身份。
        QString launchProgress; // 两端共用LaunchedApiProgressJson规范文档。
        QString networkTraffic; // 原后端ApiCaptureNetworkJson全文，不从页面草稿推断源状态。
        bool captureAgentEtw = false; // 回执所属请求的实际ETW开关，不读取后续草稿。
        QString agentEtw; // 原ETW来源全文和独立阶段回执，供同一字段文档复制与导出。
        QString screenshots; // 窗口截图的保存数、跳过数与错误全文，没有启用时为空。
        quint64 fileArtifactCount = 0; // 同采样文件归档独立发布水位，API无新段时仍可刷新图。
        PassiveApiNetworkIsolationSnapshot networkIsolation; // 网络控制独立于抓包来源及历史选择。

        bool operator==(const PassiveApiCaptureReceipt&) const = default;
    };

    // 单个 Qt 采样所有者；只有 collect 所在线程访问项目写租约和被动后端。
    class PassiveApiCaptureOwner final
    {
    public:
        // 由 UI 创建；冻结请求后等待 AsyncOperation 启动，不在构造时读文件。
        explicit PassiveApiCaptureOwner(PassiveApiCaptureRequest request);
        ~PassiveApiCaptureOwner(); // 共享控制器在cpp中完整定义，正常路径由原worker清退并释放。
        // 从单个工作线程依次启动、跟随、收尾；网络恢复未clean前保留该worker与原策略责任。
        PassiveApiCaptureReceipt collect(); // 已接纳事务始终运行；停止由原owner自己的令牌发布。
        bool retryRetainedCleanup(); // 仅后台调用，唤醒原worker并等待本次失败或最终退出。
        void notifyCollectionFinished(); // worker退出或提交拒绝后通知既有清退登记，不访问GUI。
        // 从 GUI 或销毁路径发出停止意图。只结束读端，不影响文件写入方。
        void requestStop() noexcept; // 初次发停止；恢复期唤醒同一worker尝试原清退。
        // 取不可变请求；调用方在本对象存活期间借用。
        const PassiveApiCaptureRequest& request() const noexcept { return m_request; }
        // GUI 回读最新值，不调用后端或查询文件。
        PassiveApiCaptureReceipt receipt() const;
        // 输入PID与创建FILETIME，只读原owner实际占用；停止与保留清退不撤销责任，tracking不授予占用。
        bool captureOwnsTarget(std::uint32_t pid, std::uint64_t creation) const;
        // 返回实际拥有该强实例的原owner已发布回执（含真实sample/segment）；不查历史归档或现场。
        std::optional<PassiveApiCaptureReceipt> captureOwnerReceipt(std::uint32_t pid, std::uint64_t creation) const;
        // 后台任务中心只读实际跟随状态；项目租约未打开时不是运行中。
        bool running() const noexcept { return m_running.load(); }
        // GUI仅发布本轮最后意图，实际应用和Held由原handoff回执说明。
        bool requestTransferPause(bool paused);
        // 返回当前请求，不把它当作原生暂停已完成。
        Ksword::BehaviorAnalysis::ApiTransferControl::Intent transferIntent() const;
        // 图/工具条读取原worker已发布强实例；无成员或已停止返回空，不查询目标进程。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::MemberState> transferMember(
            quint32 pid, quint64 creationTime) const;
        // 返回原worker已发布的全部成员副本（只读，供“已挂起 N 个进程”等统计）；无活动会话时为空，不查询目标进程。
        std::vector<Ksword::BehaviorAnalysis::ApiTransferControl::MemberState> transferMembers() const;
        // 输入点击时冻结的原owner状态和动作，返回意图是否接纳；实际结果仍由同一worker发布。
        bool requestTransferMember(const Ksword::BehaviorAnalysis::ApiTransferControl::MemberState& expected,
            Ksword::BehaviorAnalysis::ApiTransferControl::MemberAction action);
        // 输入完整线程/owner身份，只读原worker的typed状态；缺少查询结果返回空。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState> transferThread(
            const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target) const;
        // 显式选择可Query，暂停/恢复必须已有同身份实际资格；返回接纳而非完成。
        bool requestTransferThread(const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target,
            Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction action);
        // 只读取原worker发布的执行快照，缺少活成员时为空；不查询目标进程。
        std::optional<CaptureExecutionSnapshot> captureExecution(quint32 pid, quint64 creationTime) const;
        // 按原项目、owner及请求修订回读执行结果；停采后允许读取，不能据此发布新请求。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState> captureExecutionState(
            const CaptureExecutionSnapshot& expected) const;
        // 输入编辑器冻结的原快照和位置；返回实际受理请求及修订，空值表示拒绝，原worker串行执行。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest> requestCaptureExecution(
            const CaptureExecutionSnapshot& expected,
            Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action,
            const QString& modulePath = {}, std::optional<std::uint32_t> rva = {}, const QString& exactExport = {});
        // 追加明确目标到本轮原worker；仅发布拥有型请求，不在GUI执行注入或创建。
        bool requestTarget(Ksword::BehaviorAnalysis::ApiTargetRequest target);
        // 读取本轮显式目标的已发布状态；仅复制内存，供继续按钮和启动摘要使用。
        std::vector<Ksword::BehaviorAnalysis::ApiTargetState> targetStates() const;
        // 输入原worker目标快照，返回用户保留的一次挂起是否已具备明确放行资格；不访问现场。
        static bool canReleaseTarget(const Ksword::BehaviorAnalysis::ApiTargetState& target);
        // UI只发布动作；冻结当前真实成员，新增成员不静默继承旧断开请求。
        bool requestNetworkIsolation(bool disconnected);
        // 只复制已发布值，可据canDisconnect/canRestore/pending/cleanupPending显示资格与状态。
        PassiveApiNetworkIsolationSnapshot networkIsolationSnapshot() const;

    private:
        // 调用方持回执锁；只匹配原worker已发布的强实例及未结责任，不执行原生操作。
        bool ownsPublishedTarget(std::uint32_t pid, std::uint64_t creation) const;
        // 发布同一工作线程生成的回执，不向 GUI 传递项目或句柄。
        void publish(PassiveApiCaptureReceipt& receipt);
        // 同一工作线程运行合作或显式附加管道；停止令牌属于本端，封段后用既有读侧核验。
        PassiveApiCaptureReceipt collectCooperative(const ks::winapi_monitor::CliEventFilter& preFilter,
            const std::function<bool(const ks::network::PacketRecord&)>& networkFilter);
        // 原低频capture回调串行登记真实成员、消费网络意图并发布独立状态。
        void pollNetworkIsolation(const Ksword::BehaviorAnalysis::CooperativeApiControlProgress& progress,
            PassiveApiCaptureReceipt& receipt);
        // 单次关闭原策略；失败保留原控制器，后续仅由显式停止/恢复请求重试。
        void finishNetworkIsolation(PassiveApiCaptureReceipt& receipt);
        // 独立尝试原API和策略责任并发布当前恢复；retry为false时不重复共享层首次API清退。
        bool attemptCaptureCleanup(PassiveApiCaptureReceipt& receipt, bool retry, bool otherUnconfirmed);
        void finishCaptureCleanup(PassiveApiCaptureReceipt& receipt,
            bool otherUnconfirmed); // 原worker保留原会话至确认，参数不向GUI暴露。
        // 收尾是否已确认完成：写入器已关闭、receipt 两项未确认标志为假、没有保留的网络策略 owner。
        // 只由原采集线程或其退出后的登记任务调用；返回 true 后不得再调用上面两个收尾函数。
        bool captureCleanupSettled(const PassiveApiCaptureReceipt& receipt) const;

        struct NetworkRequest
        {
            quint64 revision = 0; // UI请求修订，受m_receiptMutex保护。
            bool disconnected = false; // 本次明确动作，不从成员首行状态推断。
            QVector<PassiveApiNetworkIsolationMember> targets; // 接纳时冻结的全体动作目标。
        };

        const PassiveApiCaptureRequest m_request; // 启动时冻结的项目和源身份。
        std::shared_ptr<Ksword::BehaviorAnalysis::ApiTransferControl> m_transferControl; // 仅本轮活采持有，不复用旧会话。
        std::unique_ptr<ks::cli::behavior_analysis::control::OwnedNetworkIsolation> m_networkIsolation; // 仅原worker访问的唯一策略owner。
        QVector<PassiveApiNetworkIsolationMember> m_networkObservedTargets; // 只记录本轮真实回调曾登记的实例，避免退出项反复重试。
        NetworkRequest m_networkRequest; // UI/worker仅在回执锁内交接请求值，不共享驱动句柄。
        std::atomic_bool m_stop{false}; // GUI 请求工作线程进入收尾。
        std::atomic_bool m_running{false}; // 成功启动后至租约释放的实际会话状态。
        std::condition_variable m_cleanupWake; // 原停止入口显式重试；不增加恢复轮询线程。
        quint64 m_cleanupRevision = 0; // 受回执锁保护，每次停止/销毁请求递增。
        quint64 m_cleanupAttempted = 0; // 最后已发布恢复结论对应的停止请求。
        bool m_collectionFinished = false; // 原worker真正退出后才允许清退登记归还租约。
        std::unique_ptr<Ksword::BehaviorAnalysis::ProjectDocument> m_captureDocument; // 原writer跨越回执投影异常存活。
        std::unique_ptr<Ksword::BehaviorAnalysis::CooperativeApiReceipt> m_captureResult; // 先登记接收槽再启动，异常不丢原controller。
        bool m_otherCleanupUnconfirmed = false; // 启动bootstrap独立责任，没有清退接口时不能借API完成清空。
        std::exception_ptr m_collectionException; // 原捕获或Qt投影首错，后续恢复异常不能覆盖。
        std::exception_ptr m_captureCleanupException; // 最近恢复/投影异常，原槽和writer继续保留。
        mutable std::mutex m_receiptMutex; // GUI 与工作线程仅共享下方值回执。
        PassiveApiCaptureReceipt m_receipt; // 上一次发布的回读。
    };
}
