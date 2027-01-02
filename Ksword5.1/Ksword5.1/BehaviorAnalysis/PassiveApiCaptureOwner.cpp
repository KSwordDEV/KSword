#include "../Framework.h"
#include "PassiveApiCaptureOwner.h"
#include "OfflineSegmentReader.h"
#include "../UI/AsyncOperation.h"
#include "../MonitorDock/WinAPIDock.h"
#include "../../../KswordCLI/BehaviorAnalysis/Cli/PassiveApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Cli/NetworkTrafficCommand.h"
#include "../../../KswordCLI/ApiMonitorFilterImport.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/LaunchedApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectEtwEvidence.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/OwnedNetworkIsolation.h"

#include <QScopeGuard>
#include <algorithm>
#include <thread>

namespace ks::behavior_analysis
{
namespace
{
    namespace backend = ks::cli::behavior_analysis;
    namespace project = Ksword::BehaviorAnalysis;
    using Json = Ksword::Evidence::JsonValue;
    using Clock = std::chrono::steady_clock;
    namespace control = ks::cli::behavior_analysis::control;

    // GUI线程传入拥有型请求，补齐缺省Raw草稿后返回冻结值；已有自定义选项原样保留。
    PassiveApiCaptureRequest FreezeCaptureRequest(PassiveApiCaptureRequest request)
    {
        if ((request.cooperative || request.explicitAttachment || request.launched) && request.rawOptions.empty())
        {
            request.rawOptions = WinAPIDock::freezeRawCaptureOptions();
        }
        return request;
    }

    // 输入共享后端原始结果，更新Qt纯值；意图/逐项动作和首次恢复失败由调用方保留。
    void ReadNetworkIsolation(const control::NetworkIsolationResult& result, PassiveApiNetworkIsolationSnapshot& out)
    {
        out.sampleId = QString::fromStdString(result.owner.sampleId);
        out.epoch = QString::fromStdString(result.owner.epoch);
        out.revision = result.revision;
        out.closing = result.closing;
        out.clean = result.clean;
        out.success = result.success;
        out.win32Error = result.win32Error;
        out.stage = QString::fromLatin1(result.stage);
        out.cleanupPending = result.closing && !result.clean;
        out.members.clear();
        quint64 alive = 0; // 当前固定句柄仍存活的成员数。
        quint64 blocked = 0; // 完整读回为自有策略启用的存活成员数。
        out.canDisconnect = false;
        out.canRestore = false;
        for (const auto& member : result.members)
        {
            out.members.push_back({member.target.pid, member.target.creationFileTime,
                QString::fromStdWString(member.policyId), member.exited, member.known,
                member.blocked, member.win32Error});
            out.canRestore = out.canRestore || !member.policyId.empty();
            if (!member.exited)
            {
                ++alive;
                blocked += member.known && member.blocked;
                out.canDisconnect = out.canDisconnect || (member.known && !member.blocked && !member.win32Error);
            }
        }
        out.canDisconnect = out.active && !result.closing && out.canDisconnect;
        out.disconnected = alive && blocked == alive;
        out.partial = blocked && blocked < alive;
    }

    // 读取后端回执中的字符串；缺项保持空，不把未知状态转成成功。
    QString Text(const Json& object, std::string_view key)
    {
        const auto* field = object.find(key); // 只借用本轮回执的字段。
        std::string value; // 由后端保证 UTF-8。
        return field && field->tryGetString(value) ? QString::fromStdString(value) : QString();
    }

    // 读取无损十进制水位。零表示这些累计字段尚无提交或无原包坐标。
    quint64 Count(const Json& object, std::string_view key)
    {
        const auto* field = object.find(key); // 字段可能是字符串或 JSON 整数。
        std::uint64_t value = 0; // 避免经 double 损失精度。
        return field && field->tryGetU64(value) ? value : 0;
    }

    // 输入一条原包的规范规则JSON和段号，返回全部拥有型命中；旧文档仅在列表缺失时回退单条。
    QVector<PassiveApiBehaviorMatch> ReadRowBehaviors(const Json& entry, quint64 segment)
    {
        QVector<PassiveApiBehaviorMatch> matches; // 同一原包的命中，发布后不借用后端JSON。
        const auto append = [&](const Json& behavior) // 将一个规范行为对象加入本原包列表，无返回值。
        {
            if (behavior.isNull())
            {
                return;
            }
            PassiveApiBehaviorMatch match; // 每个独立规则保留相同原包身份。
            match.segment = segment;
            match.rawSequence = Count(entry, "rawSequence");
            match.sourceSequence = Count(entry, "sourceSequence");
            match.ruleId = Text(entry, "ruleId");
            match.behaviorId = Text(behavior, "ruleId");
            match.evidence = Text(behavior, "evidence");
            match.summary = Text(behavior, "summary");
            match.summaryZh = Text(behavior, "summaryZh");
            if (const auto* source = behavior.find("source"); source && !source->isNull())
            {
                match.source = QString::fromStdString(Ksword::Evidence::WriteJson(*source));
            }
            matches.push_back(std::move(match));
        };
        const auto* all = entry.find("behaviors"); // 新后端的全命中列表。
        if (const auto* entries = all ? all->asArray() : nullptr)
        {
            for (const auto& behavior : *entries) // 引擎原始规则顺序。
            {
                append(behavior);
            }
        }
        else if (const auto* behavior = entry.find("behavior"))
        {
            append(*behavior);
        }
        return matches;
    }

    // 输入后端同次规则 JSON，更新拥有型行为窗口；只消费原求值结果，不访问规则库或归档。
    void ReadBehaviorHistory(const Json& rules, PassiveApiCaptureReceipt& out)
    {
        out.behaviorMatches = Count(rules, "behaviorMatches");
        out.recentBehaviors.clear();
        out.behaviorWindowRows = 0;
        const auto* history = rules.find("recentBehaviors"); // 已提交原包上的有界匹配列表。
        const auto* entries = history ? history->asArray() : nullptr; // 缺少窗口的旧后端保持空列表。
        if (!entries)
        {
            return;
        }

        // 后端只保留最近32个原包；包内命中全部展开，截断仍按原包行数判断。
        for (const auto& entry : *entries)
        {
            const auto matches = ReadRowBehaviors(entry, Count(entry, "segmentOrdinal")); // 当前原包的所有规则。
            if (!matches.isEmpty())
            {
                ++out.behaviorWindowRows;
                out.recentBehaviors.append(matches);
            }
        }
    }

    // 给启动失败保留所属阶段、项目错误和原生错误码，供 GUI 诊断。
    QString StartError(backend::PassiveApiStartStage stage, const project::ProjectResult& result)
    {
        const char* name = "project"; // 打开租约失败默认归项目。
        switch (stage)
        {
        case backend::PassiveApiStartStage::Source: name = "source"; break;
        case backend::PassiveApiStartStage::Session: name = "session"; break;
        case backend::PassiveApiStartStage::Sample: name = "sample"; break;
        case backend::PassiveApiStartStage::Project: break;
        }
        return QStringLiteral("%1: %2 / %3 (%4)").arg(QString::fromLatin1(name),
            QString::fromLatin1(project::ProjectErrorName(result.error)), QString::fromLatin1(result.detail),
            QString::number(result.nativeError));
    }

    // 只在后端线程取值。已提交规则坐标与源文件读入水位分开报告。
    void ReadProgress(const backend::PassiveApiCapture& capture, PassiveApiCaptureReceipt& out)
    {
        const auto source = capture.SourceReport(); // 源端已核验前缀。
        const auto archive = capture.ArchiveReport(); // 刷盘、回读、检查点均成功的前缀。
        const auto rules = capture.RulesReport(); // 只包含已提交原包上的求值。
        out.sourceState = Text(source, "state");
        out.validatedRows = Count(source, "validatedRows");
        out.preFilteredRows = Count(source, "preFilteredRows");
        out.partialLineBytes = Count(source, "partialLineBytes");
        out.recordedRows = Count(archive, "recordedRows");
        out.segment = Count(archive, "segmentOrdinal");
        out.rulePresetSet = Text(rules, "presetSet");
        out.ruleSourceSha256 = Text(rules, "sourceSha256");
        out.ruleConfigError = Text(rules, "configError");
        out.ruleMatches = Count(rules, "matchedRows");
        out.ruleFailed = Text(rules, "state") == QStringLiteral("evaluation-failed");
        ReadBehaviorHistory(rules, out);
        // 每次按同一份回执刷新坐标和释义；缺字段时清除上一条命中的值。
        out.latestRuleId.clear();
        out.ruleSegment = 0;
        out.ruleRawSequence = 0;
        out.ruleSourceSequence = 0;
        out.latestBehaviorId.clear();
        out.latestBehaviorEvidence.clear();
        out.latestBehaviorSummary.clear();
        out.latestBehaviorSummaryZh.clear();
        out.latestBehaviors.clear();
        if (const auto* latest = rules.find("latest"))
        {
            out.latestRuleId = Text(*latest, "ruleId");
            out.ruleSegment = Count(*latest, "segmentOrdinal");
            out.ruleRawSequence = Count(*latest, "rawSequence");
            out.ruleSourceSequence = Count(*latest, "sourceSequence");
            out.latestBehaviors = ReadRowBehaviors(*latest, out.ruleSegment);
            if (const auto* behavior = latest->find("behavior")) // 与上面的已提交坐标同源。
            {
                out.latestBehaviorId = Text(*behavior, "ruleId");
                out.latestBehaviorEvidence = Text(*behavior, "evidence");
                out.latestBehaviorSummary = Text(*behavior, "summary");
                out.latestBehaviorSummaryZh = Text(*behavior, "summaryZh");
            }
        }
        if (Text(archive, "status") == QStringLiteral("failed"))
        {
            out.error = QStringLiteral("archive: %1 (%2)").arg(Text(archive, "error"),
                QString::number(Count(archive, "win32Error")));
        }
        else if (const auto code = Count(source, "win32Error"))
        {
            out.error = QStringLiteral("source: %1 (%2)").arg(out.sourceState, QString::number(code));
        }
        out.incomplete = capture.Incomplete();
    }

    // 输入已冻结原包匹配和段号，返回Qt拥有型的全命中列表；不查询规则或现场。
    QVector<PassiveApiBehaviorMatch> ReadTypedBehaviors(const project::Rules::ApiPresetMatch& row, quint64 segment)
    {
        QVector<PassiveApiBehaviorMatch> matches; // 当前原包的独立行为规则。
        const auto append = [&](const project::Rules::ApiPresetBehavior& behavior) // 保留一条规则和原包坐标。
        {
            PassiveApiBehaviorMatch match; // GUI跨线程读回所需的拥有型值。
            match.segment = segment;
            match.rawSequence = row.rawSequence;
            match.sourceSequence = row.sourceSequence;
            match.ruleId = QString::fromStdString(row.ruleId);
            match.behaviorId = QString::fromStdString(behavior.ruleId);
            match.evidence = QString::fromStdString(behavior.evidence);
            match.summary = QString::fromStdString(behavior.summary);
            match.summaryZh = QString::fromStdString(behavior.summaryZh);
            if (!behavior.sourceId.empty())
            {
                match.source = QString::fromStdString(Ksword::Evidence::WriteJson(behavior.sourceMetadata));
            }
            matches.push_back(std::move(match));
        };
        if (!row.behaviors.empty())
        {
            for (const auto& behavior : row.behaviors) // 新版引擎的全部确定命中。
            {
                append(behavior);
            }
        }
        else if (row.behavior)
        {
            append(*row.behavior);
        }
        return matches;
    }

    // 将共享端按段累计的命中投影到现有回执，接收规则回执并更新 out。
    void ApplyCooperativeRules(const project::CooperativeApiRuleReceipt& rules, PassiveApiCaptureReceipt& out)
    {
        out.rulePresetSet = QString::fromStdString(rules.presetSet);
        out.ruleSourceSha256 = QString::fromStdString(rules.sourceSha256);
        out.ruleConfigError = QString::fromStdString(rules.configError);
        out.ruleMatches = rules.matchedRows;
        out.ruleFailed = rules.failed;
        out.behaviorMatches = rules.behaviorMatches;
        out.recentBehaviors.clear();
        out.behaviorWindowRows = 0;
        // 活采与 JSONL 最终投影到相同快照，普通分类的到达不再清掉较早行为。
        for (const auto& entry : rules.recentBehaviors)
        {
            const auto matches = ReadTypedBehaviors(entry.match, entry.segmentOrdinal); // 当前原包全部规则。
            if (!matches.isEmpty())
            {
                ++out.behaviorWindowRows;
                out.recentBehaviors.append(matches);
            }
        }
        out.ruleSegment = rules.latestSegment;
        const auto& latest = rules.latest; // 最近命中的实际原包坐标，可为空。
        out.ruleRawSequence = latest ? latest->rawSequence : 0;
        out.ruleSourceSequence = latest ? latest->sourceSequence : 0;
        out.latestRuleId = latest ? QString::fromStdString(latest->ruleId) : QString();
        // 与最近命中一同复制，不把规则库对象或短生命周期视图传给 UI。
        const auto* behavior = latest && latest->behavior ? &*latest->behavior : nullptr;
        out.latestBehaviorId = behavior ? QString::fromStdString(behavior->ruleId) : QString();
        out.latestBehaviorEvidence = behavior ? QString::fromStdString(behavior->evidence) : QString();
        out.latestBehaviorSummary = behavior ? QString::fromStdString(behavior->summary) : QString();
        out.latestBehaviorSummaryZh = behavior ? QString::fromStdString(behavior->summaryZh) : QString();
        out.latestBehaviors.clear();
        if (latest)
        {
            out.latestBehaviors = ReadTypedBehaviors(*latest, out.ruleSegment);
        }
    }
}

// GUI创建所有者时先补齐请求再初始化const成员，worker始终只消费冻结值。
PassiveApiCaptureOwner::PassiveApiCaptureOwner(PassiveApiCaptureRequest request)
    : m_request(FreezeCaptureRequest(std::move(request)))
{
    // 手动暂停/继续与自动发现独立；原handoff支持关闭自动追踪时仍接纳明确控制请求。
    if (m_request.cooperative || m_request.explicitAttachment || m_request.launched) {
        m_transferControl = std::make_shared<project::ApiTransferControl>();
    }
}

PassiveApiCaptureOwner::~PassiveApiCaptureOwner() = default;

// GUI只发布请求值并冻结当前现场成员；不执行系统查询或驱动控制。
bool PassiveApiCaptureOwner::requestNetworkIsolation(bool disconnected)
{
    const std::lock_guard lock(m_receiptMutex); // 与worker发布/消费请求使用同一短锁。
    auto& snapshot = m_receipt.networkIsolation; // GUI最后收到的本轮真实资格。
    if (!m_running.load() || !snapshot.active || m_networkRequest.revision == UINT64_MAX ||
        (disconnected ? m_stop.load() || !snapshot.canDisconnect : !snapshot.canRestore))
    {
        return false;
    }
    NetworkRequest request; // 准入后拥有完整目标身份，不借后续UI或成员选择。
    request.revision = m_networkRequest.revision + 1;
    request.disconnected = disconnected;
    for (const auto& member : snapshot.members)
    {
        if (!disconnected || (!member.exited && member.known && !member.win32Error))
        {
            request.targets.push_back(member);
        }
    }
    if (request.targets.isEmpty())
    {
        return false;
    }
    m_networkRequest = std::move(request);
    snapshot.requestedRevision = m_networkRequest.revision;
    snapshot.requestedDisconnected = disconnected;
    snapshot.pending = true;
    snapshot.canRestore = snapshot.canRestore || disconnected; // 允许在worker消费前取消断开意图。
    if (!disconnected && m_receipt.captureRecoveryPending)
    {
        ++m_cleanupRevision; // 收尾阶段的显式恢复也唤醒原worker，不恢复自动轮询。
        m_cleanupWake.notify_all();
    }
    return true;
}

// UI回读纯值，不访问唯一控制器、现场进程、规则目录或项目写者。
PassiveApiNetworkIsolationSnapshot PassiveApiCaptureOwner::networkIsolationSnapshot() const
{
    const std::lock_guard lock(m_receiptMutex); // 锁内只复制拥有型数据。
    return m_receipt.networkIsolation;
}

// 仅由原capture线程调用；真实源身份登记与网络动作共享该串行路径。
void PassiveApiCaptureOwner::pollNetworkIsolation(const project::CooperativeApiControlProgress& progress,
    PassiveApiCaptureReceipt& receipt)
{
    auto& snapshot = receipt.networkIsolation; // 仅worker修改的待发布快照。
    if (!m_networkIsolation)
    {
        if (progress.closing || m_stop.load() || progress.targets.empty() || progress.sample.sampleId.empty() || progress.epoch.empty())
        {
            return;
        }
        const control::OwnerIdentity identity{progress.sample.sampleId, progress.epoch, progress.epoch, progress.epoch}; // 唯一活采代次。
        m_networkIsolation = std::make_unique<control::OwnedNetworkIsolation>(identity);
        snapshot.active = true;
    }
    if ((!snapshot.sampleId.isEmpty() && snapshot.sampleId != QString::fromStdString(progress.sample.sampleId)) ||
        (!snapshot.epoch.isEmpty() && snapshot.epoch != QString::fromStdString(progress.epoch)))
    {
        // 活控制轮次不迁移；不一致的通知只触发停止与原策略清退，不收养新目标。
        m_stop.store(true);
        receipt.incomplete = true;
        return;
    }
    // 相同实例只尝试登记一次；后续回调包含退出成员也不按复用PID重新打开。
    for (const auto& target : progress.targets)
    {
        if (std::any_of(m_networkObservedTargets.begin(), m_networkObservedTargets.end(), [&](const auto& seen)
            { return seen.pid == target.pid && seen.creationTime == target.creationFileTime; }))
        {
            continue;
        }
        PassiveApiNetworkIsolationMember observed; // 只消费回调的真实强实例，不读取handoff展示JSON。
        observed.pid = target.pid;
        observed.creationTime = target.creationFileTime;
        m_networkObservedTargets.push_back(observed);
        const control::ProcessGroupTarget member{target.pid, target.creationFileTime}; // Enroll再次固定并核验实际对象。
        const auto enrolled = m_networkIsolation->Enroll(std::span(&member, 1), true);
        if (std::none_of(enrolled.members.begin(), enrolled.members.end(), [&](const auto& item)
            { return item.target == member; }))
        {
            observed.win32Error = enrolled.win32Error;
            observed.exited = enrolled.win32Error == ERROR_PROCESS_ABORTED;
            snapshot.rejectedTargets.push_back(std::move(observed));
        }
    }
    if (progress.closing || m_stop.load())
    {
        // 回调不能等驱动恢复而阻断Agent排空；失败责任保留到collect末尾原worker重试。
        const auto closed = m_networkIsolation->Close(); // 只撤销本轮策略，不影响采集来源。
        ReadNetworkIsolation(closed, snapshot);
        if (!closed.success || !closed.clean)
        {
            receipt.incomplete = true;
            if (!snapshot.firstRecoveryError)
            {
                snapshot.firstRecoveryError = closed.win32Error ? closed.win32Error : ERROR_INVALID_STATE;
                snapshot.firstRecoveryStage = snapshot.stage;
            }
        }
        publish(receipt);
        return;
    }
    auto state = m_networkIsolation->Query(); // 无自有策略时只读固定句柄，不枚举防火墙。
    NetworkRequest request; // 锁外执行系统调用，避免阻塞GUI快照读取。
    {
        const std::lock_guard lock(m_receiptMutex);
        request = m_networkRequest;
    }
    if (request.revision > snapshot.appliedRevision)
    {
        snapshot.outcomes.clear();
        snapshot.requestSucceeded = true;
        for (const auto& target : request.targets)
        {
            bool superseded = false; // 新意图到来后停止旧请求的剩余动作。
            {
                const std::lock_guard lock(m_receiptMutex);
                superseded = m_networkRequest.revision != request.revision;
            }
            PassiveApiNetworkIsolationOutcome outcome; // 冻结每项动作结果，后续Query不会清掉操作错误。
            outcome.pid = target.pid;
            outcome.creationTime = target.creationTime;
            if (superseded || (request.disconnected && m_stop.load()))
            {
                outcome.win32Error = ERROR_CANCELLED;
                outcome.stage = QStringLiteral("network-isolation-request-superseded-or-stopped");
            }
            else
            {
                const control::ProcessGroupTarget member{target.pid, target.creationTime}; // 只使用请求时冻结的强实例。
                state = request.disconnected ? m_networkIsolation->Disconnect(member, state.revision) :
                    m_networkIsolation->Restore(member, state.revision);
                outcome.success = state.success;
                outcome.win32Error = state.win32Error;
                outcome.stage = QString::fromLatin1(state.stage);
            }
            snapshot.requestSucceeded = snapshot.requestSucceeded && outcome.success;
            snapshot.outcomes.push_back(std::move(outcome));
        }
        snapshot.appliedRevision = request.revision;
    }
    ReadNetworkIsolation(state, snapshot); // 最新实际状态与最近请求逐项结果分别保留。
    publish(receipt);
}

// GUI只发布停止/重试意图；所有句柄和管道操作仍在原collect线程。
void PassiveApiCaptureOwner::requestStop() noexcept
{
    {
        const std::lock_guard lock(m_receiptMutex);
        const bool alreadyStopping = m_stop.exchange(true); // 首次停止交给原采集收尾，后续点击才是恢复请求。
        if (alreadyStopping || m_receipt.captureRecoveryPending)
        {
            ++m_cleanupRevision;
        }
    }
    m_cleanupWake.notify_all();
}

// 已有退出重试入口调用；worker仍在时仅唤醒，真正退出后由登记后台接手原责任。
bool PassiveApiCaptureOwner::retryRetainedCleanup()
{
    std::unique_lock lock(m_receiptMutex); // 等待时释放锁，UI始终能回读原恢复状态。
    if (m_collectionFinished)
    {
        // 收尾已确认完成时丢弃排队的重试，不再调用 attemptCaptureCleanup。判断依据：
        // 1) m_collectionFinished：采集线程已退出，之后只有本登记任务会访问原接收槽与写入器；
        // 2) captureCleanupSettled：写入器已关闭、回执两项未确认标志都为假、没有保留的网络策略 owner（见该函数）。
        // 典型来源是页面确认清洁后释放登记引用：登记析构会交接一次首次调度；此时再读取收尾说明会访问已关闭的项目。
        if (captureCleanupSettled(m_receipt))
        {
            return true; // 责任已全部结清，登记可以归还租约。
        }
        // 原worker因投影异常退出后，登记仍持有原接收槽；本入口串行重试，不创建替代采集。
        auto current = m_receipt; // 锁外更新副本，GUI始终只读已发布状态。
        lock.unlock();
        current.captureRecoveryInProgress = true;
        current.cleanupInProgress = true;
        publish(current);
        const bool complete = attemptCaptureCleanup(current, true, m_otherCleanupUnconfirmed); // 仅此显式请求执行一次。
        return complete;
    }
    m_stop.store(true);
    const auto revision = ++m_cleanupRevision; // 登记的首次尝试也必须交接给原worker，不能被进入恢复时消费。
    m_cleanupWake.notify_all();
    m_cleanupWake.wait(lock, [&] {
        return m_collectionFinished || (m_cleanupAttempted >= revision &&
            m_receipt.captureRecoveryPending && !m_receipt.captureRecoveryInProgress);
    });
    return m_collectionFinished && !m_receipt.cleanupUnconfirmed;
}

// captureCleanupSettled：
// - 作用：判断收尾是否已经确认完成，下面三项同时成立才算：
//   1) 原写入器已关闭（m_captureDocument 为空或 Info() 为空）：attemptCaptureCleanup 只在全部责任确认后关闭它，
//      后端采集函数不会自行关闭它；
//   2) receipt.cleanupUnconfirmed 与 receipt.captureRecoveryPending 都为假：API 采集、网络策略与启动入口都已确认；
//   3) 没有保留的网络策略 owner（m_networkIsolation 为空）。
// - 调用方式：只能由原采集线程，或采集线程退出后的登记任务调用；此时只有调用方会访问写入器与策略 owner。
// - 入参 receipt：最近发布的回执（m_receipt 或 receipt() 的副本）；返回：true 表示已确认完成。
// - 返回 true 后不得再调用 attemptCaptureCleanup / finishCaptureCleanup：它们会重新生成收尾说明，
//   其中的自动跟踪部分会读取已关闭的项目（#289 修过同类崩溃）。
bool PassiveApiCaptureOwner::captureCleanupSettled(const PassiveApiCaptureReceipt& receipt) const
{
    const bool writerClosed = !m_captureDocument || m_captureDocument->Info() == nullptr; // 原 writer 是否已归还。
    return writerClosed && !receipt.cleanupUnconfirmed && !receipt.captureRecoveryPending && !m_networkIsolation;
}

// 无输入；事务退出或提交拒绝后发布结束，输出由清退登记的等待谓词读取。
void PassiveApiCaptureOwner::notifyCollectionFinished()
{
    {
        const std::lock_guard lock(m_receiptMutex);
        m_collectionFinished = true;
    }
    m_cleanupWake.notify_all();
}

// 输入已有回执和本次重试资格；独立尝试责任后发布恢复，不改写首次结果或已封归档。
bool PassiveApiCaptureOwner::attemptCaptureCleanup(PassiveApiCaptureReceipt& receipt,
    bool retry, bool otherUnconfirmed)
{
    m_captureCleanupException = nullptr;
    try
    {
        if (retry && m_captureResult && !m_captureResult->CleanupTerminal())
        {
            m_captureResult->RetryCleanup(); // 原管道、来源及租约；首次Close事实仍保存在原槽。
        }
    }
    catch (...)
    {
        m_captureCleanupException = std::current_exception(); // API失败不能跳过独立策略撤销。
    }
    try
    {
        finishNetworkIsolation(receipt); // 每次只关闭原策略一次，不定时自动重试。
    }
    catch (...)
    {
        if (!m_captureCleanupException)
        {
            m_captureCleanupException = std::current_exception(); // 保留本次首错，仍继续投影状态。
        }
    }
    receipt.captureRecoveryPending = (m_captureResult && !m_captureResult->CleanupTerminal()) || m_networkIsolation;
    receipt.captureRecoveryInProgress = false;
    receipt.cleanupInProgress = false;
    receipt.cleanupUnconfirmed = receipt.captureRecoveryPending || otherUnconfirmed; // 仅原资源责任；归档失败仍为incomplete。
    receipt.incomplete = receipt.incomplete || (m_captureResult && !m_captureResult->CleanupComplete());
    try
    {
        if (m_captureResult)
        {
            receipt.captureRecovery = QString::fromStdString(Ksword::Evidence::WriteJson(
                m_captureResult->CleanupJson())); // 失败保留上次有效正文，确认位不依赖JSON投影。
        }
    }
    catch (...)
    {
        if (!m_captureCleanupException)
        {
            m_captureCleanupException = std::current_exception(); // 投影异常不能覆盖实际清退首错。
        }
    }
    receipt.captureRecoveryException = m_captureCleanupException != nullptr;
    receipt.incomplete = receipt.incomplete || receipt.captureRecoveryException;
    if (!receipt.cleanupUnconfirmed && m_captureDocument)
    {
        m_captureDocument->Close(); // 锁外先归还原writer，再发布允许新采样的清洁状态。
    }
    publish(receipt);
    return !receipt.cleanupUnconfirmed;
}

// 原采集返回后保留控制器；每次显式停止只唤醒一次原停止及排空，不修改首次失败或归档。
void PassiveApiCaptureOwner::finishCaptureCleanup(PassiveApiCaptureReceipt& receipt, bool otherUnconfirmed)
{
    quint64 attempted = 0; // 只消费实际执行过的恢复；关页及全局登记已排队请求必须保留。
    bool retry = false; // 首轮API已经由共享捕获尝试Close，仅独立撤销策略并发布当前责任。
    for (;;)
    {
        attemptCaptureCleanup(receipt, retry, otherUnconfirmed);
        if (!receipt.captureRecoveryPending)
        {
            break;
        }
        std::unique_lock lock(m_receiptMutex);
        m_cleanupAttempted = attempted; // 当前失败已完整发布，登记等待者不会读到旧回执。
        m_cleanupWake.notify_all();
        m_cleanupWake.wait(lock, [&] { return m_cleanupRevision > attempted; });
        attempted = m_cleanupRevision;
        lock.unlock();
        receipt.captureRecoveryInProgress = true;
        receipt.cleanupInProgress = true;
        publish(receipt);
        retry = true; // 下一轮只消费此显式请求，不重新启动采集或后台轮询。
    }
    receipt.captureRecoveryPending = false;
    receipt.captureRecoveryInProgress = false;
    receipt.cleanupInProgress = false;
    receipt.cleanupUnconfirmed = otherUnconfirmed;
    publish(receipt);
}

// 单次关闭同一策略owner；失败只保留责任，下一次尝试由已有停止/恢复入口显式触发。
void PassiveApiCaptureOwner::finishNetworkIsolation(PassiveApiCaptureReceipt& receipt)
{
    if (!m_networkIsolation)
    {
        return;
    }
    auto& snapshot = receipt.networkIsolation; // 恢复期间UI可查询同一轮真实策略责任。
    const auto closed = m_networkIsolation->Close(); // 每次仅尝试本轮未确认撤销的ID。
    ReadNetworkIsolation(closed, snapshot);
    if (!closed.success || !closed.clean)
    {
        receipt.incomplete = true;
        if (!snapshot.firstRecoveryError)
        {
            snapshot.firstRecoveryError = closed.win32Error ? closed.win32Error : ERROR_INVALID_STATE;
            snapshot.firstRecoveryStage = snapshot.stage;
        }
    }
    NetworkRequest request; // 完成期间只接受恢复，尚未消费的断开明确取消。
    {
        const std::lock_guard lock(m_receiptMutex);
        request = m_networkRequest;
    }
    if (request.revision > snapshot.appliedRevision)
    {
        snapshot.outcomes.clear();
        snapshot.requestSucceeded = !request.disconnected;
        for (const auto& target : request.targets)
        {
            const auto member = std::find_if(closed.members.begin(), closed.members.end(), [&](const auto& item)
                { return item.target.pid == target.pid && item.target.creationFileTime == target.creationTime; }); // 同实例撤销读回。
            const bool restored = !request.disconnected && member != closed.members.end() && member->policyId.empty(); // 仅证明本轮无策略。
            snapshot.outcomes.push_back({target.pid, target.creationTime, restored,
                restored ? 0U : request.disconnected ? static_cast<quint32>(ERROR_CANCELLED) :
                    closed.win32Error ? closed.win32Error : static_cast<quint32>(ERROR_INVALID_STATE),
                QStringLiteral("network-isolation-finishing")});
            snapshot.requestSucceeded = snapshot.requestSucceeded && restored;
        }
        snapshot.appliedRevision = request.revision;
    }
    if (!closed.clean)
    {
        return; // 保留唯一策略owner，API恢复不因策略失败而被卡在本函数。
    }
    snapshot.active = false;
    snapshot.canDisconnect = false;
    snapshot.canRestore = false;
    m_networkIsolation.reset(); // 共享控制器始终在原worker清退并释放，GUI析构不访问驱动。
    publish(receipt);
}

// 输入暂停/恢复意图，发布递增修订；停止中的旧owner不能接受新控制。
bool PassiveApiCaptureOwner::requestTransferPause(bool paused)
{
    if (!m_transferControl || m_stop.load() || !m_running.load())
    {
        return false;
    }
    const auto intent = m_transferControl->Read(); // 仅复制内存请求，不执行原生查询。
    if (paused)
    {
        // 旧合作/显式API入口可能只有Agent而尚无原生成员，不能把空集合的暂停意图当成实际挂起。
        // 从本轮回执冻结根强实例，交原目标队列建立观察owner；PE/线程起点已有原请求则复用。
        const auto current = receipt(); // GUI线程只复制原worker已发布值，不查询现场。
        const auto pid = current.actualPid ? current.actualPid : m_request.pid; // 已启动PE使用真实子实例。
        const auto creation = current.actualCreationTime ? current.actualCreationTime : m_request.creationTime;
        const auto members = m_transferControl->ReadMembers(); // 原集合拥有的当前实例。
        const auto targets = m_transferControl->ReadTargets(); // 已提交请求包含仍在建立owner的根。
        const bool represented = std::any_of(members.begin(), members.end(), [&](const auto& member)
        {
            return member.pid == pid && member.creationFileTime == creation && member.active;
        }) || std::any_of(targets.begin(), targets.end(), [&](const auto& target)
        {
            return target.target.pid == pid && target.target.processCreation == creation && !target.error &&
                target.stage != project::ApiTargetStage::Failed && target.stage != project::ApiTargetStage::Cancelled &&
                target.stage != project::ApiTargetStage::CleanupPending;
        });
        if (!represented && pid > 4 && creation)
        {
            quint64 requestId = UINT64_MAX; // 内部根请求从高端取号，避免占用界面已冻结但尚未提交的递增编号。
            for (auto target = targets.crbegin(); target != targets.crend(); ++target)
            {
                if (target->requestId == requestId)
                {
                    --requestId;
                }
            }
            if (!requestId)
            {
                return false;
            }
            project::ApiTargetRequest root; // 无执行地址的明确进程观察，原worker负责准入和清退。
            root.requestId = requestId;
            root.kind = project::ApiTargetKind::Process;
            root.target.pid = pid;
            root.target.processCreation = creation;
            root.controlOnly = true; // 只补原生暂停/恢复所有者，普通进程的默认写页监测保持由原起点选择。
            if (!m_transferControl->SubmitTarget(std::move(root)))
            {
                return false;
            }
        }
    }
    bool accepted = intent.revision != UINT64_MAX && m_transferControl->Publish(intent.revision + 1, paused); // 全局恢复保留原修订链。
    if (!paused)
    {
        // 同次继续明确释放启动页保留的自有挂起；原worker仍独占实际Resume和Ready校验。
        for (const auto& target : m_transferControl->ReadTargets())
        {
            if (canReleaseTarget(target))
            {
                accepted = m_transferControl->ReleaseTarget(target.requestId) || accepted;
            }
        }
    }
    return accepted;
}

// 明确追加目标只发布到本轮控制器；原worker再次核验强实例、Ready与清退责任。
bool PassiveApiCaptureOwner::requestTarget(project::ApiTargetRequest target)
{
    if (!m_transferControl || m_stop.load() || !m_running.load())
    {
        return false;
    }
    return m_transferControl->SubmitTarget(std::move(target));
}

// GUI消费原worker发布的拥有型状态，不从现场进程或历史选择推导Ready及挂起责任。
std::vector<project::ApiTargetState> PassiveApiCaptureOwner::targetStates() const
{
    return m_transferControl ? m_transferControl->ReadTargets() : std::vector<project::ApiTargetState>{};
}

// 用户hold在WaitingOwner中保留；Ready位与实际挂起责任齐备才开放继续，历史和清退失败均不授权。
bool PassiveApiCaptureOwner::canReleaseTarget(const project::ApiTargetState& target)
{
    return target.active && !target.error && target.ownerReady && target.agentReady &&
        target.heldForUser && !target.cleanupComplete && !target.initialSuspendReleased &&
        !target.entryHoldReleased && (target.stage == project::ApiTargetStage::WaitingOwner ||
            target.stage == project::ApiTargetStage::Ready);
}

// UI只回读请求；原生应用修订与真实Held成员来自已发布的同源JSON。
project::ApiTransferControl::Intent PassiveApiCaptureOwner::transferIntent() const
{
    return m_transferControl ? m_transferControl->Read() : project::ApiTransferControl::Intent{};
}

// 从本轮唯一控制器读回强实例；退出、清退及旧owner不获得新的动作资格。
std::optional<project::ApiTransferControl::MemberState> PassiveApiCaptureOwner::transferMember(
    quint32 pid, quint64 creationTime) const
{
    if (!m_transferControl || m_stop.load() || !m_running.load())
    {
        return std::nullopt;
    }
    return m_transferControl->ReadMemberState(pid, creationTime);
}

// 与 transferMember 同一资格门：只在原worker运行且未停止时返回已发布成员的纯内存副本。
std::vector<project::ApiTransferControl::MemberState> PassiveApiCaptureOwner::transferMembers() const
{
    if (!m_transferControl || m_stop.load() || !m_running.load())
    {
        return {};
    }
    return m_transferControl->ReadMembers();
}

// GUI只发布成员意图；同一原worker校验实例并承担暂停、恢复及清退，不创建第二个owner。
bool PassiveApiCaptureOwner::requestTransferMember(const project::ApiTransferControl::MemberState& expected,
    project::ApiTransferControl::MemberAction action)
{
    const auto current = transferMember(expected.pid, expected.creationFileTime); // 点击时重新读取纯内存资格。
    if (!current || !current->active || current->sampleId != expected.sampleId ||
        current->sessionId != expected.sessionId || current->epoch != expected.epoch ||
        current->backendInstanceId != expected.backendInstanceId)
    {
        return false;
    }
    bool available = false; // 每个动作使用原owner实际能力，不把tracking意图当作已附加。
    using Action = project::ApiTransferControl::MemberAction;
    switch (action)
    {
    case Action::Pause: available = current->canPause; break;
    case Action::Resume: available = current->canResume; break;
    case Action::StopTracking: available = current->canStopTracking; break;
    case Action::ResumeTracking: available = current->canResumeTracking; break;
    }
    if (!available)
    {
        return false;
    }
    auto revision = current->requestRevision; // 兼顾上一点击已接纳但原worker尚未消费的修订。
    const auto intent = m_transferControl->Read(); // 同一控制器最后意图，不解析JSON。
    for (const auto& member : intent.members)
    {
        if (member.pid == current->pid && member.creationFileTime == current->creationFileTime)
        {
            revision = (std::max)(revision, member.revision);
        }
    }
    return revision != UINT64_MAX && m_transferControl->PublishMember(revision + 1,
        current->pid, current->creationFileTime, action);
}

// 输入完整线程身份，输出原worker事实；原owner退休或换代后不继续授权旧状态。
std::optional<project::ApiTransferControl::ThreadState> PassiveApiCaptureOwner::transferThread(
    const project::ApiTransferControl::ThreadTarget& target) const
{
    const auto member = transferMember(target.pid, target.processCreation); // 只回读当前原成员内存快照。
    if (!member || !member->active || !member->tracking || !member->trackingRequested || member->cleanupPending ||
        member->sampleId != target.sampleId || member->sessionId != target.sessionId ||
        member->epoch != target.epoch || member->backendInstanceId != target.backendInstanceId)
    {
        return std::nullopt;
    }
    auto state = m_transferControl->ReadThreadState(target); // 完整八字段作为唯一键，不按TID找近似项。
    if (state)
    {
        bool pending = false; // 仅原worker尚未看到的新修订在途，应用失败不抹掉原canResume恢复资格。
        for (const auto& intent : m_transferControl->ReadThreadIntents())
        {
            if (project::ApiTransferControl::Key(intent.target) == project::ApiTransferControl::Key(target))
            {
                pending = intent.revision > state->requestRevision;
                state->requestRevision = (std::max)(state->requestRevision, intent.revision);
            }
        }
        // 已接纳尚未应用的点击期间关闭动作，不能把上一轮canPause/Resume当作当前资格。
        if (pending || state->cleanupPending || !state->active || state->exited)
        {
            state->canPause = false;
            state->canResume = false;
        }
    }
    return state;
}

// 输入用户显式所选线程及动作；只发布同控制器意图，不执行现场操作或建立新worker。
bool PassiveApiCaptureOwner::requestTransferThread(const project::ApiTransferControl::ThreadTarget& target,
    project::ApiTransferControl::ThreadAction action)
{
    using Control = project::ApiTransferControl;
    if (!m_transferControl || m_stop.load() || !m_running.load())
    {
        return false;
    }
    const auto state = transferThread(target); // Pause/Resume必须来自同一完整身份的实际资格。
    if (action != Control::ThreadAction::Query && (!state ||
        (action == Control::ThreadAction::Pause ? !state->canPause :
            action != Control::ThreadAction::Resume || !state->canResume)))
    {
        return false;
    }
    std::uint64_t revision = state ? state->requestRevision : 0; // 同时考虑原worker尚未消费的最后意图。
    for (const auto& intent : m_transferControl->ReadThreadIntents())
    {
        if (Control::Key(intent.target) == Control::Key(target))
        {
            if (action == Control::ThreadAction::Query)
            {
                return true; // 同一选择仅请求一次核验，不随状态刷新反复查询或覆盖暂停意图。
            }
            revision = (std::max)(revision, intent.revision);
        }
    }
    return revision != UINT64_MAX && m_transferControl->PublishThread(revision + 1, target, action);
}

// 返回可跨线程复制的值；锁内不执行 I/O。
PassiveApiCaptureReceipt PassiveApiCaptureOwner::receipt() const
{
    const std::lock_guard lock(m_receiptMutex); // 与后台发布共用同一把锁。
    return m_receipt;
}

// 输入强实例，返回原worker实际责任；调用方已持短回执锁，成员只读现有控制邮箱。
bool PassiveApiCaptureOwner::ownsPublishedTarget(std::uint32_t pid, std::uint64_t creation) const
{
    if (!pid || !creation || !(m_request.cooperative || m_request.explicitAttachment || m_request.launched))
    {
        return false;
    }
    if (m_transferControl)
    {
        const auto member = m_transferControl->ReadMemberState(pid, creation); // 原调试owner发布的实际责任。
        if (member && (member->active || !member->clean || member->cleanupPending))
        {
            return true;
        }
        for (const auto& target : m_transferControl->ReadTargets()) // 显式目标保留bootstrap及Agent独立责任。
        {
            if (target.target.pid == pid && target.target.processCreation == creation &&
                (target.active || !target.cleanupComplete))
            {
                return true;
            }
        }
    }
    const auto& network = m_receipt.networkIsolation; // 策略责任不借采集动作的active资格判断。
    if (!network.clean)
    {
        for (const auto& member : network.members)
        {
            if (member.pid == pid && member.creationTime == creation && !member.policyId.isEmpty())
            {
                return true;
            }
        }
    }
    // 根实例必须已有原控制器的核验/新建事实；仅手填请求或历史tracking不能占用。
    const bool verifiedRoot = m_receipt.startup && m_receipt.startup->pid == pid &&
        m_receipt.startup->creationFileTime == creation;
    const bool launchedRoot = m_request.launched && m_receipt.launchCleanupComplete.has_value();
    return m_receipt.actualPid == pid && m_receipt.actualCreationTime == creation &&
        (verifiedRoot || launchedRoot) && (m_receipt.cleanupUnconfirmed ||
            m_receipt.cleanupInProgress || m_receipt.captureRecoveryPending);
}

// 输入强实例，只读实际占用；不经过暂停/停止等动作准入，也不复制整份归档正文。
bool PassiveApiCaptureOwner::captureOwnsTarget(std::uint32_t pid, std::uint64_t creation) const
{
    const std::lock_guard lock(m_receiptMutex); // 与同owner回执发布串行，锁内不等待清退。
    return ownsPublishedTarget(pid, creation);
}

// 返回拥有该目标的实际owner最新发布回执；含真实sample和segment，不从页面归档补造。
std::optional<PassiveApiCaptureReceipt> PassiveApiCaptureOwner::captureOwnerReceipt(
    std::uint32_t pid, std::uint64_t creation) const
{
    const std::lock_guard lock(m_receiptMutex); // 匹配与回执复制使用同一发布快照。
    return ownsPublishedTarget(pid, creation) ? std::optional<PassiveApiCaptureReceipt>{m_receipt} : std::nullopt;
}

// 发布瞬时读回，不把后端对象暴露给 GUI。
void PassiveApiCaptureOwner::publish(PassiveApiCaptureReceipt& receipt)
{
    const std::lock_guard lock(m_receiptMutex); // 保护整份回执的一致性。
    auto& snapshot = receipt.networkIsolation; // worker旧值不能覆盖UI刚发布的新意图，返回值也保持一致。
    snapshot.requestedRevision = m_networkRequest.revision;
    snapshot.requestedDisconnected = m_networkRequest.disconnected;
    snapshot.pending = snapshot.requestedRevision > snapshot.appliedRevision;
    snapshot.canDisconnect = snapshot.canDisconnect && !m_stop.load();
    snapshot.canRestore = snapshot.active && (snapshot.canRestore || (snapshot.pending && snapshot.requestedDisconnected));
    m_receipt = receipt;
}

// 单个异步 worker 串行决定启动、正常停止及故障收尾。
PassiveApiCaptureReceipt PassiveApiCaptureOwner::collect()
{
    const auto finished = qScopeGuard([&] { notifyCollectionFinished(); }); // 异常也先结束原worker职责再通知登记。
    // 原配置只在本轮worker开始时读取；校验失败在创建采样和启动目标之前明确返回。
    ks::cli::ImportedApiFilters filters; // 复用CLI原v1/v2解析与允许例外，不另建Qt筛选引擎。
    std::function<bool(const ks::network::PacketRecord&)> networkFilter; // 拥有本轮已编译流量组。
    QString filterStage; // 配置故障保留实际文件责任，不被归一为项目或Agent启动失败。
    try
    {
        if (!m_request.filterFile.isEmpty())
        {
            filterStage = m_request.filterFile;
            filters = ks::cli::loadApiFilters(m_request.filterFile.toStdWString());
        }
        if (m_request.networkTraffic && !m_request.networkFilterFile.isEmpty())
        {
            filterStage = m_request.networkFilterFile;
            networkFilter = backend::LoadTrafficPacketFilter(m_request.networkFilterFile.toStdWString());
        }
    }
    catch (const std::exception& error)
    {
        PassiveApiCaptureReceipt rejected; // 配置失败没有采样，也没有系统网络或Agent操作。
        rejected.error = filterStage + QStringLiteral(": ") + QString::fromUtf8(error.what());
        rejected.incomplete = true;
        publish(rejected);
        return rejected;
    }
    // 只消费本次冻结的确认；缺确认、混合来源或残留确认均不回退到文件跟随。
    if ((m_request.launched && (m_request.cooperative || m_request.explicitAttachment ||
            m_request.attachmentConfirmed || (m_request.executable.isEmpty() && m_request.powerShellCommand.isEmpty()) ||
            m_request.pid || m_request.creationTime)) ||
        (!m_request.launched && (!m_request.executable.isEmpty() || m_request.entryRva.has_value())) ||
        (!(m_request.launched || m_request.cooperative || m_request.explicitAttachment) &&
            (m_request.networkTraffic.has_value() || m_request.captureAgentEtw)) ||
        (m_request.explicitAttachment && (!m_request.attachmentConfirmed || m_request.cooperative)) ||
        (!m_request.explicitAttachment && m_request.attachmentConfirmed) ||
        ((m_request.explicitAttachment || m_request.cooperative || m_request.launched) &&
            (!m_request.path.isEmpty() || m_request.sessionId)))
    {
        PassiveApiCaptureReceipt rejected; // 准入失败不打开项目、不发布配置、不装载 Agent。
        rejected.error = QStringLiteral("attachedApiAdmission");
        rejected.incomplete = true;
        return rejected;
    }
    if (m_request.cooperative || m_request.explicitAttachment || m_request.launched)
    {
        try
        {
            return m_stop.load() ? PassiveApiCaptureReceipt{} : collectCooperative(filters.pre, networkFilter);
        }
        catch (...)
        {
            m_collectionException = std::current_exception(); // 原投影/捕获首错独立保留，不被恢复覆盖。
            const auto failure = m_collectionException; // 恢复成功后仍交回已有异步异常入口。
            auto current = receipt(); // 回调已离开，恢复只消费最后发布的拥有型状态。
            current.incomplete = true;
            if (m_captureResult)
            {
                if (captureCleanupSettled(current))
                {
                    // 收尾已确认完成（写入器已关闭、两项未确认标志为假、没有网络策略 owner）：
                    // 异常发生在 finishCaptureCleanup 之后（例如关闭后的读回或文字拼接）。只发布“不完整”，
                    // 不再执行收尾；再执行会重新生成收尾说明并读取已关闭的项目。
                    publish(current);
                }
                else
                {
                    // 收尾未完成（异常发生在收尾之前或收尾途中）：保留原来的做法，由原 worker 继续收尾并等待重试。
                    finishCaptureCleanup(current, m_otherCleanupUnconfirmed);
                }
            }
            std::rethrow_exception(failure); // 交回已有异步异常入口，原owner和writer仍由登记强持。
        }
    }
    PassiveApiCaptureReceipt out; // 最终交回 UI 的状态和只读目录引用。
    project::ProjectDocument document; // 只在本工作线程访问的写租约。
    backend::PassiveApiCapture capture; // 本端独有文件游标及规则计数。
    const auto stopping = [&]() { return m_stop.load(); }; // 页面退出也走同一拥有型停止源。
    if (stopping())
    {
        return out;
    }
    // 路径和身份分别冻结；未经项目当前修订确认，不登记新采样。
    auto stage = backend::PassiveApiStartStage::Project; // 失败时保留实际阶段。
    auto result = document.Open(m_request.manifest.toStdWString(), project::ProjectAccess::ReadWrite); // 打开写租约。
    if (result && !stopping())
    {
        const auto path = m_request.path.toStdString(); // 保证 string_view 在 BeginProject 调用期间有效。
        const auto id = m_request.projectId.toStdString(); // 冻结目录 ID。
        const auto revision = m_request.revisionId.toStdString(); // 冻结配置修订。
        const auto title = std::string("API JSONL (PID ") + std::to_string(m_request.pid) + ")"; // 不保存本地化标题。
        const backend::PassiveApiStartRequest parameters{path, id, revision, title,
            {m_request.sessionId, m_request.pid, m_request.creationTime}, 0, false, filters.pre}; // 原证据连续保留，前置仅排除派生规则。
        project::SampleInfo sample; // 项目实际写入的目录身份。
        std::string epoch; // 本端采集代次，不等于来源会话 ID。
        result = capture.BeginProject(document, parameters, sample, epoch, stage);
        if (result)
        {
            // 一旦登记成功，先报告该目录行，再进入可被请求停止的读取循环。
            out.sample = std::make_shared<const SampleRequest>(SampleRequest{m_request.manifest, m_request.projectId,
                {QString::fromStdString(sample.sampleId), QString::fromStdString(sample.title), sample.createdUtc,
                    QString::fromStdString(sample.revisionId), QString::fromStdString(sample.snapshotId),
                    QString::fromStdString(sample.descriptionHash)}});
            out.epoch = QString::fromStdString(epoch);
            out.fileId = Text(capture.FileIdentity(), "fileId");
            m_running.store(true);
            const auto clearRunning = qScopeGuard([&]() { m_running.store(false); }); // 异常退出亦清理运行标志。
            publish(out);
            bool canContinue = true; // 后端返回 false 即停止轮询，不复活旧会话。
            auto nextReport = Clock::now(); // 显示回执不随每轮文件读取重复构建。
            while (!stopping() && canContinue)
            {
                canContinue = capture.Tick(document, sample.sampleId);
                if (const auto now = Clock::now(); now >= nextReport)
                {
                    nextReport = now + std::chrono::milliseconds(250);
                    ReadProgress(capture, out);
                    publish(out);
                }
                if (canContinue && !stopping())
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50)); // 后端同样限速，无忙等。
                }
            }
            // 原写入方可以继续追加；Finish 仅冻结并排空本端可见前缀。
            capture.Finish(document, sample.sampleId, canContinue ? std::string_view("requested") : capture.FailureReason());
            ReadProgress(capture, out);
            document.Close();
            publish(out);
        }
    }
    if (!result)
    {
        out.error = StartError(stage, result);
    }
    return out;
}

PassiveApiCaptureReceipt PassiveApiCaptureOwner::collectCooperative(const ks::winapi_monitor::CliEventFilter& preFilter,
    const std::function<bool(const ks::network::PacketRecord&)>& networkFilter)
{
    PassiveApiCaptureReceipt out; // 新结果只绑定本次登记的采样。
    out.captureAgentEtw = m_request.captureAgentEtw; // 启动失败也保留本次真实请求策略。
    m_captureDocument = std::make_unique<project::ProjectDocument>(); // 启动前登记原writer，投影异常后仍由owner持有。
    auto& document = *m_captureDocument; // 仅原worker访问，登记回退只在worker退出后接手。
    m_captureResult = std::make_unique<project::CooperativeApiReceipt>(); // 预留强owner接收槽早于任何原生启动。
    const auto opened = document.Open(m_request.manifest.toStdWString(), project::ProjectAccess::ReadWrite);
    const auto id = m_request.projectId.toStdString(); // 用户选择时冻结的项目 ID。
    const auto revision = m_request.revisionId.toStdString(); // 在 CreateSample 时校验该修订。
    if (!opened || document.Info()->projectId != id)
    {
        out.error = StartError(backend::PassiveApiStartStage::Project,
            opened ? project::ProjectResult{project::ProjectError::StaleRevision, 0, "cooperativeApiProject"} : opened);
        return out;
    }
    if (m_stop.load())
    {
        return out;
    }

    // 持续或有限区间均由当前原生会话负责计时、排空和收尾。
    const auto title = m_request.cooperativeTitle.toStdString(); // 本轮启动前由 UI 冻结的标题。
    const DWORD durationMs = m_request.durationMs; // 冻结时限只控制 Ready 后区间，不改变启动及清退超时。
    const auto mode = m_request.explicitAttachment ? project::ApiCaptureMode::ExplicitAttachment :
        project::ApiCaptureMode::CooperativeResident; // 明确选择准入，不用装载失败或合作标记推断模式。
    m_running.store(true);
    const auto clearRunning = qScopeGuard([&]() { m_running.store(false); });
    // 各段共享同一个冻结目录请求；无提交时由终态补上实际登记的采样。
    const auto bindSample = [&](const project::SampleInfo& sample) {
        if (!out.sample)
        {
            out.sample = std::make_shared<const SampleRequest>(SampleRequest{m_request.manifest, m_request.projectId,
                {QString::fromStdString(sample.sampleId), QString::fromStdString(sample.title), sample.createdUtc,
                    QString::fromStdString(sample.revisionId), QString::fromStdString(sample.snapshotId),
                    QString::fromStdString(sample.descriptionHash)}});
        }
    };
    const project::CooperativeApiControlPoll controlProgress = [&](const project::CooperativeApiControlProgress& progress)
    {
        bindSample(progress.sample); // 控制身份只消费当前writer已经创建的真实采样。
        out.cleanupInProgress = progress.closing; // 原worker关闭准入后立即展示清退，不继续等待Ready。
        pollNetworkIsolation(progress, out);
        publish(out); // 清退状态独立于网络是否启用及归档是否产生新段。
    };
    out.actualPid = m_request.pid; // 已有实例保持冻结身份，新建来源由launch回调替换。
    out.actualCreationTime = m_request.creationTime;
    const project::CooperativeApiReady ready = [&](std::uint64_t session, std::uint64_t coverageRevision) {
            // 只发布同一会话的就绪证据，归档字段仍等待实际提交和回读。
            out.cooperativeSession = session;
            out.readyCoverageRevision = coverageRevision;
            out.agentReady = true;
            publish(out);
        };
    const project::CooperativeApiCommitted committed = [&](const project::SampleInfo& sample, const project::ProjectApiCheckpoint& checkpoint,
            const project::CooperativeApiRuleReceipt& rules) {
            // 通过发布水位更新活动回执；终段标记不代表采集线程已退出或资源已清退。
            bindSample(sample);
            out.segment = checkpoint.ordinal;
            out.recordedRows = checkpoint.lastSourceSequence;
            out.validatedRows = checkpoint.lastSourceSequence; // 活采中只报告已知的已核验普通包下界。
            ApplyCooperativeRules(rules, out);
            publish(out);
        };
    const project::CooperativeApiTransferCommitted transferred = [&](const project::CooperativeApiTransferReceipt& transfers) {
            // 三路活动共用原writer的采样身份；未开启自动接管时，网络和ETW仍属于本次真实采样。
            if (transfers.handoffSample)
            {
                bindSample(*transfers.handoffSample);
            }
            if (!transfers.handoff.isNull())
            {
                out.transferHandoffStatus = QString::fromStdString(Ksword::Evidence::WriteJson(transfers.handoff));
            }
            // 只搬运本轮规范快照，不等API终段才显示配套来源；null保持未启用，不伪造成功空结果。
            out.networkTraffic = transfers.networkTraffic.isNull() ? QString() :
                QString::fromStdString(Ksword::Evidence::WriteJson(transfers.networkTraffic));
            out.agentEtw = transfers.agentEtw.isNull() ? QString() :
                QString::fromStdString(Ksword::Evidence::WriteJson(transfers.agentEtw));
            out.fileArtifactCount = Count(transfers.fileArtifacts, "publishedCount"); // 文件lane在原API段之后发布，不借API段号代替。
            // 只发布已提交前缀内的候选，原始包继续由该采样的归档入口读取。
            out.transferCandidates = transfers.candidateCount;
            out.evictedTransferWrites = transfers.evictedWrites;
            if (!transfers.recent.empty())
            {
                out.latestTransfer = transfers.recent.back();
            }
            // 复用同一次已发布回调搬运 APC 值，不增加采集、查询或轮询入口。
            out.apcTransferCandidates = transfers.apcCandidateCount;
            out.latestApcTransfer.reset();
            if (!transfers.recentApc.empty())
            {
                out.latestApcTransfer = transfers.recentApc.back();
            }
            // 原 transfers 回调同时携带上下文候选，只复制已发布值，不新增 timer/query。
            out.contextTransferCandidates = transfers.contextCandidateCount;
            out.latestContextTransfer.reset();
            if (!transfers.recentContext.empty())
            {
                out.latestContextTransfer = transfers.recentContext.back();
            }
            publish(out);
        };
    const project::CooperativeApiStartup startupProgress = [&](const ks::winapi_monitor::CaptureStartupProgress& startup) {
            // 只复制控制器已确认的事实；模块存在和装载开始都不能推进本端 Ready。
            if (out.startup == startup)
            {
                return;
            }
            out.startup = startup;
            out.attachmentIdentityVerified = startup.attachmentIdentityVerified;
            out.agentLoadAttempted = startup.agentLoadAttempted;
            out.agentModuleVerified = startup.agentModuleVerified;
            publish(out);
        };
    auto& run = *m_captureResult; // 两种调用共享预留槽，后续JSON/Qt投影异常不释放原controller。
    out.cleanupUnconfirmed = true; // 从调用开始保留恢复责任；异常不能以worker结束冒充clean。
    m_otherCleanupUnconfirmed = m_request.launched; // 启动返回/回调确认前不能丢bootstrap独立责任。
    publish(out);
    if (m_request.launched)
    {
        auto launched = project::CaptureLaunchedApi(document,
            {m_request.executable.toStdWString(), m_request.entryRva, durationMs, title, revision,
                  m_request.autoTransfer, m_request.networkTraffic, m_request.captureAgentEtw, m_transferControl,
                  preFilter, networkFilter, m_request.etwAcceptRecord,
                  {m_request.arguments.toStdWString(), m_request.administrator, m_request.explorerParent,
                      m_request.explicitLaunchIdentity}, m_request.holdAtStart, m_request.powerShellCommand.toStdWString(),
                  m_request.rawOptions, false, false, m_request.captureScreenshots},
            m_stop, ready, committed, transferred, startupProgress, [&](const project::LaunchedApiProgress& progress) {
                if (progress.launch)
                {
                    out.actualPid = progress.launch->pid;
                    out.actualCreationTime = progress.launch->creationFileTime;
                }
                out.launchCleanupComplete = progress.cleanupComplete;
                m_otherCleanupUnconfirmed = !progress.cleanupComplete; // 投影抛出前先登记原启动责任。
                out.launchProgress = QString::fromStdString(Ksword::Evidence::WriteJson(project::LaunchedApiProgressJson(progress)));
                out.launchCleanupError = progress.cleanupError;
                // 正常bootstrap退出仅完成入口交接；失败且尚未清退才进入整轮恢复显示。
                out.cleanupInProgress = out.cleanupInProgress ||
                    (progress.error && progress.cleanupAttempted && !progress.cleanupComplete);
                if (progress.error && out.error.isEmpty())
                {
                    // 首错在原回调立即发布；后续stage变化或清退成功不能改写原因。
                    out.error = QString::fromLatin1(progress.stage) + QStringLiteral(" · Win32 ") + QString::number(progress.error);
                }
                publish(out); // 只回投值，UI线程不查进程。
            }, controlProgress, &run); // 原生启动前登记持久槽，不能用返回投影覆盖它。
        m_otherCleanupUnconfirmed = !launched.cleanupComplete;
        out.launchCleanupComplete = launched.cleanupComplete;
        out.launchCleanupError = launched.cleanupError;
        if (launched.error)
        {
            if (out.error.isEmpty())
            {
                out.error = QString::fromLatin1(launched.stage) + QStringLiteral(" · Win32 ") + QString::number(launched.error);
            }
            out.incomplete = true;
        }
    }
    else
    {
        (void)project::CaptureCooperativeApi(document,
            {m_request.pid, m_request.creationTime, durationMs, title, revision, m_request.captureAgentEtw, mode, {},
                 m_request.autoTransfer, m_request.networkTraffic, m_transferControl, preFilter, networkFilter,
                  m_request.etwAcceptRecord, m_request.initialTarget, m_request.rawOptions, false, false, m_request.captureScreenshots},
            m_stop, ready, committed, transferred, startupProgress, controlProgress, &run);
    }
    out.fileArtifactCount = Count(run.transfers.fileArtifacts, "publishedCount"); // 最后一段文件快照也保留独立已发布水位。
    if (!run.screenshots.isNull())
    {
        out.screenshots = QString::fromStdString(Ksword::Evidence::WriteJson(run.screenshots)); // 截图失败只在详情里说明，不影响其它证据。
    }
    if (m_request.captureAgentEtw || run.etw)
    {
        out.agentEtw = QString::fromStdString(Ksword::Evidence::WriteJson(project::ApiCaptureEtwJson(run.etw)));
        out.incomplete = out.incomplete || !run.etw || run.etw->Incomplete(); // API成功不能清除ETW缺口。
    }
    if (m_request.networkTraffic || run.networkTraffic)
    {
        // 同一worker已经关闭网络源；仅搬运规范全文，网络失败不被API成功或空结果覆盖。
        out.networkTraffic = QString::fromStdString(Ksword::Evidence::WriteJson(project::ApiCaptureNetworkJson(run.networkTraffic)));
    }
    const auto& capture = run.capture; // 即使采样登记失败，也保留控制器实际返回的附加事实。
    out.cleanupComplete = capture.cleanupComplete;
    // 配置未发布不能单独证明全链clean；装载、配套来源及异常各自保留原责任。
    out.cleanupUnconfirmed = !run.CleanupTerminal() || m_otherCleanupUnconfirmed;
    out.cleanupInProgress = false; // 原调用已返回；未确认责任由独立字段保留，不假装仍有worker重试。
    if (out.error.isEmpty() && run.failureStage)
    {
        out.error = QString::fromLatin1(run.failureStage) + QStringLiteral(" · Win32 ") + QString::number(run.failureError);
    }
    if (!capture.errors.empty())
    {
        const auto diagnostic = QString::fromStdWString(capture.errors.front()); // 管道诊断不能被提前返回丢掉。
        out.error = out.error.isEmpty() ? diagnostic : out.error + QStringLiteral(" · ") + diagnostic;
    }
    out.attachmentIdentityVerified = capture.attachmentIdentityVerified;
    out.agentLoadAttempted = capture.agentLoadAttempted;
    out.agentModuleVerified = capture.agentModuleVerified;
    if (capture.startup)
    {
        // 终态使用原控制器冻结的启动快照，不从清退期收到的包推导更晚阶段。
        out.startup = capture.startup;
    }
    // 共享终态包含规则、配套来源及归档缺口；此前的launch/ETW失败与后续独立读回仍分别保留。
    out.incomplete = out.incomplete || run.Incomplete();
    // CreateSample成功后，后续读样本、生成代次或接管初始化仍可失败；已登记身份不能随失败丢失。
    if (!run.sample.sampleId.empty())
    {
        bindSample(run.sample);
    }
    if (!run.transferHandoff.isNull())
    {
        out.transferHandoff = QString::fromStdString(Ksword::Evidence::WriteJson(run.transferHandoff)); // 含首段前接管失败的终态原文。
        out.transferHandoffStatus.clear(); // 终态切换后不遗留较早的活动快照。
    }
    if (!run.sampleStatus || !run.agentPathAvailable)
    {
        out.incomplete = true; // 已登记但未形成归档的失败不能显示成成功的零包采样。
        if (out.error.isEmpty())
        {
            out.error = StartError(backend::PassiveApiStartStage::Sample, !run.sampleStatus ? run.sampleStatus :
                project::ProjectResult{project::ProjectError::NotFound, 0, "cooperativeApiAgentPath"});
        }
        finishCaptureCleanup(out, m_otherCleanupUnconfirmed);
        return out;
    }

    ApplyCooperativeRules(run.rules, out);
    // 不能用归档成功代替采集就绪或清退，各字段继续消费原控制器的独立值。
    out.agentReady = capture.started;
    out.readyCoverageRevision = capture.readyCoverageRevision.value_or(0);
    out.validatedRows = run.ordinaryPackets;
    out.preFilteredRows = run.preFilteredPackets;
    const auto root = std::find_if(capture.processes.begin(), capture.processes.end(), [&](const auto& process) {
        return process.pid == out.actualPid && process.creation == out.actualCreationTime;
    }); // 只投影同一实际目标的回执。
    if (root != capture.processes.end())
    {
        out.cooperativeSession = root->connected ? root->session : 0;
        out.hooksRemoved = root->removed;
        out.cleanPipeEof = root->cleanPipeEof;
        out.targetExited = root->exited;
        out.targetExitJson = QString::fromStdString(Ksword::Evidence::WriteJson(
            project::ApiCaptureProcessExitJson(*root))); // 只搬运同轮原对象回执，不按PID重新查询。
        out.terminationJson = QString::fromStdString(Ksword::Evidence::WriteJson(
            project::ApiCaptureTerminationJson(*root))); // 同一后端终态，不另造前端判断。
    }
    if (!run.archiveStatus)
    {
        const auto diagnostic = StartError(backend::PassiveApiStartStage::Sample, run.archiveStatus); // 归档失败追加，不覆盖启动首错。
        out.error = out.error.isEmpty() ? diagnostic : out.error + QStringLiteral(" · ") + diagnostic;
    }
    finishCaptureCleanup(out, m_otherCleanupUnconfirmed);
    if (!out.cleanupUnconfirmed && run.archive.flushed && run.committedSegments)
    {
        // 独立读回同一次采样的已发布前缀，规则累计值继续使用共享回执。
        const auto replay = ReadOfflineSegment(SampleRawSegmentPath(*out.sample), [] { return false; }, out.sample.get(),
            run.committedSegments, SegmentProjection::ApiClues);
        if (replay.lastVerifiedOrdinal != run.committedSegments || replay.verifiedApiClueRows != run.retainedClues ||
            replay.prefixBytes != run.archive.flushed->byteOffset || replay.verifiedRows != run.archive.flushed->lastSequence ||
            replay.apiFollowSourceRows != run.archivedPackets ||
            replay.apiArchiveSource != Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe ||
            (run.archiveStatus && replay.end != SegmentEnd::Complete))
        {
            out.incomplete = true;
            const auto diagnostic = QStringLiteral("cooperative-api-readback-mismatch"); // 已发布水位与关闭后读回不同。
            out.error = out.error.isEmpty() ? diagnostic : out.error + QStringLiteral(" · ") + diagnostic;
        }
        if (replay.apiFollowSourceRows && replay.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe)
        {
            // 若后段失效，仍显示关闭后可独立确认的较短前缀。
            out.recordedRows = *replay.apiFollowSourceRows;
            out.segment = replay.lastVerifiedOrdinal;
        }
    }
    return out;
}
}
