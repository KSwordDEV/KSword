#pragma once

#include "../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeException.h"
#include "NativeStackInstructionArchive.h"
#include "NativeImageLoadArchive.h"
#include <winerror.h>
#include <functional>

namespace Ksword::Evidence {

// 三端单owner的串行归档状态；调用方持有writer和lane游标，本对象不创建项目或控制会话。
class NativeExceptionArchive final {
public:
    // 每会话首次调用加载一次冻结规则库；Describe和逐条求值均不再读包。
    void Initialize();
    // 输入原writer、真实sample及共享游标，逐条核验后推进一次再ACK；失败保留原事务供显式重试。
    // Session提供完整记录读取、轻量coverage及精确ACK；三端wrapper沿模板接线，不另复制待写记录。
    template<class Session>
    bool Drain(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& ordinal, std::optional<std::uint64_t>& previous, Session& session,
        bool retry = false, bool retired = false, bool laneBlocked = false)
    {
        configurationKnown_ = true;
        configured_ = project != nullptr; // 在读队列前先记录真实writer模式，失败不能沿用未配置资格。
        try
        {
            Initialize(); // 同一会话的异常与指令流共享一份冻结规则库。
        }
        catch (...)
        {
            failed_ = true;
            result_ = {BehaviorAnalysis::ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, "nativeExceptionInitializeFailed"};
            return false;
        }
        // 异常准备失败也锁住本lane；普通轮询只更新coverage并返回失败，不让新栈记录越过。
        // 已冻结事务仍先完成精确ACK；无项目模式不把未归档pending当作写入失败锁。
        if (((project && failed_ && !retry) || transaction_.Prepared()) && !DrainRecords(project, sample, ordinal, previous,
            [&session] { return session.ReadExceptionRecords(); },
            [&session] { return session.ReadExceptionCoverage(); },
            [&session](const auto& owner, const auto& key) { return session.AcknowledgeExceptionRecord(owner, key); },
            retry, retired, laneBlocked, true)) return false;
        if (!stackInstructions_.Drain(project, sample, ordinal, previous, session, retry, retired, laneBlocked)) return false;
        if (!DrainRecords(project, sample, ordinal, previous,
            [&session] { return session.ReadExceptionRecords(); },
            [&session] { return session.ReadExceptionCoverage(); },
            [&session](const auto& owner, const auto& key) { return session.AcknowledgeExceptionRecord(owner, key); },
            retry, retired, laneBlocked)) return false;
        if constexpr (requires { session.ReadImageLoadSource(); }) {
            imageLoadConfigured_ = true;
            try {
                const bool saved = imageLoads_.Drain(project, sample, ordinal, previous,
                    project && retired && !imageLoadFinalRead_ ? session.ReadImageLoadSource() : nullptr,
                    retired, retry, laneBlocked);
                if (saved && retired) imageLoadFinalRead_ = true;
                return saved;
            } catch (...) {
                failed_ = true;
                result_ = {BehaviorAnalysis::ProjectError::RecoveryRequired, ERROR_UNHANDLED_EXCEPTION, "nativeImageLoadSourceReadFailed"};
                return false;
            }
        }
        return true;
    }
    // 只有无项目的明确未归档模式，或已核对空队列且无待确认事务，才允许释放本端writer。
    bool ReadyToRelease() const noexcept;
    // 完整同源状态供原详情JSON搜索、复制和导出；不加载规则、不回读目标。
    JsonValue Describe() const;
    std::shared_ptr<const NativeStackInstructionDelivery> LastStackDelivery() const noexcept
    { return stackInstructions_.LastDelivery(); }

private:
    using NativeBatch = ks::cli::behavior_analysis::control::NativeExceptionBatch;
    using NativeCoverage = ks::cli::behavior_analysis::control::NativeExceptionCoverageSnapshot; // 不持有记录的真实水位。
    using NativeOwner = ks::cli::behavior_analysis::control::OwnerIdentity;
    using NativeKey = ks::cli::behavior_analysis::control::NativeExceptionRecordKey;
    // 输入原owner记录/轻量coverage/精确ACK方法，返回本轮无失败；新尾留到下轮，释放另查ReadyToRelease。
    bool DrainRecords(BehaviorAnalysis::ProjectDocument* project, std::string_view sample,
        std::uint64_t& ordinal, std::optional<std::uint64_t>& previous,
        const std::function<NativeBatch()>& read,
        const std::function<NativeCoverage()>& readCoverage,
        const std::function<bool(const NativeOwner&, const NativeKey&)>& acknowledge,
        bool retry, bool retired, bool laneBlocked, bool pendingOnly = false);

    bool initialized_ = false; // 规则库本轮是否已经尝试加载，坏包同样冻结。
    bool configurationKnown_ = false; // 未调用Drain前不能推定显式未归档模式。
    bool configured_ = false; // 调用方是否实际配置并持有项目writer。
    bool observed_ = false; // 是否已读取原owner队列，缺读取不能声明pending为零。
    bool retired_ = false; // 原owner是否已经真实clean且未附加，不以Close请求代替退出。
    bool failed_ = false; // 首次失败暂停普通轮询重试，只接受显式恢复。
    bool chainAdvanced_ = false; // 当前事务的ordinal/previous已经且仅已经推进一次。
    std::uint64_t pending_ = 0; // 最近原队列读取实际待确认数。
    NativeOwner owner_; // 最近原队列所属完整身份。
    NativeOwner transactionOwner_; // 当前待确认事务冻结的原owner，不能由后次读回替换。
    NativeKey key_; // 当前冻结事务精确ACK键，不与执行事件去重键混用。
    ks::cli::behavior_analysis::control::NativeExceptionCoverage coverage_; // 同次原owner累计覆盖。
    BehaviorAnalysis::ProjectNativeExceptionAppend transaction_; // 刷盘失败和ACK失败均保留同一事务。
    BehaviorAnalysis::Detection::NativeExceptionContextJournal exceptionContext_; // 精确ACK后推进原强线程顺序。
    BehaviorAnalysis::ProjectNativeExecutionReceipt receipt_; // 当前或最近成功事务真实坐标。
    BehaviorAnalysis::ProjectResult result_; // 归档/ACK独立结果，不覆盖原生clean。
    std::shared_ptr<const BehaviorAnalysis::Detection::StackBehaviorRuleDatabase> rules_; // 会话冻结规则库。
    NativeStackInstructionArchive stackInstructions_; // same owner/writer/raw-native cursor
    bool imageLoadConfigured_ = false, imageLoadFinalRead_ = false;
    NativeImageLoadArchive imageLoads_; // final source record shares the same cursor, never an execution event
};

} // namespace Ksword::Evidence
