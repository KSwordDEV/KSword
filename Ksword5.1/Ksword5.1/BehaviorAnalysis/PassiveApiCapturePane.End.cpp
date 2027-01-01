#include "../Framework.h"
#include "PassiveApiCapturePane.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"

#include <algorithm>

// ============================================================
// PassiveApiCapturePane.End.cpp
// 作用：结束监控的显示状态——结束阶段、当前步骤、没完成的收尾项，以及会话详情里的“没完成的收尾”分区。
// 数据来源只有本端已发布回执（m_currentReceipt）、冻结请求和停止标志，不查询后台、不新增轮询；
// 回执每次变化由原有刷新节拍（readProgress）通知总览，总览再读取这里的结果。
// 调用方式：OfflineSegmentOverview 的“结束监控”按钮、结束进度行、收尾说明区与空态读取
//          endPhase / endStepText / pendingCleanupItems；receiptDocument 调 appendPendingCleanup。
// ============================================================

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 阶段判定依据：
    // - captureRecoveryPending：采集线程保留着原会话，等待用户重试收尾（采集线程仍在或已退出两种形态都算）；
    //   captureRecoveryInProgress 表示这次重试正在执行；
    // - 其余情况下，采集线程仍在（m_busy）且本端已请求停止（m_stopping）或后端已关闭准入（cleanupInProgress），
    //   就是正在结束；监控因时长到期或目标退出自行结束时也会走到这里。
    CaptureEndPhase PassiveApiCapturePane::endPhase() const
    {
        if (!m_owner)
        {
            return CaptureEndPhase::None;
        }
        const auto& receipt = m_currentReceipt; // 本轮请求最后发布的回执。
        if (receipt.captureRecoveryPending)
        {
            return receipt.captureRecoveryInProgress ? CaptureEndPhase::CleanupRetrying : CaptureEndPhase::CleanupPending;
        }
        if (m_busy && (m_stopping || receipt.cleanupInProgress))
        {
            return CaptureEndPhase::Stopping;
        }
        return CaptureEndPhase::None;
    }

    // 步骤依据（只用回执里已有字段）：
    // - cleanupInProgress：后端已关闭准入，正在等目标卸下拦截、交回剩余数据，并把剩余记录写完；
    // - captureRecovery 非空且 cleanupUnconfirmed 为假：采集调用已返回、收尾已确认，正在核对写入的记录；
    // - 其余：停止请求已发出，采集还没停下。
    QString PassiveApiCapturePane::endStepText() const
    {
        const auto phase = endPhase(); // 当前结束阶段。
        if (phase == CaptureEndPhase::CleanupRetrying)
        {
            return sourceText(QStringLiteral("重试收尾"));
        }
        if (phase != CaptureEndPhase::Stopping)
        {
            return {};
        }
        const auto& request = m_owner->request(); // 本轮冻结请求，区分实时监控与跟随 API 日志。
        if (!(request.cooperative || request.explicitAttachment || request.launched))
        {
            return sourceText(QStringLiteral("停止跟随 API 日志"));
        }
        const auto& receipt = m_currentReceipt; // 本轮请求最后发布的回执。
        if (receipt.cleanupInProgress)
        {
            return sourceText(QStringLiteral("等待目标归还、保存剩余记录"));
        }
        if (!receipt.captureRecovery.isEmpty() && !receipt.cleanupUnconfirmed)
        {
            return sourceText(QStringLiteral("写入并核对记录"));
        }
        return sourceText(QStringLiteral("停止采集"));
    }

    // 收尾项来源（按显示顺序）：
    // 1) 回执 captureRecovery（收尾说明 JSON）：API 采集、ETW、网络记录、交接模块、重试异常；
    // 2) 回执 networkIsolation：断网设置没撤销（cleanupPending 或 clean 为假），错误码取首次恢复错误；
    // 3) 回执 launchCleanupComplete / launchCleanupError：启动程序时创建的对象没清理；
    // 4) 原 owner 的追加目标状态：cleanupComplete 为假的目标；
    // 5) 回执 captureRecoveryException：最近一次重试抛出异常。
    // 全部读不出时给一条兜底说明，提示到“会话详情”查看完整收尾说明。
    QVector<CaptureCleanupItem> PassiveApiCapturePane::pendingCleanupItems() const
    {
        QVector<CaptureCleanupItem> items; // 没完成的收尾项。
        const auto& receipt = m_currentReceipt; // 本轮请求最后发布的回执。
        if (!m_owner || !receipt.captureRecoveryPending)
        {
            return items;
        }
        // 1) 收尾说明 JSON：原文与界面语言都没变时复用上次解析结果，避免每次刷新重复解析大文档。
        const auto language = ks::i18n::LanguageManager::instance().currentLanguageId(); // 当前界面语言。
        if (receipt.captureRecovery != m_cleanupItemsJson || language != m_cleanupItemsLanguage)
        {
            m_cleanupItemsJson = receipt.captureRecovery;
            m_cleanupItemsLanguage = language;
            m_cleanupItemsCache = DescribeCaptureCleanupJson(receipt.captureRecovery);
        }
        items = m_cleanupItemsCache;

        // 2) 断网设置：本轮自有的网络阻断策略还没撤销。
        const auto& network = receipt.networkIsolation; // 网络控制的已发布快照。
        if (network.cleanupPending || !network.clean)
        {
            const quint64 networkError = network.firstRecoveryError ? network.firstRecoveryError : network.win32Error; // 恢复错误码。
            items.push_back({sourceText(QStringLiteral("断网设置")),
                AppendCaptureErrorCode(sourceText(QStringLiteral("目标进程的断网还没撤销")), networkError)});
        }

        // 3) 启动程序：启动入口创建的对象还没清理。
        if (receipt.launchCleanupComplete.has_value() && !*receipt.launchCleanupComplete)
        {
            items.push_back({sourceText(QStringLiteral("启动程序")),
                AppendCaptureErrorCode(sourceText(QStringLiteral("启动时创建的对象还没清理")), receipt.launchCleanupError)});
        }

        // 4) 追加的目标：每个没收尾的目标单列一行。
        const auto targets = m_owner->targetStates(); // 原 worker 已发布的目标状态副本。
        for (const auto& target : targets)
        {
            if (target.cleanupComplete)
            {
                continue;
            }
            items.push_back({sourceText(QStringLiteral("追加的目标")), AppendCaptureErrorCode(
                sourceText(QStringLiteral("目标 #%1（PID %2）还没收尾")).arg(target.requestId).arg(target.target.pid),
                target.error)});
        }

        // 5) 最近一次重试抛出异常，且收尾说明里没有同类项时补一行。
        const auto errorCategory = sourceText(QStringLiteral("收尾出错")); // 异常项的类别名。
        const bool exceptionListed = std::any_of(items.cbegin(), items.cend(),
            [&errorCategory](const CaptureCleanupItem& item) { return item.category == errorCategory; }); // 是否已列出异常。
        if (receipt.captureRecoveryException && !exceptionListed)
        {
            items.push_back({errorCategory, sourceText(QStringLiteral("重试收尾时出错"))});
        }
        if (items.isEmpty())
        {
            items.push_back({sourceText(QStringLiteral("收尾")),
                sourceText(QStringLiteral("没能读出是哪一项没完成，完整说明见“会话详情”"))});
        }
        return items;
    }

    // 会话详情：“没完成的收尾”分区按“类别 → 说明”逐项列出；完整原文仍在“收尾重试结果”分区。
    void PassiveApiCapturePane::appendPendingCleanup(ks::ui::FieldDocument& document) const
    {
        const auto items = pendingCleanupItems(); // 与运行屏同一份收尾项。
        if (items.isEmpty())
        {
            return;
        }
        document.section(QStringLiteral("没完成的收尾"));
        for (const auto& item : items)
        {
            // 类别与说明都已按当前语言翻译，字段名不再二次翻译。
            ks::ui::FieldNode node; // 单条收尾项字段。
            node.kind = ks::ui::FieldNode::Kind::Field;
            node.name = item.category;
            node.value = item.detail;
            node.translateName = false;
            node.status = ks::ui::FieldNode::Status::Warning;
            document.nodes.last().children.push_back(std::move(node));
        }
    }
}
