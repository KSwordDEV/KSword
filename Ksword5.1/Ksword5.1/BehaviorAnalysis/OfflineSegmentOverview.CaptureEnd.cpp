#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "PassiveApiCapturePane.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeStatusRole.h"

#include <QBoxLayout>
#include <QFont>
#include <QLabel>
#include <QStringList>
#include <QVBoxLayout>

// ============================================================
// OfflineSegmentOverview.CaptureEnd.cpp
// 作用：“监控与事件”运行屏上结束监控的可见反馈。
// 1) 结束进度行：点“结束监控”并确认后（或监控自行结束时），会话行下方显示
//    “正在结束监控：当前步骤”、忙碌滑块与已等待的秒数（复用共享 InlineProgressStrip）；
// 2) 收尾说明区：收尾待重试时写“监控已停止，还有收尾没完成”，逐行列出没完成的收尾项；
//    “结束监控”点击无法执行时也在这里写原因，不让点击静默无效；
// 3) captureEndView：API 监控与“仅 ETW”监控的结束状态合并计算，按钮、空态与说明区共用。
// 调用方式：applyScreen 末尾调 updateCaptureEndPresentation；点击入口调 showCaptureEndFeedback。
// 刷新来源：采集回执变化经原有 statusChanged → updateLiveControls → applyScreen，
//          不新增轮询定时器；已等待秒数由共享进度行自身在可见期间按秒刷新。
// ============================================================

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        constexpr char kCaptureEndProgressSlot[] = "behavior_capture_end"; // 结束进度行的槽位标识。

        // CaptureEndRunOwner 作用：结束进度行本轮使用的所有者标签；同一次结束内换步骤不重置已等待秒数。
        QString CaptureEndRunOwner()
        {
            return QStringLiteral("behavior_capture_end");
        }
    }

    // API 监控优先：它在准备、运行、停止或收尾待重试时，按它的阶段；否则看“仅 ETW”监控的停止与待重试。
    OfflineSegmentOverview::CaptureEndView OfflineSegmentOverview::captureEndView() const
    {
        CaptureEndView view; // 默认没有在结束。
        if (m_apiCapture && apiSessionActive())
        {
            view.phase = m_apiCapture->endPhase();
            view.api = view.phase != CaptureEndPhase::None;
            view.step = m_apiCapture->endStepText();
            view.items = m_apiCapture->pendingCleanupItems();
            return view;
        }
        if (m_liveStopping)
        {
            // “仅 ETW”：停止记录、排空并保存，后端没有更细的阶段。
            view.phase = CaptureEndPhase::Stopping;
            view.step = sourceText(QStringLiteral("停止 ETW 记录并保存"));
        }
        else if (m_liveRecovery && !m_liveBusy)
        {
            // “仅 ETW”收尾待重试：会话回执里已写明原因与重试方法。
            view.phase = CaptureEndPhase::CleanupPending;
            view.items.push_back({sourceText(QStringLiteral("ETW 事件")), m_liveFeedback});
        }
        return view;
    }

    // 按当前屏与结束状态切换进度行和说明区；只改显示，不发起停止或重试。
    void OfflineSegmentOverview::updateCaptureEndPresentation()
    {
        if (!m_sessionBar || !m_apiCapture)
        {
            return; // 构造期间会话行尚未创建。
        }
        const bool monitoring = m_screen == OverviewScreen::Monitoring; // 结束进度与收尾说明只属于运行屏。
        const auto end = captureEndView(); // 当前结束状态。
        const bool ending = monitoring &&
            (end.phase == CaptureEndPhase::Stopping || end.phase == CaptureEndPhase::CleanupRetrying); // 是否显示进度行。

        // 1) 结束进度行：同一次结束只换步骤文字，已等待的秒数继续累计；进入收尾待重试或结束后收起。
        if (ending)
        {
            auto* rootLayout = qobject_cast<QBoxLayout*>(layout()); // 页根纵向布局，进度行插在会话行下方。
            auto* strip = ks::ui::EnsureInlineProgressSlot(this, rootLayout, m_sessionBar, kCaptureEndProgressSlot);
            const auto stage = sourceText(QStringLiteral("正在结束监控：%1")).arg(end.step); // 阶段文字。
            if (strip && strip->isActive() && ks::ui::InlineProgressRunOwner(strip) == CaptureEndRunOwner())
            {
                strip->setStage(stage);
            }
            else if (strip)
            {
                // 总量未知：忙碌滑块 + 已等待秒数；结束不能取消，本轮不设取消按钮。
                ks::ui::BeginInlineProgressRun(strip, CaptureEndRunOwner(), stage, 0);
            }
        }
        else if (auto* strip = ks::ui::FindInlineProgressSlot(this, kCaptureEndProgressSlot))
        {
            ks::ui::FinishInlineProgressOwner(strip, CaptureEndRunOwner());
        }

        // 2) 收尾说明区：收尾待重试时列出没完成的项；点击无法执行时写原因（开始表单屏不显示）。
        const bool pending = monitoring && end.phase == CaptureEndPhase::CleanupPending; // 是否显示收尾项。
        const bool feedback = !m_endActionFeedback.isEmpty() && m_screen != OverviewScreen::Setup; // 是否显示点击原因。
        if (!pending && !feedback)
        {
            if (m_captureEndNotice)
            {
                m_captureEndNotice->hide();
            }
            return;
        }
        ensureCaptureEndNotice();
        QStringList lines; // 正文各行：收尾项、下一步、点击原因。
        if (pending)
        {
            for (const auto& item : end.items)
            {
                lines << CaptureCleanupItemLine(item);
            }
            if (end.api)
            {
                lines << sourceText(QStringLiteral("点“重试收尾”再试一次；完整说明见“会话详情”。"));
                // 目标进程退出且管道断开即可结束 API 采集的收尾；组件不再响应时这是唯一的恢复办法。
                lines << sourceText(QStringLiteral("多次重试仍没有变化时，可以先结束目标进程，再点“重试收尾”。"));
            }
        }
        if (feedback)
        {
            lines << m_endActionFeedback;
        }
        m_captureEndTitle->setText(sourceText(QStringLiteral("监控已停止，还有收尾没完成")));
        m_captureEndTitle->setVisible(pending);
        ks::ui::ApplyStatusRole(m_captureEndTitle, ks::ui::StatusRole::Warning);
        m_captureEndText->setText(lines.join(u'\n'));
        // 只有点击原因时整段用提示色；收尾项正文保持普通文字色，标题承担警示。
        ks::ui::ApplyStatusRole(m_captureEndText, pending ? ks::ui::StatusRole::None : ks::ui::StatusRole::Warning);
        m_captureEndNotice->show();
    }

    // 说明区：标题 + 正文，无描边内容面，插在会话行正下方；默认隐藏。
    QWidget* OfflineSegmentOverview::ensureCaptureEndNotice()
    {
        if (m_captureEndNotice)
        {
            return m_captureEndNotice;
        }
        m_captureEndNotice = new QWidget(this);
        m_captureEndNotice->setObjectName(QStringLiteral("aa_overview_capture_end_notice"));
        ks::ui::StylePrimaryContentPanel(m_captureEndNotice, false); // 与空态面板同一内容面，不另画线框。
        auto* noticeLayout = new QVBoxLayout(m_captureEndNotice); // 卡片内边距沿用 16px。
        noticeLayout->setContentsMargins(16, 16, 16, 16);
        noticeLayout->setSpacing(8);
        m_captureEndTitle = new QLabel(m_captureEndNotice);
        m_captureEndTitle->setObjectName(QStringLiteral("aa_overview_capture_end_title"));
        m_captureEndTitle->setTextFormat(Qt::PlainText);
        m_captureEndTitle->setWordWrap(true);
        QFont titleFont = m_captureEndTitle->font(); // 标题只加粗，字号沿用应用字体。
        titleFont.setBold(true);
        m_captureEndTitle->setFont(titleFont);
        m_captureEndText = new QLabel(m_captureEndNotice);
        m_captureEndText->setObjectName(QStringLiteral("aa_overview_capture_end_text"));
        m_captureEndText->setTextFormat(Qt::PlainText);
        m_captureEndText->setWordWrap(true);
        m_captureEndText->setTextInteractionFlags(Qt::TextSelectableByMouse); // 错误码可选中复制。
        noticeLayout->addWidget(m_captureEndTitle);
        noticeLayout->addWidget(m_captureEndText);
        // 插在会话行之后；找不到会话行时追加到页根末尾。
        auto* rootLayout = qobject_cast<QBoxLayout*>(layout()); // 页根纵向布局。
        const int anchor = rootLayout ? rootLayout->indexOf(m_sessionBar) : -1; // 会话行在布局中的位置。
        if (rootLayout && anchor >= 0)
        {
            rootLayout->insertWidget(anchor + 1, m_captureEndNotice, 0);
        }
        else if (rootLayout)
        {
            rootLayout->addWidget(m_captureEndNotice, 0);
        }
        m_captureEndNotice->hide();
        return m_captureEndNotice;
    }

    // 点击入口回报结果：空串表示请求已发出，清除上一条原因；非空时立即显示在说明区。
    void OfflineSegmentOverview::showCaptureEndFeedback(const QString& reason)
    {
        m_endActionFeedback = reason;
        updateCaptureEndPresentation();
    }
}
