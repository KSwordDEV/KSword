#include "NetworkFirewallProgress.h"

// ============================================================
// NetworkFirewallProgress.cpp
// 作用：实现防火墙事件页进度行的仲裁逻辑（历史刷新优先，主机名反查次之）。
// ============================================================

#include "../UI/InlineProgressStrip.h"

#include <QString>

#include <utility>

namespace network_firewall_progress
{
    namespace
    {
        // kHistoryShowDelayMs：历史刷新进度行的延迟显示时间，短刷新不闪烁。
        constexpr int kHistoryShowDelayMs = 400;
        // kHostnameShowDelayMs：反查进度行的延迟显示时间；实时监控下零星反查较快完成，不必每次都显示。
        constexpr int kHostnameShowDelayMs = 1000;
    }

    EventAreaProgress::EventAreaProgress(ks::ui::InlineProgressStrip* strip)
        : m_strip(strip)
    {
    }

    void EventAreaProgress::setHostnameStopHandler(std::function<void()> handler)
    {
        m_hostnameStopHandler = std::move(handler);
    }

    void EventAreaProgress::beginHistory(std::function<void()> stopHandler)
    {
        if (m_shutdown || m_strip.isNull())
        {
            return;
        }

        // 历史刷新优先：即使反查正在显示，也立即切换为历史刷新的忙碌进度。
        m_owner = Owner::History;
        m_strip->setShowDelay(kHistoryShowDelayMs);
        m_strip->setCancelHandler(std::move(stopHandler));
        m_strip->start(QStringLiteral("正在读取 WFP 历史事件"), 0);
    }

    void EventAreaProgress::updateHistory(const qint64 readCount)
    {
        if (m_shutdown || m_strip.isNull() || m_owner != Owner::History)
        {
            return;
        }

        // 总量未知：已读条数写进阶段文字，进度条保持忙碌滑块。
        // 传入中文模板渲染结果，进度行按模板翻译，语言切换后同样可以重新翻译。
        m_strip->setStage(QStringLiteral("正在读取 WFP 历史事件，已读 %1 条").arg(readCount));
    }

    void EventAreaProgress::endHistory()
    {
        if (m_shutdown || m_strip.isNull() || m_owner != Owner::History)
        {
            return;
        }

        // 结束历史进度；反查仍在进行时立即接着显示反查进度。
        m_strip->finish();
        m_owner = Owner::None;
        if (m_hostnameActive)
        {
            showHostname();
        }
    }

    void EventAreaProgress::updateHostname(
        const quint64 runId,
        const qint64 done,
        const qint64 total,
        const bool finished)
    {
        if (m_shutdown || m_strip.isNull())
        {
            return;
        }

        // 旧任务迟到的进度或结束通知：新任务已经开始，直接丢弃。
        if (runId < m_hostnameRunId)
        {
            return;
        }
        m_hostnameRunId = runId;

        // 结束通知：只有当前任务结束才收起进度行。
        if (finished)
        {
            m_hostnameActive = false;
            if (m_owner == Owner::Hostname)
            {
                m_strip->finish();
                m_owner = Owner::None;
            }
            return;
        }

        // 记录最新进度；历史刷新占用进度行时只记录，等历史结束后再显示。
        m_hostnameActive = true;
        m_hostnameDone = done;
        m_hostnameTotal = total;
        if (m_owner == Owner::History)
        {
            return;
        }
        if (m_owner == Owner::None)
        {
            showHostname();
            return;
        }
        m_strip->setProgress(done, total);
    }

    void EventAreaProgress::shutdown()
    {
        // 页面析构：收起进度行并忽略之后的全部更新。
        if (!m_strip.isNull())
        {
            m_strip->finish();
        }
        m_owner = Owner::None;
        m_hostnameActive = false;
        m_shutdown = true;
    }

    void EventAreaProgress::showHostname()
    {
        if (m_strip.isNull())
        {
            return;
        }

        // 反查总量已知（排队地址数），显示确定进度；取消图标用于清空待反查队列。
        m_owner = Owner::Hostname;
        m_strip->setShowDelay(kHostnameShowDelayMs);
        m_strip->setCancelHandler(m_hostnameStopHandler);
        m_strip->start(QStringLiteral("正在反查主机名"), m_hostnameTotal);
        m_strip->setProgress(m_hostnameDone, m_hostnameTotal);
    }
}
