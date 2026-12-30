#pragma once

// ============================================================
// NetworkFirewallProgress.h
// 作用：
// 1) 防火墙事件页工具带进度行的仲裁器：WFP 历史刷新与主机名反查共用同一条进度行；
// 2) 历史刷新优先显示；反查在历史刷新期间只记录进度，历史结束后接着显示；
// 3) 反查任务按启动序号区分，迟到的旧任务进度与结束通知被丢弃；
// 4) 只在 UI 线程调用；后台线程通过页面既有的排队回投把进度送到这里。
//
// 调用方式：
//   m_eventProgress = std::make_unique<network_firewall_progress::EventAreaProgress>(strip);
//   m_eventProgress->setHostnameStopHandler([...]() { 清空待反查队列; });
//   m_eventProgress->beginHistory(停止回调);  updateHistory(已读条数);  endHistory();
//   m_eventProgress->updateHostname(任务序号, 已完成, 总数, 是否结束);
//   m_eventProgress->shutdown();   // 页面析构
// ============================================================

#include <QPointer>
#include <QtGlobal>

#include <functional>

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace network_firewall_progress
{
    // EventAreaProgress：事件页进度行的显示仲裁，不持有任何后台状态。
    class EventAreaProgress final
    {
    public:
        // 构造函数：
        // - strip：事件页工具带内的进度行（归页面所有，这里只弱引用）；
        // - 处理：初始为空闲状态，不显示任何进度。
        explicit EventAreaProgress(ks::ui::InlineProgressStrip* strip);

        // setHostnameStopHandler 作用：
        // - 登记“停止反查主机名”的动作（由页面清空待反查队列）；
        // - handler：用户点击进度行取消图标时在 UI 线程调用；空函数表示不提供停止。
        void setHostnameStopHandler(std::function<void()> handler);

        // beginHistory 作用：
        // - 开始一次 WFP 历史刷新，进度行切换为历史刷新（总量未知，显示忙碌滑块）；
        // - stopHandler：用户点击取消图标时调用，用于让后台停止读取。
        void beginHistory(std::function<void()> stopHandler);

        // updateHistory 作用：
        // - 更新历史刷新已读取的事件条数，显示在阶段文字中；
        // - readCount：已读取条数；进度行不属于历史刷新时忽略。
        void updateHistory(qint64 readCount);

        // endHistory 作用：
        // - 历史刷新结束（成功、失败或停止）；若反查仍在进行，进度行改为显示反查进度。
        void endHistory();

        // updateHostname 作用：
        // - 接收主机名反查任务的进度或结束通知；
        // - runId：反查任务启动序号（单调递增）；done/total：已完成与总数；finished：任务已结束。
        void updateHostname(quint64 runId, qint64 done, qint64 total, bool finished);

        // shutdown 作用：
        // - 页面析构或停止时结束进度行并丢弃之后的全部更新。
        void shutdown();

    private:
        // Owner：进度行当前的使用者。
        enum class Owner
        {
            None,      // None：空闲，进度行隐藏。
            History,   // History：WFP 历史刷新正在使用。
            Hostname   // Hostname：主机名反查正在使用。
        };

        // showHostname 作用：把进度行切换为主机名反查，并写入最近一次记录的进度。
        void showHostname();

        QPointer<ks::ui::InlineProgressStrip> m_strip; // m_strip：事件页进度行，页面销毁后自动置空。
        Owner m_owner = Owner::None;                    // m_owner：进度行当前使用者。
        quint64 m_hostnameRunId = 0;                    // m_hostnameRunId：已见过的最新反查任务序号。
        bool m_hostnameActive = false;                  // m_hostnameActive：最新反查任务是否仍在进行。
        qint64 m_hostnameDone = 0;                      // m_hostnameDone：最新反查任务已完成的地址数。
        qint64 m_hostnameTotal = 0;                     // m_hostnameTotal：最新反查任务的地址总数（含排队中的）。
        bool m_shutdown = false;                        // m_shutdown：页面已析构，之后的更新全部忽略。
        std::function<void()> m_hostnameStopHandler;    // m_hostnameStopHandler：停止反查的动作。
    };
}
