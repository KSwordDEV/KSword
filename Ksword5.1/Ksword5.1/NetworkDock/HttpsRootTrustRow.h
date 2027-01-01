#pragma once

// ============================================================
// HttpsRootTrustRow.h
// 作用：
// 1) HTTPS 解析页工具区里的“根证书”状态行：显示 KSword 根证书当前是否在
//    当前用户的“受信任的根证书颁发机构”里；
// 2) 提供“移除根证书”危险动作，确认后按指纹从同一证书存储删除；
// 3) 读取与删除都复用“KSword 留下的内容”里 cert_https_root_trusted 条目背后的
//    ks::persist::ScanEntryRows / ks::persist::Remove，和那一页删的是同一批证书。
// 线程：读取和删除都在后台线程执行；界面线程只更新文字、按钮并调用页面回调。
// 实现：HttpsRootTrustRow.cpp。
// ============================================================

#include "../ksword/persist/persist_types.h"

#include <QWidget>

#include <cstdint>    // std::uint32_t：读取失败时的 Win32 错误码。
#include <functional> // std::function：写日志、移除状态变化的页面回调。
#include <vector>     // std::vector：上一次读取到的可移除证书行。

class QLabel;
class QPushButton;
class QShowEvent;

namespace ks::ui
{
    class AsyncOperation;
}

namespace network_dock_detail
{
    // HttpsRootTrustRow 作用：根证书信任状态 + 重新读取 + 移除，作为一行放进 HTTPS 解析页工具区。
    // 调用方式：
    //   auto* row = new HttpsRootTrustRow(toolbar);
    //   row->setLogCallback(...);              // 移除结果写进页面日志框
    //   row->setRemovingChangedCallback(...);  // 移除开始/结束时页面刷新自己的按钮
    //   toolsLayout->addWidget(row);
    //   信任证书完成后调用 row->refreshTrustState()；页面有后台任务时调用 row->setExternalBusy(true)。
    class HttpsRootTrustRow final : public QWidget
    {
    public:
        // 构造函数作用：建状态文字、刷新按钮、移除按钮与两个后台控制器；构造时不读取，首次显示时读取。
        // 参数 parent：父控件（HTTPS 解析页工具区），不能为空。
        explicit HttpsRootTrustRow(QWidget* parent);

        // 析构函数作用：第一步关闭两个后台控制器，之后不再回调页面；已开始的删除事务在后台照常收尾。
        ~HttpsRootTrustRow() override;

        // refreshTrustState 作用：在后台重新读取根证书信任状态，完成后刷新文字与按钮。
        // 调用方式：信任证书完成、本行显示、用户点刷新时调用；连续调用只保留最新一次；移除进行中时忽略。
        void refreshTrustState();

        // setExternalBusy 作用：页面有证书准备或代理启停等后台任务时禁用移除按钮。
        // 参数 busy：true 表示页面正忙。
        void setExternalBusy(bool busy);

        // isRemoving 作用：返回是否正在后台移除根证书；页面据此禁用“信任证书”，避免同时导入和删除。
        [[nodiscard]] bool isRemoving() const;

        // setLogCallback 作用：登记写页面日志的回调；参数 callback 接收一行已翻译的日志文字。
        void setLogCallback(std::function<void(const QString&)> callback);

        // setRemovingChangedCallback 作用：登记“移除开始/结束”时的回调；页面在回调里刷新自己的按钮状态。
        void setRemovingChangedCallback(std::function<void()> callback);

    protected:
        // showEvent 作用：每次显示时重新读取一次，在别处信任或删除后回到本页即可看到最新状态。
        void showEvent(QShowEvent* event) override;

    private:
        // requestRemoval 作用：冻结上一次读取到的证书，弹确认框，确认后提交后台删除事务。
        void requestRemoval();

        // applyTrustState 作用：把一次读取结果写入成员并刷新界面。
        // 参数 trustedCount：受信任根存储里 KSword 根证书的张数。
        // 参数 removableRows：现在可以删除的证书行（删除时冻结为目标）。
        // 参数 readErrorCode：无法读取时的错误码；0 表示读取成功。
        void applyTrustState(int trustedCount,
            std::vector<ks::persist::ScanRow> removableRows,
            std::uint32_t readErrorCode);

        // setRemoving 作用：切换“正在移除”状态；开始时取消在途读取，并通知页面刷新按钮。
        void setRemoving(bool removing);

        // updateControls 作用：按当前状态刷新状态文字与按钮可用性；文字没变化时不重写。
        void updateControls();

        // writeLog 作用：通过页面回调写一行日志；未登记回调时不做任何事。
        void writeLog(const QString& line) const;

    private:
        QLabel* m_statusLabel = nullptr;                    // m_statusLabel：“根证书：已受信任（N 张）”等状态文字。
        QPushButton* m_refreshButton = nullptr;             // m_refreshButton：重新读取信任状态（纯图标按钮）。
        QPushButton* m_removeButton = nullptr;              // m_removeButton：“移除根证书”危险动作按钮。
        ks::ui::AsyncOperation* m_queryOperation = nullptr; // m_queryOperation：读取控制器，只保留最新一次请求。
        ks::ui::AsyncOperation* m_removeOperation = nullptr; // m_removeOperation：删除事务控制器，已接受的事务不取消。
        std::vector<ks::persist::ScanRow> m_removableRows;  // m_removableRows：上一次读取到、现在可以删除的证书行。
        int m_trustedCount = 0;                              // m_trustedCount：受信任根存储里 KSword 根证书的张数。
        std::uint32_t m_readErrorCode = 0;                   // m_readErrorCode：上一次读取失败的错误码；0 表示成功。
        bool m_stateKnown = false;                           // m_stateKnown：是否已经完成过至少一次读取。
        bool m_removing = false;                             // m_removing：删除事务是否正在后台执行。
        bool m_externalBusy = false;                         // m_externalBusy：页面是否有证书准备、代理启停等后台任务。
        std::function<void(const QString&)> m_logCallback;  // m_logCallback：写页面日志的回调。
        std::function<void()> m_removingChangedCallback;    // m_removingChangedCallback：移除开始/结束时通知页面。
    };
}
