#pragma once

// ============================================================
// HomeHealthPanel.h
// 作用：首页上部的“本机体检”区域。
// - 结论行：发现几项需要关注、检查了几类、哪些还没检查；
// - 驱动/管理员横幅：深度体检缺什么、怎么开启；
// - 两排分类卡片：常规检查（不需要驱动）与内核检查（需要驱动）；
// - “需要关注”表格与页底采集摘要行。
// 页面类型：监控/仪表盘（分组指标 + 采样时间）+ 主列表/审计结果（需要关注表格）。
// 交互：轻量检查在首次显示时自动跑一次；深度检查只在用户点击后运行；
//      所有采集在 AsyncOperation 后台线程执行，界面线程只做呈现。
// ============================================================

#include "HomeHealthTypes.h"

#include <QPointer>
#include <QString>
#include <QWidget>

#include <array>

class QLabel;
class QPushButton;
class QTableView;

namespace ks::ui
{
    class AsyncOperation;
    class CollectionSummaryLine;
    class VerdictSummaryCard;
}

namespace ks::home
{
    class HomeFindingsModel;

    class HomeHealthPanel final : public QWidget
    {
        Q_OBJECT

    public:
        explicit HomeHealthPanel(QWidget* parent = nullptr);
        ~HomeHealthPanel() override;

        // startAutomaticLightCheck 作用：首页首次显示时调用；本次运行只自动执行一次轻量检查。
        void startAutomaticLightCheck();

        // notifyDriverStarted 作用：主窗口确认驱动服务启动后调用，横幅改为“可以开始深度体检”。
        void notifyDriverStarted();

    signals:
        // navigationRequested 作用：请求主窗口跳转到 Dock 的某页，并尽量应用筛选。
        void navigationRequested(const QString& dockKey, const QString& pageId, const QString& filterId);

        // driverEnableRequested 作用：用户点了“加载驱动”，由主窗口走现有的驱动启用流程。
        void driverEnableRequested();

        // adminRestartRequested 作用：用户点了“以管理员重启”，由主窗口走协调退出后的提权重启。
        void adminRestartRequested();

    protected:
        void changeEvent(QEvent* event) override;

    private:
        // buildUi 作用：创建全部控件与布局，只在构造时调用一次。
        void buildUi();

        // runChecks 作用：提交一次体检请求；runLight/runDeep 指定检查范围，manual 表示用户手动触发。
        void runChecks(bool runLight, bool runDeep, bool manual);

        // applyReport 作用：把后台结果合并进当前报告并刷新全部呈现。
        void applyReport(const HealthCheckReport& report);

        // refreshPresentation 作用：按当前报告与运行状态重绘卡片、结论、表格、摘要与横幅。
        void refreshPresentation();

        // refreshStaticTexts 作用：设置按钮、标题等静态文字（语言切换时重新调用）。
        void refreshStaticTexts();

        // activateCategory 作用：卡片被点击时跳到该类别的深层页面。
        void activateCategory(HealthCategory category);

        // activateFinding 作用：“需要关注”某行被激活时打开对象（进程详情或对应页面）。
        void activateFinding(int row);

        // handleDroppedRequest 作用：请求被取消、结果被丢弃时恢复界面状态并结束任务卡片。
        void handleDroppedRequest();

        // finishProgressTask 作用：结束本次手动体检登记的任务卡片。
        void finishProgressTask(bool success, bool canceled);

        ks::ui::AsyncOperation* m_operation = nullptr;      // m_operation：后台体检控制器（单在途 + 最新待办）。
        HealthCheckReport m_report;                         // m_report：合并后的当前报告（轻量与深度各自更新）。
        bool m_hasReport = false;                           // m_hasReport：是否已有任何一次结果。
        bool m_automaticStarted = false;                    // m_automaticStarted：本次运行是否已自动跑过轻量检查。
        bool m_runningLight = false;                        // m_runningLight：轻量检查进行中。
        bool m_runningDeep = false;                         // m_runningDeep：深度检查进行中。
        bool m_driverKnownAvailable = false;                // m_driverKnownAvailable：最近一次探测驱动可用。
        bool m_driverProbed = false;                        // m_driverProbed：是否已探测过驱动。
        int m_progressTaskId = 0;                           // m_progressTaskId：手动体检的任务卡片 ID，0 表示未登记。

        QLabel* m_titleLabel = nullptr;                     // m_titleLabel：区域标题“本机体检”。
        QLabel* m_conclusionLabel = nullptr;                // m_conclusionLabel：结论行。
        QPushButton* m_rerunButton = nullptr;               // m_rerunButton：重新检查（轻量）。
        QPushButton* m_deepButton = nullptr;                // m_deepButton：深度体检（需要驱动）。
        QPushButton* m_cancelButton = nullptr;              // m_cancelButton：取消正在进行的检查。
        QWidget* m_driverBanner = nullptr;                  // m_driverBanner：驱动状态横幅。
        QLabel* m_driverBannerLabel = nullptr;              // m_driverBannerLabel：驱动横幅文字。
        QPushButton* m_driverEnableButton = nullptr;        // m_driverEnableButton：加载驱动。
        QWidget* m_adminBanner = nullptr;                   // m_adminBanner：管理员权限横幅。
        QLabel* m_adminBannerLabel = nullptr;               // m_adminBannerLabel：管理员横幅文字。
        QPushButton* m_adminRestartButton = nullptr;        // m_adminRestartButton：以管理员重启。
        QLabel* m_lightSectionLabel = nullptr;              // m_lightSectionLabel：“常规检查”分区标题。
        QLabel* m_deepSectionLabel = nullptr;               // m_deepSectionLabel：“内核检查（需要驱动）”分区标题。
        QPushButton* m_riskCenterButton = nullptr;          // m_riskCenterButton：在 ARK 风险中心查看全部。
        QLabel* m_findingsTitleLabel = nullptr;             // m_findingsTitleLabel：“需要关注（N）”。
        QPushButton* m_openFindingButton = nullptr;         // m_openFindingButton：查看所选。
        QTableView* m_findingsTable = nullptr;              // m_findingsTable：需要关注表格。
        HomeFindingsModel* m_findingsModel = nullptr;       // m_findingsModel：表格模型。
        ks::ui::CollectionSummaryLine* m_summaryLine = nullptr; // m_summaryLine：采集摘要行。
        std::array<ks::ui::VerdictSummaryCard*, kHealthCategoryCount> m_cards{}; // m_cards：按类别索引的卡片。
    };
}
