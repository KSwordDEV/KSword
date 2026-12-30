#pragma once

// ============================================================
// HomeHealthPanel.h
// 作用：首页上部的“本机体检”区域，只做精简总览：
// - 结论行：发现几项可疑、另有几项提示、检查了几类、哪些还没检查；检查中写“已完成 n/m 类”；
//   最近一次运行被取消时写明，保留的旧结果在所在行写出采集时间；
// - 常规检查：每类一行“类别 | 结论 | 说明 | ›”，点进去就是带筛选的列表页（页内说明在那里）；
// - 内核检查：没有驱动时收成一行“需要驱动 [加载驱动]”，有驱动或已有结果时展开为五行；
// - 页底采集摘要行。
// 页面类型：监控/仪表盘（分组结论 + 采样时间）；具体对象与处置都在对应列表页内完成。
// 交互：轻量检查在首次显示时自动跑一次；深度检查只在用户点击后运行；
//      所有采集在 AsyncOperation 后台线程执行，界面线程只做呈现；
//      每个类别查完即单独显示结论，其余行显示“检查中 n/m”与细进度条。
// 实现分两个文件：HomeHealthPanel.cpp（界面与呈现）、HomeHealthPanel.Run.cpp（提交、逐类结果与进度）。
// ============================================================

#include "HomeHealthTypes.h"

#include <QDateTime>
#include <QPointer>
#include <QString>
#include <QVector>
#include <QWidget>

#include <array>
#include <cstdint>
#include <memory>

class QLabel;
class QPushButton;
class QTimer;

namespace ks::ui
{
    class AsyncOperation;
    class AsyncUiDispatcher;
    class CollectionSummaryLine;
}

namespace ks::home
{
    class HomeCheckRow;
    class HealthProgressRelay;

    class HomeHealthPanel final : public QWidget
    {
        Q_OBJECT

    public:
        explicit HomeHealthPanel(QWidget* parent = nullptr);
        ~HomeHealthPanel() override;

        // startAutomaticLightCheck 作用：首页首次显示时调用；本次运行只自动执行一次轻量检查。
        void startAutomaticLightCheck();

        // notifyDriverStarted 作用：主窗口确认驱动服务启动后调用，内核检查行改为可以开始深度体检。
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

        // applyReport 作用：把后台最终结果合并进当前报告并刷新全部呈现（最终结果以它为准）。
        void applyReport(const HealthCheckReport& report);

        // applyStreamedCategory 作用：后台某个类别先行结束时，在界面线程合并这一类的结果与发现。
        // 入参 ticket：提交时的运行票据，不是当前票据时丢弃；result/findings：该类别结果与发现。
        void applyStreamedCategory(std::uint64_t ticket, const HealthCategoryResult& result,
            const QVector<HealthFinding>& findings);

        // mergeCategoryResult 作用：按“有结果才覆盖”的规则合并一个类别；返回 true 表示覆盖了旧结果（旧发现应移除）。
        // 覆盖时同时记下采集时间、标记本次运行已得到新结果，并清除“旧结果”标记。
        // 入参 incoming：本次该类别结果；sampledAt：这份结果的采集时间。
        bool mergeCategoryResult(const HealthCategoryResult& incoming, const QDateTime& sampledAt);

        // markStaleCategories 作用：运行结束时调用；本次运行包含、却没有得到新结果、仍显示以前结论的类别
        // 标为“旧结果”，行内与摘要据此写明采集时间。
        void markStaleCategories();

        // scheduleStreamDrain 作用：后台通知有新进度时调用，启动 100ms 合并定时器（已在等待时不重复启动）。
        void scheduleStreamDrain();

        // drainStreamProgress 作用：合并定时器到期后取走最新进度，只更新仍在检查的类别并刷新呈现。
        void drainStreamProgress();

        // updateProgressTask 作用：按各类别进度的加权和更新手动体检的任务卡片（自动体检不登记卡片）。
        void updateProgressTask();

        // endRun 作用：结束本次运行的界面状态：清除逐类运行标记、停止进度定时器、释放进度中转。
        void endRun();

        // logCategoryTiming 作用：把本次各类别耗时写入日志，供后续调整并发与预算。
        void logCategoryTiming(const HealthCheckReport& report) const;

        // refreshPresentation 作用：按当前报告与运行状态刷新结论、各行与摘要。
        void refreshPresentation();

        // refreshStaticTexts 作用：设置按钮、标题等静态文字（语言切换时重新调用）。
        void refreshStaticTexts();

        // activateCategory 作用：某一行被点击时跳到该类别的列表页并带上筛选。
        void activateCategory(HealthCategory category);

        // handleDroppedRequest 作用：请求被取消、结果被丢弃时恢复界面状态并结束任务卡片。
        void handleDroppedRequest();

        // finishProgressTask 作用：结束本次手动体检登记的任务卡片。
        void finishProgressTask(bool success, bool canceled);

        // deepRowsShouldShow 作用：内核检查是否展开为五行（驱动可用或已有任何深度结果时展开）。
        bool deepRowsShouldShow() const;

        // isCategoryRunning 作用：某个类别是否仍在检查（下标越界返回 false）。
        bool isCategoryRunning(int index) const;

        // anyDeepRunning 作用：是否有深度类别仍在检查。
        bool anyDeepRunning() const;

        ks::ui::AsyncOperation* m_operation = nullptr;      // m_operation：后台体检控制器（单在途 + 最新待办）。
        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_streamDispatcher; // m_streamDispatcher：逐类结果与进度的界面投递门禁，析构第一步关闭。
        std::shared_ptr<HealthProgressRelay> m_relay;       // m_relay：本次运行的进度中转，运行结束后释放。
        QTimer* m_progressTimer = nullptr;                  // m_progressTimer：进度合并定时器（100ms 单次）。
        HealthCheckReport m_report;                         // m_report：合并后的当前报告（轻量与深度各自更新）；canceled 表示最近一次运行被取消。
        bool m_hasReport = false;                           // m_hasReport：是否已有任何一次结果（含先行结束的类别）。
        bool m_automaticStarted = false;                    // m_automaticStarted：本次运行是否已自动跑过轻量检查。
        bool m_runActive = false;                           // m_runActive：已提交、尚未收到最终结果或取消的运行。
        std::uint64_t m_runTicket = 0;                      // m_runTicket：运行票据，每次提交加一，过期的逐类投递据此丢弃。
        std::array<bool, kHealthCategoryCount> m_categoryInRun{};   // m_categoryInRun：本次运行包含的类别。
        std::array<bool, kHealthCategoryCount> m_categoryRunning{}; // m_categoryRunning：仍在检查的类别（先行结束即清除）。
        std::array<bool, kHealthCategoryCount> m_categoryHasProgress{}; // m_categoryHasProgress：该类别本次是否收到过进度。
        std::array<HealthCategoryProgress, kHealthCategoryCount> m_categoryProgress{}; // m_categoryProgress：各类别最新进度。
        std::array<QDateTime, kHealthCategoryCount> m_categorySampledAt{}; // m_categorySampledAt：各类别当前显示结果的采集时间，没有结果时无效。
        std::array<bool, kHealthCategoryCount> m_categoryRefreshed{};     // m_categoryRefreshed：本次运行中该类别是否已得到新结果。
        std::array<bool, kHealthCategoryCount> m_categoryStale{};         // m_categoryStale：该类别显示的是被取消运行之前的旧结果。
        bool m_driverKnownAvailable = false;                // m_driverKnownAvailable：最近一次探测驱动可用。
        bool m_driverProbed = false;                        // m_driverProbed：是否已探测过驱动。
        int m_progressTaskId = 0;                           // m_progressTaskId：手动体检的任务卡片 ID，0 表示未登记。
        int m_progressTaskPercent = -1;                     // m_progressTaskPercent：任务卡片上次写入的百分比，避免重复写入。
        int m_progressTaskDoneCategories = -1;              // m_progressTaskDoneCategories：任务卡片上次写入的已完成类别数。

        QLabel* m_titleLabel = nullptr;                     // m_titleLabel：区域标题“本机体检”。
        QLabel* m_conclusionLabel = nullptr;                // m_conclusionLabel：结论行。
        QPushButton* m_rerunButton = nullptr;               // m_rerunButton：重新检查（轻量）。
        QPushButton* m_deepButton = nullptr;                // m_deepButton：深度体检（需要驱动）。
        QPushButton* m_cancelButton = nullptr;              // m_cancelButton：取消正在进行的检查。
        QWidget* m_adminBanner = nullptr;                   // m_adminBanner：管理员权限提示行。
        QLabel* m_adminBannerLabel = nullptr;               // m_adminBannerLabel：管理员提示文字。
        QPushButton* m_adminRestartButton = nullptr;        // m_adminRestartButton：以管理员重启。
        QLabel* m_lightSectionLabel = nullptr;              // m_lightSectionLabel：“常规检查”分区标题。
        QLabel* m_deepSectionLabel = nullptr;               // m_deepSectionLabel：“内核检查”分区标题。
        QWidget* m_deepRowsContainer = nullptr;             // m_deepRowsContainer：五行内核检查的容器。
        HomeCheckRow* m_driverRow = nullptr;                // m_driverRow：没有驱动时代替五行的“需要驱动”行。
        QPushButton* m_driverEnableButton = nullptr;        // m_driverEnableButton：“加载驱动”（挂在 m_driverRow 行尾）。
        HomeCheckRow* m_riskCenterRow = nullptr;            // m_riskCenterRow：“ARK 风险中心”行。
        ks::ui::CollectionSummaryLine* m_summaryLine = nullptr; // m_summaryLine：采集摘要行。
        std::array<HomeCheckRow*, kHealthCategoryCount> m_rows{}; // m_rows：按类别索引的检查行。
    };
}
