#pragma once

// ============================================================
// ProcessDockVerdictPages.h
// 作用：进程 Dock 两张 R0 结果页接入统一列表骨架的状态与入口：
// - Process Cross-View（进程 / 线程两张来源矩阵，共用一条工具行）：
//   带计数的判定筛选标签、判定列与整行淡底色、被标出记录的“原因 / 建议”说明条、页底采集摘要行；
// - 深度隐藏进程检测的“进程列表”结果页：判定筛选标签、判定列、说明条与页底摘要行；
// - 两页的首页带筛选跳转（ProcessDock::applyNavigationFilter 分派到这里）。
// 结构：ProcessDock::VerdictPages 是 ProcessDock 的嵌套类型（只有静态函数，可直接读写 ProcessDock 的成员），
//      页面状态放在 ksword::detection 命名空间的两个结构里，由 ProcessDock 以共享指针持有。
// 实现：Cross-View 见 ProcessDock.CrossViewVerdict.cpp，深度检测见 ProcessDock.DeepDetectionVerdict.cpp。
// ============================================================

#include "ProcessDock.h"
#include "ProcessCrossViewVerdict.h"
#include "ProcessDetectionPane.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"

#include <QAbstractItemModel>
#include <QDateTime>
#include <QEvent>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QSortFilterProxyModel>
#include <QString>
#include <QTabWidget>
#include <QTableView>
#include <QTimer>
#include <QWidget>

#include <cstddef>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

class QCheckBox;

namespace ksword::detection
{
    // CrossViewVerdictState 作用：Process Cross-View 页的判定骨架状态。
    // 生命周期：交叉视图页创建时生成，ProcessDock 以共享指针持有；控件指针随页面销毁自动置空。
    struct CrossViewVerdictState
    {
        QPointer<ks::ui::ResultFilterBar> filterBar;          // filterBar：工具行上的判定筛选标签（两张来源矩阵共用）。
        QPointer<ks::ui::VerdictGuidanceStrip> guidanceStrip; // guidanceStrip：选中被标出记录时显示的“原因 / 建议”说明条。
        QPointer<ks::ui::CollectionSummaryLine> summaryLine;  // summaryLine：页底采集摘要行（只描述当前显示的那张矩阵）。
        QPointer<QTabWidget> innerTabs;                       // innerTabs：进程 / 线程两张矩阵所在的内层页签。
        int verdictColumn = -1;                               // verdictColumn：两张矩阵判定列的逻辑列号。
        CrossViewVerdictSnapshot verdicts;                    // verdicts：最近一次刷新的逐行判定与计数（与缓存同下标）。
        QDateTime sampledAt;                                  // sampledAt：最近一次刷新结果写入界面的本地时间。
        bool hasSnapshot = false;                             // hasSnapshot：是否已经收到过一次刷新结果。
    };

    // DeepDetectionVerdictTally 作用：深度检测“进程列表”的判定计数（整份检测快照，不受筛选与文字搜索影响）。
    struct DeepDetectionVerdictTally
    {
        int total = 0;          // total：进程行与独立检测行总数（“全部”标签计数）。
        int attention = 0;      // attention：判定为可疑或高危的行数（“需关注”标签计数）。
        int hidden = 0;         // hidden：判定为“隐藏”的行数（至少一种进程视图看不到）。
        int viewDifference = 0; // viewDifference：判定为“视图差异”的行数（记录不一致，但没有视图看不到它）。
        int unverifiable = 0;   // unverifiable：判定为“无法检查”的行数（常规进程枚举没有返回结果，无从比对）。
        int differences = 0;    // differences：隐藏或记录不一致的行数（“差异”标签计数，与旧“只看视图差异”相同）。
    };

    // DeepDetectionVerdictState 作用：深度隐藏进程检测页“进程列表”结果页的判定骨架状态。
    // 生命周期：检测面板首次创建时生成，ProcessDock 以共享指针持有；控件指针随面板销毁自动置空。
    struct DeepDetectionVerdictState
    {
        QPointer<ks::ui::ResultFilterBar> filterBar;          // filterBar：进程列表工具行上的判定筛选标签。
        QPointer<QWidget> footer;                             // footer：进程列表页底区（说明条与摘要行的容器）。
        QPointer<ks::ui::VerdictGuidanceStrip> guidanceStrip; // guidanceStrip：选中被标出进程时显示的“原因 / 建议”说明条。
        QPointer<ks::ui::CollectionSummaryLine> summaryLine;  // summaryLine：进程列表页底采集摘要行。
        QPointer<QTableView> table;                           // table：进程列表视图。
        QPointer<QAbstractItemModel> model;                   // model：进程列表源模型（ProcessDock::ProcessTableModel）。
        QPointer<QSortFilterProxyModel> proxy;                // proxy：进程列表排序与文字搜索代理。
        DeepDetectionVerdictTally tally;                      // tally：最近一次写入检测快照时的判定计数。
        QSet<QString> kernelMismatchRows;                     // kernelMismatchRows：最近一次检测快照里合并了内核不一致记录的行键（写入判定时记下，说明条直接读取，不再按翻译文字比对）。
        DetectionRunSummary runSummary;                       // runSummary：最近一次运行阶段通知（开始 / 完成 / 取消 / 出错）。
        bool hasRun = false;                                  // hasRun：是否已经开始过至少一次检测。
        bool refreshQueued = false;                           // refreshQueued：摘要与说明条的合并刷新是否已排队。
    };

    // ============================================================
    // VerdictLanguageRelay
    // 作用：在页面根控件收到语言切换事件时，合并到下一轮事件循环调用一次回调。
    // 说明：KSword 切换语言时会给每个控件都发 LanguageChange，父控件还会再转发给子控件，
    //      同一页面会收到多次；这里只在第一次排队，之后的重复事件直接忽略。
    // 调用方式：new VerdictLanguageRelay(页面根控件, 回调)；对象挂在页面根控件下，随页面销毁。
    // ============================================================
    class VerdictLanguageRelay final : public QObject
    {
    public:
        // 构造函数 作用：挂到目标控件下并安装事件过滤器。
        // 入参 target：要监听的页面根控件，可为空（为空时什么都不做）；callback：语言切换后要执行的刷新。
        VerdictLanguageRelay(QWidget* target, std::function<void()> callback)
            : QObject(target)
            , m_callback(std::move(callback))
        {
            if (target != nullptr)
            {
                target->installEventFilter(this);
            }
        }

    protected:
        // eventFilter 作用：只处理 LanguageChange，合并后排队一次回调；事件本身照常交给目标控件。
        // 入参 watched：被监听的控件；event：Qt 事件。返回：始终交回基类结果（不拦截事件）。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event != nullptr && event->type() == QEvent::LanguageChange && !m_pending)
            {
                m_pending = true;
                QTimer::singleShot(0, this, [this]() {
                    // 回调执行前清掉排队标记，回调里再次切换语言时仍能重新排队。
                    m_pending = false;
                    if (m_callback)
                    {
                        m_callback();
                    }
                });
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        std::function<void()> m_callback; // m_callback：语言切换后执行的刷新。
        bool m_pending = false;           // m_pending：本轮语言切换的回调是否已经排队。
    };
}

// ============================================================
// ProcessDock::VerdictPages
// 作用：两张 R0 结果页的判定骨架入口；全部是静态函数，第一个参数是所属的 ProcessDock。
// 线程：除 ClassifyCrossViewSnapshot（在 ProcessCrossViewVerdict.h，后台线程调用）外都只在界面线程调用。
// ============================================================
struct ProcessDock::VerdictPages
{
    // ======== Process Cross-View（实现见 ProcessDock.CrossViewVerdict.cpp）========

    // createCrossViewFilterBar 作用：生成 Cross-View 判定状态并创建工具行上的判定筛选标签（全部 / 需关注 / 异常 / 无法检查）。
    // 调用方式：initializeCrossViewPage 在原“仅异常”勾选框的位置调用一次，返回值直接放进工具行。
    // 返回：筛选标签控件（父控件为 Cross-View 页）；默认选中“异常”，与旧“仅异常”默认勾选时的行集合相同。
    static QWidget* createCrossViewFilterBar(ProcessDock& dock);

    // initializeCrossViewTables 作用：两张矩阵建好后接入判定列委托、显示位置、主题切换重新着色，
    //      并在结果区下方加入说明条与页底摘要行。
    // 入参 innerTabs：进程 / 线程两张矩阵所在页签；verdictColumn：判定列逻辑列号；processColumn：判定列要紧跟的“进程”列。
    static void initializeCrossViewTables(ProcessDock& dock, QTabWidget* innerTabs, int verdictColumn, int processColumn);

    // acceptCrossViewVerdicts 作用：刷新结果回到界面线程时，与新缓存同时写入逐行判定与计数，并记下采集时间。
    // 入参 verdicts：后台线程生成的判定快照（按值移入）。
    static void acceptCrossViewVerdicts(ProcessDock& dock, ksword::detection::CrossViewVerdictSnapshot verdicts);

    // crossViewFilterId 作用：返回当前判定筛选 id；判定状态尚未创建时返回 "all"。
    static QString crossViewFilterId(const ProcessDock& dock);

    // crossViewRowAccepted 作用：投影筛选阶段判断某条缓存记录是否属于当前判定筛选。
    // 入参 threadTable：是否线程矩阵；cacheIndex：缓存下标；filterId：本轮投影开始时冻结的筛选 id。
    static bool crossViewRowAccepted(const ProcessDock& dock, bool threadTable, std::size_t cacheIndex, const QString& filterId);

    // applyCrossViewVerdictCell 作用：投影填表阶段写入判定单元格并给高危 / 可疑行加整行淡底色。
    // 调用方式：该行其它单元格都写完之后调用（淡底色只改已有单元格）。
    // 入参 threadTable：是否线程矩阵；cacheIndex：缓存下标；tableRow：表格行号。
    static void applyCrossViewVerdictCell(ProcessDock& dock, bool threadTable, std::size_t cacheIndex, int tableRow);

    // refreshCrossView 作用：按当前显示的矩阵刷新筛选计数、页底摘要与说明条。
    // 调用方式：开始刷新、结果写入、投影完成、切换内层页签、切换筛选与语言切换后调用。
    static void refreshCrossView(ProcessDock& dock);

    // applyCrossViewNavigation 作用：首页带筛选跳到 Cross-View 页时切换判定筛选，并清空文字搜索。
    // 入参 filterId：all / attention / anomaly / unverifiable；返回：认识并应用该筛选为 true，否则 false 且保持原状。
    static bool applyCrossViewNavigation(ProcessDock& dock, const QString& filterId);

    // ======== 深度隐藏进程检测（实现见 ProcessDock.DeepDetectionVerdict.cpp）========

    // createDeepDetectionPane 作用：生成深度检测判定状态，创建判定筛选标签与页底区，再创建检测面板并接好回调。
    // 调用方式：ensureDetectionPane 在原来直接构造检测面板的位置调用一次。
    // 入参 table/model/proxy：进程列表视图、源模型与代理；tree：“树形视图”勾选框；
    //      render：按当前检测快照重新显示进程列表的函数（筛选变化时调用）；snapshotColumns/enumerate：原样交给检测面板。
    // 返回：检测面板（父控件为深度检测页容器）。
    static ksword::detection::ProcessDetectionPane* createDeepDetectionPane(ProcessDock& dock, QTableView* table,
        ProcessTableModel* model, QSortFilterProxyModel* proxy, QCheckBox* tree, const std::function<void()>& render,
        const QList<int>& snapshotColumns, ksword::detection::EnumerateProcesses enumerate);

    // stampDeepDetectionRows 作用：检测结果写入快照前给每一行写入判定种类与等级，并更新筛选计数。
    // 入参 rows：本次检测的进程行与独立检测行（就地修改）；sample：本次检测的观测（读取内核不一致记录的评分输入）。
    static void stampDeepDetectionRows(ProcessDock& dock, std::vector<ProcessTableRow>& rows,
        const ksword::detection::ProcessObservations& sample);

    // deepDetectionFilterActive 作用：当前是否选中了“全部”以外的判定筛选（筛选时进程列表改为扁平显示）。
    static bool deepDetectionFilterActive(const ProcessDock& dock);

    // filterDeepDetectionRows 作用：按当前判定筛选挑出要显示的行，规则与标签计数同一来源。
    // 入参 rows：整份检测快照；返回：属于当前筛选的行副本。
    static auto filterDeepDetectionRows(const ProcessDock& dock, const std::vector<ProcessTableRow>& rows)
        -> std::vector<ProcessTableRow>;

    // applyDeepDetectionNavigation 作用：首页带筛选跳到深度检测页时切到“进程列表”、清空搜索并切换判定筛选；
    //      attention（首页“隐藏进程（快速）”）在没有检测运行时启动与首页相同的快速视图比对。
    // 入参 filterId：all / attention / differences；返回：认识并应用该筛选为 true，否则 false 且保持原状。
    static bool applyDeepDetectionNavigation(ProcessDock& dock, const QString& filterId);

private:
    // crossViewThreadTableActive 作用：当前显示的是否是线程矩阵（页签尚未建好时按进程矩阵）。
    static bool crossViewThreadTableActive(const ProcessDock& dock);

    // refreshCrossViewSummary 作用：刷新筛选计数与页底摘要（当前显示的矩阵）。
    static void refreshCrossViewSummary(ProcessDock& dock);

    // refreshCrossViewGuidance 作用：按当前矩阵的当前行刷新说明条；没有被标出的行时整条隐藏。
    static void refreshCrossViewGuidance(ProcessDock& dock);

    // 深度检测的刷新函数只读写页面状态（不经过 ProcessDock），回调里按弱引用取状态：
    // Dock 析构期间子控件发出的迟到回调拿不到状态，直接返回。

    // refreshDeepDetectionSummary 作用：按运行阶段与检测快照刷新深度检测页底摘要行。
    static void refreshDeepDetectionSummary(ksword::detection::DeepDetectionVerdictState& state);

    // refreshDeepDetectionGuidance 作用：按进程列表当前行刷新说明条；没有被标出的行时整条隐藏。
    static void refreshDeepDetectionGuidance(ksword::detection::DeepDetectionVerdictState& state);

    // deepDetectionRowKey 作用：生成深度检测快照里一行的唯一键（进程行用 PID+创建时间键，独立检测行用展开状态键）。
    // 调用方式：stampDeepDetectionRows 记录合并了内核不一致记录的行、refreshDeepDetectionGuidance 查询当前行时调用。
    // 入参 row：进程列表行；返回：带种类前缀的行键（两类键加不同前缀，避免互相碰撞）。
    static QString deepDetectionRowKey(const ProcessTableRow& row);

    // scheduleDeepDetectionRefresh 作用：把摘要与说明条刷新合并到下一轮事件循环执行一次（列表一次更新会发多个信号）。
    static void scheduleDeepDetectionRefresh(const std::shared_ptr<ksword::detection::DeepDetectionVerdictState>& state);
};
