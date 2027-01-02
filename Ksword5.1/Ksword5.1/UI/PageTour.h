#pragma once

// ============================================================
// PageTour.h
// 作用：逐页首次引导——每个页面第一次打开时显示一段可跳过的 2~4 步短引导。
// 结构：
// - 引导内容是静态数据表（UI/PageTours/PageTourTable.*.cpp），每行一个步骤：
//   宿主键 / 页 id / 版本 / 目标 objectName / 标题源串 / 正文源串；
//   同一（宿主键，页 id）的连续行组成一段引导，行序即步骤顺序；
// - 主窗口各 Dock 的宿主键就是 Dock 布局键（如 "driver"），页 id 是页面目录 id；
//   独立窗口（详情窗、属性对话框）用自己的宿主键（如 "process_detail"），页 id 由宿主给出；
// - 进度沿用 GuideProgress：键为 "Guides/page.<宿主键>.<页 id>/..."，跳过与走完都记下，不再自动弹出；
// - 页面带“筛选标签”（ksResultFilterBar）时，自动在末尾追加筛选标签、判定列、原因与建议三步，
//   原先单独的列表页小引导因此并入逐页引导，同一页不会弹出两段引导。
// 自动弹出规则（与首次运行引导一致，不打扰老用户）：
// - 只有走完首次运行引导的用户才会在打开新页面时自动看到该页引导；
//   跳过首次引导的用户、从未运行过首次引导的老用户都不自动弹出；
// - 任何用户都能用“选项 › 本页引导”（Shift+F1）重看当前页的引导；
// - 救援实例不自动弹出，重看时也不写进度。
// 约束：目标定位只读控件状态（按 objectName 找可见控件），不创建惰性页面，也不切换页签。
// 切换演示：目标名写成 “名字#值” 的步骤，会在进入时调用页面用 RegisterPageTourDemo 登记的 show(值)，
//          把预设或视图直接切出来给用户看；整段引导结束后调用 restore() 恢复（见 PageTourDemo.h）。
// ============================================================

#include "./GuideProgress.h"

#include <QString>
#include <QVector>

#include <functional>

class QTabWidget;
class QWidget;

namespace ks::ui
{
    class SpotlightTour;

    // PageTourRow：引导表中的一个步骤（静态数据，全部为字面量）。
    // - hostKey：宿主键（Dock 布局键或独立窗口键）；
    // - pageId：页 id（页面目录 id；独立窗口为宿主自定的页 id）；
    // - version：该页引导的步骤版本，同一页的所有行必须相同；内容变化时递增，已看过的用户会再看一次；
    // - target：目标名（小写下划线，如 "ks_driver_integrity_refresh"）；页面代码用
    //   widget->setProperty("ks_tour_target", QStringLiteral("ks_...")) 登记，已有 objectName 的控件也可直接写它的 objectName；
    //   不要为引导新设 objectName：普通按钮设了 objectName 就不再共用主窗口的按钮样式表；
    //   为空表示“这一页是做什么的”说明步骤：主窗口里光圈落在整个 Dock 内容上，独立窗口里气泡居中；
    // - title：标题中文源串（不超过 8 字），显示时按当前语言翻译；
    // - body：正文中文源串（不超过 40 字），显示时按当前语言翻译。
    struct PageTourRow
    {
        const char* hostKey;
        const char* pageId;
        int version;
        const char* target;
        const char* title;
        const char* body;
    };

    // PageTourSpec：一页的完整引导（由连续的 PageTourRow 汇总而来）。
    struct PageTourSpec
    {
        QString hostKey;          // hostKey：宿主键。
        QString pageId;           // pageId：页 id。
        int version = 0;          // version：步骤版本（取该页第一行的版本）。
        QVector<PageTourRow> rows; // rows：按显示顺序排列的步骤行。
    };

    // PageTourId：
    // - 作用：生成 GuideProgress 使用的引导标识 "page.<宿主键>.<页 id>"；
    // - 调用：PageTourId(QStringLiteral("driver"), QStringLiteral("integrity"))；
    // - 传入 hostKey / pageId：宿主键与页 id，页 id 为空表示宿主根页；
    // - 传出：引导标识；斜杠、反斜杠、冒号与空白都换成下划线（持久化键不能含斜杠）。
    QString PageTourId(const QString& hostKey, const QString& pageId);

    // FindPageTour：
    // - 作用：按宿主键与页 id 查找该页的引导；
    // - 传入 hostKey / pageId：宿主键与页 id；
    // - 传出：引导指针（进程生命周期内有效）；该页没有引导时返回 nullptr。
    // - 注意：只能在 GUI 线程调用（首次调用时汇总全部引导表）。
    const PageTourSpec* FindPageTour(const QString& hostKey, const QString& pageId);

    // FirstRunGuideId：首次运行引导的标识（与 MainWindow.FeatureTourState.h 的 FirstRunTourId 相同，不能改名）。
    QString FirstRunGuideId();

    // IsRescueDesktopInstance：当前进程是否为救援桌面实例（救援实例不自动弹出、不写进度）。
    bool IsRescueDesktopInstance();

    // PageTourAutoStartAllowedByFirstRun：
    // - 作用：按已保存的首次运行引导结果判断是否允许自动弹出逐页引导（独立窗口宿主使用）；
    // - 传出：不是救援实例且首次运行引导已记录为“走完”时返回 true；跳过或从未运行时返回 false。
    // - 说明：主窗口另外结合本次运行内的走完/跳过标记判断，结果与本函数一致。
    bool PageTourAutoStartAllowedByFirstRun();

    // IsAnyPageTourRunning：任一逐页引导（主窗口或独立窗口）正在显示时返回 true。
    bool IsAnyPageTourRunning();

    // PageTourAttemptsExhausted：
    // - 作用：判断某页引导是否已多次“没有可展示步骤”而中止；达到上限后本次运行不再自动尝试，避免反复开始又中止；
    // - 传入 tourId：引导标识；传出：已达上限返回 true。
    bool PageTourAttemptsExhausted(const QString& tourId);

    // CreatePageTour：
    // - 作用：为一页创建（尚未开始的）聚光灯引导，步骤按引导表组装，页面有筛选标签时追加列表页三步；
    // - 调用：auto* tour = CreatePageTour(mainWindow, dockContent, *spec, false); connect finished; tour->start();
    // - 传入 host：引导遮罩覆盖的宿主（主窗口或独立窗口）；scope：查找目标的范围（Dock 内容或独立窗口），
    //   为空时用 host；spec：该页引导；replay：是否为手动重看（只影响日志与中止计数）；
    // - 传出：新建的引导（host 的子控件）；结束后由本模块自动 deleteLater，调用方只需连接 finished；
    //   host 为空或引导没有任何步骤时返回 nullptr。
    // - 进度：救援实例版本记为 0（不写进度），其余记为 spec.version。
    SpotlightTour* CreatePageTour(QWidget* host, QWidget* scope, const PageTourSpec& spec, bool replay);

    // PageTourHasVisibleTarget：
    // - 作用：判断某页引导的目标控件此刻是否有任一可见（用于同一层同时有两个“当前页”时分辨用户真正在看哪一页）；
    // - 传入 scope：查找范围（Dock 内容）；spec：该页引导；
    // - 传出：至少一个非空目标在范围内可见时返回 true；全是说明步骤或都不可见时返回 false。
    bool PageTourHasVisibleTarget(QWidget* scope, const PageTourSpec& spec);

    // PageTourIdOfTabPage：
    // - 作用：读取标签页控件上登记的页 id，供独立窗口宿主判断当前页；
    // - 规则：优先读动态属性 "ks_page_tour_id"，没有时用 objectName；都为空返回空串；
    // - 传入 page：标签页控件（可为空）。
    QString PageTourIdOfTabPage(const QWidget* page);

    // InstallPageTourHost：
    // - 作用：在独立窗口（详情窗、属性对话框等）上启用逐页引导：切换标签页、窗口显示或激活时检查一次，
    //   满足条件时自动开始当前页的引导；并在该窗口上登记 Shift+F1 重看当前页引导；
    // - 调用：在窗口的标签页全部创建（或惰性页签已登记）之后调用一次：
    //   InstallPageTourHost(dialog, QStringLiteral("process_detail"), {m_tabWidget});
    // - 传入 window：独立窗口（顶层窗口）；hostKey：宿主键（引导表第一列）；
    //   tabs：会切换页面的标签页控件，按外层到内层排列；
    //   currentPageId：可选，返回当前页 id 的函数；为空时取 tabs 中最内层可见标签页的当前页 id
    //   （见 PageTourIdOfTabPage）。
    // - 生命周期：宿主对象挂在 window 上，随窗口销毁；重复调用同一窗口只保留第一次。
    void InstallPageTourHost(QWidget* window, const QString& hostKey, const QVector<QTabWidget*>& tabs,
        std::function<QString()> currentPageId = {});

    // NotifyPageTourHostPageChanged：
    // - 作用：独立窗口的页面以非 QTabWidget 方式切换（如自建导航、惰性页面替换占位）后通知宿主检查一次；
    // - 传入 window：已调用过 InstallPageTourHost 的窗口；未安装时什么都不做。
    void NotifyPageTourHostPageChanged(QWidget* window);
}
