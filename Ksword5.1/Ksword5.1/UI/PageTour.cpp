#include "PageTour.h"

// ============================================================
// PageTour.cpp
// 作用：逐页首次引导的公共部分：
// - 汇总各分组步骤表，按（宿主键，页 id）查找；
// - 按步骤表与页面实际控件组装聚光灯引导，页面带筛选标签时追加列表页三步；
// - 独立窗口宿主（详情窗、属性对话框）：切页/显示/激活时检查并自动开始，Shift+F1 重看。
// 主窗口一侧的触发与当前页判断在 MainWindow.PageTour.cpp。
// ============================================================

#include "PageTourDemo.h"
#include "PageTourListSteps.h"
#include "ShortcutRegistry.h"
#include "SpotlightGeometry.h"
#include "SpotlightTour.h"
#include "PageTours/PageTourTables.h"

#include "../Framework.h"

#include <QAction>
#include <QApplication>
#include <QEvent>
#include <QHash>
#include <QKeySequence>
#include <QList>
#include <QPointer>
#include <QTabWidget>
#include <QTimer>
#include <QVariant>
#include <QWidget>

#include <memory>
#include <utility>

namespace
{
    // kPageTourAttemptLimit：一页引导因“没有可展示步骤”中止的次数上限，达到后本次运行不再自动尝试。
    constexpr int kPageTourAttemptLimit = 3;

    // kHostCheckDelayMs：独立窗口切页、显示或激活后等待多久再检查（等待惰性页完成首次布局）。
    constexpr int kHostCheckDelayMs = 700;

    // kHostObjectName：独立窗口宿主对象的 objectName，用于按窗口找回宿主、避免重复安装。
    const char* const kHostObjectName = "ks_page_tour_host";

    // kPageTourShortcutId：重看本页引导的快捷键命令 id（主窗口菜单动作登记，独立窗口沿用同一绑定）。
    const char* const kPageTourShortcutId = "app.page_tour";

    // kTourTargetProperty：页面代码给引导目标登记名字用的动态属性（值为引导表里的目标名）。
    const char* const kTourTargetProperty = "ks_tour_target";

    // specKey：把宿主键与页 id 拼成查表键（换行符不会出现在 id 里）。
    QString specKey(const QString& hostKey, const QString& pageId)
    {
        return hostKey + QLatin1Char('\n') + pageId;
    }

    // allTables：全部分组步骤表，顺序只影响同一页跨表时的步骤顺序（正常不会跨表）。
    QVector<const QVector<ks::ui::PageTourRow>*> allTables()
    {
        namespace tables = ks::ui::page_tours;
        return {
            &tables::ProcessRows(),
            &tables::KernelRows(),
            &tables::FileRegistryHandleRows(),
            &tables::MonitorScannerMinidumpRows(),
            &tables::BehaviorAnalysisRows(),
            &tables::NetworkServicePrivilegeRows(),
            &tables::StartupDriverHardwareRows(),
            &tables::MiscRows(),
            &tables::DiskEditorRows(),
            &tables::MemoryRows(),
            &tables::LabRows()
        };
    }

    // specRegistry：首次调用时汇总全部步骤表；之后只读。只在 GUI 线程访问。
    const QHash<QString, ks::ui::PageTourSpec>& specRegistry()
    {
        static const QHash<QString, ks::ui::PageTourSpec> registry = []()
        {
            QHash<QString, ks::ui::PageTourSpec> built; // 汇总结果。
            for (const QVector<ks::ui::PageTourRow>* table : allTables())
            {
                for (const ks::ui::PageTourRow& row : *table)
                {
                    const QString hostKey = QString::fromLatin1(row.hostKey != nullptr ? row.hostKey : "");
                    const QString pageId = QString::fromLatin1(row.pageId != nullptr ? row.pageId : "");
                    if (hostKey.isEmpty())
                    {
                        continue;
                    }
                    ks::ui::PageTourSpec& spec = built[specKey(hostKey, pageId)];
                    if (spec.rows.isEmpty())
                    {
                        // 第一行决定该页的宿主键、页 id 与版本。
                        spec.hostKey = hostKey;
                        spec.pageId = pageId;
                        spec.version = qMax(1, row.version);
                    }
                    spec.rows.append(row);
                }
            }
            return built;
        }();
        return registry;
    }

    // runningTours：本模块创建且尚未销毁的逐页引导，用于判断是否有引导在显示。
    QList<QPointer<ks::ui::SpotlightTour>>& runningTours()
    {
        static QList<QPointer<ks::ui::SpotlightTour>> tours;
        return tours;
    }

    // attemptCounts：每页引导因中止而结束的次数（本次运行内）。
    QHash<QString, int>& attemptCounts()
    {
        static QHash<QString, int> counts;
        return counts;
    }

    // isTourTargetNamed：
    // - 作用：判断控件是否带有指定的引导目标名；
    // - 规则：先看动态属性 ks_tour_target（页面为引导专门登记的名字），再看控件原有的 objectName；
    //   引导目标用属性而不用 objectName：普通按钮设了 objectName 就不再共用主窗口的按钮样式表。
    // - 传入 widget：候选控件；name：引导表里写的目标名；传出：匹配返回 true。
    bool isTourTargetNamed(const QWidget* widget, const QString& name)
    {
        if (widget == nullptr)
        {
            return false;
        }
        return widget->property(kTourTargetProperty).toString() == name || widget->objectName() == name;
    }

    // findVisibleTourTarget：
    // - 作用：在范围内按引导目标名找目标控件；同名控件可能出现在多个页面里，只取可见的那一个；
    // - 传入 scope：查找范围；name：目标名（ks_tour_target 属性值或 objectName）；
    // - 传出：优先返回可见且可见区域非空的控件，其次返回可见但被滚出视口的控件（引导会滚动到它）；
    //   都没有时返回 nullptr（该步骤被跳过）。
    // - 开销：只在引导显示期间按步骤调用，遍历一次范围内的控件，不在常态刷新里执行。
    QWidget* findVisibleTourTarget(QWidget* scope, const QString& name)
    {
        if (scope == nullptr || name.isEmpty())
        {
            return nullptr;
        }
        QWidget* scrolledOut = nullptr; // 可见但当前不在视口内的候选。
        QList<QWidget*> candidates;     // 名字匹配的全部候选（含范围自身）。
        if (isTourTargetNamed(scope, name))
        {
            candidates.append(scope);
        }
        for (QWidget* const child : scope->findChildren<QWidget*>())
        {
            if (isTourTargetNamed(child, name))
            {
                candidates.append(child);
            }
        }
        for (QWidget* const candidate : candidates)
        {
            if (candidate == nullptr || !candidate->isVisible())
            {
                continue;
            }
            if (!candidate->visibleRegion().isEmpty())
            {
                return candidate;
            }
            if (scrolledOut == nullptr)
            {
                scrolledOut = candidate;
            }
        }
        return scrolledOut;
    }

    // PageTourHostObject：独立窗口上的逐页引导宿主。
    // - 不声明 Q_OBJECT：只重写 eventFilter，信号连接都用 lambda；
    // - 挂在窗口上随窗口销毁；objectName 固定为 ks_page_tour_host，便于按窗口找回。
    class PageTourHostObject final : public QObject
    {
    public:
        // 构造函数：
        // - 传入 window：独立窗口；hostKey：宿主键；tabs：切页触发检查的标签页控件；
        //   resolver：返回当前页 id 的函数（为空时按 tabs 取最内层可见标签页的当前页 id）。
        PageTourHostObject(QWidget* window, QString hostKey, const QVector<QTabWidget*>& tabs,
            std::function<QString()> resolver)
            : QObject(window)
            , m_window(window)
            , m_hostKey(std::move(hostKey))
            , m_resolver(std::move(resolver))
        {
            setObjectName(QString::fromLatin1(kHostObjectName));
            for (QTabWidget* const tab : tabs)
            {
                if (tab != nullptr)
                {
                    m_tabs.append(tab);
                }
            }

            // 检查定时器：单次触发，多次请求合并为一次。
            m_timer = new QTimer(this);
            m_timer->setSingleShot(true);
            connect(m_timer, &QTimer::timeout, this, [this]()
            {
                checkAutoStart();
            });

            // 切页触发检查。
            for (const QPointer<QTabWidget>& tab : m_tabs)
            {
                connect(tab.data(), &QTabWidget::currentChanged, this, [this](int)
                {
                    scheduleCheck();
                });
            }

            // 窗口显示与激活触发检查（只观察，不拦截）。
            if (m_window != nullptr)
            {
                m_window->installEventFilter(this);
                installReplayAction();
            }
        }

        // scheduleCheck：延迟检查一次（合并重复请求）。
        void scheduleCheck()
        {
            if (m_timer != nullptr)
            {
                m_timer->start(kHostCheckDelayMs);
            }
        }

    protected:
        // eventFilter：只转发窗口显示与激活两类事件，始终返回 false，事件照常传递。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_window && event != nullptr)
            {
                const QEvent::Type type = event->type(); // 当前事件类型。
                if (type == QEvent::Show || type == QEvent::WindowActivate)
                {
                    scheduleCheck();
                }
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        // currentPageId：返回当前页 id；自定义函数优先，否则取最内层可见标签页的当前页 id。
        QString currentPageId() const
        {
            if (m_resolver)
            {
                return m_resolver();
            }
            for (int index = m_tabs.size() - 1; index >= 0; --index)
            {
                const QTabWidget* const tab = m_tabs.at(index).data();
                if (tab == nullptr || !tab->isVisible())
                {
                    continue;
                }
                const QString pageId = ks::ui::PageTourIdOfTabPage(tab->currentWidget());
                if (!pageId.isEmpty())
                {
                    return pageId;
                }
            }
            return QString();
        }

        // installReplayAction：在窗口上登记“重看本页引导”快捷键，绑定沿用主窗口登记的 app.page_tour。
        void installReplayAction()
        {
            auto* const action = new QAction(m_window);
            action->setShortcutContext(Qt::WindowShortcut);
            action->setShortcut(QKeySequence(QStringLiteral("Shift+F1")));
            // attach 失败（命令尚未登记）时保留默认按键；登记后用户改键会同步到这里。
            ks::ui::ShortcutRegistry::instance().attach(QString::fromLatin1(kPageTourShortcutId), action,
                [action](const QKeySequence& keys, QString*) -> bool
                {
                    action->setShortcut(keys);
                    return true;
                });
            m_window->addAction(action);
            connect(action, &QAction::triggered, this, [this]()
            {
                startTour(true);
            });
        }

        // checkAutoStart：逐项检查自动弹出条件，全部满足时开始当前页引导。
        void checkAutoStart()
        {
            if (m_window == nullptr || !ks::ui::PageTourAutoStartAllowedByFirstRun())
            {
                return;
            }
            if (ks::ui::IsAnyPageTourRunning() || !ks::ui::IsGuideAutoStartSafe(m_window))
            {
                return;
            }
            const ks::ui::PageTourSpec* const spec = ks::ui::FindPageTour(m_hostKey, currentPageId());
            if (spec == nullptr)
            {
                return;
            }
            const QString tourId = ks::ui::PageTourId(spec->hostKey, spec->pageId);
            if (!ks::ui::GuideProgress::shouldAutoStart(tourId, spec->version)
                || ks::ui::PageTourAttemptsExhausted(tourId))
            {
                return;
            }
            startTour(false);
        }

        // startTour：开始当前页引导；replay 为 true 时忽略进度（手动重看）。
        void startTour(const bool replay)
        {
            if (m_window == nullptr || ks::ui::IsAnyPageTourRunning())
            {
                return;
            }
            const ks::ui::PageTourSpec* const spec = ks::ui::FindPageTour(m_hostKey, currentPageId());
            if (spec == nullptr)
            {
                return;
            }
            ks::ui::SpotlightTour* const tour = ks::ui::CreatePageTour(m_window, m_window, *spec, replay);
            if (tour != nullptr)
            {
                tour->start();
            }
        }

        QPointer<QWidget> m_window;              // m_window：所属独立窗口。
        QString m_hostKey;                       // m_hostKey：宿主键（引导表第一列）。
        QVector<QPointer<QTabWidget>> m_tabs;    // m_tabs：切页触发检查的标签页控件，外层在前。
        std::function<QString()> m_resolver;     // m_resolver：自定义当前页 id 函数（可为空）。
        QTimer* m_timer = nullptr;               // m_timer：检查定时器（本对象的子对象）。
    };
}

namespace ks::ui
{
    QString PageTourId(const QString& hostKey, const QString& pageId)
    {
        QString id = QStringLiteral("page.") + hostKey;
        if (!pageId.isEmpty())
        {
            id += QLatin1Char('.') + pageId;
        }
        // 持久化键不能含斜杠；冒号与空白也换掉，保持注册表键名整洁。
        for (QChar& character : id)
        {
            if (character == QLatin1Char('/') || character == QLatin1Char('\\')
                || character == QLatin1Char(':') || character.isSpace())
            {
                character = QLatin1Char('_');
            }
        }
        return id;
    }

    const PageTourSpec* FindPageTour(const QString& hostKey, const QString& pageId)
    {
        if (hostKey.isEmpty())
        {
            return nullptr;
        }
        const QHash<QString, PageTourSpec>& registry = specRegistry();
        const auto found = registry.constFind(specKey(hostKey, pageId));
        return found != registry.cend() ? &found.value() : nullptr;
    }

    QString FirstRunGuideId()
    {
        return QStringLiteral("firstRun");
    }

    bool IsRescueDesktopInstance()
    {
        return qApp != nullptr && qApp->property("ksword_rescue_desktop").toBool();
    }

    bool PageTourAutoStartAllowedByFirstRun()
    {
        if (IsRescueDesktopInstance())
        {
            return false;
        }
        return GuideProgress::storedOutcome(FirstRunGuideId()) == QStringLiteral("completed");
    }

    bool IsAnyPageTourRunning()
    {
        QList<QPointer<SpotlightTour>>& tours = runningTours();
        // 顺带清掉已销毁的引导。
        tours.removeIf([](const QPointer<SpotlightTour>& tour)
        {
            return tour.isNull();
        });
        for (const QPointer<SpotlightTour>& tour : tours)
        {
            if (tour->isRunning())
            {
                return true;
            }
        }
        return false;
    }

    bool PageTourAttemptsExhausted(const QString& tourId)
    {
        return attemptCounts().value(tourId, 0) >= kPageTourAttemptLimit;
    }

    SpotlightTour* CreatePageTour(QWidget* const host, QWidget* const scope, const PageTourSpec& spec, const bool replay)
    {
        if (host == nullptr || spec.rows.isEmpty())
        {
            return nullptr;
        }
        QWidget* const lookupScope = scope != nullptr ? scope : host; // 目标查找范围。
        const QPointer<QWidget> scopeGuard(lookupScope);              // 范围的弱引用，步骤目标函数里使用。
        const bool scopeIsHost = lookupScope == host;                  // 范围就是宿主时，说明步骤居中显示。
        const QString tourId = PageTourId(spec.hostKey, spec.pageId);

        // ---- 按引导表组装页面自己的步骤 ----
        QVector<SpotlightStep> steps; // 按展示顺序排列的步骤。
        // demoTargets：本段引导里演示过的控件；引导结束时逐个恢复（同一控件只恢复一次）。
        const auto demoTargets = std::make_shared<QList<QPointer<QWidget>>>();
        for (int index = 0; index < spec.rows.size(); ++index)
        {
            const PageTourRow& row = spec.rows.at(index);
            QString targetName; // 查找名。
            QString demoValue;  // 切换演示的值（目标名写成 “名字#值” 时）。
            SplitPageTourTarget(QString::fromLatin1(row.target != nullptr ? row.target : ""), &targetName, &demoValue);
            SpotlightStep step;
            step.id = QStringLiteral("%1.%2").arg(tourId).arg(index);
            if (!targetName.isEmpty() && !demoValue.isEmpty())
            {
                // 切换演示：进入步骤前把目标切到演示值；光圈用演示登记的范围（例如下拉框连同它影响的表头），
                // 没有登记范围时圈住目标控件。光圈只用矩形给出：同时给目标与矩形时引导会取两者交集。
                step.prepare = [scopeGuard, targetName, demoValue, demoTargets]()
                {
                    QWidget* const target = findVisibleTourTarget(scopeGuard.data(), targetName); // 演示控件。
                    const PageTourDemo* const demo = FindPageTourDemo(target); // 登记的演示。
                    if (demo == nullptr || !demo->show)
                    {
                        return;
                    }
                    if (!demoTargets->contains(QPointer<QWidget>(target)))
                    {
                        demoTargets->append(QPointer<QWidget>(target));
                    }
                    demo->show(demoValue);
                };
                step.rect = [scopeGuard, targetName](QWidget* host) -> QRect
                {
                    QWidget* const target = findVisibleTourTarget(scopeGuard.data(), targetName); // 演示控件。
                    if (target == nullptr || host == nullptr)
                    {
                        return QRect();
                    }
                    const PageTourDemo* const demo = FindPageTourDemo(target); // 登记的演示。
                    return demo != nullptr && demo->area ? demo->area(host) : spotlight::WidgetRectInHost(target, host);
                };
            }
            else if (!targetName.isEmpty())
            {
                step.target = [scopeGuard, targetName]() -> QWidget*
                {
                    return findVisibleTourTarget(scopeGuard.data(), targetName);
                };
            }
            else if (!scopeIsHost)
            {
                // 说明步骤：光圈落在整个页面范围（Dock 内容）上。
                step.target = [scopeGuard]() -> QWidget*
                {
                    return scopeGuard.data();
                };
            }
            step.titleSource = QString::fromUtf8(row.title != nullptr ? row.title : "");
            step.bodySource = QString::fromUtf8(row.body != nullptr ? row.body : "");
            steps.append(step);
        }

        // ---- 列表页：页面带可见筛选标签时追加筛选标签、判定列、原因与建议三步（原因与建议已关闭时不追加最后一步） ----
        AppendListSkeletonTourSteps(steps, FindVisibleListFilterBar(lookupScope), lookupScope);

        // ---- 创建引导：救援实例不写进度；结束后统计中止次数并自动释放 ----
        auto* const tour = new SpotlightTour(host, tourId);
        tour->setGuideVersion(IsRescueDesktopInstance() ? 0 : spec.version);
        tour->setSteps(steps);
        runningTours().append(QPointer<SpotlightTour>(tour));

        const std::shared_ptr<kLogEvent> logEvent = std::make_shared<kLogEvent>(); // 一次引导从开始到结束共用的日志事件。
        info << *logEvent
            << QStringLiteral("[PageTour] create tour=%1 replay=%2 steps=%3")
                .arg(tourId, replay ? QStringLiteral("true") : QStringLiteral("false"))
                .arg(steps.size()).toStdString()
            << eol;
        QObject::connect(tour, &SpotlightTour::finished, tour, [tour, tourId, logEvent, demoTargets](const SpotlightOutcome outcome)
        {
            // 切换演示：不论走完、跳过还是中止，都把演示过的控件恢复到引导开始前的状态。
            for (const QPointer<QWidget>& target : *demoTargets)
            {
                const PageTourDemo* const demo = FindPageTourDemo(target.data()); // 登记的演示。
                if (demo != nullptr && demo->restore)
                {
                    demo->restore();
                }
            }
            demoTargets->clear();
            if (outcome == SpotlightOutcome::Aborted)
            {
                // 中止（没有可展示步骤或宿主隐藏）：记一次，达到上限后本次运行不再自动尝试。
                attemptCounts()[tourId] += 1;
            }
            const QString outcomeText = outcome == SpotlightOutcome::Completed
                ? QStringLiteral("completed")
                : (outcome == SpotlightOutcome::Skipped ? QStringLiteral("skipped") : QStringLiteral("aborted"));
            info << *logEvent
                << QStringLiteral("[PageTour] finish tour=%1 outcome=%2").arg(tourId, outcomeText).toStdString()
                << eol;
            const QString saveError = tour->lastSaveError(); // 进度保存失败的错误码文本。
            if (!saveError.isEmpty())
            {
                warn << *logEvent
                    << QStringLiteral("[PageTour] save failed tour=%1 error=%2").arg(tourId, saveError).toStdString()
                    << eol;
            }
            tour->deleteLater();
        });
        return tour;
    }

    bool PageTourHasVisibleTarget(QWidget* const scope, const PageTourSpec& spec)
    {
        if (scope == nullptr)
        {
            return false;
        }
        for (const PageTourRow& row : spec.rows)
        {
            QString targetName; // 查找名（去掉 “#演示值”）。
            SplitPageTourTarget(QString::fromLatin1(row.target != nullptr ? row.target : ""), &targetName, nullptr);
            QWidget* const target = targetName.isEmpty() ? nullptr : findVisibleTourTarget(scope, targetName);
            // 只认可见区域非空的目标：被切走的标签页里的同名控件此时不可见。
            if (target != nullptr && !target->visibleRegion().isEmpty())
            {
                return true;
            }
        }
        return false;
    }

    QString PageTourIdOfTabPage(const QWidget* const page)
    {
        if (page == nullptr)
        {
            return QString();
        }
        const QString declared = page->property("ks_page_tour_id").toString(); // 页面显式登记的页 id。
        return !declared.isEmpty() ? declared : page->objectName();
    }

    void InstallPageTourHost(QWidget* const window, const QString& hostKey, const QVector<QTabWidget*>& tabs,
        std::function<QString()> currentPageId)
    {
        if (window == nullptr || hostKey.isEmpty())
        {
            return;
        }
        // 同一窗口只安装一次：重复调用保留第一次的配置。
        if (window->findChild<QObject*>(QString::fromLatin1(kHostObjectName), Qt::FindDirectChildrenOnly) != nullptr)
        {
            return;
        }
        auto* const host = new PageTourHostObject(window, hostKey, tabs, std::move(currentPageId));
        // 已经显示的窗口不会再收到 Show：立即排一次检查。
        if (window->isVisible())
        {
            host->scheduleCheck();
        }
    }

    void NotifyPageTourHostPageChanged(QWidget* const window)
    {
        if (window == nullptr)
        {
            return;
        }
        auto* const host = dynamic_cast<PageTourHostObject*>(
            window->findChild<QObject*>(QString::fromLatin1(kHostObjectName), Qt::FindDirectChildrenOnly));
        if (host != nullptr)
        {
            host->scheduleCheck();
        }
    }
}
