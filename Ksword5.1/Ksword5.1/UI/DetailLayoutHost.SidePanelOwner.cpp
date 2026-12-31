#include "DetailLayoutHost.h"

// ============================================================
// DetailLayoutHost.SidePanelOwner.cpp
// 作用：自适应右侧详情推广到多个列表页后的三件共用事务。
// - 单一所有者：每个主窗口同一时刻只显示一个右侧面板，它属于“所有者”宿主——最近一次被用户点击、按键或
//   获得焦点（目标落在宿主的表格与详情分隔器里）的可见列表页。按“在列表与详情之间切换焦点”快捷键也会认领；
//   页面非自发显示（切页签/Dock，以及启动和从托盘还原时主窗口 show() 带来的子控件显示）只在当前所有者已不可见时认领：
//   启动时还没有所有者，按控件树顺序最后显示的可见列表页接管；托盘还原时原所有者仍然有效，不变；最小化后还原是自发显示，不认领。
//   焦点认领只认用户造成的焦点进入（窗口重新激活、弹出菜单关闭时 Qt 归还焦点不算）。
//   不用选中变化信号认领：周期刷新恢复选中会反复抢走面板。
// - 释放与交接：所有者非自发隐藏（主窗口仍可见时）、被销毁或结构上不再符合条件（浮动、换方案、关闭详情或面板）
//   时放弃所有权，下一轮事件循环从最近使用顺序里挑出最近的可见且符合条件的宿主接管；交接时旧面板 hideNow、
//   新面板不带动画地出现（内容瞬间切换），没有接管者时面板滑回。主窗口最大化、最小化、隐藏到托盘时所有权保持。
// - 共享状态：收起 / 关闭是全部列表页共用的一份，存 QSettings 的 DetailLayout/sidePanelCollapsed 与
//   DetailLayout/sidePanelClosed；两个键都不存在时各自读一次旧版 DetailLayout/process.list/ 下的同名值作为初值。
//   首帧前读取（登记宿主时），只在用户操作且值变化时写回，救援实例不写；一处改动后所有宿主立即跟随并重新判断。
// - 结构护栏：详情槽里可见的内容必须恰好是被镜像的控件，否则不进入右侧（面板只镜像这一个控件，多余内容会丢失）。
// 约束：本文件不被首帧夹具编译；Binding.cpp 不调用这里的函数。
// ============================================================

#include "DetailSidePanel.h"

#include <QApplication>
#include <QCoreApplication>
#include <QEvent>
#include <QFocusEvent>
#include <QHash>
#include <QList>
#include <QObject>
#include <QPointer>
#include <QScopedValueRollback>
#include <QSettings>
#include <QSplitter>
#include <QTimer>
#include <QVariant>
#include <QWidget>

namespace
{
    // 共享状态设置键：整串含“/”，不属于界面文本。
    const char* const kSharedClosedKey = "DetailLayout/sidePanelClosed";                  // kSharedClosedKey：用户关闭右侧面板（全部列表页共用）。
    const char* const kSharedCollapsedKey = "DetailLayout/sidePanelCollapsed";            // kSharedCollapsedKey：用户收起为把手（全部列表页共用）。
    const char* const kLegacyClosedKey = "DetailLayout/process.list/sidePanelClosed";     // kLegacyClosedKey：旧版进程列表单页键，只作初值。
    const char* const kLegacyCollapsedKey = "DetailLayout/process.list/sidePanelCollapsed"; // kLegacyCollapsedKey：旧版进程列表单页键，只作初值。
    constexpr int kSlotDepthLimit = 64; // kSlotDepthLimit：结构护栏从被镜像控件向上走到详情槽的层数上限，异常层级时也能结束。

    // SharedSidePanelState：全部列表页共用的右侧面板状态（进程内唯一）。
    struct SharedSidePanelState
    {
        bool loaded = false;    // loaded：是否已从设置读取。
        bool closed = false;    // closed：用户已关闭右侧面板，全部列表页保持下方折叠。
        bool collapsed = false; // collapsed：用户已把面板收起为把手。
    };

    // ReadSharedFlag 作用：读取一个共享布尔设置；共享键不存在时读旧版进程列表键作为初值，都没有时为 false。
    // 入参 settings：默认设置；sharedKey：共享键；legacyKey：旧版单页键。返回：读到的值。
    bool ReadSharedFlag(const QSettings& settings, const char* sharedKey, const char* legacyKey)
    {
        const QString key = QString::fromLatin1(sharedKey); // key：共享键全名。
        if (settings.contains(key))
        {
            return settings.value(key).toBool();
        }
        return settings.value(QString::fromLatin1(legacyKey), false).toBool();
    }

    // SharedState 作用：返回共享状态；第一次调用时从设置读取（登记第一个宿主时，早于首帧）。
    // 返回：进程内唯一共享状态的引用。调用方式：只在 GUI 线程调用。
    SharedSidePanelState& SharedState()
    {
        static SharedSidePanelState state; // state：进程内唯一共享状态。
        if (!state.loaded)
        {
            state.loaded = true;
            const QSettings settings; // settings：默认设置（HKCU\Software\Ksword\Ksword5.1）。
            state.closed = ReadSharedFlag(settings, kSharedClosedKey, kLegacyClosedKey);
            state.collapsed = ReadSharedFlag(settings, kSharedCollapsedKey, kLegacyCollapsedKey);
        }
        return state;
    }

    // WriteSharedFlag 作用：写回一个共享布尔设置；救援实例不写，与已保存的值相同时不写。
    // 入参 key：共享键；value：新值。调用方式：用户操作使共享状态变化时调用。
    void WriteSharedFlag(const char* key, const bool value)
    {
        const QCoreApplication* const application = QCoreApplication::instance(); // application：应用对象（用于识别救援实例）。
        if (application != nullptr && application->property("ksword_rescue_desktop").toBool())
        {
            return;
        }
        QSettings settings;                               // settings：默认设置。
        const QString fullKey = QString::fromLatin1(key); // fullKey：共享键全名。
        if (settings.contains(fullKey) && settings.value(fullKey).toBool() == value)
        {
            return;
        }
        settings.setValue(fullKey, value);
    }

    // IsQtInternalWidget 作用：判断控件是否是 Qt 自带的内部部件（分隔条、滚动区视口与滚动条容器等，对象名以 qt_ 开头），
    // 结构护栏不把它们当作详情内容。入参 widget：被检查的控件。返回：true 表示内部部件。
    bool IsQtInternalWidget(const QWidget* widget)
    {
        return widget->objectName().startsWith(QLatin1String("qt_"));
    }

    // DetailSlotShowsOnlyMirror 作用：结构护栏——详情槽里可见的内容是否恰好是被镜像的控件。
    // 从被镜像控件逐级向上走到详情槽，每一级里路径之外的兄弟控件只要对详情槽可见（详情槽显示时会出现），
    // 就说明详情槽还有面板镜像不到的内容（工具行、额外的树或十六进制视图等）。
    // 入参 slot：详情槽（分隔器里的完整详情面板）；mirrored：被镜像的字段视图或编辑器。两者可为空。
    // 返回：true 表示可以只靠镜像在右侧面板里完整呈现详情。
    bool DetailSlotShowsOnlyMirror(QWidget* slot, QWidget* mirrored)
    {
        if (slot == nullptr || mirrored == nullptr)
        {
            return false;
        }
        if (slot == mirrored)
        {
            return true;
        }
        if (!slot->isAncestorOf(mirrored))
        {
            return false;
        }
        QWidget* pathChild = mirrored;              // pathChild：当前层级里位于路径上的子控件。
        QWidget* level = mirrored->parentWidget();  // level：当前检查的层级（被镜像控件的某个祖先）。
        // depth：已向上走过的层数。
        for (int depth = 0; level != nullptr && depth < kSlotDepthLimit; ++depth)
        {
            const QObjectList children = level->children(); // children：当前层级的直接子对象快照。
            // child：当前层级的一个直接子对象。
            for (QObject* const child : children)
            {
                if (child == pathChild || !child->isWidgetType())
                {
                    continue;
                }
                const QWidget* const sibling = static_cast<const QWidget*>(child); // sibling：路径之外的兄弟控件。
                if (sibling->isWindow() || IsQtInternalWidget(sibling))
                {
                    continue;
                }
                if (sibling->isVisibleTo(slot))
                {
                    return false;
                }
            }
            if (level == slot)
            {
                return true;
            }
            pathChild = level;
            level = level->parentWidget();
        }
        return false;
    }
}

namespace ks::ui
{
    // DetailSidePanelOwnership：右侧面板单一所有者协调器（进程内唯一，挂在应用对象下，不使用 Q_OBJECT）。
    // - 最近使用顺序：全部启用自适应的宿主，最近被用户点击、按键、获得焦点（或切页签换上来）的排在最前；
    // - 每个主窗口一条记录：当前所有者、最近一次非自发显示的宿主、是否已排队决议；
    // - 输入：应用级事件过滤器只处理鼠标按下、按键（只看第一次投递给焦点控件的那次）与焦点进入
    //   （跳过窗口重新激活、弹出菜单关闭、菜单栏造成的焦点归还）；从目标控件向上找到某个宿主的分隔器即由该宿主认领。
    // 调用方式：只由 DetailLayoutHost 的所有权成员函数（本文件末尾）使用。
    class DetailSidePanelOwnership final : public QObject
    {
    public:
        // instance 作用：返回协调器；create 为 true 且尚未创建时以应用对象为父对象创建（同时安装输入过滤器）。
        // 返回：协调器；没有应用对象或未创建时返回空。
        static DetailSidePanelOwnership* instance(bool create);

        // enroll 作用：登记启用自适应的宿主（追加到最近使用顺序末尾；宿主销毁时自动重新决议）。入参 host：宿主。
        void enroll(DetailLayoutHost* host);

        // claim 作用：用户输入或详情快捷键认领面板：提到最近使用顺序最前；宿主此刻可以拥有时成为所有者并排队决议。
        // 入参 host：认领的宿主。返回：true 表示所有权刚交给它。
        bool claim(DetailLayoutHost* host);

        // noteShown 作用：记下页面非自发显示，排队决议；决议时当前所有者已不可见才由它认领。入参 host：刚显示的宿主。
        void noteShown(DetailLayoutHost* host);

        // release 作用：宿主是某个主窗口的所有者时放弃所有权，并排队该主窗口的决议。入参 host：宿主。
        void release(const DetailLayoutHost* host);

        // holds 作用：宿主此刻是否是所在主窗口的有效所有者；没有有效所有者且宿主可以拥有时排队决议（决议途中不排队）。
        // 入参 host：宿主。返回：true 表示应显示它的面板。
        bool holds(DetailLayoutHost* host);

        // hideOthers 作用：立即隐藏同一主窗口里其它宿主正在显示的面板或把手。
        // 入参 host：所有者；window：主窗口。返回：是否隐藏过（交接时新面板不播放滑出）。
        bool hideOthers(const DetailLayoutHost* host, QWidget* window) const;

        // hosts 作用：返回已登记宿主的快照（最近使用顺序，可能含已销毁的空指针），供共享状态广播使用。
        QList<QPointer<DetailLayoutHost>> hosts() const;

    protected:
        // eventFilter 作用：应用级过滤，只处理鼠标按下、按键与焦点进入（跳过窗口重新激活、弹出层关闭、菜单栏造成的
        // 焦点归还）并按目标控件认领；从不拦截事件。
        bool eventFilter(QObject* watched, QEvent* event) override;

    private:
        // WindowEntry：一个主窗口的所有权记录。
        struct WindowEntry
        {
            QPointer<QWidget> window;            // window：主窗口弱指针（记录键是原始指针，靠它识别地址复用）。
            QPointer<DetailLayoutHost> owner;    // owner：当前所有者；不可见期间保留（主窗口隐藏、最小化时不丢）。
            QPointer<DetailLayoutHost> shown;    // shown：最近一次非自发显示、等待决议的宿主。
            bool resolveQueued = false;          // resolveQueued：是否已排队一次决议。
        };

        // 构造函数作用：设置对象名；父对象是 QApplication 时只安装应用级过滤器（不连接 focusChanged）。入参 parent：应用对象。
        explicit DetailSidePanelOwnership(QObject* parent);

        // entryFor 作用：取主窗口的记录，没有时新建；地址被新窗口复用时重置。返回的引用在下一次增删记录前有效。
        WindowEntry& entryFor(QWidget* window);
        // promote 作用：把已登记的宿主提到最近使用顺序最前（已在最前时立即返回）。
        void promote(const DetailLayoutHost* host);
        // hostForWidget 作用：从控件向上（到所在顶层窗口为止）找到第一个是某宿主分隔器的祖先，返回该宿主；找不到时返回空。
        DetailLayoutHost* hostForWidget(QWidget* widget) const;
        // claimFromInput 作用：输入目标控件映射到宿主后认领。入参 widget：鼠标按下、按键或获得焦点的控件。
        void claimFromInput(QWidget* widget);
        // validOwner 作用：宿主是否仍在该主窗口里且可以拥有面板（可见、结构条件满足）。
        static bool validOwner(const DetailLayoutHost* host, const QWidget* window);
        // bestCandidate 作用：按最近使用顺序取该主窗口里第一个可以拥有面板的宿主；没有时返回空。
        DetailLayoutHost* bestCandidate(const QWidget* window) const;
        // scheduleResolve 作用：排队到下一轮事件循环决议该主窗口的所有者（同一主窗口合并为一次）。
        void scheduleResolve(QWidget* window);
        // resolve 作用：决议所有者并同步面板：有所有者时由它显示（内部完成交接），否则让仍在显示的面板滑回。
        void resolve(QWidget* window);
        // handleHostDestroyed 作用：宿主销毁后清理空指针，并为失去所有者的主窗口排队决议。
        void handleHostDestroyed();

        QList<QPointer<DetailLayoutHost>> m_recent; // m_recent：最近使用顺序（最前 = 最近交互），也是全部已登记宿主。
        QHash<QWidget*, WindowEntry> m_windows;     // m_windows：每个主窗口的所有权记录（键为主窗口原始指针）。
        bool m_resolving = false;                   // m_resolving：决议进行中，期间宿主同步不再排队新的决议。
    };

    DetailSidePanelOwnership* DetailSidePanelOwnership::instance(const bool create)
    {
        static QPointer<DetailSidePanelOwnership> instancePointer; // instancePointer：进程内唯一协调器的弱指针（随应用对象释放）。
        QCoreApplication* const application = QCoreApplication::instance(); // application：应用对象（协调器父对象）。
        if (instancePointer.isNull() && create && application != nullptr)
        {
            instancePointer = new DetailSidePanelOwnership(application);
        }
        return instancePointer.data();
    }

    DetailSidePanelOwnership::DetailSidePanelOwnership(QObject* parent)
        : QObject(parent)
    {
        setObjectName(QStringLiteral("ks_detail_side_panel_ownership"));
        auto* const application = qobject_cast<QApplication*>(parent); // application：GUI 应用对象（非 GUI 环境为空）。
        if (application == nullptr)
        {
            return;
        }
        // 应用级过滤器只装一次；过滤函数对其它事件类型立即放行。
        // 焦点认领也在过滤器里按 FocusIn 的原因判断（见 eventFilter），不接 QApplication::focusChanged：
        // 主窗口重新激活、弹出菜单关闭时 Qt 会把焦点还给原控件，那不是用户操作，不能把面板抢回旧页面。
        application->installEventFilter(this);
    }

    void DetailSidePanelOwnership::enroll(DetailLayoutHost* host)
    {
        if (host == nullptr)
        {
            return;
        }
        // existing：已登记的宿主；重复登记直接返回。
        for (const QPointer<DetailLayoutHost>& existing : m_recent)
        {
            if (existing.data() == host)
            {
                return;
            }
        }
        m_recent.append(QPointer<DetailLayoutHost>(host));
        connect(host, &QObject::destroyed, this, [this]()
        {
            handleHostDestroyed();
        });
    }

    bool DetailSidePanelOwnership::claim(DetailLayoutHost* host)
    {
        if (host == nullptr)
        {
            return false;
        }
        promote(host);
        QWidget* const window = host->adaptiveHostWindow(); // window：宿主所在的无边框主窗口（浮动时为空）。
        if (window == nullptr)
        {
            return false;
        }
        WindowEntry& entry = entryFor(window); // entry：该主窗口的所有权记录（下面只在增删记录前使用）。
        if (entry.owner.data() == host || !host->sidePanelOwnerCandidate())
        {
            // 已是所有者；或此刻不能拥有（尚未完成布局、结构不符），只记最近使用顺序，之后的决议会优先选它。
            return false;
        }
        entry.owner = host;
        entry.shown.clear();
        scheduleResolve(window);
        return true;
    }

    void DetailSidePanelOwnership::noteShown(DetailLayoutHost* host)
    {
        QWidget* const window = host != nullptr ? host->adaptiveHostWindow() : nullptr; // window：宿主所在主窗口。
        if (window == nullptr)
        {
            return;
        }
        WindowEntry& entry = entryFor(window); // entry：该主窗口的所有权记录。
        if (entry.owner.data() == host)
        {
            return;
        }
        // 先只记下：主窗口整体显示时子页面按控件树顺序逐个收到显示事件，等全部显示完再判断当前所有者是否可见。
        entry.shown = host;
        scheduleResolve(window);
    }

    void DetailSidePanelOwnership::release(const DetailLayoutHost* host)
    {
        if (host == nullptr)
        {
            return;
        }
        QList<QPointer<QWidget>> released; // released：刚失去所有者、需要决议的主窗口。
        // it：遍历每个主窗口的所有权记录。
        for (auto it = m_windows.begin(); it != m_windows.end(); ++it)
        {
            if (it->owner.data() == host)
            {
                it->owner.clear();
                released.append(it->window);
            }
        }
        // window：失去所有者的主窗口（排队期间可能已销毁）。
        for (const QPointer<QWidget>& window : released)
        {
            if (!window.isNull())
            {
                scheduleResolve(window.data());
            }
        }
    }

    bool DetailSidePanelOwnership::holds(DetailLayoutHost* host)
    {
        QWidget* const window = host != nullptr ? host->adaptiveHostWindow() : nullptr; // window：宿主所在主窗口。
        if (window == nullptr)
        {
            return false;
        }
        const DetailLayoutHost* const current = entryFor(window).owner.data(); // current：记录里的所有者。
        if (validOwner(current, window))
        {
            return current == host;
        }
        // 没有有效所有者：本宿主可以拥有时排队决议（按最近使用顺序挑选，不一定是它），本次不显示。
        if (!m_resolving && host->sidePanelOwnerCandidate())
        {
            scheduleResolve(window);
        }
        return false;
    }

    bool DetailSidePanelOwnership::hideOthers(const DetailLayoutHost* host, QWidget* window) const
    {
        bool hidden = false; // hidden：是否隐藏过其它宿主的面板。
        const QList<QPointer<DetailLayoutHost>> snapshot = m_recent; // snapshot：遍历期间不受增删影响的快照。
        // other：其它已登记宿主。
        for (const QPointer<DetailLayoutHost>& other : snapshot)
        {
            if (other.isNull() || other.data() == host)
            {
                continue;
            }
            DetailSidePanel* const panel = other->adaptiveSidePanel(); // panel：其它宿主的面板（可能未创建）。
            if (panel == nullptr || panel->parentWidget() != window || !panel->isPresented())
            {
                continue;
            }
            panel->hideNow();
            hidden = true;
        }
        return hidden;
    }

    QList<QPointer<DetailLayoutHost>> DetailSidePanelOwnership::hosts() const
    {
        return m_recent;
    }

    bool DetailSidePanelOwnership::eventFilter(QObject* watched, QEvent* event)
    {
        if (watched == nullptr || event == nullptr)
        {
            return false;
        }
        const QEvent::Type type = event->type(); // type：事件类型；其它类型（绘制、定时器等）在这里直接放行。
        if (type != QEvent::MouseButtonPress && type != QEvent::KeyPress && type != QEvent::FocusIn)
        {
            return false;
        }
        if (m_recent.isEmpty() || !watched->isWidgetType())
        {
            return false;
        }
        if (type == QEvent::FocusIn)
        {
            // 焦点进入某个列表页的分隔器（Tab 键、无鼠标模式、快捷键、程序切页后落焦点）即认领；进入面板本身映射不到宿主，忽略。
            // reason：焦点变化原因。窗口重新激活、弹出菜单关闭、菜单栏切换只是 Qt 把焦点还给原控件，不认领。
            const Qt::FocusReason reason = static_cast<QFocusEvent*>(event)->reason();
            if (reason == Qt::ActiveWindowFocusReason || reason == Qt::PopupFocusReason || reason == Qt::MenuBarFocusReason)
            {
                return false;
            }
        }
        QWidget* const widget = static_cast<QWidget*>(watched); // widget：事件目标控件。
        // 按键未被处理时会逐级投递给父控件：只处理投递给焦点控件的第一次，避免同一次按键重复映射。
        if (type == QEvent::KeyPress && widget != QApplication::focusWidget())
        {
            return false;
        }
        claimFromInput(widget);
        return false;
    }

    DetailSidePanelOwnership::WindowEntry& DetailSidePanelOwnership::entryFor(QWidget* window)
    {
        auto it = m_windows.find(window); // it：记录迭代器。
        if (it == m_windows.end())
        {
            it = m_windows.insert(window, WindowEntry());
            it->window = window;
        }
        else if (it->window.isNull())
        {
            // 原主窗口已销毁、地址被新窗口复用：丢弃旧记录。
            *it = WindowEntry();
            it->window = window;
        }
        return *it;
    }

    void DetailSidePanelOwnership::promote(const DetailLayoutHost* host)
    {
        if (!m_recent.isEmpty() && m_recent.first().data() == host)
        {
            return;
        }
        // index：宿主在最近使用顺序里的位置。
        for (qsizetype index = 1; index < m_recent.size(); ++index)
        {
            if (m_recent.at(index).data() == host)
            {
                m_recent.move(index, 0);
                return;
            }
        }
    }

    DetailLayoutHost* DetailSidePanelOwnership::hostForWidget(QWidget* widget) const
    {
        if (widget == nullptr || m_recent.isEmpty())
        {
            return nullptr;
        }
        // 按分隔器子树判断（不按某一张表格）：换表格的页面换表后点击照样认领；嵌套时取最近的分隔器。
        // current：从目标控件开始逐级向上的祖先。
        for (QWidget* current = widget; current != nullptr; current = current->parentWidget())
        {
            // host：已登记宿主，比较它的表格与详情分隔器。
            for (const QPointer<DetailLayoutHost>& host : m_recent)
            {
                if (!host.isNull() && !host->m_splitter.isNull() && host->m_splitter.data() == current)
                {
                    return host.data();
                }
            }
            // 面板、把手与其它顶层窗口不属于任何列表页：走到顶层窗口为止。
            if (current->isWindow())
            {
                break;
            }
        }
        return nullptr;
    }

    void DetailSidePanelOwnership::claimFromInput(QWidget* widget)
    {
        DetailLayoutHost* const host = hostForWidget(widget); // host：目标控件所属的列表页宿主。
        if (host != nullptr)
        {
            claim(host);
        }
    }

    bool DetailSidePanelOwnership::validOwner(const DetailLayoutHost* host, const QWidget* window)
    {
        return host != nullptr && host->adaptiveHostWindow() == window && host->sidePanelOwnerCandidate();
    }

    DetailLayoutHost* DetailSidePanelOwnership::bestCandidate(const QWidget* window) const
    {
        // host：按最近使用顺序检查的宿主。
        for (const QPointer<DetailLayoutHost>& host : m_recent)
        {
            if (validOwner(host.data(), window))
            {
                return host.data();
            }
        }
        return nullptr;
    }

    void DetailSidePanelOwnership::scheduleResolve(QWidget* window)
    {
        WindowEntry& entry = entryFor(window); // entry：该主窗口的所有权记录。
        if (entry.resolveQueued)
        {
            return;
        }
        entry.resolveQueued = true;
        const QPointer<QWidget> guard(window); // guard：排队期间主窗口可能被销毁。
        QTimer::singleShot(0, this, [this, guard]()
        {
            if (!guard.isNull())
            {
                resolve(guard.data());
            }
        });
    }

    void DetailSidePanelOwnership::resolve(QWidget* window)
    {
        // ---- 读出记录后不再持有引用：下面的宿主同步可能增删记录 ----
        DetailLayoutHost* current = nullptr; // current：决议出的所有者。
        DetailLayoutHost* shown = nullptr;   // shown：最近一次非自发显示的宿主。
        {
            WindowEntry& entry = entryFor(window); // entry：该主窗口的所有权记录。
            entry.resolveQueued = false;
            current = entry.owner.data();
            shown = entry.shown.data();
            entry.shown.clear();
        }

        // ---- 当前所有者已不可见或不再符合条件：切页签换上来的页面优先，然后按最近使用顺序挑选 ----
        // 没有任何候选时保留原记录（主窗口隐藏到托盘期间所有页面都不可见，恢复后原所有者照旧）。
        if (!validOwner(current, window))
        {
            if (shown != nullptr && shown->adaptiveHostWindow() == window)
            {
                promote(shown);
            }
            current = bestCandidate(window);
            if (current != nullptr)
            {
                entryFor(window).owner = current;
            }
        }

        // ---- 所有者显示面板（syncSidePanelWindow 内部完成交接：其它面板 hideNow，新面板不滑动） ----
        const QScopedValueRollback<bool> resolving(m_resolving, true); // resolving：决议期间宿主同步不再排队决议。
        const QPointer<DetailLayoutHost> owner(current);              // owner：所有者弱指针，同步回调里可能被删除。
        if (!owner.isNull())
        {
            owner->syncSidePanelWindow(true);
            DetailSidePanel* const ownerPanel = owner.isNull() ? nullptr : owner->adaptiveSidePanel(); // ownerPanel：所有者面板。
            if (ownerPanel != nullptr && ownerPanel->isPresented())
            {
                return;
            }
        }

        // ---- 没有所有者，或所有者的布局尚未进入右侧子状态：同一主窗口里仍在显示的其它面板按各自状态滑回 ----
        const QList<QPointer<DetailLayoutHost>> snapshot = m_recent; // snapshot：遍历期间不受增删影响的快照。
        // host：所有者以外的已登记宿主。
        for (const QPointer<DetailLayoutHost>& host : snapshot)
        {
            if (host.isNull() || host.data() == owner.data())
            {
                continue;
            }
            DetailSidePanel* const panel = host->adaptiveSidePanel(); // panel：其它宿主的面板（可能未创建）。
            if (panel != nullptr && panel->parentWidget() == window && panel->isPresented())
            {
                host->syncSidePanelWindow(true);
            }
        }
    }

    void DetailSidePanelOwnership::handleHostDestroyed()
    {
        // 宿主析构时弱指针已经变空：清理最近使用顺序与已销毁主窗口的记录，再为失去所有者的主窗口排队决议。
        m_recent.removeIf([](const QPointer<DetailLayoutHost>& host)
        {
            return host.isNull();
        });
        QList<QPointer<QWidget>> vacant; // vacant：所有者为空、需要重新决议的主窗口。
        // it：遍历每个主窗口的所有权记录（删除时由 erase 返回下一项）。
        for (auto it = m_windows.begin(); it != m_windows.end();)
        {
            if (it->window.isNull())
            {
                it = m_windows.erase(it);
                continue;
            }
            if (it->owner.isNull())
            {
                vacant.append(it->window);
            }
            ++it;
        }
        // window：需要重新决议的主窗口。
        for (const QPointer<QWidget>& window : vacant)
        {
            if (!window.isNull())
            {
                scheduleResolve(window.data());
            }
        }
    }

    // ---- DetailLayoutHost：结构条件、所有权入口与共享状态 ----

    bool DetailLayoutHost::sideStructureAllowed(const bool ignoreClosed) const
    {
        // 只在页面启用自适应、全局方案为下方折叠且详情开启时考虑右侧面板。
        if (m_adaptivePageKey.isEmpty() || m_requestedScheme != ks::settings::DetailDisplayScheme::BottomCollapsed
            || !m_detailsEnabled)
        {
            return false;
        }
        if (!ignoreClosed && m_sidePanelClosed)
        {
            return false;
        }
        // 只认无边框主窗口（ADS 浮动容器、独立窗口保持下方折叠），且详情槽只有被镜像的控件。
        return adaptiveHostWindow() != nullptr && DetailSlotShowsOnlyMirror(m_detailPane.data(), detailWidget());
    }

    bool DetailLayoutHost::sidePanelOwnerCandidate() const
    {
        return isBound() && sideStructureAllowed(false) && !m_ownerWidget.isNull() && m_ownerWidget->isVisible();
    }

    void DetailLayoutHost::enrollSidePanelOwnership()
    {
        if (m_adaptivePageKey.isEmpty())
        {
            return;
        }
        if (DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(true))
        {
            ownership->enroll(this);
        }
    }

    bool DetailLayoutHost::claimSidePanel()
    {
        DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        return !m_adaptivePageKey.isEmpty() && ownership != nullptr && ownership->claim(this);
    }

    void DetailLayoutHost::noteSidePanelShown()
    {
        DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        if (!m_adaptivePageKey.isEmpty() && ownership != nullptr)
        {
            ownership->noteShown(this);
        }
    }

    void DetailLayoutHost::releaseSidePanel()
    {
        if (DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false))
        {
            ownership->release(this);
        }
    }

    bool DetailLayoutHost::holdsSidePanel()
    {
        if (m_adaptivePageKey.isEmpty())
        {
            return false;
        }
        DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        // 没有协调器（没有应用对象）时只可能有这一个宿主在工作，按旧行为直接显示。
        return ownership == nullptr || ownership->holds(this);
    }

    bool DetailLayoutHost::hideOtherSidePanels(QWidget* window)
    {
        const DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        return ownership != nullptr && window != nullptr && ownership->hideOthers(this, window);
    }

    void DetailLayoutHost::adoptSharedSidePanelState()
    {
        const SharedSidePanelState& shared = SharedState(); // shared：共享状态（首次调用时读取设置）。
        m_sidePanelClosed = shared.closed;
        m_sidePanelCollapsed = shared.collapsed;
    }

    void DetailLayoutHost::setSidePanelCollapsed(const bool collapsed)
    {
        // ---- 值未变：只按当前状态同步本宿主的面板 ----
        SharedSidePanelState& shared = SharedState(); // shared：共享状态。
        if (shared.collapsed == collapsed && m_sidePanelCollapsed == collapsed)
        {
            syncSidePanelWindow(true);
            return;
        }

        // ---- 写回共享状态；本宿主先滑动（用户正看着它的面板），其它宿主随后跟随（它们的面板不显示，只记状态） ----
        shared.collapsed = collapsed;
        WriteSharedFlag(kSharedCollapsedKey, collapsed);
        const DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        const QList<QPointer<DetailLayoutHost>> followers = ownership != nullptr
            ? ownership->hosts() : QList<QPointer<DetailLayoutHost>>(); // followers：需要跟随的宿主快照（先取，回调里本宿主可能被删除）。
        m_sidePanelCollapsed = collapsed;
        syncSidePanelWindow(true);
        // host：需要跟随新收起状态的其它宿主。
        for (const QPointer<DetailLayoutHost>& host : followers)
        {
            if (host.isNull() || host.data() == this)
            {
                continue;
            }
            host->m_sidePanelCollapsed = collapsed;
            host->syncSidePanelWindow(true);
        }
    }

    void DetailLayoutHost::setSidePanelClosed(const bool closed)
    {
        SharedSidePanelState& shared = SharedState(); // shared：共享状态。
        if (shared.closed == closed && m_sidePanelClosed == closed)
        {
            return;
        }
        shared.closed = closed;
        WriteSharedFlag(kSharedClosedKey, closed);
        // 重新打开时直接展开，不停留在上次的把手状态。
        if (!closed && shared.collapsed)
        {
            shared.collapsed = false;
            WriteSharedFlag(kSharedCollapsedKey, false);
        }

        // ---- 全部宿主跟随：关闭时都回到下方折叠（各自出现“在右侧显示详情”按钮），重新打开时都切回右侧 ----
        const DetailSidePanelOwnership* const ownership = DetailSidePanelOwnership::instance(false); // ownership：协调器。
        const QList<QPointer<DetailLayoutHost>> followers = ownership != nullptr
            ? ownership->hosts() : QList<QPointer<DetailLayoutHost>>(); // followers：需要跟随的宿主快照。
        const bool closedNow = shared.closed;       // closedNow：广播的关闭状态。
        const bool collapsedNow = shared.collapsed; // collapsedNow：广播的收起状态。
        m_sidePanelClosed = closedNow;
        m_sidePanelCollapsed = collapsedNow;
        refreshAdaptivePresentation();
        // host：需要跟随新关闭 / 收起状态的其它宿主。
        for (const QPointer<DetailLayoutHost>& host : followers)
        {
            if (host.isNull() || host.data() == this)
            {
                continue;
            }
            host->m_sidePanelClosed = closedNow;
            host->m_sidePanelCollapsed = collapsedNow;
            host->refreshAdaptivePresentation();
        }
    }
}
