#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisDebugToolbar.h"
#include "BehaviorAnalysisPropagationGraph.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"
#include "../UI/ThemeAccentIcon.h"
#include "../theme.h"

#include <QDialog>
#include <QEvent>
#include <QPushButton>
#include <QScreen>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>
#include <utility>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;

namespace
{
    // 只监听真实总览页显隐；不扫描其它页面，不暂停后台采样或维护第二个会话。
    class ActionToolbarPageVisibility final : public QObject
    {
    public:
        // page拥有监听器；shown/hidden只负责原工具窗显隐，不执行任何业务控制。
        ActionToolbarPageVisibility(QWidget* page, std::function<void()> shown, std::function<void()> hidden)
            : QObject(page), m_page(page), m_shown(std::move(shown)), m_hidden(std::move(hidden))
        {
            page->installEventFilter(this);
        }

    protected:
        // Show延后一轮，等总览构造及原owner按钮登记完成；Hide立即撤下本页工具窗。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_page && event->type() == QEvent::Show && !m_showQueued)
            {
                m_showQueued = true;
                QTimer::singleShot(0, this, [this]()
                {
                    m_showQueued = false;
                    if (m_page->isVisible() && !m_page->window()->isMinimized())
                    {
                        m_shown(); // 延迟期间已切页则不显示，不把后台状态变更变成前台窗口。
                    }
                });
            }
            else if (watched == m_page && event->type() == QEvent::Hide)
            {
                m_hidden();
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        QWidget* m_page; // 父对象拥有，监听器销毁时不再接收页面事件。
        std::function<void()> m_shown; // 进入/返回总览时显示原独立工具窗。
        std::function<void()> m_hidden; // 离开总览时只隐藏，不结束会话。
        bool m_showQueued = false; // 合并同一轮页面显示，不重复创建工具窗。
    };
}

// 保留隐藏的构造/清理宿主，初始化动作仍用原FlowLayout；正常使用不显示内嵌动作行。
QWidget* OfflineSegmentOverview::createActionToolbar()
{
    m_actionDock = new QWidget(this);
    m_actionDock->hide(); // 明确隐藏使父页面首次显示时也不分配整排动作栏高度。
    auto* dockLayout = new QVBoxLayout(m_actionDock); // 仅保管初始化和清理时的原动作带。
    dockLayout->setContentsMargins(0, 0, 0, 0);
    m_actionStrip = new QWidget(m_actionDock);
    m_actionStrip->setObjectName(QStringLiteral("behavior_analysis_action_strip"));
    ks::ui::StylePrimaryToolbar(m_actionStrip);
    new ks::ui::FlowLayout(m_actionStrip, 8, 8, 6); // 原按钮工厂在构造期登记；首次页面显示后转入工具窗。
    dockLayout->addWidget(m_actionStrip);

    // 图钉只切换独立工具窗置顶，不再把整排按钮停靠回页面。
    m_floatActions = new QPushButton(m_actionStrip);
    m_floatActions->setObjectName(QStringLiteral("behavior_analysis_float_actions"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_floatActions);
    ks::ui::SetThemeButtonIcon(m_floatActions, QIcon(QStringLiteral(":/Icon/titlebar_pin_line.svg")));
    m_floatActions->setCheckable(true);
    m_floatActions->setChecked(true);
    connect(m_floatActions, &QPushButton::clicked, this, [this](bool pinned)
    {
        if (m_actionWindow)
        {
            const bool visible = m_actionWindow->isVisible(); // 改窗口flag会隐藏窗口，只恢复原先可见状态。
            m_actionWindow->setWindowFlag(Qt::WindowStaysOnTopHint, pinned);
            if (visible && isVisible())
            {
                m_actionWindow->show(); // 使用ShowWithoutActivating，不raise或请求焦点。
            }
        }
        updateActionToolbarText();
    });
    new ActionToolbarPageVisibility(this, [this]()
    {
        // 返回本页时只恢复用户上次手动打开的调试工具条，不再自动弹出。
        if (m_debugToolbarToggle && m_debugToolbarToggle->isChecked() && (!m_actionWindow || !m_actionWindow->isVisible()))
        {
            toggleActionToolbar();
        }
    }, [this]()
    {
        if (m_actionWindow)
        {
            m_actionWindow->hide(); // 切页只隐藏辅助窗，采集、归档和原按钮接线继续。
        }
    });
    return m_actionDock;
}

// 导航：行为分析→总览→独立关系图；保留原生标题栏和专业画布布局。
// 无输入/返回值；创建一次并持续接收同一归档快照，关闭不销毁图、不改变采集状态。
void OfflineSegmentOverview::createPropagationWindow()
{
    m_propagationWindow = new QDialog(this, Qt::Window | Qt::WindowTitleHint | Qt::WindowSystemMenuHint |
        Qt::WindowMinMaxButtonsHint | Qt::WindowCloseButtonHint);
    m_propagationWindow->setObjectName(QStringLiteral("aa_propagation_window"));
    m_propagationWindow->setAttribute(Qt::WA_QuitOnClose, false);
    ks::ui::StyleSecondaryManagerWindow(m_propagationWindow); // 共享不透明背景及原生窗口主题，不重排专业画布。
    ks::ui::applyResponsiveWindowGeometry(m_propagationWindow, this, QSize(1100, 760), QSize(480, 360));
    auto* layout = new QVBoxLayout(m_propagationWindow); // 6px等边留白由图的共享页根唯一提供。
    layout->setContentsMargins(0, 0, 0, 0);
    m_propagation = new BehaviorAnalysisPropagationGraph(m_propagationWindow);
    m_propagation->setObjectName(QStringLiteral("aa_sample_propagation_graph"));
    layout->addWidget(m_propagation);
    m_propagation->setSelectionCallbacks([this](SegmentRowAnchor anchor)
    {
        locateArchiveRecord(anchor); // 原包选择继续使用原读槽和详情，返回列表后保留精确选择。
    }, [this](Ksword::Evidence::NativeExecutionHistoryEntry entry)
    {
        pauseLiveView();
        selectNativeHistory(entry);
    });
    // 关系图里的“重新读取”与总览工具行的“重新读取”是同一个入口。
    m_propagation->setRetryCallback([this]()
    {
        if (m_retry && m_retry->isEnabled())
        {
            m_retry->click();
        }
    });
}

// 用户显式请求时显示唯一可移动图窗；Esc/关闭由QDialog隐藏窗口，事件表、筛选草稿及相机保持。
void OfflineSegmentOverview::showPropagationWindow()
{
    if (!m_snapshot || !m_propagationWindow)
    {
        return;
    }
    m_propagationWindow->show(); // 响应式初始尺寸保留标题栏，用户可自由拖动、缩放或最大化。
    m_propagationWindow->raise();
    m_propagationWindow->activateWindow();
}

// 显示/隐藏同一个独立工具窗；首次可见才迁移动作带，日常关闭不再归位到页面。
void OfflineSegmentOverview::toggleActionToolbar()
{
    if (m_actionWindow && m_actionWindow->isVisible())
    {
        m_actionWindow->reject();
        return;
    }
    if (!isVisible() || window()->isMinimized())
    {
        return; // 后台会话通知不能在其它页面上弹出本页工具窗。
    }
    const bool first = !m_actionWindow; // 首次以总览客户区定位，以后沿用用户拖动位置。
    if (first)
    {
        m_actionWindow = new BehaviorAnalysisDebugToolbar(this); // 仍由原总览拥有唯一工具窗，不创建控制器。
        // 用户点工具窗的关闭按钮或按 Esc 后，同步页内“调试工具条”按钮，之后可从页内重新打开。
        connect(m_actionWindow, &QDialog::finished, this, [this]()
        {
            if (m_debugToolbarToggle && m_debugToolbarToggle->isChecked())
            {
                const QSignalBlocker guard(m_debugToolbarToggle); // 只同步按钮状态，不再次触发显示或隐藏。
                m_debugToolbarToggle->setChecked(false);
            }
            updateSessionBar();
        });
    }

    const QPoint anchor = mapToGlobal(QPoint(6, 6)); // 隐藏占位无实际行几何，使用总览等边留白定位。
    auto* toolbar = static_cast<BehaviorAnalysisDebugToolbar*>(m_actionWindow); // 唯一创建路径始终是本工具窗类型。
    if (m_actionStrip->parentWidget() != m_actionWindow && !toolbar->attachActionStrip(m_actionStrip))
    {
        return; // 接入未成功时保持隐藏宿主，不退化为用户拒绝的内嵌动作行。
    }
    m_actionDock->hide();
    m_actionStrip->show();
    updateActionToolbarText();
    fitFloatingActionToolbar();
    if (first)
    {
        const QRect area = screen()->availableGeometry(); // 以当前工作屏幕初始放置为准。
        const int right = qMax(area.left(), area.right() - m_actionWindow->width()); // 留在工作区域内。
        const int bottom = qMax(area.top(), area.bottom() - m_actionWindow->height()); // 保留拖动柄可达。
        m_actionWindow->move(qBound(area.left(), anchor.x(), right), qBound(area.top(), anchor.y(), bottom));
    }
    m_actionWindow->show();
}

// 仅供生命周期清理归还原布局；日常关闭/Esc不连接本入口，也不显示内嵌动作行。
void OfflineSegmentOverview::restoreActionToolbar()
{
    if (!m_actionWindow || m_actionStrip->parentWidget() != m_actionWindow)
    {
        return; // 已归位时不再次迁移布局，也不改变当前停靠区显隐。
    }
    auto* toolbar = static_cast<BehaviorAnalysisDebugToolbar*>(m_actionWindow); // 归还原FlowLayout及原按钮几何。
    if (!toolbar->releaseActionStrip())
    {
        return;
    }
    m_actionStrip->setMinimumWidth(0);
    m_actionDock->layout()->addWidget(m_actionStrip);
    m_actionDock->hide();
    m_actionStrip->hide();
    updateActionToolbarText();
}

// 语言刷新沿用原入口；浮出布局按屏幕计算换行及高度，不再把布局强转为FlowLayout或手工定宽。
void OfflineSegmentOverview::fitFloatingActionToolbar()
{
    if (!m_actionWindow || m_actionStrip->parentWidget() != m_actionWindow)
    {
        return;
    }
    static_cast<BehaviorAnalysisDebugToolbar*>(m_actionWindow)->fitToScreen(); // 保留已拖动位置，按屏幕宽度显示完整动作。
}

// 原语言/状态刷新更新图钉的下一步置顶动作，不再提供嵌入页面的日常路径。
void OfflineSegmentOverview::updateActionToolbarText()
{
    const auto label = m_floatActions->isChecked() ? sourceText(QStringLiteral("取消置顶"))
        : sourceText(QStringLiteral("置顶")); // 图钉只影响本工具窗层级，不改变采样或归属。
    m_floatActions->setAccessibleName(label);
    m_floatActions->setToolTip(m_floatActions->isChecked()
        ? sourceText(QStringLiteral("取消置顶：调试工具条不再浮在其它窗口之上。"))
        : sourceText(QStringLiteral("置顶：调试工具条始终浮在其它窗口之上。")));
    if (m_actionWindow)
    {
        m_actionWindow->setWindowTitle(sourceText(QStringLiteral("调试工具条")));
    }
}
}
