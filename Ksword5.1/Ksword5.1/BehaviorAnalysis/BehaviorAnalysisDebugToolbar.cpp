#include "../Framework.h"
#include "BehaviorAnalysisDebugToolbar.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlowLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../theme.h"

#include <QAbstractButton>
#include <QApplication>
#include <QHBoxLayout>
#include <QHash>
#include <QMouseEvent>
#include <QPainter>
#include <QScreen>
#include <QToolButton>
#include <QWindow>
#include <algorithm>
#include <array>

namespace ks::behavior_analysis
{
    namespace
    {
        // PPT第1页按横向位置排列；第二行的全局继续、恢复网络紧邻各自配对动作。
        // 扩展操作随后保留，不能用同款图形把不同会话的真实控制端口合并。
        struct ToolbarPlacement
        {
            const char* name;
            int group;
        };
        constexpr std::array kToolbarOrder{
            ToolbarPlacement{"behavior_analysis_capture_pause_all", 0},
            ToolbarPlacement{"behavior_analysis_capture_continue_all", 0},
            ToolbarPlacement{"behavior_analysis_object_pause", 1},
            ToolbarPlacement{"behavior_analysis_object_resume", 1},
            ToolbarPlacement{"behavior_analysis_object_dump_r0", 1},
            ToolbarPlacement{"behavior_analysis_object_dump_r3", 1},
            ToolbarPlacement{"behavior_analysis_object_untrack", 1},
            ToolbarPlacement{"behavior_analysis_object_track", 1},
            ToolbarPlacement{"behavior_analysis_native_over", 2},
            ToolbarPlacement{"behavior_analysis_native_into", 2},
            ToolbarPlacement{"behavior_analysis_native_out", 2},
            ToolbarPlacement{"behavior_analysis_capture_disconnect_network", 3},
            ToolbarPlacement{"behavior_analysis_capture_restore_network", 3},
            ToolbarPlacement{"behavior_analysis_capture_end", 3},
            ToolbarPlacement{"behavior_analysis_add_target", 4},
            ToolbarPlacement{"behavior_analysis_native_pause", 5},
            ToolbarPlacement{"behavior_analysis_native_continue", 5},
            ToolbarPlacement{"behavior_analysis_native_cancel_step", 5},
            ToolbarPlacement{"behavior_analysis_native_memory_dump", 5},
            ToolbarPlacement{"behavior_analysis_native_detach", 5},
            ToolbarPlacement{"behavior_analysis_global_pause", 6},
            ToolbarPlacement{"behavior_analysis_global_continue", 6},
            ToolbarPlacement{"behavior_analysis_selected_pause", 6},
            ToolbarPlacement{"behavior_analysis_selected_continue", 6},
            ToolbarPlacement{"behavior_analysis_group_recover", 6},
            ToolbarPlacement{"behavior_analysis_group_detach", 6},
            ToolbarPlacement{"behavior_analysis_start", 7},
            ToolbarPlacement{"behavior_analysis_stop", 7},
            ToolbarPlacement{"behavior_analysis_open_capture_archive", 7},
            ToolbarPlacement{"behavior_analysis_follow_live", 7},
            ToolbarPlacement{"behavior_analysis_open_breakpoints", 7},
            ToolbarPlacement{"behavior_analysis_float_actions", 8}
        };

        // 只查询当前动作带的稳定ID，未登记项在末尾保持原相对顺序。
        int ToolbarRank(const QLayoutItem* item)
        {
            const auto* widget = item->widget();
            if (widget)
            {
                for (std::size_t index = 0; index < kToolbarOrder.size(); ++index)
                {
                    if (widget->objectName() == QLatin1String(kToolbarOrder[index].name))
                    {
                        return static_cast<int>(index);
                    }
                }
            }
            return static_cast<int>(kToolbarOrder.size());
        }

        // 专用拖动柄不接收键盘焦点；窗口移动交给系统，避免跨DPI累计鼠标增量。
        class ToolbarGrip final : public QWidget
        {
        public:
            // parent为独立工具窗；只画功能性六点拖动标记，没有标题或常驻说明。
            explicit ToolbarGrip(QWidget* parent) : QWidget(parent)
            {
                setFixedSize(KswordTheme::CompactIconSize().width(), KswordTheme::CompactIconButtonSize().height());
                setCursor(Qt::SizeAllCursor);
                setFocusPolicy(Qt::NoFocus);
            }

        protected:
            // 主题token按当前工具底色校准；失焦时也保持拖动标记可辨。
            void paintEvent(QPaintEvent*) override
            {
                QPainter painter(this); // 标记仅在本控件重绘时生成，没有动画或轮询。
                painter.setRenderHint(QPainter::Antialiasing);
                painter.setPen(Qt::NoPen);
                painter.setBrush(KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(),
                    KswordTheme::SurfaceColor(), 3.0));
                for (int row = -1; row <= 1; ++row)
                {
                    for (int column = -1; column <= 1; column += 2)
                    {
                        painter.drawEllipse(QPointF(width() / 2.0 + column * 2.5,
                            height() / 2.0 + row * 5.0), 1.0, 1.0);
                    }
                }
            }

            // 按下只记录局部起点；不把点击工具按钮误认为窗口拖动。
            void mousePressEvent(QMouseEvent* event) override
            {
                if (event->button() == Qt::LeftButton)
                {
                    m_press = event->position().toPoint();
                    m_armed = true;
                    event->accept();
                    return;
                }
                QWidget::mousePressEvent(event);
            }

            // 达到系统拖动阈值后仅发起一次原生移动；不逐帧修改窗口几何。
            void mouseMoveEvent(QMouseEvent* event) override
            {
                if (m_armed && event->buttons().testFlag(Qt::LeftButton) &&
                    (event->position().toPoint() - m_press).manhattanLength() >= QApplication::startDragDistance())
                {
                    m_armed = false;
                    auto* host = window(); // 本柄只移动所属工具窗，不枚举或操纵其它窗口。
                    if (host->windowHandle() && host->windowHandle()->startSystemMove())
                    {
                        event->accept();
                        return;
                    }
#ifdef Q_OS_WIN
                    const auto handle = reinterpret_cast<HWND>(host->winId()); // 沿已有标题栏的Win32兜底。
                    ::ReleaseCapture();
                    ::SendMessageW(handle, WM_SYSCOMMAND, static_cast<WPARAM>(SC_MOVE | HTCAPTION), 0);
#endif
                    event->accept();
                    return;
                }
                QWidget::mouseMoveEvent(event);
            }

            // 释放后撤销未开始的拖动，不保留下一次鼠标输入状态。
            void mouseReleaseEvent(QMouseEvent* event) override
            {
                m_armed = false;
                QWidget::mouseReleaseEvent(event);
            }

        private:
            QPoint m_press; // 当前左键按下的柄内坐标。
            bool m_armed = false; // 仅当前按下到释放之间允许启动移动。
        };
    }

    // 独立辅助窗使用共享工具表面与标准按钮主题，不套详情或设置导航框架。
    BehaviorAnalysisDebugToolbar::BehaviorAnalysisDebugToolbar(QWidget* parent)
        : QDialog(parent, Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint)
    {
        // 专业辅助工具窗拥有原动作布局；全局详情框架不能在Show时再包一层详情页根。
        setProperty("ksword_secondary_keep_layout", true); // 只隔离布局迁移，普通按钮继续走标准主题。
        setObjectName(QStringLiteral("behavior_analysis_floating_toolbar"));
        setAttribute(Qt::WA_QuitOnClose, false);
        setAttribute(Qt::WA_ShowWithoutActivating, true); // 页签返回/会话通知只显示，不抢当前输入焦点。
        setAttribute(Qt::WA_StyledBackground, true);
        ks::ui::StylePrimaryToolbar(this); // 明确不透明底板，沿共享ThemeBinding热换肤。
        m_root = new QHBoxLayout(this);
        m_root->setContentsMargins(6, 6, 6, 6);
        m_root->setSpacing(8);
        auto* grip = new ToolbarGrip(this); // 拖动区域独立于动作，不占用按钮鼠标语义。
        const auto hint = ks::i18n::sourceText(QStringLiteral("拖动行为分析工具条")); // 只在悬停/辅助功能中显示。
        grip->setToolTip(hint);
        grip->setAccessibleName(hint);
        m_root->addWidget(grip);
        auto* hide = new QToolButton(this); // 关闭只隐藏本工具窗，不退出采样，也不显示内嵌动作行。
        hide->setObjectName(QStringLiteral("behavior_analysis_hide_toolbar"));
        hide->setToolButtonStyle(Qt::ToolButtonIconOnly);
        KswordTheme::ApplyCompactIconButtonMetrics(hide);
        ks::ui::SetThemeButtonIcon(hide, QIcon(QStringLiteral(":/Icon/titlebar_close.svg")));
        const auto hideHint = ks::i18n::sourceText(QStringLiteral("隐藏行为分析工具条")); // 返回总览或新会话可重新显示。
        hide->setToolTip(hideHint);
        hide->setAccessibleName(hideHint);
        connect(hide, &QToolButton::clicked, this, &QDialog::reject);
        m_root->addWidget(hide);
        m_hide = hide;
        m_layoutParking = new QWidget(this);
        m_layoutParking->hide(); // 原FlowLayout只保管布局身份，不显示第二份内容。
    }

    // Qt销毁子控件前归还布局；不向session发停止、暂停或恢复请求。
    BehaviorAnalysisDebugToolbar::~BehaviorAnalysisDebugToolbar()
    {
        releaseActionStrip();
    }

    // WA_ShowWithoutActivating只约束show，点击仍会经WM_MOUSEACTIVATE激活owned主窗口。
    // 拦截鼠标激活但保留点击分发，按钮、拖动及显式键盘输入不改执行路径。
    bool BehaviorAnalysisDebugToolbar::nativeEvent(const QByteArray& eventType, void* message, qintptr* result)
    {
#ifdef Q_OS_WIN
        const auto* native = static_cast<const MSG*>(message); // 当前工具窗收到的原生消息。
        if (native && native->message == WM_MOUSEACTIVATE)
        {
            *result = MA_NOACTIVATE;
            return true;
        }
#endif
        return QDialog::nativeEvent(eventType, message, result);
    }

    // 原布局暂存到隐藏宿主，真实QLayoutItem逐个移动；所有按钮的连接和资格保持不变。
    bool BehaviorAnalysisDebugToolbar::attachActionStrip(QWidget* strip)
    {
        if (!strip || !strip->layout() || m_strip)
        {
            return false;
        }
        m_strip = strip;
        m_originalLayout = strip->layout();
        m_stripMinimum = strip->minimumSize();
        m_stripMaximum = strip->maximumSize();
        QHash<QWidget*, bool> shown; // 布局暂存会重设父级，先保存显隐，不能复活原本隐藏的动作。
        for (int index = 0; index < m_originalLayout->count(); ++index)
        {
            if (auto* widget = m_originalLayout->itemAt(index)->widget())
            {
                shown.insert(widget, !widget->isHidden() || !widget->testAttribute(Qt::WA_WState_ExplicitShowHide));
                // 隐藏构造宿主内的新按钮尚未随父显示，不能把默认未Show误当业务显式隐藏。
            }
        }
        m_layoutParking->setLayout(m_originalLayout); // QWidget接管既有布局并从strip移除，避免同时存在两套布局。
        m_row = new ks::ui::FlowLayout(strip, 0, 8, 6);
        m_root->insertWidget(1, strip); // 先归属同一工具窗，再建立原按钮与隐藏按钮的Tab顺序。
        QList<QLayoutItem*> items;
        while (auto* item = m_originalLayout->takeAt(0)) // 只处理原工具条已有控件，不递归扫描页面。
        {
            items.push_back(item);
        }
        m_originalOrder = items;
        std::stable_sort(items.begin(), items.end(), [](const auto* left, const auto* right)
        {
            return ToolbarRank(left) < ToolbarRank(right);
        });
        QAbstractButton* previousButton = nullptr;
        for (auto* item : items)
        {
            auto* button = qobject_cast<QAbstractButton*>(item->widget());
            if (auto* widget = item->widget())
            {
                widget->setParent(strip); // 仅addItem不会执行addWidget的子控件重归属，必须显式归回动作带。
                widget->setVisible(shown.value(widget));
            }
            if (button)
            {
                if (previousButton) QWidget::setTabOrder(previousButton, button);
                previousButton = button; // Tab顺序跟随视觉排列，隐藏／禁用按钮仍由Qt跳过。
                if (!button->icon().isNull() && button->text().isEmpty())
                {
                    m_metrics.push_back({button, button->minimumSize(), button->maximumSize(), button->iconSize()});
                    KswordTheme::ApplyCompactIconButtonMetrics(button); // 只压缩已明确的纯图标动作。
                }
            }
            m_row->addItem(item);
        }
        if (previousButton)
        {
            QWidget::setTabOrder(previousButton, m_hide);
        }
        strip->setMinimumWidth(0);
        strip->show();
        return true;
    }

    // 按按钮自然尺寸和屏幕宽度分配换行；预留全部真实按钮的行高，状态切换也不会裁切。
    void BehaviorAnalysisDebugToolbar::fitToScreen()
    {
        if (!m_strip || !m_row) return;
        const auto* targetScreen = screen();
        if (!targetScreen) return;
        int naturalWidth = 0;
        int widest = 1;
        int tallest = 1;
        int count = 0;
        for (int index = 0; index < m_row->count(); ++index)
        {
            auto* item = m_row->itemAt(index);
            const auto* widget = item->widget();
            const QSize hint = widget ? widget->sizeHint().expandedTo(widget->minimumSize()) : item->sizeHint();
            naturalWidth += hint.width();
            widest = qMax(widest, hint.width());
            tallest = qMax(tallest, hint.height());
            ++count;
        }
        const int spacing = m_row->horizontalSpacing();
        naturalWidth += qMax(0, count - 1) * spacing;
        const QMargins margins = m_root->contentsMargins();
        const int chromeWidth = margins.left() + margins.right() + m_root->itemAt(0)->sizeHint().width()
            + m_hide->sizeHint().width() + 2 * m_root->spacing();
        const int available = qMax(widest, targetScreen->availableGeometry().width() - chromeWidth);
        const int width = qBound(widest, naturalWidth, available);
        const int columns = qMax(1, (width + spacing) / (widest + spacing));
        const int rows = qMax(1, (count + columns - 1) / columns);
        const int height = qMax(m_row->heightForWidth(width), rows * tallest + (rows - 1) * m_row->verticalSpacing());
        m_strip->setFixedSize(width, height);
        setFixedSize(chromeWidth + width, margins.top() + margins.bottom()
            + qMax(height, qMax(m_root->itemAt(0)->sizeHint().height(), m_hide->sizeHint().height())));
        m_root->invalidate();
        m_root->activate();
    }

    // 归位不重建按钮；逐项还回原FlowLayout，再由总览把strip加入原停靠布局。
    QWidget* BehaviorAnalysisDebugToolbar::releaseActionStrip()
    {
        if (!m_strip || !m_originalLayout)
        {
            return nullptr;
        }
        auto* strip = m_strip.data(); // 返回值仍由原Qt父子链管理，调用方负责归位。
        m_root->removeWidget(strip);
        QList<QLayoutItem*> items;
        while (auto* item = m_originalLayout->takeAt(0)) items.push_back(item);
        while (auto* item = m_row->takeAt(0))
        {
            items.push_back(item);
        }
        delete m_row;
        m_row = nullptr;
        std::stable_sort(items.begin(), items.end(), [this](const auto* left, const auto* right)
        {
            return m_originalOrder.indexOf(left) < m_originalOrder.indexOf(right);
        });
        for (auto* item : items) m_originalLayout->addItem(item); // 按借出前次序归还原布局。
        m_originalOrder.clear();
        QHash<QWidget*, bool> shown;
        for (int index = 0; index < m_originalLayout->count(); ++index)
        {
            if (auto* widget = m_originalLayout->itemAt(index)->widget()) shown.insert(widget, !widget->isHidden());
        }
        strip->setLayout(m_originalLayout); // 从隐藏占位取回原布局，不复制FlowLayout。
        for (auto it = shown.cbegin(); it != shown.cend(); ++it)
        {
            it.key()->setParent(strip);
            it.key()->setVisible(it.value());
        }
        for (const auto& metrics : m_metrics)
        {
            if (metrics.button)
            {
                metrics.button->setMinimumSize(metrics.minimum);
                metrics.button->setMaximumSize(metrics.maximum);
                metrics.button->setIconSize(metrics.icon);
            }
        }
        m_metrics.clear();
        strip->setMinimumSize(m_stripMinimum);
        strip->setMaximumSize(m_stripMaximum);
        m_originalLayout.clear();
        m_strip.clear();
        return strip;
    }
}
