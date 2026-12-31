#include "CollectionSummaryOverlayIcon.h"

// ============================================================
// CollectionSummaryOverlayIcon.cpp
// 作用：采集摘要覆盖层 ⓘ 图标的交互与绘制实现（显隐、几何、透明度由覆盖层控制器决定）。
// - 悬停：现场拼接提示；复制后 1.5 秒内仍显示“已复制”，轻微移动不会立刻被完整提示替换；
// - 单击：左键在图标内按下并释放才复制，复制内容与提示正文相同（不含单击释义）；
// - 其它按键、双击、右键菜单在图标上吞掉；滚轮转给表格当前视口。
// ============================================================

#include "CollectionSummaryOverlayLayout.h"

#include "../Internationalization/LanguageManager.h"

#include <QAbstractScrollArea>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QEnterEvent>
#include <QGuiApplication>
#include <QHelpEvent>
#include <QHideEvent>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPointF>
#include <QToolTip>
#include <QWheelEvent>

#include <utility>

namespace
{
    constexpr int kCopiedFeedbackMs = 1500; // 复制成功提示的显示时长；这段时间内再悬停仍显示“已复制”。
}

namespace ks::ui::summary_overlay
{
    // 构造：手形光标提示可点击；不取焦点，点击不把焦点从表格抢走；先显式隐藏，由控制器决定何时显示。
    SummaryInfoIcon::SummaryInfoIcon(QWidget* parent)
        : QLabel(parent)
    {
        setFocusPolicy(Qt::NoFocus);
        setCursor(Qt::PointingHandCursor);
        hide();
    }

    // setCallbacks 作用：替换全部回调。传入：callbacks 为新的回调集合；空结构表示解除绑定。
    void SummaryInfoIcon::setCallbacks(SummaryInfoIconCallbacks callbacks)
    {
        m_callbacks = std::move(callbacks);
    }

    // event 作用：悬停提示现场拼接；复制后短时间内仍显示“已复制”。没有提示文字时收起已有提示。
    // 传入：event 为待处理事件。返回：提示事件始终返回 true，其余交给 QLabel。
    bool SummaryInfoIcon::event(QEvent* event)
    {
        if (event->type() != QEvent::ToolTip)
        {
            return QLabel::event(event);
        }
        auto* const help = static_cast<QHelpEvent*>(event); // help：携带指针屏幕坐标的提示事件。
        QString text;                                        // text：本次要显示的提示文字。
        if (m_copiedClock.isValid() && m_copiedClock.elapsed() < kCopiedFeedbackMs)
        {
            text = ks::i18n::sourceText(QStringLiteral("已复制"));
        }
        else if (m_callbacks.toolTipText)
        {
            text = m_callbacks.toolTipText();
        }
        if (text.isEmpty())
        {
            QToolTip::hideText();
            help->ignore();
            return true;
        }
        QToolTip::showText(help->globalPos(), text, this, rect());
        return true;
    }

    // paintEvent 作用：底色与图形都在绘制时按主题现场取色，悬停与按下各有可辨的底色。
    void SummaryInfoIcon::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);
        PaintOverlayIconFace(this, underMouse(), m_pressed);
    }

    // enterEvent 作用：指针进入：重画悬停底色，并让控制器复核（排队执行，不在这里改显隐）。
    void SummaryInfoIcon::enterEvent(QEnterEvent* event)
    {
        QLabel::enterEvent(event);
        update();
        notifyPointerChanged();
    }

    // leaveEvent 作用：指针离开：恢复常态底色，并让控制器复核指针是否仍靠近摘要。
    void SummaryInfoIcon::leaveEvent(QEvent* event)
    {
        QLabel::leaveEvent(event);
        update();
        notifyPointerChanged();
    }

    // hideEvent 作用：隐藏时清除按下状态（之后收不到释放事件），并让控制器复核指针位置。
    void SummaryInfoIcon::hideEvent(QHideEvent* event)
    {
        QLabel::hideEvent(event);
        m_pressed = false;
        notifyPointerChanged();
    }

    // mousePressEvent 作用：任何按键都在图标上接受（不冒泡）；只有左键记录按下状态并重画按下底色。
    void SummaryInfoIcon::mousePressEvent(QMouseEvent* event)
    {
        event->accept();
        if (event->button() == Qt::LeftButton)
        {
            m_pressed = true;
            update();
        }
    }

    // mouseReleaseEvent 作用：左键在图标内按下后又在图标内释放时复制；移出图标再松开视为取消。
    void SummaryInfoIcon::mouseReleaseEvent(QMouseEvent* event)
    {
        event->accept();
        if (event->button() != Qt::LeftButton || !m_pressed)
        {
            return;
        }
        m_pressed = false;
        update();
        if (rect().contains(event->position().toPoint()))
        {
            copySummary(event->globalPosition().toPoint());
        }
    }

    // mouseDoubleClickEvent 作用：吞掉双击；不记录按下状态，随后的释放不会再复制一次。
    void SummaryInfoIcon::mouseDoubleClickEvent(QMouseEvent* event)
    {
        event->accept();
    }

    // contextMenuEvent 作用：吞掉右键菜单请求，不弹出表格或页面菜单。
    void SummaryInfoIcon::contextMenuEvent(QContextMenuEvent* event)
    {
        event->accept();
    }

    // wheelEvent 作用：把滚轮转给表格当前视口，表现与滚在摘要行下方相同。图标是表格的直接子控件，
    //       原事件冒泡到表格时 Qt 不会滚动它。处理：只把位置换算到视口坐标，其余参数原样复制后同步发送；
    //       视口未接受（已滚到边界）时原事件保持未接受，照常向祖先传播。
    void SummaryInfoIcon::wheelEvent(QWheelEvent* event)
    {
        auto* const area = qobject_cast<QAbstractScrollArea*>(parentWidget()); // area：图标所在的表格视图。
        QWidget* const viewport = area != nullptr ? area->viewport() : nullptr;  // viewport：滚轮的实际接收者。
        if (viewport == nullptr)
        {
            event->ignore();
            return;
        }
        const QPointF globalPos = event->globalPosition();              // globalPos：指针的屏幕坐标。
        const QPointF viewportPos = viewport->mapFromGlobal(globalPos); // viewportPos：视口坐标下的指针位置。
        // forwarded：同参数副本，只换接收者坐标；程序发出的滚轮事件不会再向父控件传播。
        QWheelEvent forwarded(
            viewportPos,
            globalPos,
            event->pixelDelta(),
            event->angleDelta(),
            event->buttons(),
            event->modifiers(),
            event->phase(),
            event->inverted(),
            event->source(),
            event->pointingDevice());
        forwarded.setTimestamp(event->timestamp());
        forwarded.setAccepted(false);
        QCoreApplication::sendEvent(viewport, &forwarded);
        event->setAccepted(forwarded.isAccepted());
    }

    // copySummary 作用：把回调给出的纯文本写入剪贴板，并在释放位置附近提示“已复制”。
    // 传入：globalPos 为左键释放时的屏幕坐标。没有可复制内容或拿不到剪贴板时不做事。
    void SummaryInfoIcon::copySummary(const QPoint& globalPos)
    {
        const QString text = m_callbacks.plainText ? m_callbacks.plainText() : QString(); // text：要复制的纯文本。
        QClipboard* const clipboard = QGuiApplication::clipboard();                       // clipboard：系统剪贴板。
        if (text.isEmpty() || clipboard == nullptr)
        {
            return;
        }
        clipboard->setText(text);
        m_copiedClock.start();
        QToolTip::showText(
            globalPos,
            ks::i18n::sourceText(QStringLiteral("已复制")),
            this,
            rect(),
            kCopiedFeedbackMs);
    }

    // notifyPointerChanged 作用：回调存在时通知控制器复核指针位置。
    void SummaryInfoIcon::notifyPointerChanged()
    {
        if (m_callbacks.pointerChanged)
        {
            m_callbacks.pointerChanged();
        }
    }
}
