#pragma once

#include <QColor>
#include <QList>
#include <QPen>
#include <QPoint>
#include <QString>
#include <QWidget>

class QEvent;
class QPaintEvent;

namespace ks::behavior_analysis
{
    // 关系图里三种线型，图例与画布共用同一套画笔，避免两边说法不一致。
    enum class PropagationLineKind
    {
        Confirmed,  // 实线：已确认目标执行，或落地文件已完整保存。
        CallOnly,   // 虚线：只记录到调用，没有确认目标执行。
        Membership  // 点线：线程所属进程。
    };

    // PropagationLinePen：
    // - 作用：返回某种线型的画笔，颜色按给定底色校准到至少 3:1 对比度；
    // - 调用：关系图画边、图例画样例时调用，换肤后重新调用即可取得新颜色；
    // - 入参 kind：线型；background：线所在的实际底色；
    // - 返回：可直接用于 QPainter / QGraphicsPathItem 的画笔。
    QPen PropagationLinePen(PropagationLineKind kind, const QColor& background);

    // 关系图工具行下方的常驻图例：逐项画出线型样例和说明，窄窗自动换行。
    // 调用：new PropagationLegend(parent) 后加入布局；语言和主题变化时自动重绘。
    class PropagationLegend final : public QWidget
    {
    public:
        // parent 为关系图页面；控件只负责绘制，不持有任何采样数据。
        explicit PropagationLegend(QWidget* parent = nullptr);

        // 按当前宽度返回换行后的高度，供布局分配自然高度。
        bool hasHeightForWidth() const override;
        int heightForWidth(int width) const override;
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

    protected:
        // 绘制三项图例；颜色在绘制时读取当前主题。
        void paintEvent(QPaintEvent* event) override;
        // 语言、字体、主题变化时刷新文字与尺寸。
        void changeEvent(QEvent* event) override;

    private:
        struct Entry
        {
            PropagationLineKind kind; // 该项对应的线型。
            QString text; // 当前语言的说明文字。
        };

        // 重新生成当前语言的三项文字，并更新无障碍名称和悬停提示。
        void updateText();
        // 计算给定宽度下每项的左上角位置，返回总高度；positions 可为空。
        int layoutEntries(int width, QList<QPoint>* positions) const;

        QList<Entry> m_entries; // 按显示顺序排列的图例项。
    };
}
