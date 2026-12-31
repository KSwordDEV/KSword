#pragma once

#include <QDialog>
#include <QPointer>
#include <QVector>

class QAbstractButton;
class QHBoxLayout;
class QLayout;
class QLayoutItem;
class QToolButton;
namespace ks::ui { class FlowLayout; }

namespace ks::behavior_analysis
{
    // 行为分析→监控与事件→“调试工具条”按钮：独立辅助窗；借用原按钮，不复制会话或创建控制旁路。
    class BehaviorAnalysisDebugToolbar final : public QDialog
    {
    public:
        // parent是原总览；创建无标题独立工具窗，关闭/Esc只隐藏，用户从页内按钮或快捷键重新打开。
        explicit BehaviorAnalysisDebugToolbar(QWidget* parent);
        ~BehaviorAnalysisDebugToolbar() override;

        // 输入原动作带，临时按屏幕宽度排列；按钮必须已有图标、tooltip和真实owner接线。
        // 返回false表示未接入，不删除原布局；调用方只在成功后隐藏停靠占位。
        bool attachActionStrip(QWidget* strip);
        // 按屏幕可用宽度换行并计算动作带完整高度。
        void fitToScreen();
        // 仅生命周期清理时调用；返回原动作带，恢复原布局和按钮尺寸，不执行任何控制。
        QWidget* releaseActionStrip();

    protected:
        // 鼠标点击只执行原按钮；Windows不激活工具窗及其主窗口owner，键盘导航保持原能力。
        bool nativeEvent(const QByteArray& eventType, void* message, qintptr* result) override;

    private:
        struct ButtonMetrics
        {
            QPointer<QAbstractButton> button; // 原按钮，所有信号连接始终保留。
            QSize minimum; // 浮出前下限，归位精确恢复。
            QSize maximum; // 浮出前上限，不擅自恢复成另一档尺寸。
            QSize icon; // 原图标尺寸。
        };

        QHBoxLayout* m_root = nullptr; // 拖动柄与唯一动作带的自然高度布局。
        QPointer<QWidget> m_strip; // 当前借用的原动作带，原总览仍拥有业务状态。
        QWidget* m_layoutParking = nullptr; // 隐藏宿主保管原FlowLayout。
        QPointer<QLayout> m_originalLayout; // 停靠布局本身，不复制业务控件或创建第二套模型。
        ks::ui::FlowLayout* m_row = nullptr; // 浮出期间使用共享换行布局。
        QVector<ButtonMetrics> m_metrics; // 原按钮几何，随本次借用结束清空。
        QToolButton* m_hide = nullptr; // 隐藏窗口，不修改业务会话。
        QSize m_stripMinimum; // 借出前几何限制。
        QSize m_stripMaximum;
        QVector<QLayoutItem*> m_originalOrder; // 仅保存归位次序；释放时只还原两布局内仍存在的项。
    };
}
