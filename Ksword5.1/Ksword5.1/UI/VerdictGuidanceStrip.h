#pragma once

// ============================================================
// VerdictGuidanceStrip.h
// 作用：列表页表格下方的页内说明条，只在选中“被标出”的行时出现：
//      - 第一行“原因：…”写明为什么被标出（引用后端已采集的证据，如路径、签名结论、钩子摘要）；
//      - 第二行“建议：…”写明怎么处理，可为空；
//      - 没有说明（正常行、未选中）时整条隐藏，不留空白带。
// 约定：
// - 说明条不放任何按钮，处置动作只走右键菜单与双击；
// - 说明条出现、消失或换行变化都会改变表格高度：调用方把表格视图一并传入，
//   原本可见的当前行会在布局完成后滚回可见区；
// - 外观复用共享工具带底面（StylePrimaryToolbar）与状态色角色（ApplyStatusRole），不另写样式；
// - objectName 固定为 ksVerdictGuidanceStrip，供新手引导等功能按名称定位。
// ============================================================

#include "VerdictPresentation.h"

#include <QModelIndex>
#include <QString>
#include <QWidget>

class QAbstractItemView;
class QEvent;
class QLabel;

namespace ks::ui
{
    class VerdictGuidanceStrip final : public QWidget
    {
        Q_OBJECT

    public:
        // 构造函数 作用：创建默认隐藏的说明条。
        // - 调用方式：new VerdictGuidanceStrip(page)，再以 stretch 0 加入表格下方的布局；
        // - 入参 parent：父控件，负责说明条的生命周期；
        // - 构造后整条处于隐藏状态，父页面显示时也不会出现，直到 setGuidance 给出非空原因。
        explicit VerdictGuidanceStrip(QWidget* parent = nullptr);

        // setGuidance 作用：设置或清除当前选中行的说明。
        // - 调用方式：选中行变化或数据刷新后调用一次；没有被标出的行传空 why 即可隐藏整条；
        // - 入参 level：判定等级，决定“原因”行颜色（Danger 红、Suspicious 橙，其余正文色）；
        // - 入参 why：为什么被标出，已翻译，可含换行；trim 后为空表示没有说明，整条隐藏；
        // - 入参 advice：建议怎么处理，已翻译，可为空（为空时只显示原因行）；
        // - 入参 view：说明所属的表格视图，可为空；说明条高度变化前当前行可见时，
        //   布局完成后把当前行滚回可见区（只纵向调整，横向滚动位置保持不变）；
        // - 无返回值；内容与等级都没变时直接返回，不触发重新布局，也不会滚动表格。
        void setGuidance(VerdictLevel level, const QString& why, const QString& advice,
            QAbstractItemView* view = nullptr);

    protected:
        // changeEvent 作用：语言切换时按当前语言重新拼接“原因：/建议：”前缀。
        // - 入参 event：Qt 传入的变化事件，只处理 QEvent::LanguageChange，其余交给基类；
        // - 无返回值。
        void changeEvent(QEvent* event) override;

    private:
        // renderTexts 作用：按保存的原文与等级重写两行文字和“原因”行颜色。
        // - 调用方式：setGuidance 与 changeEvent 内部调用；
        // - 无入参、无返回值；没有说明时什么都不做（整条已隐藏）。
        void renderTexts();

        // scheduleKeepRowVisible 作用：等本轮布局生效后，把锚点行滚回表格可见区。
        // - 调用方式：setGuidance 在说明条高度可能变化、且变化前锚点行可见时调用；
        // - 入参 view：锚点所属表格视图；
        // - 入参 anchor：当前行上一个未隐藏列的索引（由 currentRowAnchor 求得）；
        // - 无返回值；回调执行前若视图已销毁、模型已重置或当前行已换，则不滚动。
        void scheduleKeepRowVisible(QAbstractItemView* view, const QModelIndex& anchor);

        QLabel* m_whyLabel = nullptr;      // m_whyLabel：“原因：…”行，可换行、可用鼠标选中复制。
        QLabel* m_adviceLabel = nullptr;   // m_adviceLabel：“建议：…”行，建议为空时隐藏。
        QString m_whyText;                 // m_whyText：原因原文（不含前缀），语言切换时重新拼前缀。
        QString m_adviceText;              // m_adviceText：建议原文（不含前缀）。
        VerdictLevel m_level = VerdictLevel::NotChecked; // m_level：当前说明对应的判定等级。
    };
}
