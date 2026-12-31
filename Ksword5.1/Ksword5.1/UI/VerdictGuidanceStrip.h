#pragma once

// ============================================================
// VerdictGuidanceStrip.h
// 作用：列表页表格下方的页内说明条，只在选中“被标出”的行时出现：
//      - 第一行“原因：…”写明为什么被标出（引用后端已采集的证据，如路径、签名结论、钩子摘要）；
//      - 第二行“建议：…”写明怎么处理，可为空；
//      - 没有说明（正常行、未选中）时整条隐藏，不留空白带。
// 约定：
// - 说明条右上角只有一个纯图标“关闭”按钮：点击后所有列表页的说明条都不再显示，
//   偏好全局记住（VerdictGuidancePreference），可在“设置-外观”重新开启；
//   处置动作仍只走右键菜单与双击，说明条不放其它按钮；
// - 说明条出现、消失或换行变化都会改变表格高度：调用方把表格视图一并传入，
//   原本可见的当前行会在布局完成后滚回可见区；
// - 外观复用共享工具带底面（StylePrimaryToolbar）、状态色角色（ApplyStatusRole）
//   与共享扁平图标按钮（ApplyFlatButtonTheme），不另写样式；
// - objectName 固定为 ksVerdictGuidanceStrip，供新手引导等功能按名称定位；
//   偏好关闭时说明条保持隐藏，引导应先查 VerdictGuidancePreference 再决定是否指向它。
// ============================================================

#include "VerdictPresentation.h"

#include <QModelIndex>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QWidget>

class QAbstractItemView;
class QEvent;
class QLabel;
class QToolButton;

namespace ks::ui
{
    // VerdictGuidancePreference：全局“在列表下方显示原因与建议”偏好（所有列表页共用一份）。
    // - 读取：首次访问时从默认 QSettings 的 VerdictGuidance/stripHidden 读入并缓存；
    // - 写入：只在值变化时写回；关闭写 true，重新打开删除该值；救援实例只改本次运行的状态，不写持久设置；
    // - 广播：值变化后发出 guidanceVisibleChanged，所有说明条与设置页据此同步；
    // - 只在 GUI 线程使用。
    class VerdictGuidancePreference final : public QObject
    {
        Q_OBJECT

    public:
        // instance 作用：取得全局唯一的偏好对象（首次调用时创建并读取设置，进程退出前不销毁）。
        // - 调用方式：VerdictGuidancePreference::instance().isGuidanceVisible()；
        // - 无入参；返回偏好对象引用。
        static VerdictGuidancePreference& instance();

        // isGuidanceVisible 作用：返回用户是否允许列表页显示原因与建议说明条。
        // - 调用方式：说明条显隐判断、设置页回填、新手引导选择目标时调用；
        // - 无入参；返回 true 表示显示（默认），false 表示用户已关闭。
        bool isGuidanceVisible() const;

        // setGuidanceVisible 作用：修改偏好、按需写回设置并通知所有说明条。
        // - 调用方式：说明条“关闭”按钮传 false；设置页点击“应用”时按勾选状态传入；
        // - 入参 visible：true 重新显示说明条，false 关闭所有列表页的说明条；
        // - 无返回值；值没变时什么都不做，不写设置也不发信号。
        void setGuidanceVisible(bool visible);

    signals:
        // guidanceVisibleChanged 作用：偏好变化后通知订阅方（说明条与设置页）。
        // - 入参 visible：变化后的偏好值。
        void guidanceVisibleChanged(bool visible);

    private:
        // 构造函数 作用：读取已保存的偏好；只由 instance() 调用。
        // - 入参 parent：Qt 父对象，单例传空（进程退出前不销毁）。
        explicit VerdictGuidancePreference(QObject* parent = nullptr);

        // writeHiddenSetting 作用：把“已关闭”状态写回默认 QSettings。
        // - 调用方式：setGuidanceVisible 在值变化后调用；
        // - 入参 hidden：true 写入 stripHidden=true，false 删除该值；
        // - 无返回值；救援实例（qApp 属性 ksword_rescue_desktop 为真）直接返回，不写任何内容。
        static void writeHiddenSetting(bool hidden);

        bool m_guidanceVisible = true; // m_guidanceVisible：当前偏好，true 表示列表页显示原因与建议。
    };

    class VerdictGuidanceStrip final : public QWidget
    {
        Q_OBJECT

    public:
        // 构造函数 作用：创建默认隐藏的说明条。
        // - 调用方式：new VerdictGuidanceStrip(page)，再以 stretch 0 加入表格下方的布局；
        // - 入参 parent：父控件，负责说明条的生命周期；
        // - 构造后整条处于隐藏状态，父页面显示时也不会出现，直到 setGuidance 给出非空原因
        //   且全局偏好允许显示。
        explicit VerdictGuidanceStrip(QWidget* parent = nullptr);

        // setGuidance 作用：设置或清除当前选中行的说明。
        // - 调用方式：选中行变化或数据刷新后调用一次；没有被标出的行传空 why 即可隐藏整条；
        // - 入参 level：判定等级，决定“原因”行颜色（Danger 红、Suspicious 橙，其余正文色）；
        // - 入参 why：为什么被标出，已翻译，可含换行；trim 后为空表示没有说明，整条隐藏；
        // - 入参 advice：建议怎么处理，已翻译，可为空（为空时只显示原因行）；
        // - 入参 view：说明所属的表格视图，可为空；说明条高度变化前当前行可见时，
        //   布局完成后把当前行滚回可见区（只纵向调整，横向滚动位置保持不变）；
        // - 无返回值；内容与等级都没变时直接返回，不触发重新布局，也不会滚动表格；
        // - 用户关闭了说明条时仍保存内容但保持隐藏，重新打开后立即显示当前行的说明。
        void setGuidance(VerdictLevel level, const QString& why, const QString& advice,
            QAbstractItemView* view = nullptr);

    protected:
        // changeEvent 作用：语言切换时按当前语言重新拼接“原因：/建议：”前缀与关闭按钮提示。
        // - 入参 event：Qt 传入的变化事件，只处理 QEvent::LanguageChange，其余交给基类；
        // - 无返回值。
        void changeEvent(QEvent* event) override;

    private:
        // renderTexts 作用：按保存的原文与等级重写两行文字和“原因”行颜色。
        // - 调用方式：setGuidance 与 changeEvent 内部调用；
        // - 无入参、无返回值；没有说明时什么都不做（整条已隐藏）。
        void renderTexts();

        // retranslateCloseButton 作用：按当前语言设置关闭按钮的悬停提示与无障碍名称。
        // - 调用方式：构造函数与 changeEvent(LanguageChange) 内部调用；
        // - 无入参、无返回值。
        void retranslateCloseButton();

        // syncPreferenceVisibility 作用：全局偏好变化后按“有说明且允许显示”重新决定显隐。
        // - 调用方式：订阅 VerdictGuidancePreference::guidanceVisibleChanged，由信号触发；
        // - 无入参、无返回值；重新显示前当前行可见时，布局完成后把它滚回可见区；
        //   关闭时若关闭按钮持有焦点，先把焦点还给表格，避免焦点落到页面别处。
        void syncPreferenceVisibility();

        // scheduleKeepRowVisible 作用：等本轮布局生效后，把锚点行滚回表格可见区。
        // - 调用方式：setGuidance 与 syncPreferenceVisibility 在说明条高度可能变化、
        //   且变化前锚点行可见时调用；
        // - 入参 view：锚点所属表格视图；
        // - 入参 anchor：当前行上一个未隐藏列的索引（由 currentRowAnchor 求得）；
        // - 无返回值；回调执行前若视图已销毁、模型已重置或当前行已换，则不滚动。
        void scheduleKeepRowVisible(QAbstractItemView* view, const QModelIndex& anchor);

        QLabel* m_whyLabel = nullptr;      // m_whyLabel：“原因：…”行，可换行、可用鼠标选中复制。
        QLabel* m_adviceLabel = nullptr;   // m_adviceLabel：“建议：…”行，建议为空时隐藏。
        QToolButton* m_closeButton = nullptr; // m_closeButton：右上角纯图标“关闭”按钮，点击后全局关闭说明条。
        QPointer<QAbstractItemView> m_view; // m_view：最近一次 setGuidance 传入的表格视图，偏好重新打开时用于滚回当前行。
        QString m_whyText;                 // m_whyText：原因原文（不含前缀），语言切换时重新拼前缀。
        QString m_adviceText;              // m_adviceText：建议原文（不含前缀）。
        VerdictLevel m_level = VerdictLevel::NotChecked; // m_level：当前说明对应的判定等级。
    };
}
