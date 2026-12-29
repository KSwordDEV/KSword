#pragma once

// ============================================================
// DetailActionFooter.h
// 作用：列表页统一的页内引导与“下一步”动作栏：
//      - 选中被标出的行时，上方显示“原因 / 建议”两行说明（具体到路径与证据）；
//      - 下方给出 3–5 个最常用的处置动作，最后一个“更多…”打开该对象完整的右键菜单。
// 约定：
// - 按钮只是页面既有动作的另一个入口，点击时调用页面原来的实现，确认框与身份校验照旧；
// - 没有选中对象时整栏禁用并显示提示；
// - 外观复用共享按钮主题与统一工具行几何，不另写样式。
// ============================================================

#include "VerdictPresentation.h"

#include <QIcon>
#include <QString>
#include <QVector>
#include <QWidget>

#include <functional>

class QHBoxLayout;
class QLabel;
class QPushButton;

namespace ks::ui
{
    // DetailFooterAction：一个“下一步”动作。
    struct DetailFooterAction
    {
        QString text;                   // text：已翻译的按钮文字（动词短语）。
        QString toolTip;                // toolTip：已翻译的悬停说明（做什么 + 后果）。
        QIcon icon;                     // icon：按钮图标，可为空。
        bool danger = false;            // danger：危险动作（结束进程、删除等）用危险色。
        std::function<void()> trigger;  // trigger：点击时调用页面原有实现。
    };

    class DetailActionFooter final : public QWidget
    {
    public:
        explicit DetailActionFooter(QWidget* parent = nullptr);

        // setActions 作用：设置动作列表（顺序即显示顺序）；已有按钮会被替换。
        void setActions(const QVector<DetailFooterAction>& actions);

        // setMoreHandler 作用：设置“更多…”的回调；入参是按钮左下角的全局坐标，供弹出菜单定位。
        void setMoreHandler(std::function<void(const QPoint& globalPos)> handler);

        // setTargetText 作用：显示当前对象名称（已翻译或原始数据）；为空表示没有选中对象，整栏禁用。
        void setTargetText(const QString& text);

        // setGuidance 作用：设置页内说明；why 为空时隐藏说明区（正常对象不显示说明）。
        // - 入参 level：判定等级，决定“原因”行的颜色（高危红、可疑橙，其余正文色）；
        // - 入参 why：为什么被标出，已翻译，可含换行（例如另起一行写位置）；
        // - 入参 advice：建议怎么处理，已翻译，可为空。
        void setGuidance(VerdictLevel level, const QString& why, const QString& advice);

        // retranslate 作用：语言切换后刷新“下一步”“更多…”等固定文字。
        void retranslate();

    private:
        QHBoxLayout* m_layout = nullptr;      // m_layout：动作栏布局。
        QWidget* m_guidance = nullptr;        // m_guidance：说明区（原因 + 建议），没有说明时隐藏。
        QLabel* m_whyLabel = nullptr;         // m_whyLabel：“原因：…”。
        QLabel* m_adviceLabel = nullptr;      // m_adviceLabel：“建议：…”。
        QString m_whyText;                    // m_whyText：原因原文（语言切换时重新拼前缀）。
        QString m_adviceText;                 // m_adviceText：建议原文。
        VerdictLevel m_guidanceLevel = VerdictLevel::NotChecked; // m_guidanceLevel：说明对应的判定等级。
        QLabel* m_titleLabel = nullptr;       // m_titleLabel：“下一步”标签。
        QLabel* m_targetLabel = nullptr;      // m_targetLabel：当前对象名称或“未选中”提示。
        QPushButton* m_moreButton = nullptr;  // m_moreButton：“更多…”。
        QVector<QPushButton*> m_actionButtons; // m_actionButtons：动作按钮。
        std::function<void(const QPoint&)> m_moreHandler; // m_moreHandler：“更多…”回调。
        bool m_hasTarget = false;             // m_hasTarget：是否有选中对象。
    };
}
