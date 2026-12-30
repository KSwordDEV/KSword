#pragma once

#include <QString>

class QWidget;

namespace ks::ui
{
    // 为不可逆操作显示统一确认框。仅当用户确认并勾选“不再弹出”时持久保存跳过设置。
    bool confirmDestructiveAction(
        QWidget* parent,
        const QString& suppressionKey,
        const QString& actionTitle,
        const QString& targetDescription,
        const QString& riskDescription = QString());

    // DestructiveConfirmRequest：不可逆操作确认框的全部文字与选项（无记忆版确认框使用）。
    // 调用方式：填好字段后传给下面的 confirmDestructiveAction 重载；所有文字由调用方翻译好再传入。
    struct DestructiveConfirmRequest
    {
        QString windowTitle;        // windowTitle：窗口标题；空字符串时用“确认高风险操作”。
        QString headline;           // headline：第一行结论；空字符串时用“即将执行“%1”。”（%1 为 actionTitle）。
        QString actionTitle;        // actionTitle：确认按钮文字，写动作本身（如“删除 3 项”）；空字符串时用“继续”。
        QString targetDescription;  // targetDescription：目标清单（名称、位置、动作），可多行。
        QString riskDescription;    // riskDescription：后果与能否撤销。
        QString detailedText;       // detailedText：可选，完整清单，放进“显示详细信息”。
    };

    // confirmDestructiveAction（无记忆版）作用：显示统一样式的确认框，不提供“不再弹出”，不读写任何设置。
    // 调用方式：if (!ks::ui::confirmDestructiveAction(this, request)) return;
    // 传入：parent 为父窗口；request 为文字与清单。
    // 传出：用户点了确认按钮返回 true；取消、Esc、关窗都返回 false。默认按钮与 Esc 都落在“取消”。
    bool confirmDestructiveAction(QWidget* parent, const DestructiveConfirmRequest& request);
}
