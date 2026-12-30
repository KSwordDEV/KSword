#include "DestructiveActionConfirmation.h"

#include "../Internationalization/LanguageManager.h"

#include <QCheckBox>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>

namespace
{
    QString confirmationSettingKey(const QString& suppressionKey)
    {
        return QStringLiteral("Safety/DestructiveActionConfirmations/%1/Disabled")
            .arg(suppressionKey);
    }
}

bool ks::ui::confirmDestructiveAction(
    QWidget* const parent,
    const QString& suppressionKey,
    const QString& actionTitle,
    const QString& targetDescription,
    const QString& riskDescription)
{
    QSettings settings;
    const QString settingKey = confirmationSettingKey(suppressionKey);
    if (!suppressionKey.isEmpty() && settings.value(settingKey, false).toBool())
    {
        return true;
    }

    QMessageBox dialog(parent);
    dialog.setIcon(QMessageBox::Warning);
    dialog.setWindowTitle(ks::i18n::sourceText(QStringLiteral("确认高风险操作")));
    dialog.setText(
        ks::i18n::sourceText(QStringLiteral("即将执行“%1”。"))
            .arg(actionTitle));

    const QString effectiveRiskDescription = riskDescription.isEmpty()
        ? ks::i18n::sourceText(QStringLiteral(
            "此操作可能导致未保存的数据丢失、目标程序异常或系统不稳定。请确认目标无误后再继续。"))
        : riskDescription;
    dialog.setInformativeText(
        ks::i18n::sourceText(QStringLiteral("目标：%1\n\n%2"))
            .arg(targetDescription, effectiveRiskDescription));
    // 确认按钮直接写动作名（如“结束进程”），不用笼统的“是”。
    // confirmButtonText：调用方传入的动作标题已经过翻译，为空时退回“继续”。
    const QString trimmedActionTitle = actionTitle.trimmed();
    const QString confirmButtonText = trimmedActionTitle.isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("继续"))
        : trimmedActionTitle;

    // confirmButton：执行动作的按钮；cancelButton：放弃本次操作的按钮。
    // 默认按钮和 Esc 都落在“取消”上，误按回车不会执行高风险动作。
    QPushButton* const confirmButton = dialog.addButton(
        confirmButtonText,
        QMessageBox::AcceptRole);
    QPushButton* const cancelButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("取消")),
        QMessageBox::RejectRole);
    dialog.setDefaultButton(cancelButton);
    dialog.setEscapeButton(cancelButton);

    auto* const suppressCheckBox = new QCheckBox(
        ks::i18n::sourceText(QStringLiteral("不再弹出此类操作的确认提示")),
        &dialog);
    dialog.setCheckBox(suppressCheckBox);

    // 只有用户点了动作按钮才算确认；关闭窗口、按 Esc、点“取消”都视为放弃。
    dialog.exec();
    const bool confirmed = dialog.clickedButton() == confirmButton;
    if (confirmed && !suppressionKey.isEmpty() && suppressCheckBox->isChecked())
    {
        settings.setValue(settingKey, true);
    }
    return confirmed;
}

// confirmDestructiveAction（无记忆版）作用：显示统一样式的确认框；不创建“不再弹出”复选框，不构造 QSettings。
// 调用方式：if (!ks::ui::confirmDestructiveAction(this, request)) return;
// 传入：parent 为父窗口；request 为已翻译的标题、结论、按钮文字、目标、风险与可选完整清单。
// 传出：点确认按钮返回 true；取消、Esc、关窗返回 false。
bool ks::ui::confirmDestructiveAction(
    QWidget* const parent,
    const DestructiveConfirmRequest& request)
{
    // dialog：确认框本体，外观由全局主题器统一套用。
    QMessageBox dialog(parent);
    dialog.setIcon(QMessageBox::Warning);

    // trimmedActionTitle：确认按钮与默认结论共用的动作文字。
    const QString trimmedActionTitle = request.actionTitle.trimmed();

    // 标题与结论：调用方没给时沿用旧确认框的写法。
    dialog.setWindowTitle(request.windowTitle.trimmed().isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("确认高风险操作"))
        : request.windowTitle);
    dialog.setText(request.headline.trimmed().isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("即将执行“%1”。")).arg(trimmedActionTitle)
        : request.headline);

    // informativeText：目标在前、风险在后，中间空一行；任一段为空时只放另一段。
    QString informativeText;
    if (!request.targetDescription.trimmed().isEmpty())
    {
        informativeText = request.targetDescription;
    }
    if (!request.riskDescription.trimmed().isEmpty())
    {
        if (!informativeText.isEmpty())
        {
            informativeText += QStringLiteral("\n\n");
        }
        informativeText += request.riskDescription;
    }
    if (!informativeText.isEmpty())
    {
        dialog.setInformativeText(informativeText);
    }

    // 完整清单放进“显示详细信息”，正文只列前几项。
    if (!request.detailedText.trimmed().isEmpty())
    {
        dialog.setDetailedText(request.detailedText);
    }

    // confirmButton：执行动作的按钮，写动作本身；cancelButton：放弃本次操作。
    // 默认按钮和 Esc 都落在“取消”上，误按回车不会执行不可逆动作。
    const QString confirmButtonText = trimmedActionTitle.isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("继续"))
        : trimmedActionTitle;
    QPushButton* const confirmButton = dialog.addButton(
        confirmButtonText,
        QMessageBox::AcceptRole);
    QPushButton* const cancelButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("取消")),
        QMessageBox::RejectRole);
    dialog.setDefaultButton(cancelButton);
    dialog.setEscapeButton(cancelButton);

    // 只有点了确认按钮才算确认。
    dialog.exec();
    return dialog.clickedButton() == confirmButton;
}
