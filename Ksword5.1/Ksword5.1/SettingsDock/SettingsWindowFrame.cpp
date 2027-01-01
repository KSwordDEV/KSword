#include "SettingsWindowFrame.h"

// ============================================================
// SettingsWindowFrame.cpp
// 作用：实现设置窗口的关闭确认、底栏三个按钮与按页 id 切换。
// 说明：
// - 未应用改动的状态只来自 SettingsDock::pendingChangesChanged 信号，不另行比较配置；
// - 保存是否成功按“应用后改动标记是否清除”判断，与设置页“打开开机自启设置”的既有判断一致；
// - 确认框使用全局已主题化的 QMessageBox（与设置页其它确认框同一做法），保存失败说明用共享 OpenThemedTextMessage。
// ============================================================

#include "SettingsDock.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ToolbarMetrics.h"

#include <QAbstractButton>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTabWidget>
#include <QVariant>

namespace ks::settings
{
    namespace
    {
        // PendingCloseChoice 作用：关闭设置窗口时，用户对未应用改动的处理方式。
        enum class PendingCloseChoice
        {
            ApplyThenClose,   // 先应用改动，成功后关闭。
            DiscardThenClose, // 放弃改动，直接关闭。
            KeepEditing       // 留在设置窗口继续修改。
        };

        // askPendingCloseChoice 作用：询问用户如何处理未应用的改动，阻塞到用户做出选择。
        // 入参 owner：确认框父窗口（设置窗口）。返回：用户选择；直接关闭确认框视为继续编辑。
        PendingCloseChoice askPendingCloseChoice(QWidget* const owner)
        {
            // pendingBox：确认框，外观由全局消息框主题统一处理。
            QMessageBox pendingBox(owner);
            pendingBox.setIcon(QMessageBox::Warning);
            pendingBox.setWindowTitle(ks::i18n::sourceText(QStringLiteral("设置还未应用")));
            pendingBox.setText(ks::i18n::sourceText(
                QStringLiteral("设置里还有未应用的改动。直接关闭会丢掉这些改动，无法找回。")));

            // applyButton：保存改动后关闭；作为主动作。
            QPushButton* const applyButton = pendingBox.addButton(
                ks::i18n::text(QStringLiteral("settings.apply"), QStringLiteral("应用")),
                QMessageBox::AcceptRole);
            applyButton->setToolTip(ks::i18n::sourceText(QStringLiteral("保存改动后关闭设置窗口")));

            // discardButton：放弃改动后关闭；改动无法找回，使用破坏性角色。
            QPushButton* const discardButton = pendingBox.addButton(
                ks::i18n::sourceText(QStringLiteral("放弃")),
                QMessageBox::DestructiveRole);
            discardButton->setToolTip(ks::i18n::sourceText(QStringLiteral("不保存改动，直接关闭设置窗口")));

            // keepEditingButton：留在设置窗口；同时是默认按钮和 Esc 按钮，误按回车不会丢改动。
            QPushButton* const keepEditingButton = pendingBox.addButton(
                ks::i18n::sourceText(QStringLiteral("继续编辑")),
                QMessageBox::RejectRole);
            keepEditingButton->setToolTip(ks::i18n::sourceText(QStringLiteral("回到设置窗口继续修改")));
            pendingBox.setDefaultButton(keepEditingButton);
            pendingBox.setEscapeButton(keepEditingButton);
            pendingBox.exec();

            // clickedButton：用户实际点击的按钮；直接关闭确认框时为继续编辑按钮或空。
            const QAbstractButton* const clickedButton = pendingBox.clickedButton();
            if (clickedButton == applyButton)
            {
                return PendingCloseChoice::ApplyThenClose;
            }
            if (clickedButton == discardButton)
            {
                return PendingCloseChoice::DiscardThenClose;
            }
            return PendingCloseChoice::KeepEditing;
        }

        // refreshPendingHint 作用：按是否有未应用改动显示或隐藏底栏左侧的提示文字。
        // 入参 hintLabel：底栏提示标签；hasPendingChanges：是否有未应用改动。
        void refreshPendingHint(QLabel* const hintLabel, const bool hasPendingChanges)
        {
            if (hintLabel == nullptr)
            {
                return;
            }
            hintLabel->setText(hasPendingChanges
                ? ks::i18n::sourceText(QStringLiteral("有改动尚未应用"))
                : QString());
            hintLabel->setVisible(hasPendingChanges);
        }
    }

    SettingsWindowDialog::SettingsWindowDialog(QWidget* const parent)
        : QDialog(parent)
    {
        // 对象名便于查找当前打开的设置窗口；不进入翻译审计。
        setObjectName(QStringLiteral("ksword_settings_dialog"));
    }

    void SettingsWindowDialog::attachPanel(SettingsDock* const panel)
    {
        if (panel == nullptr)
        {
            return;
        }
        m_panel = panel;

        // 面板在保存成功、加载配置和任意控件变化时都会发出该信号；这里只记录最新值。
        connect(panel, &SettingsDock::pendingChangesChanged, this, [this](const bool hasPendingChanges)
            {
                m_hasPendingChanges = hasPendingChanges;
            });
    }

    bool SettingsWindowDialog::hasPendingChanges() const
    {
        return m_hasPendingChanges;
    }

    bool SettingsWindowDialog::applyPendingChanges()
    {
        // 没有改动或面板已不存在：视为已保存。
        if (!m_hasPendingChanges || m_panel.isNull())
        {
            return true;
        }

        // 保存成功时面板会同步发出 pendingChangesChanged(false)；仍为 true 说明保存失败。
        m_panel->applySettings();
        if (!m_hasPendingChanges)
        {
            return true;
        }
        ks::ui::OpenThemedTextMessage(
            this,
            QMessageBox::Warning,
            ks::i18n::sourceText(QStringLiteral("设置保存失败")),
            ks::i18n::sourceText(QStringLiteral("设置没有保存成功，已留在设置窗口。查看日志了解原因后重试。")));
        return false;
    }

    void SettingsWindowDialog::applyAndClose()
    {
        // 保存失败时 applyPendingChanges 已说明原因，窗口保持打开。
        if (applyPendingChanges())
        {
            QDialog::accept();
        }
    }

    void SettingsWindowDialog::reject()
    {
        // 确认框已在显示：忽略重复的关闭请求（例如程序退出时逐个关闭窗口）。
        if (m_closePromptOpen)
        {
            return;
        }
        if (!m_hasPendingChanges)
        {
            QDialog::reject();
            return;
        }

        // 有未应用改动：先问清楚再关闭。
        m_closePromptOpen = true;
        const PendingCloseChoice choice = askPendingCloseChoice(this);
        m_closePromptOpen = false;
        switch (choice)
        {
        case PendingCloseChoice::ApplyThenClose:
            applyAndClose();
            return;
        case PendingCloseChoice::DiscardThenClose:
            QDialog::reject();
            return;
        case PendingCloseChoice::KeepEditing:
            return;
        }
    }

    QWidget* CreateSettingsWindowFooter(SettingsWindowDialog* const dialog, SettingsDock* const panel)
    {
        if (dialog == nullptr || panel == nullptr)
        {
            return nullptr;
        }

        // footer：固定操作栏，不放入滚动区域，保证三个按钮始终可见；用一条中性边界与内容分开。
        auto* const footer = new QWidget(dialog);
        footer->setFont(panel->font()); // 底部动作与设置正文共用阅读字号。
        auto* const actionLayout = new QHBoxLayout(footer);

        // pendingHintLabel：左侧未应用提示，有改动时显示，避免用户不知道还有改动没生效。
        auto* const pendingHintLabel = new QLabel(footer);
        ks::ui::ApplyStatusRole(pendingHintLabel, ks::ui::StatusRole::Info);
        pendingHintLabel->setVisible(false);
        actionLayout->addWidget(pendingHintLabel, 0);
        actionLayout->addStretch(1);

        // cancelButton：关闭窗口；有未应用改动时由 SettingsWindowDialog::reject 先询问。
        auto* const cancelButton = new QPushButton(QStringLiteral("取消"), footer);
        // applyButton：只保存改动，窗口保持打开；没有改动时禁用。
        auto* const applyButton = new QPushButton(QStringLiteral("应用"), footer);
        // okButton：保存改动后关闭；保存失败时留在窗口。
        auto* const okButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("确定")), footer);
        ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();
        languageManager.bindText(cancelButton, QStringLiteral("common.cancel"), QStringLiteral("取消"));
        languageManager.bindText(applyButton, QStringLiteral("settings.apply"), QStringLiteral("应用"));
        languageManager.bindToolTip(applyButton, QStringLiteral("settings.apply.tooltip"), QStringLiteral("应用当前设置改动"));
        cancelButton->setToolTip(ks::i18n::sourceText(QStringLiteral("关闭设置窗口；有未应用的改动时先询问")));
        okButton->setToolTip(ks::i18n::sourceText(QStringLiteral("应用改动并关闭设置窗口；保存失败时窗口保持打开")));

        // 三个按钮等宽起步，“确定”是主动作，用强调色；“应用”回到中性实底。
        cancelButton->setMinimumWidth(72);
        applyButton->setMinimumWidth(72);
        okButton->setMinimumWidth(72);
        applyButton->setEnabled(false);
        actionLayout->addWidget(cancelButton);
        actionLayout->addWidget(applyButton);
        actionLayout->addWidget(okButton);
        ks::ui::NormalizeToolbarRow(actionLayout);
        ks::ui::StyleSecondaryFooter(footer);
        ks::ui::ApplyFlatButtonTheme(okButton, ks::ui::FlatButtonTone::Accent);

        // 按钮动作：取消走对话框 reject（与标题栏关闭、Esc 同一路径），应用只保存，确定保存后关闭。
        QObject::connect(cancelButton, &QPushButton::clicked, dialog, &SettingsWindowDialog::reject);
        QObject::connect(applyButton, &QPushButton::clicked, dialog, [dialog]()
            {
                (void)dialog->applyPendingChanges();
            });
        QObject::connect(okButton, &QPushButton::clicked, dialog, &SettingsWindowDialog::applyAndClose);

        // 未应用改动的状态同时驱动“应用”可用态和左侧提示。
        QObject::connect(panel, &SettingsDock::pendingChangesChanged, applyButton, &QPushButton::setEnabled);
        QObject::connect(panel, &SettingsDock::pendingChangesChanged, pendingHintLabel,
            [pendingHintLabel](const bool hasPendingChanges)
            {
                refreshPendingHint(pendingHintLabel, hasPendingChanges);
            });
        return footer;
    }

    bool SelectSettingsPage(SettingsDock* const panel, const QString& pageId)
    {
        if (panel == nullptr || pageId.isEmpty())
        {
            return false;
        }

        // 各页的 ks_page_tour_id 属性在页面创建时登记在页签页上；设置页签控件目前是面板的直接子控件，
        // 这里按全部后代查找，布局以后再包一层也能找到；页内的输出页签没有该属性，不会误选。
        const QList<QTabWidget*> tabWidgets = panel->findChildren<QTabWidget*>();
        for (QTabWidget* const tabWidget : tabWidgets)
        {
            for (int pageIndex = 0; pageIndex < tabWidget->count(); ++pageIndex)
            {
                const QWidget* const page = tabWidget->widget(pageIndex);
                if (page != nullptr && page->property("ks_page_tour_id").toString() == pageId)
                {
                    tabWidget->setCurrentIndex(pageIndex);
                    return true;
                }
            }
        }
        return false;
    }
}
