#include "SettingsDock.h"
#include "./SettingsDock.Layout.h"
#include "./BugcheckDiagnosticsActions.h"
#include "../UI/FlowLayout.h"
#include "../UI/ToolbarMetrics.h"

#include "../Framework.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"

#include <QCoreApplication>
#include <QComboBox>
#include <QGroupBox>
#include <QLabel>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QTabWidget>
#include <QThreadPool>
#include <QTimer>
#include <QVBoxLayout>

// 状态文字、安装结果文字、自动安装保存与后台请求都在 BugcheckDiagnosticsActions 中实现，
// 杂项“蓝屏诊断”说明页调用同一组函数；本文件只负责设置页控件与页内状态。
namespace bugcheck_actions = ks::settings::bugcheck;

void SettingsDock::initializeBugcheckDiagnosticsControls(
    QVBoxLayout* const featuresRootLayout)
{
    if (featuresRootLayout == nullptr)
    {
        return;
    }

    // 此分组早于整页配置载入；先取模式字段，确保初始选项不会回落到构造默认值。
    m_currentAppearanceSettings.bugcheckDiagnosticsRenderMode =
        ks::settings::loadAppearanceSettings().bugcheckDiagnosticsRenderMode;
    // 功能独立分组只承载配置与明确安装动作，不与危险 Guard 的一次性 Hook 混在一起。
    ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();
    QGroupBox* const bugcheckGroupBox = new QGroupBox(
        QStringLiteral("蓝屏诊断"),
        m_featuresTab);
    // 记录分组，供 showBugcheckDiagnosticsSettings() 从杂项说明页跳转时滚动定位。
    m_bugcheckDiagnosticsSection = bugcheckGroupBox;
    languageManager.bindText(
        bugcheckGroupBox,
        QStringLiteral("settings.features.bugcheck.group"),
        QStringLiteral("蓝屏诊断"));
    QVBoxLayout* const bugcheckLayout = new QVBoxLayout(bugcheckGroupBox);
    bugcheckLayout->setSpacing(8);

    QLabel* const hintLabel = new QLabel(
        QStringLiteral("仅在自动安装已配置或明确点击“本次安装”后，R0 才会扫描 BGP 私有函数、准备蓝屏绘制资源并注册转储回调。此操作曾在不兼容系统上造成异常，安装失败时会保留 Windows 原生蓝屏和转储路径。"),
        bugcheckGroupBox);
    hintLabel->setWordWrap(true);
    languageManager.bindText(
        hintLabel,
        QStringLiteral("settings.features.bugcheck.hint"),
        QStringLiteral("仅在自动安装已配置或明确点击“本次安装”后，R0 才会扫描 BGP 私有函数、准备蓝屏绘制资源并注册转储回调。此操作曾在不兼容系统上造成异常，安装失败时会保留 Windows 原生蓝屏和转储路径。"));
    bugcheckLayout->addWidget(hintLabel);

    // immediateNoteLabel：说明本分区的选择与按钮立即执行，底部“应用 / 取消”管不到这里，
    // 避免用户以为点“取消”能撤销安装或模式切换。
    QLabel* const immediateNoteLabel = new QLabel(
        ks::i18n::sourceText(QStringLiteral("本分区的选择和按钮立即执行，不受底部“应用 / 取消”影响。")),
        bugcheckGroupBox);
    immediateNoteLabel->setWordWrap(true);
    bugcheckLayout->addWidget(immediateNoteLabel);

    // 模式项的业务值直接使用共享协议；翻译只改变可见文字，不改变模式值。
    QLabel* const renderModeLabel = new QLabel(bugcheckGroupBox); // 模式控件的可访问标签。
    languageManager.bindText(
        renderModeLabel,
        QStringLiteral("settings.features.bugcheck.render_mode"),
        QStringLiteral("蓝屏渲染模式"));

    m_bugcheckDiagnosticsRenderModeCombo = new QComboBox(bugcheckGroupBox);
    renderModeLabel->setBuddy(m_bugcheckDiagnosticsRenderModeCombo);
    m_bugcheckDiagnosticsRenderModeCombo->addItem(
        QStringLiteral("诊断面板（默认）"),
        static_cast<int>(KSWORD_ARK_BUGCHECK_RENDER_MODE_DIAGNOSTIC));
    m_bugcheckDiagnosticsRenderModeCombo->addItem(
        QStringLiteral("Linux 风格（诊断二维码）"),
        static_cast<int>(KSWORD_ARK_BUGCHECK_RENDER_MODE_LINUX_QR));
    languageManager.bindComboBoxItem(
        m_bugcheckDiagnosticsRenderModeCombo,
        0,
        QStringLiteral("settings.features.bugcheck.render_mode.diagnostic"),
        QStringLiteral("诊断面板（默认）"));
    languageManager.bindComboBoxItem(
        m_bugcheckDiagnosticsRenderModeCombo,
        1,
        QStringLiteral("settings.features.bugcheck.render_mode.linux_qr"),
        QStringLiteral("Linux 风格（诊断二维码）"));
    languageManager.bindToolTip(
        m_bugcheckDiagnosticsRenderModeCombo,
        QStringLiteral("settings.features.bugcheck.render_mode.tooltip"),
        QStringLiteral("选择后立即保存。已安装的诊断会切换模式；尚未安装时在下次安装生效。Linux 风格将已采集诊断信息写入中央二维码。"));
    auto* modeForm = ks::settings::ui::Form(bugcheckLayout);
    modeForm->addRow(renderModeLabel, m_bugcheckDiagnosticsRenderModeCombo);
    ks::ui::NormalizeToolbarControl(m_bugcheckDiagnosticsRenderModeCombo);
    // activated 只响应用户操作，载入配置或切换语言不会误写磁盘/访问驱动。
    connect(
        m_bugcheckDiagnosticsRenderModeCombo,
        QOverload<int>::of(&QComboBox::activated),
        this,
        [this](const int selectedIndex)
        {
            setBugcheckDiagnosticsRenderMode(
                m_bugcheckDiagnosticsRenderModeCombo->itemData(selectedIndex).toInt());
        });

    m_bugcheckDiagnosticsStatusLabel = new QLabel(bugcheckGroupBox);
    m_bugcheckDiagnosticsStatusLabel->setWordWrap(true);
    bugcheckLayout->addWidget(m_bugcheckDiagnosticsStatusLabel);

    // 三个动作保留明确文字和即时语义，同排排列，窄窗口自动换行。
    auto* actions = new QWidget(bugcheckGroupBox);
    auto* actionFlow = new ks::ui::FlowLayout(actions, 0, 8, 8);
    bugcheckLayout->addWidget(actions);
    // 三个文字按钮表达的是不同持久化与生命周期语义，图标不足以避免误解。
    m_enableBugcheckDiagnosticsAutoInstallButton = new QPushButton(
        QStringLiteral("驱动安装时自动安装蓝屏诊断"),
        bugcheckGroupBox);
    languageManager.bindText(
        m_enableBugcheckDiagnosticsAutoInstallButton,
        QStringLiteral("settings.features.bugcheck.auto_install"),
        QStringLiteral("驱动安装时自动安装蓝屏诊断"));
    m_enableBugcheckDiagnosticsAutoInstallButton->setToolTip(
        QStringLiteral("写入配置文件。之后每次 R0 驱动成功启动，程序都会发送蓝屏诊断安装 IOCTL。"));
    languageManager.bindToolTip(
        m_enableBugcheckDiagnosticsAutoInstallButton,
        QStringLiteral("settings.features.bugcheck.auto_install.tooltip"),
        QStringLiteral("写入配置文件。之后每次 R0 驱动成功启动，程序都会发送蓝屏诊断安装 IOCTL。"));
    actionFlow->addWidget(m_enableBugcheckDiagnosticsAutoInstallButton);
    ks::ui::NormalizeToolbarControl(m_enableBugcheckDiagnosticsAutoInstallButton);

    m_disableBugcheckDiagnosticsAutoInstallButton = new QPushButton(
        QStringLiteral("取消自动安装"),
        bugcheckGroupBox);
    languageManager.bindText(
        m_disableBugcheckDiagnosticsAutoInstallButton,
        QStringLiteral("settings.features.bugcheck.cancel_auto_install"),
        QStringLiteral("取消自动安装"));
    m_disableBugcheckDiagnosticsAutoInstallButton->setToolTip(
        QStringLiteral("移除配置文件中的自动安装项。不影响当前已经安装的诊断，当前诊断会在驱动卸载或重启后失效。"));
    languageManager.bindToolTip(
        m_disableBugcheckDiagnosticsAutoInstallButton,
        QStringLiteral("settings.features.bugcheck.cancel_auto_install.tooltip"),
        QStringLiteral("移除配置文件中的自动安装项。不影响当前已经安装的诊断，当前诊断会在驱动卸载或重启后失效。"));
    actionFlow->addWidget(m_disableBugcheckDiagnosticsAutoInstallButton);
    ks::ui::NormalizeToolbarControl(m_disableBugcheckDiagnosticsAutoInstallButton);

    m_installBugcheckDiagnosticsForSessionButton = new QPushButton(
        QStringLiteral("本次安装"),
        bugcheckGroupBox);
    // 逐页引导目标：本次安装蓝屏诊断按钮。
    m_installBugcheckDiagnosticsForSessionButton->setProperty("ks_tour_target", QStringLiteral("ks_settings_bugcheck_install"));
    languageManager.bindText(
        m_installBugcheckDiagnosticsForSessionButton,
        QStringLiteral("settings.features.bugcheck.install_session"),
        QStringLiteral("本次安装"));
    m_installBugcheckDiagnosticsForSessionButton->setToolTip(
        QStringLiteral("立即向当前 R0 驱动发送安装 IOCTL。驱动卸载或系统重启后失效，不改写自动安装配置。"));
    languageManager.bindToolTip(
        m_installBugcheckDiagnosticsForSessionButton,
        QStringLiteral("settings.features.bugcheck.install_session.tooltip"),
        QStringLiteral("立即向当前 R0 驱动发送安装 IOCTL。驱动卸载或系统重启后失效，不改写自动安装配置。"));
    actionFlow->addWidget(m_installBugcheckDiagnosticsForSessionButton);
    ks::ui::NormalizeToolbarControl(m_installBugcheckDiagnosticsForSessionButton);

    ks::settings::ui::Section(bugcheckGroupBox);
    featuresRootLayout->addWidget(bugcheckGroupBox);
    connect(
        m_enableBugcheckDiagnosticsAutoInstallButton,
        &QPushButton::clicked,
        this,
        [this]()
        {
            setBugcheckDiagnosticsAutoInstall(true);
        });
    connect(
        m_disableBugcheckDiagnosticsAutoInstallButton,
        &QPushButton::clicked,
        this,
        [this]()
        {
            setBugcheckDiagnosticsAutoInstall(false);
        });
    connect(
        m_installBugcheckDiagnosticsForSessionButton,
        &QPushButton::clicked,
        this,
        [this]()
        {
            installBugcheckDiagnosticsForCurrentSession();
        });
    refreshBugcheckDiagnosticsStatusText();
}

void SettingsDock::showBugcheckDiagnosticsSettings()
{
    if (m_tabWidget == nullptr || m_featuresTab == nullptr)
    {
        return;
    }

    // “功能”页经 ScrollPage 包装后本身就是滚动区；先切页签再把分组滚入可见范围。
    m_tabWidget->setCurrentWidget(m_featuresTab);
    // featuresScroll / section：用 QPointer 守护，窗口在排队期间关闭时直接放弃滚动。
    const QPointer<QScrollArea> featuresScroll(qobject_cast<QScrollArea*>(m_featuresTab));
    const QPointer<QWidget> section(m_bugcheckDiagnosticsSection);
    if (featuresScroll == nullptr || section == nullptr)
    {
        return;
    }
    // 首次切到该页时布局请求尚未处理；排到下一轮事件再计算分组位置并滚动。
    QTimer::singleShot(0, featuresScroll, [featuresScroll, section]()
        {
            if (featuresScroll == nullptr || section == nullptr)
            {
                return;
            }
            QWidget* const content = featuresScroll->widget();
            if (content != nullptr && content->layout() != nullptr)
            {
                content->layout()->activate();
            }
            featuresScroll->ensureWidgetVisible(section, 0, 16);
        });
}

void SettingsDock::refreshBugcheckDiagnosticsStatusText()
{
    if (m_bugcheckDiagnosticsRenderModeCombo != nullptr)
    {
        const int modeIndex = m_bugcheckDiagnosticsRenderModeCombo->findData(
            m_currentAppearanceSettings.bugcheckDiagnosticsRenderMode); // 恢复持久化选择。
        m_bugcheckDiagnosticsRenderModeCombo->setCurrentIndex(modeIndex >= 0 ? modeIndex : 0);
    }
    if (m_bugcheckDiagnosticsStatusLabel == nullptr || m_bugcheckDiagnosticsInstallBusy)
    {
        return;
    }

    // 标签默认只反映持久化选项，手动安装完成的会话态由异步回调写入更具体的结果。
    m_bugcheckDiagnosticsStatusLabel->setText(
        bugcheck_actions::statusText(
            m_currentAppearanceSettings.bugcheckDiagnosticsAutoInstallEnabled,
            false));
}

void SettingsDock::setBugcheckDiagnosticsAutoInstall(const bool enabled)
{
    if (m_bugcheckDiagnosticsInstallBusy)
    {
        return;
    }

    // 与杂项说明页共用同一保存实现：只改自动安装字段，不提交外观页中尚未点击“应用”的内容。
    QString saveErrorText; // saveErrorText：保存失败原因，显示在状态文字里。
    if (!bugcheck_actions::saveAutoInstall(enabled, &saveErrorText))
    {
        if (m_bugcheckDiagnosticsStatusLabel != nullptr)
        {
            m_bugcheckDiagnosticsStatusLabel->setText(
                ks::i18n::text(
                    QStringLiteral("settings.features.bugcheck.status.save_failed"),
                    QStringLiteral("蓝屏诊断自动安装配置保存失败：%1。"))
                .arg(saveErrorText));
        }
        return;
    }

    // 内存快照同步后再发信号，使 MainWindow 在当前会话立即更新诊断页入口可见性。
    m_currentAppearanceSettings.bugcheckDiagnosticsAutoInstallEnabled = enabled;
    refreshBugcheckDiagnosticsStatusText();
    emit bugcheckDiagnosticsAutoInstallChanged(enabled);
}

void SettingsDock::setBugcheckDiagnosticsRenderMode(const int renderMode)
{
    if (m_bugcheckDiagnosticsInstallBusy ||
        (renderMode != static_cast<int>(KSWORD_ARK_BUGCHECK_RENDER_MODE_DIAGNOSTIC) &&
         renderMode != static_cast<int>(KSWORD_ARK_BUGCHECK_RENDER_MODE_LINUX_QR)))
    {
        return;
    }

    // 只改最新磁盘快照中的模式字段，不提交外观页尚未应用的选项。
    ks::settings::AppearanceSettings savedSettings = ks::settings::loadAppearanceSettings();
    savedSettings.bugcheckDiagnosticsRenderMode = renderMode;
    QString saveErrorText; // 保存失败说明回投状态标签，保留原模式选择。
    if (!ks::settings::saveAppearanceSettings(savedSettings, &saveErrorText))
    {
        refreshBugcheckDiagnosticsStatusText();
        m_bugcheckDiagnosticsStatusLabel->setText(
            ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_save_failed"),
                QStringLiteral("蓝屏渲染模式保存失败：%1。"))
                .arg(saveErrorText));
        return;
    }

    // 保存成功同步当前页及主窗口快照，下次驱动启动始终使用同一模式。
    m_currentAppearanceSettings.bugcheckDiagnosticsRenderMode = renderMode;
    emit bugcheckDiagnosticsRenderModeChanged(renderMode);
    if (!ks::ui::isCurrentProcessElevated())
    {
        m_bugcheckDiagnosticsStatusLabel->setText(
            ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_saved"),
                QStringLiteral("渲染模式已保存，将在下次安装蓝屏诊断时使用。")));
        return;
    }
    configureBugcheckDiagnosticsForCurrentSession(
        KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_SET_RENDER_MODE);
}

void SettingsDock::installBugcheckDiagnosticsForCurrentSession()
{
    configureBugcheckDiagnosticsForCurrentSession(
        KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_INSTALL);
}

void SettingsDock::configureBugcheckDiagnosticsForCurrentSession(const unsigned long action)
{
    if (m_bugcheckDiagnosticsInstallBusy)
    {
        return;
    }
    // 杂项说明页可能已发出一次请求：提示稍候，不重复发送，也不进入忙碌态。
    if (bugcheck_actions::isRequestInFlight())
    {
        if (m_bugcheckDiagnosticsStatusLabel != nullptr)
        {
            m_bugcheckDiagnosticsStatusLabel->setText(bugcheck_actions::busyText());
        }
        return;
    }
    if (!bugcheck_actions::ensureElevatedForInstall(this))
    {
        return;
    }

    // 仅安装动作请求显示诊断入口；模式切换不会隐式安装回调或扫描 BGP。
    if (action == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_INSTALL)
    {
        emit bugcheckDiagnosticsInstallationStarted();
    }
    setBugcheckDiagnosticsControlsBusy(true);
    if (action == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_SET_RENDER_MODE)
    {
        m_bugcheckDiagnosticsStatusLabel->setText(
            ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_updating"),
                QStringLiteral("正在更新蓝屏渲染模式。")));
    }
    const unsigned long renderMode = static_cast<unsigned long>(
        m_currentAppearanceSettings.bugcheckDiagnosticsRenderMode); // 捕获本次操作的模式值。
    const QPointer<SettingsDock> guardedSettingsDock(this); // 异步回投避免访问已关闭的设置页。

    // 后台请求、结果回投与安装日志由共用实现负责；这里只处理设置页自身的状态文字和信号。
    const bool started = bugcheck_actions::startConfigureRequest(
        this,
        action,
        renderMode,
        [guardedSettingsDock, action, renderMode](const ksword::ark::BugcheckDiagnosticsResult& result)
        {
            if (guardedSettingsDock == nullptr)
            {
                return;
            }

            guardedSettingsDock->setBugcheckDiagnosticsControlsBusy(false);
            // 切换结果区分“已保存”与“当前驱动已应用”，不把离线配置称为成功切换。
            if (action == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_SET_RENDER_MODE)
            {
                guardedSettingsDock->m_bugcheckDiagnosticsStatusLabel->setText(
                    bugcheck_actions::renderModeResultText(result, renderMode));
                return;
            }
            if (guardedSettingsDock->m_bugcheckDiagnosticsStatusLabel != nullptr)
            {
                guardedSettingsDock->m_bugcheckDiagnosticsStatusLabel->setText(
                    bugcheck_actions::installResultText(result));
            }
            if (bugcheck_actions::installSucceeded(result))
            {
                emit guardedSettingsDock->bugcheckDiagnosticsInstalledForSession();
            }
        });

    // 极少数情况下另一页面刚好在同一时刻发出请求：撤销忙碌态并提示稍候。
    if (!started)
    {
        setBugcheckDiagnosticsControlsBusy(false);
        if (m_bugcheckDiagnosticsStatusLabel != nullptr)
        {
            m_bugcheckDiagnosticsStatusLabel->setText(bugcheck_actions::busyText());
        }
    }
}

void SettingsDock::setBugcheckDiagnosticsControlsBusy(const bool busy)
{
    m_bugcheckDiagnosticsInstallBusy = busy;
    if (m_bugcheckDiagnosticsRenderModeCombo != nullptr)
    {
        m_bugcheckDiagnosticsRenderModeCombo->setEnabled(!busy);
    }
    if (m_enableBugcheckDiagnosticsAutoInstallButton != nullptr)
    {
        m_enableBugcheckDiagnosticsAutoInstallButton->setEnabled(!busy);
    }
    if (m_disableBugcheckDiagnosticsAutoInstallButton != nullptr)
    {
        m_disableBugcheckDiagnosticsAutoInstallButton->setEnabled(!busy);
    }
    if (m_installBugcheckDiagnosticsForSessionButton != nullptr)
    {
        m_installBugcheckDiagnosticsForSessionButton->setEnabled(!busy);
    }
    if (m_bugcheckDiagnosticsStatusLabel != nullptr && busy)
    {
        m_bugcheckDiagnosticsStatusLabel->setText(
            bugcheck_actions::statusText(
                m_currentAppearanceSettings.bugcheckDiagnosticsAutoInstallEnabled,
                true));
    }

    // 页内进度行（首次忙碌时插在状态文字下方）：单次驱动配置请求已发出就无法撤回，
    // 只显示忙碌滑块与用时，不提供取消；结果回到界面线程解除忙碌时结束。
    // progressKey：本分区进度行的登记名（小写下划线，不进入翻译审计）。
    const QString progressKey = QStringLiteral("settings_bugcheck_progress");
    ks::ui::InlineProgressStrip* const progressStrip = busy
        ? ks::ui::InsertInlineProgressStripAfter(this, progressKey, m_bugcheckDiagnosticsStatusLabel)
        : ks::ui::FindInlineProgressStrip(this, progressKey);
    if (progressStrip != nullptr)
    {
        if (busy)
        {
            progressStrip->start(QStringLiteral("正在配置蓝屏诊断"), 0);
        }
        else
        {
            progressStrip->finish();
        }
    }
}
