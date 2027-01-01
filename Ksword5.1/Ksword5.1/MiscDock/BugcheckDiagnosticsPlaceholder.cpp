#include "BugcheckDiagnosticsPlaceholder.h"

// ============================================================
// BugcheckDiagnosticsPlaceholder.cpp
// 作用：实现杂项“蓝屏诊断”未安装说明页：说明、风险提示、当前状态、本次安装、自动安装与打开设置。
// 说明：
// - 页面结构沿用原说明页（共享页根 + 无描边内容面 + 分区标题），与“快捷键管理”导航页同构；
// - 安装、自动安装、结果文字都调用 SettingsDock/BugcheckDiagnosticsActions，与设置页完全同一实现；
// - 进度行用共享 InlineProgressStrip，插在状态行下方，不提供取消（驱动请求发出后无法撤回）。
// ============================================================

#include "../SettingsDock/AppearanceSettings.h"
#include "../SettingsDock/BugcheckDiagnosticsActions.h"

#include "../Framework.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"

#include <QIcon>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QVBoxLayout>

#include <utility>

namespace ks::misc
{
    namespace
    {
        // bugcheck_actions：蓝屏诊断共用实现的命名空间别名，缩短调用写法。
        namespace bugcheck_actions = ks::settings::bugcheck;

        // kProgressKey：本页进度行的登记名（小写下划线，不进入翻译审计）。
        const QString kProgressKey = QStringLiteral("misc_bugcheck_placeholder_progress");

        // statusRoleForInstalledState 作用：按查询结果选择状态行的颜色语义。
        ks::ui::StatusRole statusRoleForInstalledState(const bugcheck_actions::InstalledState state)
        {
            switch (state)
            {
            case bugcheck_actions::InstalledState::Installed:
                return ks::ui::StatusRole::Success;
            case bugcheck_actions::InstalledState::Installing:
                return ks::ui::StatusRole::Info;
            case bugcheck_actions::InstalledState::NotElevated:
                return ks::ui::StatusRole::Warning;
            case bugcheck_actions::InstalledState::DriverUnavailable:
            case bugcheck_actions::InstalledState::NotInstalled:
                return ks::ui::StatusRole::Idle;
            case bugcheck_actions::InstalledState::Unsupported:
            case bugcheck_actions::InstalledState::QueryFailed:
                break;
            }
            return ks::ui::StatusRole::Error;
        }

        // persistedRenderMode 作用：读取已保存的蓝屏渲染模式；值不认识时退回默认诊断面板。
        unsigned long persistedRenderMode()
        {
            const int savedMode = ks::settings::loadAppearanceSettings().bugcheckDiagnosticsRenderMode;
            if (savedMode == static_cast<int>(KSWORD_ARK_BUGCHECK_RENDER_MODE_LINUX_QR))
            {
                return KSWORD_ARK_BUGCHECK_RENDER_MODE_LINUX_QR;
            }
            return KSWORD_ARK_BUGCHECK_RENDER_MODE_DIAGNOSTIC;
        }
    }

    BugcheckDiagnosticsPlaceholder::BugcheckDiagnosticsPlaceholder(
        std::function<void()> openSettingsHandler,
        QWidget* const parent)
        : QWidget(parent)
        , m_openSettingsHandler(std::move(openSettingsHandler))
    {
        // 页根：沿用原说明页的对象名与共享页根留白。
        ks::i18n::LanguageManager& languageManager = ks::i18n::LanguageManager::instance();
        setObjectName(QStringLiteral("ksMiscBugcheckPlaceholder"));
        auto* const placeholderLayout = new QVBoxLayout(this);
        ks::ui::StyleWorkspacePage(this, 6);
        placeholderLayout->setSpacing(16);

        // panel：承载标题、说明、风险提示、当前状态与操作按钮的内容面。
        auto* const panel = new QWidget(this);
        ks::ui::StylePrimaryContentPanel(panel, false);
        auto* const panelLayout = new QVBoxLayout(panel);
        panelLayout->setContentsMargins(16, 16, 16, 16);
        panelLayout->setSpacing(8);

        // titleLabel：沿用页签标题词条，说明页与页签名称一致。
        auto* const titleLabel = new QLabel(panel);
        languageManager.bindText(titleLabel,
            QStringLiteral("misc.bugcheck_diagnostics.tab"), QStringLiteral("蓝屏诊断"));
        ks::ui::StylePrimarySectionTitle(titleLabel);
        panelLayout->addWidget(titleLabel);

        // hintLabel：一句话说明此页做什么，以及需要先安装。
        auto* const hintLabel = new QLabel(panel);
        hintLabel->setWordWrap(true);
        languageManager.bindText(hintLabel,
            QStringLiteral("misc.bugcheck_diagnostics.placeholder"),
            QStringLiteral("此页可在系统蓝屏前暂停几秒并尝试截图，使用前需要先安装蓝屏诊断。"));
        panelLayout->addWidget(hintLabel);

        // riskLabel：安装前必须看到的风险与后果（与设置页说明一致，改用用户能看懂的说法）。
        auto* const riskLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("安装时驱动会提前准备蓝屏画面所需的资源，曾在个别不兼容的系统上引起异常；安装失败时系统原有的蓝屏和转储不受影响。")),
            panel);
        riskLabel->setWordWrap(true);
        panelLayout->addWidget(riskLabel);

        // m_stateLabel：当前状态与操作结果；路径或错误码可选中复制。
        m_stateLabel = new QLabel(panel);
        m_stateLabel->setWordWrap(true);
        m_stateLabel->setTextFormat(Qt::PlainText);
        m_stateLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        panelLayout->addWidget(m_stateLabel);
        setStateText(ks::i18n::sourceText(QStringLiteral("正在读取安装状态…")), ks::ui::StatusRole::Info);

        // actions：三个操作同排，窄窗口自动换行；文字按钮表达不同的生命周期，与设置页一致。
        auto* const actions = new QWidget(panel);
        auto* const actionFlow = new ks::ui::FlowLayout(actions, 0, 8, 8);
        panelLayout->addWidget(actions);

        // m_installButton：本页主动作，立即向当前驱动发送一次安装请求。
        m_installButton = new QPushButton(panel);
        // ks_tour_target：首次引导“先安装功能”一步指向本按钮（引导表按该属性定位控件）。
        m_installButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_bugcheck_install"));
        languageManager.bindText(m_installButton,
            QStringLiteral("settings.features.bugcheck.install_session"), QStringLiteral("本次安装"));
        languageManager.bindToolTip(m_installButton,
            QStringLiteral("settings.features.bugcheck.install_session.tooltip"),
            QStringLiteral("立即向当前 R0 驱动发送安装 IOCTL。驱动卸载或系统重启后失效，不改写自动安装配置。"));
        ks::ui::ApplyFlatButtonTheme(m_installButton,
            ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        actionFlow->addWidget(m_installButton);
        ks::ui::NormalizeToolbarControl(m_installButton);

        // m_autoInstallButton：只写入自动安装开关，之后每次驱动启动成功都会安装。
        m_autoInstallButton = new QPushButton(panel);
        languageManager.bindText(m_autoInstallButton,
            QStringLiteral("settings.features.bugcheck.auto_install"), QStringLiteral("驱动安装时自动安装蓝屏诊断"));
        languageManager.bindToolTip(m_autoInstallButton,
            QStringLiteral("settings.features.bugcheck.auto_install.tooltip"),
            QStringLiteral("写入配置文件。之后每次 R0 驱动成功启动，程序都会发送蓝屏诊断安装 IOCTL。"));
        actionFlow->addWidget(m_autoInstallButton);
        ks::ui::NormalizeToolbarControl(m_autoInstallButton);

        // m_openSettingsButton：保留原入口，打开设置并定位到蓝屏诊断分组（渲染模式等在那里调整）。
        m_openSettingsButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_settings.svg")), QString(), panel);
        // 逐页引导目标：未安装说明页上的“打开设置”按钮。
        m_openSettingsButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_bugcheck_open_settings"));
        languageManager.bindText(m_openSettingsButton,
            QStringLiteral("misc.bugcheck_diagnostics.open_settings"), QStringLiteral("打开设置"));
        languageManager.bindToolTip(m_openSettingsButton,
            QStringLiteral("misc.bugcheck_diagnostics.open_settings.tooltip"),
            QStringLiteral("打开设置并定位到蓝屏诊断分组"));
        ks::ui::ApplyFlatButtonTheme(m_openSettingsButton,
            ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        actionFlow->addWidget(m_openSettingsButton);
        ks::ui::NormalizeToolbarControl(m_openSettingsButton);

        placeholderLayout->addWidget(panel);
        placeholderLayout->addStretch(1);

        // 按钮动作：两个安装操作在本页完成；打开设置交给调用方。
        connect(m_installButton, &QPushButton::clicked, this, [this]()
            {
                installForCurrentSession();
            });
        connect(m_autoInstallButton, &QPushButton::clicked, this, [this]()
            {
                enableAutoInstall();
            });
        connect(m_openSettingsButton, &QPushButton::clicked, this, [this]()
            {
                if (m_openSettingsHandler)
                {
                    m_openSettingsHandler();
                }
            });
    }

    void BugcheckDiagnosticsPlaceholder::showEvent(QShowEvent* const event)
    {
        // 先走基类显示流程，再读取状态；切回此页签时也会重新读取。
        QWidget::showEvent(event);
        refreshInstalledState();
    }

    void BugcheckDiagnosticsPlaceholder::refreshInstalledState()
    {
        // 安装进行中由安装结果更新状态行；已有查询在途时不重复发起。
        if (m_busy || m_queryRunning)
        {
            return;
        }
        m_queryRunning = true;

        // guardedSelf：页面在查询期间销毁时不再回调。
        const QPointer<BugcheckDiagnosticsPlaceholder> guardedSelf(this);
        bugcheck_actions::queryInstalledState(
            this,
            [guardedSelf](const bugcheck_actions::InstalledStateResult& result)
            {
                if (guardedSelf.isNull())
                {
                    return;
                }
                guardedSelf->m_queryRunning = false;
                guardedSelf->applyInstalledState(result);
            });
    }

    void BugcheckDiagnosticsPlaceholder::applyInstalledState(
        const bugcheck_actions::InstalledStateResult& result)
    {
        // 安装请求在查询期间发出：以安装结果为准，丢弃这次查询结果。
        if (m_busy)
        {
            return;
        }
        setStateText(bugcheck_actions::installedStateText(result), statusRoleForInstalledState(result.state));

        // 驱动里已经装好（例如上一次运行时安装）：通知主窗口把页签正文换成真实页面。
        if (result.state == bugcheck_actions::InstalledState::Installed)
        {
            bugcheck_actions::notifySessionEvent(bugcheck_actions::SessionEvent::InstalledForSession, false);
        }
    }

    void BugcheckDiagnosticsPlaceholder::installForCurrentSession()
    {
        if (m_busy)
        {
            return;
        }
        // 设置页可能已发出一次请求：提示稍候，不重复发送。
        if (bugcheck_actions::isRequestInFlight())
        {
            setStateText(bugcheck_actions::busyText(), ks::ui::StatusRole::Warning);
            return;
        }
        // 不是管理员：说明原因并询问是否以管理员身份重启，本次不发送。
        if (!bugcheck_actions::ensureElevatedForInstall(this))
        {
            return;
        }

        setBusy(true);
        kLogEvent installEvent;
        info << installEvent << "[MiscDock] 蓝屏诊断说明页请求本次安装。" << eol;

        // guardedSelf：页面在安装期间销毁时不再回调（安装本身仍由驱动完成）。
        const QPointer<BugcheckDiagnosticsPlaceholder> guardedSelf(this);
        const bool started = bugcheck_actions::startConfigureRequest(
            this,
            KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_INSTALL,
            persistedRenderMode(),
            [guardedSelf](const ksword::ark::BugcheckDiagnosticsResult& result)
            {
                if (guardedSelf.isNull())
                {
                    return;
                }
                guardedSelf->setBusy(false);

                // 结果写在本页：成功后再通知主窗口换成真实页面，失败时原因留在这里。
                const bool succeeded = bugcheck_actions::installSucceeded(result);
                guardedSelf->setStateText(
                    bugcheck_actions::installResultText(result),
                    succeeded ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Error);
                if (succeeded)
                {
                    bugcheck_actions::notifySessionEvent(
                        bugcheck_actions::SessionEvent::InstalledForSession,
                        false);
                }
            });

        // 极少数情况下设置页刚好在同一时刻发出请求：撤销忙碌态并提示稍候。
        if (!started)
        {
            setBusy(false);
            setStateText(bugcheck_actions::busyText(), ks::ui::StatusRole::Warning);
        }
    }

    void BugcheckDiagnosticsPlaceholder::enableAutoInstall()
    {
        if (m_busy)
        {
            return;
        }

        // 与设置页同一保存实现：只改自动安装开关，不提交设置窗口里其它未应用的改动。
        QString saveErrorText; // saveErrorText：保存失败原因。
        if (!bugcheck_actions::saveAutoInstall(true, &saveErrorText))
        {
            setStateText(
                ks::i18n::text(
                    QStringLiteral("settings.features.bugcheck.status.save_failed"),
                    QStringLiteral("蓝屏诊断自动安装配置保存失败：%1。"))
                    .arg(saveErrorText),
                ks::ui::StatusRole::Error);
            return;
        }

        // 保存成功：先写结果，再通知主窗口更新本次配置并显示真实页面。
        setStateText(bugcheck_actions::statusText(true, false), ks::ui::StatusRole::Success);
        bugcheck_actions::notifySessionEvent(bugcheck_actions::SessionEvent::AutoInstallChanged, true);
    }

    void BugcheckDiagnosticsPlaceholder::setBusy(const bool busy)
    {
        m_busy = busy;
        if (m_installButton != nullptr)
        {
            m_installButton->setEnabled(!busy);
        }
        if (m_autoInstallButton != nullptr)
        {
            m_autoInstallButton->setEnabled(!busy);
        }
        if (busy)
        {
            setStateText(bugcheck_actions::statusText(false, true), ks::ui::StatusRole::Info);
        }

        // 进度行：首次忙碌时插在状态行下方；驱动请求发出后无法撤回，只显示忙碌滑块与用时。
        ks::ui::InlineProgressStrip* const progressStrip = busy
            ? ks::ui::InsertInlineProgressStripAfter(this, kProgressKey, m_stateLabel)
            : ks::ui::FindInlineProgressStrip(this, kProgressKey);
        if (progressStrip == nullptr)
        {
            return;
        }
        if (busy)
        {
            progressStrip->start(QStringLiteral("正在配置蓝屏诊断"), 0);
        }
        else
        {
            progressStrip->finish();
        }
    }

    void BugcheckDiagnosticsPlaceholder::setStateText(
        const QString& detailText,
        const ks::ui::StatusRole statusRole)
    {
        if (m_stateLabel == nullptr)
        {
            return;
        }
        m_stateLabel->setText(ks::i18n::sourceText(QStringLiteral("当前状态：%1")).arg(detailText));
        ks::ui::ApplyStatusRole(m_stateLabel, statusRole);
    }
}
