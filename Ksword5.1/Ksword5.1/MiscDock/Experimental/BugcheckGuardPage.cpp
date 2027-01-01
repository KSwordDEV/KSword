#include "BugcheckGuardPage.h"
#include "../../Framework/BackgroundTaskRegistry.h" // 登记蓝屏前截图等待的常驻查询。
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/ParameterForm.h"     // 实验性控制分区的字段行与说明行。
#include "../../UI/ToolbarMetrics.h"
#include "../../UI/AsyncOperation.h"
#include "../../UI/AsyncCleanupRegistry.h"

#include "../../ArkDriverClient/ArkDriverClient.h"
#include "../../Internationalization/LanguageManager.h"
#include "../../theme.h"

#include <QCheckBox>
#include <QEvent>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QShowEvent>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <Windows.h>

#include <limits>
#include <chrono>
#include <thread>

namespace
{
    enum class BugcheckBody { Warning, Persistence, Control, Delay, Acknowledge,
        TryIgnore, Screenshot, Refresh, Enable, Status, Waiting,
        // 以下为分区说明与字段说明行，顺序必须与 kBugcheckBody 末尾一致。
        ControlNote, DelayHelp, AcknowledgeHelp, TryIgnoreHelp, ScreenshotHelp };
    struct BugcheckBodyEntry { const char* target; const char* key; const char* source; };
    constexpr BugcheckBodyEntry kBugcheckBody[] = {
        {"ks_bugcheck_warning", "misc.experimental.bugcheck.warning", "⚠ 这个功能不能修好蓝屏，只能在蓝屏前暂停几秒。"
                "开启“内存完整性（HVCI）”时只能暂停，不能忽略。"
                "要尝试继续运行，必须先关闭“内存完整性”并重启；"
                "即使如此，电脑仍可能马上蓝屏、死机或丢失数据。只在测试机上使用。"},
        {"ks_bugcheck_persistence", "misc.experimental.bugcheck.persistence", "开启后持续拦截：尝试继续运行时保留 Hook，后续触发仍会拦截，直到手动关闭。仅暂停模式仍会在暂停后进入蓝屏。"},
        {"ks_bugcheck_control", "misc.experimental.bugcheck.control.title", "实验性控制"},
        // 字段标签改由 ParameterForm 创建：不带冒号的源文，按源文翻译，objectName 保持原值。
        {"ks_bugcheck_delay", "", "蓝屏前暂停"},
        {"ks_bugcheck_acknowledge", "misc.experimental.bugcheck.ack", "我已保存工作，并知道电脑仍可能立即蓝屏或丢失数据"},
        {"ks_bugcheck_try_ignore", "misc.experimental.bugcheck.try_ignore", "暂停后尝试继续运行（仅关闭 HVCI 时可用，极危险）"},
        {"ks_bugcheck_screenshot", "misc.experimental.bugcheck.screenshot", "蓝屏前尝试截图（仅关闭 HVCI 时可用）"},
        {"ks_bugcheck_refresh", "misc.experimental.bugcheck.refresh", "刷新状态"},
        {"ks_bugcheck_enable", "misc.experimental.bugcheck.switch", "拦截开关"},
        {"ks_bugcheck_status", "misc.experimental.bugcheck.status.title", "当前状态"},
        {"ks_bugcheck_waiting", "misc.experimental.bugcheck.status.waiting", "正在读取状态…"},
        // 分区说明：写明这些设置何时生效。
        {"ks_bugcheck_control_note", "", "设置暂停秒数与蓝屏后的处理，打开“拦截开关”时生效"},
        // 字段说明行：单位与范围、确认的作用、两个选项的后果。
        {"ks_bugcheck_delay_help", "", "单位为秒，至少 1 秒且没有上限，设得太长电脑会一直卡住"},
        {"ks_bugcheck_acknowledge_help", "", "勾选后才能打开拦截开关，关闭拦截不需要勾选"},
        {"ks_bugcheck_try_ignore_help", "", "强行继续后仍可能马上再次蓝屏、死机或损坏数据"},
        {"ks_bugcheck_screenshot_help", "", "触发时模拟按下 Win+PrintScreen，系统卡住时不会成功"}
    };
    const BugcheckBodyEntry& bugcheckBodyEntry(BugcheckBody id)
    {
        return kBugcheckBody[static_cast<int>(id)];
    }
    // bugcheckBodySource：
    // - 作用：返回某条正文的中文源文（调用点文本），供 ParameterForm 标签与说明行使用；
    // - 传入：id 为正文编号；传出：中文源文。
    QString bugcheckBodySource(BugcheckBody id)
    {
        return QString::fromUtf8(bugcheckBodyEntry(id).source);
    }
    // bugcheckBodyText：
    // - 作用：返回当前语言下的正文；带语义键的按键翻译，键为空的按源文翻译；
    // - 传入：id 为正文编号；传出：当前语言文本。
    QString bugcheckBodyText(BugcheckBody id)
    {
        const auto& entry = bugcheckBodyEntry(id);
        if (*entry.key == '\0')
        {
            return ks::i18n::sourceText(bugcheckBodySource(id));
        }
        return ks::i18n::text(QString::fromLatin1(entry.key), bugcheckBodySource(id));
    }
    // tagBugcheckLabel：
    // - 作用：给 ParameterForm 创建的标签或说明行设置稳定 objectName，让全局搜索仍能定位；
    // - 传入：label 为目标标签（可为空，空时跳过）；id 为该标签文字的编号；传出：无。
    void tagBugcheckLabel(QLabel* label, BugcheckBody id)
    {
        if (label != nullptr)
        {
            label->setObjectName(QString::fromLatin1(bugcheckBodyEntry(id).target));
        }
    }

    bool sendWinPrintScreen()
    {
        INPUT inputs[4]{};
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].ki.wVk = VK_LWIN;
        inputs[1].type = INPUT_KEYBOARD;
        inputs[1].ki.wVk = VK_SNAPSHOT;
        inputs[2].type = INPUT_KEYBOARD;
        inputs[2].ki.wVk = VK_SNAPSHOT;
        inputs[2].ki.dwFlags = KEYEVENTF_KEYUP;
        inputs[3].type = INPUT_KEYBOARD;
        inputs[3].ki.wVk = VK_LWIN;
        inputs[3].ki.dwFlags = KEYEVENTF_KEYUP;

        const UINT sent = SendInput(4U, inputs, sizeof(INPUT));
        if (sent != 4U) {
            INPUT releases[2]{};
            releases[0].type = INPUT_KEYBOARD;
            releases[0].ki.wVk = VK_SNAPSHOT;
            releases[0].ki.dwFlags = KEYEVENTF_KEYUP;
            releases[1].type = INPUT_KEYBOARD;
            releases[1].ki.wVk = VK_LWIN;
            releases[1].ki.dwFlags = KEYEVENTF_KEYUP;
            (void)SendInput(2U, releases, sizeof(INPUT));
        }
        return sent == 4U;
    }

    QString bugcheckGuardStatusText(
        const unsigned long status,
        const long lastStatus,
        const unsigned long stateFlags)
    {
        QString reason;
        const bool hvciEnabled =
            (stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_HVCI_ENABLED) != 0UL;
        const bool callbackRegistered =
            (stateFlags &
                KSWORD_ARK_BUGCHECK_GUARD_STATE_CALLBACK_REGISTERED) != 0UL;
        switch (status) {
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_ACTIVE:
            reason = callbackRegistered
                ? ks::i18n::text(
                    QStringLiteral(
                        "misc.experimental.bugcheck.status.active_callback"),
                    QStringLiteral(
                        "已启用：蓝屏前会暂停几秒，之后仍会蓝屏"))
                : ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.status.active"),
                    QStringLiteral("拦截已开启，等待蓝屏触发"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_INACTIVE:
            reason = hvciEnabled
                ? ks::i18n::text(
                    QStringLiteral(
                        "misc.experimental.bugcheck.status.inactive_hvci"),
                    QStringLiteral(
                        "内存完整性（HVCI）已开启：可以暂停，但不能忽略蓝屏"))
                : ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.status.inactive"),
                    QStringLiteral("未启用"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_CONFIRMATION_NEEDED:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.confirm"),
                QStringLiteral("请先勾选“我已保存工作”"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_UNSUPPORTED:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.unsupported"),
                QStringLiteral("当前系统无法启用这个功能"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_CONFLICT:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.conflict"),
                QStringLiteral("检测到其他内核修改，为避免冲突没有启用"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_PATCH_FAILED:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.patch_failed"),
                QStringLiteral("启用失败"));
            break;
        case KSWORD_ARK_BUGCHECK_GUARD_STATUS_BUSY:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.busy"),
                QStringLiteral("上一次操作还没结束，请先关闭后重试"));
            break;
        default:
            reason = ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.status.invalid"),
                QStringLiteral("无法读取状态"));
            break;
        }
        if (lastStatus == 0L) {
            return reason;
        }
        const QString errorCode = QStringLiteral("%1")
            .arg(
                static_cast<unsigned long>(lastStatus),
                8,
                16,
                QLatin1Char('0'))
            .toUpper();
        return QStringLiteral("%1（错误代码：0x%2）")
            .arg(reason, errorCode);
    }

    void showOpaqueMessage(
        QWidget* parent,
        const QMessageBox::Icon icon,
        const QString& title,
        const QString& message)
    {
        QMessageBox dialog(parent);
        dialog.setObjectName(QStringLiteral("ksBugcheckGuardMessageBox"));
        dialog.setStyleSheet(
            KswordTheme::OpaqueDialogStyle(dialog.objectName()));
        dialog.setIcon(icon);
        dialog.setWindowTitle(title);
        dialog.setText(message);
        dialog.setStandardButtons(QMessageBox::Ok);
        dialog.exec();
    }
}

namespace ks::misc
{
    QVector<ks::ui::PageSearchBodyText> BugcheckGuardPage::coldSearchBody()
    {
        QVector<ks::ui::PageSearchBodyText> body;
        body.reserve(16);
        const auto append = [&body](BugcheckBody id, const QStringList& groups = {}, bool mnemonic = false)
        {
            body.append({bugcheckBodyText(id), QString::fromLatin1(bugcheckBodyEntry(id).target), groups, mnemonic});
        };
        append(BugcheckBody::Warning);
        append(BugcheckBody::Persistence);
        append(BugcheckBody::Control);
        const QStringList control{bugcheckBodyText(BugcheckBody::Control)};
        // 控制分区按真实创建顺序：分区说明 → 暂停秒数标签与说明 → 三个复选框及各自说明。
        append(BugcheckBody::ControlNote, control);
        append(BugcheckBody::Delay, control);
        append(BugcheckBody::DelayHelp, control);
        append(BugcheckBody::Acknowledge, control, true);
        append(BugcheckBody::AcknowledgeHelp, control);
        append(BugcheckBody::TryIgnore, control, true);
        append(BugcheckBody::TryIgnoreHelp, control);
        append(BugcheckBody::Screenshot, control, true);
        append(BugcheckBody::ScreenshotHelp, control);
        append(BugcheckBody::Refresh, {}, true);
        append(BugcheckBody::Enable, {}, true);
        append(BugcheckBody::Status);
        append(BugcheckBody::Waiting, {bugcheckBodyText(BugcheckBody::Status)});
        return body;
    }

    BugcheckGuardPage::BugcheckGuardPage(QWidget* parent)
        : QWidget(parent)
    {
        m_screenshotOperation = new ks::ui::AsyncOperation(this);
        // 后台任务登记：勾选“蓝屏前尝试截图”后，后台每 10ms 向驱动查询一次守护状态，
        // 直到蓝屏守护触发或被取消，属于常驻轮询。任务中心只读取是否在运行，取消仍在本页操作。
        ks::ui::BackgroundTaskRegistry::External watcherSession; // watcherSession：截图等待的运行状态。
        watcherSession.running = [this]() { return m_screenshotOperation != nullptr && m_screenshotOperation->isInFlight(); };
        ks::ui::BackgroundTaskRegistry::instance().addExternal(QStringLiteral("misc.bugcheck_screenshot_watch"),
            QStringLiteral("蓝屏前截图等待"), QStringLiteral("杂项"), this, std::move(watcherSession),
            QStringLiteral("此会话由所属页面管理，不能在这里暂停。"));
        initializeUi();
        m_screenshotOperation->setStateChangedCallback([this]() {
            if (!m_screenshotOperation->isInFlight() && m_screenshotWatcherArmed
                && !m_screenshotAttempted && !m_busy)
            {
                startScreenshotWatcher();
            }
        });
    }

    BugcheckGuardPage::~BugcheckGuardPage()
    {
        m_screenshotWatcherArmed = false;
        stopScreenshotWatcher();
        m_screenshotOperation->close();
    }

    void BugcheckGuardPage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        refreshStatus();
    }

    void BugcheckGuardPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event == nullptr)
        {
            return;
        }
        if (event->type() == QEvent::ApplicationPaletteChange
            || event->type() == QEvent::PaletteChange)
        {
            applyWarningBannerStyle();
        }
    }

    // applyWarningBannerStyle 作用：
    // - 输入：无，读取当前主题的语义色；
    // - 处理：下发风险横幅样式，构造期与主题切换后走同一条路径；
    // - 返回：无，横幅尚未创建时静默跳过。
    void BugcheckGuardPage::applyWarningBannerStyle()
    {
        if (m_warningLabel == nullptr)
        {
            return;
        }
        m_warningLabel->setStyleSheet(
            QStringLiteral(
                "QLabel{padding:10px;border:1px solid %1;border-radius:5px;"
                "background:%2;color:%3;font-weight:650;}")
                .arg(KswordTheme::ErrorHex())
                .arg(KswordTheme::ThemeColorName(
                    KswordTheme::WarningBackgroundColor()))
                .arg(KswordTheme::TextPrimaryHex()));
    }

    void BugcheckGuardPage::initializeUi()
    {
        auto* rootLayout = new QVBoxLayout(this);
        ks::ui::StyleWorkspacePage(this, 0);
        rootLayout->setSpacing(10);

        // 两段风险说明保持固定且完整可见，不与工作区叠加外层留白。
        auto* introduction = new QWidget(this); // 提示仍位于控制区之前。
        auto* introductionLayout = new QVBoxLayout(introduction);
        introductionLayout->setContentsMargins(16, 16, 16, 0);
        introductionLayout->setSpacing(8);
        rootLayout->addWidget(introduction);

        auto& language = ks::i18n::LanguageManager::instance();
        const auto bindBody = [&language](QWidget* widget, BugcheckBody id)
        {
            const auto& entry = bugcheckBodyEntry(id);
            widget->setObjectName(QString::fromLatin1(entry.target));
            language.bindText(widget, QString::fromLatin1(entry.key), QString::fromUtf8(entry.source));
        };
        m_warningLabel = new QLabel(this);
        m_warningLabel->setWordWrap(true);
        applyWarningBannerStyle();
        bindBody(m_warningLabel, BugcheckBody::Warning);
        introductionLayout->addWidget(m_warningLabel);

        m_persistenceLabel = new QLabel(this);
        m_persistenceLabel->setWordWrap(true);
        m_persistenceLabel->setStyleSheet(
            QStringLiteral("color:%1;")
                .arg(KswordTheme::TextSecondaryHex()));
        bindBody(m_persistenceLabel, BugcheckBody::Persistence);
        introductionLayout->addWidget(m_persistenceLabel);

        // 风险说明保持页顶，参数和实时回执各有独立区域。
        auto* workspace = new ks::ui::ParameterWorkspace(this, 500);
        // 延时与三个选项构成一个任务，略加宽长风险选项，不制造空的第二列。
        workspace->useWideParameterLayout(55);
        rootLayout->addWidget(workspace, 1);

        auto* controlGroup = new QGroupBox(this);
        // 控制与回执采用同一轻边界，风险提示仍保留自己的语义颜色。
        ks::ui::StylePrimaryGroup(controlGroup);
        bindBody(controlGroup, BugcheckBody::Control);
        // controlLayout：分区布局，先放分区说明，再放字段表单。
        auto* controlLayout = new QVBoxLayout(controlGroup);
        tagBugcheckLabel(
            ks::ui::SetParameterSectionDescription(
                controlGroup, bugcheckBodySource(BugcheckBody::ControlNote)),
            BugcheckBody::ControlNote);
        // controlForm：暂停秒数、风险确认与两个附加选项的字段表单，每行下方带一句说明。
        auto* controlForm = new ks::ui::ParameterForm(controlGroup);
        controlLayout->addWidget(controlForm);

        // 暂停秒数：下限与默认值沿用原设置，上限为 int 最大值（驱动不限制上限）。
        // 原悬停提示的内容已写进说明行，不再重复设置提示。
        m_delaySpin = new QSpinBox(controlForm);
        m_delaySpin->setRange(
            static_cast<int>(KSWORD_ARK_BUGCHECK_GUARD_MIN_DELAY_SECONDS),
            std::numeric_limits<int>::max());
        m_delaySpin->setValue(10);
        language.bindSuffix(
            m_delaySpin,
            QStringLiteral("misc.experimental.bugcheck.delay.suffix"),
            QStringLiteral(" 秒"));
        ks::ui::ParameterFieldRow* const delayRow = controlForm->addField(
            bugcheckBodySource(BugcheckBody::Delay),
            m_delaySpin,
            bugcheckBodySource(BugcheckBody::DelayHelp)); // delayRow：暂停秒数字段行。
        m_delayLabel = delayRow->label();
        tagBugcheckLabel(m_delayLabel, BugcheckBody::Delay);
        tagBugcheckLabel(delayRow->helpLabel(), BugcheckBody::DelayHelp);

        // 风险确认：勾选后才允许打开拦截开关（见 updateButtons / enableGuard）。
        m_acknowledgeCheck = new QCheckBox(controlForm);
        bindBody(m_acknowledgeCheck, BugcheckBody::Acknowledge);
        tagBugcheckLabel(
            controlForm->addWideField(
                m_acknowledgeCheck,
                bugcheckBodySource(BugcheckBody::AcknowledgeHelp))->helpLabel(),
            BugcheckBody::AcknowledgeHelp);

        m_tryIgnoreErrorCheck = new QCheckBox(controlForm);
        // 该选项文案标注“极危险”，默认不勾选，需用户主动开启。
        m_tryIgnoreErrorCheck->setChecked(false);
        bindBody(m_tryIgnoreErrorCheck, BugcheckBody::TryIgnore);
        m_tryIgnoreErrorCheck->setToolTip(
            ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.try_ignore.tooltip"),
                QStringLiteral(
                    "开启“内存完整性（HVCI）”时不可用。关闭后强行继续也可能马上再次蓝屏、"
                    "死机或损坏数据。")));
        // tryIgnoreRow：尝试继续运行字段行，标记风险后说明行使用危险语气。
        ks::ui::ParameterFieldRow* const tryIgnoreRow = controlForm->addWideField(
            m_tryIgnoreErrorCheck,
            bugcheckBodySource(BugcheckBody::TryIgnoreHelp));
        tryIgnoreRow->setRisky(true);
        tagBugcheckLabel(tryIgnoreRow->helpLabel(), BugcheckBody::TryIgnoreHelp);

        m_screenshotOnTriggerCheck = new QCheckBox(controlForm);
        bindBody(m_screenshotOnTriggerCheck, BugcheckBody::Screenshot);
        m_screenshotOnTriggerCheck->setToolTip(
            ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.screenshot.tooltip"),
                QStringLiteral(
                    "这里只是模拟 Win+PrintScreen。系统已经卡住时不会成功，"
                    "也无法确认截图是否保存。")));
        tagBugcheckLabel(
            controlForm->addWideField(
                m_screenshotOnTriggerCheck,
                bugcheckBodySource(BugcheckBody::ScreenshotHelp))->helpLabel(),
            BugcheckBody::ScreenshotHelp);


        auto* actionLayout = workspace->actions();
        m_refreshButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
            QString(),
            controlGroup);
        m_enableButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_start.svg")),
            QString(),
            controlGroup);
        m_enableButton->setCheckable(true);
        bindBody(m_refreshButton, BugcheckBody::Refresh);
        bindBody(m_enableButton, BugcheckBody::Enable);
        for (QPushButton* button :
             { m_refreshButton, m_enableButton }) {
            button->setStyleSheet(KswordTheme::ThemedButtonStyle());
        }
        actionLayout->addWidget(m_refreshButton);
        actionLayout->addWidget(m_enableButton);
        actionLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(actionLayout);
        ks::ui::StyleParameterSection(controlGroup);
        workspace->parameters()->addWidget(controlGroup);

        auto* statusGroup = new QGroupBox(this);
        ks::ui::StylePrimaryGroup(statusGroup);
        bindBody(statusGroup, BugcheckBody::Status);
        auto* statusLayout = new QVBoxLayout(statusGroup);
        m_statusLabel = new QLabel(
            bugcheckBodyText(BugcheckBody::Waiting),
            statusGroup);
        m_statusLabel->setObjectName(QString::fromLatin1(bugcheckBodyEntry(BugcheckBody::Waiting).target));
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setStyleSheet(
            QStringLiteral("font-size:15px;font-weight:650;color:%1;")
                .arg(KswordTheme::TextPrimaryHex()));
        m_detailLabel = new QLabel(statusGroup);
        m_detailLabel->setWordWrap(true);
        m_detailLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        statusLayout->addWidget(m_statusLabel);
        statusLayout->addWidget(m_detailLabel);
        ks::ui::StyleParameterSection(statusGroup);
        workspace->results()->addWidget(statusGroup);
        workspace->results()->addStretch(1);
        workspace->finish();

        connect(
            m_refreshButton,
            &QPushButton::clicked,
            this,
            [this]() { refreshStatus(); });
        connect(
            m_enableButton,
            &QPushButton::clicked,
            this,
            [this]() {
                if (m_active || m_triggered) {
                    disableGuard();
                }
                else {
                    enableGuard();
                }
            });
        connect(
            m_acknowledgeCheck,
            &QCheckBox::toggled,
            this,
            [this](const bool) { updateButtons(); });
        updateButtons();
    }

    void BugcheckGuardPage::refreshStatus()
    {
        if (m_busy) {
            return;
        }
        setBusy(true);
        ksword::ark::DriverClient client;
        const auto result = client.configureBugcheckGuard(
            KSWORD_ARK_BUGCHECK_GUARD_ACTION_QUERY);
        setBusy(false);
        if (!result.io.ok) {
            m_supported = false;
            m_active = false;
            m_hvciEnabled = false;
            m_callbackBackend = false;
            m_statusLabel->setText(
                result.unsupported
                    ? ks::i18n::text(
                        QStringLiteral("misc.experimental.bugcheck.driver_old"),
                        QStringLiteral("当前 R0 驱动不支持蓝屏缓冲，请更新驱动"))
                    : ks::i18n::text(
                        QStringLiteral("misc.experimental.bugcheck.query_failed"),
                        QStringLiteral("无法读取 R0 蓝屏缓冲状态")));
            m_detailLabel->setText(
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.detail.io"),
                    QStringLiteral("Win32=%1；%2"))
                    .arg(result.io.win32Error)
                    .arg(QString::fromStdString(result.io.message)));
            updateButtons();
            return;
        }
        m_supported = true;
        updateFromResponse(result.response);
    }

    void BugcheckGuardPage::enableGuard()
    {
        if (m_busy || !m_acknowledgeCheck->isChecked()) {
            showOpaqueMessage(
                this,
                QMessageBox::Warning,
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.title"),
                    QStringLiteral("蓝屏缓冲（实验性）")),
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.ack_required"),
                    QStringLiteral("请先保存工作并勾选风险确认。")));
            return;
        }
        m_screenshotWatcherArmed = false;
        stopScreenshotWatcher();
        setBusy(true);
        ksword::ark::DriverClient client;
        const auto result = client.configureBugcheckGuard(
            KSWORD_ARK_BUGCHECK_GUARD_ACTION_ENABLE,
            static_cast<unsigned long>(m_delaySpin->value()),
            true,
            m_tryIgnoreErrorCheck->isChecked());
        setBusy(false);
        if (result.io.ok &&
            result.response.status ==
                KSWORD_ARK_BUGCHECK_GUARD_STATUS_ACTIVE) {
            const bool callbackBackend =
                (result.response.stateFlags &
                    KSWORD_ARK_BUGCHECK_GUARD_STATE_CALLBACK_REGISTERED) != 0UL;
            m_screenshotWatcherArmed =
                !callbackBackend && m_screenshotOnTriggerCheck->isChecked();
            m_screenshotAttempted = false;
            m_screenshotInputAccepted = false;
            if (m_screenshotWatcherArmed) {
                startScreenshotWatcher();
            }
        }
        if (!result.io.ok ||
            result.response.status != KSWORD_ARK_BUGCHECK_GUARD_STATUS_ACTIVE) {
            showOpaqueMessage(
                this,
                QMessageBox::Critical,
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.title"),
                    QStringLiteral("蓝屏缓冲（实验性）")),
                result.io.ok
                    ? bugcheckGuardStatusText(
                        result.response.status,
                        result.response.lastStatus,
                        result.response.stateFlags)
                    : QString::fromStdString(result.io.message));
        }
        refreshStatus();
    }

    void BugcheckGuardPage::disableGuard()
    {
        if (m_busy) {
            return;
        }
        setBusy(true);
        ksword::ark::DriverClient client;
        const auto result = client.configureBugcheckGuard(
            KSWORD_ARK_BUGCHECK_GUARD_ACTION_DISABLE);
        setBusy(false);
        if (!result.io.ok || result.response.status != KSWORD_ARK_BUGCHECK_GUARD_STATUS_INACTIVE) {
            showOpaqueMessage(
                this,
                QMessageBox::Critical,
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.title"),
                    QStringLiteral("蓝屏缓冲（实验性）")),
                result.io.ok
                    ? bugcheckGuardStatusText(result.response.status, result.response.lastStatus, result.response.stateFlags)
                    : QString::fromStdString(result.io.message));
        }
        refreshStatus();
    }

    void BugcheckGuardPage::stopScreenshotWatcher()
    {
        if (m_screenshotStop)
        {
            m_screenshotStop->store(true, std::memory_order_release);
        }
        m_screenshotOperation->cancel();
    }

    void BugcheckGuardPage::startScreenshotWatcher()
    {
        if (!m_screenshotWatcherArmed || m_screenshotAttempted
            || m_screenshotOperation->isInFlight()) return;
        const auto stop = std::make_shared<std::atomic_bool>(false);
        const std::weak_ptr<std::atomic_bool> weakStop = stop;
        const auto lease = ks::ui::AsyncCleanupRegistry::global().acquire([weakStop]() {
            if (const auto state = weakStop.lock()) state->store(true, std::memory_order_release);
        });
        if (!lease) return;
        m_screenshotStop = stop;
        m_screenshotOperation->submit<std::shared_ptr<std::atomic_bool>, ksword::ark::BugcheckGuardResult>(stop,
            [](const std::shared_ptr<std::atomic_bool>& stopping, const ks::ui::AsyncOperationToken& token) {
                ksword::ark::DriverClient client;
                ksword::ark::DriverHandle driverHandle;
                while (!token.isCanceled() && !stopping->load(std::memory_order_acquire))
                {
                    if (!driverHandle.isValid()) driverHandle = client.open();
                    if (driverHandle.isValid())
                    {
                        auto result = client.configureBugcheckGuard(
                            KSWORD_ARK_BUGCHECK_GUARD_ACTION_QUERY, 0UL, false, false, &driverHandle);
                        if (result.io.ok)
                        {
                            const auto flags = result.response.stateFlags;
                            if ((flags & KSWORD_ARK_BUGCHECK_GUARD_STATE_FIRED) != 0UL
                                || (flags & KSWORD_ARK_BUGCHECK_GUARD_STATE_ACTIVE) == 0UL)
                            {
                                return result;
                            }
                        }
                        else
                        {
                            driverHandle.reset();
                        }
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                return ksword::ark::BugcheckGuardResult{};
            },
            [this](const ksword::ark::BugcheckGuardResult& result, std::uint64_t) {
                if (m_screenshotWatcherArmed && !m_screenshotAttempted && result.io.ok)
                {
                    updateFromResponse(result.response);
                }
                return true;
            },
            [this](std::exception_ptr) {
                m_screenshotWatcherArmed = false;
                m_statusLabel->setText(ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.status.invalid"), QStringLiteral("无法读取状态")));
            },
            [lease](ks::ui::AsyncOperationOutcome) {});
    }

    void BugcheckGuardPage::attemptScreenshot()
    {
        if (!m_screenshotWatcherArmed || m_screenshotAttempted) {
            return;
        }
        m_screenshotAttempted = true;
        m_screenshotInputAccepted = sendWinPrintScreen();
        stopScreenshotWatcher();
    }

    void BugcheckGuardPage::updateFromResponse(
        const KSWORD_ARK_BUGCHECK_GUARD_RESPONSE& response)
    {
        const bool fired =
            (response.stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_FIRED) != 0UL;
        const bool ignored =
            (response.stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_ERROR_IGNORED) != 0UL;
        const bool executing =
            (response.stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_HOOK_EXECUTING) != 0UL;
        const bool tryIgnore =
            (response.stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_TRY_IGNORE_ERROR) != 0UL;
        m_hvciEnabled =
            (response.stateFlags &
                KSWORD_ARK_BUGCHECK_GUARD_STATE_HVCI_ENABLED) != 0UL;
        m_callbackBackend =
            (response.stateFlags &
                KSWORD_ARK_BUGCHECK_GUARD_STATE_CALLBACK_REGISTERED) != 0UL;
        if (m_hvciEnabled) {
            m_tryIgnoreErrorCheck->setChecked(false);
            m_screenshotOnTriggerCheck->setChecked(false);
        }
        m_active =
            (response.stateFlags & KSWORD_ARK_BUGCHECK_GUARD_STATE_ACTIVE) != 0UL;
        if (m_active || fired) {
            const unsigned long maximumUiDelay =
                static_cast<unsigned long>(std::numeric_limits<int>::max());
            m_delaySpin->setValue(
                response.delaySeconds > maximumUiDelay
                    ? std::numeric_limits<int>::max()
                    : static_cast<int>(response.delaySeconds));
            m_tryIgnoreErrorCheck->setChecked(tryIgnore || ignored);
        }
        m_triggered = fired || ignored || executing;
        if (fired) {
            attemptScreenshot();
        }
        if (m_screenshotWatcherArmed &&
            !m_screenshotAttempted &&
            m_active) {
            startScreenshotWatcher();
        }
        else if (m_screenshotAttempted ||
                 (!m_active && !fired && !executing)) {
            stopScreenshotWatcher();
        }
        if (!m_active && !fired && !executing) {
            m_screenshotWatcherArmed = false;
        }

        if (ignored) {
            m_statusLabel->setText(
                m_active
                    ? ks::i18n::text(
                        QStringLiteral("misc.experimental.bugcheck.status.ignored_active"),
                        QStringLiteral("已尝试继续运行，拦截仍保持开启；这不代表故障已恢复。"))
                    : ks::i18n::text(
                        QStringLiteral("misc.experimental.bugcheck.status.ignored"),
                        QStringLiteral("已尝试继续运行。请立即保存文件并重启，系统可能随时再次崩溃。")));
        }
        else if (executing) {
            m_statusLabel->setText(
                ks::i18n::text(
                    QStringLiteral("misc.experimental.bugcheck.status.executing"),
                    QStringLiteral("正在处理蓝屏，系统可能随时崩溃。")));
        }
        else if (fired) {
            m_statusLabel->setText(
                m_callbackBackend
                    ? ks::i18n::text(
                        QStringLiteral(
                            "misc.experimental.bugcheck.status.fired_callback"),
                        QStringLiteral(
                            "暂停已结束，Windows 会继续蓝屏。"))
                    : ks::i18n::text(
                        QStringLiteral("misc.experimental.bugcheck.status.fired"),
                        QStringLiteral("已触发拦截；当前开关状态以驱动回读为准。")));
        }
        else {
            m_statusLabel->setText(
                bugcheckGuardStatusText(
                    response.status,
                    response.lastStatus,
                    response.stateFlags));
        }
        if (m_screenshotWatcherArmed) {
            const QString screenshotStatus = m_screenshotAttempted
                ? m_screenshotInputAccepted
                    ? ks::i18n::text(
                        QStringLiteral(
                            "misc.experimental.bugcheck.screenshot.status.sent"),
                        QStringLiteral(
                            "已发送 Win+PrintScreen；Windows 是否真正保存截图无法确认。"))
                    : ks::i18n::text(
                        QStringLiteral(
                            "misc.experimental.bugcheck.screenshot.status.failed"),
                        QStringLiteral(
                            "发送 Win+PrintScreen 失败；系统可能已无法处理用户态输入。"))
                : ks::i18n::text(
                    QStringLiteral(
                        "misc.experimental.bugcheck.screenshot.status.waiting"),
                    QStringLiteral("截屏监视已就绪，等待 Hook 命中。"));
            m_statusLabel->setText(
                QStringLiteral("%1\n%2")
                    .arg(m_statusLabel->text(), screenshotStatus));
        }
        m_statusLabel->setStyleSheet(
            QStringLiteral("font-size:15px;font-weight:650;color:%1;")
                .arg(ignored || executing
                    ? KswordTheme::ErrorHex()
                    : m_active
                        ? KswordTheme::WarningHex()
                        : KswordTheme::SuccessHex()));
        const QString backendText = m_callbackBackend || m_hvciEnabled
            ? ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.backend.callback"),
                QStringLiteral("HVCI 安全延时（不能忽略）"))
            : ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.backend.hook"),
                QStringLiteral("实验拦截（可尝试继续）"));
        m_detailLabel->setText(
            ks::i18n::text(
                QStringLiteral("misc.experimental.bugcheck.detail.state"),
                QStringLiteral(
                    "工作方式：%1；暂停：%4 秒；结束后：%5\n"
                    "技术信息：KeBugCheckEx=0x%2，状态位=0x%3，NTSTATUS=0x%6"))
                .arg(backendText)
                .arg(response.targetAddress, 16, 16, QLatin1Char('0'))
                .arg(response.stateFlags, 8, 16, QLatin1Char('0'))
                .arg(response.delaySeconds)
                .arg(
                    tryIgnore || ignored
                        ? ks::i18n::text(
                            QStringLiteral("misc.experimental.bugcheck.mode.ignore"),
                            QStringLiteral("尝试继续运行"))
                        : ks::i18n::text(
                            QStringLiteral("misc.experimental.bugcheck.mode.normal"),
                            QStringLiteral("继续蓝屏")))
                .arg(
                    static_cast<unsigned long>(response.lastStatus),
                    8,
                    16,
                    QLatin1Char('0')));
        updateButtons();
    }

    void BugcheckGuardPage::updateButtons()
    {
        m_refreshButton->setEnabled(!m_busy);
        m_enableButton->setEnabled(
            !m_busy && m_supported &&
            (m_active || m_triggered || m_acknowledgeCheck->isChecked()));
        m_enableButton->setChecked(m_active || m_triggered);
        m_delaySpin->setEnabled(!m_busy && !m_active && !m_triggered);
        m_acknowledgeCheck->setEnabled(!m_busy && !m_active && !m_triggered);
        m_tryIgnoreErrorCheck->setEnabled(
            !m_busy && !m_active && !m_triggered && !m_hvciEnabled);
        m_screenshotOnTriggerCheck->setEnabled(
            !m_busy && !m_active && !m_triggered && !m_hvciEnabled);
    }

    void BugcheckGuardPage::setBusy(const bool busy)
    {
        m_busy = busy;
        updateButtons();
    }
}
